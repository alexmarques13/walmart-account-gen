"""Concurrent worker-pool runner for Walmart account generation.

Callable from CLI (`main.py`) or a UI (`app.py`). The caller supplies an `on_event`
sink that receives state-change and log events as plain dicts (JSON-serializable),
so neither the runner nor the workers need to know about WebSockets, FastAPI, or
any specific UI transport.

SAFETY: hard-capped at NUM_CONCURRENT_HARD_CAP workers and MAX_TOTAL_ACCOUNTS_HARD_CAP
attempts per run. All worker `for` / `while` loops have a termination condition tied
to the EMAIL_Q being drained — there are no unbounded `while True` loops.
"""
from __future__ import annotations

import asyncio
import csv
import logging
import os
import random
import time
from asyncio import QueueEmpty
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Awaitable, Callable

from dotenv import load_dotenv
from faker import Faker

from flows.walmart import PENDING_OTP_CSV
from flows.walmart_browser import (
    DEFAULT_WARMUP_TIMEOUT_S,
    run_browser_signup,
    run_browser_signup_adv,
)
from flows.walmart_models import SignUpResult
from flows.walmart_models import WalmartSSOContext
from utils.custom_log_format import logger
from utils.root import get_project_root
from utils.structs import TaskInfo
from utils.tools import (
    EMAIL_Q,
    WRITE_SEM,
    add_persona_info,
    build_proxy_url,
    get_next_proxy,
    report_proxy_failure,
    report_proxy_success,
)

LOG = logger(name='RUNNER')

USER_DATA = Path(get_project_root()) / 'user_data'
SUCCESSFUL_FILE = USER_DATA / 'successful_accounts.txt'
REMAINING_FILE = USER_DATA / 'remaining_emails.txt'
EMAILS_FILE = USER_DATA / 'emails.txt'
CONFIG_FILE = USER_DATA / 'config.txt'
# Emails Walmart already has registered. Filtered out of the queue on each
# run so we don't waste Parallax / IMAP cycles re-hitting `EMAIL_ALREADY_SET`.
TAKEN_EMAILS_FILE = USER_DATA / 'taken_emails.txt'
# Recovered credentials for EMAIL_ALREADY_SET: email:password looked up from
# the most recent matching row in walmart_pending_otp.csv (OTP-stage save).
MAYBE_FILE = USER_DATA / 'maybe.txt'

# Emails that failed with a proxy velocity block. Separate from taken_emails so
# the user can delete this file when switching to a new proxy pool without
# losing the permanent-failure list. Each entry is email:error_code.
VELOCITY_FAILED_FILE = USER_DATA / 'velocity_failed_emails.txt'

# Walmart SignUp error codes that mean the email is permanently unusable —
# adding to taken_emails.txt and skipping on future runs is the right move.
PERMANENT_EMAIL_FAILURE_CODES = frozenset({
    'EMAIL_ALREADY_SET',
})

# Error codes that signal IP velocity throttling — the email itself is fine,
# but the current proxy pool is burned. Tracked separately so the file can be
# deleted when switching proxy providers.
VELOCITY_FAILURE_CODES = frozenset({
    'PHONE_VELOCITY_CHECK_INKIRU_FAILED',
})

NUM_CONCURRENT_HARD_CAP = 100
MAX_TOTAL_ACCOUNTS_HARD_CAP = 1_000_000


# --- Browser cache cleanup -----------------------------------------------------

def _dir_size_bytes(p: Path) -> int:
    """Recursive size of a directory in bytes. Returns 0 if missing/unreadable."""
    if not p.exists():
        return 0
    total = 0
    try:
        for f in p.rglob('*'):
            try:
                if f.is_file():
                    total += f.stat().st_size
            except (OSError, PermissionError):
                pass
    except (OSError, PermissionError):
        pass
    return total


def cleanup_old_browsers(browsers_dir: Path | None = None) -> float:
    """Remove stale patchright browser versions, keeping only the newest.

    Patchright names its components ``{prefix}-{version}`` (e.g. ``chromium-1217``,
    ``ffmpeg-1011``).  When the bundled Node driver updates its expected version,
    a fresh install drops a new directory alongside the old one without removing
    it.  One Chromium is ~170 MB, so 2-3 stale copies waste 340-510 MB.

    ``browsers_dir`` defaults to ``PLAYWRIGHT_BROWSERS_PATH`` from the environment
    so callers that don't have access to the app-level ``_BROWSERS_DIR`` can
    still trigger cleanup.

    Returns total megabytes freed (0.0 if nothing to do).
    """
    import shutil

    if browsers_dir is None:
        env_dir = os.environ.get('PLAYWRIGHT_BROWSERS_PATH', '')
        if not env_dir:
            return 0.0
        browsers_dir = Path(env_dir)
    if not browsers_dir.exists():
        return 0.0

    # Components grouped by prefix (name minus the trailing -NNNN version).
    # .links is not a versioned component — skip it.
    components: dict[str, list[tuple[int, Path]]] = {}
    for entry in browsers_dir.iterdir():
        if not entry.is_dir() or entry.name.startswith('.'):
            continue
        # Split on the *last* hyphen — version is always the final segment.
        if '-' not in entry.name:
            continue
        *prefix_parts, ver_str = entry.name.rsplit('-', 1)
        prefix = '-'.join(prefix_parts)
        if not ver_str.isdigit():
            continue
        components.setdefault(prefix, []).append((int(ver_str), entry))

    freed_bytes = 0

    for prefix, versions in components.items():
        if len(versions) <= 1:
            continue
        # Keep the newest version; delete everything else.
        versions.sort(key=lambda x: x[0])
        keep = versions[-1][1]
        stale = [v[1] for v in versions[:-1]]
        for path in stale:
            try:
                size_before = _dir_size_bytes(path)
                shutil.rmtree(path)
                freed_bytes += size_before
                LOG.info(
                    f'browser cleanup: removed stale {path.name} '
                    f'({size_before / (1024 * 1024):.0f} MB) — keeping {keep.name}'
                )
            except Exception as exc:
                LOG.warning(f'browser cleanup: could not remove {path.name}: {exc!r}')

    freed_mb = freed_bytes / (1024 * 1024)
    if freed_mb > 0:
        LOG.info(f'browser cleanup: freed {freed_mb:.0f} MB total')
    return freed_mb

# Loggers whose output we mirror to the UI event stream.
UI_FORWARDED_LOGGERS = ('WALMART', 'WALMART_SOLVERS', 'RUNNER', 'MAIL', 'TOOLS')

EventSink = Callable[[dict[str, Any]], None]


def _no_event(_: dict[str, Any]) -> None:
    pass


# Where the signup queue is populated from:
#   'emails'   -> user_data/emails.txt (one address per line, default)
#   'outlooks' -> user_data/outlooks.csv Username column (OAuth pool; OTP is
#                 then read per-account over IMAP XOAUTH2, see utils.outlook_oauth)
VALID_EMAIL_SOURCES = ('emails', 'outlooks')


def _normalize_email_source(value: str | None) -> str:
    v = (value or 'emails').strip().lower()
    return v if v in VALID_EMAIL_SOURCES else 'emails'


@dataclass
class BotConfig:
    num_concurrent: int = 5
    max_total_accounts: int = 5
    email_source: str = 'emails'  # 'emails' | 'outlooks'

    @classmethod
    def from_env(cls) -> "BotConfig":
        try:
            n = int(os.getenv('NUM_CONCURRENT', '1'))
        except ValueError:
            n = 3
        try:
            m = int(os.getenv('MAX_TOTAL_ACCOUNTS', '1'))
        except ValueError:
            m = 5
        return cls(
            num_concurrent=max(1, min(n, NUM_CONCURRENT_HARD_CAP)),
            max_total_accounts=max(1, min(m, MAX_TOTAL_ACCOUNTS_HARD_CAP)),
            email_source=_normalize_email_source(os.getenv('EMAIL_SOURCE')),
        )

    def clamp(self) -> "BotConfig":
        return BotConfig(
            num_concurrent=max(1, min(self.num_concurrent, NUM_CONCURRENT_HARD_CAP)),
            max_total_accounts=max(1, min(self.max_total_accounts, MAX_TOTAL_ACCOUNTS_HARD_CAP)),
            email_source=_normalize_email_source(self.email_source),
        )


@dataclass
class BotState:
    """Authoritative live state. UI mirrors via WS events + GET /state snapshot."""
    status: str = "idle"   # idle | running | done | stopped
    attempted: int = 0
    succeeded: int = 0
    failed: int = 0
    remaining: int = 0
    workers: dict[int, dict[str, Any]] = field(default_factory=dict)
    started_at: float | None = None
    ended_at: float | None = None

    def snapshot(self) -> dict[str, Any]:
        d = asdict(self)
        # Live queue depth — the number of emails waiting to be picked up by
        # workers. Computed at snapshot time, not stored, so it always reflects
        # current state.
        d['queue_size'] = EMAIL_Q.qsize()
        return d


def _emit_event(sink: EventSink, kind: str, **kw: Any) -> None:
    payload: dict[str, Any] = {"kind": kind, "ts": time.time(), **kw}
    try:
        sink(payload)
    except Exception:
        # Never let a broken sink crash the runner.
        LOG.exception('event sink raised')


class _SinkLogHandler(logging.Handler):
    """logging.Handler that forwards records to the UI event sink as `log` events."""

    def __init__(self, sink: EventSink, level: int = logging.INFO) -> None:
        super().__init__(level=level)
        self.sink = sink

    def emit(self, record: logging.LogRecord) -> None:
        try:
            _emit_event(
                self.sink,
                "log",
                level=record.levelname,
                logger=record.name,
                message=record.getMessage(),
            )
        except Exception:
            pass


def _attach_sink_to_loggers(sink: EventSink) -> _SinkLogHandler:
    handler = _SinkLogHandler(sink)
    for name in UI_FORWARDED_LOGGERS:
        logging.getLogger(name).addHandler(handler)
    return handler


def _detach_sink_from_loggers(handler: _SinkLogHandler) -> None:
    for name in UI_FORWARDED_LOGGERS:
        try:
            logging.getLogger(name).removeHandler(handler)
        except ValueError:
            pass


# --- File helpers ------------------------------------------------------------

def read_existing_successful_emails() -> set[str]:
    if not SUCCESSFUL_FILE.exists():
        return set()
    out: set[str] = set()
    with SUCCESSFUL_FILE.open('r', encoding='utf-8') as f:
        for line in f:
            line = line.strip()
            if not line or ':' not in line:
                continue
            email = line.split(':', 1)[0].lower()
            if email:
                out.add(email)
    return out


def read_taken_emails() -> set[str]:
    """Emails Walmart already has on file. Populated when a SignUp returns
    `EMAIL_ALREADY_SET` (or any permanent-failure code listed in
    `PERMANENT_EMAIL_FAILURE_CODES`)."""
    if not TAKEN_EMAILS_FILE.exists():
        return set()
    out: set[str] = set()
    with TAKEN_EMAILS_FILE.open('r', encoding='utf-8') as f:
        for line in f:
            line = line.strip().lower()
            if line:
                out.add(line)
    return out


async def _append_taken_email(email: str) -> None:
    async with WRITE_SEM:
        TAKEN_EMAILS_FILE.parent.mkdir(parents=True, exist_ok=True)
        with TAKEN_EMAILS_FILE.open('a', encoding='utf-8') as f:
            f.write(f'{email.strip().lower()}\n')


def _lookup_pending_otp_credentials(email: str) -> tuple[str, str] | None:
    """Return (email, password) from the most recent walmart_pending_otp.csv
    row for this address. The CSV is append-only; last matching row wins.
    Password was written when the OTP email arrived (SignUp already succeeded
    server-side), so EMAIL_ALREADY_SET often means a prior partial gen."""
    if not PENDING_OTP_CSV.exists():
        return None
    needle = email.strip().lower()
    last: tuple[str, str] | None = None
    try:
        with PENDING_OTP_CSV.open('r', encoding='utf-8', newline='') as f:
            reader = csv.DictReader(f)
            for row in reader:
                row_email = (row.get('email') or '').strip()
                row_pass = (row.get('password') or '').strip()
                if row_email.lower() == needle and row_pass:
                    last = (row_email, row_pass)
    except Exception as e:
        LOG.warning(f'pending_otp lookup failed for {email}: {e!r}')
        return None
    return last


async def _append_maybe_account(email: str, password: str) -> None:
    """Append email:password to maybe.txt (recovered from pending OTP)."""
    line = f'{email.strip()}:{password}\n'
    async with WRITE_SEM:
        MAYBE_FILE.parent.mkdir(parents=True, exist_ok=True)
        with MAYBE_FILE.open('a', encoding='utf-8') as f:
            f.write(line)


async def _recover_maybe_from_pending_otp(email: str) -> bool:
    """On EMAIL_ALREADY_SET, try to salvage credentials from the OTP-stage
    recovery CSV into maybe.txt. Returns True if a row was written."""
    creds = _lookup_pending_otp_credentials(email)
    if not creds:
        LOG.info(
            f'EMAIL_ALREADY_SET for {email} but no pending_otp credentials '
            f'found — nothing written to maybe.txt'
        )
        return False
    recovered_email, password = creds
    await _append_maybe_account(recovered_email, password)
    LOG.info(
        f'recovered {recovered_email} (pwd_len={len(password)}) from '
        f'walmart_pending_otp.csv -> maybe.txt'
    )
    return True


def read_velocity_failed_emails() -> set[str]:
    """Emails that hit INKIRU velocity on a prior run. Delete
    velocity_failed_emails.txt when switching proxy providers to reset."""
    if not VELOCITY_FAILED_FILE.exists():
        return set()
    out: set[str] = set()
    with VELOCITY_FAILED_FILE.open('r', encoding='utf-8') as f:
        for line in f:
            part = line.strip().lower().split(':', 1)[0]
            if part:
                out.add(part)
    return out


async def _append_velocity_failed_email(email: str, code: str) -> None:
    async with WRITE_SEM:
        VELOCITY_FAILED_FILE.parent.mkdir(parents=True, exist_ok=True)
        with VELOCITY_FAILED_FILE.open('a', encoding='utf-8') as f:
            f.write(f'{email.strip().lower()}:{code}\n')


def _read_outlook_pool_emails() -> list[str]:
    """Usernames from user_data/outlooks.csv (the OAuth pool). Deferred import
    keeps outlook_oauth optional for deployments that never use this mode."""
    try:
        from utils import outlook_oauth
        return [e.strip().lower() for e in outlook_oauth.list_emails() if e.strip()]
    except Exception as e:
        LOG.error(f'could not load outlook pool from outlooks.csv: {e!r}')
        return []


def read_input_emails(source: str = 'emails') -> list[str]:
    if source == 'outlooks':
        return _read_outlook_pool_emails()
    if not EMAILS_FILE.exists():
        return []
    with EMAILS_FILE.open('r', encoding='utf-8') as f:
        return [line.strip().lower() for line in f if line.strip()]


def _drain_queue() -> None:
    while True:
        try:
            EMAIL_Q.get_nowait()
        except QueueEmpty:
            return


def _populate_email_queue(source: str = 'emails') -> int:
    """Push the signup queue from the selected source. Returns count loaded.

    source='emails'   -> user_data/emails.txt (one address per line)
    source='outlooks' -> user_data/outlooks.csv Username column (OAuth pool)

    Dedup against successful_accounts.txt is handled separately in `_filter_queue`.
    """
    _drain_queue()
    if source == 'outlooks':
        emails = _read_outlook_pool_emails()
        for email in emails:
            EMAIL_Q.put_nowait(email)
        if not emails:
            LOG.warning('outlooks.csv yielded no accounts — nothing to process')
        else:
            LOG.info(f'loaded {len(emails)} accounts from outlooks.csv (OAuth pool)')
        return len(emails)
    if not EMAILS_FILE.exists():
        LOG.warning(f'{EMAILS_FILE} does not exist — no emails to process')
        return 0
    count = 0
    with EMAILS_FILE.open('r', encoding='utf-8') as f:
        for line in f:
            line = line.strip()
            if line:
                EMAIL_Q.put_nowait(line)
                count += 1
    LOG.info(f'loaded {count} emails from {EMAILS_FILE.name}')
    return count


def _filter_queue(completed: set[str]) -> int:
    if not completed:
        return EMAIL_Q.qsize()
    surviving: list[str] = []
    while True:
        try:
            email = EMAIL_Q.get_nowait()
        except QueueEmpty:
            break
        if email.lower() not in completed:
            surviving.append(email)
    for email in surviving:
        EMAIL_Q.put_nowait(email)
    return len(surviving)


def _cap_queue(max_total: int) -> int:
    kept: list[str] = []
    for _ in range(max_total):
        try:
            kept.append(EMAIL_Q.get_nowait())
        except QueueEmpty:
            break
    _drain_queue()
    for e in kept:
        EMAIL_Q.put_nowait(e)
    return len(kept)


async def _build_task_info() -> TaskInfo | None:
    if EMAIL_Q.empty():
        return None
    task_info = TaskInfo()
    task_info.raw_proxy = await get_next_proxy()
    task_info.country = 'US'
    task_info.locale = 'en-US'
    fake = Faker('en_US')
    try:
        add_persona_info(task_info, fake)
    except QueueEmpty:
        return None
    return task_info


async def _append_successful(email: str, password: str) -> None:
    async with WRITE_SEM:
        SUCCESSFUL_FILE.parent.mkdir(parents=True, exist_ok=True)
        with SUCCESSFUL_FILE.open('a', encoding='utf-8') as f:
            f.write(f'{email}:{password}\n')


def _write_remaining(input_emails: list[str], successful: set[str]) -> int:
    remaining = [e for e in input_emails if e.lower() not in successful]
    REMAINING_FILE.parent.mkdir(parents=True, exist_ok=True)
    with REMAINING_FILE.open('w', encoding='utf-8') as f:
        for e in remaining:
            f.write(f'{e}\n')
    return len(remaining)


# --- Worker / runner ---------------------------------------------------------

def _env_truthy(name: str) -> bool:
    return os.getenv(name, '').strip().lower() in ('1', 'true', 'yes')


async def _worker(
    worker_id: int,
    state: BotState,
    successful: set[str],
    sink: EventSink,
) -> int:
    successes = 0
    # Stagger initial worker start. asyncio.gather launches every worker in
    # the same loop tick, so without jitter the first SignUp POST from each
    # worker hits identity.walmart.com within milliseconds — INKIRU's velocity
    # window catches them as a co-occurring batch even when fingerprints
    # differ. Subsequent iterations naturally desynchronize because each
    # signup takes 30–60s of network time. worker_id is 1-indexed; worker 1
    # starts immediately.
    if worker_id > 1:
        startup_jitter = random.uniform(0.0, (worker_id - 1) * 1.5)
        if startup_jitter > 0:
            state.workers[worker_id] = {"email": None, "step": "warming"}
            await asyncio.sleep(startup_jitter)
    while True:
        task_info = await _build_task_info()
        if task_info is None:
            state.workers[worker_id] = {"email": None, "step": "idle"}
            _emit_event(sink, "worker.idle", worker_id=worker_id)
            return successes

        proxy_url = build_proxy_url(task_info.raw_proxy)

        state.workers[worker_id] = {"email": task_info.email, "step": "starting"}
        state.attempted += 1
        _emit_event(
            sink,
            "worker.start",
            worker_id=worker_id,
            email=task_info.email,
            persona=f"{task_info.first_name} {task_info.last_name}",
        )

        sso = WalmartSSOContext.fresh()
        try:
            try:
                # WALMART_BROWSER_FLOW=adv (default) → direct identity URL.
                # WALMART_BROWSER_FLOW=careers → careers.walmart.com warmup.
                browser_flow = os.getenv('WALMART_BROWSER_FLOW', 'adv').lower()
                state.workers[worker_id]["step"] = f"browser_signup_{browser_flow}"
                _emit_event(
                    sink, "worker.browser_signup",
                    worker_id=worker_id, email=task_info.email,
                    flow=browser_flow,
                )
                if browser_flow == 'careers':
                    LOG.info(f'[w{worker_id}] using careers browser flow')
                    result = await run_browser_signup(
                        task_info, sso=sso, proxy=proxy_url,
                    )
                else:
                    if browser_flow != 'adv':
                        LOG.warning(
                            f'[w{worker_id}] unknown WALMART_BROWSER_FLOW='
                            f'{browser_flow!r}; falling back to adv'
                        )
                    else:
                        LOG.info(f'[w{worker_id}] using adv browser flow')
                    _headless = _env_truthy('WALMART_HEADLESS')
                    # Hard cap: DEFAULT_WARMUP_TIMEOUT_S (240s) + 60s grace
                    # for setup/teardown. Without this a dead proxy tunnel
                    # (no TCP error, just silence) can hang inside
                    # launch_persistent_context or a raw CDP send forever,
                    # pinning the _BROWSER_SEM slot and stalling the entire
                    # process. asyncio.wait_for cancels the coroutine and
                    # lets the worker loop continue regardless of what's
                    # stuck inside patchright.
                    try:
                        result = await asyncio.wait_for(
                            run_browser_signup_adv(
                                task_info, sso=sso, proxy=proxy_url,
                                headless=_headless,
                            ),
                            timeout=DEFAULT_WARMUP_TIMEOUT_S + 60,
                        )
                    except asyncio.TimeoutError:
                        LOG.error(
                            f'[w{worker_id}] run_browser_signup_adv hard '
                            f'timeout ({DEFAULT_WARMUP_TIMEOUT_S + 60:.0f}s) '
                            f'for {task_info.email} — browser likely hung on '
                            f'about:blank (dead proxy tunnel); releasing slot'
                        )
                        report_proxy_failure(task_info.raw_proxy)
                        result = SignUpResult(
                            success=False,
                            error_code='WORKER_HARD_TIMEOUT',
                            error_message='browser hung; killed by runner hard cap',
                        )
            except asyncio.CancelledError:
                state.workers[worker_id] = {"email": task_info.email, "step": "cancelled"}
                _emit_event(
                    sink,
                    "worker.cancelled",
                    worker_id=worker_id,
                    email=task_info.email,
                )
                raise
            except Exception as e:
                LOG.error(f'[w{worker_id}] unhandled exception: {e}', exc_info=True)
                # Tunnel failures, connection resets, timeouts — the proxy
                # is likely at fault.  Track so it gets blacklisted if this
                # keeps happening.
                report_proxy_failure(task_info.raw_proxy)
                state.failed += 1
                state.workers[worker_id]["step"] = "error"
                _emit_event(
                    sink,
                    "worker.fail",
                    worker_id=worker_id,
                    email=task_info.email,
                    code="EXCEPTION",
                    message=str(e)[:200],
                )
                continue

            if result.success:
                successes += 1
                state.succeeded += 1
                # Reset the failure counter — this proxy works.
                report_proxy_success(task_info.raw_proxy)
                state.workers[worker_id] = {"email": task_info.email, "step": "done"}
                LOG.info(
                    f'[w{worker_id}] PERSISTING success: {task_info.email} '
                    f'(auth_code={(result.auth_code or "")[:16]!r}, '
                    f'pwd_len={len(task_info.password or "")}) -> successful_accounts.txt'
                )
                await _append_successful(task_info.email, task_info.password)
                successful.add(task_info.email.lower())
                _emit_event(
                    sink,
                    "worker.success",
                    worker_id=worker_id,
                    email=task_info.email,
                    auth_code=(result.auth_code or "")[:16],
                )
            else:
                state.failed += 1
                state.workers[worker_id] = {"email": task_info.email, "step": "fail"}
                # Permanent-failure codes (email already registered, etc.)
                # → record so future runs skip the address. Don't count as
                # success — it's still a fail of THIS attempt — but the
                # address itself is unusable going forward.
                if result.error_code in PERMANENT_EMAIL_FAILURE_CODES:
                    await _append_taken_email(task_info.email)
                    LOG.info(
                        f'recorded {task_info.email} as taken '
                        f'({result.error_code}) — future runs will skip'
                    )
                    # We are the only gens on this list: "already set" usually
                    # means a prior attempt reached OTP (account exists) but
                    # never finished. Pull the last pending_otp password into
                    # maybe.txt so it isn't stranded only in the CSV.
                    if result.error_code == 'EMAIL_ALREADY_SET':
                        try:
                            await _recover_maybe_from_pending_otp(task_info.email)
                        except Exception as rec_err:
                            LOG.warning(
                                f'maybe.txt recovery failed for '
                                f'{task_info.email}: {rec_err!r}'
                            )
                elif result.error_code in VELOCITY_FAILURE_CODES:
                    await _append_velocity_failed_email(task_info.email, result.error_code or '')
                    LOG.info(
                        f'recorded {task_info.email} as velocity-blocked '
                        f'({result.error_code}) — delete velocity_failed_emails.txt '
                        f'after switching proxy providers to retry'
                    )
                _emit_event(
                    sink,
                    "worker.fail",
                    worker_id=worker_id,
                    email=task_info.email,
                    code=result.error_code,
                    message=result.error_message,
                )
        finally:
            try:
                client.close()
            except Exception:
                pass
            # Prune stale Chromium versions that may have been installed
            # during this browser session (patchright auto-upgrades its bundled
            # driver and drops the new version alongside the old one).
            try:
                cleanup_old_browsers()
            except Exception:
                pass


async def run_concurrent(
    config: BotConfig,
    on_event: EventSink = _no_event,
    state: BotState | None = None,
) -> BotState:
    """Run the worker pool. Mutates global EMAIL_Q (loaded fresh each call).

    `state` may be passed in by the caller (so the UI can read it during the run)
    or created fresh. Returns the final state.
    """
    config = config.clamp()
    state = state if state is not None else BotState()
    state.status = "running"
    state.attempted = 0
    state.succeeded = 0
    state.failed = 0
    state.workers = {}
    state.started_at = time.time()
    state.ended_at = None

    log_handler = _attach_sink_to_loggers(on_event)
    _emit_event(
        on_event,
        "run.start",
        num_concurrent=config.num_concurrent,
        max_total_accounts=config.max_total_accounts,
        email_source=config.email_source,
    )
    LOG.info(f'email source: {config.email_source}')

    # Reload config.txt so UI edits take effect on this run.
    if CONFIG_FILE.exists():
        load_dotenv(CONFIG_FILE, override=True)
        LOG.info(f'reloaded config from {CONFIG_FILE.name}')

    # Reset and reload from disk so UI edits to emails.txt take effect.
    _populate_email_queue(config.email_source)

    input_emails = read_input_emails(config.email_source)
    completed = read_existing_successful_emails()
    taken = read_taken_emails()
    velocity_failed = read_velocity_failed_emails()
    if completed:
        LOG.info(f'skipping {len(completed)} previously successful emails')
    if taken:
        LOG.info(
            f'skipping {len(taken)} emails Walmart already has registered '
            f'(EMAIL_ALREADY_SET on prior runs)'
        )
    if velocity_failed:
        LOG.info(
            f'skipping {len(velocity_failed)} velocity-blocked emails '
            f'(delete user_data/velocity_failed_emails.txt after switching proxies)'
        )
    skip_set = completed | taken | velocity_failed

    kept = _filter_queue(skip_set)
    if kept > config.max_total_accounts:
        kept = _cap_queue(config.max_total_accounts)
        LOG.info(
            f'capped at MAX_TOTAL_ACCOUNTS={config.max_total_accounts} '
            f'(of {kept} eligible)'
        )
    state.remaining = kept
    _emit_event(on_event, "queue.ready", attempts_planned=kept)

    if kept == 0:
        LOG.info('nothing to do')
        _write_remaining(input_emails, skip_set)
        state.status = "done"
        state.ended_at = time.time()
        _emit_event(on_event, "run.end", attempted=0, succeeded=0, failed=0)
        _detach_sink_from_loggers(log_handler)
        return state

    successful: set[str] = set(completed)

    try:
        for i in range(1, config.num_concurrent + 1):
            state.workers[i] = {"email": None, "step": "starting"}
        worker_tasks = [
            asyncio.create_task(_worker(i + 1, state, successful, on_event))
            for i in range(config.num_concurrent)
        ]
        results = await asyncio.gather(*worker_tasks, return_exceptions=True)
        for i, r in enumerate(results):
            if isinstance(r, BaseException) and not isinstance(r, asyncio.CancelledError):
                LOG.error(f'worker {i+1} crashed: {r!r}')
        if state.status != "stopped":
            state.status = "done"
    except asyncio.CancelledError:
        state.status = "stopped"
        LOG.warning('run cancelled')
        raise
    finally:
        # Exclude both successfully-signed-up AND already-taken emails
        # from remaining_emails.txt so a re-run doesn't see them as TODO.
        remaining_count = _write_remaining(input_emails, successful | taken)
        state.remaining = remaining_count
        state.ended_at = time.time()
        new_successes = state.succeeded
        _emit_event(
            on_event,
            "run.end",
            attempted=state.attempted,
            succeeded=new_successes,
            failed=state.failed,
            remaining=remaining_count,
            duration_s=(state.ended_at - (state.started_at or state.ended_at)),
        )
        _detach_sink_from_loggers(log_handler)

    return state
