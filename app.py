"""FastAPI server for the Walmart account-generator UI.

Serves a single-page cyberpunk frontend that lets the operator:
    - edit user_data/{config.txt, emails.txt} in the browser
    - start/stop a concurrent signup run
    - watch live worker state + a streaming event log via WebSocket
    - view successful/remaining account files

Launch:  python main.py   (or python app.py)
         → auto-opens the browser at http://127.0.0.1:8765

For headless / scripted runs:  python main.py --cli
"""
from __future__ import annotations

import asyncio
import json
import os
import socket
import sys
import threading
import time
import webbrowser
from pathlib import Path
from typing import Any

# --- Persistent Chromium location (must be set before patchright is imported) -
# CRITICAL: set BEFORE any flows.* import. Those pull in patchright transitively
# via utils/human_mouse.py. Patchright caches its driver-relative default
# (inside _MEIPASS, which gets wiped on every .exe relaunch — meaning a 170 MB
# re-download every launch and silent failure under SYSTEM where _MEIPASS is
# read-only).
#
# Pointing at <exe-dir>/browsers/ means: install once, survives relaunches,
# survives auto-updates (same dir across versions), works under SYSTEM.

def _install_dir() -> Path:
    if getattr(sys, 'frozen', False):
        return Path(sys.executable).parent
    return Path(__file__).resolve().parent

_BROWSERS_DIR = _install_dir() / 'browsers'
_BROWSERS_DIR.mkdir(parents=True, exist_ok=True)
os.environ['PLAYWRIGHT_BROWSERS_PATH'] = str(_BROWSERS_DIR)

# When launched via `python app.py` directly, still kill Chromium on close.
try:
    from utils.process_guard import install_kill_on_close_job, install_signal_shutdown
    install_kill_on_close_job()
    install_signal_shutdown()
except Exception:
    pass

import uvicorn
from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles

from flows import updater
from flows.walmart_runner import (
    MAX_TOTAL_ACCOUNTS_HARD_CAP,
    NUM_CONCURRENT_HARD_CAP,
    BotConfig,
    BotState,
    cleanup_old_browsers,
    run_concurrent,
)
from utils.custom_log_format import logger
from utils.root import get_project_root, seed_user_data_if_missing

LOG = logger(name='APP')

# --- Path resolution (dev + PyInstaller .exe) -----------------------------------

if getattr(sys, 'frozen', False) and hasattr(sys, '_MEIPASS'):
    BUNDLE_DIR = Path(sys._MEIPASS)  # type: ignore[attr-defined]
else:
    BUNDLE_DIR = Path(__file__).parent

STATIC_DIR = BUNDLE_DIR / 'static'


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


def _chromium_present() -> bool:
    """True if a Chromium binary is already installed under PLAYWRIGHT_BROWSERS_PATH."""
    for chrome in _BROWSERS_DIR.glob('chromium-*/chrome-win*/chrome.exe'):
        if chrome.exists():
            return True
    return False


def _ensure_browsers() -> None:
    """Install patchright's Chromium into <exe-dir>/browsers/ if missing.
    Idempotent: skips the 170 MB download when a chrome.exe is already
    present at the expected path.

    After a fresh install (or at startup) stale previous versions are
    pruned — the old directory is left behind by the Node driver and
    can waste 170+ MB per stale copy.
    """
    had_chromium = _chromium_present()
    if not had_chromium:
        LOG.info(f'installing patchright Chromium to {_BROWSERS_DIR} (one-time, ~170 MB)')
        from patchright._impl._driver import compute_driver_executable, get_driver_env
        import subprocess
        node_exe, cli_js = compute_driver_executable()
        env = get_driver_env()
        # Must propagate our env var explicitly — get_driver_env() builds a fresh dict.
        env['PLAYWRIGHT_BROWSERS_PATH'] = str(_BROWSERS_DIR)
        result = subprocess.run(
            [node_exe, cli_js, 'install', 'chromium'],
            env=env, capture_output=True, text=True, timeout=600,
        )
        if result.returncode == 0 and _chromium_present():
            LOG.info('patchright browsers ready')
        else:
            LOG.error(
                f'patchright install FAILED (rc={result.returncode}). '
                f'stderr: {result.stderr[:500]}  stdout: {result.stdout[:200]}'
            )
            return  # Don't try to clean up a broken install.

    # Prune stale versions. Always run (not just after a fresh install) so
    # that manual upgrades / mid-release version bumps also get cleaned up.
    cleanup_old_browsers(_BROWSERS_DIR)

    # Also wipe orphaned per-session browser profile directories left over
    # from crashed / killed sessions (normal sessions clean themselves up
    # in run_browser_signup_adv's finally block).
    import shutil as _shutil
    _browser_data_dir = _install_dir() / 'browser_data'
    if _browser_data_dir.exists():
        _size_before = _dir_size_bytes(_browser_data_dir)
        try:
            _shutil.rmtree(_browser_data_dir, ignore_errors=True)
        except Exception:
            pass
        if _size_before > 0:
            LOG.info(
                f'browser data cleanup: wiped {_size_before / (1024 * 1024):.0f} MB '
                f'of orphaned session profiles from {_browser_data_dir}'
            )

_ensure_browsers()

# First-run: copy bundled templates/user_data/ next to the .exe if missing,
# so a freshly-downloaded onefile .exe is functional with zero setup.
USER_DATA = seed_user_data_if_missing()

CONFIG_FILE = USER_DATA / 'config.txt'
EMAILS_FILE = USER_DATA / 'emails.txt'
SUCCESSFUL_FILE = USER_DATA / 'successful_accounts.txt'
REMAINING_FILE = USER_DATA / 'remaining_emails.txt'
PENDING_OTP_FILE = USER_DATA / 'walmart_pending_otp.csv'
TAKEN_FILE = USER_DATA / 'taken_emails.txt'
VELOCITY_FAILED_FILE = USER_DATA / 'velocity_failed_emails.txt'
MAYBE_FILE = USER_DATA / 'maybe.txt'
OUTLOOKS_FILE = USER_DATA / 'outlooks.csv'

EDITABLE_FILES = {
    'config': CONFIG_FILE,
    'emails': EMAILS_FILE,
}
READONLY_FILES = {
    'successful': SUCCESSFUL_FILE,
    'remaining': REMAINING_FILE,
    'pending_otp': PENDING_OTP_FILE,
    'taken': TAKEN_FILE,
    'velocity_failed': VELOCITY_FAILED_FILE,
    # Recovered email:password when EMAIL_ALREADY_SET matches pending_otp.
    'maybe': MAYBE_FILE,
    # OAuth account pool — viewable (not editable: token rotation rewrites it).
    'outlooks': OUTLOOKS_FILE,
}

PORT = int(os.getenv('WALMART_UI_PORT', '8765'))
HOST = os.getenv('WALMART_UI_HOST', '127.0.0.1')

# --- Run state ------------------------------------------------------------------

# Authoritative live state mutated by the runner — same object used for /state and
# initial WS snapshot.
_state = BotState()
_run_task: asyncio.Task | None = None
_ws_clients: set[WebSocket] = set()
_broadcast_queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
_broadcaster_task: asyncio.Task | None = None

# --- Update state ---
_update_state: dict[str, Any] = {
    'current': updater.__version__,
    'latest': None,
    'available': False,
    'asset_url': None,
    'release_name': None,
    'release_notes': None,
    'downloading': False,
    'downloaded': False,
    'staged_zip': None,
    'last_checked': None,
    'last_error': None,
}
_update_poll_task: asyncio.Task | None = None
_update_apply_lock = asyncio.Lock()
_fp_sync_task: asyncio.Task | None = None


def _on_event(event: dict[str, Any]) -> None:
    """Sync sink invoked by the runner. Just enqueues; the async broadcaster fans out."""
    try:
        _broadcast_queue.put_nowait(event)
    except asyncio.QueueFull:
        pass


async def _broadcast_loop() -> None:
    """Drain the broadcast queue, push to all connected WS clients. Drops slow ones."""
    while True:
        event = await _broadcast_queue.get()
        if not _ws_clients:
            continue
        dead: list[WebSocket] = []
        for ws in list(_ws_clients):
            try:
                await ws.send_json(event)
            except Exception:
                dead.append(ws)
        for ws in dead:
            _ws_clients.discard(ws)


# --- FastAPI app ----------------------------------------------------------------

app = FastAPI()
if STATIC_DIR.exists():
    app.mount('/static', StaticFiles(directory=str(STATIC_DIR)), name='static')


@app.on_event('startup')
async def _on_startup() -> None:
    global _broadcaster_task, _update_poll_task, _fp_sync_task
    _broadcaster_task = asyncio.create_task(_broadcast_loop())
    _update_poll_task = asyncio.create_task(_update_poll_loop())
    _fp_sync_task = asyncio.create_task(_fingerprint_sync_loop())


@app.on_event('shutdown')
async def _on_shutdown() -> None:
    global _broadcaster_task, _run_task, _update_poll_task, _fp_sync_task
    if _run_task and not _run_task.done():
        _run_task.cancel()
    if _broadcaster_task and not _broadcaster_task.done():
        _broadcaster_task.cancel()
    if _update_poll_task and not _update_poll_task.done():
        _update_poll_task.cancel()
    if _fp_sync_task and not _fp_sync_task.done():
        _fp_sync_task.cancel()


@app.get('/')
def root():
    index = STATIC_DIR / 'index.html'
    if not index.exists():
        return PlainTextResponse('UI missing — static/index.html not found', status_code=500)
    return FileResponse(str(index))


# --- Files API ------------------------------------------------------------------

def _read_file(path: Path) -> str:
    if not path.exists():
        return ''
    return path.read_text(encoding='utf-8')


def _line_count(text: str) -> int:
    return sum(1 for line in text.splitlines() if line.strip())


@app.get('/files/{name}')
def read_file(name: str):
    if name in EDITABLE_FILES:
        path = EDITABLE_FILES[name]
        editable = True
    elif name in READONLY_FILES:
        path = READONLY_FILES[name]
        editable = False
    else:
        raise HTTPException(404, f'unknown file: {name}')
    text = _read_file(path)
    return {
        'name': name,
        'path': str(path),
        'content': text,
        'lines': _line_count(text),
        'exists': path.exists(),
        'editable': editable,
        'mtime': path.stat().st_mtime if path.exists() else None,
    }


@app.post('/files/{name}')
def write_file(name: str, body: dict):
    if name not in EDITABLE_FILES:
        raise HTTPException(403, f'file not editable: {name}')
    path = EDITABLE_FILES[name]
    content = body.get('content', '')
    if not isinstance(content, str):
        raise HTTPException(400, '`content` must be a string')
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding='utf-8')
    LOG.info(f'wrote {name} → {path} ({len(content)} bytes, {_line_count(content)} lines)')
    return {
        'ok': True,
        'name': name,
        'lines': _line_count(content),
        'mtime': path.stat().st_mtime,
    }


@app.get('/files/{name}/download')
def download_file(name: str):
    if name in EDITABLE_FILES:
        path = EDITABLE_FILES[name]
    elif name in READONLY_FILES:
        path = READONLY_FILES[name]
    else:
        raise HTTPException(404, f'unknown file: {name}')
    if not path.exists():
        raise HTTPException(404, f'file does not exist: {path}')
    return FileResponse(str(path), filename=path.name, media_type='application/octet-stream')


# --- Run control ----------------------------------------------------------------

@app.get('/state')
def get_state():
    running = _run_task is not None and not _run_task.done()
    browsers_bytes = _dir_size_bytes(_BROWSERS_DIR)
    return {
        'state': _state.snapshot(),
        'running': running,
        'caps': {
            'num_concurrent': NUM_CONCURRENT_HARD_CAP,
            'max_total_accounts': MAX_TOTAL_ACCOUNTS_HARD_CAP,
        },
        'browsers': {
            'size_mb': round(browsers_bytes / (1024 * 1024), 1),
            # Soft warning above 500 MB (one Chromium ≈ 170 MB; >2x means
            # multiple stale versions piled up). Hard warning above 1 GB.
            'warn': browsers_bytes > 500 * 1024 * 1024,
            'critical': browsers_bytes > 1024 * 1024 * 1024,
        },
    }


# --- Maintenance ---------------------------------------------------------------

@app.post('/maintenance/dedupe-pending')
async def dedupe_pending():
    """Dedupe walmart_pending_otp.csv by email (keep most recent row per email)
    AND drop any row whose email is already in successful_accounts.txt — those
    don't need recovery. Returns before/after counts."""
    import csv
    if _run_task is not None and not _run_task.done():
        raise HTTPException(409, 'cannot dedupe while a run is in progress')
    pending = PENDING_OTP_FILE
    if not pending.exists():
        return {'before': 0, 'after': 0, 'dropped_success_dupes': 0, 'dropped_email_dupes': 0}

    # Load already-successful emails so we can drop them from pending.
    success_set: set[str] = set()
    if SUCCESSFUL_FILE.exists():
        for line in SUCCESSFUL_FILE.read_text(encoding='utf-8').splitlines():
            addr = line.strip().split(':', 1)[0].lower()
            if addr:
                success_set.add(addr)

    rows: list[list[str]] = []
    header: list[str] = []
    with pending.open('r', encoding='utf-8', newline='') as f:
        reader = csv.reader(f)
        for i, row in enumerate(reader):
            if i == 0:
                header = row
                continue
            if row:
                rows.append(row)

    before = len(rows)
    # Keep the most recent row per email (last occurrence wins — CSV is
    # append-ordered so later entries override earlier ones).
    seen_emails: dict[str, list[str]] = {}
    dropped_success = 0
    for row in rows:
        email = (row[0] if row else '').strip().lower()
        if not email:
            continue
        if email in success_set:
            dropped_success += 1
            continue
        seen_emails[email] = row
    dropped_email_dupes = before - len(seen_emails) - dropped_success

    # Write back atomically (tmp + rename).
    tmp = pending.with_suffix(pending.suffix + '.tmp')
    with tmp.open('w', encoding='utf-8', newline='') as f:
        writer = csv.writer(f)
        if header:
            writer.writerow(header)
        for row in seen_emails.values():
            writer.writerow(row)
    tmp.replace(pending)

    LOG.info(
        f'deduped pending_otp.csv: {before} -> {len(seen_emails)} rows '
        f'(dropped {dropped_email_dupes} email dupes, '
        f'{dropped_success} already-successful)'
    )
    return {
        'before': before,
        'after': len(seen_emails),
        'dropped_email_dupes': dropped_email_dupes,
        'dropped_success_dupes': dropped_success,
    }


@app.get('/export/successful')
def export_successful():
    """Regenerate the successful-accounts ⨝ outlooks.csv join and return it as a
    CSV download. Rebuilt on every click so it always reflects the latest run."""
    from tools.export_successful import export, DEFAULT_OUTPUT
    stats = export(DEFAULT_OUTPUT)
    LOG.info(
        f'exported successful_accounts_full.csv: {stats["written"]} rows '
        f'({stats["in_pool"]} matched, {stats["not_in_pool"]} not in pool)'
    )
    if stats['written'] == 0:
        raise HTTPException(404, 'no successful accounts to export')
    return FileResponse(
        str(DEFAULT_OUTPUT),
        filename='successful_accounts_full.csv',
        media_type='text/csv',
    )


@app.post('/maintenance/clear-browsers')
async def clear_browsers():
    """Wipe the patchright Chromium cache. Next run will re-download ~170 MB.
    Refused while a run is active (patchright holds file handles)."""
    import shutil
    if _run_task is not None and not _run_task.done():
        raise HTTPException(409, 'cannot clear browsers while a run is in progress')
    if not _BROWSERS_DIR.exists():
        return {'ok': True, 'cleared_mb': 0.0, 'note': 'browsers dir did not exist'}
    size_before = _dir_size_bytes(_BROWSERS_DIR)
    try:
        shutil.rmtree(_BROWSERS_DIR)
    except Exception as exc:
        raise HTTPException(500, f'rmtree failed: {exc!r}')
    _BROWSERS_DIR.mkdir(parents=True, exist_ok=True)
    cleared_mb = round(size_before / (1024 * 1024), 1)
    LOG.info(f'cleared browsers dir: {cleared_mb} MB freed; next launch will re-download')
    return {'ok': True, 'cleared_mb': cleared_mb}


@app.post('/start')
async def start_run(body: dict | None = None):
    global _run_task
    if _run_task is not None and not _run_task.done():
        return JSONResponse({'ok': False, 'error': 'run already in progress'}, status_code=409)
    body = body or {}
    try:
        cfg = BotConfig(
            num_concurrent=int(body.get('num_concurrent', 3)),
            max_total_accounts=int(body.get('max_total_accounts', 5)),
            email_source=str(body.get('email_source', 'emails')),
        ).clamp()
    except (TypeError, ValueError):
        raise HTTPException(400, 'num_concurrent and max_total_accounts must be ints')
    LOG.info(
        f'starting run via UI: concurrent={cfg.num_concurrent} '
        f'max={cfg.max_total_accounts} source={cfg.email_source}'
    )

    async def _runner_wrapper():
        try:
            await run_concurrent(cfg, on_event=_on_event, state=_state)
        except asyncio.CancelledError:
            LOG.warning('run cancelled by user')
        except Exception as e:
            # Surface crashes to UI as a structured error event instead of dying
            # silently inside an asyncio task.
            LOG.exception(f'run crashed: {e!r}')
            _on_event({
                'kind': 'error',
                'ts': time.time(),
                'message': f'{type(e).__name__}: {e}'[:500],
            })
            _state.status = 'stopped'
            _state.ended_at = time.time()

    _run_task = asyncio.create_task(_runner_wrapper())
    return {'ok': True, 'config': {
        'num_concurrent': cfg.num_concurrent,
        'max_total_accounts': cfg.max_total_accounts,
        'email_source': cfg.email_source,
    }}


@app.post('/stop')
async def stop_run():
    global _run_task
    if _run_task is None or _run_task.done():
        return {'ok': False, 'error': 'no run in progress'}
    _run_task.cancel()
    LOG.info('stop requested via UI')
    return {'ok': True}


# --- Updates --------------------------------------------------------------------

def _emit_update_event() -> None:
    """Broadcast the current update_state to all WS clients."""
    payload = {'kind': 'update.status', 'ts': time.time(), **_update_state}
    try:
        _broadcast_queue.put_nowait(payload)
    except asyncio.QueueFull:
        pass


async def _check_for_update_once() -> None:
    """One poll. Updates _update_state in place."""
    info = await updater.fetch_latest_release()
    _update_state['last_checked'] = time.time()
    if info is None:
        _update_state['last_error'] = 'fetch failed (see UPDATER log)'
        _emit_update_event()
        return
    _update_state['last_error'] = None
    _update_state['latest'] = info['tag']
    _update_state['release_name'] = info.get('name')
    _update_state['release_notes'] = info.get('body')
    _update_state['asset_url'] = info.get('asset_url')
    available = updater.is_newer(info['tag'], updater.__version__)
    _update_state['available'] = available
    if not available:
        # If we previously staged something for an older "latest", clear it.
        _update_state['downloaded'] = False
        _update_state['staged_zip'] = None
    LOG.info(
        f'update check: current={updater.__version__} latest={info["tag"]} '
        f'available={available}'
    )
    _emit_update_event()


async def _update_poll_loop() -> None:
    """Initial check after a grace delay, then every UPDATE_POLL_SECS."""
    await asyncio.sleep(updater.INITIAL_DELAY_SECS)
    while True:
        try:
            await _check_for_update_once()
        except Exception as e:
            LOG.warning(f'update poll crashed: {e!r}')
        await asyncio.sleep(updater.UPDATE_POLL_SECS)


# --- Fingerprint sync loop ----------------------------------------------------

FP_SYNC_INITIAL_DELAY_SECS = 5
FP_SYNC_INTERVAL_SECS = 60 * 60  # 1 hour


async def _fingerprint_sync_loop() -> None:
    """Pull fresh real-device fingerprints from fp.godlycode.store at startup
    and then hourly. Bot reads the resulting user_data/fingerprints.json on
    every random_fingerprint() call; we drop the in-process cache after each
    successful sync so the new pool takes effect immediately."""
    from tools import sync_fingerprints
    from flows import walmart_models

    await asyncio.sleep(FP_SYNC_INITIAL_DELAY_SECS)
    while True:
        try:
            summary = await asyncio.to_thread(sync_fingerprints.sync)
            LOG.info(
                f"fingerprint sync: {summary['total']} fingerprints "
                f"({summary['new']} new, {summary['unchanged']} unchanged) "
                f"from {summary['collector_url']}"
            )
            walmart_models.reload_fingerprints()
        except Exception as e:
            LOG.warning(f'fingerprint sync failed: {e!r}')
        await asyncio.sleep(FP_SYNC_INTERVAL_SECS)


@app.get('/update/status')
def update_status():
    return _update_state


@app.post('/update/check')
async def update_check_now():
    await _check_for_update_once()
    return _update_state


@app.post('/update/apply')
async def update_apply():
    """Download (if not already) and spawn helper, then exit the .exe."""
    async with _update_apply_lock:
        if not _update_state.get('available'):
            raise HTTPException(409, 'no update available')
        asset_url = _update_state.get('asset_url')
        if not asset_url:
            raise HTTPException(409, 'release has no downloadable asset')

        if not _update_state.get('downloaded'):
            _update_state['downloading'] = True
            _emit_update_event()
            staging = updater._staging_dir() / updater.ASSET_FILENAME
            ok = await updater.download_release(asset_url, staging)
            _update_state['downloading'] = False
            if not ok:
                _update_state['last_error'] = 'download failed'
                _emit_update_event()
                raise HTTPException(502, 'download failed')
            _update_state['downloaded'] = True
            _update_state['staged_zip'] = str(staging)
            _emit_update_event()

        staged = Path(_update_state['staged_zip'])
        if not staged.exists():
            raise HTTPException(500, f'staged zip missing at {staged}')

        try:
            updater.schedule_apply(staged)
        except Exception as e:
            raise HTTPException(500, f'failed to spawn helper: {e!r}')

        # Tell the UI we're going down, then exit the .exe so the helper can
        # overwrite the install dir.
        _broadcast_queue.put_nowait({
            'kind': 'update.applying',
            'ts': time.time(),
            'message': 'restarting to apply update — browser tab will reconnect '
                       'in a few seconds',
        })

    # Give the WS broadcaster a tick to flush, then bail. Schedule the exit so
    # the HTTP response can finish first.
    asyncio.get_event_loop().call_later(1.5, lambda: os._exit(0))
    return {'ok': True}


# --- WebSocket ------------------------------------------------------------------

@app.websocket('/ws')
async def ws_endpoint(ws: WebSocket):
    await ws.accept()
    _ws_clients.add(ws)
    # Send initial snapshot so a fresh page load reflects current state.
    try:
        await ws.send_json({
            'kind': 'snapshot',
            'ts': time.time(),
            'state': _state.snapshot(),
            'running': _run_task is not None and not _run_task.done(),
        })
    except Exception:
        _ws_clients.discard(ws)
        return
    try:
        # We don't expect inbound messages; just keep the connection alive.
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        pass
    except Exception:
        pass
    finally:
        _ws_clients.discard(ws)


# --- Browser launch + uvicorn --------------------------------------------------

def _ensure_chromium() -> None:
    """Install patchright's Chromium on first run if it isn't already present."""
    import subprocess
    from patchright._impl._driver import compute_driver_executable

    browsers_path = Path(
        os.environ.get('PLAYWRIGHT_BROWSERS_PATH', '')
        or Path(os.environ.get('LOCALAPPDATA', Path.home())) / 'ms-playwright'
    )
    if browsers_path.exists() and any(browsers_path.glob('chromium-*')):
        return

    print()
    print('=' * 60)
    print('  FIRST RUN: Downloading Chromium browser.')
    print('  This only happens once and takes about 30-60 seconds.')
    print('  Do not close this window.')
    print('=' * 60)
    print()

    node_exe, cli_js = compute_driver_executable()
    result = subprocess.run(
        [node_exe, cli_js, 'install', 'chromium'],
        env={**os.environ, 'PW_LANG_NAME': 'python'},
    )
    if result.returncode != 0:
        print()
        print('ERROR: Chromium install failed (exit code', result.returncode, ')')
        print('Try running this manually, then restart:')
        print('  python -m patchright install chromium')
        sys.exit(1)

    print()
    print('Chromium installed. Starting...')
    print()


def _open_browser_after_delay(url: str, delay: float = 1.0) -> None:
    def _open():
        time.sleep(delay)
        try:
            webbrowser.open(url)
        except Exception:
            pass
    threading.Thread(target=_open, daemon=True).start()


def _port_in_use(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        return s.connect_ex((host, port)) == 0


def _pids_listening_on(port: int) -> list[int]:
    """Windows: PIDs with a LISTEN socket on *port* (excludes this process)."""
    if sys.platform != 'win32':
        return []
    try:
        import subprocess
        out = subprocess.check_output(
            ['netstat', '-ano', '-p', 'TCP'],
            text=True,
            errors='ignore',
        )
    except Exception:
        return []
    pids: set[int] = set()
    me = os.getpid()
    needle = f':{port}'
    for line in out.splitlines():
        if 'LISTENING' not in line.upper() or needle not in line:
            continue
        parts = line.split()
        if len(parts) < 5:
            continue
        local = parts[1]
        if not (local.endswith(needle) or local.endswith(f']:{port}')):
            continue
        try:
            pid = int(parts[-1])
        except ValueError:
            continue
        if pid and pid != me:
            pids.add(pid)
    return sorted(pids)


def _free_port(host: str, port: int) -> None:
    """Stop leftover UI processes still bound to host:port."""
    if not _port_in_use(host, port):
        return
    pids = _pids_listening_on(port)
    if not pids:
        LOG.warning(f'port {port} is in use but no listener PID found')
        return
    import subprocess
    for pid in pids:
        LOG.warning(f'port {port} busy — stopping leftover process pid={pid}')
        try:
            subprocess.run(
                ['taskkill', '/PID', str(pid), '/T', '/F'],
                check=False,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except Exception as e:
            LOG.warning(f'failed to stop pid={pid}: {e!r}')
    for _ in range(20):
        if not _port_in_use(host, port):
            return
        time.sleep(0.25)
    if _port_in_use(host, port):
        LOG.error(f'port {port} still in use after cleanup')


def main():
    _ensure_chromium()
    _free_port(HOST, PORT)
    url = f'http://{HOST}:{PORT}'
    LOG.info(f'starting Walmart Account Gen UI at {url}')
    _open_browser_after_delay(url, delay=1.2)
    uvicorn.run(app, host=HOST, port=PORT, log_level='warning')


if __name__ == '__main__':
    main()
