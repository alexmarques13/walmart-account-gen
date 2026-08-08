"""Project entry point — starts the full UI (same as app.py).

  python main.py          → dashboard at http://127.0.0.1:8765
  python main.py --cli    → headless signup run (no frontend)

Closing this process (Ctrl+C or the console X) stops the server and any
Chromium workers it started.
"""
from __future__ import annotations

import argparse
import asyncio
import os
import sys
from pathlib import Path

# Re-exec into project .venv when the user runs `python main.py` with system
# Python (avoids ModuleNotFoundError for faker/patchright/etc.).
_ROOT = Path(__file__).resolve().parent
_VENV_PY = _ROOT / '.venv' / 'Scripts' / 'python.exe'
if _VENV_PY.is_file() and Path(sys.executable).resolve() != _VENV_PY.resolve():
    os.execv(str(_VENV_PY), [str(_VENV_PY), str(Path(__file__).resolve()), *sys.argv[1:]])

# Same Chromium cache path as app.py — must be set before patchright imports.
_BROWSERS = _ROOT / 'browsers'
_BROWSERS.mkdir(parents=True, exist_ok=True)
os.environ['PLAYWRIGHT_BROWSERS_PATH'] = str(_BROWSERS)

from utils.process_guard import (  # noqa: E402
    install_kill_on_close_job,
    install_signal_shutdown,
)


def _run_ui() -> None:
    # Kill-on-close before anything launches Chromium children.
    install_kill_on_close_job()
    install_signal_shutdown()

    import app as app_mod  # noqa: PLC0415

    app_mod.main()


def _silence_proactor_reset(loop, context):
    exc = context.get('exception')
    if isinstance(exc, ConnectionResetError) and getattr(exc, 'winerror', None) == 10054:
        return
    loop.default_exception_handler(context)


def _cli_event_sink(event: dict) -> None:
    from utils.custom_log_format import logger  # noqa: PLC0415

    log = logger(name='MAIN')
    kind = event.get('kind')
    if kind == 'log':
        return
    if kind == 'run.start':
        log.info(
            f"run starting — concurrent={event.get('num_concurrent')} "
            f"max={event.get('max_total_accounts')}"
        )
    elif kind == 'queue.ready':
        log.info(f"queue ready — {event.get('attempts_planned')} attempts planned")
    elif kind == 'worker.start':
        log.info(
            f"[w{event.get('worker_id')}] start {event.get('email')} "
            f"({event.get('persona')})"
        )
    elif kind == 'worker.success':
        log.info(
            f"[w{event.get('worker_id')}] SUCCESS {event.get('email')} "
            f"auth_code={event.get('auth_code')}..."
        )
    elif kind == 'worker.fail':
        log.warning(
            f"[w{event.get('worker_id')}] FAIL {event.get('email')} "
            f"code={event.get('code')} msg={event.get('message')!r}"
        )
    elif kind == 'worker.idle':
        log.info(f"[w{event.get('worker_id')}] queue drained, exiting")
    elif kind == 'run.end':
        log.info(
            f"run ended — attempted={event.get('attempted')} "
            f"succeeded={event.get('succeeded')} failed={event.get('failed')} "
            f"remaining={event.get('remaining')} "
            f"duration={event.get('duration_s', 0):.1f}s"
        )


async def _run_cli(max_accounts: int, concurrency: int) -> None:
    from flows.walmart_runner import BotConfig, run_concurrent  # noqa: PLC0415
    from utils.custom_log_format import logger  # noqa: PLC0415

    log = logger(name='MAIN')
    asyncio.get_running_loop().set_exception_handler(_silence_proactor_reset)

    config = BotConfig.from_env()
    config.num_concurrent = max(1, concurrency)
    config.max_total_accounts = max(1, max_accounts)
    log.info(
        f'CLI run — NUM_CONCURRENT={config.num_concurrent}, '
        f'MAX_TOTAL_ACCOUNTS={config.max_total_accounts}'
    )
    await run_concurrent(config, on_event=_cli_event_sink)


def main() -> None:
    ap = argparse.ArgumentParser(description='Walmart Account Generator')
    ap.add_argument(
        '--cli',
        action='store_true',
        help='headless signup run (no dashboard UI)',
    )
    ap.add_argument('--max-accounts', type=int, default=10)
    ap.add_argument('--concurrency', type=int, default=3)
    args = ap.parse_args()

    if args.cli:
        install_kill_on_close_job()
        install_signal_shutdown()
        asyncio.run(_run_cli(args.max_accounts, args.concurrency))
        return

    _run_ui()


if __name__ == '__main__':
    main()
