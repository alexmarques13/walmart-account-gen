"""Auto-update for the WalmartAccountGen single-file .exe.

Source of truth: a static `version.json` served by nginx at
https://updates.godlycode.store/walmart/version.json

Client flow:
    1. App reads its own embedded `__version__`.
    2. On startup + every UPDATE_POLL_SECS, GETs version.json (no auth).
    3. If remote version > local, broadcasts `update.available` event.
    4. User clicks Apply in the UI → app downloads the new .exe to staging/
       → spawns helper.cmd (detached) → calls os._exit(0) so the running .exe
       releases its file lock → helper waits for parent PID exit → helper
       moves the new .exe over the old one → relaunches via schtasks.

Release process (dev side): use `release.py` — it bumps `__version__`,
builds the onefile .exe, then uses deploy_release.py to SCP the exe and
write a new version.json on the server.

No auth required for the update server. Public read-only.
"""
from __future__ import annotations

import logging
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

import httpx

# Bumped on each release. Embedded into the bundle.
__version__ = "0.1.46"

UPDATE_BASE_URL = "https://updates.godlycode.store/walmart"
VERSION_URL = f"{UPDATE_BASE_URL}/version.json"
ASSET_FILENAME = "WalmartAccountGen.exe"
UPDATE_POLL_SECS = 30 * 60          # 30 minutes between polls while running
INITIAL_DELAY_SECS = 10             # grace period after launch before first poll

LOG = logging.getLogger('UPDATER')


# --- Paths ---------------------------------------------------------------------

def _exe_path() -> Path:
    """Path of the running WalmartAccountGen.exe (onefile). Falls back to
    a sentinel path under the repo root in dev so logging stays sane."""
    if getattr(sys, 'frozen', False):
        return Path(sys.executable)
    return Path(__file__).resolve().parent.parent / 'WalmartAccountGen.exe'


def _exe_dir() -> Path:
    """Folder containing the running .exe. In dev, the repo root."""
    return _exe_path().parent


def _staging_dir() -> Path:
    p = _exe_dir() / 'staging'
    p.mkdir(parents=True, exist_ok=True)
    return p


def _helper_cmd_path() -> Path:
    """The bundled helper script. In a frozen onefile .exe it lives under
    `_MEIPASS/helpers/apply_update.cmd`; in dev it's at
    `<repo>/helpers/apply_update.cmd`."""
    if getattr(sys, 'frozen', False) and hasattr(sys, '_MEIPASS'):
        return Path(sys._MEIPASS) / 'helpers' / 'apply_update.cmd'  # type: ignore[attr-defined]
    return Path(__file__).resolve().parent.parent / 'helpers' / 'apply_update.cmd'


# --- Version compare -----------------------------------------------------------

def _semver_tuple(s: str) -> tuple[int, ...]:
    """Parse '0.1.2' or 'v0.1.2-rc1' to (0, 1, 2). Returns (0,) for unparseable
    so we never accidentally upgrade to garbage."""
    s = s.strip().lstrip('vV')
    parts: list[int] = []
    for chunk in s.replace('-', '.').split('.'):
        try:
            parts.append(int(chunk))
        except ValueError:
            break
    return tuple(parts) or (0,)


def is_newer(latest: str, current: str = __version__) -> bool:
    return _semver_tuple(latest) > _semver_tuple(current)


# --- Update server -------------------------------------------------------------

async def fetch_latest_release() -> dict[str, Any] | None:
    """GET version.json from the update server. Returns a dict with the same
    shape app.py expects from the old GitHub flow:
        {'tag': str, 'asset_url': str, 'name': str, 'body': str}
    Returns None on any failure."""
    # Cache-bust at the HTTP layer in case any intermediary cache appears later.
    headers = {'Cache-Control': 'no-cache', 'Pragma': 'no-cache'}
    try:
        async with httpx.AsyncClient(timeout=20) as c:
            r = await c.get(VERSION_URL, headers=headers)
        if r.status_code != 200:
            LOG.warning(f'update server returned {r.status_code} for version.json')
            return None
        data = r.json()
    except Exception as e:
        LOG.warning(f'update check failed: {e!r}')
        return None

    version = (data.get('version') or '').strip()
    url = (data.get('url') or '').strip()
    if not version or not url:
        LOG.warning(f'version.json missing required fields: {data!r}')
        return None
    return {
        'tag': version,
        'asset_url': url,
        'name': data.get('name') or f'v{version}',
        'body': (data.get('notes') or '')[:1000],
    }


async def download_release(asset_url: str, dest: Path) -> bool:
    """Plain HTTP GET — no auth. The update server is public."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    try:
        async with httpx.AsyncClient(timeout=600, follow_redirects=True) as c:
            async with c.stream('GET', asset_url) as r:
                if r.status_code != 200:
                    LOG.warning(f'asset download returned {r.status_code}')
                    return False
                with dest.open('wb') as f:
                    async for chunk in r.aiter_bytes(chunk_size=64 * 1024):
                        f.write(chunk)
        LOG.info(f'downloaded {dest.name} ({dest.stat().st_size:,} bytes)')
        return True
    except Exception as e:
        LOG.warning(f'asset download crashed: {e!r}')
        dest.unlink(missing_ok=True)
        return False


# --- Apply (spawn helper, exit) ------------------------------------------------

def schedule_apply(staged_exe: Path) -> None:
    """Spawn helper.cmd detached, return immediately. Caller should then exit
    the current process so the .exe file becomes unlocked and the helper can
    overwrite it.

    Args mirror the legacy contract (positional, for compatibility with the
    `apply_update.cmd` we ship):
        1: staged .exe path
        2: install dir (folder containing the running .exe)
        3: target .exe path (the one being replaced)
        4: parent PID (helper polls until this exits)
    """
    helper = _helper_cmd_path()
    if not helper.exists():
        raise RuntimeError(f"apply_update.cmd missing at {helper}")
    install_dir = _exe_dir()
    target_exe = _exe_path()

    # Copy the helper to %TEMP% — the bundled copy lives inside the .exe's
    # _MEIPASS, which gets cleaned up when the parent exits. The helper must
    # outlive its parent.
    temp_dir = Path(tempfile.gettempdir()) / 'walmart_updater'
    temp_dir.mkdir(parents=True, exist_ok=True)
    temp_helper = temp_dir / 'apply_update.cmd'
    shutil.copy2(helper, temp_helper)

    DETACHED_PROCESS = 0x00000008
    CREATE_NEW_PROCESS_GROUP = 0x00000200
    LOG.info(f'spawning helper to swap {target_exe.name} <- {staged_exe.name}')
    subprocess.Popen(
        [
            'cmd.exe', '/c', str(temp_helper),
            str(staged_exe),
            str(install_dir),
            str(target_exe),
            str(os.getpid()),
        ],
        creationflags=DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP,
        close_fds=True,
    )
