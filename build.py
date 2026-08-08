"""Build the WalmartAccountGen onefile .exe.

Run with the project's venv:
    .venv\\Scripts\\python.exe build.py

Output:
    dist/WalmartAccountGen.exe   (single file, ship this)

Re-run safely: deletes and rebuilds dist/. Idempotent. Safe to run from any
working directory (cd's to the script's dir).

If a previous .exe is still running, the build fails because PyInstaller
can't overwrite dist/WalmartAccountGen.exe. Close the running .exe and re-run.
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parent
VENV_PY = ROOT / '.venv' / 'Scripts' / 'python.exe'
PYINSTALLER = ROOT / '.venv' / 'Scripts' / 'pyinstaller.exe'
SPEC = ROOT / 'walmart.spec'
DIST_EXE = ROOT / 'dist' / 'WalmartAccountGen.exe'
TEMPLATES = ROOT / 'templates'


def _check_prereqs() -> None:
    if not VENV_PY.exists():
        sys.exit(f'venv missing: {VENV_PY}\nrun `python -m venv .venv` then `pip install -r ...` first')
    if not PYINSTALLER.exists():
        sys.exit(f'pyinstaller not in venv: {PYINSTALLER}\ninstall with: {VENV_PY} -m pip install pyinstaller')
    if not SPEC.exists():
        sys.exit(f'walmart.spec missing at {SPEC}')
    if not (TEMPLATES / 'user_data').exists():
        sys.exit(f'templates/user_data/ missing — needed for first-run seeding')


def _wipe_build_dirs() -> None:
    """Manually nuke build/ and dist/ before pyinstaller. shutil.rmtree and
    cmd /c rmdir both choke on PyInstaller's localpycs/ subdir on Windows
    (some attribute or junction quirk). PowerShell Remove-Item handles it."""
    for d in ('build', 'dist'):
        if (ROOT / d).exists():
            r = subprocess.run(
                ['powershell', '-NoProfile', '-NonInteractive', '-Command',
                 f'Remove-Item -Path "{d}" -Recurse -Force -ErrorAction Stop'],
                cwd=str(ROOT), capture_output=True, text=True,
            )
            if r.returncode != 0:
                sys.exit(f'[build] could not wipe {d}: {r.stderr.strip()}')


def _run_pyinstaller() -> None:
    _wipe_build_dirs()
    print(f'[build] running pyinstaller against {SPEC.name}')
    cmd = [str(PYINSTALLER), str(SPEC), '--noconfirm']
    result = subprocess.run(cmd, cwd=str(ROOT))
    if result.returncode != 0:
        sys.exit(f'[build] pyinstaller failed (exit {result.returncode})')


def _summary() -> None:
    if not DIST_EXE.exists():
        sys.exit(f'[build] expected {DIST_EXE} after pyinstaller — not found')
    size_mb = DIST_EXE.stat().st_size / (1024 * 1024)
    print()
    print(f'[build] DONE')
    print(f'[build]   exe:  {DIST_EXE}  ({size_mb:.1f} MB)')
    print()
    print(f'[build] To ship: deploy_release.py uploads {DIST_EXE.name} to the update server.')


def main() -> None:
    _check_prereqs()
    _run_pyinstaller()
    _summary()


if __name__ == '__main__':
    main()
