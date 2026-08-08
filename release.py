"""Cut a new auto-update release: bump version → build → deploy.

Usage:
    .venv\\Scripts\\python.exe release.py 0.1.21
    .venv\\Scripts\\python.exe release.py 0.1.21 --notes "Fix the OTP edge case"
    .venv\\Scripts\\python.exe release.py 0.1.21 --dry-run

What it does:
    1. Update flows/updater.py:__version__ to the new version.
    2. Build the onefile .exe via build.py.
    3. deploy_release.py — SFTPs the .exe + writes version.json on the update server.

Reverts the __version__ bump if build or deploy fails.

Releases go to https://updates.godlycode.store/walmart/ — completely
independent of git. Commit on your own schedule.
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
UPDATER_FILE = ROOT / 'flows' / 'updater.py'
BUILD_PY = ROOT / 'build.py'
DEPLOY_PY = ROOT / 'deploy_release.py'
DIST_EXE = ROOT / 'dist' / 'WalmartAccountGen.exe'
VENV_PY = ROOT / '.venv' / 'Scripts' / 'python.exe'


def _run(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    print(f'[release] $ {" ".join(cmd)}')
    return subprocess.run(cmd, cwd=str(ROOT), check=True, **kw)


def bump_version(new_version: str) -> str:
    text = UPDATER_FILE.read_text(encoding='utf-8')
    m = re.search(r'__version__\s*=\s*"([^"]+)"', text)
    if not m:
        sys.exit(f"can't find __version__ in {UPDATER_FILE}")
    old_version = m.group(1)
    new_text, n = re.subn(
        r'(__version__\s*=\s*")[^"]+(")',
        rf'\g<1>{new_version}\g<2>',
        text,
        count=1,
    )
    if n != 1:
        sys.exit(f'failed to substitute version in {UPDATER_FILE}')
    UPDATER_FILE.write_text(new_text, encoding='utf-8')
    print(f'[release] {UPDATER_FILE.name}: __version__ {old_version!r} -> {new_version!r}')
    return old_version


def revert_version_bump(old_version: str) -> None:
    """Restore the previous __version__ literal in place — no git involved."""
    text = UPDATER_FILE.read_text(encoding='utf-8')
    new_text, n = re.subn(
        r'(__version__\s*=\s*")[^"]+(")',
        rf'\g<1>{old_version}\g<2>',
        text,
        count=1,
    )
    if n == 1:
        UPDATER_FILE.write_text(new_text, encoding='utf-8')
        print(f'[release] reverted {UPDATER_FILE.name} to {old_version!r}')


def build_exe() -> None:
    if not VENV_PY.exists():
        sys.exit(f'venv missing: {VENV_PY}')
    _run([str(VENV_PY), str(BUILD_PY)])
    if not DIST_EXE.exists():
        sys.exit(f'expected {DIST_EXE} after build — not found')


def deploy(version: str, notes: str) -> None:
    cmd = [str(VENV_PY), str(DEPLOY_PY), version]
    if notes:
        cmd += ['--notes', notes]
    _run(cmd)


def main() -> None:
    parser = argparse.ArgumentParser(description='cut a WalmartAccountGen release')
    parser.add_argument('version', help='new version, e.g. "0.1.21" (without leading v)')
    parser.add_argument('--notes', default='', help='release notes body')
    parser.add_argument('--skip-deploy', action='store_true',
                        help='bump + build but do not upload to update server')
    parser.add_argument('--dry-run', action='store_true',
                        help='build only — revert the version bump and exit')
    args = parser.parse_args()

    if not re.fullmatch(r'\d+(\.\d+)*([-.][\w.]+)?', args.version):
        sys.exit(f'version {args.version!r} doesnt look like a semver string')

    print(f'[release] target version: {args.version}  (dry-run={args.dry_run})')

    old_version = bump_version(args.version)

    try:
        build_exe()
    except BaseException:
        revert_version_bump(old_version)
        raise

    if args.dry_run:
        print(f'[release] DRY RUN complete. exe at {DIST_EXE}')
        revert_version_bump(old_version)
        return

    if args.skip_deploy:
        print(f'[release] skipping deploy — exe ready at {DIST_EXE}')
    else:
        try:
            deploy(args.version, args.notes)
        except BaseException:
            revert_version_bump(old_version)
            raise

    print()
    print(f'[release] DONE')
    print(f'[release]   exe:  {DIST_EXE}')
    print(f'[release]   live: https://updates.godlycode.store/walmart/version.json')


if __name__ == '__main__':
    main()
