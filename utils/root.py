"""Path resolution + first-run seeding for the onefile .exe."""
from __future__ import annotations

import shutil
import sys
from pathlib import Path


def get_project_root() -> str:
    """Directory holding the script in dev, or the .exe at runtime.

    With PyInstaller onefile, sys.executable is the .exe path itself, and its
    parent is the install dir where user_data/ lives. Bundled assets like
    static/, templates/, helpers/ are extracted to sys._MEIPASS — use
    get_bundle_root() for those.
    """
    if getattr(sys, 'frozen', False):
        path = Path(sys.executable).parent
    else:
        path = Path(__file__).parent.parent
    return str(path.resolve())


def get_bundle_root() -> Path:
    """Where bundled read-only assets live.

    In a PyInstaller onefile .exe this is sys._MEIPASS (a temp dir scrubbed
    on exit). In dev it's the repo root.
    """
    if getattr(sys, 'frozen', False) and hasattr(sys, '_MEIPASS'):
        return Path(sys._MEIPASS)  # type: ignore[attr-defined]
    return Path(__file__).parent.parent


def seed_user_data_if_missing() -> Path:
    """Copy templates/user_data/ -> <exe-dir>/user_data/ on first run.

    Returns the user_data path either way. Idempotent: if user_data/ already
    exists, does nothing — even if some files are missing inside it (we don't
    want to clobber a user's edits).
    """
    target = Path(get_project_root()) / 'user_data'
    if target.exists():
        return target
    source = get_bundle_root() / 'templates' / 'user_data'
    if not source.exists():
        # Dev mode without templates, or bundle missing the seed. Just create
        # an empty dir — config-aware code paths handle missing files gracefully.
        target.mkdir(parents=True, exist_ok=True)
        return target
    shutil.copytree(source, target)
    return target


if __name__ == "__main__":
    print(get_project_root())
