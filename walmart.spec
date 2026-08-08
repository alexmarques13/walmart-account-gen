# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller build spec for WalmartAccountGen -- ONEFILE mode.

Build:
    .venv\\Scripts\\pyinstaller.exe walmart.spec --clean --noconfirm

Output:
    dist/WalmartAccountGen.exe   ← ship this one file

The .exe self-extracts to %TEMP%\\_MEI<random> on launch. user_data/ is
seeded from bundled templates next to the .exe on first run.
"""
from pathlib import Path

from PyInstaller.utils.hooks import collect_all, collect_submodules

# Spec-file directory = repo root. Use absolute paths so CWD at build time doesn't matter.
_HERE = Path(SPECPATH)

# Optional .ico in the repo root — used as the .exe icon when present.
ICON_PATH = str(_HERE / 'wm.ico') if (_HERE / 'wm.ico').exists() else None

# Collect everything (pure-Python + .pyd/.dll + data) for libs that PyInstaller's
# static analysis tends to miss bits of.
def _collect(name):
    datas, binaries, hiddenimports = collect_all(name)
    return datas, binaries, hiddenimports

faker_d, faker_b, faker_h = _collect('faker')
hyper_d, hyper_b, hyper_h = _collect('hyper_sdk')
parallax_d, parallax_b, parallax_h = _collect('parallaxapis_sdk_py')
wreq_d, wreq_b, wreq_h = _collect('wreq')
imap_d, imap_b, imap_h = _collect('imap_tools')
dotenv_d, dotenv_b, dotenv_h = _collect('dotenv')
uvicorn_d, uvicorn_b, uvicorn_h = _collect('uvicorn')
fastapi_d, fastapi_b, fastapi_h = _collect('fastapi')
starlette_d, starlette_b, starlette_h = _collect('starlette')
numpy_d, numpy_b, numpy_h = _collect('numpy')
cursory_d, cursory_b, cursory_h = _collect('cursory')

# uvicorn loads protocol/loop implementations via dynamic dispatch (`auto`),
# so the static analysis can miss them.
uvicorn_extras = (
    collect_submodules('uvicorn.lifespan')
    + collect_submodules('uvicorn.loops')
    + collect_submodules('uvicorn.protocols')
    + collect_submodules('uvicorn.logging')
)
websockets_extras = collect_submodules('websockets')

a = Analysis(
    ['app.py'],
    pathex=['.'],
    binaries=(
        faker_b + hyper_b + parallax_b + wreq_b + imap_b + dotenv_b
        + uvicorn_b + fastapi_b + starlette_b + numpy_b + cursory_b
    ),
    datas=(
        [
            ('static', 'static'),
            ('helpers', 'helpers'),  # apply_update.cmd for the auto-updater
            ('flows/stealth.js', 'flows'),
            ('tools/walmart_dumper_extension', 'tools/walmart_dumper_extension'),
            # Seeded next to the .exe on first run if missing.
            ('templates/user_data', 'templates/user_data'),
            ('templates/README.txt', 'templates'),
            # Projection module the in-process sync_fingerprints loop reaches
            # for via a sys.path prepend (see tools/sync_fingerprints.py).
            ('tools/fingerprint_collector/app', 'tools/fingerprint_collector/app'),
        ]
        + faker_d + hyper_d + parallax_d + wreq_d + imap_d + dotenv_d
        + uvicorn_d + fastapi_d + starlette_d + numpy_d + cursory_d
    ),
    hiddenimports=(
        ['utils.tools', 'utils.mail', 'utils.root', 'utils.structs',
         'utils.custom_log_format',
         'flows.walmart', 'flows.walmart_models',
         'flows.walmart_solvers', 'flows.walmart_runner',
         'flows.updater',
         'tools', 'tools.sync_fingerprints']
        + faker_h + hyper_h + parallax_h + wreq_h + imap_h + dotenv_h
        + uvicorn_h + fastapi_h + starlette_h + numpy_h + cursory_h
        + uvicorn_extras + websockets_extras
    ),
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=['tkinter', 'pytest', 'pandas', 'matplotlib', 'jupyter'],
    noarchive=False,
)

pyz = PYZ(a.pure)

# ONEFILE: pass binaries/zipfiles/datas straight into EXE and drop COLLECT.
exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name='WalmartAccountGen',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,            # UPX often breaks signed/heuristic AV detection
    console=True,         # Keep console visible for first-run debugging
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=ICON_PATH,
    runtime_tmpdir=None,  # use default %TEMP%\_MEIxxxxxx
)
