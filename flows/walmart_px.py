"""PerimeterX init.js execution via jsdom subprocess.

We don't reverse PX's obfuscation — we run their canonical init.js bundle
inside a Node + jsdom sandbox and intercept the URL it constructs. The
result is a single GET telemetry URL (img.src) we can fire from wreq.

This sidesteps the 1-2 weeks of CFF deflattening it would take to port
PX's payload-encoding logic to Python, at the cost of one Node subprocess
per signup attempt (~1-2 seconds wall time).

Architecture:

    flows/walmart_px.py    --subprocess->  notes/px/runtime/px_runner.js
                                                  |
                                                  | runs init.js in jsdom
                                                  | intercepts XHR/img/fetch
                                                  v
                                           {beacon_url: "...", ...}
                                                  |
    flows/walmart.py  <-- parsed JSON  -----------+
       |
       +--> wreq fires beacon_url with proper headers + cookies

If PX redeploys init.js, the runner still works as long as PX's high-level
output shape (img.src / XHR.send) is unchanged. Property-name lookup
shifts within PX bundles do not affect us.
"""
from __future__ import annotations

import asyncio
import json
import os
from dataclasses import dataclass, field
from pathlib import Path

from utils.custom_log_format import logger
from utils.root import get_project_root

LOG = logger(name='WALMART_PX')

# Default PX tenant info -- both for identity.walmart.com.
WALMART_PX_APP_ID_IDENTITY = 'PXu6b0qd2S'
WALMART_PX_APP_ID_ADVERTISING = 'PXZiTus4E5'

# Walmart's first-party CNAME for PerimeterX. Setting `_pxRootUrl` to this in
# the jsdom env causes init.js's URL builder (`BG()` in the bundle) to send
# telemetry here instead of the standard `collector-{appId}.px-cloud.net`.
WALMART_PX_FIRST_PARTY_HOST = 'https://drfdisvc.walmart.com'


def _runner_path() -> Path:
    return Path(get_project_root()) / 'notes' / 'px' / 'runtime' / 'px_runner.js'


def _init_js_path(tenant: str = 'identity') -> Path:
    name = 'init_identity.js' if tenant == 'identity' else 'init_advertising.js'
    return Path(get_project_root()) / 'notes' / 'px' / name


@dataclass
class PXBeacon:
    """Output of one jsdom run."""
    beacon_url: str | None
    img_src: list = field(default_factory=list)
    xhr: list = field(default_factory=list)
    script_src: list = field(default_factory=list)
    iframe_src: list = field(default_factory=list)
    fetch_calls: list = field(default_factory=list)
    sendbeacon_calls: list = field(default_factory=list)


async def generate_px_beacon(
    *,
    user_agent: str,
    app_id: str = WALMART_PX_APP_ID_IDENTITY,
    root_url: str = WALMART_PX_FIRST_PARTY_HOST,
    page_url: str = 'https://identity.walmart.com/account/login',
    referrer: str = 'https://advertising.walmart.com/',
    tenant: str = 'identity',
    timeout_s: float = 10.0,
) -> PXBeacon:
    """Spawn the jsdom runner, return whatever URLs init.js constructed."""
    runner = _runner_path()
    init_js = _init_js_path(tenant)
    if not runner.exists():
        raise FileNotFoundError(f'px_runner.js not found at {runner}')
    if not init_js.exists():
        raise FileNotFoundError(f'init.js bundle not found at {init_js}')

    env = {
        **os.environ,
        'PX_APP_ID': app_id,
        'PX_ROOT_URL': root_url,
        'PX_USER_AGENT': user_agent,
        'PX_PAGE_URL': page_url,
        'PX_REFERRER': referrer,
        'PX_INIT_JS_PATH': str(init_js),
    }

    LOG.info(
        f'spawning jsdom runner: app_id={app_id} root_url={root_url[:60]}... '
        f'ua={user_agent[:50]}...'
    )
    try:
        proc = await asyncio.wait_for(
            asyncio.create_subprocess_exec(
                'node', str(runner),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=env,
            ),
            timeout=2.0,
        )
        stdout_b, stderr_b = await asyncio.wait_for(
            proc.communicate(), timeout=timeout_s
        )
    except asyncio.TimeoutError:
        LOG.error('jsdom runner timed out')
        return PXBeacon(beacon_url=None)

    if proc.returncode != 0:
        LOG.error(
            f'jsdom runner exit {proc.returncode}: '
            f'stderr={stderr_b.decode("utf-8", errors="replace")[:300]}'
        )
        return PXBeacon(beacon_url=None)

    raw = stdout_b.decode('utf-8', errors='replace')
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as e:
        LOG.error(f'jsdom runner output not JSON: {e}; first 200: {raw[:200]!r}')
        return PXBeacon(beacon_url=None)

    beacon = PXBeacon(
        beacon_url=data.get('beacon_url'),
        img_src=data.get('img_src', []),
        xhr=data.get('xhr', []),
        script_src=data.get('script_src', []),
        iframe_src=data.get('iframe_src', []),
        fetch_calls=data.get('fetch', []),
        sendbeacon_calls=data.get('beacon', []),
    )
    LOG.info(
        f'jsdom runner OK: beacon_url={"present" if beacon.beacon_url else "MISSING"}, '
        f'img={len(beacon.img_src)} xhr={len(beacon.xhr)} '
        f'scripts={len(beacon.script_src)}'
    )
    return beacon
