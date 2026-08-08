"""Lean Parallax PX cookie warmer.

Calls only Parallax's /gen endpoint to obtain a fresh _px3 cookie and the
matching UA. That's it — no bundle interception, no collector blocking, no
challenge solving.

Why only /gen and not the rest of Parallax's SDK flow:

  The SDK's bundle-intercept loop hard-navigates the page to a data: URL
  during each solve, then back to currentUrl after replacing _px3. That
  navigation tears down PX's JS context mid-challenge. When the page
  reloads with the fresh cookie, PX's JS bootstraps from scratch, sees no
  client-side telemetry (the SDK also CDP-blocks PX's collector POSTs),
  and immediately issues a *new* bundle to validate. SDK intercepts it,
  solves, navigates, PX challenges again. Cascade.

  After 2–3 cycles, PX's server-side flags the vid as suspicious (rapid
  cookie rotations + zero telemetry = bot pattern). Parallax's
  /holdcaptcha API then returns {error:true, cookie:"NaN", data:""}.

  Skipping the bundle intercept entirely avoids the loop. The /gen cookie
  alone gets you past PX's first-load gate; if PX shows a runtime
  press-and-hold, fall back to the in-browser solver in
  flows/walmart_browser.py.
"""

import datetime
import json
from dataclasses import dataclass
from logging import Logger

from utils.custom_log_format import logger
from utils.tools import rnet_client

LOG = logger(name='PARALLAX')

PARALLAX_API_HOST = "https://api.parallaxsystems.io"


@dataclass
class ParallaxInit:
    cookie_name: str
    cookie_value: str
    user_agent: str
    vid: str
    data: str
    raw: dict


async def warm_px(
    api_key: str,
    proxy_http_url: str,
    *,
    site: str = "walmart",
    region: str = "com",
    proxy_region: str = "us",
    timeout: int = 30,
    log: Logger | None = None,
) -> ParallaxInit:
    """POST Parallax /gen and return parsed cookie + UA.

    proxy_http_url: 'http://user:pass@host:port' — passed to Parallax in
        the JSON body so they issue cookies under that IP. The HTTP call
        to Parallax itself does NOT go through this proxy (Parallax is a
        direct service-to-service API).
    """
    _log = log or LOG
    client = rnet_client(proxy=None)
    body = {
        "auth": api_key,
        "site": site,
        "region": region,
        "proxyregion": proxy_region,
        "proxy": proxy_http_url,
    }
    _log.info(f'/gen site={site} region={region} proxy_region={proxy_region}')
    resp = await client.post(
        f"{PARALLAX_API_HOST}/gen",
        json=body,
        headers={"content-type": "application/json"},
        timeout=datetime.timedelta(seconds=timeout),
        default_headers=False,
    )
    status = resp.status.as_int()
    text = await resp.text()
    if status != 200:
        raise RuntimeError(f"Parallax /gen HTTP {status}: {text[:400]}")
    data = json.loads(text)
    if data.get("error"):
        raise RuntimeError(f"Parallax /gen returned error: {data}")
    cookie_str = data.get("cookie") or ""
    if cookie_str.startswith("HoldCaptcha"):
        # Proxy needs solving before _px3 can be issued. We don't solve
        # here (that's the SDK behavior that causes the cascade). Surface
        # so the caller can rotate the proxy session.
        raise RuntimeError(f"Parallax /gen returned HoldCaptcha — proxy dirty: {data}")
    name, _, value = cookie_str.partition("=")
    if not name or not value:
        raise RuntimeError(f"Parallax /gen returned malformed cookie {cookie_str!r}")
    _log.info(f'/gen ok vid={data.get("vid")} ua={data.get("UserAgent","")[:60]}…')
    return ParallaxInit(
        cookie_name=name,
        cookie_value=value,
        user_agent=data["UserAgent"],
        vid=data.get("vid", ""),
        data=data.get("data", ""),
        raw=data,
    )
