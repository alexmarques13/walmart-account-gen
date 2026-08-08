"""Real solvers for PerimeterX (Parallax APIs) and Akamai Bot Manager (Hyper Solutions).

Both solvers MUTATE the wreq Jar in place — callers pass the Jar via the Context
dataclass. After the solver returns, the Jar contains valid `_px3`/`_pxvid` (PX) or
a valid `_abck` (Akamai), which wreq automatically attaches to subsequent requests.

SAFETY — money-burning loops are forbidden:
    - All sensor loops are bounded `for ... in range(MAX_*)`. There are zero `while`
      loops in this module.
    - Per `signup_until_otp` invocation the upper bound on PAID API calls is:
          1 Parallax PX call  +  MAX_AKAMAI_SENSOR_ATTEMPTS Hyper sensor calls
      = 1 + 3 = 4 paid calls.
    - `tries=1` is set on every helper `send_request` call so wreq itself doesn't retry.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Awaitable, Callable
from urllib.parse import urljoin, urlparse

from wreq import Client, Cookie, Jar
from wreq.cookie import SameSite

from utils.custom_log_format import logger
from utils.tools import send_request

LOG = logger(name='WALMART_SOLVERS')


# --- Env helpers --------------------------------------------------------------------
# All env reads happen at SOLVER-INVOCATION time (not import time) so the user can
# fill in API keys via the UI's config.txt editor and have them picked up on the next
# Start click. Module-level caching of these would freeze them at the (often empty)
# state present at .exe boot.

def _env(name: str, default: str = '') -> str:
    return (os.getenv(name) or default).strip() or default


def _parallax_api_key() -> str:
    return _env('PARALLAX_API_KEY')


def _parallax_host() -> str:
    return _env('PARALLAX_PX_HOST', 'api.parallaxsystems.io')


def _parallax_site() -> str:
    return _env('PARALLAX_PX_SITE', 'walmart')


def _parallax_region() -> str:
    return _env('PARALLAX_PX_REGION', 'com')


def _parallax_proxy_region() -> str:
    return _env('PARALLAX_PX_PROXY_REGION', 'us')


def _hyper_api_key() -> str:
    return _env('HYPER_API_KEY')


def _parallax_http_proxy() -> str | None:
    """Optional HTTP proxy for the SDK's own calls to api.parallaxsystems.io.

    NOT the same as TaskGeneratePXCookies.proxy — that one is the exit proxy
    Parallax uses when hitting Walmart on our behalf, and it must be publicly
    routable. This proxy is for OUR client-to-Parallax traffic, so 127.0.0.1
    is fine here. Useful for routing through powhttp / Charles / mitmproxy
    while debugging."""
    p = _env('PARALLAX_HTTP_PROXY')
    return p or None


def _pow_pro_key() -> str | None:
    """Cuda POW solver key for the hold-captcha endpoint. Required when the
    proxy IP is POW-flagged; otherwise Parallax raises 'flaggedPOW: True'.

    Fallback chain: PARALLAX_POW_PRO → PARALLAX_API_KEY. Parallax appears to
    use the same auth token for both the standard PX endpoints and the Cuda
    POW endpoint, so the main API key works as the POW key by default. If
    they're actually different in your setup, set PARALLAX_POW_PRO explicitly
    to override."""
    key = _env('PARALLAX_POW_PRO') or _env('PARALLAX_API_KEY')
    return key or None


# --- Hyper / Akamai configuration ---------------------------------------------------
WALMART_AKAMAI_VERSION = "3"
MAX_AKAMAI_SENSOR_ATTEMPTS = 3       # HARD CAP — bounded for-loop, no `while`

# --- PerimeterX retry configuration -------------------------------------------------
# Each retry costs 1 generate_cookies + 1 generate_hold_captcha = 2 paid calls.
# So the per-signup PX cost cap is MAX_PX_ATTEMPTS * 2.
MAX_PX_ATTEMPTS = 2                  # HARD CAP — bounded for-loop, no `while`


# --- Context dataclasses ------------------------------------------------------------

@dataclass
class PXContext:
    proxy: str | None
    user_agent: str
    jar: Jar
    page_url: str
    # OUTPUT field — populated by solve_perimeterx with the UA Parallax actually
    # used to generate the cookie. The PX cookie's risk score is bound to that UA,
    # so the caller must echo it on subsequent requests (and derive matching
    # sec-ch-ua hints) or PX will reject the cookie. Empty if solver never ran or
    # placeholder was used.
    chosen_user_agent: str = ""


@dataclass
class AkamaiContext:
    proxy: str | None
    user_agent: str
    client: Client
    jar: Jar
    page_url: str
    page_html: str
    client_ip: str
    accept_language: str = "en-US"


# Solver type aliases — solvers mutate the Jar; return value is unused.
PXSolverFn = Callable[[PXContext], Awaitable[None]]
AkamaiSolverFn = Callable[[AkamaiContext], Awaitable[None]]


# --- Cookie helpers -----------------------------------------------------------------

def _set_cookie(jar: Jar, name: str, value: str, domain: str, url: str) -> None:
    cookie = Cookie(
        name=name, value=value, domain=domain, path="/",
        secure=True, http_only=False, same_site=SameSite.Lax,
    )
    jar.add(cookie, url)


def _get_cookie_value(jar: Jar, name: str, url: str) -> str | None:
    cookie = jar.get(name, url)
    if cookie is None:
        return None
    return cookie.value


def _origin_of(url: str) -> str:
    p = urlparse(url)
    return f"{p.scheme}://{p.netloc}"


def _strip_prefix(s: str, prefix: str) -> str:
    return s[len(prefix):] if s.startswith(prefix) else s


# --- Placeholder solvers (kept for explicit-disable / unit-test paths) --------------

async def solve_perimeterx_placeholder(ctx: PXContext) -> None:
    raise NotImplementedError(
        "PX solver disabled (placeholder). Use solve_perimeterx for real solving."
    )


async def solve_akamai_placeholder(ctx: AkamaiContext) -> None:
    raise NotImplementedError(
        "Akamai solver disabled (placeholder). Use solve_akamai_web for real solving."
    )


# --- Real solvers -------------------------------------------------------------------

async def solve_perimeterx(ctx: PXContext) -> None:
    """Generate a valid PerimeterX cookie set via Parallax APIs and inject into the Jar.

    Per attempt: generate_cookies (1 paid call) → generate_hold_captcha solving the
    press-and-hold (1 paid call) = 2 paid calls. If the post-hold cookie is still
    flagged, retry from scratch up to MAX_PX_ATTEMPTS times. Worst-case
    per-signup PX cost = MAX_PX_ATTEMPTS * 2 paid calls."""
    api_key = _parallax_api_key()
    if not api_key:
        raise RuntimeError(
            "PARALLAX_API_KEY env var not set — add to user_data/config.txt"
        )
    site = _parallax_site()
    region = _parallax_region()
    proxy_region = _parallax_proxy_region()
    host = _parallax_host()
    proxy = ctx.proxy or ""

    # Lazy import so unrelated test paths don't pull the SDK.
    from parallaxapis_sdk_py.perimeterx import AsyncPerimeterxSDK
    from parallaxapis_sdk_py.sdk import SDKConfig
    from parallaxapis_sdk_py.tasks import (
        TaskGenerateHoldCaptcha,
        TaskGeneratePXCookies,
    )

    cfg_kwargs = {'api_key': api_key, 'host': host, 'insecure': True}
    sdk_proxy = _parallax_http_proxy()
    if sdk_proxy:
        cfg_kwargs['proxy'] = sdk_proxy
        LOG.info(f'PX: routing SDK traffic via {sdk_proxy}')
    cfg = SDKConfig(**cfg_kwargs)
    pow_pro = _pow_pro_key()
    last_solution = None

    def _install(sol, fallback_cts: str | None = None,
                 fallback_ua: str | None = None) -> None:
        # Defensive prefix-strip: Parallax returns `cookie` / `vid` / `cts` as
        # full `name=value` strings ("_px3=abc..."), not bare values. Without
        # stripping, the wire header becomes `_px3=_px3=abc...` — malformed
        # double-prefix, PerimeterX rejects with 412 "redirectUrl:/blocked".
        # The hold-captcha solution's `cts` is sometimes empty when generate
        # already returned one, so accept a fallback from the cookies-step.
        # Same for UserAgent — must come from one of the two solutions.
        px3 = _strip_prefix(sol.cookie or "", "_px3=")
        pxvid = _strip_prefix(sol.vid or "", "_pxvid=")
        cts_raw = sol.cts or fallback_cts or ""
        pxcts = _strip_prefix(cts_raw, "pxcts=")
        ua = (getattr(sol, 'UserAgent', '') or fallback_ua or '').strip()
        if px3:
            _set_cookie(ctx.jar, "_px3", px3, ".walmart.com", ctx.page_url)
        if pxvid:
            _set_cookie(ctx.jar, "_pxvid", pxvid, ".walmart.com", ctx.page_url)
        if pxcts:
            _set_cookie(ctx.jar, "pxcts", pxcts, ".walmart.com", ctx.page_url)
        # Output: caller reads ctx.chosen_user_agent on the SignUp POST so the
        # outgoing UA matches what the cookie was issued against.
        if ua:
            ctx.chosen_user_agent = ua

    async with AsyncPerimeterxSDK(cfg=cfg) as sdk:
        for attempt in range(1, MAX_PX_ATTEMPTS + 1):
            LOG.info(
                f"PX attempt {attempt}/{MAX_PX_ATTEMPTS}: generate_cookies "
                f"(site={site} region={region} proxyregion={proxy_region})"
            )
            cookies_sol = await sdk.generate_cookies(TaskGeneratePXCookies(
                site=site,
                region=region,
                proxyregion=proxy_region,
                proxy=proxy,
            ))
            LOG.info(
                f"PX attempt {attempt}: cookies len={len(cookies_sol.cookie or '')} "
                f"vid={(cookies_sol.vid or '')[:12]}... "
                f"isFlagged={getattr(cookies_sol, 'isFlagged', None)} isMaybeFlagged={getattr(cookies_sol, 'isMaybeFlagged', None)}"
            )

            LOG.info(
                f"PX attempt {attempt}: generate_hold_captcha "
                f"(POW_PRO={'set' if pow_pro else 'unset'})"
            )
            try:
                hold_sol = await sdk.generate_hold_captcha(TaskGenerateHoldCaptcha(
                    site=site,
                    region=region,
                    proxyregion=proxy_region,
                    proxy=proxy,
                    data=cookies_sol.data,
                    POW_PRO=pow_pro,
                ))
            except Exception as e:
                msg = str(e)
                if 'flaggedPOW' in msg and 'true' in msg.lower():
                    pow_state = (
                        'unset' if not pow_pro
                        else f'set (len={len(pow_pro)}, but Parallax did not '
                             f'accept it as a Cuda POW key — needs a separate one)'
                    )
                    LOG.warning(
                        f"PX attempt {attempt}: hold-captcha rejected — proxy IP is "
                        f"POW-flagged. PARALLAX_POW_PRO is {pow_state}. To pass: "
                        f"EITHER set PARALLAX_POW_PRO to a real Cuda POW solver key "
                        f"(ask Parallax support — their PX API key is not the same "
                        f"thing), OR use a cleaner US residential rotating "
                        f"PROXY in config.txt. Falling back to the pre-hold-captcha cookie "
                        f"(may pass, may not)."
                    )
                    last_solution = cookies_sol
                    if not getattr(cookies_sol, 'isFlagged', None):
                        _install(
                            cookies_sol,
                            fallback_cts=getattr(cookies_sol, 'cts', None),
                            fallback_ua=getattr(cookies_sol, 'UserAgent', ''),
                        )
                        return
                    LOG.warning(
                        f"PX attempt {attempt}: pre-hold cookie also flagged — retrying"
                    )
                    continue
                # Other Parallax error (auth, network, etc.) — bubble up
                raise

            LOG.info(
                f"PX attempt {attempt}: hold-captcha len={len(hold_sol.cookie or '')} "
                f"isFlagged={hold_sol.isFlagged} isMaybeFlagged={hold_sol.isMaybeFlagged}"
            )
            last_solution = hold_sol

            if not hold_sol.isFlagged:
                _install(
                    hold_sol,
                    fallback_cts=getattr(cookies_sol, 'cts', None),
                    fallback_ua=getattr(cookies_sol, 'UserAgent', ''),
                )
                LOG.info(
                    f"PX: solved on attempt {attempt} "
                    f"(UA={(ctx.chosen_user_agent or '')[:60]}...)"
                )
                return

            LOG.warning(
                f"PX attempt {attempt}: hold-captcha returned flagged — retrying"
            )

    # Out of attempts — install whatever we last got and let Walmart decide. Better
    # than failing outright since some of the time the flagged token still passes.
    if last_solution is not None:
        _install(
            last_solution,
            fallback_cts=getattr(last_solution, 'cts', None),
            fallback_ua=getattr(last_solution, 'UserAgent', ''),
        )
    LOG.error(
        f"PX: exhausted {MAX_PX_ATTEMPTS} attempts — installed best-effort cookie "
        f"(signup will likely 412)"
    )


async def solve_akamai_web(ctx: AkamaiContext) -> None:
    """Solve Akamai Bot Manager via Hyper SDK sensor flow.

    Makes UP TO `MAX_AKAMAI_SENSOR_ATTEMPTS` paid Hyper API calls + corresponding
    sensor POSTs. The loop is a bounded `for`. No `while`.
    """
    api_key = _hyper_api_key()
    if not api_key:
        raise RuntimeError(
            "HYPER_API_KEY env var not set — add to user_data/config.txt"
        )

    # Lazy imports.
    from hyper_sdk import (
        SensorInput,
        SessionAsync,
        is_cookie_valid,
        parse_akamai_script_path,
    )

    # Step 1: extract Akamai sensor script URL from the warm-up page HTML.
    script_path = parse_akamai_script_path(ctx.page_html)
    if not script_path:
        raise RuntimeError(
            "Akamai: could not parse script path from page HTML — "
            "Walmart's deployment may not be Akamai-Web compatible"
        )
    script_url = urljoin(ctx.page_url, script_path)
    LOG.info(f"Akamai: script URL = {script_url}")

    # Step 2: GET the script content (one HTTP call).
    script_resp = await send_request(
        ctx.client,
        headers={
            "user-agent": ctx.user_agent,
            "accept": "*/*",
            "accept-language": ctx.accept_language,
            "referer": ctx.page_url,
        },
        url=script_url,
        method='GET',
        return_resp=True,
        log=LOG,
        good_statuses=[200],
        tries=1,
    )
    if script_resp is None:
        raise RuntimeError(f"Akamai: failed to fetch sensor script at {script_url}")
    script_content = await script_resp.text()
    LOG.info(f"Akamai: script fetched, len={len(script_content)}")

    # Step 3: bounded sensor loop. Hard-capped iterations.
    sensor_session = SessionAsync(api_key=api_key)
    sensor_context = ""
    abck = _get_cookie_value(ctx.jar, "_abck", ctx.page_url) or ""
    bmsz = _get_cookie_value(ctx.jar, "bm_sz", ctx.page_url) or ""

    try:
        for attempt in range(1, MAX_AKAMAI_SENSOR_ATTEMPTS + 1):
            LOG.info(
                f"Akamai: sensor attempt {attempt}/{MAX_AKAMAI_SENSOR_ATTEMPTS} "
                f"(abck={'set' if abck else 'empty'} bmsz={'set' if bmsz else 'empty'})"
            )
            sensor_data, sensor_context = await sensor_session.generate_sensor_data(
                SensorInput(
                    abck=abck,
                    bmsz=bmsz,
                    version=WALMART_AKAMAI_VERSION,
                    page_url=ctx.page_url,
                    user_agent=ctx.user_agent,
                    ip=ctx.client_ip,
                    accept_language=ctx.accept_language,
                    context=sensor_context,
                    script=script_content,
                    script_url=script_url,
                )
            )
            sensor_resp = await send_request(
                ctx.client,
                headers={
                    "user-agent": ctx.user_agent,
                    "accept": "*/*",
                    "content-type": "application/json",
                    "origin": _origin_of(ctx.page_url),
                    "referer": ctx.page_url,
                    "accept-language": ctx.accept_language,
                },
                url=script_url,
                method='POST',
                json_body={"sensor_data": sensor_data},
                return_resp=True,
                log=LOG,
                good_statuses=[200, 201],
                tries=1,
            )
            if sensor_resp is None:
                LOG.warning(
                    f"Akamai: sensor POST returned None on attempt {attempt} — bailing"
                )
                return

            new_abck = _get_cookie_value(ctx.jar, "_abck", ctx.page_url) or abck
            new_bmsz = _get_cookie_value(ctx.jar, "bm_sz", ctx.page_url) or bmsz
            if new_abck != abck:
                LOG.info(f"Akamai: _abck refreshed (len={len(new_abck)})")
            abck = new_abck
            bmsz = new_bmsz

            if is_cookie_valid(abck, attempt):
                LOG.info(f"Akamai: _abck valid after attempt {attempt}")
                return

        LOG.warning(
            f"Akamai: _abck still not valid after {MAX_AKAMAI_SENSOR_ATTEMPTS} attempts "
            f"— proceeding anyway (signup may 456)"
        )
    finally:
        await sensor_session.close()
