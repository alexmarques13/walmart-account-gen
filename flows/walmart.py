"""Walmart account signup flow — runs up to email-OTP issuance.

Stops before the OTP-submission step (the verifyToken call). That step
requires PX/Akamai bot-verification tokens, which are stubbed placeholders.
"""
from __future__ import annotations

import asyncio
import csv
import hashlib
import json
import re
import secrets
import string
import time
from pathlib import Path
from urllib.parse import parse_qs, quote, urlparse

from wreq import Client, OrigHeaderMap, Version

from flows.walmart_models import (
    GET_LOGIN_OPTIONS_QUERY,
    GET_SIGNUP_MODULE_QUERY,
    SHIPPING_COUNTRY_LIST_QUERY,
    SHIPPING_COUNTRY_LIST_V2_QUERY,
    SIGNUP_MUTATION_QUERY,
    SignUpResult,
    WALMART_AD_CENTER_URL,
    WALMART_AD_CLIENT_ID,
    WALMART_AD_PLUGIN_AUTH_URL,
    WALMART_GRAPHQL_URL,
    WALMART_MOBILE_UA,
    WALMART_PLATFORM_VERSION,
    WALMART_TENANT_ID,
    WalmartSSOContext,
    random_accept_language,
    random_dpr,
    random_mobile_ua,
)
from flows.walmart_snr import build_snr_body
from flows.walmart_px import generate_px_beacon
from flows.walmart_browser import WarmSession, install_warm_cookies
from flows.walmart_solvers import (
    AkamaiContext,
    AkamaiSolverFn,
    PXContext,
    PXSolverFn,
    solve_akamai_placeholder,
    solve_akamai_web,
    solve_perimeterx,
)
from utils.custom_log_format import logger
from utils.root import get_project_root
from utils.structs import TaskInfo
from utils.tools import WRITE_SEM, send_request

LOG = logger(name='WALMART')

# Walmart sometimes 412-blocks the SignUp POST with `redirectUrl":"/blocked` even
# when the Parallax token came back unflagged — typically when the proxy IP itself
# is on a PX risk list. Re-solving PX with a fresh `_px3`/`pxvid`/`pxcts` triple
# sometimes clears it. Hard cap on retries — bounded for-loop, no `while`.
# Each retry costs MAX_PX_ATTEMPTS * 2 paid Parallax calls (worst case), so:
#     worst-case PX cost per signup = MAX_SIGNUP_PX_RETRIES * MAX_PX_ATTEMPTS * 2
#                                   = 5 * 2 * 2 = 20 paid calls.
# Typical case (Parallax returns unflagged on attempt 1): 5 * 2 = 10 paid calls.
MAX_SIGNUP_PX_RETRIES = 5
PX_BLOCK_MARKERS = ('"redirectUrl":"/blocked', 'g=b')

PENDING_OTP_CSV = Path(get_project_root()) / 'user_data' / 'walmart_pending_otp.csv'
PENDING_OTP_CSV_HEADER = [
    'email', 'password', 'first_name', 'last_name',
    'receipt_id', 'otp_operation', 'otp_channel',
    'sso_state', 'sso_verifier', 'sso_challenge',
    'proxy', 'created_ts',
]

# Order matters: matches the qemu Android-emulator Chrome 109 capture that
# powhttp showed passing Walmart's risk check (powhttp entry
# 01KQX0RQWEMAYNC170QRCPX21X). wreq sends headers in this order via
# OrigHeaderMap on the per-request orig_headers kwarg.
#
# Differences vs the previous Chrome-147-aligned order:
#   - drops `priority` (Chrome ≥117 emits it; Chrome 109 doesn't)
#   - reorders to put sec-ch-ua / x-o-correlation-id / accept-language up
#     front, which is what real Chrome 109 mobile sent on the working capture.
WALMART_ORIG_HEADERS = [
    "content-length",
    "sec-ch-ua",
    "x-o-correlation-id",
    "accept-language",
    "device_profile_ref_id",
    "x-latency-trace",
    "wm_mp",
    "x-o-platform-version",
    "x-o-gql-query",
    "dpr",
    "downlink",
    "wm_page_url",
    "x-apollo-operation-name",
    "x-o-bu",
    "sec-ch-ua-platform",
    "traceparent",
    "x-o-mart",
    "sec-ch-ua-mobile",
    "user-agent",
    "x-o-platform",
    "x-o-segment",
    "content-type",
    "accept",
    "tenant-id",
    "x-enable-server-timing",
    "x-o-ccm",
    "baggage",
    "wm_qos.correlation_id",
    "origin",
    "sec-fetch-site",
    "sec-fetch-mode",
    "sec-fetch-dest",
    "referer",
    "accept-encoding",
    "cookie",
]

# CCM bootstrap is a same-origin XHR `GET` from the /account/login page —
# matches the qemu Chrome 109 capture (powhttp entry 01KQX0Q9BPX8CFBCQGZJANRYZW).
# Same header order as a GraphQL POST minus the Apollo-specific bits
# (x-apollo-operation-name, x-o-gql-query, x-o-ccm) and `origin` (Chrome
# omits origin on same-origin GET XHRs by default).
WALMART_CCM_ORIG_HEADERS = [
    "sec-ch-ua",
    "x-o-correlation-id",
    "accept-language",
    "device_profile_ref_id",
    "x-latency-trace",
    "wm_mp",
    "x-o-platform-version",
    "dpr",
    "downlink",
    "x-o-bu",
    "sec-ch-ua-platform",
    "traceparent",
    "x-o-mart",
    "sec-ch-ua-mobile",
    "user-agent",
    "x-o-platform",
    "x-o-segment",
    "content-type",
    "accept",
    "tenant-id",
    "x-enable-server-timing",
    "baggage",
    "wm_qos.correlation_id",
    "sec-fetch-site",
    "sec-fetch-mode",
    "sec-fetch-dest",
    "referer",
    "accept-encoding",
    "cookie",
]

# `/si/{tenant}/obs` snr-sensor POST — the JS-driven Walmart fingerprint
# beacon. Reverse-engineered from snr.js (see flows/walmart_snr.py and
# notes/snr/). Body is AES-256-GCM-encrypted JSON; key is hardcoded in the
# bundle. Header set is distinct: text/plain content-type, x-snr-ref points
# at the SPA's current page URL, accept-language uses q-tiers (snr.js fires
# via XMLHttpRequest, which inherits the page accept-language verbatim
# rather than the SPA's bare-en-US fetch() override).
WALMART_SI_OBS_ORIG_HEADERS = [
    "content-length",
    "user-agent",
    "x-snr-ref",
    "content-type",
    "accept",
    "origin",
    "sec-fetch-site",
    "sec-fetch-mode",
    "sec-fetch-dest",
    "accept-encoding",
    "accept-language",
    "cookie",
]

# Synthetic /account/signup logging GET fired by the SPA when its client-side
# router transitions from /login to /signup (powhttp entry 01KQX0QWGFRFRAZCFJQNYH4R01).
# Distinct minimal header set — no x-o-* family, no content-type, accept=*/*,
# accept-language with q-tiers (the SPA uses fetch() default here, not its
# explicit XHR override). The `synthetic-request-for-logging: 1` flag is what
# tells Walmart's edge to 204 it without actually re-rendering the page.
WALMART_SYNTHETIC_NAV_ORIG_HEADERS = [
    "sec-ch-ua",
    "synthetic-request-for-logging",
    "dpr",
    "downlink",
    "sec-ch-ua-mobile",
    "user-agent",
    "sec-ch-ua-platform",
    "accept",
    "sec-fetch-site",
    "sec-fetch-mode",
    "sec-fetch-dest",
    "referer",
    "accept-encoding",
    "accept-language",
    "cookie",
]


def _gen_correlation_id() -> str:
    """36-char URL-safe base64 ID. Matches `wm_qos.correlation_id` shape (e.g. `tuxQuz40yT6mJ_vnoP5QdVsSBd0pSnC8VTc9`)."""
    # token_urlsafe(27) yields 36 base64url chars before any rstrip.
    return secrets.token_urlsafe(27)[:36]


def _gen_traceparent() -> tuple[str, str]:
    """Returns (traceparent, baggage) pair. Traceparent format: 00-<32hex>-<16hex>-00."""
    trace_id = secrets.token_hex(16)
    span_id = secrets.token_hex(8)
    traceparent = f"00-{trace_id}-{span_id}-00"
    baggage = f"requestTs={int(time.time() * 1000)},tpid={traceparent}"
    return traceparent, baggage


def _gen_device_profile_ref_id() -> str:
    """36-char lowercase alphanumeric. Matches drfdisvc-emitted shape (e.g. `dsjeocgaovu8qfrlytm1toyxeljlvi0rg9an`).

    NOTE: a randomly-generated value will be REJECTED by Walmart because TMX's
    session store has no record of it. Use this only when there's no warm
    browser session available — in normal hybrid operation the
    device_profile_ref_id comes from `WarmSession.device_profile_ref_id`,
    which the SPA minted and TMX has now profiled.
    """
    alphabet = string.ascii_lowercase + string.digits
    return ''.join(secrets.choice(alphabet) for _ in range(36))


_PX_SDK_SUFFIX_RE = re.compile(r'\s*PerimeterX\s+(?:Android\s+)?SDK/[\d.]+\s*$')


def _clean_px_chosen_ua(ua: str) -> str:
    """Strip ONLY the trailing ` PerimeterX Android SDK/X.X.X` from Parallax's
    chosen UA. Leave the rest (`Build/…; wv` WebView markers, `Version/4.0`)
    intact — those are present on real Android WebView users (millions of
    them), so INKIRU can't auto-fail on them. The PX cookie was minted
    against the full original UA, so we want to preserve as much as possible
    to keep the cookie's UA-parity check happy.

    Discovery 2026-05-06: aggressive stripping of `; wv`, `Build/…`,
    `Version/4.0` made INKIRU pass but PX 412'd because the `_px3` cookie's
    UA-binding broke. Conservative stripping (only the explicit SDK suffix)
    threads the needle: INKIRU only flags the literal `PerimeterX` string,
    PX accepts a UA byte-prefix-equal to the original up to the suffix.

    Input:
      Mozilla/5.0 (Linux; Android 12; SM-S696Y Build/JP3A.215042; wv) …
        Chrome/147.0.6651.465 Mobile Safari/537.36 PerimeterX Android SDK/3.3.0
    Output:
      Mozilla/5.0 (Linux; Android 12; SM-S696Y Build/JP3A.215042; wv) …
        Chrome/147.0.6651.465 Mobile Safari/537.36
    """
    if not ua:
        return ua
    return _PX_SDK_SUFFIX_RE.sub('', ua).strip()


def _derive_sec_ch_ua_hints(user_agent: str) -> dict[str, str]:
    """Derive sec-ch-ua / sec-ch-ua-mobile / sec-ch-ua-platform from a UA string.

    Sec-CH-UA hints are a (mostly deterministic) function of the UA: Chrome
    version is the major number from `Chrome/X.Y.Z`, mobile is set when the UA
    contains `Mobile`, and platform follows the OS token. Aligning these with
    the UA Parallax used to issue the cookie matters because PX cross-checks UA
    parity — a Chrome 109 mobile cookie sent with Chrome 147 hints gets blocked.

    The brand-list format depends on Chrome's GREASE algorithm, which
    rotates over Chrome versions. We branch on the major version:
      - Chrome ≤ 122: `"Not_A Brand";v="99", "Google Chrome";v="X", "Chromium";v="X"`
      - Chrome ≥ 130: `"Google Chrome";v="X", "Not.A/Brand";v="8", "Chromium";v="X"`
    The 123-129 window is covered by neither (browsers there used several
    transient GREASE strings); we lump them with the new format for safety.
    """
    chrome_ver = "109"
    m = re.search(r'Chrome/(\d+)', user_agent)
    if m:
        chrome_ver = m.group(1)
    is_mobile = "Mobile" in user_agent
    if "Android" in user_agent:
        platform = '"Android"'
    elif "iPhone" in user_agent or "iPad" in user_agent:
        platform = '"iOS"'
    elif "Mac OS X" in user_agent:
        platform = '"macOS"'
    elif "Windows" in user_agent:
        platform = '"Windows"'
    elif "Linux" in user_agent:
        platform = '"Linux"'
    else:
        platform = '"Unknown"'
    if int(chrome_ver) <= 122:
        sec_ch_ua = (
            f'"Not_A Brand";v="99", '
            f'"Google Chrome";v="{chrome_ver}", '
            f'"Chromium";v="{chrome_ver}"'
        )
    else:
        sec_ch_ua = (
            f'"Google Chrome";v="{chrome_ver}", '
            f'"Not.A/Brand";v="8", '
            f'"Chromium";v="{chrome_ver}"'
        )
    return {
        "sec-ch-ua": sec_ch_ua,
        "sec-ch-ua-mobile": "?1" if is_mobile else "?0",
        "sec-ch-ua-platform": platform,
    }


def _build_headers(
    sso: WalmartSSOContext,
    page_url: str | None = None,
    user_agent: str | None = None,
    device_profile_ref_id: str | None = None,
    operation_name: str = "SignUp",
    operation_kind: str = "mutation",
    accept_language: str = "en-US",
    dpr: str = "2.625",
) -> tuple[dict[str, str], OrigHeaderMap]:
    """Build the full ordered headers dict + OrigHeaderMap for a graphql POST.

    `page_url` overrides `sso.page_url()` for `wm_page_url` and `referer` — pass
    `sso.login_page_url()` for `query GetLoginOptions` (the email pre-flight)
    and `sso.page_url()` for `query getSignUpModule` and `mutation SignUp`.

    `user_agent` overrides `WALMART_MOBILE_UA` and re-derives sec-ch-ua hints
    from it. Pass the UA Parallax returned (`PXContext.chosen_user_agent`) so
    the POST UA matches the UA the `_px3` cookie was issued against.

    `device_profile_ref_id` is the 36-char TMX session id. Walmart's risk
    backend cross-references this against TMX's session store. A random
    fallback is used only if not supplied (and will be rejected).

    `operation_name` / `operation_kind` set `x-apollo-operation-name` and
    `x-o-gql-query` (e.g., `query GetLoginOptions`, `query getSignUpModule`,
    `mutation SignUp`). Pre-flight queries and the SignUp mutation share the
    rest of the header set verbatim — same UA, sec-ch-ua, tenant-id, etc.
    """
    correlation_id = _gen_correlation_id()
    traceparent, baggage = _gen_traceparent()
    if page_url is None:
        page_url = sso.page_url()
    effective_ua = user_agent or WALMART_MOBILE_UA
    sec_hints = _derive_sec_ch_ua_hints(effective_ua)
    drfdi_ref = device_profile_ref_id or _gen_device_profile_ref_id()

    headers = {
        "x-o-mart": "B2C",
        "x-o-gql-query": f"{operation_kind} {operation_name}",
        "sec-ch-ua-platform": sec_hints["sec-ch-ua-platform"],
        "x-o-segment": "oaoh",
        "device_profile_ref_id": drfdi_ref,
        "sec-ch-ua": sec_hints["sec-ch-ua"],
        "x-enable-server-timing": "1",
        "sec-ch-ua-mobile": sec_hints["sec-ch-ua-mobile"],
        "baggage": baggage,
        "x-latency-trace": "1",
        "traceparent": traceparent,
        "wm_mp": "true",
        "accept": "application/json",
        "content-type": "application/json",
        "x-apollo-operation-name": operation_name,
        "tenant-id": WALMART_TENANT_ID,
        # downlink/dpr are NetInfo / device-pixel-ratio hints. Chrome 109
        # baseline reported 2.4 / 2.625; "10" is a desktop-class flag.
        "downlink": "2.4",
        "wm_qos.correlation_id": correlation_id,
        "x-o-platform": "rweb",
        "x-o-platform-version": WALMART_PLATFORM_VERSION,
        "accept-language": accept_language,
        "x-o-ccm": "server",
        "x-o-bu": "WALMART-US",
        "dpr": dpr,
        "user-agent": effective_ua,
        "wm_page_url": page_url,
        "x-o-correlation-id": correlation_id,
        "origin": "https://identity.walmart.com",
        "sec-fetch-site": "same-origin",
        "sec-fetch-mode": "cors",
        "sec-fetch-dest": "empty",
        "referer": page_url,
        # Chrome 109 doesn't advertise zstd (added in Chrome 121) and
        # doesn't emit `priority` HTTP/2 hints (added in Chrome 117).
        "accept-encoding": "gzip, deflate, br",
    }
    orig_header_map = OrigHeaderMap(WALMART_ORIG_HEADERS)
    return headers, orig_header_map


async def _get_exit_ip(client: Client) -> str | None:
    """Look up the apparent client IP via api.ipify.org. Single call, 10s budget."""
    resp = await send_request(
        client,
        headers={"accept": "application/json"},
        url="https://api.ipify.org/?format=json",
        method='GET',
        return_resp=True,
        log=LOG,
        good_statuses=[200],
        tries=1,
        timeout=10,
    )
    if resp is None:
        return None
    try:
        data = json.loads(await resp.text())
        return data.get("ip")
    except (json.JSONDecodeError, AttributeError):
        return None


def _build_signup_body(task_info: TaskInfo, sso: WalmartSSOContext) -> dict:
    """Build the GraphQL request body for `mutation SignUp`. Shape matches the captured working request verbatim."""
    return {
        "query": SIGNUP_MUTATION_QUERY,
        "variables": {
            "input": {
                "loginId": task_info.email,
                "loginIdType": "EMAIL",
                "password": task_info.password,
                "firstName": task_info.first_name,
                "lastName": task_info.last_name,
                "rememberMe": True,
                "marketingEmailsAccepted": True,
                "residencyRegion": {
                    "residencyCountryCode": "US",
                    "residencyRegionCode": "US",
                },
                "ssoOptions": {
                    "wasConsentCaptured": True,
                    "callbackUrl": sso.callback_url,
                    "clientId": sso.client_id,
                    "scope": sso.scope,
                    "state": sso.state,
                    "challenge": sso.challenge,
                },
            }
        },
    }


def _build_otp_submission_body(
    task_info: TaskInfo,
    sso: WalmartSSOContext,
    otp_code: str,
) -> dict:
    """Build the GraphQL request body for the OTP-submission `mutation SignUp` call.

    Shape matches the captured working browser OTP-submission verbatim — note the
    differences from `_build_signup_body`: no `rememberMe`, no `residencyRegion`, but
    adds `emailId`, `stepUpOptions`, and a top-level `tp` field.
    """
    return {
        "query": SIGNUP_MUTATION_QUERY,
        "variables": {
            "input": {
                "loginId": task_info.email,
                "loginIdType": "EMAIL",
                "password": task_info.password,
                "firstName": task_info.first_name,
                "lastName": task_info.last_name,
                "marketingEmailsAccepted": True,
                "emailId": task_info.email,
                "stepUpOptions": {
                    "otpOperation": "OTP_UNREGISTERED_USER_EMAIL_VERIFY",
                    "otpCode": otp_code,
                },
                "tp": "ads",
                "ssoOptions": {
                    "wasConsentCaptured": True,
                    "callbackUrl": sso.callback_url,
                    "clientId": sso.client_id,
                    "scope": sso.scope,
                    "state": sso.state,
                    "challenge": sso.challenge,
                },
            }
        },
    }


def _parse_otp_submission_response(status: int, body_text: str) -> SignUpResult:
    """Parse the OTP-submission response. Success is indicated by `auth.identityToken`
    and `authCode.authCode` being populated."""
    if status != 200:
        return SignUpResult(
            success=False,
            error_code=f"HTTP_{status}",
            error_message=body_text[:500],
            http_status=status,
            raw_response_body=body_text,
        )
    try:
        data = json.loads(body_text)
    except json.JSONDecodeError:
        # Walmart returned something that isn't JSON — usually a PX captcha
        # interstitial page (HTML), a redirect-blob, or a CDN error page.
        # Surface the first ~500 chars so the operator can tell at a glance
        # what shape we got (HTML <title>, PX blocked-page marker, etc.)
        # without having to dig into a saved screenshot.
        preview = (body_text or '').strip()[:500].replace('\n', ' ').replace('\r', '')
        return SignUpResult(
            success=False,
            error_code="UNEXPECTED_SHAPE",
            error_message=f"non-JSON response (len={len(body_text or '')}): {preview!r}",
            http_status=status,
            raw_response_body=body_text,
        )
    sign_up = (data.get("data") or {}).get("signUp") or {}
    errors = sign_up.get("errors") or []
    if errors:
        first = errors[0]
        return SignUpResult(
            success=False,
            error_code=first.get("code"),
            error_message=first.get("message"),
            http_status=status,
            raw_response_body=body_text,
        )
    # In the SSO/advertising flow Walmart returns `authCode.authCode` (the OAuth
    # authorization code to exchange at /signin/walmart/verifyToken) and leaves
    # `auth` null. In a non-SSO flow `auth.identityToken` would be set instead.
    # Either populated (with empty errors[]) means success.
    auth = sign_up.get("auth") or {}
    auth_code_obj = sign_up.get("authCode") or {}
    identity_token = auth.get("identityToken")
    auth_code = auth_code_obj.get("authCode")
    if not auth_code and not identity_token:
        # JSON parsed fine but neither token field is populated and there were
        # no errors[]. Surface the actual shape so we can build a better
        # discriminator next time (e.g. a partial response, a PX challenge
        # nested in the GraphQL envelope, a new Walmart field we don't read).
        preview = json.dumps(data)[:500]
        return SignUpResult(
            success=False,
            error_code="UNEXPECTED_SHAPE",
            error_message=f"OTP response missing authCode and identityToken; shape={preview}",
            http_status=status,
            raw_response_body=body_text,
        )
    return SignUpResult(
        success=True,
        identity_token=identity_token,
        auth_code=auth_code,
        cid=auth_code_obj.get("cid"),
        http_status=status,
        raw_response_body=body_text,
    )


def _parse_signup_response(status: int, body_text: str) -> SignUpResult:
    """Map HTTP status + body to a SignUpResult."""
    if status != 200:
        return SignUpResult(
            success=False,
            error_code=f"HTTP_{status}",
            error_message=body_text[:500],
            http_status=status,
            raw_response_body=body_text,
        )
    try:
        data = json.loads(body_text)
    except json.JSONDecodeError:
        preview = (body_text or '').strip()[:500].replace('\n', ' ').replace('\r', '')
        return SignUpResult(
            success=False,
            error_code="UNEXPECTED_SHAPE",
            error_message=f"non-JSON response (len={len(body_text or '')}): {preview!r}",
            http_status=status,
            raw_response_body=body_text,
        )
    sign_up = (data.get("data") or {}).get("signUp") or {}
    errors = sign_up.get("errors") or []
    if errors:
        first = errors[0]
        return SignUpResult(
            success=False,
            error_code=first.get("code"),
            error_message=first.get("message"),
            http_status=status,
            raw_response_body=body_text,
        )
    otp = sign_up.get("generateOtpResult") or {}
    receipt_id = otp.get("receiptId")
    if not receipt_id:
        preview = json.dumps(data)[:500]
        return SignUpResult(
            success=False,
            error_code="UNEXPECTED_SHAPE",
            error_message=f"no receiptId in response; shape={preview}",
            http_status=status,
            raw_response_body=body_text,
        )
    action = otp.get("action") or {}
    return SignUpResult(
        success=True,
        receipt_id=receipt_id,
        otp_operation=otp.get("otpOperation"),
        otp_channel=action.get("currentOption"),
        http_status=status,
        raw_response_body=body_text,
    )


async def _post_get_login_options(
    client: Client,
    task_info: TaskInfo,
    sso: WalmartSSOContext,
    *,
    user_agent: str,
    device_profile_ref_id: str | None,
    accept_language: str = "en-US",
    dpr: str = "2.625",
) -> bool | None:
    """Email pre-flight — `query GetLoginOptions`. Walmart cross-references
    that this fired (with the same loginId, in the same session) before it
    accepts the SignUp mutation. The response payload also tells us whether
    the email is already registered; if it is, we short-circuit upstream
    instead of burning a Parallax solve on a guaranteed `EMAIL_ALREADY_SET`.

    Returns:
        True  — the email is already registered (`canUsePassword` /
                `canUseEmailOTP` / non-null `signInPreference`).
        False — the email is NOT registered (clean slate, signup viable).
        None  — couldn't determine (transport / non-200 / parse error).
    """
    headers, orig_header_map = _build_headers(
        sso,
        page_url=sso.login_page_url(),
        user_agent=user_agent,
        device_profile_ref_id=device_profile_ref_id,
        operation_name="GetLoginOptions",
        operation_kind="query",
        accept_language=accept_language,
        dpr=dpr,
    )
    body = {
        "query": GET_LOGIN_OPTIONS_QUERY,
        "variables": {
            "input": {
                "loginId": task_info.email,
                "loginIdType": "EMAIL",
                "ssoOptions": {
                    "wasConsentCaptured": True,
                    "callbackUrl": sso.callback_url,
                    "clientId": sso.client_id,
                    "scope": sso.scope,
                    "state": sso.state,
                    "challenge": sso.challenge,
                },
            }
        },
    }
    body_bytes = json.dumps(body, separators=(',', ':')).encode()
    headers["content-length"] = str(len(body_bytes))

    LOG.info(f"GetLoginOptions pre-flight for {task_info.email!r}")
    resp = await send_request(
        client,
        headers=headers,
        url=WALMART_GRAPHQL_URL,
        method='POST',
        data=body_bytes,
        orig_header_map=orig_header_map,
        return_resp=True,
        log=LOG,
        # Accept many statuses without an error log — we own the outcome.
        good_statuses=[200, 400, 401, 403, 412, 456],
        tries=1,
    )
    if resp is None:
        LOG.warning("GetLoginOptions transport failure — continuing anyway")
        return None
    status = resp.status.as_int()
    if status != 200:
        LOG.warning(f"GetLoginOptions returned {status} — continuing anyway")
        return None
    try:
        body_text = await resp.text()
        data = json.loads(body_text)
    except Exception as e:
        LOG.warning(f"GetLoginOptions response unparseable ({e!r}) — continuing")
        return None

    login_opts = (
        (data or {}).get("data", {}).get("getLoginOptions", {}).get("loginOptions") or {}
    )
    # Walmart returns a populated `loginOptions` only when the loginId resolves
    # to an existing account. The strongest "registered" signals:
    #   - canUsePassword is true (account has a password set)
    #   - canUseEmailOTP / canUsePhoneOTP true (account has the factor enrolled)
    #   - signInPreference is a non-null string (server picked a flow for it)
    is_registered = bool(
        login_opts.get("canUsePassword")
        or login_opts.get("canUseEmailOTP")
        or login_opts.get("canUsePhoneOTP")
        or (login_opts.get("signInPreference") is not None)
    )
    if is_registered:
        LOG.info(
            f"GetLoginOptions: {task_info.email!r} is already registered "
            f"(signInPreference={login_opts.get('signInPreference')!r}, "
            f"canUsePassword={login_opts.get('canUsePassword')}) — "
            f"skipping signup"
        )
        return True
    return False


async def _post_get_signup_module(
    client: Client,
    sso: WalmartSSOContext,
    *,
    user_agent: str,
    device_profile_ref_id: str | None,
    accept_language: str = "en-US",
    dpr: str = "2.625",
) -> bool:
    """Page-content fetch — `query getSignUpModule`. The SPA fires this
    automatically on /signup mount (after the email pre-flight returns
    "not registered"). Walmart cross-references that this fired before
    accepting the SignUp mutation.

    Returns True iff 200. Transport / non-200 → log and return False; we
    still attempt SignUp because the failure mode (extra missing query) is
    cheaper to discover at the actual SignUp POST.
    """
    headers, orig_header_map = _build_headers(
        sso,
        page_url=sso.page_url(),
        user_agent=user_agent,
        device_profile_ref_id=device_profile_ref_id,
        operation_name="getSignUpModule",
        operation_kind="query",
        accept_language=accept_language,
        dpr=dpr,
    )
    body = {
        "query": GET_SIGNUP_MODULE_QUERY,
        "variables": {
            "pageType": "SignUpPage",
            "tenant": "WM_GLASS",
            "tempo": {
                # URL-encoded JSON: {"identityClientTarget": "<clientId>"}.
                # The client_id comes from the SSO context — must match the
                # one we set in `wasConsentCaptured` ssoOptions everywhere.
                "targeting": (
                    "%7B%22identityClientTarget%22%3A%22"
                    f"{sso.client_id}"
                    "%22%7D"
                ),
            },
            "isCustomModuleEnabled": False,
        },
    }
    body_bytes = json.dumps(body, separators=(',', ':')).encode()
    headers["content-length"] = str(len(body_bytes))

    LOG.info("getSignUpModule pre-flight")
    resp = await send_request(
        client,
        headers=headers,
        url=WALMART_GRAPHQL_URL,
        method='POST',
        data=body_bytes,
        orig_header_map=orig_header_map,
        return_resp=True,
        log=LOG,
        good_statuses=[200, 400, 401, 403, 412, 456],
        tries=1,
    )
    if resp is None:
        LOG.warning("getSignUpModule transport failure — continuing anyway")
        return False
    status = resp.status.as_int()
    if status != 200:
        LOG.warning(f"getSignUpModule returned {status} — continuing anyway")
        return False
    return True


def _build_ccm_headers(
    sso: WalmartSSOContext,
    *,
    page_url: str,
    user_agent: str,
    device_profile_ref_id: str | None,
    accept_language: str = "en-US",
    dpr: str = "2.625",
) -> tuple[dict[str, str], OrigHeaderMap]:
    """Build headers for the CCM bootstrap GET XHR (`/orchestra/api/ccm/v3/bootstrap`).

    Same baseline header set as the GraphQL POST headers but without the
    Apollo / GraphQL bits (`x-apollo-operation-name`, `x-o-gql-query`,
    `x-o-ccm`), without `origin` (same-origin GET XHRs in Chrome don't emit
    it by default), and without `content-length` (GET).
    """
    correlation_id = _gen_correlation_id()
    traceparent, baggage = _gen_traceparent()
    sec_hints = _derive_sec_ch_ua_hints(user_agent)
    drfdi_ref = device_profile_ref_id or _gen_device_profile_ref_id()

    headers = {
        "sec-ch-ua-platform": sec_hints["sec-ch-ua-platform"],
        "x-o-segment": "oaoh",
        "device_profile_ref_id": drfdi_ref,
        "sec-ch-ua": sec_hints["sec-ch-ua"],
        "x-enable-server-timing": "1",
        "sec-ch-ua-mobile": sec_hints["sec-ch-ua-mobile"],
        "baggage": baggage,
        "x-latency-trace": "1",
        "traceparent": traceparent,
        "wm_mp": "true",
        "accept": "application/json",
        "content-type": "application/json",
        "tenant-id": WALMART_TENANT_ID,
        "downlink": "2.4",
        "wm_qos.correlation_id": correlation_id,
        "x-o-platform": "rweb",
        "x-o-platform-version": WALMART_PLATFORM_VERSION,
        "accept-language": accept_language,
        "x-o-bu": "WALMART-US",
        "x-o-mart": "B2C",
        "dpr": dpr,
        "user-agent": user_agent,
        "x-o-correlation-id": correlation_id,
        "sec-fetch-site": "same-origin",
        "sec-fetch-mode": "cors",
        "sec-fetch-dest": "empty",
        "referer": page_url,
        "accept-encoding": "gzip, deflate, br",
    }
    return headers, OrigHeaderMap(WALMART_CCM_ORIG_HEADERS)


async def _get_ccm_bootstrap(
    client: Client,
    sso: WalmartSSOContext,
    *,
    user_agent: str,
    device_profile_ref_id: str | None,
    accept_language: str = "en-US",
    dpr: str = "2.625",
) -> bool:
    """SPA bootstrap fetch — `GET /orchestra/api/ccm/v3/bootstrap?configNames=identity,pulse,shared,footer`.

    The SPA fires this immediately on /account/login mount to pull the
    identity-tenant client config (feature flags, redirect rules, etc.).
    Walmart's risk engine treats this as a "the SPA actually mounted"
    breadcrumb — without it, the GraphQL pre-flights look like they came
    from nowhere. Body sample: powhttp entry 01KQX0Q9BPX8CFBCQGZJANRYZW.
    """
    headers, orig_header_map = _build_ccm_headers(
        sso,
        page_url=sso.login_page_url(),
        user_agent=user_agent,
        device_profile_ref_id=device_profile_ref_id,
        accept_language=accept_language,
        dpr=dpr,
    )
    url = (
        "https://identity.walmart.com/orchestra/api/ccm/v3/bootstrap"
        "?configNames=identity,pulse,shared,footer"
    )
    LOG.info("CCM bootstrap pre-flight")
    resp = await send_request(
        client,
        headers=headers,
        url=url,
        method='GET',
        orig_header_map=orig_header_map,
        return_resp=True,
        log=LOG,
        good_statuses=[200, 304, 400, 401, 403, 412, 456],
        tries=1,
    )
    if resp is None:
        LOG.warning("CCM bootstrap transport failure — continuing anyway")
        return False
    status = resp.status.as_int()
    if status not in (200, 304):
        LOG.warning(f"CCM bootstrap returned {status} — continuing anyway")
        return False
    return True


async def _post_shipping_country_list(
    client: Client,
    sso: WalmartSSOContext,
    *,
    user_agent: str,
    device_profile_ref_id: str | None,
    accept_language: str = "en-US",
    dpr: str = "2.625",
) -> bool:
    """Login-phase country-list pre-flight — `query shippingCountryList` (V1).

    The SPA fires this when the country/region dropdown mounts on /login.
    `wm_page_url` and `referer` point at /account/login because we haven't
    route-changed to /signup yet. Body sample: powhttp entry 01KQX0Q9C6N59SQJEHKVPQS7MW.
    """
    headers, orig_header_map = _build_headers(
        sso,
        page_url=sso.login_page_url(),
        user_agent=user_agent,
        device_profile_ref_id=device_profile_ref_id,
        operation_name="shippingCountryList",
        operation_kind="query",
        accept_language=accept_language,
        dpr=dpr,
    )
    body = {"query": SHIPPING_COUNTRY_LIST_QUERY, "variables": {}}
    body_bytes = json.dumps(body, separators=(',', ':')).encode()
    headers["content-length"] = str(len(body_bytes))

    LOG.info("shippingCountryList pre-flight (login phase)")
    resp = await send_request(
        client,
        headers=headers,
        url=WALMART_GRAPHQL_URL,
        method='POST',
        data=body_bytes,
        orig_header_map=orig_header_map,
        return_resp=True,
        log=LOG,
        good_statuses=[200, 400, 401, 403, 412, 456],
        tries=1,
    )
    if resp is None:
        LOG.warning("shippingCountryList transport failure — continuing anyway")
        return False
    status = resp.status.as_int()
    if status != 200:
        LOG.warning(f"shippingCountryList returned {status} — continuing anyway")
        return False
    return True


async def _post_shipping_country_list_v2(
    client: Client,
    sso: WalmartSSOContext,
    *,
    user_agent: str,
    device_profile_ref_id: str | None,
    accept_language: str = "en-US",
    dpr: str = "2.625",
) -> bool:
    """Signup-phase country-list pre-flight — `query shippingCountryListV2`.

    Fired by the SPA after the client-side route change to /account/signup
    (so `wm_page_url` and `referer` are now the /signup URL, not /login).
    V2 returns regions in addition to countries. Body sample: powhttp entry
    01KQX0QXD80CED5Q5PDS1H2CGH.
    """
    headers, orig_header_map = _build_headers(
        sso,
        page_url=sso.page_url(),
        user_agent=user_agent,
        device_profile_ref_id=device_profile_ref_id,
        operation_name="shippingCountryListV2",
        operation_kind="query",
        accept_language=accept_language,
        dpr=dpr,
    )
    body = {
        "query": SHIPPING_COUNTRY_LIST_V2_QUERY,
        "variables": {"input": {"includeRegions": True}},
    }
    body_bytes = json.dumps(body, separators=(',', ':')).encode()
    headers["content-length"] = str(len(body_bytes))

    LOG.info("shippingCountryListV2 pre-flight (signup phase)")
    resp = await send_request(
        client,
        headers=headers,
        url=WALMART_GRAPHQL_URL,
        method='POST',
        data=body_bytes,
        orig_header_map=orig_header_map,
        return_resp=True,
        log=LOG,
        good_statuses=[200, 400, 401, 403, 412, 456],
        tries=1,
    )
    if resp is None:
        LOG.warning(
            "shippingCountryListV2 transport failure — continuing anyway"
        )
        return False
    status = resp.status.as_int()
    if status != 200:
        LOG.warning(
            f"shippingCountryListV2 returned {status} — continuing anyway"
        )
        return False
    return True


async def _fire_static_get(
    client: Client,
    url: str,
    *,
    user_agent: str,
    referer: str,
    accept: str = "*/*",
    sec_fetch_dest: str = "empty",
    sec_fetch_mode: str = "no-cors",
    sec_fetch_site: str = "same-origin",
    accept_language: str = "en-US,en;q=0.9",
    version: Version = Version.HTTP_2,
) -> bool:
    """Fire-and-forget GET for a script / image / static asset.

    The point of these requests is **cookie collection** — every response can
    set first-party `_px*`, `_pxhd`, `bm_*`, `if_id`, etc. cookies that wreq
    automatically picks up via the cookie jar. We don't parse the response
    body. Errors / non-200 statuses are non-fatal: a real browser tolerates
    a 404 favicon or a 502 on a tracker without aborting the page session.

    Headers match real-Chrome's defaults for sub-resource fetches:
      - sec-fetch-dest: 'script' for .js, 'image' for img, 'empty' for fetch()
      - sec-fetch-mode: 'no-cors' for cross-origin <script>/<img>, 'cors' otherwise
      - accept: '*/*' is fine for scripts; '/image/*' for images. Walmart edge
        is permissive.
    """
    sec_hints = _derive_sec_ch_ua_hints(user_agent)
    headers = {
        "user-agent": user_agent,
        "accept": accept,
        "sec-fetch-site": sec_fetch_site,
        "sec-fetch-mode": sec_fetch_mode,
        "sec-fetch-dest": sec_fetch_dest,
        "sec-ch-ua": sec_hints["sec-ch-ua"],
        "sec-ch-ua-mobile": sec_hints["sec-ch-ua-mobile"],
        "sec-ch-ua-platform": sec_hints["sec-ch-ua-platform"],
        "referer": referer,
        "accept-encoding": "gzip, deflate, br",
        "accept-language": accept_language,
    }
    try:
        resp = await send_request(
            client,
            headers=headers,
            url=url,
            method='GET',
            return_resp=True,
            log=LOG,
            good_statuses=[200, 204, 301, 302, 304, 400, 401, 403, 404, 412, 456],
            tries=1,
            version=version,
        )
        if resp is None:
            return False
        return True
    except Exception as e:
        LOG.debug(f"static GET {url[:80]} failed (non-fatal): {e!r}")
        return False


async def _fire_signin_page_cosmetics(
    client: Client,
    *,
    user_agent: str,
) -> None:
    """Static fetches a real Chrome would do while rendering advertising.walmart.com/signin.

    Captured from qemu session 01KQX04HKQKC3QAQYSCD4BSV8V (entries
    01KQX0PY43Y1E63C6RAPYA6YE2 = init.js, 01KQX0Q02K3B7QS2B8E5XD4MXZ = favicon).
    Both fire after the page HTML lands. Fetching the PX init.js gets the
    advertising-tenant `_px*` cookies set into the jar even though we can't
    execute the script.
    """
    rd_encoded = quote(WALMART_AD_PLUGIN_AUTH_URL, safe='')
    signin_url = (
        f"{WALMART_AD_CENTER_URL}signin?"
        f"adtechClientId={WALMART_AD_CLIENT_ID}&rd={rd_encoded}"
    )
    # PX init for advertising tenant. PX appId for advertising = "PXZiTus4E5".
    await _fire_static_get(
        client,
        f"{WALMART_AD_CENTER_URL}px/PXZiTus4E5/init.js",
        user_agent=user_agent,
        referer=signin_url,
        accept="*/*",
        sec_fetch_dest="script",
        sec_fetch_mode="no-cors",
        sec_fetch_site="same-origin",
    )
    # Browser auto-fetches favicon on every page navigation.
    await _fire_static_get(
        client,
        f"{WALMART_AD_CENTER_URL}favicon.ico",
        user_agent=user_agent,
        referer=signin_url,
        accept="image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8",
        sec_fetch_dest="image",
        sec_fetch_mode="no-cors",
        sec_fetch_site="same-origin",
    )


async def _fire_login_page_cosmetics(
    client: Client,
    sso: WalmartSSOContext,
    *,
    user_agent: str,
) -> None:
    """Static fetches a real Chrome would do while rendering identity.walmart.com/account/login.

    Captured from qemu session 01KQX04HKQKC3QAQYSCD4BSV8V:
      - PXu6b0qd2S/init.js   01KQX0Q6MHBSJM5RQBKQWEXWK7
      - rum.js (NREUM)       (302 chain — body fetch optional)
      - partytown-sw.js      01KQX0QB5PXR6SS2KHB2A2ECF5 / 01KQX0QG829513FZ0G2Z451JVZ
      - partytown-media.js   01KQX0QFT8N3DJYTY1H2YCB1RC
      - /si/snr.js           01KQX0QEPWPYJ5MEYE7936G9DS
      - favicon.ico          01KQX0QB550MT8YREWD6YRH3KZ (×3 across the session)

    Each fetch is fire-and-forget. The PX init.js Set-Cookie's are the
    payload we care about — they propagate `_px3`, `_pxvid`, `_pxhd`,
    `pxcts` for the identity tenant, which the SignUp POST cross-checks.
    """
    login_url = sso.login_page_url()
    # PX init for identity tenant. appId = "PXu6b0qd2S".
    await _fire_static_get(
        client,
        "https://identity.walmart.com/px/PXu6b0qd2S/init.js",
        user_agent=user_agent,
        referer=login_url,
        accept="*/*",
        sec_fetch_dest="script",
        sec_fetch_mode="no-cors",
        sec_fetch_site="same-origin",
    )
    # Walmart's snr (Akamai i2Sentry-style) sensor source. Fetching it
    # before POSTing /si/elh9ie/obs gives the sensor edge a "you loaded
    # the script first" breadcrumb.
    await _fire_static_get(
        client,
        "https://identity.walmart.com/si/snr.js",
        user_agent=user_agent,
        referer=login_url,
        accept="*/*",
        sec_fetch_dest="script",
        sec_fetch_mode="no-cors",
        sec_fetch_site="same-origin",
    )
    # Partytown service-worker scripts. Pure shim, but a real Chrome
    # always fetches these before running 3rd-party tags in a worker.
    await _fire_static_get(
        client,
        "https://identity.walmart.com/~partytown/partytown-sw.js",
        user_agent=user_agent,
        referer=login_url,
        accept="*/*",
        sec_fetch_dest="serviceworker",
        sec_fetch_mode="same-origin",
        sec_fetch_site="same-origin",
    )
    await _fire_static_get(
        client,
        "https://identity.walmart.com/~partytown/partytown-media.js?v=0.10.1",
        user_agent=user_agent,
        referer=login_url,
        accept="*/*",
        sec_fetch_dest="script",
        sec_fetch_mode="no-cors",
        sec_fetch_site="same-origin",
    )
    # NREUM RUM bootstrap. The 302 redirect to beacon.lightest.walmart.com
    # may set NREUM session cookies; we let wreq follow the redirect.
    # Forced to HTTP/1.1: the qemu baseline uses h1 here, and our upstream
    # proxy is h1-only — offering h2 in ALPN gets the connection torn down
    # with FRAME_SIZE_ERROR after the proxy 403s the H2 preface.
    await _fire_static_get(
        client,
        "https://b.identity.walmart.com/rum.js?bh=beacon.lightest.walmart.com",
        user_agent=user_agent,
        referer=login_url,
        accept="*/*",
        sec_fetch_dest="script",
        sec_fetch_mode="no-cors",
        sec_fetch_site="same-site",
        version=Version.HTTP_11,
    )
    # Favicon — browser auto-fetches on every navigation.
    await _fire_static_get(
        client,
        "https://identity.walmart.com/favicon.ico",
        user_agent=user_agent,
        referer=login_url,
        accept="image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8",
        sec_fetch_dest="image",
        sec_fetch_mode="no-cors",
        sec_fetch_site="same-origin",
    )


async def _fire_rum_beacon(
    client: Client,
    *,
    user_agent: str,
    referer: str,
) -> None:
    """Single NREUM RUM beacon. The qemu run fired ~30 of these across the
    session — we send one as a low-cost "this session has page-action
    activity" breadcrumb. Body is a minimal JSON page-action payload
    (NREUM is observability, INKIRU likely doesn't gate on it, but
    presence is a positive signal).
    """
    # NREUM accepts arbitrary JSON; this minimal shape is parseable.
    body = json.dumps({"ja": {}, "wn": referer}).encode()
    headers = {
        "content-length": str(len(body)),
        "user-agent": user_agent,
        "content-type": "text/plain;charset=UTF-8",
        "accept": "*/*",
        "origin": "https://identity.walmart.com",
        "sec-fetch-site": "same-site",
        "sec-fetch-mode": "cors",
        "sec-fetch-dest": "empty",
        "accept-encoding": "gzip, deflate, br",
        "accept-language": "en-US,en;q=0.9",
        "referer": referer,
    }
    try:
        await send_request(
            client,
            headers=headers,
            url="https://b.identity.walmart.com/rum.gif",
            method='POST',
            data=body,
            return_resp=True,
            log=LOG,
            good_statuses=[200, 204, 400, 401, 403, 404],
            tries=1,
            version=Version.HTTP_11,
        )
    except Exception as e:
        LOG.debug(f"rum beacon failed (non-fatal): {e!r}")


async def _fire_px_init_beacon(
    client: Client,
    sso: WalmartSSOContext,
    *,
    user_agent: str,
) -> bool:
    """Run PerimeterX init.js in a Node+jsdom subprocess, capture the beacon
    URL it constructs, then GET it from wreq with the same cookies INKIRU
    sees on the SignUp call.

    The bundle generates a URL of the form:
      https://drfdisvc.walmart.com/api/v2/collector/noCors?
        payload=<encrypted-fingerprint>
        &appId=PXu6b0qd2S
        &tag=eW5CaD8AUB99Zg==
        &uuid=<per-call-uuid>
        &ft=… &seq=0 &en=… &bi=<base64> &pc=<16-digit> &rsc=1

    The fingerprint blob is generated by PX's own logic running in jsdom —
    we don't reverse the encoding. See `flows/walmart_px.py` for the runner.

    Reasons this might NOT satisfy INKIRU:
      - drfdisvc.walmart.com may require the beacon to come from a real
        browser TLS/H2 fingerprint we can't reproduce from wreq.
      - INKIRU may check for the FULL drfdisvc beacon stream (~125 calls),
        not just one. Our jsdom only fires the initial img.src.
      - drfdisvc may need a valid `_px3` cookie that we don't have until
        Parallax solves; we fire this before PX solve so jar is empty.

    Returns True iff drfdisvc returned a 200/204. False on transport error
    or non-success status — non-fatal, the rest of the flow continues.
    """
    try:
        beacon = await generate_px_beacon(
            user_agent=user_agent,
            page_url=sso.login_page_url(),
            referrer='https://advertising.walmart.com/',
        )
    except Exception as e:
        LOG.warning(f"jsdom PX beacon generation failed (non-fatal): {e!r}")
        return False
    if not beacon.beacon_url:
        LOG.warning("jsdom PX runner returned no beacon_url — continuing")
        return False

    # PX bundle's encoded payload contains raw chars (`^`, `}`, `` ` ``, `>`)
    # that real Chrome silently percent-encodes in the actual GET request
    # but jsdom captures the pre-encoded value via `<img.src=…>`. wreq's
    # URL parser/TLS layer rejects the malformed URI (INVALID_ALPN_PROTOCOL).
    from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode, quote
    try:
        parts = urlsplit(beacon.beacon_url)
        qs = parse_qsl(parts.query, keep_blank_values=True, strict_parsing=False)
        rebuilt = urlencode(qs, safe='', quote_via=quote)
        beacon_url_safe = urlunsplit((parts.scheme, parts.netloc, parts.path, rebuilt, parts.fragment))
    except Exception as e:
        LOG.warning(f"PX init beacon URL re-encode failed ({e!r}); using raw")
        beacon_url_safe = beacon.beacon_url

    LOG.info(
        f"PX init beacon: firing {beacon_url_safe[:90]}… "
        f"(jsdom also captured {len(beacon.xhr)} XHR + {len(beacon.script_src)} scripts)"
    )

    # Fire as an `<img>` GET — that's how the bundle would have done it
    # (n.src = url; .width = 1; .height = 1).
    sec_hints = _derive_sec_ch_ua_hints(user_agent)
    headers = {
        "user-agent": user_agent,
        "accept": "image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8",
        "sec-fetch-site": "same-site",
        "sec-fetch-mode": "no-cors",
        "sec-fetch-dest": "image",
        "sec-ch-ua": sec_hints["sec-ch-ua"],
        "sec-ch-ua-mobile": sec_hints["sec-ch-ua-mobile"],
        "sec-ch-ua-platform": sec_hints["sec-ch-ua-platform"],
        "referer": "https://identity.walmart.com/",
        "accept-encoding": "gzip, deflate, br",
        "accept-language": "en-US,en;q=0.9",
    }
    resp = await send_request(
        client,
        headers=headers,
        url=beacon_url_safe,
        method='GET',
        return_resp=True,
        log=LOG,
        good_statuses=[200, 204, 301, 302, 304, 400, 401, 403, 404, 412, 456],
        tries=1,
    )
    if resp is None:
        LOG.warning("PX init beacon: transport failure — continuing")
        return False
    status = resp.status.as_int()
    LOG.info(f"PX init beacon → status {status}")
    return status in (200, 204)


async def _post_si_obs(
    client: Client,
    sso: WalmartSSOContext,
    *,
    user_agent: str,
    accept_language: str = "en-US,en;q=0.9",
    dpr: str = "2.625",
) -> bool:
    """snr-sensor POST — `POST /si/elh9ie/obs` with the AES-256-GCM-encrypted
    fingerprint body. Reverse-engineered from snr.js — see flows/walmart_snr.py
    and notes/snr/walmart_si_obs_protocol.md (the predecessor doc) plus the
    fresh deobfuscation work in notes/snr/.

    The response 200s with body `{}` and Set-Cookies `if_id`, `TS016ef4c8`,
    `TS01f89308`, `TS8cb5a80e027` — exactly the cookies the candidate signup
    requests have been missing. Without those cookies in the jar, INKIRU can
    tell the snr beacon never fired in this session.

    Caveat: the encrypted plaintext is built from a captured-template + a few
    parameter substitutions (UA, page URL, viewport, sec-ch-ua brands). Hard-
    to-fake fields like canvas/audio/font fingerprint hashes are kept from
    the template (a real Chrome 109 on Android emulator capture). If
    Walmart's risk engine starts cross-checking those against the UA we
    present, this needs a real-Chrome warmup instead.
    """
    page_url = sso.login_page_url()
    body_str = build_snr_body(
        user_agent=user_agent,
        page_url=page_url,
        accept_language=accept_language.split(',')[0],  # plaintext uses bare en-US
        dpr=dpr,
    )
    body_bytes = body_str.encode('ascii')

    headers = {
        "content-length": str(len(body_bytes)),
        "user-agent": user_agent,
        "x-snr-ref": page_url,
        "content-type": "text/plain;charset=UTF-8",
        "accept": "*/*",
        "origin": "https://identity.walmart.com",
        "sec-fetch-site": "same-origin",
        "sec-fetch-mode": "cors",
        "sec-fetch-dest": "empty",
        "accept-encoding": "gzip, deflate, br",
        "accept-language": accept_language,
    }
    orig_header_map = OrigHeaderMap(WALMART_SI_OBS_ORIG_HEADERS)

    # Forensic hash so we can match the build-side body to powhttp's wire
    # capture and rule out transit/encoding mangling when something looks off.
    body_sha = hashlib.sha256(body_bytes).hexdigest()[:16]
    LOG.info(
        f"snr /si/{WALMART_TENANT_ID}/obs sensor POST "
        f"({len(body_bytes)} B body, sha256={body_sha}, iv_b64={body_str[8:24]})"
    )
    resp = await send_request(
        client,
        headers=headers,
        url=f"https://identity.walmart.com/si/{WALMART_TENANT_ID}/obs",
        method='POST',
        data=body_bytes,
        orig_header_map=orig_header_map,
        return_resp=True,
        log=LOG,
        good_statuses=[200, 400, 401, 403, 412, 456],
        tries=1,
    )
    if resp is None:
        LOG.warning(
            "snr /si/obs transport failure — continuing; if_id/TS016ef4c8 "
            "won't be in the jar"
        )
        return False
    status = resp.status.as_int()
    if status != 200:
        LOG.warning(
            f"snr /si/obs returned {status} — continuing anyway. If this is "
            f"401/412/456, the AES key may have rotated (snr.js redeploy); "
            f"re-run notes/snr/01_extract_strings.js + 02_substitute.py."
        )
        return False
    return True


async def _get_synthetic_signup_route(
    client: Client,
    sso: WalmartSSOContext,
    *,
    user_agent: str,
    accept_language: str = "en-US,en;q=0.9",
    dpr: str = "2.625",
) -> bool:
    """SPA route-change beacon — `GET /account/signup?…` with
    `synthetic-request-for-logging: 1`. Walmart's edge 204s it without
    re-rendering the page; the request exists so the risk engine can log
    "user transitioned from /login to /signup". Without this, our SignUp
    POST claims `wm_page_url=/signup` with no prior trace of any /signup
    visit. Body sample: powhttp entry 01KQX0QWGFRFRAZCFJQNYH4R01.

    Distinct header set from the GraphQL pre-flights — no x-o-* family,
    accept=*/*, accept-language with q-tiers (this one uses the SPA's
    fetch() default rather than the bare `en-US` the in-SPA XHRs use).
    """
    sec_hints = _derive_sec_ch_ua_hints(user_agent)
    page_url = sso.page_url()
    headers = {
        "sec-ch-ua": sec_hints["sec-ch-ua"],
        "synthetic-request-for-logging": "1",
        "dpr": dpr,
        "downlink": "2.4",
        "sec-ch-ua-mobile": sec_hints["sec-ch-ua-mobile"],
        "user-agent": user_agent,
        "sec-ch-ua-platform": sec_hints["sec-ch-ua-platform"],
        "accept": "*/*",
        "sec-fetch-site": "same-origin",
        "sec-fetch-mode": "cors",
        "sec-fetch-dest": "empty",
        "referer": page_url,
        "accept-encoding": "gzip, deflate, br",
        "accept-language": accept_language,
    }
    orig_header_map = OrigHeaderMap(WALMART_SYNTHETIC_NAV_ORIG_HEADERS)

    LOG.info("synthetic /account/signup route-change beacon")
    resp = await send_request(
        client,
        headers=headers,
        url=page_url,
        method='GET',
        orig_header_map=orig_header_map,
        return_resp=True,
        log=LOG,
        # Walmart's edge 204s synthetic logging requests; 200 if it ever
        # decides to render. Anything else = treat as a soft failure.
        good_statuses=[200, 204, 304, 400, 401, 403, 412, 456],
        tries=1,
    )
    if resp is None:
        LOG.warning(
            "synthetic /signup route-change transport failure — continuing"
        )
        return False
    status = resp.status.as_int()
    if status not in (200, 204, 304):
        LOG.warning(
            f"synthetic /signup route-change returned {status} — continuing"
        )
        return False
    return True


async def signup_until_otp(
    client: Client,
    task_info: TaskInfo,
    *,
    sso: WalmartSSOContext | None = None,
    proxy: str | None = None,
    client_ip: str | None = None,
    px_solver: PXSolverFn = solve_perimeterx,
    # Default to the placeholder: Walmart's identity tenant doesn't ship Akamai
    # BMP (no `_abck` in the qemu baseline; the `<script src="/akam/...">` tag
    # is never fetched). solve_akamai_web is kept importable for tenants that
    # do require it, but calling it here only produces log noise.
    akamai_solver: AkamaiSolverFn = solve_akamai_placeholder,
    warm_session: WarmSession | None = None,
) -> SignUpResult:
    """Run `mutation SignUp` on identity.walmart.com up to email-OTP issuance.

    Two flows depending on whether a `warm_session` is provided:

    - **Hybrid (warm_session given)**: skip the in-Python warmup GET + Akamai
      solve. Instead, install the cookies + device_profile_ref_id captured by
      `flows.walmart_browser.warm_walmart_session()` (which drove a real Chrome
      through TMX/SI/snr profiling). PerimeterX is still solved via Parallax —
      the browser only sets basic-tier `_px3`, which Parallax then upgrades.

    - **Solo (no warm_session)**: original flow — wreq does the warmup GET and
      we attempt the broken Akamai solver. This path will 412 on Walmart
      because TMX has no record of our random `device_profile_ref_id`. Kept
      for diagnostic / unit-test paths.

    `proxy` is the proxy URL string (forwarded to the PX solver). `client_ip` is the
    apparent exit IP — looked up automatically via api.ipify.org if not provided.
    """
    if warm_session is not None:
        sso = warm_session.sso

    # If we have a warm browser session, skip the wreq warmup + Akamai solve
    # entirely. The browser already set the Walmart cookies (ak_bmsc, bm_sv,
    # bm_mi, _pxhd, TS*, tmx_guid, etc.) and posted to /si/elh9ie/obs.
    if warm_session is not None:
        installed = install_warm_cookies(
            client.cookie_jar, warm_session.cookies, sso.page_url()
        )
        LOG.info(
            f'using warm session — installed {installed} cookies, '
            f'device_profile_ref_id={warm_session.device_profile_ref_id} '
            f'(tmx_guid={warm_session.tmx_guid_set} '
            f'drfdi204={warm_session.drfdi_post_204_seen} '
            f'siobs={warm_session.si_obs_200_seen})'
        )
        return await _signup_post_loop(
            client=client,
            task_info=task_info,
            sso=sso,
            proxy=proxy,
            px_solver=px_solver,
            initial_user_agent=warm_session.user_agent,
            device_profile_ref_id=warm_session.device_profile_ref_id,
            # Echo the browser's own dpr / accept-language on the wreq POST.
            # The browser issued cookies under (UA, dpr, accept-language) and
            # any drift trips PX/INKIRU's parity check.
            accept_language=warm_session.accept_language,
            dpr=warm_session.dpr,
            # Try the browser's own PX cookies first — they're issued under the
            # same UA TMX profiled with. Only fall back to Parallax (which uses
            # a different UA) on PX 412.
            skip_first_px_solve=True,
        )

    # Solo path. Mint a fallback UA + per-session lang/dpr. The actual
    # session UA we present on every wire request is whatever Parallax binds
    # the `_px3` cookie to — that's the only way to keep the UA-vs-PX-cookie
    # parity check from tripping mid-session. We solve PX first, capture the
    # UA back from PXContext, and use it for the chain + every pre-flight +
    # SignUp. Falls back to our random_mobile_ua() pick only if the solver
    # didn't populate `chosen_user_agent` (placeholder solver, etc.).
    fallback_ua = random_mobile_ua()
    session_accept_language = random_accept_language()
    session_dpr = random_dpr()
    LOG.info(
        f'solo session fingerprint (pre-PX): fallback_ua={fallback_ua[:60]}... '
        f'lang={session_accept_language!r} dpr={session_dpr}'
    )

    # PX solve UP-FRONT — before any wire request. Reasons:
    #   1. UA parity: Parallax-issued `_px3` is bound to the UA Parallax used.
    #      We then echo that UA on every request; PX is happy.
    #   2. Same-UA across the SSO chain: advertising.walmart.com and identity.
    #      walmart.com both see one consistent UA, so neither side flags a
    #      mid-session UA swap.
    #   3. The `_px3` cookie ends up in the jar before the chain even hits
    #      advertising.walmart.com — same as a real browser where PX init
    #      runs as one of the first scripts on /signin.
    chosen_drfdi = _gen_device_profile_ref_id()
    LOG.info("solo path: pre-solving PX before any wire request")
    try:
        px_ctx = PXContext(
            proxy=proxy,
            user_agent=fallback_ua,
            jar=client.cookie_jar,
            # The chain will land us at /account/login; using that as the
            # PX page_url puts the _px3 cookie's domain context where it
            # needs to be (`.walmart.com`, scoped wide).
            page_url='https://identity.walmart.com/account/login',
        )
        await px_solver(px_ctx)
    except NotImplementedError as e:
        LOG.info(f"PX solver placeholder used — skipping: {e}")
    except Exception as e:
        msg = repr(e)
        is_transport = (
            'ReadError' in msg or 'ConnectError' in msg
            or 'ConnectTimeout' in msg or 'ProxyError' in msg
        )
        if is_transport:
            LOG.error(
                f"initial PX solve transport-failed: {msg}. Most likely "
                f"PARALLAX_HTTP_PROXY (currently set in config.txt) isn't "
                f"reachable. Either start powhttp on that port, set "
                f"PARALLAX_HTTP_PROXY= (empty) for direct, or fix the "
                f"upstream chain. Bailing — pre-flights without PX would "
                f"poison the session."
            )
        else:
            LOG.error(f"initial PX solve raised: {msg} — bailing")
        return SignUpResult(
            success=False,
            error_code="PX_SOLVER_ERROR",
            error_message=str(e)[:500] or 'PX solver returned empty error',
        )

    # Use Parallax's UA from here on, but strip the SDK markers it leaves on
    # the wire (`PerimeterX Android SDK/3.3.0`, `; wv`, `Version/4.0`, `Build/…`).
    # Without stripping, INKIRU sees a literal "PerimeterX Android SDK" UA
    # on the SignUp POST and auto-fails (observed 2026-05-06: SignUp returned
    # PHONE_VELOCITY_CHECK_INKIRU_FAILED with the bot-SDK UA on the wire).
    # See `_clean_px_chosen_ua` for the exact tokens we strip.
    raw_chosen_ua = px_ctx.chosen_user_agent or fallback_ua
    chosen_ua = _clean_px_chosen_ua(raw_chosen_ua)
    if chosen_ua != raw_chosen_ua:
        LOG.info(
            f'cleaned PX UA: dropped SDK markers '
            f'(was {len(raw_chosen_ua)} chars, now {len(chosen_ua)} chars)'
        )
    sec_hints = _derive_sec_ch_ua_hints(chosen_ua)
    LOG.info(
        f'session-bound UA: {chosen_ua[:60]}... '
        f'(px-chosen={bool(px_ctx.chosen_user_agent)})'
    )

    # Browser-equivalent Chrome 109 navigation header set. Real Chrome on a
    # full-page GET sends `accept-language: en-US,en;q=0.9` (q-tiers — bare
    # `en-US` is only used by the in-SPA fetch() calls because the SPA
    # explicitly overrides the header on its XHRs). Also includes the nav-only
    # bits the SignUp POST omits: upgrade-insecure-requests, sec-fetch-user,
    # and the longer image/apng + signed-exchange accept list.
    nav_headers = {
        "upgrade-insecure-requests": "1",
        "user-agent": chosen_ua,
        "accept": (
            "text/html,application/xhtml+xml,application/xml;q=0.9,"
            "image/avif,image/webp,image/apng,*/*;q=0.8,"
            "application/signed-exchange;v=b3;q=0.9"
        ),
        "sec-fetch-site": "none",
        "sec-fetch-mode": "navigate",
        "sec-fetch-user": "?1",
        "sec-fetch-dest": "document",
        "sec-ch-ua": sec_hints["sec-ch-ua"],
        "sec-ch-ua-mobile": sec_hints["sec-ch-ua-mobile"],
        "sec-ch-ua-platform": sec_hints["sec-ch-ua-platform"],
        # Chrome 109 navigation: gzip/deflate/br only (no zstd, no priority).
        "accept-encoding": "gzip, deflate, br",
        "accept-language": "en-US,en;q=0.9",
    }

    # Walk the qemu Chrome 109 bot's SSO chain exactly:
    #   1. GET https://advertising.walmart.com/  (entry 01KQX0PWSRPDM1QSQQMEVX4FA1)
    #      → 302 → /signin?adtechClientId=…&rd=/adtech-plugin-auth → 200 HTML
    #      Mints `x-csrf-jwt`, `adtech-w-dest`, `w-sso-dest`, `TS01cc7ea9`,
    #      `TSe3289311027`, `adtechClientId` (all advertising.walmart.com-scoped).
    #   2. GET /signin/auth/?type=walmart&select_platform=true&rd=…&adtechClientId=…
    #      (entry 01KQX0Q44Y90ATQQJW9HWS5DQ6)
    #      → 302 → /signin/walmart/auth-request   (entry 01KQX0Q4MXVXG3D1DEQKTRRVA4)
    #      → 302 → identity.walmart.com/account/login?code_challenge=X&state=Y&…
    #             (entry 01KQX0Q5WV3NPKD3D2DHC26FJX, the final 200 HTML)
    #      Mints the identity-tenant cookies the SignUp POST actually needs:
    #      `ACID`, `hasACID`, `ak_bmsc`, `bm_mi`, `_pxhd`, `abqme`, `xptwj`,
    #      `TS013f65e0`, `TS012af430`, `TS0160b754`, `TS01a90220`, `TS2a5e0c5c027`,
    #      `isoLoc`, `akavpau_p1`, `userAppVersion`, `_m`.
    #
    # The `code_challenge` and `state` Walmart picks for the redirect to
    # /account/login are server-side OAuth+PKCE — Walmart keeps the verifier
    # internally (encoded into `wmt-login-cdvrf`). We extract challenge/state
    # from the final URL and use them in the SignUp body so the
    # auth_code Walmart returns is bound to the same chain Walmart was tracking.
    # Going direct to identity.walmart.com/account/signup with our own
    # locally-minted challenge bypasses this and is the divergence INKIRU
    # flags as "no journey".

    # Step 1: cold start at advertising.walmart.com. The redirect to
    # /signin?adtechClientId=…&rd=… is automatic (Policy.limited()).
    ads_warmup_resp = await send_request(
        client,
        headers=nav_headers,
        url=WALMART_AD_CENTER_URL,
        method='GET',
        return_resp=True,
        log=LOG,
        good_statuses=[200, 301, 302, 304],
        tries=1,
    )
    if ads_warmup_resp is None:
        LOG.error(
            "advertising.walmart.com warmup transport-failed — bailing; "
            "without the ad-tenant cookies the auth-request chain will 4xx"
        )
        return SignUpResult(
            success=False,
            error_code="HTTP_TRANSPORT",
            error_message="advertising.walmart.com warmup failed",
        )
    LOG.info(
        f"advertising.walmart.com warmup status: "
        f"{ads_warmup_resp.status.as_int()}"
    )

    # Cosmetic sub-resource fetches a real Chrome would fire after the
    # /signin HTML lands: PX init.js (sets advertising-tenant `_px*` cookies)
    # and favicon.ico. Fire-and-forget — we only care about Set-Cookies.
    LOG.info("firing advertising.walmart.com sub-resource fetches")
    await _fire_signin_page_cosmetics(client, user_agent=chosen_ua)

    # Step 2: trigger the SSO auth-request flow. wreq follows the cross-host
    # redirect chain (advertising → identity). The referer/sec-fetch-site
    # match the qemu trace's same-origin navigation off /signin.
    rd_encoded = quote(WALMART_AD_PLUGIN_AUTH_URL, safe='')
    signin_referer = (
        f"{WALMART_AD_CENTER_URL}signin?"
        f"adtechClientId={WALMART_AD_CLIENT_ID}&rd={rd_encoded}"
    )
    auth_request_url = (
        f"{WALMART_AD_CENTER_URL}signin/auth/"
        f"?type=walmart&select_platform=true"
        f"&rd={rd_encoded}&adtechClientId={WALMART_AD_CLIENT_ID}"
    )
    auth_resp = await send_request(
        client,
        headers={
            **nav_headers,
            # Same-origin nav off /signin; sec-fetch-user stays ?1 because
            # the qemu trace shows the user clicked "Sign in with Walmart".
            "sec-fetch-site": "same-origin",
            "referer": signin_referer,
        },
        url=auth_request_url,
        method='GET',
        return_resp=True,
        log=LOG,
        good_statuses=[200, 301, 302, 304],
        tries=1,
    )
    if auth_resp is None:
        LOG.error(
            "/signin/auth chain transport-failed — bailing; cookies for "
            "identity.walmart.com (ACID, ak_bmsc, etc.) won't have been minted"
        )
        return SignUpResult(
            success=False,
            error_code="HTTP_TRANSPORT",
            error_message="/signin/auth chain failed",
        )
    final_url = str(auth_resp.url)
    LOG.info(
        f"/signin/auth chain landed on {final_url[:120]} "
        f"(status {auth_resp.status.as_int()})"
    )

    # Extract Walmart-minted code_challenge and state from the final
    # /account/login URL. The chain's whole purpose is to swap our locally-
    # generated nonce (which Walmart has no server-side record of) for a
    # Walmart-minted one (which Walmart's `/signin/walmart/auth-request`
    # bound to a verifier in the `wmt-login-cdvrf` cookie). Without this
    # swap, INKIRU returns PHONE_VELOCITY_CHECK_INKIRU_FAILED on SignUp
    # because the OAuth nonce in the body has no auth-request lineage —
    # observed in powhttp entry 01KQX4MFF2YQJ6K222CWY65V55, where a
    # locally-minted challenge=3rY8_kYqo… got the INKIRU error despite
    # otherwise valid cookies. Mutate sso in place so callers (run_full_signup
    # → write_pending_otp_row, submit_otp) see the same values.
    parsed = urlparse(final_url)
    qs = parse_qs(parsed.query)
    chain_challenge = qs.get('code_challenge', [None])[0]
    chain_state = qs.get('state', [None])[0]
    chain_ok = (
        parsed.netloc == 'identity.walmart.com'
        and parsed.path == '/account/login'
        and chain_challenge
        and chain_state
    )
    if chain_ok:
        if sso is None:
            sso = WalmartSSOContext(state=chain_state, challenge=chain_challenge)
            LOG.info(
                f"SSO resolved from chain: state={chain_state} "
                f"challenge={chain_challenge[:16]}…"
            )
        else:
            # Overwrite caller's pre-minted nonce with Walmart's. The verifier
            # is server-side (in the wmt-login-cdvrf cookie) — clear our copy
            # to make it explicit that downstream /verifyToken consumers must
            # rely on the cookie, not the dataclass field.
            old_state = sso.state
            sso.state = chain_state
            sso.challenge = chain_challenge
            sso.verifier = ''
            LOG.info(
                f"chain-minted SSO replacing caller pre-mint "
                f"(was state={old_state[:8]}…, now state={chain_state[:8]}…) "
                f"— challenge={chain_challenge[:16]}…"
            )
    else:
        # Chain didn't land on /account/login. Either the IP already had a
        # signed-in session (auth-request short-circuits to /adtech-plugin-auth),
        # the proxy returned an error page, or Walmart changed the flow.
        # Don't silently use the locally-minted nonce — that's exactly the
        # PHONE_VELOCITY_CHECK_INKIRU_FAILED scenario. Bail with a clear error.
        LOG.error(
            f"could not resolve SSO from chain (final={final_url[:120]}); "
            f"refusing to fall back to a locally-minted nonce — that path "
            f"deterministically PHONE_VELOCITY_CHECK_INKIRU_FAILEDs"
        )
        return SignUpResult(
            success=False,
            error_code="SSO_CHAIN_FAILED",
            error_message=(
                f"chain ended on {final_url[:200]}, expected "
                f"identity.walmart.com/account/login with code_challenge+state"
            ),
        )

    # The /account/login HTML is what the Akamai solver inspects for the
    # sensor script URL — the SPA serves the same bundle from /login and
    # /signup so this is fine.
    page_html = await auth_resp.text()

    # Cosmetic sub-resource fetches a real Chrome would fire while rendering
    # /account/login: PX init.js (identity tenant), snr.js, partytown,
    # NREUM, favicon. The PX init.js fetch is the load-bearing one — it
    # sets `_px3` / `_pxvid` / `pxcts` for identity.walmart.com that
    # subsequent GraphQL POSTs are checked against.
    LOG.info("firing identity.walmart.com sub-resource fetches")
    await _fire_login_page_cosmetics(client, sso, user_agent=chosen_ua)

    # Look up exit IP if not supplied — Hyper sensor needs it.
    if client_ip is None:
        client_ip = await _get_exit_ip(client)
        if client_ip is None:
            LOG.error("could not determine exit IP via api.ipify.org")
            return SignUpResult(
                success=False,
                error_code="HTTP_TRANSPORT",
                error_message="exit IP lookup failed",
            )
        LOG.info(f"exit IP: {client_ip}")

    # Solve Akamai (populates _abck via sensor data POSTs). UA matches the
    # session-bound chosen_ua so any cookies it mints are parity-valid.
    try:
        akamai_ctx = AkamaiContext(
            proxy=proxy,
            user_agent=chosen_ua,
            client=client,
            jar=client.cookie_jar,
            page_url=sso.page_url(),
            page_html=page_html,
            client_ip=client_ip,
            accept_language=session_accept_language,
        )
        await akamai_solver(akamai_ctx)
    except NotImplementedError as e:
        LOG.info(f"Akamai solver placeholder used — skipping: {e}")
    except Exception as e:
        # Non-fatal: Walmart's deployment may not use standard Akamai-Web (no `_abck`
        # observed in browser). Continue to PX and try the SignUp anyway.
        LOG.warning(f"Akamai solver raised, continuing without _abck: {e!r}")

    # Fire the SPA pre-flight sequence in the same order the qemu Chrome 109
    # bot capture did:
    #
    #   /account/login phase (the chain just landed us here):
    #     - CCM bootstrap (GET /orchestra/api/ccm/v3/bootstrap)
    #     - shippingCountryList V1 (POST /orchestra/idp/graphql)
    #     - snr sensor (POST /si/elh9ie/obs — AES-256-GCM, key reversed from snr.js)
    #     - GetLoginOptions (email pre-flight)
    #
    #   /account/signup phase (no synthetic beacon — see note below):
    #     - getSignUpModule (page-content fetch)
    #     - shippingCountryListV2
    #     - SignUp (handled by _signup_post_loop below)
    #
    # NOTE on the removed synthetic /signup beacon: in the qemu trace the SPA
    # fires a `GET /account/signup?…` with `synthetic-request-for-logging: 1`
    # right after GetLoginOptions returns "user-not-registered", to tell the
    # edge-side risk engine "user has now route-changed to /signup". When we
    # added that as `_get_synthetic_signup_route` (entry experiment 2026-05-06
    # 04:11), getSignUpModule and everything after started 412'ing with
    # PXu6b0qd2S `/blocked`. The bare wreq beacon doesn't carry the JS-driven
    # context PX expects, so PX flags it and tightens enforcement on every
    # subsequent request. Skipping the beacon — getSignUpModule by itself is
    # enough of an "I'm on /signup" signal because its `wm_page_url` already
    # references the /signup URL.
    await _get_ccm_bootstrap(
        client, sso,
        user_agent=chosen_ua,
        device_profile_ref_id=chosen_drfdi,
        accept_language=session_accept_language,
        dpr=session_dpr,
    )
    await _post_shipping_country_list(
        client, sso,
        user_agent=chosen_ua,
        device_profile_ref_id=chosen_drfdi,
        accept_language=session_accept_language,
        dpr=session_dpr,
    )
    # PerimeterX init beacon — runs PX's canonical init.js in a Node+jsdom
    # subprocess, captures the URL it constructs, fires it from wreq with
    # the same cookie jar that goes to the SignUp POST. See
    # `flows/walmart_px.py` for the runner.
    #
    # The qemu trace shows ~125 drfdisvc.walmart.com beacons across a
    # session; we currently fire only the FIRST one. If INKIRU gates on
    # beacon presence (any number > 0), this is enough. If it gates on
    # volume / chunk-script telemetry, we'll need the next iteration:
    # capture and replay the chunk script's outbound traffic too.
    await _fire_px_init_beacon(client, sso, user_agent=chosen_ua)
    await _post_si_obs(
        client, sso,
        user_agent=chosen_ua,
        accept_language="en-US,en;q=0.9",
        dpr=session_dpr,
    )
    is_registered = await _post_get_login_options(
        client, task_info, sso,
        user_agent=chosen_ua,
        device_profile_ref_id=chosen_drfdi,
        accept_language=session_accept_language,
        dpr=session_dpr,
    )
    if is_registered is True:
        # Walmart already has this email — the SignUp mutation will return
        # `EMAIL_ALREADY_SET`. Skip the rest of the warm-up and the PX solve
        # so we don't burn money / cycles on a guaranteed permanent failure.
        # `walmart_runner.PERMANENT_EMAIL_FAILURE_CODES` will catch this code
        # and add the address to taken_emails.txt.
        return SignUpResult(
            success=False,
            error_code='EMAIL_ALREADY_SET',
            error_message='detected via GetLoginOptions pre-flight',
            user_agent=chosen_ua,
            accept_language=session_accept_language,
            dpr=session_dpr,
        )
    # NREUM beacon — the qemu run fires ~6 of these between GetLoginOptions
    # and the /signup route change. Fire one as a low-cost activity signal.
    await _fire_rum_beacon(
        client, user_agent=chosen_ua, referer=sso.login_page_url(),
    )
    # Synthetic /account/signup route-change beacon. The qemu SPA emits this
    # right before getSignUpModule when its client-side router transitions
    # /login → /signup. We disabled this earlier when it appeared correlated
    # with PX 412s, but that was masking a UA-parity bug; re-enabling now
    # that chosen_ua flows through everything.
    await _get_synthetic_signup_route(
        client, sso,
        user_agent=chosen_ua,
        accept_language="en-US,en;q=0.9",
        dpr=session_dpr,
    )
    # Identity favicon fetch fires on every route change in the qemu trace.
    await _fire_static_get(
        client,
        "https://identity.walmart.com/favicon.ico",
        user_agent=chosen_ua,
        referer=sso.page_url(),
        accept="image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8",
        sec_fetch_dest="image",
        sec_fetch_mode="no-cors",
        sec_fetch_site="same-origin",
    )
    await _post_get_signup_module(
        client, sso,
        user_agent=chosen_ua,
        device_profile_ref_id=chosen_drfdi,
        accept_language=session_accept_language,
        dpr=session_dpr,
    )
    await _post_shipping_country_list_v2(
        client, sso,
        user_agent=chosen_ua,
        device_profile_ref_id=chosen_drfdi,
        accept_language=session_accept_language,
        dpr=session_dpr,
    )
    # Idle gap before SignUp — the qemu trace shows ~27 seconds between
    # shippingCountryListV2 and the SignUp POST (the human filling out
    # the form). Splitting this into two RUM beacons separated by a
    # short async sleep gives INKIRU a "user is active on the page"
    # heartbeat instead of an instant-fire SignUp that screams scripted.
    # Capped to 3s + 3s to keep wall-clock reasonable; INKIRU appears to
    # care more about *some* gap than *exact* timing.
    await _fire_rum_beacon(
        client, user_agent=chosen_ua, referer=sso.page_url(),
    )
    await asyncio.sleep(3)
    await _fire_rum_beacon(
        client, user_agent=chosen_ua, referer=sso.page_url(),
    )
    await asyncio.sleep(3)

    return await _signup_post_loop(
        client=client,
        task_info=task_info,
        sso=sso,
        proxy=proxy,
        px_solver=px_solver,
        initial_user_agent=chosen_ua,
        device_profile_ref_id=chosen_drfdi,
        accept_language=session_accept_language,
        dpr=session_dpr,
        # We just solved PX above; reuse those cookies on attempt 1. If
        # SignUp 412s, the loop re-solves on retry.
        skip_first_px_solve=True,
    )


async def _signup_post_loop(
    *,
    client: Client,
    task_info: TaskInfo,
    sso: WalmartSSOContext,
    proxy: str | None,
    px_solver: PXSolverFn,
    initial_user_agent: str = WALMART_MOBILE_UA,
    device_profile_ref_id: str | None = None,
    skip_first_px_solve: bool = False,
    accept_language: str = "en-US",
    dpr: str = "2.625",
) -> SignUpResult:
    """PX solve + signup POST, retried as a unit when Walmart serves a /blocked
    response (412 with `redirectUrl:/blocked` and `g=b`). Re-solving gives us a
    fresh _px3/pxvid/pxcts triple, which sometimes passes when the previous one
    didn't — the per-cookie risk score isn't deterministic on flagged-IP scenarios.

    `initial_user_agent` is the UA we send on attempt 1; subsequent attempts
    use whatever UA Parallax actually issued the cookie against (read back from
    `PXContext.chosen_user_agent`).

    `device_profile_ref_id` is the TMX session id minted by the SPA in the warm-
    up phase. Pass it through from `WarmSession.device_profile_ref_id` so the
    SignUp POST's header matches the value TMX has profiled. None → random
    fallback (rejected by Walmart).

    `skip_first_px_solve` (hybrid mode): when True, attempt 1 uses whatever PX
    cookies are already in the jar (typically from a patchright warm-up). Only
    on a 412 retry do we invoke Parallax. This avoids the UA-binding mismatch
    where Parallax issues `_px3` for a randomly-chosen Android device while
    TMX profiled with a different one — Walmart 412s the parity check.
    """
    body = _build_signup_body(task_info, sso)
    body_bytes = json.dumps(body, separators=(',', ':')).encode()

    result: SignUpResult | None = None
    chosen_ua: str = initial_user_agent
    for px_attempt in range(1, MAX_SIGNUP_PX_RETRIES + 1):
        do_px_solve = not (px_attempt == 1 and skip_first_px_solve)
        if do_px_solve:
            try:
                px_ctx = PXContext(
                    proxy=proxy,
                    user_agent=chosen_ua,
                    jar=client.cookie_jar,
                    page_url=sso.page_url(),
                )
                await px_solver(px_ctx)
                # Echo Parallax's UA on the next attempt so the SignUp POST's
                # UA matches the UA the freshly-minted `_px3` cookie was bound
                # to. The previous policy (keep our own random_mobile_ua on
                # the wire) deliberately accepted UA-vs-cookie parity drift
                # because INKIRU's mobile gate was the tighter constraint.
                # That trade-off was reversed on 2026-05-06 once snr was
                # solved and PX became the dominant blocker; with full UA
                # parity we expect both gates to pass.
                if px_ctx.chosen_user_agent:
                    chosen_ua = _clean_px_chosen_ua(px_ctx.chosen_user_agent)
            except NotImplementedError as e:
                LOG.info(f"PX solver placeholder used — skipping: {e}")
            except Exception as e:
                LOG.exception(f"PX solver raised: {e!r}")
                return SignUpResult(
                    success=False,
                    error_code="PX_SOLVER_ERROR",
                    error_message=str(e)[:500],
                )
        else:
            LOG.info(
                f"signup attempt {px_attempt}: using warm-session PX cookies "
                f"(no Parallax call)"
            )

        # Re-build headers per attempt — correlation_id, traceparent rotate so
        # the second POST doesn't look like a literal replay of the first. UA +
        # sec-ch-ua come from Parallax. device_profile_ref_id stays constant
        # across retries — the TMX session it points to was minted once.
        headers, orig_header_map = _build_headers(
            sso,
            user_agent=chosen_ua or None,
            device_profile_ref_id=device_profile_ref_id,
            accept_language=accept_language,
            dpr=dpr,
        )
        headers["content-length"] = str(len(body_bytes))

        LOG.info(
            f"signup attempt {px_attempt}/{MAX_SIGNUP_PX_RETRIES} for "
            f"{task_info.email!r}"
        )
        resp = await send_request(
            client,
            headers=headers,
            url=WALMART_GRAPHQL_URL,
            method='POST',
            data=body_bytes,
            orig_header_map=orig_header_map,
            return_resp=True,
            log=LOG,
            # Accept these statuses without an error log so we own status handling.
            good_statuses=[200, 400, 401, 403, 412, 456],
        )
        if resp is None:
            LOG.error(f"transport failure on signup for {task_info.email!r}")
            return SignUpResult(
                success=False,
                error_code="HTTP_TRANSPORT",
                error_message="send_request returned None",
            )
        status = resp.status.as_int()
        body_text = await resp.text()
        result = _parse_signup_response(status, body_text)
        if result.success:
            result.user_agent = chosen_ua or WALMART_MOBILE_UA
            result.accept_language = accept_language
            result.dpr = dpr
            LOG.info(
                f"signup OK for {task_info.email!r} on attempt {px_attempt} — "
                f"receipt_id={result.receipt_id} channel={result.otp_channel}"
            )
            return result

        is_px_block = status == 412 and any(m in body_text for m in PX_BLOCK_MARKERS)
        if not is_px_block:
            LOG.error(
                f"signup FAIL (non-PX) for {task_info.email!r} on attempt "
                f"{px_attempt} — code={result.error_code} "
                f"msg={result.error_message!r}"
            )
            return result

        LOG.warning(
            f"signup attempt {px_attempt}/{MAX_SIGNUP_PX_RETRIES}: PX-blocked "
            f"(412 g=b) for {task_info.email!r} — re-solving and retrying"
        )

    # Fell out of the loop — PX-blocked on every attempt.
    LOG.error(
        f"signup FAIL for {task_info.email!r} — PX-blocked on all "
        f"{MAX_SIGNUP_PX_RETRIES} attempts"
    )
    return result if result is not None else SignUpResult(
        success=False,
        error_code="PX_BLOCKED",
        error_message=f"blocked on all {MAX_SIGNUP_PX_RETRIES} PX retries",
    )


async def submit_otp(
    client: Client,
    task_info: TaskInfo,
    sso: WalmartSSOContext,
    otp_code: str,
    user_agent: str | None = None,
    accept_language: str = "en-US",
    dpr: str = "2.625",
) -> SignUpResult:
    """Submit the email OTP to finalize signup.

    Reuses cookies (including `_px3` from the prior PX solve) accumulated on `client`'s
    Jar. Fires ONE POST to /orchestra/idp/graphql. No retry. Returns a SignUpResult with
    `auth_code` + `identity_token` populated on success.

    `user_agent` should be the UA Parallax used on the initial SignUp call so PX
    cookie parity is preserved across the OTP step.
    """
    page_url = sso.verify_page_url()
    headers, orig_header_map = _build_headers(
        sso, page_url=page_url, user_agent=user_agent,
        accept_language=accept_language, dpr=dpr,
    )
    body = _build_otp_submission_body(task_info, sso, otp_code)
    body_bytes = json.dumps(body, separators=(',', ':')).encode()
    headers["content-length"] = str(len(body_bytes))

    LOG.info(f"OTP submit for {task_info.email!r} (code={otp_code})")
    resp = await send_request(
        client,
        headers=headers,
        url=WALMART_GRAPHQL_URL,
        method='POST',
        data=body_bytes,
        orig_header_map=orig_header_map,
        return_resp=True,
        log=LOG,
        good_statuses=[200, 400, 401, 403, 456],
        tries=1,
    )
    if resp is None:
        LOG.error(f"transport failure on OTP submit for {task_info.email!r}")
        return SignUpResult(
            success=False,
            error_code="HTTP_TRANSPORT",
            error_message="send_request returned None",
        )
    status = resp.status.as_int()
    body_text = await resp.text()
    result = _parse_otp_submission_response(status, body_text)
    if result.success:
        token_preview = (result.auth_code or result.identity_token or '')[:12]
        LOG.info(
            f"OTP submit OK for {task_info.email!r} — "
            f"auth_code={token_preview}... cid={result.cid}"
        )
    else:
        LOG.error(
            f"OTP submit FAIL for {task_info.email!r} — "
            f"code={result.error_code} msg={result.error_message!r}"
        )
    return result


async def run_full_signup(
    client: Client,
    task_info: TaskInfo,
    sso: WalmartSSOContext,
    proxy: str | None,
    *,
    warm_session: WarmSession | None = None,
) -> SignUpResult:
    """End-to-end signup: SignUp mutation → OTP email fetch → OTP submission.

    Returns the OTP-submission SignUpResult (with `auth_code` populated) on full
    success, or the first failing intermediate result.

    `warm_session` (recommended): the patchright-driven Chrome warm-up output
    from `flows.walmart_browser.warm_walmart_session()`. When supplied, the
    signup uses real cookies + real device_profile_ref_id captured from a TMX-
    profiled browser session — Walmart's risk backend recognizes them. Without
    it, the signup is virtually guaranteed to 412 because TMX has no record
    of our random device_profile_ref_id.
    """
    if warm_session is not None:
        # The warm_session pinned its own SSO context; honor it.
        sso = warm_session.sso
    initial = await signup_until_otp(
        client, task_info, sso=sso, proxy=proxy, warm_session=warm_session
    )
    # Email OTP / IMAP verification removed — first successful SignUp is enough.
    return initial


async def write_pending_otp_row(
    task_info: TaskInfo,
    sso: WalmartSSOContext,
    result: SignUpResult,
    proxy: str | None,
) -> None:
    """Append a pending-OTP row so the next phase (verifyToken) can resume."""
    async with WRITE_SEM:
        new_file = not PENDING_OTP_CSV.exists()
        PENDING_OTP_CSV.parent.mkdir(parents=True, exist_ok=True)
        with PENDING_OTP_CSV.open('a', encoding='utf-8', newline='') as f:
            writer = csv.writer(f)
            if new_file:
                writer.writerow(PENDING_OTP_CSV_HEADER)
            writer.writerow([
                task_info.email,
                task_info.password,
                task_info.first_name,
                task_info.last_name,
                result.receipt_id,
                result.otp_operation,
                result.otp_channel,
                sso.state,
                sso.verifier,
                sso.challenge,
                proxy or '',
                int(time.time()),
            ])
