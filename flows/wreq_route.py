"""Route every browser request through a wreq.Client so the server-side TLS
fingerprint (JA4) matches Android Chrome 109 instead of the installed Chrome
on this host. Spec: docs/superpowers/specs/2026-05-08-walmart-wreq-tls-proxy-design.md.

The module exposes one public function, `attach_wreq_route`. It owns a single
`wreq.Client` for the lifetime of the playwright context and intercepts every
HTTP request via `context.route('**/*', ...)`. WebSocket upgrades are blocked
(fulfilled 403); errors are surfaced as 502 fulfills (never `route.continue_()`,
which would leak the browser's native TLS).
"""
from __future__ import annotations

import datetime
from urllib.parse import urlparse

from playwright.async_api import BrowserContext
from wreq import Client, Emulation, Method, OrigHeaderMap, Proxy
from wreq.redirect import Policy

from utils.custom_log_format import logger

LOG = logger(name='WREQ_ROUTE')

# String → wreq.Emulation enum. The spec uses string profile names ("chrome_109_android")
# so this layer can swap profiles at runtime without bumping wreq imports up to
# the call sites. wreq has no Android-specific Chrome 109 variant — `Chrome109` is
# the closest TLS shape we can produce. UA-CH (sent in headers, not TLS) carries
# the Android claim; JA4 only encodes TLS-level params.
_PROFILE_MAP: dict[str, Emulation] = {
    'chrome_109_android': Emulation.Chrome109,
    'chrome_109':         Emulation.Chrome109,
    'chrome_120':         Emulation.Chrome120,
    'chrome_128':         Emulation.Chrome128,
}


def _build_proxy(proxy_url: str | None) -> Proxy | None:
    """Convert a `http://user:pass@host:port` URL into a wreq.Proxy. Returns
    None for None/empty input."""
    if not proxy_url:
        return None
    u = urlparse(proxy_url)
    if not u.hostname:
        return None
    # wreq.Proxy.all takes a URL string. We rebuild it from urlparse to
    # normalize the scheme/port and to avoid passing a malformed input.
    rebuilt = f"{u.scheme or 'http'}://"
    if u.username:
        # Quote-as-is — proxy creds are typically ASCII.
        rebuilt += f"{u.username}"
        if u.password:
            rebuilt += f":{u.password}"
        rebuilt += '@'
    rebuilt += f"{u.hostname}"
    if u.port:
        rebuilt += f":{u.port}"
    return Proxy.all(rebuilt)


def _build_client(profile: str, proxy_url: str | None) -> Client:
    """Construct a wreq.Client with the named impersonation profile + proxy.

    `tls_verify=False` matches the existing browser launch arg
    `--ignore-certificate-errors`, so the residential proxy's MITM-shaped
    certificate (if any) doesn't break our forwarded requests.
    """
    if profile not in _PROFILE_MAP:
        raise ValueError(
            f'unknown wreq profile {profile!r}; '
            f'known: {sorted(_PROFILE_MAP)}'
        )
    proxy_obj = _build_proxy(proxy_url)
    # wreq.Client.proxies expects a sequence of Proxy objects, not a bare
    # one — passing a single Proxy raises
    # `TypeError: argument 'kwds': 'Proxy' object is not an instance of 'Sequence'`.
    return Client(
        emulation=_PROFILE_MAP[profile],
        proxies=[proxy_obj] if proxy_obj else None,
        tls_verify=False,
        timeout=datetime.timedelta(seconds=30),
    )


# Headers Playwright reports that wreq must NOT receive verbatim:
# - Pseudo-headers (`:method`, `:authority`, `:path`, `:scheme`) are HTTP/2
#   protocol-level, not application-level. wreq generates these itself.
# - `host` is HTTP/1.1's pseudo-equivalent. wreq derives it from the URL.
# - `content-length` is computed by wreq from the body it actually sends.
#   Forwarding the browser's value can race the body the browser provides.
# - `connection` is HTTP/1.1 hop-by-hop. HTTP/2 forbids it; wreq drops it
#   on H2 anyway, but we strip it so HTTP/1.1 paths don't leak it either.
_DROP_HEADERS = frozenset({
    ':method', ':authority', ':path', ':scheme',
    'host', 'content-length', 'connection',
})


# Headers we strip from the browser's reported set and replace with our
# spoofed Android Chrome 109 values. Playwright's `request.headers_array()`
# returns the page's INTENT headers — pre-CDP-override — which means the
# host's installed Chrome's Client-Hints (e.g., Chrome 147) leak through
# unchanged. Strip + replace so PX/snr/INKIRU see the same Chrome 109
# UA-CH values that `navigator.userAgentData` returns in JS.
#
# The values must align with:
# - flows/walmart_browser.py::_build_user_agent_metadata (CDP UA override)
# - flows/stealth.js UA_CH_BRANDS / UA_CH_FULL_VERSION_LIST (JS spoof)
# - The UA string passed to context = browser.new_context(user_agent=...)
_DROP_AND_SPOOF_HEADERS = frozenset({
    'sec-ch-ua',
    'sec-ch-ua-mobile',
    'sec-ch-ua-platform',
    'sec-ch-ua-platform-version',
    'sec-ch-ua-full-version',
    'sec-ch-ua-full-version-list',
    'sec-ch-ua-arch',
    'sec-ch-ua-bitness',
    'sec-ch-ua-model',
    'sec-ch-ua-wow64',
    'sec-ch-ua-form-factors',
    'device-memory',
    'sec-ch-device-memory',
})

_UA_CH_SPOOF: dict[str, str] = {
    'sec-ch-ua': '"Not_A Brand";v="99", "Google Chrome";v="109", "Chromium";v="109"',
    'sec-ch-ua-mobile': '?1',
    'sec-ch-ua-platform': '"Android"',
    'sec-ch-ua-platform-version': '"13"',
    'sec-ch-ua-full-version': '"109.0.5414.123"',
    'sec-ch-ua-full-version-list':
        '"Not_A Brand";v="99.0.0.0", '
        '"Google Chrome";v="109.0.5414.123", '
        '"Chromium";v="109.0.5414.123"',
    'sec-ch-ua-arch': '""',
    'sec-ch-ua-bitness': '""',
    'sec-ch-ua-model': '"sdk_gphone64_x86_64"',
    'sec-ch-ua-wow64': '?0',
    'sec-ch-ua-form-factors': '"Mobile"',
    'device-memory': '8',
    'sec-ch-device-memory': '8',
}


def _filter_headers(headers_array: list[dict]) -> list[tuple[str, str]]:
    """Convert Playwright's `request.headers_array()` (a list of
    `{"name": str, "value": str}` dicts) into an ordered list of
    `(lower-name, value)` tuples.

    Strips HTTP/2 pseudo-headers and the application-level fields wreq must
    compute itself. Also strips Client-Hints (sec-ch-ua-*, device-memory)
    and replaces the first sec-ch-ua occurrence with our spoofed Android
    Chrome 109 set — Walmart's edge sees a coherent UA-CH story, not the
    host's installed Chrome 147 leaking through.

    Order is preserved verbatim where possible — wreq's `OrigHeaderMap`
    replays the same order on the wire, which preserves header-fingerprint
    shape PX/INKIRU may cross-check. Spoofed CH headers are appended at
    the position of the first stripped one (so a fresh request sees them
    in the same approximate slot real Chrome would put them).
    """
    out: list[tuple[str, str]] = []
    spoof_inserted = False
    for entry in headers_array:
        name = entry.get('name', '').lower()
        if not name or name in _DROP_HEADERS:
            continue
        if name in _DROP_AND_SPOOF_HEADERS:
            if not spoof_inserted:
                # Insert the full spoof set at the position of the first
                # stripped header. Insert order = dict order = spec order
                # roughly matching what real Chrome sends.
                for sname, svalue in _UA_CH_SPOOF.items():
                    out.append((sname, svalue))
                spoof_inserted = True
            continue
        out.append((name, entry.get('value', '')))
    if not spoof_inserted:
        # Browser sent zero CH headers. Append our spoof at the end so
        # Walmart still sees a coherent UA-CH set even on bare requests.
        for sname, svalue in _UA_CH_SPOOF.items():
            out.append((sname, svalue))
    return out


def _response_headers_for_fulfill(resp_headers) -> dict[str, str]:
    """Translate wreq response headers (an iterable of `(name, value)` items
    where the same name may appear multiple times for `Set-Cookie`) into the
    `dict[str, str]` form `route.fulfill(headers=...)` accepts.

    For headers that legitimately appear more than once — `set-cookie` is the
    only one Walmart cares about — we join values with `\\n`. Chromium's
    cookie parser accepts newline-joined Set-Cookie values as if they were
    separate headers (verified empirically; documented in
    https://chromium-review.googlesource.com/c/chromium/src/+/2204679).

    For other repeated headers (rare; e.g. `vary`), a comma-join is the HTTP
    spec's general fallback. We use that for everything except set-cookie.
    """
    out: dict[str, list[str]] = {}
    for name, value in resp_headers:
        lname = name.lower() if isinstance(name, str) else name.decode().lower()
        sval = value if isinstance(value, str) else value.decode('latin-1')
        out.setdefault(lname, []).append(sval)
    flat: dict[str, str] = {}
    for k, vs in out.items():
        if k == 'set-cookie':
            flat[k] = '\n'.join(vs)
        elif len(vs) == 1:
            flat[k] = vs[0]
        else:
            flat[k] = ', '.join(vs)
    return flat


async def attach_wreq_route(
    context: BrowserContext,
    *,
    profile: str = 'chrome_109_android',
    proxy_url: str | None = None,
) -> None:
    """Install a context-wide route handler that proxies every HTTP request
    through a wreq.Client configured with the given Chrome impersonation
    profile. WebSocket upgrades are blocked (403); wreq errors return 502.

    Call once after `context = await browser.new_context(...)` and before
    `context.add_init_script(...)`. Idempotent at the page level (route is
    installed at context level, applies to all current and future pages).
    """
    client = _build_client(profile, proxy_url)

    # Detach the client when the context closes so we don't leak HTTP
    # connections after the browser is torn down.
    def _on_close():
        try:
            client.close()
        except Exception as e:
            LOG.debug(f'wreq.Client.close() raised: {e!r}')
    context.on('close', lambda *_: _on_close())

    async def _handle_route(route, request):
        # WebSocket upgrade — Playwright's context.route() doesn't see WS
        # frames, but the Upgrade-handshake HTTP request does fire here.
        # Block it so the browser can't fall back to its native TLS.
        upgrade = (await request.header_value('upgrade') or '').lower()
        if upgrade == 'websocket':
            try:
                await route.fulfill(
                    status=403,
                    headers={'content-type': 'text/plain'},
                    body=b'wreq_route: websockets are blocked',
                )
            except Exception as e:
                LOG.debug(f'route.fulfill(403 ws) raised: {e!r}')
            return

        # Build the ordered header list the browser sent.
        try:
            headers_array = await request.headers_array()
        except Exception as e:
            LOG.warning(f'request.headers_array() raised: {e!r}')
            await _fulfill_502(route, f'headers_array failed: {e!r}')
            return

        ordered = _filter_headers(headers_array)
        # Build wreq's OrigHeaderMap to preserve order (and the same casing
        # the browser used — wreq lowercases names internally but H2 wire
        # ordering follows what we insert here).
        orig = OrigHeaderMap()
        headers_dict: dict[str, str] = {}
        for name, value in ordered:
            orig.insert(name)
            # `headers_dict` is what wreq looks up values from; OrigHeaderMap
            # only controls ordering. Using a plain dict here is OK because
            # the browser never sends duplicate header names on a single
            # request (Cookie is concatenated by Chromium before send).
            headers_dict[name] = value

        method = request.method
        body = request.post_data_buffer  # bytes | None
        # wreq.Client.request expects a Method enum, not a string. Direct
        # construction (`Method('GET')`) is rejected; attribute access
        # (`Method.GET`) is the only supported path.
        try:
            method_enum = getattr(Method, method.upper())
        except AttributeError:
            LOG.warning(f'unknown HTTP method {method!r}; falling through to 502')
            await _fulfill_502(route, f'unsupported method: {method!r}')
            return

        try:
            resp = await client.request(
                method_enum, request.url,
                headers=headers_dict,
                body=body,
                default_headers=False,
                orig_headers=orig,
                redirect=Policy.none(),  # the browser handles redirects itself
            )
        except Exception as e:
            LOG.warning(f'wreq {method} {request.url[:120]} raised: {e!r}')
            await _fulfill_502(route, f'wreq error: {e!r}')
            return

        # Pull body + headers off the wreq response and pass through.
        try:
            resp_body = await resp.bytes()
        except Exception as e:
            LOG.warning(f'resp.bytes() raised: {e!r}')
            await _fulfill_502(route, f'resp.bytes() failed: {e!r}')
            return

        try:
            await route.fulfill(
                status=resp.status.as_int(),
                headers=_response_headers_for_fulfill(resp.headers),
                body=resp_body,
            )
        except Exception as e:
            LOG.debug(f'route.fulfill raised: {e!r}')

    async def _fulfill_502(route, msg: str) -> None:
        try:
            await route.fulfill(
                status=502,
                headers={'content-type': 'text/plain'},
                body=msg.encode('utf-8', errors='replace')[:4096],
            )
        except Exception as e:
            LOG.debug(f'route.fulfill(502) raised: {e!r}')

    await context.route('**/*', _handle_route)
    LOG.info(
        f'wreq route attached (profile={profile!r}, '
        f'proxy={"set" if proxy_url else "none"})'
    )
