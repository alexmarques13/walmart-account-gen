"""Walmart `/si/{tenant}/obs` snr-sensor body builder.

Recovered protocol (see notes/snr/ for the full deobfuscation).

Wire format:
    body = "KAUHEVKF" + base64(IV(12) || ciphertext || tag(16))

  - "KAUHEVKF" is a literal 8-char ASCII prefix (base64-aligned). The first
    6 bytes of `base64-decode(body)` are the constant magic
    `0x28 0x05 0x07 0x11 0x52 0x85`.
  - IV is 12 random bytes per call.
  - Ciphertext is AES-256-GCM(key=SNR_AES_KEY, iv=IV, plaintext=JSON.stringify(payload)).
  - Tag is the 16-byte GCM authentication tag (cryptography appends it to the
    ciphertext output, matching WebCrypto's behavior).

The key was hardcoded into the snr.js bundle as a 32-char ASCII string. It
will rotate when Walmart redeploys the bundle — when that happens, re-run
`notes/snr/01_extract_strings.js` and `02_substitute.py` against the new
snr.js, then look at the program prologue (line 8 of snr.beauty.js) for
`_0x3c2c63['kd'] = ...('<NEW_KEY>')`.

Plaintext shape: ~210-line JSON of browser-fingerprint state. We use a
captured plaintext as a template and substitute session-specific fields
(UA, page URL, viewport, timestamps, sec-ch-ua brands). Fields that are
hard or impossible to fake from wreq (canvas / WebGL / font widths) are
kept from the template — a real-Chrome-on-Android-emulator capture, which
is plausible-enough for INKIRU. If Walmart starts cross-checking these
against the UA we present, this strategy stops working.
"""
from __future__ import annotations

import copy
import json
import re
import secrets
import time
import uuid
from datetime import datetime
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from utils.root import get_project_root

# --- Wire-format constants -----------------------------------------------

# AES-256 key (32 ASCII bytes). Hardcoded in snr.js. Rotates with bundle redeploys.
SNR_AES_KEY = b'abC3UuT0Yte5FBGN2F6cQu0pegMgCMpr'

# Literal ASCII prefix prepended to the base64'd payload. base64-aligned (8 chars
# = 6 bytes), so the concat with btoa(...) produces a continuous valid base64 string.
SNR_TKD_PREFIX = 'KAUHEVKF'

# Tenant baked into the bundle. The URL path includes it: /si/elh9ie/obs.
SNR_TENANT_ID = 'elh9ie'

# Bundle version string (the `v_t` field). Format from snr.js:
#     "v9_c8" + "-" + Date.toLocaleDateString() + "-" + Date.toLocaleTimeString()
SNR_VERSION_PREFIX = 'v9_c8'

# AES-GCM standard nonce length (matches the 12 in `new Uint8Array(0xc)`).
SNR_IV_LEN = 12


def _payload_template() -> dict:
    """Load the captured plaintext template. Read each call so callers can
    safely mutate without poisoning the shared template."""
    path = Path(get_project_root()) / 'notes' / 'snr' / 'sample-obs-plaintext.json'
    return json.loads(path.read_text(encoding='utf-8'))


# --- Encryption primitives -----------------------------------------------

def encrypt_snr(plaintext: bytes, *, iv: bytes | None = None,
                key: bytes = SNR_AES_KEY, prefix: str = SNR_TKD_PREFIX) -> str:
    """Encrypt a plaintext payload into the snr.js wire format.

    Returns the body string ready to POST as request body. Generates a fresh
    random IV unless one is supplied (testing only).
    """
    if iv is None:
        iv = secrets.token_bytes(SNR_IV_LEN)
    elif len(iv) != SNR_IV_LEN:
        raise ValueError(f'iv must be {SNR_IV_LEN} bytes, got {len(iv)}')
    aes = AESGCM(key)
    ct_with_tag = aes.encrypt(iv, plaintext, associated_data=None)
    import base64
    inner = base64.b64encode(iv + ct_with_tag).decode('ascii')
    return prefix + inner


def decrypt_snr(body: str, *, key: bytes = SNR_AES_KEY,
                prefix: str = SNR_TKD_PREFIX) -> bytes:
    """Inverse of `encrypt_snr` — useful for unit-testing and for inspecting
    fresh /si/obs captures when the bundle redeploys."""
    if not body.startswith(prefix):
        raise ValueError(f'body does not start with prefix {prefix!r}')
    import base64
    raw = base64.b64decode(body[len(prefix):])
    iv = raw[:SNR_IV_LEN]
    ct_with_tag = raw[SNR_IV_LEN:]
    aes = AESGCM(key)
    return aes.decrypt(iv, ct_with_tag, associated_data=None)


# --- Payload construction ------------------------------------------------

def _ua_chrome_version(user_agent: str) -> str:
    """Pull `109.0.0.0` out of `Chrome/109.0.0.0`. Default to `109.0.5414.123`
    (the captured value) if we can't parse — that gives ufv/fvl a real-looking
    patch revision instead of `109.0.0.0`."""
    m = re.search(r'Chrome/(\d+\.\d+\.\d+\.\d+)', user_agent)
    if m:
        return m.group(1)
    m = re.search(r'Chrome/(\d+)', user_agent)
    if m:
        return f'{m.group(1)}.0.5414.123'
    return '109.0.5414.123'


def _ua_brand_list(user_agent: str) -> list[dict]:
    """Build the navigator.userAgentData.brands array that Chrome would expose.

    For Chrome ≤ 122 the GREASE entry is `"Not_A Brand";v="99"`. For Chrome
    ≥ 130 it's `"Not.A/Brand";v="8"`. Only the brand+version-major precision
    is exposed via `userAgentData.brands` — the full version is in `fvl`
    via `getHighEntropyValues(['fullVersionList'])`.
    """
    full = _ua_chrome_version(user_agent)
    major = full.split('.')[0]
    try:
        major_i = int(major)
    except ValueError:
        major_i = 109
    if major_i <= 122:
        return [
            {'brand': 'Not_A Brand', 'version': '99.0.0.0'},
            {'brand': 'Google Chrome', 'version': full},
            {'brand': 'Chromium', 'version': full},
        ]
    return [
        {'brand': 'Google Chrome', 'version': full},
        {'brand': 'Not.A/Brand', 'version': '8.0.0.0'},
        {'brand': 'Chromium', 'version': full},
    ]


def _format_version_tag(now: datetime | None = None) -> str:
    """Reproduce the snr.js `v_t` field:
       v9_c8 + "-" + Date.toLocaleDateString() + "-" + Date.toLocaleTimeString()

    JS Date.toLocaleDateString in en-US gives `M/D/YYYY` (no zero-padding).
    Date.toLocaleTimeString in en-US gives `H:MM:SS AM/PM` (12-hour).
    """
    if now is None:
        now = datetime.now()
    date = f'{now.month}/{now.day}/{now.year}'
    hour12 = now.hour % 12 or 12
    ampm = 'AM' if now.hour < 12 else 'PM'
    time_s = f'{hour12}:{now.minute:02d}:{now.second:02d} {ampm}'
    return f'{SNR_VERSION_PREFIX}-{date}-{time_s}'


def build_snr_payload(
    *,
    user_agent: str,
    page_url: str,
    accept_language: str = 'en-US',
    timezone: str = 'America/New_York',
    viewport_w: int = 412,
    viewport_h: int = 915,
    inner_h: int = 784,
    dpr: float | str = 2.625,
    rui: str | None = None,
    lsid: str | None = None,
    olsid: str | None = None,
    page_load_ts_ms: int | None = None,
    send_ts_ms: int | None = None,
    template: dict | None = None,
    now: datetime | None = None,
) -> dict:
    """Build a fingerprint-payload dict ready to JSON-stringify and encrypt.

    Starts from the captured-plaintext template and overrides session-specific
    fields. Fields not covered by parameters keep their template values —
    that includes canvas hashes, WebGL info, font widths, and Math.* sanity
    constants. Walmart's INKIRU may flag those if it cross-checks tightly,
    in which case this needs to be paired with a real-Chrome warmup.
    """
    payload = copy.deepcopy(template if template is not None else _payload_template())

    # --- Tenant + version -------------------------------------------------
    payload['i_t'] = SNR_TENANT_ID
    payload['tv'] = _format_version_tag(now=now)

    # --- Identity / session correlation -----------------------------------
    if rui is None:
        rui = str(uuid.uuid4())
    payload['rui'] = rui
    if lsid is None:
        lsid = str(uuid.uuid4())
    if olsid is None:
        olsid = lsid
    payload.setdefault('s', {})
    payload['s']['lsid'] = lsid
    payload['s']['olsid'] = olsid

    # --- Page context -----------------------------------------------------
    payload['pg'] = page_url
    payload['wplh'] = page_url

    # --- Timestamps -------------------------------------------------------
    if page_load_ts_ms is None:
        # ~3s before send_ts to mimic dom-ready → snr-fire latency.
        page_load_ts_ms = int(time.time() * 1000) - 3000
    if send_ts_ms is None:
        send_ts_ms = int(time.time() * 1000)
    payload['dl'] = page_load_ts_ms
    payload['xst'] = send_ts_ms

    # --- UA / client-hint consistency -------------------------------------
    payload.setdefault('b', {})['qa'] = user_agent
    payload['b']['qr'] = accept_language
    payload['b']['ie'] = timezone

    chrome_ver = _ua_chrome_version(user_agent)
    payload.setdefault('d', {})
    payload['d']['fvl'] = _ua_brand_list(user_agent)
    payload['d']['ufv'] = chrome_ver
    payload['d']['ole'] = 'Android' if 'Android' in user_agent else 'unknown'
    # Pull the OS version out of the UA: `Android 13;` → `13.0.0`.
    m = re.search(r'Android (\d+)', user_agent)
    payload['d']['vp'] = f'{m.group(1)}.0.0' if m else '13.0.0'

    # --- Viewport / dpr ---------------------------------------------------
    payload['d']['cn'] = f'{viewport_w}x{viewport_h}'
    payload['d']['ca'] = f'{viewport_w}x{viewport_h}'
    payload['d']['pv1'] = f'{viewport_w}x{inner_h}'
    payload['d']['pv2'] = f'{viewport_w}x{inner_h}'
    payload['d']['rpd'] = str(dpr)

    return payload


def build_snr_body(**kwargs) -> str:
    """One-shot: build payload, JSON-stringify (compact), encrypt, return body."""
    payload = build_snr_payload(**{k: v for k, v in kwargs.items() if k != 'iv'})
    plaintext = json.dumps(payload, separators=(',', ':')).encode('utf-8')
    iv = kwargs.get('iv')
    return encrypt_snr(plaintext, iv=iv)
