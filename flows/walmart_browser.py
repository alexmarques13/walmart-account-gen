"""patchright-driven Walmart warm-up — the JS-required half of the hybrid flow.

Drives patchright's bundled Chromium (no channel= override — Chrome stable
rejects unpacked extensions) through identity.walmart.com/account/signup until:

    1. drfdisvc.walmart.com (LexisNexis ThreatMetrix) has set tmx_guid AND a
       POST to its session-path returned 204 (= TMX gate cleared).
    2. /si/elh9ie/obs (Walmart-proprietary "snr" sensor) has POSTed and
       returned 200.
    3. We've captured the 36-char device_profile_ref_id the SPA mints and
       embeds in the TMX loader URL — that's the same value the SignUp POST's
       device_profile_ref_id header must echo for Walmart to find a TMX session
       record matching it.

We then siphon all cookies + the device_profile_ref_id and hand them to wreq
for the actual SignUp POST. wreq + Parallax handle PerimeterX (the press-and-
hold captcha) — the browser sets only basic-tier _px3, which Parallax then
upgrades.

Why hybrid: TMX has no public solver, Walmart's snr is custom + AES-GCM-
encrypted, and PX press-and-hold is awkward for browsers (timing variability)
but easy for Parallax. So we let the browser do the JS-required gates and let
wreq+Parallax do the rest.

See notes/walmart_browser_signup_flow.md for the full request flow this is
trying to replicate, and notes/walmart_risk_stack.md for what each layer is.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import os
import random
import re
import secrets
import shutil
import string
import time
import uuid
from asyncio import sleep
from dataclasses import dataclass, field
from urllib.parse import urlencode, urlparse

from playwright.async_api import Request, Response, async_playwright, ElementHandle

from flows.walmart_models import (
    SignUpResult,
    WALMART_MOBILE_UA,
    WalmartSSOContext,
    random_accept_language,
    random_dpr,
    random_fingerprint,
    random_mobile_ua,
    random_mobile_viewport,
)
from flows.wreq_route import attach_wreq_route
from pathlib import Path

from utils.custom_log_format import logger
from utils.human_mouse import HumanMouseController
from utils.structs import TaskInfo

_STEALTH_JS = (Path(__file__).parent / 'stealth.js').read_text(encoding='utf-8')

LOG = logger(name='WALMART_BROWSER')

# Defaults — overridable per call.
# 4 minutes lets us run ~15 PX press-and-hold retry cycles before handing
# off (each cycle is ~12s: 7s hold + ~5s wait between attempts). Real users
# sometimes loop on the captcha multiple times before passing — give the
# warmup enough budget to imitate that.
DEFAULT_WARMUP_TIMEOUT_S = 240.0
# TMX needs a few seconds even on a fast connection. Don't hand off before this.
MIN_WARMUP_S = 6.0
# Max wait for the second (OTP-submit) SignUp response before declaring the
# submit blocked. Legit responses land within ~1-15s (max ~30s observed); the
# old code spun against the full 240s session deadline, so a blocked submit
# wasn't recognised until minutes too late. Bail at 45s — comfortably above
# the slowest legit response, ~195s sooner than the session deadline.
POST_SUBMIT_RESPONSE_TIMEOUT_S = 45.0


def _extract_authcode_from_url(url: str) -> str | None:
    """Find a Walmart OAuth authCode in a URL, even when it's nested inside
    a base64-encoded `url=` query param (PX `/blocked?url=...` redirects do
    this). Returns the hex authCode if found, else None.

    Walmart authCodes are 24-40 hex chars in practice — most are 32 but
    we've observed 31-char ones too, so use a flexible length range.
    """
    import base64 as _b64
    import re as _re
    if not url:
        return None
    pat = _re.compile(r'[?&]code=([A-Fa-f0-9]{24,40})')
    # Try the raw URL first
    m = pat.search(url)
    if m:
        return m.group(1).upper()
    # Try base64-decoding any `url=` param (PX blocked redirects pack the
    # original OAuth callback URL into this param)
    url_param = _re.search(r'[?&]url=([A-Za-z0-9+/=_-]+)', url)
    if url_param:
        b64 = url_param.group(1)
        # Pad and try standard + urlsafe variants
        for decode in (_b64.b64decode, _b64.urlsafe_b64decode):
            try:
                padded = b64 + '=' * (-len(b64) % 4)
                decoded = decode(padded).decode('utf-8', errors='replace')
                m = pat.search(decoded)
                if m:
                    return m.group(1).upper()
            except Exception:
                continue
    return None

# Hard-cap concurrent browser launches across the whole process. The runner's
# NUM_CONCURRENT controls worker tasks but every worker calls
# `warm_walmart_session`; without this gate, num_concurrent=N opens N Chromes
# in parallel which can OOM a developer machine. Keep at 1 unless explicitly
# tested otherwise.
_BROWSER_SEM = asyncio.Semaphore(3)


def _build_identity_url() -> str:
    """Build a direct identity.walmart.com login URL with fabricated PKCE
    params, skipping the advertising.walmart.com OAuth-start clickout.

    client_id / tenant_id / redirect_uri / scope / tp are the stable values
    the ads portal passes when initiating its OAuth flow — they identify
    'walmart ads' as the OAuth client to identity. state and code_challenge
    are per-session nonces: identity stores them server-side and only
    validates them at the *callback* token-exchange step, which we never
    reach (we just want the signup form to render and the account to be
    created). Fabricated values are fine for getting past form-render.
    """
    code_verifier = base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b'=').decode('ascii')
    code_challenge = base64.urlsafe_b64encode(
        hashlib.sha256(code_verifier.encode('ascii')).digest()
    ).rstrip(b'=').decode('ascii')
    params = {
        'client_id': 'c4b410cf-8cc6-4316-991c-2f961fe76147',
        'code_challenge': code_challenge,
        'v': '2',
        'redirect_uri': 'https://advertising.walmart.com/signin/walmart/verifyToken',
        'scope': 'openid email offline_access',
        'tenant_id': 'elh9ie',
        'state': str(uuid.uuid4()),
        'tp': 'ads',
    }
    return f'https://identity.walmart.com/account/login?{urlencode(params)}'


@dataclass
class WarmSession:
    """Live state captured from a real Chrome warm-up, ready for wreq handoff."""
    cookies: list[dict]                # raw patchright cookie dicts
    user_agent: str
    device_profile_ref_id: str         # 36-char [a-z0-9]{36}, minted by the SPA
    sso: WalmartSSOContext             # the SSO query params we used (we choose them)
    warm_duration_s: float
    # Per-session client-hint state that the wreq POST must echo so cookies
    # the browser issued under (UA, dpr, accept-language) stay valid. dpr
    # comes from the playwright context's device_scale_factor; accept_language
    # comes from the playwright locale (browser sends it on every request).
    dpr: str = "3.5"
    accept_language: str = "en-US"
    # Diagnostics — if any of these is False at handoff, the warmup may be
    # incomplete and signup is more likely to 412.
    tmx_guid_set: bool = False
    drfdi_post_204_seen: bool = False
    si_obs_200_seen: bool = False
    device_ref_id_captured: bool = False
    # The two SPA queries Walmart cross-references on SignUp: the email
    # pre-flight (typed-email-Enter on /login) and the /signup-page module
    # fetch. Missing either makes the SignUp look like an abnormal sequence.
    get_login_options_seen: bool = False
    get_signup_module_seen: bool = False


@dataclass
class _WarmupSignals:
    """Mutable signals shared between the listeners and the warmup-driver loop.

    The six events correspond to the gating conditions documented in the
    `warm_walmart_session` docstring; px_hold_solved_count is incremented each
    time `_try_solve_px_hold` performs a hold.
    """
    drfdi_204: asyncio.Event = field(default_factory=asyncio.Event)
    si_obs_200: asyncio.Event = field(default_factory=asyncio.Event)
    tmx_guid: asyncio.Event = field(default_factory=asyncio.Event)
    device_ref: asyncio.Event = field(default_factory=asyncio.Event)
    get_login_options: asyncio.Event = field(default_factory=asyncio.Event)
    get_signup_module: asyncio.Event = field(default_factory=asyncio.Event)
    px_hold_solved_count: int = 0
    # Set when GetLoginOptions response indicates the email is already on file.
    # When this fires, the bot can short-circuit out of the warmup loop instead
    # of timing out on /account/signup nav that will never happen (Walmart will
    # redirect to /account/login because the account exists).
    email_already_registered: asyncio.Event = field(default_factory=asyncio.Event)


async def _cancel_jitter(jitter_task: asyncio.Task | None) -> None:
    """Cancel a running jitter task and await its CancelledError. No-op
    if `jitter_task` is None or already done. Safe to call multiple times.
    """
    if jitter_task is None or jitter_task.done():
        return
    jitter_task.cancel()
    try:
        await jitter_task
    except (asyncio.CancelledError, Exception):
        pass


async def _drive_to_signup_page(
    page,
    context,
    *,
    email: str,
    started: float,
    deadline: float,
    signals: _WarmupSignals,
    mouse: HumanMouseController | None = None,
    win_w: int = 1920,
    win_h: int = 1080,
) -> None:
    """Drive the page from initial load through to /account/signup with all
    six warmup sensors settled. Mutates `signals`.

    Caller owns the browser/context/page lifecycle and the network listeners
    (which must be wired to mutate the same `signals` and populate their own
    `captured` dict — e.g. `device_profile_ref_id` is set by the caller's
    `on_request` closure, not by this helper).

    Returns when (a) all six events fire and `MIN_WARMUP_S` has elapsed, or
    (b) `time.time() >= deadline`. Does not raise on deadline — caller checks
    `signals.<event>.is_set()` to decide whether the warmup completed.

    When `mouse` is provided, runs `_idle_cursor_jitter` continuously in
    between SPA state transitions so PX never sees the cursor stationary
    for >1s. Cancelled around typing windows (mouse owns the cursor for the
    deliberate click + per-char type).
    """
    create_account_clicked = False
    email_submitted = False
    # Background cursor jitter — runs between SPA state transitions so PX
    # never sees a stationary cursor for the full warmup loop. Started once
    # at function entry; cancelled around each typing window and restarted
    # after (with warmup=False since the session is already active).
    jitter_task: asyncio.Task | None = None
    if mouse is not None:
        jitter_task = asyncio.create_task(
            _idle_cursor_jitter(mouse, win_w, win_h, warmup=True)
        )
    while time.time() < deadline:
        elapsed = time.time() - started
        if not signals.tmx_guid.is_set():
            jar = await context.cookies()
            if any(c.get('name') == 'tmx_guid' for c in jar):
                signals.tmx_guid.set()
                LOG.info('tmx_guid cookie observed via jar poll')

        # Solve any visible PX press-and-hold challenge first. Skip
        # all other state transitions on the iteration where we just
        # solved one — give PX a moment to mint upgraded cookies
        # and the SPA a moment to advance the page.
        solved_this_iter = False
        try:
            if await _try_solve_px_hold(page):
                signals.px_hold_solved_count += 1
                await asyncio.sleep(1.5)
                solved_this_iter = True
        except Exception as e:
            LOG.debug(f'PX hold poll raised (non-fatal): {e!r}')

        if not solved_this_iter:
            # Advance through Walmart's SPA state machine. Each step
            # only runs once on success; on failure we retry on the
            # next loop iteration (typically because a captcha just
            # blocked it and we need another solve cycle).
            if not create_account_clicked:
                try:
                    # `no_wait_after=True`: the link is an `<a href>`
                    # that triggers a real navigation. Default
                    # behavior waits for nav-to-settle and times out
                    # at 2s even when the click fired correctly,
                    # leaving us in an infinite "pending" loop on
                    # the post-nav page (which has no "Create
                    # Account" text). Treat the click as success
                    # the moment Chromium dispatches it.
                    # await page.click(
                    #     'text=Create Account',
                    #     timeout=2000,
                    #     no_wait_after=True,
                    # )
                    await page.tap('[data-id="header-panel"]')
                    await page.tap('[data-id="popover-item-login/signup"]')
                    LOG.info('clicked "Create Account"')
                    create_account_clicked = True
                    try:
                        await page.wait_for_load_state(
                            'domcontentloaded', timeout=5000,
                        )
                    except Exception:
                        pass
                except Exception as e:
                    LOG.debug(f'Create Account click pending ({e!r})')
            elif not email_submitted:
                # Hand the cursor back to the typing path: cancel jitter
                # before the deliberate click+type, restart after Enter so
                # the page transition to /signup never sees a stationary
                # cursor.
                await _cancel_jitter(jitter_task)
                ok = await _type_email_and_submit(page, email, mouse=mouse)
                if mouse is not None:
                    jitter_task = asyncio.create_task(
                        _idle_cursor_jitter(mouse, win_w, win_h, warmup=False)
                    )
                if ok:
                    email_submitted = True
                    try:
                        # Best-effort wait for /signup nav. If a
                        # captcha pops, we'll catch it on the next
                        # iteration and re-enter the solve path.
                        await page.wait_for_url(
                            '**/account/signup**', timeout=5000,
                        )
                        LOG.info('SPA navigated to /account/signup')
                    except Exception:
                        pass

        # Short-circuit: the email was already registered. Walmart will redirect
        # to /account/login and getSignUpModule will never fire — bail now so the
        # caller can mark the email taken instead of timing out on the full
        # warmup deadline (~240s).
        if signals.email_already_registered.is_set():
            LOG.info('bailing warmup early — email already registered')
            await _cancel_jitter(jitter_task)
            return

        if (
            elapsed >= MIN_WARMUP_S
            and signals.tmx_guid.is_set()
            and signals.drfdi_204.is_set()
            and signals.si_obs_200.is_set()
            and signals.device_ref.is_set()
            and signals.get_login_options.is_set()
            and signals.get_signup_module.is_set()
        ):
            LOG.info(f'all sensors settled after {elapsed:.1f}s')
            await _cancel_jitter(jitter_task)
            return
        await asyncio.sleep(0.5)
    LOG.warning(
        f'warmup deadline reached after {time.time() - started:.1f}s — sensors '
        f'tmx={signals.tmx_guid.is_set()} drfdi={signals.drfdi_204.is_set()} '
        f'siobs={signals.si_obs_200.is_set()} devref={signals.device_ref.is_set()} '
        f'glogin={signals.get_login_options.is_set()} '
        f'gsignup={signals.get_signup_module.is_set()}'
    )
    await _cancel_jitter(jitter_task)


def _parse_proxy_for_patchright(proxy: str | None) -> dict | None:
    """Map our http://user:pass@host:port format to patchright's proxy dict.

    patchright/playwright wants {"server", "username", "password"} separately
    rather than embedded in the URL — Chromium's proxy chain handles them as
    independent fields.
    """
    if not proxy:
        return None
    try:
        u = urlparse(proxy)
    except Exception:
        return None
    if not u.hostname:
        return None
    cfg: dict = {"server": f"{u.scheme or 'http'}://{u.hostname}:{u.port or 80}"}
    if u.username:
        cfg["username"] = u.username
    if u.password:
        cfg["password"] = u.password
    return cfg


_PX_FIND_BUTTON_JS = r"""
() => {
  // Priority 1: #px-captcha is the shadow host for PX's hold-button iframe.
  // The iframe lives inside a declarative closed shadow root
  // (<template shadowrootmode="closed">), so page.frames() never enumerates
  // it and JS cannot query into it. BUT CDP Input.dispatchTouchEvent works at
  // the browser's input-pipeline level: it hit-tests screen coordinates and
  // the event reaches the iframe content regardless of shadow DOM closure.
  // Touching the center of #px-captcha therefore lands on the button inside.
  const px = document.querySelector('#px-captcha');
  if (px) {
    const r = px.getBoundingClientRect();
    if (r.width > 20 && r.height > 20) return px;
  }
  // Priority 2: text-based fallback — old PX variant where the button element
  // itself carries the label ("PRESS AND HOLD"), or timing edge-cases where
  // #px-captcha shadow content hasn't rendered yet (height still 0).
  //
  // Two-pass: best = smallest text-match (the button in old variant); container
  // = smallest text-match that is at least 80px tall (the challenge modal).
  // If best is a flat instruction <p> (~36-40px), fall back to container so
  // the touch lands somewhere inside the challenge area.
  const re = /(PRESS|ACTIVATE)\s*(?:(?:AND|&)\s*)?HOLD/i;
  let best = null, bestArea = Infinity;
  let container = null, containerArea = Infinity;
  for (const el of document.querySelectorAll('*')) {
    const t = (el.textContent || '').trim();
    if (!re.test(t)) continue;
    const r = el.getBoundingClientRect();
    if (r.width <= 5 || r.height <= 5) continue;
    const area = r.width * r.height;
    if (area < bestArea) { best = el; bestArea = area; }
    if (r.height >= 80 && area < containerArea) { container = el; containerArea = area; }
  }
  if (!best) return null;
  const bh = best.getBoundingClientRect().height;
  if (bh >= 50) return best;
  if (container) return container;
  return best;
}
"""


async def _find_px_hold_button(page):
    """Find the actual press-and-hold button across all frames.

    Returns (element_handle, frame, frame_url) on success; (None, None, None)
    on miss. `frame` is the `Page` (main frame) or `Frame` object the
    captcha was found in — caller uses it to evaluate JS in that exact
    frame's JS context. URL alone is not enough to disambiguate (Walmart
    pages routinely host several `about:blank` frames; URL-lookup picks the
    first which is usually wrong).

    Iterates `page.frames` (Playwright sees all frames including cross-
    origin) rather than walking `document.querySelectorAll('iframe')` from
    main-page JS (which can't enter cross-origin frames). For each frame,
    runs the smallest-element finder in that frame's JS context. The
    returned element handle's `bounding_box()` gives page-level coordinates
    suitable for CDP `Input.dispatchTouchEvent`.
    """
    for frame in [page] + list(page.frames):
        try:
            handle = await frame.evaluate_handle(_PX_FIND_BUTTON_JS)
        except Exception as e:
            LOG.debug(f'frame evaluate_handle raised: {e!r}')
            continue
        elem = handle.as_element()
        if elem is None:
            try:
                await handle.dispose()
            except Exception:
                pass
            continue
        try:
            box = await elem.bounding_box()
        except Exception as e:
            LOG.debug(f'bounding_box raised: {e!r}')
            try:
                await elem.dispose()
            except Exception:
                pass
            continue
        if box and box.get('width', 0) >= 30 and box.get('height', 0) >= 20:
            return elem, frame, getattr(frame, 'url', '?')
        try:
            await elem.dispose()
        except Exception:
            pass
    return None, None, None


async def _try_solve_px_hold(page, mouse: HumanMouseController | None = None) -> bool:
    """Detect a PerimeterX press-and-hold challenge and complete it via
    human-like mouse movement + mousedown hold. Returns True iff a hold was
    performed; False means no challenge present right now (caller keeps polling).

    Pass `mouse` (a bound HumanMouseController) so cursor position is
    continuous from the caller's last action. If omitted a fresh controller
    is created (cursor will seed from a random position first).

    Button discovery: `_find_px_hold_button` returns the #px-captcha shadow
    host; the actual hold button lives inside a closed shadow DOM iframe, but
    CDP-level mouse events hit-test through the shadow boundary so
    page.mouse.move() + page.mouse.down() land on the iframe content.

    Hold timing: 6.5-7.5s with low-frequency muscle-tremor drift via
    page.mouse.move(). Release is triggered by a MutationObserver childList
    change in the captcha frame, or after MAX_HOLD_S.
    """
    elem, target_frame, frame_url = await _find_px_hold_button(page)
    if elem is None:
        return False
    try:
        box = await elem.bounding_box()
    except Exception as e:
        LOG.warning(f'PX captcha bounding_box raised: {e!r}')
        try:
            await elem.dispose()
        except Exception:
            pass
        return False
    if not box:
        try:
            await elem.dispose()
        except Exception:
            pass
        return False

    cx = box['x'] + box['width'] / 2
    cy = box['y'] + box['height'] / 2
    # Truncated 2D Gaussian inside the bbox: real fingers don't land dead-
    # center, but they cluster near it. Sigma = 1/10 of dimension keeps
    # ~95% of taps within ~20% of center on each axis — tight enough that
    # we stay on the visible pill even if it's narrower than the bbox.
    # Clip to [25%, 75%] so outliers never land near the edge ring where
    # PX may treat the touch as off-button.
    sigma_x = box['width'] / 10
    sigma_y = box['height'] / 10
    clip_x_lo = box['x'] + 0.25 * box['width']
    clip_x_hi = box['x'] + 0.75 * box['width']
    clip_y_lo = box['y'] + 0.25 * box['height']
    clip_y_hi = box['y'] + 0.75 * box['height']
    tap_x = max(clip_x_lo, min(clip_x_hi, random.gauss(cx, sigma_x)))
    tap_y = max(clip_y_lo, min(clip_y_hi, random.gauss(cy, sigma_y)))
    try:
        elem_tag = await target_frame.evaluate(
            '(el) => el.tagName + (el.id ? "#"+el.id : "") + ((el.className||"").toString().split(" ").filter(Boolean).slice(0,3).map(c=>"."+c).join(""))',
            elem
        )
    except Exception:
        elem_tag = '?'
    LOG.info(
        f'PX captcha button found (frame={frame_url[:80]!r}): '
        f'elem={elem_tag} '
        f'bbox x={box["x"]:.0f} y={box["y"]:.0f} '
        f'w={box["width"]:.0f} h={box["height"]:.0f} center=({cx:.0f},{cy:.0f}) '
        f'tap=({tap_x:.1f},{tap_y:.1f})'
    )
    try:
        await elem.dispose()
    except Exception:
        pass
    # Adaptive hold timing. Real users hold ~6.5–7.5s before the progress
    # bar visually completes; PX server-side likely treats anything outside
    # ~5–8s as suspect (too short = early-release, too long = stuck). We
    # install a MutationObserver in the captcha frame's JS context (passed
    # in from `_find_px_hold_button` — looking up the frame by URL is
    # ambiguous because Walmart pages run multiple `about:blank` frames at
    # any moment), then poll for completion. Counters for `attributes` and
    # `characterData` are also tracked so we can diagnose what PX actually
    # mutates during a hold — release still requires a `childList` change,
    # which is the loader/checkmark element appearing.
    # Hold timing strategy:
    # - MIN_HOLD_S is a hard floor based on empirical PX server-side check.
    #   Tested: holds of 3.9s, 6.25s, 7.15s all PX-blocked despite the fill
    #   animation looking visually progressed; holds of ≥11s consistently
    #   accepted. PX requires ~10s minimum regardless of visual fill state.
    # - MAX_HOLD_S is a safety cap if the pixel signal never fires.
    # - The real release trigger is the pixel-dark detection at top-right of
    #   the pill (where the convex fill animation arrives last). We won't
    #   release before MIN_HOLD_S even if pixel goes dark earlier, but we'll
    #   release as soon as it's dark *after* the floor — avoiding the 14s
    #   overshoot when fill genuinely completes around 10–11s.
    MIN_HOLD_S = 11.0
    MAX_HOLD_S = 14.0
    POLL_S = 0.10

    if target_frame is None:
        target_frame = page.main_frame
    try:
        await target_frame.evaluate(
            """() => {
                const captcha = document.querySelector('#px-captcha');
                window.__pxHoldDone = false;
                window.__pxHoldSignal = null;
                window.__pxHoldEvents = [];
                if (window.__pxHoldCleanup) {
                    try { window.__pxHoldCleanup(); } catch (e) {}
                }
                if (!captcha) return false;
                const fire = (signal) => {
                    window.__pxHoldEvents.push({t: Date.now(), s: signal});
                    if (window.__pxHoldDone) return;
                    window.__pxHoldDone = true;
                    window.__pxHoldSignal = signal;
                };
                // 1. CSS animation/transition end inside the captcha element.
                //    PX fills the pill via a CSS animation; the end event is
                //    a precise, event-driven signal of completion.
                const animEnd = (e) => fire(`animationend:${e.animationName||'?'}:${(e.target&&e.target.tagName)||'?'}`);
                const transEnd = (e) => fire(`transitionend:${e.propertyName||'?'}:${(e.target&&e.target.tagName)||'?'}`);
                captcha.addEventListener('animationend', animEnd, true);
                captcha.addEventListener('transitionend', transEnd, true);
                // 2. Text-content change (light tree pierce — Playwright
                //    locator pierces closed shadow DOM, but innerText from a
                //    plain eval doesn't, so this only catches mutations that
                //    bubble out of the shadow root. Still useful as backup.)
                const startText = (captcha.innerText || '').trim();
                const startLen = startText.length;
                const textPoll = setInterval(() => {
                    const cur = (captcha.innerText || '').trim();
                    if (cur !== startText && (cur.length < startLen || /\\.\\.\\./.test(cur))) {
                        fire(`text:${cur.slice(0, 30)}`);
                    }
                }, 100);
                // 3. childList mutation on #px-captcha itself (subtree). PX's
                //    success state typically inserts/removes children.
                const obs = new MutationObserver((records) => {
                    for (const r of records) {
                        if (r.type !== 'childList') continue;
                        if (r.addedNodes.length === 0 && r.removedNodes.length === 0) continue;
                        const tag = (r.target && r.target.tagName) || '?';
                        fire(`mutation:${tag}+${r.addedNodes.length}/-${r.removedNodes.length}`);
                        return;
                    }
                });
                obs.observe(captcha, {childList: true, attributes: true, subtree: true});
                window.__pxHoldCleanup = () => {
                    try { clearInterval(textPoll); } catch (e) {}
                    try { obs.disconnect(); } catch (e) {}
                    try {
                        captcha.removeEventListener('animationend', animEnd, true);
                        captcha.removeEventListener('transitionend', transEnd, true);
                    } catch (e) {}
                };
                return true;
            }"""
        )
    except Exception as e:
        LOG.debug(f'PX completion detector install failed (non-fatal): {e!r}')

    LOG.info(
        f'PX press-and-hold (human mouse): starting at ({tap_x:.1f},{tap_y:.1f}) '
        f'(min={MIN_HOLD_S:.1f}s max={MAX_HOLD_S:.1f}s, signals=animationend|transitionend|text|mutation)'
    )

    if mouse is None:
        mouse = HumanMouseController(log=LOG)
    mouse_down = False
    try:
        await mouse.bind_page(page)
        # Natural curved trajectory to the button before pressing.
        await mouse.move_to_point((tap_x, tap_y))
        await mouse._emit_down('left')
        mouse_down = True

        # Muscle-tremor drift during the hold — slow random walk, ~5 steps/sec.
        # Keep amplitude tiny (≤1.5px) so the cursor stays on the button pill.
        # Drift cadence raised from 0.20s after PX collector diff (FINDINGS.md):
        # bot's MOUSEMOVE records during press-and-hold packed 3-5 samples each
        # at ~125ms apart, manual's records always had exactly 1 sample. Slowing
        # the drift means PX gets fewer multi-sample records during the hold.
        drift_cadence = 1.0
        start_t = time.time()
        steps = 0
        dx = 0.0
        dy = 0.0
        release_reason = 'target_hold'
        observed_signal = None
        # Pre-rolled jittered hold target. We used to pixel-sample the pill
        # via page.screenshot(clip=...) every 200ms to detect fill completion
        # and shave 2-3s off MAX_HOLD_S. That broke two things: the
        # captureScreenshot CDP call stalled the renderer mid-frame (visible
        # glitch in the pill animation), and it added variable latency to
        # the drift cadence — pre-11s moves were a clean 200ms beat, post-11s
        # moves were 200ms + 50-200ms screenshot, so PX saw a rhythm change
        # at exactly t=MIN_HOLD_S on every solve. The savings weren't worth
        # the synthetic-input signature, so we hold a fixed jittered duration
        # past MIN_HOLD_S and let the JS-signal poll do early-exit when
        # animationend/transitionend/mutation actually fires.
        target_hold_s = MIN_HOLD_S + random.uniform(0.3, 1.5)
        while True:
            elapsed = time.time() - start_t
            if elapsed >= MAX_HOLD_S:
                release_reason = 'max_hold'
                break
            if elapsed >= MIN_HOLD_S:
                try:
                    done_info = await target_frame.evaluate(
                        '() => ({done: !!window.__pxHoldDone, signal: window.__pxHoldSignal})'
                    )
                except Exception:
                    done_info = None
                if done_info and done_info.get('done'):
                    release_reason = 'js_signal'
                    observed_signal = done_info.get('signal')
                    break
                if elapsed >= target_hold_s:
                    observed_signal = f'target={target_hold_s:.2f}s'
                    break
            dx = max(-1.5, min(1.5, dx + random.uniform(-0.3, 0.3)))
            dy = max(-1.5, min(1.5, dy + random.uniform(-0.3, 0.3)))
            await mouse._emit_move((tap_x + dx, tap_y + dy))
            steps += 1
            await asyncio.sleep(drift_cadence)

        await mouse._emit_up('left')
        mouse_down = False
        held_s = time.time() - start_t

        all_events = None
        try:
            all_events = await target_frame.evaluate(
                '() => (window.__pxHoldEvents || []).slice(0, 20)'
            )
        except Exception:
            pass
        LOG.info(
            f'PX press-and-hold completed ({held_s:.2f}s, {steps} drift steps, '
            f'reason={release_reason}, signal={observed_signal!r}, '
            f'all_events={all_events!r})'
        )
        try:
            await target_frame.evaluate(
                '() => { if (window.__pxHoldCleanup) { try { window.__pxHoldCleanup(); } catch(e){} window.__pxHoldCleanup = null; } }'
            )
        except Exception:
            pass
        return True
    except Exception as e:
        LOG.warning(f'PX press-and-hold (mouse) raised: {e!r}')
        if mouse_down:
            try:
                await mouse._emit_up('left')
            except Exception:
                pass
        return False


def _random_device_ref_id() -> str:
    """Fallback only — real device_profile_ref_id must come from the SPA loader URL.

    A randomly-minted value won't be in TMX's session store, so Walmart will
    block the SignUp. We return one solely so callers can still attempt the
    POST for diagnostics.
    """
    return ''.join(random.choice(string.ascii_lowercase + string.digits) for _ in range(36))


def _check_tmx_guid_set(headers: dict) -> bool:
    # Headers come as a dict from patchright.Response.headers — case-folded
    # already, but cookies can ship as either "set-cookie" (singular,
    # newline-joined) or be hidden on multi-value paths. Be defensive.
    sc = headers.get('set-cookie') or headers.get('Set-Cookie') or ''
    return 'tmx_guid=' in sc


async def warm_walmart_session(
    *,
    email: str | None = None,
    sso: WalmartSSOContext | None = None,
    proxy: str | None = None,
    user_agent: str | None = None,
    timeout_s: float = DEFAULT_WARMUP_TIMEOUT_S,
    headless: bool = False,
) -> WarmSession:
    """Drive Chrome through Walmart's signup-page load until TMX/PX/SI sensors
    have settled. Returns the warm cookies + device_profile_ref_id needed to
    do a SignUp POST via wreq.

    `email`: when supplied, the warm-up types it into the /account/login form
    and presses Enter. That fires `query GetLoginOptions` (the email pre-flight
    Walmart cross-references on the subsequent SignUp POST) and triggers the
    SPA to navigate to /account/signup, which fires `query getSignUpModule`.
    Skipping these two queries makes the SignUp look like an abnormal
    sequence — pass the real signup email here.

    `user_agent=None` (default) → pick a random Android mobile UA from
    `WALMART_MOBILE_UAS`. Caller can pin a specific UA when reproducing a
    failure or when chaining warm sessions to the same wreq POST.

    Headed by default — TMX's score is slightly worse for headless. Caller can
    pass headless=True for batch runs once we've confirmed the flow works.
    """
    if sso is None:
        sso = WalmartSSOContext.fresh()
    fp = random_fingerprint()
    if user_agent is None:
        user_agent = random_mobile_ua(fp)
        LOG.info(f'rotating UA: {user_agent[:80]}')
    vp_w, vp_h, vp_dpr = random_mobile_viewport(fp)
    LOG.info(
        f'rotating viewport: {vp_w}x{vp_h} dpr={vp_dpr}'
    )

    started = time.time()

    signals = _WarmupSignals()
    captured: dict[str, str | None] = {"device_profile_ref_id": None}

    # The TMX loader URL embeds a long opaque session id in one of its
    # rotating-name query params. Format observed varies — sometimes pure
    # [a-z0-9]{36}, sometimes [a-z0-9_-]{20,50} (URL-safe base64ish). We don't
    # know the param NAME (Walmart rotates them) so we look for any "long"
    # value in any drfdisvc.walmart.com .js URL — and skip the org_id (which
    # is consistently `hgy2n0ks` and length 8).
    _ref_id_query_re = re.compile(r'=([a-zA-Z0-9_-]{20,60})(?:&|$)')

    def on_request(req: Request) -> None:
        try:
            url = req.url
            # TMX loader URLs encode the device_profile_ref_id as a query
            # param. The SPA mints a NEW one on each page navigation, so the
            # one we want is whichever was minted on /account/signup (the
            # page the SignUp POST will reference). We always overwrite —
            # latest wins — and the wait loop only exits once we see the
            # /signup-page TMX loader, which fires after the email pre-flight.
            if 'drfdisvc.walmart.com' in url:
                LOG.info(f'TMX request: {req.method} {url[:120]}')
                if '.js' in url:
                    m = _ref_id_query_re.search(url)
                    if m and captured["device_profile_ref_id"] != m.group(1):
                        captured["device_profile_ref_id"] = m.group(1)
                        signals.device_ref.set()
                        LOG.info(
                            f'device_profile_ref_id={m.group(1)} '
                            f'from {url[:80]}'
                        )
            # Walmart SPA queries gating SignUp acceptance — fire on the
            # email pre-flight (Enter key on /account/login) and on /signup
            # page mount respectively.
            if 'orchestra/idp/graphql' in url:
                op = req.headers.get('x-apollo-operation-name', '')
                if op == 'GetLoginOptions' and not signals.get_login_options.is_set():
                    signals.get_login_options.set()
                    LOG.info('GetLoginOptions request observed')
                elif op == 'getSignUpModule' and not signals.get_signup_module.is_set():
                    signals.get_signup_module.set()
                    LOG.info('getSignUpModule request observed')
        except Exception as e:
            LOG.debug(f'on_request handler error (non-fatal): {e!r}')

    async def on_response(resp: Response) -> None:
        try:
            url = resp.url
            status = resp.status
            method = resp.request.method
            if 'drfdisvc.walmart.com' in url:
                # Any 204 from drfdisvc on a session-path counts as TMX
                # acknowledging our profile data. Browser captures showed
                # both GET-204 (heartbeat-style) and POST-204 (gate-clear)
                # — POST is the strict gate, but a GET-204 on a 16-char
                # session-path means TMX has at least allocated the path.
                # Loosen the filter to include both.
                if status == 204 and not signals.drfdi_204.is_set():
                    signals.drfdi_204.set()
                    LOG.info(f'DRFDI {method} 204: {url[:100]}')
                elif method == 'POST':
                    LOG.info(f'DRFDI POST status={status}: {url[:100]}')
            if (
                    status == 200
                    and method == 'POST'
                    and '/si/' in url
                    and '/obs' in url
                    and not signals.si_obs_200.is_set()
            ):
                signals.si_obs_200.set()
                LOG.info(f'SI/snr POST 200: {url[:80]}')
            if not signals.tmx_guid.is_set() and _check_tmx_guid_set(dict(resp.headers)):
                signals.tmx_guid.set()
                LOG.info('tmx_guid cookie set')
        except Exception as e:
            LOG.debug(f'on_response handler error (non-fatal): {e!r}')

    proxy_cfg = _parse_proxy_for_patchright(proxy)

    # Single-browser gate (see _BROWSER_SEM definition above).
    async with _BROWSER_SEM, async_playwright() as p:
        LOG.info(
            f'launching real Chrome (channel=chrome, headless={headless}, '
            f'proxy={"set" if proxy_cfg else "none"})'
        )
        browser = await p.chromium.launch(
            channel='chrome',
            # executable_path=r'C:\Users\lafft\aycd\tabsentry\resources\camo-chrome-147.0.7727.137-3\147.0.7727.137-3\chrome.exe',
            headless=headless,
            proxy=proxy_cfg,
            # `--ignore-certificate-errors` lets the browser accept powhttp's
            # MITM cert when chained: browser → powhttp (127.0.0.1) → upstream.
            # Without it, every HTTPS site Walmart loads would NET::ERR_CERT_*
            # because powhttp re-signs the cert chain with its own CA. Cheap
            # to leave on always — TMX doesn't fingerprint it.
            args=['--ignore-certificate-errors'],
        )
        try:
            context = await browser.new_context(
                user_agent=user_agent,
                viewport={'width': vp_w, 'height': vp_h},
                device_scale_factor=vp_dpr,
                is_mobile=True,
                has_touch=True,
                locale='en-US',
                # Override Chromium's locale-derived default
                # `Accept-Language: en-US,en;q=0.9`. INKIRU's mobile-lane
                # check rejects q-value forms (verified empirically — see
                # notes/walmart_inkiru_signup_mobile.md). Force the bare
                # `en-US` token so the browser warmup, cookie issuance, and
                # the wreq SignUp POST all present the same string.
                extra_http_headers={'Accept-Language': 'en-US'},
            )
            context.on('request', on_request)
            context.on(
                'response',
                lambda r: asyncio.ensure_future(on_response(r)),
            )

            page = await context.new_page()
            # Bind a HumanMouseController to drive the email/signup typing
            # via mouse+keyboard.press (matches a.py's desktop flow that
            # consistently clears PX after the patchright
            # `__playwright_mark_target__` patch). Reused across the warmup
            # loop's _type_email_and_submit / _fill_signup_form callsites.
            mouse = HumanMouseController(frequency=90, log=LOG)
            await mouse.bind_page(page)
            # Step 1: hit careers.walmart.com first to seed the
            # cross-domain cookies (`x-csrf-jwt`, `adtech-w-dest`, etc.) and
            # the advertising-tenant PX init that the identity flow expects.
            await page.goto(
                'https://careers.walmart.com/',
                wait_until='domcontentloaded',
                timeout=int(timeout_s * 1000),
            )
            # Note: kept short — original `sleep(5000)` (5000s = 83 min) was
            # almost certainly a typo / debug holdover. Bump if you actually
            # want a longer dwell here.
            await asyncio.sleep(2)
            # Step 2: navigate to /account/login. The SPA mounts its login
            # module here; the email pre-flight (GetLoginOptions) fires when
            # the user types email + Enter.
            # login_url = sso.page_url().replace(
            #     '/account/signup', '/account/login'
            # )
            # LOG.info(f'goto {login_url[:120]}')
            # await page.goto(
            #     login_url,
            #     wait_until='domcontentloaded',
            #     timeout=int(timeout_s * 1000),
            # )
            typed_email = email or 'hybrid.warmup@gmail.com'
            if not email:
                LOG.warning(
                    'warm_walmart_session called without email — using a '
                    'placeholder; pass the real signup email for best risk '
                    'scoring'
                )

            # Steps 2-3 (click Create Account, type email + Enter) are now
            # interleaved with PX-captcha polling inside the deadline loop
            # below. PX can show its press-and-hold modal at any of those
            # transition points, and a captcha overlay blocks the click /
            # type from registering. The previous fire-once-pre-loop layout
            # had no way to retry the missed step after solving the captcha
            # — we'd solve PX, sit in the wait loop, and time out with
            # gloginopt=False because the email never got submitted.

            # Wait for all six signals + the minimum profiling time:
            #   - tmx_guid cookie set (via header OR jar poll fallback)
            #   - drfdi 204 (TMX session-path acknowledged)
            #   - /si/obs 200 (Walmart snr sensor accepted)
            #   - device_profile_ref_id captured from /signup TMX loader
            #   - GetLoginOptions query observed (email pre-flight done)
            #   - getSignUpModule query observed (/signup page mounted)
            #
            # While waiting, also poll for PX press-and-hold challenges and
            # advance through the click/type/wait state machine. PX may inject
            # the captcha at any of: initial page load, post-Create-Account-
            # click, post-Enter, /signup mount. Solve-then-advance retries
            # the blocked step after the modal clears.
            await _drive_to_signup_page(
                page,
                context,
                email=typed_email,
                started=started,
                deadline=started + timeout_s,
                signals=signals,
                mouse=mouse,
                win_w=vp_w,
                win_h=vp_h,
            )

            cookies = await context.cookies()
        finally:
            LOG.critical('browser done')
            await sleep(5000)
            await browser.close()

    duration = time.time() - started
    ref_id = captured["device_profile_ref_id"]
    if not ref_id:
        LOG.error(
            'device_profile_ref_id never captured during warmup — Walmart will '
            'reject the SignUp because the value won\'t map to a real TMX '
            'session. Returning a random fallback for diagnostic continuation.'
        )
        ref_id = _random_device_ref_id()

    LOG.info(
        f'warmup done in {duration:.1f}s — {len(cookies)} cookies captured '
        f'(tmx={signals.tmx_guid.is_set()} drfdi204={signals.drfdi_204.is_set()} '
        f'siobs={signals.si_obs_200.is_set()} devref={signals.device_ref.is_set()} '
        f'gloginopt={signals.get_login_options.is_set()} '
        f'gsignupmod={signals.get_signup_module.is_set()} '
        f'px_holds={signals.px_hold_solved_count})'
    )
    return WarmSession(
        cookies=cookies,
        user_agent=user_agent,
        device_profile_ref_id=ref_id,
        sso=sso,
        warm_duration_s=duration,
        # patchright takes device_scale_factor as float; the wreq dpr header
        # ships as a string. Pick whatever string repr matches what real
        # browsers send (no trailing .0 for integers). Walmart tolerates
        # both "3" and "3.0" but the captured working request used "3.5", so
        # we pass through the exact float as a non-trailing-zero string.
        dpr=(f'{vp_dpr:g}'),
        accept_language='en-US',
        tmx_guid_set=signals.tmx_guid.is_set(),
        drfdi_post_204_seen=signals.drfdi_204.is_set(),
        si_obs_200_seen=signals.si_obs_200.is_set(),
        device_ref_id_captured=signals.device_ref.is_set(),
        get_login_options_seen=signals.get_login_options.is_set(),
        get_signup_module_seen=signals.get_signup_module.is_set(),
    )


# ===========================================================================
# Helpers ported from a.py (the standalone test driver that consistently
# clears PX after the patchright `__playwright_mark_target__` patch).
#
# These mirror what a.py uses on desktop:
#   - _human_type(page, mouse, sel, text)  — keyboard.press(ch, delay=5-35ms)
#     with a 3-mode inter-key gap mixture, preceded by mouse.click(min_duration=0.2)
#   - _verify_and_patch(page, sel, expected) — defensive retype if value is
#     missing chars (PX overlay sometimes eats keystrokes); falls back to
#     Home + Backspace*N + JS .value='' if full retype needed
#   - _idle_cursor_jitter(mouse, win_w, win_h, warmup) — background task that
#     emits small random cursor moves so the page never sees a perfectly
#     stationary cursor for >1s. Callers create+cancel it around interactions.
#
# All three need a HumanMouseController bound to the page. They keep the rest
# of the production flow (TMX wait, etc.) untouched — callers can
# opt into the new typing path by passing `mouse` explicitly.
# ===========================================================================

async def _human_type(page, mouse: HumanMouseController, selector: str, text: str) -> None:
    """Mouse-click into `selector`, pause, then type `text` char-by-char with
    a humanized inter-key gap mixture. Used on desktop (mouse, not tap).

    4-mode mixture with per-char ease multiplier so TMX keyst.flight_std
    matches real-typist distribution (ported from a.py 2026-05-17 fix).
    """
    await mouse.click(selector, min_duration=0.2)
    await sleep(random.uniform(0.35, 0.85))
    eases = [max(0.4, random.gauss(1.0, 0.35)) for _ in text]
    for i, ch in enumerate(text):
        hold_ms = max(3, int(random.gauss(20, 12)))
        await page.keyboard.press(ch, delay=hold_ms)
        roll = random.random()
        if roll < 0.03:
            base = random.uniform(0.80, 2.00)
        elif roll < 0.15:
            base = random.uniform(0.30, 0.65)
        elif roll < 0.18:
            base = random.uniform(0.03, 0.07)
        else:
            base = random.uniform(0.08, 0.24)
        gap = max(0.02, base * eases[i] * random.gauss(1.0, 0.15))
        await sleep(gap)


async def _verify_and_patch(page, selector: str, expected: str, *, px_selector: str = '', max_retries: int = 3) -> bool:
    """After typing, read the input value back; if it doesn't match `expected`
    re-type the missing tail (or fully clear+retype on divergence). Returns
    True iff the final value matches. Aborts cleanly if PX captcha appears.

    Why: PX sometimes renders its captcha overlay mid-typing on the email
    page, eating keystrokes. Pressing Enter on a partial email guarantees an
    immediate block.
    """
    try:
        for _ in range(max_retries):
            val = await page.locator(selector).input_value()
            if val == expected:
                return True
            if px_selector and await page.locator(px_selector).count():
                return False
            if expected.startswith(val):
                missing = expected[len(val):]
                LOG.info(f'input has {len(val)}/{len(expected)} chars, patching {missing!r}')
                await page.locator(selector).focus()
                for ch in missing:
                    await page.keyboard.press(ch, delay=int(random.uniform(5, 35)))
                    await sleep(random.uniform(0.08, 0.20))
            else:
                LOG.warning(f'input diverged ({val!r} vs {expected!r}), full retype')
                # Ctrl+A + Delete is unreliable on React-controlled inputs.
                # Use End then Backspace*N, fall back to JS .value='' if that
                # leaves anything.
                await page.locator(selector).focus()
                await page.keyboard.press('End')
                for _ in range(len(val)):
                    await page.keyboard.press('Backspace', delay=int(random.uniform(5, 25)))
                    await sleep(random.uniform(0.02, 0.08))
                cur = await page.locator(selector).input_value()
                if cur:
                    try:
                        await page.locator(selector).evaluate(
                            "(el) => { el.value = ''; el.dispatchEvent(new Event('input', { bubbles: true })); }"
                        )
                    except Exception:
                        pass
                for ch in expected:
                    await page.keyboard.press(ch, delay=int(random.uniform(5, 35)))
                    await sleep(random.uniform(0.08, 0.20))
        return (await page.locator(selector).input_value()) == expected
    except Exception as e:
        LOG.warning(f'_verify_and_patch failed: {e!r}')
        return False


async def _idle_cursor_jitter(mouse: HumanMouseController, win_w: int, win_h: int, *, warmup: bool = True) -> None:
    """Background coroutine — emit small random cursor moves so PX never sees
    a perfectly stationary cursor for >1s. Cancel from caller when handing
    the cursor back to a deliberate interaction.

    `warmup=True` for the first jitter task in a session (matches manual
    `first mousemove at t+3-4s`); `warmup=False` for jitter restarts after
    a page transition (user is already active, no fresh reading pause).
    """
    if warmup:
        try:
            await asyncio.sleep(random.uniform(2.5, 4.0))
        except asyncio.CancelledError:
            return
    try:
        while True:
            await asyncio.sleep(random.uniform(0.4, 1.2))
            pos = mouse._position
            if pos is None:
                continue
            dx = random.gauss(0, 18)
            dy = random.gauss(0, 12)
            nx = max(40.0, min(win_w - 40.0, pos[0] + dx))
            ny = max(40.0, min(win_h - 40.0, pos[1] + dy))
            try:
                await mouse.move_to_point((nx, ny), min_duration=0.15)
            except Exception:
                return
    except asyncio.CancelledError:
        return


# Constant shared between modules — used both in raise_if_px-style callers
# and inside _verify_and_patch to bail out if captcha appears mid-typing.
PX_OVERLAY_SELECTOR = '#px-captcha, iframe[title="Human verification challenge"], h2:has-text("Robot or human?")'


async def _type_email_and_submit(page, email: str, *, mouse: HumanMouseController | None = None) -> bool:
    """Type `email` into Walmart's /account/login email field then press Enter.
    Returns True iff a field was found, typed into, and Enter pressed; False
    means the field wasn't reachable yet (typically because a PX captcha is
    overlaying the page) — caller should retry after solving.

    Pressing Enter (rather than clicking the Continue button) matches the
    user's manual-flow signal — the SPA fires `query GetLoginOptions` on the
    Enter key and, if the email is not registered, navigates to /signup
    which then fires `query getSignUpModule`.

    When `mouse` is provided (desktop path validated end-to-end in a.py),
    types via `_human_type` + `_verify_and_patch` instead of `el.tap()/type()`.
    The mouse path matches what consistently clears PX after the patchright
    `__playwright_mark_target__` patch.

    Selectors are tried in priority order and the first match wins.
    """
    selectors = (
        '[aria-label="Phone number or email"]',
        '[aria-label^="Phone number or email"]',  # tolerates "(required)" suffix
        'input[name="loginId"]',
        'input[name="emailId"]',
        'input[type="email"]',
        'input[autocomplete="email"]',
        'input[autocomplete="username"]:visible',
        'input#email',
        'input[type="text"]:visible',
    )
    if mouse is not None:
        # Desktop path: HumanMouseController + keyboard.press per-char +
        # value-verify before pressing Enter. Same flow as a.py.
        for sel in selectors:
            try:
                if not await page.locator(sel).count():
                    continue
                if not await page.locator(sel).first.is_visible():
                    continue
                await _human_type(page, mouse, sel, email)
                ok = await _verify_and_patch(page, sel, email, px_selector=PX_OVERLAY_SELECTOR)
                if not ok:
                    LOG.warning(f'email value mismatch after patching ({sel!r}) — PX may already be visible')
                await sleep(random.uniform(0.4, 0.9))
                try:
                    await mouse.click('button:has-text("Continue")')
                    LOG.info(f'typed email + clicked Continue via mouse path ({sel!r})')
                except Exception:
                    await page.keyboard.press('Enter')
                    LOG.info(f'typed email + pressed Enter via mouse path ({sel!r})')
                return True
            except Exception as e:
                LOG.debug(f'mouse-path email-type via {sel!r} failed: {e!r}')
        LOG.debug('email field not yet reachable (mouse path) — caller should retry')
        return False
    # aria-label first: that's what the visible label binds to. Walmart's SPA
    # also injects a hidden autofill-helper input matching `autocomplete=
    # "username"` and `type="text"`, so those generic selectors are kept but
    # constrained with Playwright's `:visible` pseudo-class. The is_visible()
    # gate below catches anything the pseudo-class doesn't.
    for sel in selectors:
        try:
            el: ElementHandle
            el = await page.query_selector(sel)
            if el is None:
                continue
            if not await el.is_visible():
                # Likely the offscreen autofill-helper input. Skip in <50ms
                # instead of letting tap() time out for 2s.
                try:
                    await el.dispose()
                except Exception:
                    pass
                continue
            await el.tap(timeout=2000)
            await sleep(5)
            print('email:', email)
            await el.type(email, delay=random.randint(120, 200))
            LOG.info(f'typed email into "{sel}"')
            try:
                await page.tap('button:has-text("Continue")')
                LOG.info('tapped Continue button')
            except Exception:
                await page.keyboard.press('Enter')
                LOG.info('pressed Enter on email field (Continue not found)')
            return True
        except Exception as e:
            LOG.debug(f'email-type via {sel!r} failed: {e!r}')
    LOG.debug('email field not yet reachable — caller should retry')
    return False


_SIGNUP_SELECTORS = {
    'first_name': (
        'input[name="firstName"]',
        'input[autocomplete="given-name"]',
        'input#firstName',
        '[aria-label*="First name" i]',
    ),
    'last_name': (
        'input[name="lastName"]',
        'input[autocomplete="family-name"]',
        'input#lastName',
        '[aria-label*="Last name" i]',
    ),
    'password': (
        'input[name="password"]',
        'input[type="password"]',
        '[aria-label*="Password" i]',
    ),
    'submit': (
        'button:has-text("Create Account")',
        'button:has-text("Continue")',
        'button[type="submit"]',
        '[data-testid*="signup" i]',
    ),
    'otp_input': (
        'input[name="otp"]',
        'input[autocomplete="one-time-code"]',
        'input[name="code"]',
        'input[inputmode="numeric"]',
    ),
    'otp_submit': (
        'button:has-text("Verify")',
        'button:has-text("Continue")',
        'button[type="submit"]',
    ),
}


async def _fill_signup_form(
    page, *, first_name: str, last_name: str, password: str,
    mouse: HumanMouseController | None = None,
) -> bool:
    """Fill firstName/lastName/password on /account/signup. Returns True iff
    all three fields were located and typed. Caller retries on failure (a
    captcha overlay or unmounted form will look like missing selectors).

    When `mouse` is provided, types via `_human_type` instead of `el.tap()/type()`
    and uses `mouse.click()` / `mouse.scroll_to()` for country-dropdown navigation
    (matches a.py's desktop flow).
    """
    for slot, value in (
        ('first_name', first_name),
        ('last_name', last_name),
        ('password', password),
    ):
        filled = False
        for sel in _SIGNUP_SELECTORS[slot]:
            try:
                if mouse is not None:
                    if not await page.locator(sel).count():
                        continue
                    if not await page.locator(sel).first.is_visible():
                        continue
                    await _human_type(page, mouse, sel, value)
                    LOG.info(f'selector hit ({slot}) via mouse path: {sel}')
                    filled = True
                    break
                el = await page.query_selector(sel)
                if el is None:
                    continue
                await el.tap(timeout=2000)
                await el.fill('')
                await el.type(value, delay=random.randint(120, 200))
                LOG.info(f'selector hit ({slot}): {sel}')
                filled = True
                break
            except Exception as e:
                LOG.debug(f'fill via {sel!r} failed: {e!r}')
        if not filled:
            LOG.debug(f'{slot} field not yet reachable — caller should retry')
            return False
    # Country dropdown navigation. Desktop (mouse) and mobile (tap) paths
    # use different element selectors for the dropdown options because the
    # SPA renders the bottom-sheet differently.
    country_select = 'div[role="combobox"][aria-label*="country / region"]'
    if mouse is not None:
        await mouse.click(country_select)
        await sleep(3)
        await mouse.click('[id="UnitedStates"]')
        await sleep(1)
    else:
        await page.tap(country_select)
        await sleep(1.5)
        await page.tap('[id="UnitedStates"]', timeout=10000)
        await sleep(1)
        await page.tap('div[class^="BottomSheet_contentInner"] button[data-dca-intent="close"]')
    return True


async def _click_first_match(page, selectors: tuple[str, ...]) -> bool:
    """Click the first selector that matches a visible element. Returns True
    iff a click was dispatched."""
    for sel in selectors:
        try:
            await page.tap(sel, timeout=2000, no_wait_after=True)
            LOG.info(f'selector hit (tap): {sel}')
            return True
        except Exception as e:
            LOG.debug(f'tap via {sel!r} failed: {e!r}')
    return False


async def _type_otp(page, code: str) -> bool:
    """Type the OTP code into the verify-account input. Returns True iff a
    field was located and typed."""
    for sel in _SIGNUP_SELECTORS['otp_input']:
        try:
            el = await page.query_selector(sel)
            if el is None:
                continue
            await el.tap(timeout=2000)
            await el.fill('')
            await el.type(code, delay=random.randint(120, 200))
            LOG.info(f'selector hit (otp_input): {sel}')
            return True
        except Exception as e:
            LOG.debug(f'otp type via {sel!r} failed: {e!r}')
    return False


async def _discord_post(caption: str, shot_path: 'Path | None' = None) -> None:
    """Best-effort POST to the Discord webhook configured in DISCORD_WEBHOOK_URL env var.
    Sends a file attachment if shot_path is provided and exists, else a plain message."""
    import os
    webhook_url = os.getenv('DISCORD_WEBHOOK_URL', '').strip()
    if not webhook_url:
        return
    try:
        import json as _json
        import httpx
        async with httpx.AsyncClient(timeout=15) as client:
            if shot_path is not None and shot_path.exists():
                with open(shot_path, 'rb') as f:
                    await client.post(
                        webhook_url,
                        data={'payload_json': _json.dumps({'content': caption[:1900]})},
                        files={'file': (shot_path.name, f, 'image/png')},
                    )
            else:
                await client.post(webhook_url, json={'content': caption[:2000]})
    except Exception as _dc_err:
        LOG.debug(f'discord post failed (non-fatal): {_dc_err!r}')


async def _save_failure_screenshot(page, label: str) -> None:
    """Best-effort screenshot on a terminal failure path. Failures here are
    swallowed — the diagnostic is nice-to-have, not load-bearing."""
    try:
        from pathlib import Path
        shot_dir = Path('logs')
        shot_dir.mkdir(parents=True, exist_ok=True)
        shot_path = shot_dir / f'browser_signup_fail_{label}_{int(time.time())}.png'
        await page.screenshot(path=str(shot_path), full_page=False)
        LOG.info(f'failure screenshot saved to {shot_path}')
        await _discord_post(f'FAIL [{label}]', shot_path)
    except Exception as e:
        LOG.debug(f'failure screenshot failed (non-fatal): {e!r}')


async def _finish_after_first_signup(
    page,
    task_info: TaskInfo,
    *,
    signup_responses: list[dict],
    first_resp_idx: int,
    user_agent: str,
    accept_language: str,
    dpr: str,
) -> SignUpResult:
    """Parse the first SignUp response and treat success as done (no email OTP)."""
    from flows.walmart import _parse_signup_response  # noqa: PLC0415

    first_body = signup_responses[first_resp_idx]['body']
    first_status = signup_responses[first_resp_idx]['status']
    result = _parse_signup_response(first_status, first_body)
    result.user_agent = user_agent
    result.accept_language = accept_language
    result.dpr = dpr

    if not result.success:
        LOG.warning(
            f'first SignUp response indicates failure: '
            f'{result.error_code} / {result.error_message}'
        )
        await _save_failure_screenshot(page, 'first_response_error')
        return result

    LOG.info(
        f'SignUp succeeded for {task_info.email} '
        f'(receipt_id={result.receipt_id!r}) — skipping email OTP'
    )
    try:
        from pathlib import Path as _P
        _sdir = _P('logs')
        _sdir.mkdir(parents=True, exist_ok=True)
        _spath = _sdir / f'browser_signup_ok_{int(time.time())}.png'
        await page.screenshot(path=str(_spath), full_page=False, timeout=5000)
        await _discord_post(
            f'SUCCESS {task_info.email} — SignUp accepted (no OTP)',
            _spath,
        )
    except Exception as _ss_err:
        LOG.debug(f'success screenshot failed (non-fatal): {_ss_err!r}')
    return result



def install_warm_cookies(jar, cookies: list[dict], page_url: str) -> int:
    """Install patchright-captured cookies into a wreq Jar.

    patchright cookie shape: name, value, domain, path, expires, httpOnly,
    secure, sameSite ("Strict"|"Lax"|"None"). wreq's SameSite enum has only
    Strict/Lax/Empty — we map "None" to Empty.
    """
    from wreq import Cookie
    from wreq.cookie import SameSite

    site_map = {
        'Strict': SameSite.Strict,
        'Lax': SameSite.Lax,
        'None': SameSite.Empty,
    }
    count = 0
    for c in cookies:
        name = c.get('name')
        value = c.get('value')
        if not name or value is None:
            continue
        domain = c.get('domain') or ''
        path = c.get('path') or '/'
        secure = bool(c.get('secure', True))
        http_only = bool(c.get('httpOnly', False))
        same_site = site_map.get(c.get('sameSite') or 'Lax', SameSite.Lax)
        try:
            cookie = Cookie(
                name=name,
                value=value,
                domain=domain,
                path=path,
                secure=secure,
                http_only=http_only,
                same_site=same_site,
            )
            jar.add(cookie, page_url)
            count += 1
        except Exception as e:
            LOG.debug(f'cookie install failed for {name} (domain={domain}): {e!r}')
    return count


_UA_CHROME_VERSION_RE = re.compile(r'Chrome/(\d+)')
_UA_ANDROID_VERSION_RE = re.compile(r'Android (\d+)')
_UA_DEVICE_MODEL_RE = re.compile(r'Android \d+; ([^)]+?)\)')


# Map Chrome major versions to known canonical patch versions for fullVersionList
# consistency with what real Android Chrome reports. If a major isn't in this
# dict, we fall back to '<major>.0.0.0' which is the Chromium-generic default
# but won't match what Walmart's risk model expects from a real session.
_CHROME_FULL_VERSIONS = {
    '109': '109.0.5414.123',  # qemu Android Chrome 109 baseline
    '146': '146.0.7680.226',  # from real-device fingerprint pool
    '147': '147.0.7727.119',
    '148': '148.0.7778.97',   # observed in SNR baked data (2026-05-22 session)
    '150': '150.0.7847.0',    # from real-device fingerprint pool
}


def _build_user_agent_metadata(ua: str) -> dict:
    """Build a CDP `userAgentMetadata` dict matching the supplied UA string.

    The browser's auto-generated client hints (`sec-ch-ua`, `sec-ch-ua-mobile`,
    `sec-ch-ua-platform`) come from the installed Chromium build's actual
    version, not from the spoofed UA string. Walmart's INKIRU cross-checks
    these values against the UA — a UA claiming Chrome 109 paired with
    `sec-ch-ua` reporting the installed Chromium's version (e.g., 147) is a
    detectable inconsistency.

    This helper extracts the Chrome major version, Android version, and device
    model from the UA so callers can hand the result to
    `Emulation.setUserAgentOverride` and have the client hints align.
    """
    chrome_match = _UA_CHROME_VERSION_RE.search(ua)
    chrome_major = chrome_match.group(1) if chrome_match else '109'
    android_match = _UA_ANDROID_VERSION_RE.search(ua)
    android_version = android_match.group(1) if android_match else '13'
    model_match = _UA_DEVICE_MODEL_RE.search(ua)
    model = model_match.group(1).strip() if model_match else 'sdk_gphone64_x86_64'

    full_version = _CHROME_FULL_VERSIONS.get(chrome_major, f'{chrome_major}.0.0.0')

    return {
        'brands': [
            {'brand': 'Not_A Brand', 'version': '99'},
            {'brand': 'Google Chrome', 'version': chrome_major},
            {'brand': 'Chromium', 'version': chrome_major},
        ],
        'fullVersionList': [
            {'brand': 'Not_A Brand', 'version': '99.0.0.0'},
            {'brand': 'Google Chrome', 'version': full_version},
            {'brand': 'Chromium', 'version': full_version},
        ],
        'fullVersion': full_version,
        'platform': 'Android',
        'platformVersion': android_version,
        'architecture': 'arm',
        'bitness': '64',
        'model': model,
        'mobile': True,
        'wow64': False,
    }


async def run_browser_signup(
    task_info: TaskInfo,
    sso: WalmartSSOContext | None = None,
    proxy: str | None = None,
    *,
    headless: bool = False,
    timeout_s: float = DEFAULT_WARMUP_TIMEOUT_S,
) -> SignUpResult:
    """Drive a single Chrome session through Walmart's full signup flow:
    TMX/PX/snr warmup, then SignUp form fill. Email OTP is not required.
    """
    if sso is None:
        sso = WalmartSSOContext.fresh()
    # Pinned to qemu Android-emulator baseline. Internally consistent with
    # the WebGL renderer string flows/stealth.js spoofs (also Android
    # Emulator OpenGL ES Translator). UA rotation is sacrificed for now —
    # reintroduce later by paired-rotating UA + WebGL strings.
    user_agent = (
        'Mozilla/5.0 (Linux; Android 13; sdk_gphone64_x86_64) '
        'AppleWebKit/537.36 (KHTML, like Gecko) '
        'Chrome/109.0.0.0 Mobile Safari/537.36'
    )
    LOG.info(f'browser-signup UA: {user_agent[:80]}')
    vp_w, vp_h, _vp_dpr_random = random_mobile_viewport()
    # Pin dpr to match the AVD baseline observed in working capture
    # 01KQX04HKQKC3QAQYSCD4BSV8V. Width/height stay randomized so concurrent
    # workers don't all present an identical screen footprint to TMX/INKIRU.
    vp_dpr = 2.625
    LOG.info(
        f'browser-signup viewport: {vp_w}x{vp_h} dpr={vp_dpr} '
        f'(dpr pinned; pool would have rolled {_vp_dpr_random})'
    )

    started = time.time()
    deadline = started + timeout_s
    signals = _WarmupSignals()
    captured: dict[str, str | None] = {"device_profile_ref_id": None}
    signup_responses: list[dict] = []

    _ref_id_query_re = re.compile(r'=([a-zA-Z0-9_-]{20,60})(?:&|$)')

    def on_request(req: Request) -> None:
        try:
            url = req.url
            # TMX loader URLs encode the device_profile_ref_id as a query
            # param. The SPA mints a NEW one on each page navigation, so the
            # one we want is whichever was minted on /account/signup (the
            # page the SignUp POST will reference). We always overwrite —
            # latest wins — and the wait loop only exits once we see the
            # /signup-page TMX loader, which fires after the email pre-flight.
            if 'drfdisvc.walmart.com' in url:
                LOG.info(f'TMX request: {req.method} {url[:120]}')
                if '.js' in url:
                    m = _ref_id_query_re.search(url)
                    if m and captured["device_profile_ref_id"] != m.group(1):
                        captured["device_profile_ref_id"] = m.group(1)
                        signals.device_ref.set()
                        LOG.info(
                            f'device_profile_ref_id={m.group(1)} '
                            f'from {url[:80]}'
                        )
            # Walmart SPA queries gating SignUp acceptance — fire on the
            # email pre-flight (Enter key on /account/login) and on /signup
            # page mount respectively.
            if 'orchestra/idp/graphql' in url:
                op = req.headers.get('x-apollo-operation-name', '')
                if op == 'GetLoginOptions' and not signals.get_login_options.is_set():
                    signals.get_login_options.set()
                    LOG.info('GetLoginOptions request observed')
                elif op == 'getSignUpModule' and not signals.get_signup_module.is_set():
                    signals.get_signup_module.set()
                    LOG.info('getSignUpModule request observed')
        except Exception as e:
            LOG.debug(f'on_request handler error (non-fatal): {e!r}')

    async def on_response(resp: Response) -> None:
        try:
            url = resp.url
            status = resp.status
            method = resp.request.method
            if 'drfdisvc.walmart.com' in url:
                if status == 204 and not signals.drfdi_204.is_set():
                    signals.drfdi_204.set()
                    LOG.info(f'DRFDI {method} 204: {url[:100]}')
                elif method == 'POST':
                    LOG.info(f'DRFDI POST status={status}: {url[:100]}')
            if (
                status == 200
                and method == 'POST'
                and '/si/' in url
                and '/obs' in url
                and not signals.si_obs_200.is_set()
            ):
                signals.si_obs_200.set()
                LOG.info(f'SI/snr POST 200: {url[:80]}')
            if not signals.tmx_guid.is_set() and _check_tmx_guid_set(dict(resp.headers)):
                signals.tmx_guid.set()
                LOG.info('tmx_guid cookie set')
            if 'orchestra/idp/graphql' in url and method == 'POST':
                op = (
                    resp.request.headers.get('x-apollo-operation-name')
                    or resp.request.headers.get('X-Apollo-Operation-Name')
                    or ''
                )
                if op == 'SignUp':
                    try:
                        body_text = await resp.text()
                    except Exception as e:
                        LOG.warning(f'SignUp resp.text() failed: {e!r}')
                        body_text = ''
                    signup_responses.append({
                        'status': status,
                        'body': body_text,
                        'received_at': time.time(),
                    })
                    LOG.info(
                        f'SignUp mutation response #{len(signup_responses)}: '
                        f'status={status} body_len={len(body_text)}'
                    )
        except Exception as e:
            LOG.debug(f'on_response handler error (non-fatal): {e!r}')

    proxy_cfg = _parse_proxy_for_patchright(proxy)

    async with _BROWSER_SEM, async_playwright() as p:
        LOG.info(
            f'launching real Chrome for browser-only signup '
            f'(headless={headless}, proxy={"set" if proxy_cfg else "none"})'
        )
        browser = await p.chromium.launch(
            channel='chrome',
            # executable_path=r'C:\Users\lafft\aycd\tabsentry\resources\camo-chrome-147.0.7727.137-3\147.0.7727.137-3\chrome.exe',
            headless=headless,
            proxy=proxy_cfg,
            args=[
                '--ignore-certificate-errors',
                '--use-gl=swiftshader',
                # Service workers run in a separate context Playwright's
                # context.route() can't intercept — without this flag, every
                # *-sw.js Walmart serves bypasses our wreq route and leaks
                # the installed Chrome's TLS fingerprint.
                '--disable-features=WebRtc,ServiceWorker',
            ],
        )
        try:
            context = await browser.new_context(
                user_agent=user_agent,
                viewport={'width': vp_w, 'height': vp_h},
                device_scale_factor=vp_dpr,
                is_mobile=True,
                has_touch=True,
                locale='en-US',
                extra_http_headers={'Accept-Language': 'en-US'},
            )
            context.on('request', on_request)
            context.on(
                'response',
                lambda r: asyncio.ensure_future(on_response(r)),
            )

            # Route every browser request through wreq for proper Android Chrome
            # 109 TLS fingerprint. Browser's outbound proxy stays as belt-and-
            # suspenders fallback for the rare request that bypasses route().
            try:
                await attach_wreq_route(
                    context,
                    profile='chrome_109_android',
                    proxy_url=proxy,
                )
            except Exception as e:
                LOG.warning(f'attach_wreq_route failed (non-fatal): {e!r}')

            # try:
            #     await context.add_init_script(_STEALTH_JS)
            #     LOG.info('stealth init script attached to context')
            # except Exception as e:
            #     LOG.warning(f'stealth init script attach failed (non-fatal): {e!r}')

            page = await context.new_page()
            # Bind HumanMouseController for the mouse+keyboard.press typing
            # path (matches a.py — consistently clears PX with the patchright
            # __playwright_mark_target__ patch).
            mouse = HumanMouseController(frequency=90, log=LOG)
            await mouse.bind_page(page)

            # Override the UA + client hints together via CDP so `sec-ch-ua`
            # reports the same Chrome major version the UA claims (109), not
            # the installed Chromium's actual version (e.g., 147). Without
            # this, INKIRU sees `Chrome 109` in the UA paired with `Chrome
            # N>109` in `sec-ch-ua` — a detectable inconsistency. Must run
            # BEFORE the first navigation so the very first request carries
            # the corrected hints.
            cdp = await context.new_cdp_session(page)
            try:
                await cdp.send('Emulation.setUserAgentOverride', {
                    'userAgent': user_agent,
                    'userAgentMetadata': _build_user_agent_metadata(user_agent),
                })
                LOG.info(
                    f'CDP UA override applied: '
                    f'sec-ch-ua aligned to UA Chrome version'
                )
            except Exception as e:
                LOG.warning(
                    f'CDP UA override failed (non-fatal, continuing): {e!r}'
                )

            try:
                await cdp.send('Emulation.setHardwareConcurrencyOverride', {
                    'hardwareConcurrency': 8,
                })
                LOG.info('CDP hardwareConcurrency override applied: 8')
            except Exception as e:
                LOG.warning(
                    f'CDP hardwareConcurrency override failed (non-fatal): {e!r}'
                )

            try:
                await cdp.send('Emulation.setTimezoneOverride', {
                    'timezoneId': 'America/Los_Angeles',
                })
                LOG.info('CDP timezone override applied: America/Los_Angeles')
            except Exception as e:
                LOG.warning(
                    f'CDP timezone override failed (non-fatal): {e!r}'
                )

            try:
                await cdp.send('Emulation.setLocaleOverride', {
                    'locale': 'en-US',
                })
                LOG.info('CDP locale override applied: en-US')
            except Exception as e:
                LOG.warning(
                    f'CDP locale override failed (non-fatal): {e!r}'
                )

            try:
                await cdp.send('Emulation.setDeviceMetricsOverride', {
                    'width': vp_w,
                    'height': vp_h,
                    'deviceScaleFactor': vp_dpr,
                    'mobile': True,
                    'screenWidth': vp_w,
                    'screenHeight': vp_h,
                })
                LOG.info(
                    f'CDP device metrics override applied: '
                    f'viewport={vp_w}x{vp_h} dpr={vp_dpr} screen={vp_w}x{vp_h}'
                )
            except Exception as e:
                LOG.warning(
                    f'CDP device metrics override failed (non-fatal): {e!r}'
                )

            try:
                await cdp.send('Emulation.setTouchEmulationEnabled', {
                    'enabled': True,
                    'maxTouchPoints': 5,
                })
                await cdp.send('Emulation.setEmitTouchEventsForMouse', {
                    'enabled': True,
                    'configuration': 'mobile',
                })
                LOG.info('CDP touch emulation override applied: maxTouchPoints=5 mobile')
            except Exception as e:
                LOG.warning(
                    f'CDP touch emulation override failed (non-fatal): {e!r}'
                )

            try:
                # Throughput in bytes/sec; 2.2 Mbps = 2.2 * 1024 * 1024 / 8.
                # Latency in ms (one-way; total RTT is approximately 2x).
                # Pin to qemu's emulated mobile-network values so navigator.connection
                # reports the same downlink/rtt that real Android Chrome would.
                await cdp.send('Network.emulateNetworkConditions', {
                    'offline': False,
                    'latency': 100,
                    'downloadThroughput': int(2.2 * 1024 * 1024 / 8),
                    'uploadThroughput': int(1.0 * 1024 * 1024 / 8),
                })
                LOG.info('CDP network conditions override applied: 2.2Mbps/100ms')
            except Exception as e:
                LOG.warning(
                    f'CDP network conditions override failed (non-fatal): {e!r}'
                )

            await page.goto(
                'https://careers.walmart.com/',
                wait_until='domcontentloaded',
                timeout=int(timeout_s * 1000),
            )
            await asyncio.sleep(2)

            await _drive_to_signup_page(
                page, context,
                email=task_info.email,
                started=started,
                deadline=deadline,
                signals=signals,
                mouse=mouse,
                win_w=vp_w,
                win_h=vp_h,
            )

            warmup_ok = (
                signals.tmx_guid.is_set()
                and signals.drfdi_204.is_set()
                and signals.si_obs_200.is_set()
                and signals.device_ref.is_set()
                and signals.get_login_options.is_set()
                and signals.get_signup_module.is_set()
            )
            if not warmup_ok:
                await _save_failure_screenshot(page, 'warmup')
                return SignUpResult(
                    success=False,
                    error_code='BROWSER_WARMUP_INCOMPLETE',
                    error_message=(
                        f'tmx={signals.tmx_guid.is_set()} '
                        f'drfdi204={signals.drfdi_204.is_set()} '
                        f'siobs={signals.si_obs_200.is_set()} '
                        f'devref={signals.device_ref.is_set()} '
                        f'glogin={signals.get_login_options.is_set()} '
                        f'gsignup={signals.get_signup_module.is_set()}'
                    ),
                    user_agent=user_agent,
                    accept_language='en-US',
                    dpr=f'{vp_dpr:g}',
                )

            # Post-warmup state machine.
            form_filled = False
            submit_clicked = False
            first_resp_snapshot = -1   # set when submit_clicked transitions
            first_resp_idx: int | None = None  # index into signup_responses

            # Run jitter through the signup-form state machine too — page is
            # still PX-instrumented. Cancel around the deliberate type+click
            # windows, restart after each.
            signup_jitter: asyncio.Task | None = None
            if mouse is not None:
                signup_jitter = asyncio.create_task(
                    _idle_cursor_jitter(mouse, vp_w, vp_h, warmup=False)
                )

            while time.time() < deadline:
                solved_this_iter = False
                try:
                    if await _try_solve_px_hold(page):
                        signals.px_hold_solved_count += 1
                        await asyncio.sleep(1.5)
                        solved_this_iter = True
                except Exception as e:
                    LOG.debug(f'PX hold poll raised (non-fatal): {e!r}')

                if not solved_this_iter:
                    if not form_filled:
                        # Pause jitter for the deliberate firstName/lastName/
                        # password typing window; restart after.
                        await _cancel_jitter(signup_jitter)
                        filled_now = await _fill_signup_form(
                            page,
                            first_name=task_info.first_name,
                            last_name=task_info.last_name,
                            password=task_info.password,
                            mouse=mouse,
                        )
                        if mouse is not None:
                            signup_jitter = asyncio.create_task(
                                _idle_cursor_jitter(mouse, vp_w, vp_h, warmup=False)
                            )
                        if filled_now:
                            form_filled = True
                    elif not submit_clicked:
                        await _cancel_jitter(signup_jitter)
                        if await _click_first_match(page, _SIGNUP_SELECTORS['submit']):
                            submit_clicked = True
                            first_resp_snapshot = len(signup_responses)
                            LOG.info(
                                f'submit clicked; awaiting SignUp response '
                                f'(snapshot at #{first_resp_snapshot})'
                            )
                        if mouse is not None:
                            signup_jitter = asyncio.create_task(
                                _idle_cursor_jitter(mouse, vp_w, vp_h, warmup=False)
                            )
                    elif first_resp_idx is None:
                        if len(signup_responses) > first_resp_snapshot:
                            first_resp_idx = first_resp_snapshot
                            LOG.info(
                                f'first SignUp response captured '
                                f'(idx={first_resp_idx})'
                            )
                            await _cancel_jitter(signup_jitter)
                            break
                await asyncio.sleep(0.5)

            if first_resp_idx is None:
                # Deadline tripped before the first SignUp response.
                await _cancel_jitter(signup_jitter)
                phase = (
                    'form_fill' if not form_filled
                    else 'submit' if not submit_clicked
                    else 'await_first_response'
                )
                await _save_failure_screenshot(page, phase)
                return SignUpResult(
                    success=False,
                    error_code='BROWSER_TIMEOUT',
                    error_message=f'phase={phase}; url={page.url}',
                    user_agent=user_agent,
                    accept_language='en-US',
                    dpr=f'{vp_dpr:g}',
                )

            return await _finish_after_first_signup(
                page,
                task_info,
                signup_responses=signup_responses,
                first_resp_idx=first_resp_idx,
                user_agent=user_agent,
                accept_language='en-US',
                dpr=f'{vp_dpr:g}',
            )
        finally:
            await browser.close()


# navigator.userAgentData in-place shim — registered via context.add_init_script()
# so it runs at document_start in ALL frames (including cross-origin
# h.online-metrix.net / crcldu.com) before ANY page JS executes.
# Navigator.prototype.userAgentData is non-configurable in Chromium 147, so we
# patch the EXISTING instance in-place via Object.defineProperty on the object
# itself rather than on its prototype.
_UAD_INIT_SHIM_JS = r"""
(function () {
    'use strict';
    if (window.__uad_init_shim) return;
    window.__uad_init_shim = true;
    var _brands = [
        {brand: 'Not A;Brand', version: '99'},
        {brand: 'Chromium', version: '109'},
        {brand: 'Google Chrome', version: '109'},
    ];
    var _brandsFull = [
        {brand: 'Not A;Brand', version: '99.0.0.0'},
        {brand: 'Chromium', version: '109.0.5414.119'},
        {brand: 'Google Chrome', version: '109.0.5414.119'},
    ];
    var _model = '';
    var _platformVersion = '13.0.0';
    try {
        var _m = navigator.userAgent.match(/Android (\d+);\s*([^)]+?)\s*(?:Build|\))/i);
        if (_m) { _platformVersion = _m[1] + '.0.0'; _model = _m[2].trim(); }
    } catch (e) {}
    var _allHints = {
        architecture: 'arm', bitness: '64',
        brands: _brands, fullVersionList: _brandsFull,
        mobile: true, model: _model, platform: 'Android',
        platformVersion: _platformVersion, uaFullVersion: '109.0.5414.119', wow64: false,
    };
    function _ghev(hints) {
        var hs = Array.isArray(hints) ? hints : [];
        var r = {
            brands: _brands.map(function (b) { return Object.assign({}, b); }),
            mobile: true,
            platform: 'Android',
        };
        var src = hs.length ? hs : Object.keys(_allHints);
        for (var i = 0; i < src.length; i++) {
            var h = src[i];
            if (h in _allHints) {
                var v = _allHints[h];
                r[h] = Array.isArray(v) ? v.map(function (x) { return Object.assign({}, x); }) : v;
            }
        }
        return Promise.resolve(r);
    }
    var _uad = navigator.userAgentData;
    if (_uad) {
        try { Object.defineProperty(_uad, 'brands', {get: function () { return _brands.map(function (b) { return Object.assign({}, b); }); }, configurable: true, enumerable: true}); } catch (e) {}
        try { Object.defineProperty(_uad, 'mobile', {get: function () { return true; }, configurable: true, enumerable: true}); } catch (e) {}
        try { Object.defineProperty(_uad, 'platform', {get: function () { return 'Android'; }, configurable: true, enumerable: true}); } catch (e) {}
        try { Object.defineProperty(_uad, 'getHighEntropyValues', {value: _ghev, writable: true, configurable: true}); } catch (e) {}
    }
})();
"""


class _LocalConnectProxy:
    """Minimal CONNECT-forwarding proxy that pre-authenticates to the upstream.

    patchright's launch_persistent_context doesn't properly handle the standard
    HTTP 407-then-resend auth challenge flow for proxy CONNECT tunnels — Chrome
    receives 407 from bypassproxies.com but fails to resend with credentials in
    non-interactive (automated) mode, causing ERR_TUNNEL_CONNECTION_FAILED.

    This class starts a tiny asyncio TCP server on 127.0.0.1:PORT. Chrome
    sends unauthenticated CONNECTs to localhost; we add the Proxy-Authorization
    header and forward to the real upstream. Chrome never sees a 407.

        Chrome → localhost:PORT (no auth) → upstream:PORT (with Basic auth)
    """

    def __init__(self, upstream_host: str, upstream_port: int, username: str, password: str):
        self._host = upstream_host
        self._port = upstream_port
        self._auth = base64.b64encode(f'{username}:{password}'.encode()).decode()
        self._server: asyncio.AbstractServer | None = None
        self.local_port: int = 0

    async def start(self) -> '_LocalConnectProxy':
        self._server = await asyncio.start_server(self._handle, '127.0.0.1', 0)
        self.local_port = self._server.sockets[0].getsockname()[1]
        return self

    async def stop(self) -> None:
        # wait_closed() blocks until every CURRENT connection is closed, not
        # just the listening socket. CONNECT tunnels through the upstream proxy
        # don't always close cleanly when the browser context tears down, so
        # the worker would hang here indefinitely — losing the success record
        # because `run_browser_signup_adv` never returned to the runner. Cap
        # the wait so the worker can return.
        if self._server:
            self._server.close()
            try:
                await asyncio.wait_for(self._server.wait_closed(), timeout=5)
            except asyncio.TimeoutError:
                LOG.debug('_LocalConnectProxy.stop: wait_closed timed out (non-fatal)')

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        # A working residential proxy should complete the CONNECT handshake
        # within a few seconds.  Dead/saturated proxies hang until the OS
        # times them out, which can be minutes.  20s is enough for a real
        # proxy under load while keeping failure latency manageable — at
        # 10 concurrent workers a 60s timeout means 10 minutes of wall-clock
        # wasted per full cycle of dead entries.
        UPSTREAM_CONNECT_TIMEOUT = 20.0
        UPSTREAM_READ_TIMEOUT = 20.0
        CLIENT_READ_TIMEOUT = 30.0

        target = '?'
        up_w = None
        try:
            line = await asyncio.wait_for(reader.readline(), timeout=CLIENT_READ_TIMEOUT)
            while True:
                h = await asyncio.wait_for(reader.readline(), timeout=CLIENT_READ_TIMEOUT)
                if h in (b'\r\n', b'\n', b''):
                    break
            parts = line.decode(errors='replace').split()
            if len(parts) < 2 or parts[0].upper() != 'CONNECT':
                writer.write(b'HTTP/1.1 405 Method Not Allowed\r\n\r\n')
                await writer.drain()
                return
            target = parts[1]
            up_r, up_w = await asyncio.wait_for(
                asyncio.open_connection(self._host, self._port),
                timeout=UPSTREAM_CONNECT_TIMEOUT,
            )
            up_w.write((
                f'CONNECT {target} HTTP/1.1\r\n'
                f'Host: {target}\r\n'
                f'Proxy-Authorization: Basic {self._auth}\r\n'
                f'Proxy-Connection: Keep-Alive\r\n'
                f'\r\n'
            ).encode())
            await up_w.drain()
            status = await asyncio.wait_for(up_r.readline(), timeout=UPSTREAM_READ_TIMEOUT)
            while True:
                h = await asyncio.wait_for(up_r.readline(), timeout=UPSTREAM_READ_TIMEOUT)
                if h in (b'\r\n', b'\n', b''):
                    break
            if b'200' not in status:
                LOG.warning(
                    f'_LocalConnectProxy: upstream CONNECT {target} returned '
                    f'non-200: {status.decode(errors="replace").strip()!r}'
                )
                writer.write(b'HTTP/1.1 502 Bad Gateway\r\n\r\n')
                await writer.drain()
                try:
                    up_w.close()
                except Exception:
                    pass
                return
            writer.write(b'HTTP/1.1 200 Connection established\r\n\r\n')
            await writer.drain()

            async def _pipe(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
                try:
                    while True:
                        d = await r.read(65536)
                        if not d:
                            break
                        w.write(d)
                        await w.drain()
                except Exception:
                    pass
                finally:
                    try:
                        w.close()
                    except Exception:
                        pass

            await asyncio.gather(_pipe(reader, up_w), _pipe(up_r, writer))
        except asyncio.TimeoutError:
            # Most common failure: upstream took too long. Tell the client
            # explicitly so patchright surfaces it cleanly instead of a
            # silent-close ERR_TUNNEL_CONNECTION_FAILED.
            LOG.warning(
                f'_LocalConnectProxy: upstream timeout for CONNECT {target} '
                f'(connect/read budget exhausted)'
            )
            try:
                writer.write(b'HTTP/1.1 504 Gateway Timeout\r\n\r\n')
                await writer.drain()
            except Exception:
                pass
            if up_w is not None:
                try:
                    up_w.close()
                except Exception:
                    pass
        except Exception as exc:
            # Log instead of silently swallowing — silent failures here
            # looked identical to "proxy rejected the CONNECT" from the
            # client side, leading to a long debugging session in
            # June 2026 where we kept blaming the upstream provider.
            LOG.warning(
                f'_LocalConnectProxy: handler exception for CONNECT {target}: '
                f'{type(exc).__name__}: {str(exc)[:120]}'
            )
            try:
                writer.write(b'HTTP/1.1 502 Bad Gateway\r\n\r\n')
                await writer.drain()
            except Exception:
                pass
            if up_w is not None:
                try:
                    up_w.close()
                except Exception:
                    pass
        finally:
            try:
                writer.close()
            except Exception:
                pass


def _build_fp_globals_js(fp_export_json: str, battery: dict) -> str:
    """Build the __wmFp add_init_script string.

    Inlines getBattery() installation so it runs at document creation
    (guaranteed first) regardless of extension-script ordering.  Uses
    __pxBatteryRawInstalled as a mutex so the extension and BATTERY_SHIM_RAW
    skip their battery sections when this script has already run.
    """
    import json as _j
    bat_json = _j.dumps(battery, separators=(',', ':'))
    return (
        '(function(){'
        'var _w=typeof self!=="undefined"?self:window;'
        # Set __wmFp
        'try{Object.defineProperty(_w,"__wmFp",{'
        'value:Object.freeze(' + fp_export_json + '),'
        'writable:false,configurable:false});}catch(_e){}'
        # Install getBattery() now, before extension content scripts run.
        # Guard: __pxBatteryRawInstalled is the same flag checked by
        # BATTERY_SHIM_RAW, so whichever runs first wins and the other skips.
        'if(!_w.__pxBatteryRawInstalled){'
        '_w.__pxBatteryRawInstalled=true;'
        'var _bat=' + bat_json + ';'
        'var _bobj={'
        'charging:_bat.charging,'
        'chargingTime:_bat.chargingTime==null?Infinity:_bat.chargingTime,'
        'dischargingTime:_bat.dischargingTime==null?Infinity:_bat.dischargingTime,'
        'level:_bat.level,'
        'onchargingchange:null,onchargingtimechange:null,'
        'ondischargingtimechange:null,onlevelchange:null,'
        'addEventListener:function(){},removeEventListener:function(){},'
        'dispatchEvent:function(){return true;}'
        '};'
        'try{Object.defineProperty(Navigator.prototype,"getBattery",{'
        'value:function getBattery(){return Promise.resolve(_bobj);},'
        'writable:true,configurable:true,enumerable:true});}catch(_e){}'
        '}'
        '})();'
    )


async def run_browser_signup_adv(
    task_info: TaskInfo,
    sso: WalmartSSOContext | None = None,
    proxy: str | None = None,
    *,
    headless: bool = False,
    timeout_s: float = DEFAULT_WARMUP_TIMEOUT_S,
) -> SignUpResult:
    """Production port of a.py's `run()` — direct identity URL, patchright,
    `launch_persistent_context`, inline a.py closures (raise_if_px /
    _human_type / _verify_and_patch / _idle_cursor_jitter). After Create
    Account, captures the first SignUp mutation response and finishes
    (no email OTP step).

    Why patchright (not playwright): `HumanMouseController.click(selector)`
    resolves the selector via `page.locator(selector)` and isinstance-checks
    the result; it only recognizes patchright's Locator class. Using regular
    playwright here throws `Unsupported target type: <class 'playwright...
    Locator'>`. a.py works because it uses patchright, so adv does too.

    Counterpart to `run_browser_signup` (careers/mobile warmup variant).
    Selectable via WALMART_BROWSER_FLOW=adv|careers; default is 'adv'.
    """
    # Deferred imports — patchright is heavy and only adv needs it; the
    # careers variant uses regular playwright at module level.
    from patchright.async_api import async_playwright as patchright_playwright  # noqa: PLC0415
    from utils.tools import rnet_client, send_request  # noqa: PLC0415
    from utils.root import get_bundle_root, get_project_root  # noqa: PLC0415

    if sso is None:
        sso = WalmartSSOContext.fresh()

    # ── Local CONNECT sidecar (shared by wreq + patchright) ──────────────────
    # Two reasons to wrap the upstream proxy with a local TCP-tunnel sidecar:
    #   1. patchright's launch_persistent_context doesn't handle 407 proxy-auth
    #      challenges in non-interactive mode (Chrome can't resend with creds),
    #      causing ERR_TUNNEL_CONNECTION_FAILED — long-standing issue.
    #   2. wreq talking DIRECTLY to some upstream proxy stacks (wealthproxies in
    #      particular) is intermittently flaky: sometimes 502, sometimes
    #      timeout, sometimes success. Confirmed via raw-socket replay 2026-05-31
    #      that wealthproxies accepts wreq's EXACT CONNECT bytes 20/20, AND
    #      wreq-through-mitm-to-wealthproxies also succeeds reliably. So it's
    #      a wreq-direct-connection quirk, not a CONNECT-format issue.
    # The local sidecar bypasses both problems: client → 127.0.0.1 → upstream.
    _local_proxy: _LocalConnectProxy | None = None
    _wreq_proxy_url: str | None = proxy
    if proxy:
        _up_parsed = urlparse(proxy)
        if _up_parsed.username:
            _local_proxy = _LocalConnectProxy(
                _up_parsed.hostname, _up_parsed.port or 8080,
                _up_parsed.username, _up_parsed.password or '',
            )
            await _local_proxy.start()
            _wreq_proxy_url = f'http://127.0.0.1:{_local_proxy.local_port}'
            LOG.info(
                f'adv: local auth proxy started -> 127.0.0.1:{_local_proxy.local_port} '
                f'(upstream {_up_parsed.hostname}:{_up_parsed.port})'
            )

    # ── Proxy-derived timezone (a.py:36) ─────────────────────────────────────
    # Look up the proxy's exit-IP timezone via ifconfig.co so the browser
    # locale/timezone aren't mismatched against the IP. Falls back to LA on
    # lookup failure. Uses the local sidecar (above) when present.
    async def _get_proxy_timezone(raw_proxy) -> str | None:
        # Prefer the local sidecar — same upstream IP, but wreq talks to
        # 127.0.0.1 which is reliable. Falls back to building a URL from
        # raw_proxy parts when no sidecar (e.g. unauthenticated proxy or
        # no proxy supplied).
        if _wreq_proxy_url:
            proxy_http = _wreq_proxy_url
        else:
            if isinstance(raw_proxy, (list, tuple)):
                parts = list(raw_proxy)
            else:
                parts = str(raw_proxy).split(':')
            if len(parts) >= 4:
                host, port, user, pwd = parts[:4]
                proxy_http = f'http://{user}:{pwd}@{host}:{port}'
            elif len(parts) >= 2:
                host, port = parts[:2]
                proxy_http = f'http://{host}:{port}'
            else:
                return None
        client = rnet_client(proxy=proxy_http)
        resp = await send_request(
            client=client, url='https://ifconfig.co/',
            headers={'Accept': 'application/json'},
            return_resp=True, tries=2, timeout=20,
        )
        if not resp or resp.status.as_int() != 200:
            return None
        data = await resp.json()
        return data.get('time_zone')

    tz: str | None = None
    raw_proxy = getattr(task_info, 'raw_proxy', None)
    if raw_proxy:
        try:
            tz = await _get_proxy_timezone(raw_proxy)
        except Exception as e:
            LOG.warning(f'adv: proxy tz lookup raised: {e!r}')
    if not tz:
        LOG.warning('adv: proxy timezone lookup failed; using America/Los_Angeles')
        tz = 'America/Los_Angeles'
    LOG.info(f'adv: proxy timezone={tz}')

    # ── Mobile profile (a.py:210-212) ────────────────────────────────────────
    fp = random_fingerprint()
    mobile_ua = random_mobile_ua(fp)
    win_w, win_h, vp_dpr = random_mobile_viewport(fp)
    LOG.info(f'adv: mobile profile ua={mobile_ua[:70]} vp={win_w}x{win_h}@{vp_dpr}')

    # ── fp globals injection ────────────────────────────────────────────────
    # MAIN-world shim (BATTERY_SHIM_RAW) and worker-world shim (_SNR_PREPEND
    # via route inject) both read from a `__wmFp` global to derive GPU /
    # GREASE brand stack / UAD model / platformVersion / uaFullVersion from
    # the picked real-device fingerprint. This is the actual "use the
    # collected fingerprint" wiring — without it, shims fall back to
    # hand-typed Chrome 109 / Adreno 730 constants regardless of fp.
    import json as _json_for_fp  # noqa: PLC0415 -- session-local
    # Generate battery state deterministically from the current hour so every
    # frame (main + cross-origin iframes like TMX's h.online-metrix.net) computes
    # the SAME values independently, without coordination. The JS in content_main.js
    # and BATTERY_SHIM_RAW use the identical formula (Date.now()/3600000) so even if
    # a dynamic iframe runs the extension before add_init_script fires, the computed
    # value is bit-for-bit identical — eliminating the TMX batst inconsistency tell.
    _hr = int(time.time() // 3600)
    _h1 = (_hr * 1003) & 0x7FFF
    _bat_lvl = round(0.28 + (_h1 % 65) / 100, 2)
    _bat_chg = (_h1 & 1) == 0
    _fp_battery = {
        'level': _bat_lvl,
        'charging': _bat_chg,
        'chargingTime': ((_h1 * 17 + 900) % 2701) + 900 if _bat_chg else None,
        'dischargingTime': None if _bat_chg else ((_h1 * 31 + 3000) % 8001) + 3000,
    }
    _fp_globals_js = ''
    if fp is not None:
        # Some fingerprints in the pool were captured from a patchright build
        # that reports Edge brands — fp['uad'] has Edge identity. Override only
        # those: __wmFp.uad is read by the extension JS proxy and
        # _SNR_UAD_REPLACEMENT, so fixing it here fixes both simultaneously.
        # Chrome-branded fingerprints keep their original UAD data (which
        # includes real GREASE values and accurate patch versions).
        _fp_uad = dict(fp.get('uad') or {})
        _fp_uad_brands = _fp_uad.get('brands') or []
        _has_edge = any('Microsoft Edge' in (b.get('brand') or '') for b in _fp_uad_brands)
        if _has_edge:
            _uad_meta = _build_user_agent_metadata(mobile_ua)
            _fp_uad['brands'] = _uad_meta['brands']
            _fp_uad['fullVersionList'] = _uad_meta['fullVersionList']
            _fp_uad['uaFullVersion'] = _uad_meta['fullVersion']
            LOG.info(f'adv: fp {fp.get("id")} has Edge UAD brands → overriding with Chrome/{_uad_meta["fullVersion"]}')
        _fp_export = {
            'id': fp.get('id'),
            'webgl': fp.get('webgl') or {},
            'uad': _fp_uad,
            'navigator': fp.get('navigator') or {},
            'viewport': fp.get('viewport') or {},
            'timezone': tz,
            'battery': _fp_battery,
        }
        _fp_export_json = _json_for_fp.dumps(_fp_export, separators=(',', ':'))
        _fp_globals_js = _build_fp_globals_js(_fp_export_json, _fp_battery)
        LOG.info(f'adv: fp loaded id={fp.get("id")!r} (GPU/GREASE/UAD will be fp-derived) battery={_fp_battery}')
    else:
        # Even without a full fingerprint, inject __wmFp with at minimum the
        # session-constant battery so cross-frame battery values are consistent.
        _fp_export_json = _json_for_fp.dumps({'battery': _fp_battery}, separators=(',', ':'))
        _fp_globals_js = _build_fp_globals_js(_fp_export_json, _fp_battery)
        LOG.warning('adv: no fp from random_fingerprint(); shims fall back to hand-typed defaults (battery still session-constant)')

    user_agent = ''  # populated from navigator.userAgent post-launch
    started = time.time()
    deadline = started + timeout_s
    signup_responses: list[dict] = []
    # Set by on_response when GetLoginOptions returns loginOptions with
    # `canUsePassword: True` (the unambiguous "this email already has an
    # account" signal — confirmed against a real registered-email response on
    # 2026-05-31: canUsePassword=True, lastLoginPreference='PASSWORD'). Used
    # as a fast-path early-bail; the URL/selector loop below is the fallback.
    _email_registered_flag: dict = {'value': False, 'login_id': None}
    _tmx_payloads: list[dict] = []  # captured TMX telemetry payloads
    # _tmx_key[0] = first drfdisvc loader key (kept for compat)
    # _tmx_key[1] = dpid from SignUp POST header (highest-priority, same value as loader key)
    # Both drfdisvc and omx use the SAME device_profile_ref_id as the XOR key.
    _tmx_key: list[str] = []
    _drfdi_loader_keys: list[str] = []  # all drfdisvc loader keys seen (may be >1 per session)
    _tmx_urls: list[str] = []           # all TMX request URLs (debugging)
    _omx_bundle: list[bytes] = []       # h.online-metrix.net HTML bundle (captured once)

    _HEX_RE = re.compile(r'^[0-9a-fA-F]+$')

    async def on_request_tmx(req) -> None:
        try:
            url = req.url
            is_drfdi = 'drfdisvc.walmart.com' in url
            is_omx = 'online-metrix.net' in url
            if not is_drfdi and not is_omx:
                return
            from urllib.parse import urlparse as _up, parse_qs as _pqs
            parsed = _up(url)
            qs = _pqs(parsed.query)

            _tmx_urls.append(f'{req.method} {"DRFDI" if is_drfdi else "OMX"} {url[:200]}')

            if is_drfdi and '.js' in parsed.path:
                # drfdisvc loader .js URL — device_profile_ref_id is the longest
                # lowercase-alnum-dash value in the query string (30-50 chars, not the 8-char org_id).
                for k, vals in qs.items():
                    v = vals[0] if vals else ''
                    if 30 <= len(v) <= 50 and re.match(r'^[a-z0-9_-]+$', v):
                        if v not in _drfdi_loader_keys:
                            _drfdi_loader_keys.append(v)
                            LOG.debug(f'TMX drfdi key[{len(_drfdi_loader_keys)-1}]: {v}')
                        if not _tmx_key:
                            _tmx_key.append(v)
                        break
                return  # no telemetry in the loader JS request itself

            # Capture hex je=/jf= telemetry params from both hosts.
            # All real fingerprint data is hex-encoded XOR (same cipher, different key per host).
            for k, vals in qs.items():
                v = vals[0] if vals else ''
                if len(v) < 40:
                    continue
                if _HEX_RE.match(v):
                    _tmx_payloads.append({
                        'param': k, 'hex': v,
                        'path': parsed.path, 'enc': 'hex',
                        'host': 'drfdi' if is_drfdi else 'omx',
                    })

            # POST body
            if req.method in ('POST', 'PUT'):
                try:
                    body = req.post_data or ''
                    if body:
                        _tmx_payloads.append({
                            'param': '__body__', 'hex': body[:4000],
                            'path': parsed.path, 'enc': 'raw',
                            'host': 'drfdi' if is_drfdi else 'omx',
                        })
                except Exception:
                    pass
        except Exception:
            pass

    async def on_response_tmx(resp) -> None:
        try:
            url = resp.url
            if 'online-metrix.net' not in url:
                return
            ct = resp.headers.get('content-type', '')
            # Capture the iframe HTML bundle (117KB) served once per session.
            if ('text/html' in ct or 'javascript' in ct) and not _omx_bundle:
                try:
                    body = await resp.body()
                    if len(body) > 10_000:
                        _omx_bundle.append(body)
                        LOG.info(f'TMX omx bundle captured: {len(body)} bytes from {url[:100]}')
                        # Save for static analysis
                        _bundle_path = Path(__file__).parent.parent / 'notes' / 'decode' / 'onlinemetrix_capture.bin'
                        _bundle_path.write_bytes(body)
                        LOG.info(f'TMX omx bundle saved to {_bundle_path}')
                except Exception as _be:
                    LOG.debug(f'TMX omx bundle read err: {_be!r}')
        except Exception:
            pass

    # ── Live payload capture (PX / SNR / vendor) ─────────────────────────────
    # Saves POST bodies for PX, si/snr, TMX, and Walmart graphql to a
    # timestamped directory so we can diff what's actually sent today.
    # Suffix includes PID + an in-process counter so two concurrent workers
    # that hit their first POST in the same wall-clock second don't collide
    # into one dir (which previously interleaved their captures and made
    # decoded sessions impossible to compare).
    _capture_dir: Path | None = None
    _capture_seq = [0]

    def _get_capture_dir() -> Path:
        nonlocal _capture_dir
        if _capture_dir is None:
            ts = time.strftime('%Y%m%d_%H%M%S')
            uniq = f'{os.getpid()}-{id(_capture_seq):x}'
            _capture_dir = Path(__file__).parent.parent / 'notes' / 'decode' / 'runner_capture' / f'{ts}_{uniq}'
            _capture_dir.mkdir(parents=True, exist_ok=True)
        return _capture_dir

    def _prune_capture_sessions(max_files: int = 5_000) -> int:
        """Delete oldest capture sessions when total file count exceeds *max_files*.

        Each bot run creates a timestamped directory under
        ``notes/decode/runner_capture/`` (~78 files / ~4 MB per session).
        Without pruning this grows unbounded — we saw 3,057 sessions /
        240K files / 12 GB before adding this cap.

        Runs as a fire-and-forget task in the outer finally so it never
        blocks the worker loop.

        Returns number of sessions deleted (0 if under the cap).
        """
        capture_root = Path(__file__).parent.parent / 'notes' / 'decode' / 'runner_capture'
        if not capture_root.exists():
            return 0
        try:
            sessions = sorted(
                [d for d in capture_root.iterdir() if d.is_dir()],
                key=lambda d: d.name,  # timestamped names sort chronologically
            )
        except OSError:
            return 0
        if not sessions:
            return 0

        # Count files per session — files are flat in each session dir,
        # so iterdir is cheap (one syscall per file, no recursion).
        total_files = 0
        session_file_counts: list[int] = []
        for d in sessions:
            try:
                n = sum(1 for _ in d.iterdir())
            except OSError:
                n = 0
            session_file_counts.append(n)
            total_files += n

        if total_files <= max_files:
            return 0

        # Delete oldest sessions until we're under the cap.
        deleted = 0
        for i, d in enumerate(sessions):
            if total_files <= max_files:
                break
            try:
                shutil.rmtree(d, ignore_errors=True)
                deleted += 1
                total_files -= session_file_counts[i]
            except Exception:
                pass

        if deleted:
            LOG.info(
                f'capture prune: deleted {deleted} oldest sessions '
                f'({total_files} files kept, cap={max_files})'
            )
        return deleted

    def _classify_vendor(url: str) -> str | None:
        if 'px-cloud.net' in url or 'px-cdn.net' in url or '/px/' in url or 'perimeterx' in url:
            return 'px'
        if '/si/' in url or 'snr' in url.lower():
            return 'snr'
        if 'drfdisvc.walmart.com' in url or 'online-metrix.net' in url:
            return 'tmx'
        if 'orchestra/idp/graphql' in url or '/account/' in url:
            return 'walmart'
        return None

    async def on_request_capture(req) -> None:
        try:
            vendor = _classify_vendor(req.url)
            if vendor is None or req.method not in ('POST', 'PUT'):
                return
            body = req.post_data_buffer
            if not body:
                body = (req.post_data or '').encode()
            if not body:
                return
            seq = _capture_seq[0]; _capture_seq[0] += 1
            d = _get_capture_dir()
            fname = d / f'{seq:04d}_{vendor}_req.bin'
            fname.write_bytes(body)
            LOG.info(f'capture: REQ {vendor} {req.url[:80]} -> {fname.name} ({len(body)}B)')
        except Exception:
            pass

    async def on_response_capture(resp) -> None:
        try:
            vendor = _classify_vendor(resp.url)
            if vendor is None:
                return
            try:
                body = await resp.body()
            except Exception:
                return
            if not body:
                return
            seq = _capture_seq[0]; _capture_seq[0] += 1
            d = _get_capture_dir()
            fname = d / f'{seq:04d}_{vendor}_resp_{resp.status}.bin'
            fname.write_bytes(body)
            LOG.info(f'capture: RESP {vendor} {resp.url[:80]} -> {fname.name} ({len(body)}B)')
        except Exception:
            pass

    async def on_request_signup_header(req) -> None:
        try:
            if 'orchestra/idp/graphql' not in req.url:
                return
            if req.method != 'POST':
                return
            dpid = (req.headers.get('device_profile_ref_id')
                    or req.headers.get('DEVICE_PROFILE_REF_ID', ''))
            if dpid:
                # Index 1 = SignUp POST dpid (highest priority for decode key).
                if len(_tmx_key) > 1:
                    _tmx_key[1] = dpid
                else:
                    while len(_tmx_key) < 1:
                        _tmx_key.append('')
                    _tmx_key.append(dpid)
        except Exception:
            pass

    async def on_response(resp) -> None:
        try:
            if 'orchestra/idp/graphql' not in resp.url:
                return
            if resp.request.method != 'POST':
                return
            op = (
                resp.request.headers.get('x-apollo-operation-name')
                or resp.request.headers.get('X-Apollo-Operation-Name')
                or ''
            )
            if op == 'GetLoginOptions':
                # Fast-path early-bail: a populated loginOptions with
                # `canUsePassword: True` means Walmart has an account on file.
                # Verified shape (2026-05-31, registered email):
                #   {'loginId': 'foo@outlook.com', 'canUsePassword': True,
                #    'signInPreference': 'PASSWORD',
                #    'lastLoginPreference': 'PASSWORD', ...}
                # We check ONLY `canUsePassword is True` (strict bool match);
                # the previous attempt that also included
                # `signInPreference is not None` false-positived on new emails
                # where Walmart returned `signInPreference: ""`. The URL-based
                # detection below is the fallback for any edge case this
                # check misses.
                try:
                    import json as _json_glo  # noqa: PLC0415
                    body = await resp.text()
                    data = _json_glo.loads(body) if body else {}
                    login_opts = (
                        ((data or {}).get('data') or {}).get('getLoginOptions') or {}
                    ).get('loginOptions')
                    LOG.info(f'adv: GetLoginOptions loginOptions={login_opts!r}')
                    if isinstance(login_opts, dict) and login_opts.get('canUsePassword') is True:
                        if not _email_registered_flag['value']:
                            _email_registered_flag['value'] = True
                            _email_registered_flag['login_id'] = login_opts.get('loginId')
                            LOG.info(
                                f'adv: canUsePassword=True → email already '
                                f'registered (loginId={login_opts.get("loginId")!r})'
                            )
                except Exception as _glo_e:
                    LOG.debug(f'adv: GetLoginOptions parse failed: {_glo_e!r}')
                return
            if op != 'SignUp':
                return
            try:
                body_text = await resp.text()
            except Exception as exc:
                LOG.warning(f'adv SignUp resp.text() failed: {exc!r}')
                body_text = ''
            signup_responses.append({
                'status': resp.status,
                'body': body_text,
                'received_at': time.time(),
            })
            LOG.info(
                f'adv SignUp response #{len(signup_responses)}: '
                f'status={resp.status} body_len={len(body_text)}'
            )
        except Exception as exc:
            LOG.debug(f'adv on_response error (non-fatal): {exc!r}')

    proxy_cfg = _parse_proxy_for_patchright(proxy)
    user_data_dir = (
        f'{get_project_root()}/browser_data/b/{int(time.time())}_'
        f'{random.randint(1000, 9999)}'
    )

    # If we created a local CONNECT sidecar at the top of this function (shared
    # between wreq and patchright — see the early `_local_proxy` block),
    # rewrite patchright's proxy_cfg to point at it. The sidecar handles
    # Proxy-Authorization upstream, so patchright doesn't need creds.
    if _local_proxy is not None:
        proxy_cfg = {'server': f'http://127.0.0.1:{_local_proxy.local_port}'}

    # patchright injects its stealth init scripts by routing the page through a
    # pseudo-host `patchright-init-script-inject.internal` and fulfilling that
    # request locally via CDP interception (the path it was designed for on a
    # direct, proxy-less connection). With a proxy configured, Chrome instead
    # tries to CONNECT-tunnel that host through the proxy. A residential upstream
    # can't resolve `.internal`, returns 502, and patchright surfaces it as a
    # fatal ERR_TUNNEL_CONNECTION_FAILED — the session dies before it ever
    # reaches identity.walmart.com (also seen as a 30s ERR_TIMED_OUT when the
    # upstream stalls instead of 502ing). Bypassing the proxy for that host
    # restores the local-fulfillment path and keeps the injection working.
    # NOTE (2026-06-03): a proxy `bypass` for patchright-init-script-inject.internal
    # was tried here but it made Chrome route identity.walmart.com DIRECT (egress
    # fails NAME_NOT_RESOLVED). Removed — the real issue is the proxied nav itself.

    class _PXBlocked(Exception):
        pass

    try:
      async with patchright_playwright() as p:
        LOG.info(
            f'adv: launching patchright Chromium '
            f'(headless={headless}, proxy={"set" if proxy_cfg else "none"}, mobile)'
        )
        # Extension lives in the bundle (_MEIPASS) inside the onefile .exe,
        # NOT next to the .exe — get_project_root() pointed at the install dir
        # and clients without a checked-out repo saw "Manifest file is missing".
        ext_path = str(get_bundle_root() / 'tools' / 'walmart_dumper_extension')
        # Gate concurrent Chrome *launches* only — the heavy disk + CPU spike
        # that causes 30s timeouts when too many workers start simultaneously.
        # Once Chrome is running, the semaphore is released so other workers
        # can launch. The _worker() startup jitter already staggers arrivals.
        async with _BROWSER_SEM:
            context = await p.chromium.launch_persistent_context(
                user_data_dir=user_data_dir,
                headless=headless,
                proxy=proxy_cfg,
                user_agent=mobile_ua,
                viewport={'width': win_w, 'height': win_h},
                device_scale_factor=vp_dpr,
                is_mobile=True,
                has_touch=True,
                ignore_https_errors=True,
                timeout=30_000,
                args=[
                    f'--window-size={win_w + 40},{win_h + 150}',
                    '--window-position=0,0',
                    f'--load-extension={ext_path}',
                    f'--disable-extensions-except={ext_path}',
                    '--no-first-run',
                    # Force WebRTC UDP through the HTTP proxy (or block it). Without
                    # this, Chrome happily opens direct UDP to STUN servers and the
                    # srflx candidate reveals the REAL public IP — TMX captured it
                    # as the second IP in `wei=<proxy>,<real>`. With this policy,
                    # WebRTC either tunnels through the proxy or gathers no
                    # candidates at all — both eliminate the leak.
                    '--force-webrtc-ip-handling-policy=disable_non_proxied_udp',
                    # Disable Chrome's background-tab throttling. TMX measures
                    # requestAnimationFrame intervals into the `rev` field; we
                    # observed ~32ms (= 30fps) which screams "throttled tab" on a
                    # device claiming to be a 60Hz+ phone. These three flags keep
                    # timers, RAF, and renderer running at full speed even when
                    # the window is occluded or the bot isn't actively interacting.
                    '--disable-background-timer-throttling',
                    '--disable-renderer-backgrounding',
                    '--disable-backgrounding-occluded-windows',
                    # Same goal via the unified Features flag — covers some paths
                    # the older flags above don't.
                    '--disable-features=CalculateNativeWinOcclusion,IntensiveWakeUpThrottling',
                    # Remove vsync cap so RAF runs at full display rate even when
                    # the window is not the foreground window. Without these,
                    # Chromium still throttles to ~30fps despite the flags above.
                    '--disable-frame-rate-limit',
                    '--disable-gpu-vsync',
                ],
                locale='en-US',
                timezone_id=tz,
            )
        # Semaphore released — other workers can now launch while this session runs.
        context.on(
            'response',
            lambda r: asyncio.ensure_future(on_response(r)),
        )
        context.on(
            'response',
            lambda r: asyncio.ensure_future(on_response_tmx(r)),
        )
        context.on(
            'request',
            lambda r: asyncio.ensure_future(on_request_tmx(r)),
        )
        context.on(
            'request',
            lambda r: asyncio.ensure_future(on_request_signup_header(r)),
        )
        context.on(
            'request',
            lambda r: asyncio.ensure_future(on_request_capture(r)),
        )
        context.on(
            'response',
            lambda r: asyncio.ensure_future(on_response_capture(r)),
        )

        # ── fp globals via add_init_script ──────────────────────────────────
        # Register __wmFp as an init script so it lands BEFORE any document
        # script (content_main.js, partytown bootstrap, page JS). The MAIN-
        # world raw-CDP injection at _ensure_shim_raw_cdp fires post-commit
        # and was racing partytown's worker boot — TMX's `ja` snapshot
        # captured screen.width=393 before __wmFp existed. add_init_script
        # is Playwright's hook for "evaluate this in every new document
        # context before any other script runs". The raw-CDP call still
        # happens too (belt-and-suspenders for late iframes).
        # DO NOT use patchright's context.add_init_script() for __wmFp.
        # patchright delivers add_init_script content through a stealth
        # pseudo-host (`patchright-init-script-inject.internal`) that it
        # fulfils via CDP Fetch. That mechanism is INCOMPATIBLE with our
        # sidecar→residential-proxy setup: the injection request can't
        # complete through the proxy, so EVERY navigation blocks on it for
        # 30s and dies with ERR_TIMED_OUT (proven 2026-06-03 via the
        # `DIAG requestfailed https://patchright-init-script-inject.internal/`
        # trace). __wmFp is instead injected pre-document via raw CDP
        # `Page.addScriptToEvaluateOnNewDocument` (see below, near the goto),
        # which bypasses the pseudo-host entirely and also reaches the
        # cross-origin drfdisvc iframes patchright's wrapper skips.
        if _fp_globals_js:
            LOG.info('adv: __wmFp pre-document injection deferred to raw CDP (no add_init_script)')

        # Pre-seed fp bridge cookies so drfdisvc cross-origin iframes can read
        # fp data (model, fullVersion, Chrome major) without relying on either
        # CDP injection or __wmFp availability in cross-origin frames.
        if fp is not None:
            _uad = _fp_export.get('uad', {})
            _cookie_max_age = 600
            _wm_cookies = []
            _fp_model = _uad.get('model', '')
            if _fp_model and _fp_model != 'K':
                _wm_cookies.append({'name': '__wm_md', 'value': _fp_model, 'domain': '.walmart.com', 'path': '/', 'sameSite': 'Lax', 'expires': int(time.time()) + _cookie_max_age})
            _fp_full_ver = _uad.get('uaFullVersion', '')
            if _fp_full_ver and '.0.0.0' not in _fp_full_ver:
                _wm_cookies.append({'name': '__wm_fv', 'value': _fp_full_ver, 'domain': '.walmart.com', 'path': '/', 'sameSite': 'Lax', 'expires': int(time.time()) + _cookie_max_age})
            _fp_chrome_ver = ''
            import re as _re
            _cv_m = _re.search(r'Chrome/(\d+)', mobile_ua or '')
            if _cv_m:
                _fp_chrome_ver = _cv_m.group(1)
            if _fp_chrome_ver:
                _wm_cookies.append({'name': '__wm_cv', 'value': _fp_chrome_ver, 'domain': '.walmart.com', 'path': '/', 'sameSite': 'Lax', 'expires': int(time.time()) + _cookie_max_age})
            if _wm_cookies:
                try:
                    await context.add_cookies(_wm_cookies)
                    LOG.info(f'adv: fp bridge cookies pre-seeded: model={_fp_model!r} fullVer={_fp_full_ver!r} chromeVer={_fp_chrome_ver!r}')
                except Exception as _cke:
                    LOG.warning(f'adv: fp bridge cookie pre-seed failed (non-fatal): {_cke!r}')

        # ── Worker / ServiceWorker mobile shim ──────────────────────────────
        # content_main.js patches Navigator.prototype in the main thread.
        # Partytown moves SNR into a dedicated web worker proxied through a
        # service worker — those contexts have a separate WorkerNavigator
        # prototype chain that the MAIN-world shim never touches.
        # Playwright fires 'worker' / 'serviceworker' events when each
        # context is created; we evaluate the same overrides directly inside
        # them via worker.evaluate() before the SNR script runs.
        #
        # Targets:
        #   ol = "Win32"     → WorkerNavigator.prototype.platform
        #   fvl = Chrome 147 → navigator.userAgentData.brands in worker
        #   prerr timeout    → navigator.permissions.query() in worker
        # __WM_MOBILE_UA__ and __WM_UAD_JSON__ are placeholder tokens replaced by
        # _shim_worker before evaluate() — they carry session-specific UA + UAD data.
        WORKER_SHIM_JS = r"""
(() => {
    if (self.__workerMobileShim) return 'already';
    self.__workerMobileShim = true;
    const ig = (t, p, g) => {
        try { Object.defineProperty(t, p, {get: g, configurable: true, enumerable: true}); } catch(e) {}
    };
    const iv = (t, p, v) => {
        try { Object.defineProperty(t, p, {value: v, writable: true, configurable: true}); } catch(e) {}
    };

    // Session-specific values — replaced by _shim_worker at call time.
    const _ua    = __WM_MOBILE_UA__;
    const _uadRaw = __WM_UAD_JSON__;

    const _brands     = (_uadRaw && _uadRaw.brands)          || [{brand:'Google Chrome',version:'109'}];
    const _brandsFull = (_uadRaw && _uadRaw.fullVersionList)  || _brands.map(b=>({brand:b.brand,version:b.version+'.0.0.0'}));
    const _model      = (_uadRaw && _uadRaw.model)            || '';
    const _platVer    = (_uadRaw && _uadRaw.platformVersion)  || '10.0.0';
    const _allHints   = {
        architecture: (_uadRaw && _uadRaw.architecture) || 'arm',
        bitness:      (_uadRaw && _uadRaw.bitness)      || '64',
        brands: _brands, fullVersionList: _brandsFull,
        mobile: true, model: _model,
        platform: 'Android', platformVersion: _platVer,
        uaFullVersion: (_uadRaw && _uadRaw.uaFullVersion) || '',
        wow64: false,
    };
    function _ghev(hints) {
        const hs = Array.isArray(hints) ? hints : [];
        // Low-entropy values always present (real Chrome API contract).
        const r = { brands: _brands.map(b=>({...b})), mobile: true, platform: 'Android' };
        const src = hs.length ? hs : Object.keys(_allHints);
        for (const h of src) if (h in _allHints) {
            const v = _allHints[h];
            r[h] = Array.isArray(v) ? v.map(x=>({...x})) : v;
        }
        return Promise.resolve(r);
    }
    const _fakeUad = {
        brands: _brands.map(b=>({...b})),
        mobile: true, platform: 'Android',
        getHighEntropyValues: _ghev,
        toJSON: () => ({brands: _brands.map(b=>({...b})), mobile: true, platform: 'Android'}),
    };

    // WorkerNavigator proto — covers platform / hardwareConcurrency / deviceMemory.
    // userAgent and userAgentData are engine-level in Chrome 147+ and resist prototype
    // patching, so we follow up with a Proxy approach below.
    try {
        ig(WorkerNavigator.prototype, 'platform',            () => 'Linux aarch64');
        ig(WorkerNavigator.prototype, 'hardwareConcurrency', () => 8);
        ig(WorkerNavigator.prototype, 'deviceMemory',        () => 4);
        ig(WorkerNavigator.prototype, 'userAgent',           () => _ua);
        ig(WorkerNavigator.prototype, 'userAgentData',       () => _fakeUad);
    } catch(e) {}

    // Own-property patch on the navigator instance — shadows the prototype getter
    // if Chrome's WorkerNavigator prototype entries are non-configurable.
    try {
        const _nav = self.navigator;
        if (_nav) {
            ig(_nav, 'userAgent',     () => _ua);
            ig(_nav, 'userAgentData', () => _fakeUad);
        }
    } catch(e) {}

    // Proxy for self.navigator — catches any read that bypasses prototype patching.
    // defineProperty(self, 'navigator') adds an own property that shadows the
    // WorkerGlobalScope prototype getter.
    try {
        if (typeof Proxy !== 'undefined') {
            const _origNav = self.navigator;
            const _navPx = new Proxy(_origNav, {
                get(t, p) {
                    if (p === 'userAgentData')      return _fakeUad;
                    if (p === 'userAgent')           return _ua;
                    if (p === 'platform')            return 'Linux aarch64';
                    if (p === 'hardwareConcurrency') return 8;
                    if (p === 'deviceMemory')        return 4;
                    try { const v = t[p]; return typeof v === 'function' ? v.bind(t) : v; } catch(e) { return undefined; }
                },
            });
            Object.defineProperty(self, 'navigator', {get: () => _navPx, configurable: true});
        }
    } catch(e) {}

    // permissions.query — instant resolve so SNR doesn't record a timeout error
    try {
        const _prompt = new Set([
            'camera','microphone','geolocation','notifications','push',
            'persistent-storage','background-sync',
            'accelerometer','gyroscope','magnetometer','ambient-light-sensor',
        ]);
        function _fq(d) {
            return Promise.resolve({state:_prompt.has((d&&d.name)||'')?'prompt':'granted',onchange:null});
        }
        const _perms = self.navigator.permissions;
        if (_perms) {
            try { Object.defineProperty(_perms,'query',{value:_fq,writable:true,configurable:true}); } catch(e) {}
        }
    } catch(e) {}

    // NetworkInformation in worker context
    try {
        ig(WorkerNavigator.prototype, 'connection', () => ({
            effectiveType:'4g', rtt:100, downlink:10.0,
            saveData:false, type:'wifi', onchange:null,
            addEventListener:function(){}, removeEventListener:function(){},
        }));
    } catch(e) {}

    // Block Windows-only fonts from being detected via OffscreenCanvas.measureText.
    // SNR's bwfl field measures font presence via canvas width metrics in worker.
    try {
        const _WIN_FONTS = new Set([
            'calibri','cambria','segoe ui','times new roman','arial',
            'simsun','mingliu','gulim','consolas','tahoma','trebuchet ms',
            'comic sans ms','impact','georgia','verdana','courier new',
            'palatino','garamond','meiryo','ms gothic','ms mincho','helvetica',
        ]);
        function _hasWinFont(f) {
            if (!f) return false;
            const low = f.toLowerCase();
            for (const n of _WIN_FONTS) if (low.indexOf(n) !== -1) return true;
            return false;
        }
        function _fallbackFont(fontStr) {
            const m = fontStr.match(/(\d+(?:\.\d+)?(?:px|em|rem|pt|%))/i);
            return (m ? m[1] : '16px') + ' monospace';
        }
        if (typeof OffscreenCanvas !== 'undefined') {
            const _tmp = new OffscreenCanvas(1, 1);
            const _tmpCtx = _tmp.getContext('2d');
            if (_tmpCtx) {
                const _ocProto = Object.getPrototypeOf(_tmpCtx);
                const _realMeasure = _ocProto.measureText;
                if (typeof _realMeasure === 'function' && !_ocProto.__wmFontShimmed) {
                    _ocProto.__wmFontShimmed = true;
                    iv(_ocProto, 'measureText', function measureText(text) {
                        if (_hasWinFont(this.font)) {
                            const saved = this.font;
                            try { this.font = _fallbackFont(saved); } catch(e) {}
                            const r = _realMeasure.call(this, text);
                            try { this.font = saved; } catch(e) {}
                            return r;
                        }
                        return _realMeasure.call(this, text);
                    });
                }
            }
        }
    } catch(e) {}

    return 'ok:ua=' + String(self.navigator && self.navigator.userAgent || '?').slice(0, 40);
})()
"""

        # Build session-specific worker shim by filling in the UA and UAD placeholders.
        _fp_uad = (fp.get('uad') or {}) if fp else {}
        _worker_ua = mobile_ua
        _worker_uad_export = {
            'brands':          _fp_uad.get('brands') or [{'brand':'Google Chrome','version':'109'}],
            'fullVersionList': _fp_uad.get('fullVersionList') or [],
            'architecture':    _fp_uad.get('architecture') or 'arm',
            'bitness':         _fp_uad.get('bitness') or '64',
            'model':           _fp_uad.get('model') or '',
            'platformVersion': _fp_uad.get('platformVersion') or '10.0.0',
            'uaFullVersion':   _fp_uad.get('uaFullVersion') or '',
        }
        _worker_shim_js = (
            WORKER_SHIM_JS
            .replace('__WM_MOBILE_UA__', _json_for_fp.dumps(_worker_ua))
            .replace('__WM_UAD_JSON__', _json_for_fp.dumps(_worker_uad_export))
        )

        async def _shim_worker(worker, label: str) -> None:
            try:
                result = await worker.evaluate(_worker_shim_js)
                LOG.info(f'adv: worker-shim {label} -> {result}')
            except Exception as e:
                LOG.debug(f'adv: worker-shim {label} err: {e!r}')

        context.on(
            'worker',
            lambda w: asyncio.create_task(
                _shim_worker(w, f'worker:{(w.url or "<?>")[:70]}')
            ),
        )
        context.on(
            'serviceworker',
            lambda sw: asyncio.create_task(
                _shim_worker(sw, f'sw:{(sw.url or "<?>")[:70]}')
            ),
        )

        # ── INKIRU mobile-UA spoof on SignUp/OTP submit ──────────────────────
        # Walmart's INKIRU PHONE_VELOCITY_CHECK trips on desktop UA. Memory
        # `walmart_inkiru_signup_mobile` confirmed on 2026-05-04 that flipping
        # five application-layer headers on the SignUp mutation POST clears
        # it on the same IP, same session, same JA4:
        #   user-agent           → Android Chrome
        #   sec-ch-ua-platform   → "Android"
        #   sec-ch-ua-mobile     → ?1
        #   dpr                  → high (2.0-3.5)
        #   accept-language      → bare "en-US" (NO q-values; multi-tier
        #                          q-suffixes look desktop and trip INKIRU)
        # Picked once per session (sticky) — the OTP submit is the same
        # GraphQL mutation, and the SignUp/OTP UA must agree for the cookie
        # binding to survive (see random_mobile_ua docstring).
        signup_mobile_ua = mobile_ua
        if fp is not None:
            _ua_model = (fp.get('uad') or {}).get('model', '')
            if _ua_model and _ua_model != 'K' and '; K)' in signup_mobile_ua:
                signup_mobile_ua = signup_mobile_ua.replace('; K)', f'; {_ua_model})')
        signup_dpr = random_dpr(fp)
        signup_accept_lang = random_accept_language()
        LOG.info(
            f'adv: INKIRU spoof prepared — ua={signup_mobile_ua[:60]} '
            f'dpr={signup_dpr} accept-lang={signup_accept_lang}'
        )

        async def _mobilify_signup(route) -> None:
            try:
                req = route.request
                op = (
                    req.headers.get('x-apollo-operation-name')
                    or req.headers.get('X-Apollo-Operation-Name')
                    or ''
                )
                if op != 'SignUp':
                    await route.continue_()
                    return
                headers = dict(req.headers)
                headers['user-agent'] = signup_mobile_ua
                headers['sec-ch-ua-platform'] = '"Android"'
                headers['sec-ch-ua-mobile'] = '?1'
                # Build sec-ch-ua from real fingerprint brands so the GREASE
                # token format and version match what navigator.userAgentData
                # returns (e.g. "Not/A)Brand";v="99" not "Not_A Brand";v="24").
                _fp_uad = (fp or {}).get('uad', {}) if fp else {}
                _fp_brands = _fp_uad.get('brands', [])
                _fp_fvl = _fp_uad.get('fullVersionList', [])
                _fp_model = _fp_uad.get('model', '')
                _fp_pv = _fp_uad.get('platformVersion', '')
                if _fp_brands:
                    headers['sec-ch-ua'] = ', '.join(
                        f'"{b["brand"]}";v="{b["version"]}"'
                        for b in _fp_brands
                    )
                else:
                    _m = re.search(r'Chrome/(\d+)', signup_mobile_ua)
                    _cv = _m.group(1) if _m else '148'
                    headers['sec-ch-ua'] = (
                        f'"Chromium";v="{_cv}", "Google Chrome";v="{_cv}",'
                        f' "Not_A Brand";v="24"'
                    )
                # Spoof full-version-list from fingerprint (not desktop values).
                if _fp_fvl:
                    headers['sec-ch-ua-full-version-list'] = ', '.join(
                        f'"{b["brand"]}";v="{b["version"]}"'
                        for b in _fp_fvl
                    )
                else:
                    headers.pop('sec-ch-ua-full-version-list', None)
                # Spoof model and platform-version; drop desktop-only hints.
                if _fp_model:
                    headers['sec-ch-ua-model'] = f'"{_fp_model}"'
                else:
                    headers.pop('sec-ch-ua-model', None)
                if _fp_pv:
                    headers['sec-ch-ua-platform-version'] = f'"{_fp_pv}"'
                else:
                    headers.pop('sec-ch-ua-platform-version', None)
                for k in ('sec-ch-ua-arch', 'sec-ch-ua-bitness', 'sec-ch-ua-wow64'):
                    headers.pop(k, None)
                headers['dpr'] = signup_dpr
                headers['accept-language'] = signup_accept_lang
                # PRIMARY FIX (2026-05-23): Strip device_profile_ref_id from
                # the SignUp POST. INKIRU's PHONE_VELOCITY_CHECK uses the dprid
                # to look up the TMX device profile and check per-device signup
                # velocity. After many sessions the device profile is exhausted.
                # Without dprid, INKIRU falls back to UA-class detection (mobile
                # UA → lenient mobile threshold) and passes.
                _dprid = (headers.pop('device_profile_ref_id', None)
                          or headers.pop('Device-Profile-Ref-Id', None))
                # Belt-and-suspenders: strip PX/Akamai bot-assessment cookies.
                _PX_PREFIXES = ('_px', 'pxcts=', '__pxvid=',
                                'ak_bmsc=', 'bm_sv=', 'bm_mi=',
                                'io_id=', 'if_id=')
                if 'cookie' in headers:
                    _cookie_parts = [c for c in headers['cookie'].split('; ')
                                     if not any(c.startswith(p) for p in _PX_PREFIXES)]
                    headers['cookie'] = '; '.join(_cookie_parts)
                LOG.info(
                    f'adv: SignUp POST mobile-spoofed '
                    f'(ua={signup_mobile_ua[:50]}... dpr={signup_dpr} '
                    f'dprid_stripped={str(_dprid)[:24]})'
                )
                await route.continue_(headers=headers)
            except Exception as exc:
                LOG.warning(f'adv: _mobilify_signup raised: {exc!r}')
                try:
                    await route.continue_()
                except Exception:
                    pass

        try:
            await context.route('**/orchestra/idp/graphql*', _mobilify_signup)
        except Exception as e:
            LOG.warning(f'adv: context.route attach failed (non-fatal): {e!r}')

        # ── SNR script injection ──────────────────────────────────────────────
        # Partytown runs SNR inside a web worker. Our worker.evaluate() shim has
        # a race — it fires after worker creation but SNR already ran its init.
        # Fix: intercept the snr.js response and PREPEND our overrides so they
        # execute synchronously at the top of the SNR script before any SNR code.
        _SNR_PREPEND = r"""
(function(){
    // platform — covers both native WorkerNavigator and partytown proxy
    try {
        if (typeof WorkerNavigator !== 'undefined')
            Object.defineProperty(WorkerNavigator.prototype,'platform',{get:()=>'Linux aarch64',configurable:true});
        var _nav = (typeof self!=='undefined'&&self.navigator)||navigator;
        if (_nav) Object.defineProperty(_nav,'platform',{get:()=>'Linux aarch64',configurable:true});
    } catch(e) {}

    // deviceMemory / hardwareConcurrency — partytown reads these for SNR d.md / d.ch fields
    try {
        if (typeof WorkerNavigator !== 'undefined') {
            Object.defineProperty(WorkerNavigator.prototype,'deviceMemory',{get:function(){return 4;},configurable:true});
            Object.defineProperty(WorkerNavigator.prototype,'hardwareConcurrency',{get:function(){return 8;},configurable:true});
        }
        var _nav4=(typeof self!=='undefined'&&self.navigator)||navigator;
        if (_nav4) {
            Object.defineProperty(_nav4,'deviceMemory',{get:function(){return 4;},configurable:true});
            Object.defineProperty(_nav4,'hardwareConcurrency',{get:function(){return 8;},configurable:true});
        }
    } catch(e) {}

    // userAgentData — wrap self.navigator with a Proxy so userAgentData accesses return
    // our fake object locally (no partytown roundtrip). This fixes ole="unknown" (reads
    // userAgentData.platform) and prerr timeout (getHighEntropyValues async blocked by
    // partytown's synchronous SharedArrayBuffer mechanism).
    // Also strips the EdgA/xxx suffix that patchright's Edge binary appends to the UA
    // (fixes b.qa in SNR which was leaking Microsoft Edge 148 identity).
    try {
        // Capture real navigator BEFORE any Proxy installation so we can
        // strip the Edge binary suffix and derive the Chrome version for
        // fallback brand lists when no fingerprint is loaded.
        var _origNav=(typeof self!=='undefined' && self.navigator) || (typeof navigator!=='undefined' && navigator) || null;
        var _rawUA=(_origNav && _origNav.userAgent) || '';
        var _cleanUA=_rawUA.replace(/\s+EdgA\/[\d.]+/gi,'').replace(/\s+Edge\/[\d.]+/gi,'').trim() || _rawUA;
        // Extract Chrome major version from real UA for fallback brand strings.
        var _fbCv=(function(){try{return (_cleanUA.match(/Chrome\/(\d+)/)||['','148'])[1];}catch(e){return '148';}}());
        var _fbCvF=_fbCv+'.0.0.0';

        // Prefer self.__wmFp.uad (set per-session by route inject before this
        // prepend). Falls back to UA-derived Chrome version when no fp is loaded.
        var _fpUad=(typeof self!=='undefined' && self.__wmFp && self.__wmFp.uad) || null;
        var _brands=(_fpUad && _fpUad.brands && _fpUad.brands.length)
            ? _fpUad.brands.map(function(b){return {brand:b.brand,version:b.version};})
            : [{brand:'Not A;Brand',version:'99'},{brand:'Chromium',version:_fbCv},{brand:'Google Chrome',version:_fbCv}];
        var _brandsFull=(_fpUad && _fpUad.fullVersionList && _fpUad.fullVersionList.length)
            ? _fpUad.fullVersionList.map(function(b){return {brand:b.brand,version:b.version};})
            : [{brand:'Not A;Brand',version:'99.0.0.0'},{brand:'Chromium',version:_fbCvF},{brand:'Google Chrome',version:_fbCvF}];
        var _model=(_fpUad && _fpUad.model) || '';
        var _pv=(_fpUad && _fpUad.platformVersion) || '13.0.0';
        var _ufv=(_fpUad && _fpUad.uaFullVersion) || (_fbCvF);

        if (!_model || _model==='K') {
            try{var _mm=_cleanUA.match(/Android (\d+);\s*([^)]+?)\s*(?:Build|\))/i);
                if(_mm){
                    if(!_fpUad) _pv=_mm[1]+'.0.0';
                    if(_mm[2].trim() && _mm[2].trim()!=='K') _model=_mm[2].trim();
                }}catch(e){}
        }
        // Update _cleanUA to reflect actual device model (fixes SNR qa / WorkerNavigator.userAgent).
        if (_model && _model!=='K' && _cleanUA.indexOf('; K)')!==-1) {
            _cleanUA=_cleanUA.replace('; K)','; '+_model+')');
        }
        var _arch=(_fpUad && _fpUad.architecture) || 'arm';
        var _bit=(_fpUad && _fpUad.bitness) || '64';
        var _allH={architecture:_arch,bitness:_bit,brands:_brands,fullVersionList:_brandsFull,mobile:true,model:_model,platform:'Android',platformVersion:_pv,uaFullVersion:_ufv,wow64:false};
        function _ghev(hints){var r={brands:_brands.map(function(b){return Object.assign({},b);}),mobile:true,platform:'Android'};for(var i=0;i<(hints||[]).length;i++){var h=hints[i];if(h in _allH){var v=_allH[h];r[h]=Array.isArray(v)?v.map(function(x){return Object.assign({},x);}):v;}}return Promise.resolve(r);}
        var _fakeUad={brands:_brands.map(function(b){return Object.assign({},b);}),mobile:true,platform:'Android',getHighEntropyValues:_ghev};

        // Patch the REAL userAgentData object's methods before installing the Proxy.
        // Partytown may bypass self.navigator (our Proxy) and read from the main
        // thread's native navigator.userAgentData directly. Patching the real object
        // ensures that path also returns Android brands.
        var _realUad=_origNav && _origNav.userAgentData;
        if (_realUad) {
            try{Object.defineProperty(_realUad,'getHighEntropyValues',{value:_ghev,writable:true,configurable:true});}catch(e){}
            try{Object.defineProperty(_realUad,'brands',{get:function(){return _brands.map(function(b){return Object.assign({},b);});},configurable:true});}catch(e){}
            try{Object.defineProperty(_realUad,'platform',{get:function(){return 'Android';},configurable:true});}catch(e){}
        }

        if (typeof Proxy!=='undefined' && _origNav) {
            var _navPx=new Proxy(_origNav,{get:function(t,p){
                if(p==='userAgentData')    return _fakeUad;
                if(p==='userAgent')        return _cleanUA;
                if(p==='appVersion')       return _cleanUA.replace(/^Mozilla\//,'');
                if(p==='platform')         return 'Linux armv81';
                if(p==='plugins')          return Object.assign([],{item:function(){return null;},namedItem:function(){return null;},refresh:function(){}});
                if(p==='mimeTypes')        return Object.assign([],{item:function(){return null;},namedItem:function(){return null;}});
                if(p==='pdfViewerEnabled') return false;
                try{var v=t[p];return typeof v==='function'?v.bind(t):v;}catch(e){return undefined;}
            }});
            try{Object.defineProperty(self,'navigator',{get:function(){return _navPx;},configurable:true});}catch(e){}
        }
        if (typeof WorkerNavigator!=='undefined') {
            try{Object.defineProperty(WorkerNavigator.prototype,'userAgentData',{get:function(){return _fakeUad;},configurable:true});}catch(e){}
            try{Object.defineProperty(WorkerNavigator.prototype,'userAgent',{get:function(){return _cleanUA;},configurable:true});}catch(e){}
            try{Object.defineProperty(WorkerNavigator.prototype,'platform',{get:function(){return 'Linux armv81';},configurable:true});}catch(e){}
        }
    } catch(e) {}

    // connection
    try {
        var _conn={effectiveType:'4g',rtt:100,downlink:10.0,saveData:false,type:'wifi',onchange:null,addEventListener:function(){},removeEventListener:function(){}};
        if (typeof WorkerNavigator!=='undefined')
            Object.defineProperty(WorkerNavigator.prototype,'connection',{get:function(){return _conn;},configurable:true});
        var _nav3=(typeof self!=='undefined'&&self.navigator)||navigator;
        if (_nav3) Object.defineProperty(_nav3,'connection',{get:function(){return _conn;},configurable:true});
    } catch(e) {}

    // bwfl font shim — belt-and-suspenders OffscreenCanvas path (in case partytown
    // implements document.createElement('canvas') via OffscreenCanvas in the worker).
    // Windows-only fonts are replaced by substitution at the route level too (see
    // _route_snr_inject replacements below) so this is secondary coverage.
    try {
        if (typeof OffscreenCanvas!=='undefined') {
            var _WF=new Set(['calibri','cambria','arial','helvetica','simsun','mingliu','gulim','consolas','segoe ui','tahoma','trebuchet ms','comic sans ms']);
            var _ocCtx=new OffscreenCanvas(1,1).getContext('2d');
            if (_ocCtx) {
                var _op=Object.getPrototypeOf(_ocCtx);
                var _rm=_op.measureText;
                if (typeof _rm==='function'&&!_op.__wmSnrShim) {
                    _op.__wmSnrShim=true;
                    Object.defineProperty(_op,'measureText',{value:function(text){
                        var f=this.font||'';var low=f.toLowerCase();var win=false;
                        for(var it=_WF.values(),nx=it.next();!nx.done;nx=it.next())if(low.indexOf(nx.value)!==-1){win=true;break;}
                        if(win){var sv=this.font;var m=f.match(/(\d+(?:\.\d+)?(?:px|em|rem|pt|%))/i);
                            try{this.font=(m?m[1]:'16px')+' monospace';}catch(e){}
                            var r=_rm.call(this,text);try{this.font=sv;}catch(e){}return r;}
                        return _rm.call(this,text);
                    },writable:true,configurable:true});
                }
            }
        }
    } catch(e) {}
})();
"""

        # Byte-level substitutions applied to the SNR JS source.
        # Windows-only fonts that appear in SNR's `ftl` (font test list) are replaced
        # with non-existent font names (same byte length → no table disruption).
        # This ensures bwfl fod:false for these fonts on any OS.
        _SNR_FONT_SUBS: list[tuple[bytes, bytes]] = [
            (b"'Arial\\x20Black'", b"'Arial\\x20Baxxx'"),  # Arial Black (10) → Arial Baxxx
            (b"'Arial'",           b"'Ariel'"),             # Arial (5) → Ariel (non-existent)
            (b"'Helvetica'",       b"'Helveticx'"),         # Helvetica (9) → Helveticx
            (b"'Calibri'",         b"'Calibxi'"),           # Calibri → Calibxi
            (b"'Cambria'",         b"'Cambxia'"),           # Cambria → Cambxia
            (b"'SimSun'",          b"'SimXun'"),            # SimSun → SimXun
        ]

        # Replacement for _0x2139d1() — the SNR function that calls getHighEntropyValues().
        # Partytown serializes the Promise return value as a plain object (no .then method),
        # so SNR's .then(fn) call silently fails and the Promise never resolves → timeout →
        # prerr='__itofn_uai timed out' and ole='unknown'. Replace the whole function body
        # with a synchronous version that directly sets Android UAD values.
        _SNR_UAD_FUNC_MARKER = b'function _0x2139d1(){'
        # mol/vp/besn/ufv/fvl prefer self.__wmFp.uad when a real-device
        # fingerprint is loaded (Chrome 148+ reduced UA masks model as "K"
        # so the UA-regex fallback alone wouldn't recover it). Falls back
        # to UA-regex extraction otherwise, finally to Chrome 109 defaults.
        _SNR_UAD_REPLACEMENT = (
            b"function _0x2139d1(){return new Promise(function(_rs){"
            b"try{"
            b"var _fpU=(typeof self!=='undefined'&&self.__wmFp&&self.__wmFp.uad)||null;"
            b"var _ua=(typeof self!=='undefined'&&self.navigator&&self.navigator.userAgent)||'';"
            b"var _mm=_ua.match(/Android (\\d+);\\s*([^)]+?)\\s*(?:Build|\\))/i);"
            b"var _mod=(_fpU&&_fpU.model)||'';"
            b"var _vp=(_fpU&&_fpU.platformVersion)||'13.0.0';"
            b"var _av=_vp.split('.')[0]||'13';"
            b"var _ufv=(_fpU&&_fpU.uaFullVersion)||'109.0.5414.119';"
            b"var _fvl=(_fpU&&_fpU.fullVersionList&&_fpU.fullVersionList.length)?_fpU.fullVersionList:["
            b"{'version':'109.0.5414.119','brand':'Google Chrome'},"
            b"{'version':'109.0.5414.119','brand':'Chromium'},"
            b"{'version':'99.0.0.0','brand':'Not A;Brand'}];"
            b"if(_mm&&(!_mod||_mod==='K')){if(_mm[2].trim()&&_mm[2].trim()!=='K')_mod=_mm[2].replace(/^\\s+|\\s+$/g,'');}"
            b"if(_mm&&!_fpU){_av=_mm[1];_vp=_mm[1]+'.0.0';}"
            b"_0x1bcf7b['s']['d']['ole']='Android';"
            b"_0x1bcf7b['s']['d']['vp']=_vp;"
            b"_0x1bcf7b['s']['d']['mol']=_mod;"
            b"_0x1bcf7b['s']['d']['besn']=_av;"
            b"_0x1bcf7b['s']['d']['fvl']=_fvl;"
            b"_0x1bcf7b['s']['d']['ufv']=_ufv;"
            b"}catch(_e){"
            b"_0x1bcf7b['s']['d']['ole']='Android';"
            b"_0x1bcf7b['s']['d']['vp']='13.0.0';"
            b"_0x1bcf7b['s']['d']['mol']='';"
            b"_0x1bcf7b['s']['d']['besn']='13';"
            b"_0x1bcf7b['s']['d']['fvl']=[{'version':'109.0.5414.119','brand':'Google Chrome'},"
            b"{'version':'109.0.5414.119','brand':'Chromium'},{'version':'99.0.0.0','brand':'Not A;Brand'}];"
            b"_0x1bcf7b['s']['d']['ufv']='109.0.5414.119';"
            b"}"
            b"_0x1bcf7b['s']['d']['teca']='arm';"
            b"_0x1bcf7b['s']['d']['fofr']='';"
            b"_0x1bcf7b['s']['d']['ww']='false';"
            b"_0x1bcf7b['s']['d']['mlb']='true';"
            b"_rs();})}"
        )

        # Replacement for _0x3fdd31() — the SNR permissions probe (__itofn_prpe).
        # Calls navigator.permissions.query() for 17 permissions. Through partytown the
        # Promise.all() never resolves (same mechanism as _0x2139d1) → timeout →
        # prerr='__itofn_prpe timed out', prs={acc:'unknown',...}. Replace with a function
        # that directly writes Android-realistic permission states and resolves immediately.
        _SNR_PRPE_FUNC_MARKER = b'function _0x3fdd31(){'
        _SNR_PRPE_REPLACEMENT = (
            b"function _0x3fdd31(){return new Promise(function(_rs){"
            b"_0x1bcf7b['s']['b']['prs']['acc']='granted';"
            b"_0x1bcf7b['s']['b']['prs']['bgsy']='granted';"
            b"_0x1bcf7b['s']['b']['prs']['cmr']='prompt';"
            b"_0x1bcf7b['s']['b']['prs']['cpr']='prompt';"
            b"_0x1bcf7b['s']['b']['prs']['cpw']='granted';"
            b"_0x1bcf7b['s']['b']['prs']['dpc']='prompt';"
            b"_0x1bcf7b['s']['b']['prs']['gysc']='granted';"
            b"_0x1bcf7b['s']['b']['prs']['gloc']='prompt';"
            b"_0x1bcf7b['s']['b']['prs']['lfnt']='prompt';"
            b"_0x1bcf7b['s']['b']['prs']['mgnt']='granted';"
            b"_0x1bcf7b['s']['b']['prs']['mphn']='prompt';"
            b"_0x1bcf7b['s']['b']['prs']['mdi']='prompt';"
            b"_0x1bcf7b['s']['b']['prs']['ntfn']='prompt';"
            b"_0x1bcf7b['s']['b']['prs']['phnd']='granted';"
            b"_0x1bcf7b['s']['b']['prs']['pstg']='prompt';"
            b"_0x1bcf7b['s']['b']['prs']['stgac']='granted';"
            b"_0x1bcf7b['s']['b']['prs']['wmg']='prompt';"
            b"_rs();})}"
        )

        def _snr_replace_fn(patched: bytes, marker: bytes, replacement: bytes, label: str,
                            fallback_search: bytes | None = None) -> bytes:
            fn_pos = patched.find(marker)
            fallback_name: bytes | None = None
            if fn_pos < 0 and fallback_search:
                # Marker not found (SNR updated obfuscated name). Try to find the function
                # by scanning for a stable content pattern (e.g. a unique string the function
                # calls), then walking backward to the nearest 'function _0xNNN(' declaration.
                for _m in re.finditer(re.escape(fallback_search), patched):
                    _pos = _m.start()
                    # Scan up to 3KB backward for 'function _0x...()'
                    _window = patched[max(0, _pos - 3000):_pos]
                    _fn_ms = list(re.finditer(rb'function\s+(_0x[0-9a-f]+)\s*\(\s*\)', _window))
                    if _fn_ms:
                        _fn_off = max(0, _pos - 3000) + _fn_ms[-1].start()
                        fallback_name = _fn_ms[-1].group(1)
                        LOG.info(f'adv: SNR {label} marker not found; pattern search found {fallback_name.decode()}')
                        fn_pos = _fn_off
                        break
            if fn_pos < 0:
                LOG.warning(f'adv: SNR {label} not found — version mismatch?')
                return patched
            depth = 0
            fn_end = fn_pos
            for _bi, _bb in enumerate(patched[fn_pos:]):
                if _bb == ord('{'):
                    depth += 1
                elif _bb == ord('}'):
                    depth -= 1
                    if depth == 0:
                        fn_end = fn_pos + _bi + 1
                        break
            if fn_end <= fn_pos:
                LOG.warning(f'adv: SNR {label} brace matching failed')
                return patched
            old_len = fn_end - fn_pos
            LOG.info(f'adv: SNR {label} patched ({old_len}B → {len(replacement)}B)')
            # When using the fallback path, the replacement still has the old hardcoded
            # function name (e.g. _0x2139d1). Rename it to the actual found name so SNR's
            # existing call sites resolve correctly.
            actual_replacement = replacement
            if fallback_name is not None:
                _hdr_m = re.match(rb'function\s+(_0x[0-9a-f]+)\s*\(\s*\)\s*\{', replacement)
                if _hdr_m and _hdr_m.group(1) != fallback_name:
                    old_decl = b'function ' + _hdr_m.group(1) + b'(){'
                    new_decl = b'function ' + fallback_name + b'(){'
                    actual_replacement = replacement.replace(old_decl, new_decl, 1)
                    LOG.info(f'adv: SNR {label} renamed {_hdr_m.group(1).decode()} → {fallback_name.decode()} in replacement')
            return patched[:fn_pos] + actual_replacement + patched[fn_end:]

        async def _route_snr_inject(route) -> None:
            # Fetching snr.js through the upstream auth-proxy occasionally
            # returns "socket hang up" — when that happens we previously
            # fell through to route.continue_() which lets the browser
            # fetch the UNSHIMMED script directly. The worker then runs
            # SNR with default UAD (mol="", vp="10" from frozen UA, brand
            # stack from Chrome 109 defaults), which contradicts what
            # MAIN-world shim is reporting to TMX. Retry the fetch a few
            # times before giving up so transient proxy flakes don't
            # break shim coherence across worlds.
            #
            # sec-ch-ua override: patchright's bundled Chromium reports Edge
            # brands in request headers by default. Akamai reads sec-ch-ua from
            # the SNR script download request and bakes the brand list directly
            # into the JS body at byte ~433 — this takes precedence over anything
            # our JS replacement does. Override all three ch-ua headers here so
            # Akamai bakes Google Chrome brands instead of Microsoft Edge.
            _req_headers = dict(route.request.headers)
            _ua_meta = _build_user_agent_metadata(mobile_ua)
            _ch_major = next(
                (b['version'] for b in _ua_meta['brands'] if b['brand'] == 'Google Chrome'),
                '109'
            )
            _ch_full = _ua_meta.get('fullVersion', f'{_ch_major}.0.0.0')
            _req_headers['sec-ch-ua'] = (
                f'"Google Chrome";v="{_ch_major}", "Chromium";v="{_ch_major}", "Not_A Brand";v="99"'
            )
            _req_headers['sec-ch-ua-full-version-list'] = (
                f'"Google Chrome";v="{_ch_full}", "Chromium";v="{_ch_full}", "Not_A Brand";v="99.0.0.0"'
            )
            _req_headers['sec-ch-ua-mobile'] = '?1'
            _req_headers['sec-ch-ua-platform'] = '"Android"'
            LOG.debug(
                f'adv: SNR fetch sec-ch-ua override → Chrome/{_ch_major} ({_ch_full})'
            )
            resp = None
            body = None
            last_err: Exception | None = None
            for attempt in range(3):
                try:
                    resp = await route.fetch(headers=_req_headers)
                    body = await resp.body()
                    last_err = None
                    break
                except Exception as _fe:
                    last_err = _fe
                    if attempt < 2:
                        delay = 1.0 * (2 ** attempt)  # 1s, 2s, 4s
                        LOG.debug(f'adv: SNR fetch attempt {attempt+1}/3 failed ({_fe!r}); retrying in {delay}s')
                        await asyncio.sleep(delay)
            if resp is None or body is None:
                LOG.warning(
                    f'adv: SNR fetch failed after 3 retries; falling through unshimmed '
                    f'(this will leave worker UAD inconsistent with MAIN): {last_err!r}'
                )
                try:
                    await route.continue_()
                except Exception:
                    pass
                return

            try:
                # Prepend fp globals first so _SNR_PREPEND (and the patched
                # _0x2139d1 below) see self.__wmFp.uad for brands/model/etc.
                fp_prefix = (_fp_globals_js + '\n').encode() if _fp_globals_js else b''
                patched = fp_prefix + _SNR_PREPEND.encode() + b'\n' + body
                for _old, _new in _SNR_FONT_SUBS:
                    if _old in patched:
                        patched = patched.replace(_old, _new)
                        LOG.debug(f'adv: SNR font sub: {_old!r} → {_new!r}')
                patched = _snr_replace_fn(
                    patched, _SNR_UAD_FUNC_MARKER, _SNR_UAD_REPLACEMENT, 'UAD fn (_0x2139d1)',
                    fallback_search=b'getHighEntropyValues',
                )
                patched = _snr_replace_fn(patched, _SNR_PRPE_FUNC_MARKER, _SNR_PRPE_REPLACEMENT, 'prpe fn (_0x3fdd31)')
                await route.fulfill(
                    status=resp.status,
                    headers={k: v for k, v in resp.headers.items()
                             if k.lower() not in ('content-length', 'content-encoding')},
                    body=patched,
                )
                LOG.info(f'adv: SNR shim injected ({len(_SNR_PREPEND)}B prepended to {len(body)}B)')
            except Exception as _re:
                LOG.warning(f'adv: SNR patch/fulfill error: {_re!r}')
                try:
                    await route.continue_()
                except Exception:
                    pass

        try:
            await context.route('**/si/snr.js', _route_snr_inject)
            LOG.info('adv: SNR script injection route attached')
        except Exception as e:
            LOG.warning(f'adv: SNR inject route attach failed (non-fatal): {e!r}')

        # ── Mobile-consistency shim (raw-CDP fallback) ───────────────────────
        # Mirrors extension content_main.js MAIN-world shim. Covers frames
        # where the extension doesn't reach. raw CDP Runtime.evaluate hits
        # the real main world; page.evaluate goes to patchright's utility world.
        BATTERY_SHIM_RAW = r"""
            (() => {
                // Use a separate guard from the extension's __pxMobileShimInstalled.
                // The extension checks __pxMobileShimInstalled; if we set it here the
                // extension's IIFE exits early and section 6 (userAgentData shim) never runs.
                if (window.__pxBatteryRawInstalled) return 'already';
                window.__pxBatteryRawInstalled = true;
                const installGetter = (target, prop, getter) => {
                    try {
                        Object.defineProperty(target, prop, {
                            get: getter, configurable: true, enumerable: true,
                        });
                    } catch (e) {}
                };
                const installValue = (target, prop, value) => {
                    try {
                        Object.defineProperty(target, prop, {
                            value: value, writable: true, configurable: true, enumerable: true,
                        });
                    } catch (e) {}
                };
                // Deterministic battery from current hour — same formula as content_main.js
                // and _fp_battery in Python. All frames (including dynamic cross-origin
                // iframes) compute bit-identical values without coordination.
                const _hr = Math.floor(Date.now() / 3600000);
                const _h1 = (_hr * 1003) & 0x7FFF;
                const lvl = Math.round((0.28 + (_h1 % 65) / 100) * 100) / 100;
                const charging = (_h1 & 1) === 0;
                const battery = {
                    charging: charging,
                    chargingTime: charging ? (((_h1 * 17 + 900) % 2701) + 900) : Infinity,
                    dischargingTime: charging ? Infinity : (((_h1 * 31 + 3000) % 8001) + 3000),
                    level: lvl,
                    onchargingchange: null, onchargingtimechange: null,
                    ondischargingtimechange: null, onlevelchange: null,
                    addEventListener: function() {}, removeEventListener: function() {},
                    dispatchEvent: function() { return true; },
                };
                installValue(Navigator.prototype, 'getBattery', function getBattery() { return Promise.resolve(battery); });
                installGetter(Navigator.prototype, 'platform', () => 'Linux aarch64');
                installGetter(Navigator.prototype, 'maxTouchPoints', () => 5);
                installGetter(Navigator.prototype, 'deviceMemory', () => 4);
                try { if (navigator.hardwareConcurrency > 8) installGetter(Navigator.prototype, 'hardwareConcurrency', () => 8); } catch (e) {}
                // Live getters — read viewport on every access. Priority:
                //   1. window.__wmFp.viewport.{width,height} — known from
                //      the captured fingerprint, stable across the session.
                //   2. visualViewport / innerWidth — live runtime read.
                //   3. Native screen.width captured before our shim — CDP
                //      emulation sets this correctly even in cross-origin
                //      iframes where patchright can't attach a CDP session
                //      and __wmFp is therefore not injected.
                //   4. 393 / 852 — last-resort hardcoded safe fallback.
                const _cmw = v => (v >= 300 && v <= 600) ? Math.round(v) : 0;
                const _cmh = v => (v >= 500 && v <= 1200) ? Math.round(v) : 0;
                let _natW = 0, _natH = 0;
                try { const _d = Object.getOwnPropertyDescriptor(Screen.prototype,'width'); _natW = _d ? _d.get.call(screen) : screen.width; } catch(e) {}
                try { const _d = Object.getOwnPropertyDescriptor(Screen.prototype,'height'); _natH = _d ? _d.get.call(screen) : screen.height; } catch(e) {}
                const _defW = _cmw(_natW) || 393;
                const _defH = _cmh(_natH) || 852;
                const _liveW = () => {
                    const fpW = window.__wmFp && window.__wmFp.viewport && window.__wmFp.viewport.width;
                    if (_cmw(fpW)) return _cmw(fpW);
                    return (window.visualViewport && _cmw(window.visualViewport.width))
                        || _cmw(window.innerWidth) || _defW;
                };
                const _liveH = () => {
                    const fpH = window.__wmFp && window.__wmFp.viewport && window.__wmFp.viewport.height;
                    if (_cmh(fpH)) return _cmh(fpH);
                    return (window.visualViewport && _cmh(window.visualViewport.height))
                        || _cmh(window.innerHeight) || _defH;
                };
                installGetter(Screen.prototype, 'width', _liveW);
                installGetter(Screen.prototype, 'height', _liveH);
                installGetter(Screen.prototype, 'availWidth', _liveW);
                installGetter(Screen.prototype, 'availHeight', _liveH);
                installGetter(Screen.prototype, 'colorDepth', () => 24);
                installGetter(Screen.prototype, 'pixelDepth', () => 24);
                try { installGetter(window, 'outerWidth',  _liveW); } catch (e) {}
                try { installGetter(window, 'outerHeight', _liveH); } catch (e) {}
                try {
                    const _conn = {
                        effectiveType: '4g', rtt: 100, downlink: 10.0,
                        saveData: false, type: 'wifi', onchange: null,
                        addEventListener: function() {}, removeEventListener: function() {},
                        dispatchEvent: function() { return true; },
                    };
                    installGetter(Navigator.prototype, 'connection', () => _conn);
                    installGetter(Navigator.prototype, 'mozConnection', () => _conn);
                    installGetter(Navigator.prototype, 'webkitConnection', () => _conn);
                } catch (e) {}
                // GPU values come from window.__wmFp.webgl (set per-session
                // from a real-device capture in the bot pool). Fallback to
                // Adreno 730 keeps the shim functional when no fp is loaded.
                const _gpuVendor = (window.__wmFp && window.__wmFp.webgl &&
                                    window.__wmFp.webgl.unmaskedVendor) || 'Qualcomm';
                const _gpuRenderer = (window.__wmFp && window.__wmFp.webgl &&
                                      window.__wmFp.webgl.unmaskedRenderer) || 'Adreno (TM) 730';
                const patchGL = (GLClass) => {
                    try {
                        const real = GLClass.prototype.getParameter;
                        installValue(GLClass.prototype, 'getParameter', function getParameter(p) {
                            if (p === 37445) return _gpuVendor;
                            if (p === 37446) return _gpuRenderer;
                            if (p === 7936)  return _gpuVendor;
                            if (p === 7937)  return _gpuRenderer;
                            return real.call(this, p);
                        });
                    } catch (e) {}
                };
                if (typeof WebGLRenderingContext !== 'undefined') patchGL(WebGLRenderingContext);
                if (typeof WebGL2RenderingContext !== 'undefined') patchGL(WebGL2RenderingContext);
                // Strip desktop-only compressed-texture extensions (S3TC/DXT absent on Adreno).
                try {
                    const _deskExts = new Set([
                        'WEBGL_compressed_texture_s3tc','WEBGL_compressed_texture_s3tc_srgb',
                        'EXT_texture_compression_s3tc_srgb','EXT_texture_compression_bptc',
                        'EXT_texture_compression_rgtc',
                    ]);
                    const _patchExt = (GL) => {
                        if (typeof GL === 'undefined') return;
                        const real = GL.prototype.getSupportedExtensions;
                        if (typeof real !== 'function') return;
                        installValue(GL.prototype, 'getSupportedExtensions', function getSupportedExtensions() {
                            const l = real.apply(this, arguments);
                            return Array.isArray(l) ? l.filter(e => !_deskExts.has(e)) : l;
                        }, 'getSupportedExtensions');
                    };
                    _patchExt(window.WebGLRenderingContext);
                    _patchExt(window.WebGL2RenderingContext);
                } catch (e) {}
                try {
                    const RealRTC = window.RTCPeerConnection || window.webkitRTCPeerConnection;
                    if (RealRTC) {
                        const Wrapped = function RTCPeerConnection(c1, c2) {
                            const pc = new RealRTC(c1, c2);
                            let user = null;
                            Object.defineProperty(pc, 'onicecandidate', {
                                get() { return user; },
                                set(h) {
                                    user = h;
                                    pc.removeEventListener('icecandidate', _h);
                                    if (h) pc.addEventListener('icecandidate', _h);
                                },
                                configurable: true,
                            });
                            function _h(ev) {
                                if (!ev || !ev.candidate || !ev.candidate.candidate) {
                                    if (user) user.call(pc, ev); return;
                                }
                                if (!/typ relay/.test(ev.candidate.candidate)) return;
                                if (user) user.call(pc, ev);
                            }
                            return pc;
                        };
                        Wrapped.prototype = RealRTC.prototype;
                        window.RTCPeerConnection = Wrapped;
                        if (window.webkitRTCPeerConnection) window.webkitRTCPeerConnection = Wrapped;
                    }
                } catch (e) {}
                // navigator.userAgentData — Proxy-wrap window.navigator so UAD is
                // fully replaced. Direct defineProperty on the frozen UAD object's
                // brands/mobile/platform fails in Chromium 147+ (non-configurable).
                // Wrapping navigator itself via Proxy intercepts before the frozen object.
                // The same Proxy hides plugins/mimeTypes/pdfViewerEnabled (desktop Chrome
                // reports 5 plugins on Windows; Android Chrome has zero).
                try {
                    const _fpUad = (window.__wmFp && window.__wmFp.uad) || null;
                    const _brands = (_fpUad && Array.isArray(_fpUad.brands) && _fpUad.brands.length)
                        ? _fpUad.brands.map(b => ({brand: b.brand, version: b.version}))
                        : [
                            {brand:'Not A;Brand',version:'99'},
                            {brand:'Chromium',version:'109'},
                            {brand:'Google Chrome',version:'109'},
                        ];
                    const _brandsFull = (_fpUad && Array.isArray(_fpUad.fullVersionList) && _fpUad.fullVersionList.length)
                        ? _fpUad.fullVersionList.map(b => ({brand: b.brand, version: b.version}))
                        : [
                            {brand:'Not A;Brand',version:'99.0.0.0'},
                            {brand:'Chromium',version:'109.0.5414.119'},
                            {brand:'Google Chrome',version:'109.0.5414.119'},
                        ];
                    let _model = (_fpUad && _fpUad.model) || '';
                    let _platformVersion = (_fpUad && _fpUad.platformVersion) || '13.0.0';
                    let _uaFullVersion = (_fpUad && _fpUad.uaFullVersion) || '109.0.5414.119';
                    if (!_model || _model === 'K') {
                        try {
                            const _m = (navigator.userAgent || '')
                                .match(/Android (\d+);\s*([^)]+?)\s*(?:Build|\))/i);
                            if (_m) {
                                if (!_fpUad) _platformVersion = _m[1] + '.0.0';
                                if (_m[2].trim() && _m[2].trim() !== 'K') _model = _m[2].trim();
                            }
                        } catch (e) {}
                    }
                    const _architecture = (_fpUad && _fpUad.architecture) || 'arm';
                    const _bitness = (_fpUad && _fpUad.bitness) || '64';
                    const _allHints = {
                        architecture:_architecture, bitness:_bitness,
                        brands:_brands, fullVersionList:_brandsFull,
                        mobile:true, model:_model,
                        platform:'Android', platformVersion:_platformVersion,
                        uaFullVersion:_uaFullVersion, wow64:false,
                    };
                    function _ghev(hints) {
                        const hs = Array.isArray(hints) ? hints : [];
                        const r = {};
                        const src = hs.length ? hs : Object.keys(_allHints);
                        for (const h of src) {
                            if (h in _allHints) {
                                const v = _allHints[h];
                                r[h] = Array.isArray(v) ? v.map(x=>({...x})) : v;
                            }
                        }
                        return Promise.resolve(r);
                    }
                    const _fakeUad = {
                        brands: _brands.map(b=>({...b})),
                        mobile: true,
                        platform: 'Android',
                        getHighEntropyValues: _ghev,
                        toJSON: () => ({brands: _brands.map(b=>({...b})), mobile: true, platform: 'Android'}),
                    };
                    const _mkEmpty = () => Object.assign([], {item:()=>null, namedItem:()=>null, refresh:()=>{}});
                    if (typeof Proxy !== 'undefined') {
                        try {
                            const _origNav = window.navigator;
                            const _navPx = new Proxy(_origNav, {
                                get(t, p) {
                                    if (p === 'userAgentData')    return _fakeUad;
                                    if (p === 'plugins')          return _mkEmpty();
                                    if (p === 'mimeTypes')        return _mkEmpty();
                                    if (p === 'pdfViewerEnabled') return false;
                                    try { const v = t[p]; return typeof v === 'function' ? v.bind(t) : v; } catch(e) { return undefined; }
                                }
                            });
                            Object.defineProperty(window, 'navigator', {get: () => _navPx, configurable: true, enumerable: true});
                            window.__uad_shim = 'raw-cdp-proxy-ok';
                        } catch(e) { window.__uad_shim = 'raw-cdp-proxy-err:' + e; }
                    } else {
                        const _uad = navigator.userAgentData;
                        if (_uad) {
                            try { Object.defineProperty(_uad,'brands',{get:()=>_brands.map(b=>({...b})),configurable:true,enumerable:true}); } catch(e){}
                            try { Object.defineProperty(_uad,'getHighEntropyValues',{value:_ghev,writable:true,configurable:true}); } catch(e){}
                        }
                        window.__uad_shim = 'raw-cdp-noproxy';
                    }
                } catch(e) { window.__uad_shim='raw-cdp-err:'+e; }
                // CanvasRenderingContext2D.measureText font shim (matches content_main.js §5g).
                // Belt-and-suspenders: covers frames where the extension hasn't loaded yet.
                try {
                    const _WF2 = new Set([
                        'calibri','cambria','segoe ui','times new roman','arial black',
                        'simsun','mingliu','gulim','consolas','tahoma','trebuchet ms',
                        'comic sans ms','impact','georgia','verdana','courier new',
                        'palatino','garamond','meiryo','ms gothic','ms mincho',
                    ]);
                    const _c2p = CanvasRenderingContext2D.prototype;
                    const _rMT = _c2p.measureText;
                    if (typeof _rMT === 'function' && !_c2p.__wmFontShim) {
                        _c2p.__wmFontShim = true;
                        Object.defineProperty(_c2p, 'measureText', {
                            value: function measureText(text) {
                                const fl = (this.font || '').toLowerCase();
                                let win = false;
                                for (const f of _WF2) { if (fl.indexOf(f) !== -1) { win = true; break; } }
                                if (win) {
                                    const sv = this.font;
                                    const m = (this.font || '').match(/(\d+(?:\.\d+)?(?:px|em|rem|pt|%))/i);
                                    try { this.font = (m ? m[1] : '16px') + ' monospace'; } catch(e){}
                                    const r = _rMT.call(this, text);
                                    try { this.font = sv; } catch(e){}
                                    return r;
                                }
                                return _rMT.call(this, text);
                            },
                            writable: true, configurable: true,
                        });
                    }
                } catch(e) {}

                // ── Apify-inspired additions (canPlayType, Intl, history) ──
                // canPlayType codec map. Mobile Chrome 109 on Android supports
                // a known subset (H.264 main, AAC, VP8/9, WebM, AV1, Opus).
                // Bot inherits the host's actual codec support which on a
                // Windows desktop reports extra codecs Android Chrome lacks.
                // Probed by PX/TMX as a UA-vs-codec coherence check.
                try {
                    const _CODECS = {
                        'audio/mp4':                              'maybe',
                        'audio/mp4; codecs="mp4a.40.2"':          'probably',
                        'audio/mp4; codecs="mp4a.40.5"':          'probably',
                        'audio/ogg':                              'maybe',
                        'audio/ogg; codecs="vorbis"':             'probably',
                        'audio/ogg; codecs="opus"':               'probably',
                        'audio/wav':                              'maybe',
                        'audio/wav; codecs="1"':                  'probably',
                        'audio/webm':                             'maybe',
                        'audio/webm; codecs="vorbis"':            'probably',
                        'audio/webm; codecs="opus"':              'probably',
                        'audio/aac':                              '',
                        'audio/flac':                             'probably',
                        'audio/mpeg':                             'probably',
                        'video/mp4':                              'maybe',
                        'video/mp4; codecs="avc1.42E01E"':        'probably',
                        'video/mp4; codecs="avc1.42E01E, mp4a.40.2"': 'probably',
                        'video/mp4; codecs="avc1.4D401E"':        'probably',
                        'video/mp4; codecs="avc1.64001E"':        'probably',
                        'video/webm':                             'maybe',
                        'video/webm; codecs="vp8"':               'probably',
                        'video/webm; codecs="vp9"':               'probably',
                        'video/webm; codecs="vp8, vorbis"':       'probably',
                        'video/webm; codecs="vp9, opus"':         'probably',
                        'video/ogg':                              'maybe',
                        'video/ogg; codecs="theora"':             '',
                        'application/x-mpegURL':                  '',
                    };
                    const _HME = window.HTMLMediaElement && HTMLMediaElement.prototype;
                    if (_HME && typeof _HME.canPlayType === 'function' && !_HME.__wmCodecShim) {
                        _HME.__wmCodecShim = true;
                        const _orig = _HME.canPlayType;
                        installValue(_HME, 'canPlayType', function canPlayType(type) {
                            if (typeof type !== 'string') return _orig.call(this, type);
                            if (Object.prototype.hasOwnProperty.call(_CODECS, type)) return _CODECS[type];
                            // Fallback to the bare mime (codecs=... stripped) so probes
                            // for variants we don't list still get a plausible answer.
                            const bare = type.split(';')[0].trim();
                            if (Object.prototype.hasOwnProperty.call(_CODECS, bare)) return _CODECS[bare];
                            return '';
                        });
                    }
                } catch (e) {}

                // Intl APIs default-locale shim. DateTimeFormat / NumberFormat /
                // Collator with no explicit locale return the host OS locale,
                // not navigator.language. PX reads
                // Intl.DateTimeFormat().resolvedOptions().locale which on
                // Windows is en-US even when we set accept-language to en-CA —
                // a giveaway. Coerce calls without an explicit locale to use
                // navigator.language (which we already shim).
                try {
                    const _lang = (navigator.language || 'en-US');
                    ['DateTimeFormat','NumberFormat','Collator','RelativeTimeFormat','PluralRules','ListFormat'].forEach(function(name) {
                        try {
                            const orig = Intl[name];
                            if (!orig || orig.__wmIntlShim) return;
                            const ctor = function() {
                                const args = Array.prototype.slice.call(arguments);
                                if (args.length === 0 || args[0] == null) args[0] = _lang;
                                return new (Function.prototype.bind.apply(orig, [null].concat(args)));
                            };
                            ctor.prototype = orig.prototype;
                            ctor.__wmIntlShim = true;
                            ['supportedLocalesOf'].forEach(function(m){
                                if (typeof orig[m] === 'function') ctor[m] = orig[m].bind(orig);
                            });
                            installValue(Intl, name, ctor);
                        } catch (e) {}
                    });
                } catch (e) {}

                // history.length — real users have multi-entry history. A
                // freshly-launched headless browser shows length=1, a
                // documented bot tell.
                try {
                    if (window.history && window.history.length <= 1) {
                        const _hl = 2 + Math.floor(Math.random() * 5);  // 2..6
                        installGetter(History.prototype, 'length', () => _hl);
                    }
                } catch (e) {}

                // ── Worker identity intercept ─────────────────────────────────
                // Spawned workers inherit the host's real UA/platform. We intercept
                // the Blob constructor (catches blob-URL workers — the common pattern)
                // and the Worker constructor (catches http(s) URL workers via
                // importScripts) to prepend our mobile identity shim before any
                // worker code runs.
                try {
                    if (!window.__wmWorkerPatched) {
                        window.__wmWorkerPatched = true;
                        const _wUA = (() => { try { return window.navigator.userAgent; } catch(e) { return ''; } })();
                        const _wFp  = window.__wmFp || null;
                        const _wB   = (_wFp && _wFp.uad && Array.isArray(_wFp.uad.brands) && _wFp.uad.brands.length)
                            ? _wFp.uad.brands.map(b => ({brand:b.brand,version:b.version}))
                            : [{brand:'Not A;Brand',version:'99'},{brand:'Chromium',version:'109'},{brand:'Google Chrome',version:'109'}];
                        const _wAllH = {
                            architecture: (_wFp&&_wFp.uad&&_wFp.uad.architecture)||'arm',
                            bitness:      (_wFp&&_wFp.uad&&_wFp.uad.bitness)||'64',
                            brands: _wB, fullVersionList: _wB,
                            mobile: true, model: (_wFp&&_wFp.uad&&_wFp.uad.model)||'',
                            platform: 'Android',
                            platformVersion: (_wFp&&_wFp.uad&&_wFp.uad.platformVersion)||'10.0.0',
                            uaFullVersion: (_wFp&&_wFp.uad&&_wFp.uad.uaFullVersion)||'', wow64: false,
                        };
                        const _wGlV = (_wFp && _wFp.webgl && _wFp.webgl.unmaskedVendor) || 'ARM';
                        const _wGlR = (_wFp && _wFp.webgl && _wFp.webgl.unmaskedRenderer) || 'Mali-G72 MP3';
                        const _wSrc = '(function(){"use strict";' +
                            'var _ua=' + JSON.stringify(_wUA) + ';' +
                            'var _b='  + JSON.stringify(_wB)  + ';' +
                            'var _ah=' + JSON.stringify(_wAllH) + ';' +
                            'var _glv=' + JSON.stringify(_wGlV) + ';' +
                            'var _glr=' + JSON.stringify(_wGlR) + ';' +
                            'function _g(h){var hs=Array.isArray(h)?h:[];var r={};var s=hs.length?hs:Object.keys(_ah);for(var i=0;i<s.length;i++){var k=s[i];if(k in _ah){var v=_ah[k];r[k]=Array.isArray(v)?v.map(function(x){return Object.assign({},x);}):v;}}return Promise.resolve(r);}' +
                            'var _fu={brands:_b.map(function(x){return Object.assign({},x);}),mobile:true,platform:"Android",getHighEntropyValues:_g};' +
                            'try{if(typeof WorkerNavigator!=="undefined"){' +
                            '["platform","hardwareConcurrency","deviceMemory"].forEach(function(p){var v=p==="platform"?"Linux aarch64":p==="hardwareConcurrency"?8:4;try{Object.defineProperty(WorkerNavigator.prototype,p,{get:function(){return v;},configurable:true});}catch(e){}});' +
                            'try{Object.defineProperty(WorkerNavigator.prototype,"userAgent",{get:function(){return _ua;},configurable:true});}catch(e){}' +
                            'try{Object.defineProperty(WorkerNavigator.prototype,"userAgentData",{get:function(){return _fu;},configurable:true});}catch(e){}' +
                            '}}catch(e){}' +
                            'try{if(typeof self!=="undefined"&&self.navigator&&typeof Proxy!=="undefined"){' +
                            'var _n=self.navigator;' +
                            'var _px=new Proxy(_n,{get:function(t,p){if(p==="userAgentData")return _fu;if(p==="userAgent")return _ua;if(p==="platform")return "Linux aarch64";if(p==="hardwareConcurrency")return 8;if(p==="deviceMemory")return 4;try{var v=t[p];return typeof v==="function"?v.bind(t):v;}catch(e){return undefined;}}});' +
                            'try{Object.defineProperty(self,"navigator",{get:function(){return _px;},configurable:true});}catch(e){}' +
                            '}}catch(e){}' +
                            'try{function _pgl(C){if(typeof C==="undefined"||!C||!C.prototype)return;var _rg=C.prototype.getParameter;C.prototype.getParameter=function(p){if(p===37445||p===7936)return _glv;if(p===37446||p===7937)return _glr;return _rg.call(this,p);};}' +
                            'if(typeof WebGLRenderingContext!=="undefined")_pgl(WebGLRenderingContext);' +
                            'if(typeof WebGL2RenderingContext!=="undefined")_pgl(WebGL2RenderingContext);}catch(e){}' +
                            '})();';
                        const _OB = window.Blob;
                        if (_OB && !_OB.__wmP) {
                            const _WB = function Blob(parts, opts) {
                                if (opts && (opts.type === 'text/javascript' || opts.type === 'application/javascript')) {
                                    parts = [_wSrc].concat(Array.from(parts || []));
                                }
                                return new _OB(parts, opts);
                            };
                            _WB.prototype = _OB.prototype;
                            _WB.__wmP = true;
                            try { installValue(window, 'Blob', _WB); } catch(e) {}
                        }
                        const _OW = window.Worker;
                        if (_OW && !_OW.__wmP) {
                            const _WW = function Worker(url, opts) {
                                if (opts && opts.type === 'module') { return new _OW(url, opts); }
                                try {
                                    const _bl = new _OB([_wSrc + '\ntry{importScripts(' + JSON.stringify(String(url)) + ');}catch(e){}'], {type:'text/javascript'});
                                    return new _OW(URL.createObjectURL(_bl), opts);
                                } catch(e) { return new _OW(url, opts); }
                            };
                            _WW.prototype = _OW.prototype;
                            _WW.__wmP = true;
                            try { installValue(window, 'Worker', _WW); } catch(e) {}
                        }
                    }
                } catch(e) {}

                return 'installed:' + battery.level + ':' + battery.charging;
            })()
        """

        async def _ensure_shim_raw_cdp(target_page_or_frame, label: str):
            try:
                cs = await context.new_cdp_session(target_page_or_frame)
                try:
                    # Stamp window.__wmFp FIRST so BATTERY_SHIM_RAW's
                    # GPU/UAD/brands reads see the picked fingerprint.
                    if _fp_globals_js:
                        try:
                            await cs.send('Runtime.evaluate', {
                                'expression': _fp_globals_js,
                                'returnByValue': True,
                            })
                        except Exception as _fp_err:
                            LOG.debug(f'adv: fp globals inject failed (non-fatal): {_fp_err!r}')
                    # Clear install guard so CDP re-applies prototype patches (platform,
                    # battery, UAD Proxy) even though add_init_script already ran
                    # BATTERY_SHIM_RAW (which set __pxBatteryRawInstalled=true for Blob/Worker
                    # intercept). CDP must re-run to override patchright's emulation layer.
                    try:
                        await cs.send('Runtime.evaluate', {
                            'expression': 'window.__pxBatteryRawInstalled = false;',
                            'returnByValue': True,
                        })
                    except Exception:
                        pass
                    res = await cs.send('Runtime.evaluate', {
                        'expression': BATTERY_SHIM_RAW,
                        'returnByValue': True,
                    })
                    val = res.get('result', {}).get('value')
                    diag = await cs.send('Runtime.evaluate', {
                        'expression': """({
                            pf: navigator.platform,
                            sw: screen.width + 'x' + screen.height,
                            mtp: navigator.maxTouchPoints,
                            ndm: navigator.deviceMemory,
                            uad: (() => { try { var b=navigator.userAgentData; return b ? b.brands.map(x=>x.brand+'/'+x.version).join(',') : 'none'; } catch(e){return 'err:'+e;} })(),
                            uad_shim: window.__uad_shim || 'ext-not-run',
                            probe: document.documentElement && document.documentElement.getAttribute('data-pxshim'),
                        })""",
                        'returnByValue': True,
                    })
                    dval = diag.get('result', {}).get('value', {})
                    # Async getHighEntropyValues diagnostic — tells us whether the
                    # engine-level CDP override or the JS shim actually controls what
                    # ThreatMetrix receives from the Promise (not just .brands sync).
                    try:
                        ghev_diag = await cs.send('Runtime.evaluate', {
                            'expression': (
                                '(async () => {'
                                '  try {'
                                '    var r = await navigator.userAgentData.getHighEntropyValues(["brands","platform","mobile"]);'
                                '    return r.brands.map(function(b){return b.brand+"/"+b.version;}).join(",")+" / "+r.platform+"/mob:"+r.mobile;'
                                '  } catch(e) { return "ghev-err:"+e; }'
                                '})()'
                            ),
                            'returnByValue': True,
                            'awaitPromise': True,
                        })
                        ghev_val = ghev_diag.get('result', {}).get('value', 'n/a')
                    except Exception as _ge:
                        ghev_val = f'diag-err:{_ge!r}'
                    LOG.info(f'adv shim raw-CDP -> {label}: install={val} state={dval} ghev={ghev_val}')
                    return val
                finally:
                    try:
                        await cs.detach()
                    except Exception:
                        pass
            except Exception as e:
                LOG.debug(f'adv battery shim raw-CDP {label}: {e!r}')
                return None

        jitter_task: asyncio.Task | None = None
        try:
            page = context.pages[0]

            # CDP metrics override so screen.* / window.inner* match the picked
            # window bucket regardless of host monitor (a.py:_override_metrics).
            # Also inject __wmFp via Page.addScriptToEvaluateOnNewDocument so it
            # reaches cross-origin drfdisvc iframes that patchright's add_init_script
            # wrapper skips. The raw CDP call bypasses patchright customizations.
            try:
                cdp = await context.new_cdp_session(page)
                try:
                    await cdp.send('Emulation.setDeviceMetricsOverride', {
                        'width': win_w, 'height': win_h,
                        'deviceScaleFactor': vp_dpr,
                        'mobile': True,
                        'screenWidth': win_w, 'screenHeight': win_h,
                    })
                    LOG.info(f'adv: metrics override {win_w}x{win_h} dpr={vp_dpr} mobile=True')
                    if _fp_globals_js:
                        try:
                            await cdp.send('Page.addScriptToEvaluateOnNewDocument', {
                                'source': _fp_globals_js,
                            })
                            LOG.info('adv: CDP Page.addScriptToEvaluateOnNewDocument: __wmFp injected for all frames incl. cross-origin')
                        except Exception as _cdpe:
                            LOG.warning(f'adv: Page.addScriptToEvaluateOnNewDocument failed (non-fatal): {_cdpe!r}')
                finally:
                    try:
                        await cdp.detach()
                    except Exception:
                        pass
            except Exception as e:
                LOG.warning(f'adv: CDP metrics override failed (non-fatal): {e!r}')

            page.set_default_timeout(35_000)
            mouse = HumanMouseController(frequency=90, log=LOG)
            await mouse.bind_page(page)

            try:
                user_agent = await page.evaluate('() => navigator.userAgent')
                LOG.info(f'adv: navigator.userAgent={user_agent[:100]}')
            except Exception as e:
                LOG.warning(f'adv: navigator.userAgent eval failed: {e!r}')

            email = task_info.email

            identity_url = _build_identity_url()
            LOG.info(f'adv: going direct to identity ({identity_url[:80]}...)')
            # wait_until='commit' so we return as soon as response headers
            # commit — matches a.py and the manual user's interaction cadence.
            #
            # Dead-session markers (bad residential exit): bail immediately as
            # BROWSER_PROXY_TUNNEL_FAIL. No inner retry — one attempt per email.
            _DEAD_SESSION_MARKERS = (
                'ERR_TUNNEL_CONNECTION_FAILED',
                'ERR_PROXY_CONNECTION_FAILED',
                'ERR_NAME_NOT_RESOLVED',
                'ERR_TIMED_OUT',
                'net::ERR_TUNNEL',
            )
            try:
                await page.goto(identity_url, wait_until='commit')
            except Exception as _nav_exc:
                _nav_msg = str(_nav_exc)
                _hit = next((m for m in _DEAD_SESSION_MARKERS if m in _nav_msg), None)
                if _hit is not None:
                    LOG.warning(f'adv: {_hit} — dead session, bailing (no retry)')
                raise

            # Apply UA client hints AFTER navigation commits. Playwright resets
            # Emulation.setUserAgentOverride internally during navigation, so a
            # pre-nav call gets clobbered. Calling it right after 'commit' means
            # the HTML body hasn't been parsed yet — all iframes (including
            # cross-origin drfdisvc.walmart.com) see Chrome/109 from document_start.
            try:
                cdp_uam = await context.new_cdp_session(page)
                try:
                    _uam = _build_user_agent_metadata(mobile_ua)
                    await cdp_uam.send('Emulation.setUserAgentOverride', {
                        'userAgent': mobile_ua,
                        'userAgentMetadata': _uam,
                    })
                    LOG.info(
                        f'adv: CDP UA client hints (post-commit) -> '
                        f'Chrome/{_uam.get("fullVersion", "?")} Android/{_uam.get("platformVersion")}'
                    )
                finally:
                    try:
                        await cdp_uam.detach()
                    except Exception:
                        pass
            except Exception as e:
                LOG.warning(f'adv: post-commit UA client hints failed (non-fatal): {e!r}')

            # Install shim in all current frames + wire late-frame listeners.
            try:
                await page.wait_for_function(
                    "typeof navigator === 'object' && location.href.indexOf('walmart.com') !== -1",
                    timeout=8000,
                )
                await _ensure_shim_raw_cdp(page, 'main')
                for _f in page.frames:
                    if _f is page.main_frame:
                        continue
                    await _ensure_shim_raw_cdp(_f, f'frame:{(_f.url or "<blank>")[:60]}')
            except Exception as e:
                LOG.warning(f'adv: initial battery shim install failed: {e!r}')

            def _on_frame_attached(frame):
                asyncio.create_task(_ensure_shim_raw_cdp(
                    frame, f'late-frame:{(frame.url or "<blank>")[:60]}'
                ))
            page.on('frameattached', _on_frame_attached)

            def _on_frame_navigated(frame):
                u = frame.url or '<blank>'
                if u.startswith('about:') or u == '<blank>':
                    return
                asyncio.create_task(_ensure_shim_raw_cdp(
                    frame, f'nav-frame:{u[:60]}'
                ))
            page.on('framenavigated', _on_frame_navigated)

            # Reset deadline after browser launch + initial navigation — launch
            # time can be 1-70s and should not eat into the interaction budget.
            deadline = time.time() + timeout_s

            # No initial cursor pin — mobile emulation uses touch, not mouse.
            # Moving the mouse cursor before TMX loads would generate mm (mousemove)
            # entries in bhsc that real Android phones never produce.

            # ── Inline closures (a.py:439-617) — share page/mouse/email by ──
            # closure. The module-level _human_type / _verify_and_patch /
            # _idle_cursor_jitter helpers are functionally equivalent, but the
            # inline form keeps adv 1:1 with a.py for any future debugging.
            PX_SEL = (
                '#px-captcha, iframe[title="Human verification challenge"], '
                'h2:has-text("Robot or human?")'
            )

            async def _idle_cursor_jitter_local(warmup: bool = True):
                if warmup:
                    try:
                        await asyncio.sleep(random.uniform(2.5, 4.0))
                    except asyncio.CancelledError:
                        return
                try:
                    while True:
                        await asyncio.sleep(random.uniform(0.4, 1.2))
                        pos = mouse._position
                        if pos is None:
                            continue
                        dx = random.gauss(0, 18)
                        dy = random.gauss(0, 12)
                        nx = max(40.0, min(win_w - 40.0, pos[0] + dx))
                        ny = max(40.0, min(win_h - 40.0, pos[1] + dy))
                        try:
                            await mouse.move_to_point((nx, ny), min_duration=0.15)
                        except Exception:
                            return
                except asyncio.CancelledError:
                    return

            async def _human_type_local(selector: str, text: str):
                # Touch tap instead of mouse click — generates pointerType="touch"
                # PointerEvents which match real Android Chrome (bhsce.ptypes).
                await page.locator(selector).first.tap()
                await sleep(random.uniform(0.35, 0.85))
                eases = [max(0.4, random.gauss(1.0, 0.35)) for _ in text]
                for i, ch in enumerate(text):
                    hold_ms = max(3, int(random.gauss(20, 12)))
                    await page.keyboard.press(ch, delay=hold_ms)
                    roll = random.random()
                    if roll < 0.03:
                        base = random.uniform(0.80, 2.00)
                    elif roll < 0.15:
                        base = random.uniform(0.30, 0.65)
                    elif roll < 0.18:
                        base = random.uniform(0.03, 0.07)
                    else:
                        base = random.uniform(0.08, 0.24)
                    gap = max(0.02, base * eases[i] * random.gauss(1.0, 0.15))
                    await sleep(gap)

            async def _verify_and_patch_local(selector: str, expected: str, max_retries: int = 3) -> bool:
                try:
                    for _ in range(max_retries):
                        val = await page.locator(selector).input_value()
                        if val == expected:
                            return True
                        if await page.locator(PX_SEL).count():
                            return False
                        if expected.startswith(val):
                            missing = expected[len(val):]
                            LOG.info(f'adv: input has {len(val)}/{len(expected)} chars, patching {missing!r}')
                            await page.locator(selector).focus()
                            for ch in missing:
                                await page.keyboard.press(ch, delay=int(random.uniform(5, 35)))
                                await sleep(random.uniform(0.08, 0.20))
                        else:
                            LOG.warning(f'adv: input diverged ({val!r} vs {expected!r}), full retype')
                            await page.locator(selector).focus()
                            await page.keyboard.press('End')
                            for _ in range(len(val)):
                                await page.keyboard.press('Backspace', delay=int(random.uniform(5, 25)))
                                await sleep(random.uniform(0.02, 0.08))
                            cur = await page.locator(selector).input_value()
                            if cur:
                                try:
                                    await page.locator(selector).evaluate(
                                        "(el) => { el.value = ''; el.dispatchEvent(new Event('input', { bubbles: true })); }"
                                    )
                                except Exception:
                                    pass
                            for ch in expected:
                                await page.keyboard.press(ch, delay=int(random.uniform(5, 35)))
                                await sleep(random.uniform(0.08, 0.20))
                    return (await page.locator(selector).input_value()) == expected
                except Exception as e:
                    LOG.warning(f'adv: _verify_and_patch failed: {e!r}')
                    return False

            async def raise_if_px():
                t1 = time.time()
                while time.time() - t1 < random.randint(2, 4):
                    if not await page.locator(PX_SEL).count():
                        await sleep(0.25)
                        continue
                    LOG.warning(f'adv: PX detected ({email}); attempting solve')
                    try:
                        await page.wait_for_function(
                            "() => { const e = document.querySelector('#px-captcha'); "
                            "return !!e && e.getBoundingClientRect().height > 20; }",
                            timeout=5000,
                        )
                    except Exception:
                        LOG.warning('adv: PX #px-captcha did not reach height>20 within 5s — proceeding')
                    known_frames = set(page.frames)
                    px_deadline = time.time() + 12.0
                    px_frame = None
                    while time.time() < px_deadline:
                        new_frames = [f for f in page.frames if f not in known_frames]
                        for f in new_frames:
                            if 'partytown' in (f.url or '') or f.url == 'about:blank':
                                continue
                            try:
                                h = await f.evaluate('() => document.body ? document.body.scrollHeight : 0')
                                if h > 10:
                                    px_frame = f
                                    break
                            except Exception:
                                pass
                        if px_frame is not None:
                            break
                        await sleep(0.15)
                    if px_frame is not None:
                        try:
                            await px_frame.wait_for_load_state('domcontentloaded', timeout=10_000)
                        except Exception:
                            pass
                        try:
                            await px_frame.wait_for_function(
                                "() => { const b = document.querySelector('button,[role=\"button\"]'); "
                                "return !!b && b.getBoundingClientRect().height > 10; }",
                                timeout=8_000,
                            )
                        except Exception:
                            pass
                    await sleep(0.4)
                    solved = await _try_solve_px_hold(page, mouse)
                    if not solved:
                        raise _PXBlocked('PX detected, solver could not find button')
                    post_solve_max = 45.0
                    poll_s = 0.5
                    elapsed = 0.0
                    px_gone = False
                    while elapsed < post_solve_max:
                        if '/blocked' in page.url:
                            raise _PXBlocked(f'walmart bounced to /blocked: {page.url}')
                        if not await page.locator(PX_SEL).count():
                            px_gone = True
                            break
                        await sleep(poll_s)
                        elapsed += poll_s
                    if not px_gone:
                        raise _PXBlocked(f'PX still present {post_solve_max:.0f}s after solve attempt')
                    LOG.info(f'adv: PX solved ({email}) post-solve wait {elapsed:.1f}s')
                    return

            try:
                # ── a.py:886-994 verbatim, parametrized on task_info ────────
                # No mouse jitter — mobile emulation uses touch only. Real Android
                # phones generate no mousemove (mm) events; jitter produces them,
                # which inflates mst.abr / bhsce.ptypes=mouse in TMX sensor data.
                await raise_if_px()
                await page.locator(
                    'text="Not sure if you have an account? Enter your phone '
                    'number or email and we\'ll check for you."'
                ).wait_for(timeout=20_000, state='visible')
                await sleep(random.uniform(0.15, 0.35))

                await _human_type_local('[aria-label^="Phone number or email"]', email)
                ok = await _verify_and_patch_local('[aria-label^="Phone number or email"]', email)
                if not ok:
                    LOG.warning('adv: email value mismatch after patch — PX may be visible')
                await sleep(random.uniform(0.4, 0.9))
                try:
                    await page.tap('button:has-text("Continue")')
                    LOG.info('adv: tapped Continue button')
                except Exception:
                    LOG.warning('adv: Continue button not found, falling back to Enter')
                    await page.keyboard.press('Enter')
                await raise_if_px()
                _post_email_url = page.url
                LOG.info(f'adv: post-email URL: {_post_email_url}')
                await raise_if_px()

                # Post-Enter race: three outcomes, decided by URL + page state
                # AND the GetLoginOptions fast-path flag set by on_response.
                #   (a) /account/signup loads (or firstName field appears) →
                #       email is new, continue.
                #   (b) Page stays on /account/login with a password prompt OR
                #       GetLoginOptions returned canUsePassword:True →
                #       email is already registered. Mark taken.
                #   (c) URL fell through to walmart.com/?userName=... (native
                #       GET submission because the SPA handler didn't fire) →
                #       transient session glitch, re-enqueue and retry.
                # 8 s is plenty for the SPA to settle in the happy path.
                _decision_deadline = time.time() + 8.0
                _outcome: str | None = None
                while time.time() < _decision_deadline:
                    # API fast-path — Walmart's GetLoginOptions for registered
                    # emails fires within ~300ms of the Enter press and
                    # returns canUsePassword=True. Catch it before the URL
                    # state transitions, no need to wait the full 8s.
                    if _email_registered_flag['value']:
                        _outcome = 'login_password'
                        break
                    cur_url = page.url
                    # (c) Fall-through — non-identity walmart.com with the form
                    # field names baked into the query string.
                    if (
                        'walmart.com/?' in cur_url
                        and 'identity.walmart.com' not in cur_url
                        and (
                            'userName=' in cur_url
                            or 'Phone+number+or+email' in cur_url
                            or 'Phone%20number%20or%20email' in cur_url
                        )
                    ):
                        _outcome = 'fallthrough'
                        break
                    # (a) Signup screen reached.
                    if '/account/signup' in cur_url:
                        _outcome = 'signup'
                        break
                    # (a) Or firstName visible (sometimes URL doesn't update
                    # synchronously but the form already swapped in).
                    try:
                        if await page.locator('[name="firstName"]').count() > 0:
                            if await page.locator('[name="firstName"]').first.is_visible():
                                _outcome = 'signup'
                                break
                    except Exception:
                        pass
                    # (b) Password prompt visible on /login = email is registered.
                    try:
                        _has_pw = (
                            await page.locator('input[type="password"]').count() > 0
                            and await page.locator('input[type="password"]').first.is_visible()
                        )
                        if _has_pw and '/account/login' in cur_url:
                            _outcome = 'login_password'
                            break
                    except Exception:
                        pass
                    await sleep(0.3)

                if _outcome == 'fallthrough':
                    LOG.warning(
                        f'adv: form fall-through detected for {email} — '
                        f'native GET submission instead of SPA handler. '
                        f'URL={page.url[:120]}. Re-enqueueing.'
                    )
                    return SignUpResult(
                        success=False,
                        error_code='BROWSER_FORM_FALLTHROUGH',
                        error_message=f'form GET fall-through to {page.url[:160]}',
                        user_agent=user_agent,
                        accept_language='en-US',
                        dpr=f'{vp_dpr:g}',
                    )

                if _outcome == 'login_password':
                    _src = (
                        'GetLoginOptions(canUsePassword=True)'
                        if _email_registered_flag['value']
                        else 'post-Enter URL stayed on /account/login with password input'
                    )
                    LOG.info(
                        f'adv: short-circuit FAIL {email} — {_src}. '
                        f'Adding to taken_emails.txt.'
                    )
                    return SignUpResult(
                        success=False,
                        error_code='EMAIL_ALREADY_SET',
                        error_message=f'email already registered: {_src}',
                        user_agent=user_agent,
                        accept_language='en-US',
                        dpr=f'{vp_dpr:g}',
                    )

                # _outcome is 'signup' (URL or firstName seen), OR None
                # (decision deadline reached without a definitive signal —
                # fall through to the normal firstName wait below; if it
                # then times out the existing BROWSER_TIMEOUT path handles
                # it). Both paths are safe; the firstName wait below is the
                # final arbiter for the happy case.
                await page.locator('[name="firstName"]').wait_for(state='visible', timeout=60_000)

                await _human_type_local('[name="firstName"]', task_info.first_name)
                await sleep(random.uniform(0.3, 0.7))
                await _human_type_local('[name="lastName"]', task_info.last_name)
                await page.locator('[name="newPassword"]').scroll_into_view_if_needed()
                await page.tap(
                    'div[role="combobox"][aria-label*="country / region"]'
                )
                LOG.debug('adv: clicked country dropdown')
                await sleep(1.5)
                await page.tap('[id="UnitedStates"]', timeout=10000)
                LOG.info('adv: United States tapped')
                await sleep(0.6)
                # Step 2: confirm the selection using the content-area confirm
                # button.  The BottomSheet has TWO data-dca-intent="close"
                # buttons: the outer X/dismiss (BottomSheet_container level)
                # which cancels without saving, and the inner confirm button
                # (BottomSheet_contentInner level) which commits the value.
                # Always scope to contentInner first.
                _sheet_loc = page.locator('div[class*="BottomSheet_container"]')
                _closed = False
                for _confirm_sel in (
                    'div[class^="BottomSheet_contentInner"] button[data-dca-intent="close"]',
                    'div[class*="BottomSheet_contentInner"] button[data-dca-intent="close"]',
                    'button[data-dca-intent="apply"]',
                    'button[data-dca-intent="select"]',
                    'button[data-dca-intent="confirm"]',
                    'button:has-text("Done")',
                    'button:has-text("Save")',
                ):
                    try:
                        await page.locator(_confirm_sel).first.tap(timeout=1500)
                        _closed = True
                        LOG.info(f'adv: bottom sheet confirmed via {_confirm_sel!r}')
                        break
                    except Exception:
                        pass
                if not _closed:
                    try:
                        await page.keyboard.press('Escape')
                        LOG.warning('adv: bottom sheet: falling back to Escape (country may not save)')
                    except Exception:
                        pass
                try:
                    await _sheet_loc.wait_for(state='hidden', timeout=5000)
                    LOG.debug('adv: bottom sheet hidden confirmed')
                except Exception:
                    await sleep(1.5)
                await sleep(0.3)
                # Phone number is required by Walmart signup (INKIRU checks it).
                _phone_digits = (task_info.phone_number or '').replace('-', '').replace(' ', '').replace('(', '').replace(')', '')
                _phone_digits = ''.join(c for c in _phone_digits if c.isdigit())
                if not _phone_digits:
                    # Generate a random valid NANP 10-digit number (area code 200-999, prefix 200-999)
                    _phone_digits = f'{random.randint(200, 999)}{random.randint(200, 999)}{random.randint(1000, 9999)}'
                # Probe all inputs for diagnostics before attempting selectors.
                try:
                    _all_inputs = await page.evaluate(
                        "() => Array.from(document.querySelectorAll('input')).map(i => "
                        "({name:i.name,ph:i.placeholder,type:i.type,id:i.id,"
                        "al:i.getAttribute('aria-label'),vis:!i.closest('[hidden]')}))"
                    )
                    LOG.debug(f'adv: signup page inputs: {_all_inputs}')
                except Exception as _e:
                    LOG.debug(f'adv: input probe failed: {_e!r}')
                for _ph_sel in (
                    'input[type="tel"]',
                    'input[name="phoneNumber"]',
                    'input[name="phone"]',
                    'input[placeholder="Phone number"]',
                    'input[aria-label*="Phone" i]',
                    'input[id*="phone" i]',
                ):
                    try:
                        await page.locator(_ph_sel).first.wait_for(state='visible', timeout=500)
                        await _human_type_local(_ph_sel, _phone_digits)
                        LOG.info(f'adv: phone number filled ({_phone_digits[:3]}XXXXXXX) via {_ph_sel!r}')
                        break
                    except Exception:
                        pass
                else:
                    LOG.warning('adv: phone number input not found — submitting without phone (INKIRU may block)')
                await sleep(random.uniform(0.3, 0.6))
                await _human_type_local('[name="newPassword"]', task_info.password)
                await sleep(random.uniform(0.4, 0.9))

                first_resp_snapshot = len(signup_responses)
                await page.locator('[name="Create Account"]').tap()
                LOG.info(f'adv: clicked Create Account ({email}); snapshot=#{first_resp_snapshot}')
                await raise_if_px()

                # Wait for the first SignUp mutation response.
                first_resp_idx: int | None = None
                while time.time() < deadline:
                    if len(signup_responses) > first_resp_snapshot:
                        first_resp_idx = first_resp_snapshot
                        LOG.info(f'adv: first SignUp response captured (idx={first_resp_idx})')
                        break
                    await sleep(0.5)

                if first_resp_idx is None:
                    await _save_failure_screenshot(page, 'adv_await_first_response')
                    return SignUpResult(
                        success=False,
                        error_code='BROWSER_TIMEOUT',
                        error_message=f'adv: no SignUp response after Create Account; url={page.url}',
                        user_agent=user_agent,
                        accept_language='en-US',
                        dpr=f'{vp_dpr:g}',
                    )

                # Decode captured TMX telemetry.
                # Both drfdisvc and omx use the same device_profile_ref_id as XOR key.
                # If Walmart loaded the drfdisvc bundle twice, we'll have 2 different keys —
                # try all of them and pick the one whose output scores highest.
                _tmx_key_dpid = _tmx_key[1] if len(_tmx_key) > 1 else None
                _drfdi_count = sum(1 for p in _tmx_payloads if p.get('host') == 'drfdi')
                _omx_count   = sum(1 for p in _tmx_payloads if p.get('host') == 'omx')
                # Priority: SignUp POST dpid first (most authoritative), then each loader key.
                _all_tmx_keys: list[tuple[str, str]] = []
                if _tmx_key_dpid:
                    _all_tmx_keys.append(('dpid', _tmx_key_dpid))
                for _li, _lk in enumerate(_drfdi_loader_keys):
                    if _lk != _tmx_key_dpid:
                        _all_tmx_keys.append((f'loader{_li}', _lk))
                LOG.info(
                    f'adv: TMX captured urls={len(_tmx_urls)} '
                    f'drfdi_payloads={_drfdi_count} omx_payloads={_omx_count} '
                    f'keys={[k for _, k in _all_tmx_keys]} '
                    f'bundle={len(_omx_bundle[0]) if _omx_bundle else 0}b'
                )
                for _u in _tmx_urls:
                    LOG.debug(f'TMX URL: {_u}')
                if _tmx_payloads:
                    # Dump raw payloads for offline analysis.
                    try:
                        import json as _json
                        _dump_path = Path(__file__).parent.parent / 'notes' / 'decode' / 'tmx_payload_dump.json'
                        _dump_path.write_text(
                            _json.dumps(_tmx_payloads, indent=2),
                            encoding='utf-8',
                        )
                    except Exception as _dp_err:
                        LOG.debug(f'TMX payload dump failed (non-fatal): {_dp_err!r}')
                    # Also save to the session capture dir with keys embedded so decode_dump.py
                    # can self-decode without needing hardcoded keys.
                    try:
                        import json as _json
                        _session_tmx = {
                            'keys': [k for _, k in _all_tmx_keys],
                            'payloads': _tmx_payloads,
                        }
                        (_get_capture_dir() / 'tmx_session.json').write_text(
                            _json.dumps(_session_tmx, indent=2),
                            encoding='utf-8',
                        )
                        LOG.info(f'TMX session dump -> {_get_capture_dir() / "tmx_session.json"} '
                                 f'({len(_tmx_payloads)} payloads, keys={[k for _,k in _all_tmx_keys]})')
                    except Exception as _sd_err:
                        LOG.debug(f'TMX session dump failed (non-fatal): {_sd_err!r}')

                    try:
                        from notes.decode.tmx.decode_telemetry import decode as _tmx_decode

                        def _tmx_try(hex_payload: str, key: str):
                            """XOR-decode and return (valid_prefix, plaintext).
                            valid_prefix=True iff the mandatory <N>& length prefix checks out —
                            the only reliable oracle for 'correct key'."""
                            ct = bytes.fromhex(hex_payload)
                            raw = bytearray(len(ct))
                            for _i, _b in enumerate(ct):
                                raw[_i] = _b ^ (ord(key[_i % len(key)]) & 0x0A)
                            raw_s = raw.decode('utf-8', errors='replace')
                            amp = raw_s.find('&')
                            if amp > 0 and raw_s[:amp].isdigit():
                                claimed = int(raw_s[:amp])
                                body = raw_s[amp + 1:]
                                if claimed == len(body):
                                    return True, body
                            return False, raw_s

                        seen_paths: set = set()
                        for _tp in _tmx_payloads[:40]:
                            _p = _tp['param']
                            _pth = _tp.get('path', '')[:25]
                            _host = _tp.get('host', '?')
                            if _p == '__body__':
                                LOG.info(f'TMX POST body[{_host}]({_pth}): {_tp["hex"][:300]}')
                                continue
                            _dedup = f'{_host}:{_pth}:{_p}'
                            if _dedup in seen_paths:
                                continue
                            seen_paths.add(_dedup)
                            _best_plain, _best_label, _best_valid = None, None, False
                            for _key_label, _key in _all_tmx_keys:
                                if not _key:
                                    continue
                                try:
                                    _valid, _plain = _tmx_try(_tp['hex'], _key)
                                    if _valid:
                                        # Definitive: valid <len>& prefix — stop searching.
                                        _best_plain, _best_label, _best_valid = _plain, _key_label, True
                                        break
                                    if _best_plain is None:
                                        _best_plain, _best_label = _plain, _key_label
                                except Exception:
                                    pass
                            if _best_plain is not None:
                                _marker = '✓' if _best_valid else '?'
                                LOG.info(
                                    f'TMX[{_host}|{_best_label}|{_marker}] {_p}({_pth}): '
                                    f'{_best_plain[:500]}'
                                )
                    except ImportError:
                        LOG.debug('adv: notes.decode.tmx not importable (non-fatal)')
                else:
                    LOG.warning('adv: no TMX payloads captured (check drfdisvc.walmart.com traffic)')

                return await _finish_after_first_signup(
                    page,
                    task_info,
                    signup_responses=signup_responses,
                    first_resp_idx=first_resp_idx,
                    user_agent=user_agent,
                    accept_language='en-US',
                    dpr=f'{vp_dpr:g}',
                )
            except _PXBlocked as exc:
                LOG.error(f'adv: PX Blocked ({email}): {exc}')
                await _save_failure_screenshot(page, 'adv_px_blocked')
                return SignUpResult(
                    success=False,
                    error_code='PX_BLOCKED',
                    error_message=str(exc),
                    user_agent=user_agent,
                    accept_language='en-US',
                    dpr=f'{vp_dpr:g}',
                )
            except Exception as exc:
                # Proxy tunnel / dead-session failures after the initial goto.
                _msg = str(exc)
                if (
                    'ERR_TUNNEL_CONNECTION_FAILED' in _msg
                    or 'ERR_PROXY_CONNECTION_FAILED' in _msg
                    or 'ERR_NAME_NOT_RESOLVED' in _msg
                    or 'ERR_TIMED_OUT' in _msg
                    or 'net::ERR_TUNNEL' in _msg
                ):
                    LOG.warning(
                        f'adv: proxy tunnel failed for {email} '
                        f'(post-nav): {_msg[:160]}'
                    )
                    return SignUpResult(
                        success=False,
                        error_code='BROWSER_PROXY_TUNNEL_FAIL',
                        error_message=_msg[:200],
                        user_agent=user_agent,
                        accept_language='en-US',
                        dpr=f'{vp_dpr:g}',
                    )
                raise
        finally:
            await _cancel_jitter(jitter_task)
            try:
                await context.close()
            except Exception as e:
                LOG.debug(f'adv: context.close raised (non-fatal): {e!r}')
    finally:
        if _local_proxy is not None:
            await _local_proxy.stop()
            LOG.debug('adv: local auth proxy stopped')
        # Remove the per-session browser profile directory regardless of
        # where in the ~1300-line try block the exception happened.
        try:
            shutil.rmtree(user_data_dir, ignore_errors=True)
        except Exception as _cleanup_err:
            LOG.debug(f'adv: rmtree user_data_dir failed (non-fatal): {_cleanup_err!r}')
        # Fire-and-forget: cap capture sessions so runner_capture/ doesn't
        # grow unbounded (each session writes ~78 files / ~4 MB).
        try:
            asyncio.ensure_future(
                asyncio.to_thread(_prune_capture_sessions)
            )
        except Exception:
            pass
