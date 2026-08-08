"""Constants, dataclasses, and the GraphQL document for the Walmart signup flow."""
from __future__ import annotations

import base64
import hashlib
import json
import random
import secrets
import uuid
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote, urlencode

from utils.custom_log_format import logger as _logger

# A pool of plausible Android mobile UAs we rotate through, one per warm-up
# session. Rationale: Walmart's PX/INKIRU/TMX stack appears to grade per-UA
# velocity (signups-per-UA-per-IP-window). Rotating the UA reduces the chance
# that we keep hitting the same per-(UA,IP) counter that's been tripped by
# previous attempts.
#
# All entries are mobile Chrome 109 on Android 13 — matches the qemu
# Android-emulator Chrome 109 capture that powhttp showed passing Walmart's
# /orchestra/idp/graphql risk check (JA4 t13d1516h2_8daaf6152771_e5627efa2ab1).
# Pinning to 109 keeps the wreq Emulation.Chrome109 TLS fingerprint, the UA
# string, and the sec-ch-ua client hints (old "Not_A Brand";v="99" GREASE)
# internally consistent. Chrome 109 (Jan 2023) ran broadly on Android 13
# devices that shipped late 2022 / early 2023 — the device codes below all
# legitimately fit that release window.
WALMART_MOBILE_UAS = (
    # Google Pixel (Android 13 launch devices)
    "Mozilla/5.0 (Linux; Android 13; Pixel 6) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/109.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Linux; Android 13; Pixel 6 Pro) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/109.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Linux; Android 13; Pixel 6a) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/109.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Linux; Android 13; Pixel 7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/109.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Linux; Android 13; Pixel 7 Pro) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/109.0.0.0 Mobile Safari/537.36",
    # Samsung Galaxy flagships (S22/S23 series on Android 13)
    "Mozilla/5.0 (Linux; Android 13; SM-S901B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/109.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Linux; Android 13; SM-S908U) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/109.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Linux; Android 13; SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/109.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Linux; Android 13; SM-S911B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/109.0.0.0 Mobile Safari/537.36",
    # Samsung Galaxy A series (mid-range, Android 13)
    "Mozilla/5.0 (Linux; Android 13; SM-A536B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/109.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Linux; Android 13; SM-A546B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/109.0.0.0 Mobile Safari/537.36",
    # OnePlus 11 (launched Feb 2023 with Android 13)
    "Mozilla/5.0 (Linux; Android 13; CPH2447) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/109.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Linux; Android 13; CPH2449) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/109.0.0.0 Mobile Safari/537.36",
    # Xiaomi 13 series (Feb 2023, Android 13)
    "Mozilla/5.0 (Linux; Android 13; 2211133G) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/109.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Linux; Android 13; 2210132G) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/109.0.0.0 Mobile Safari/537.36",
    # Motorola Edge 30 series (Android 13)
    "Mozilla/5.0 (Linux; Android 13; motorola edge 30 ultra) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/109.0.0.0 Mobile Safari/537.36",
)


# ── Real-device fingerprint pool ──────────────────────────────────────────
# Populated by `python tools/sync_fingerprints.py` which pulls from the
# collector at fp.godlycode.store. Lives in user_data/fingerprints.json
# (gitignored). When the file is missing/empty, all helpers below fall back
# to the hand-typed constants further down — bot stays runnable while the
# collector is being set up.
#
# Spec: docs/superpowers/specs/2026-05-20-walmart-fingerprint-collector-design.md

_FP_LOG = _logger(name="WALMART_MODELS")
_FP_PATH = Path(__file__).parent.parent / "user_data" / "fingerprints.json"
_FINGERPRINTS: list[dict] | None = None


def reload_fingerprints() -> None:
    """Drop the in-process cache so the next random_fingerprint() call
    re-reads fingerprints.json. Called by app.py's hourly sync loop after a
    successful sync so freshly-harvested devices enter the pool without an
    .exe restart."""
    global _FINGERPRINTS
    _FINGERPRINTS = None


def _load_fingerprints() -> list[dict]:
    global _FINGERPRINTS
    if _FINGERPRINTS is not None:
        return _FINGERPRINTS
    if not _FP_PATH.exists():
        _FP_LOG.warning(
            f"fingerprints.json not found at {_FP_PATH}; using hand-typed pools. "
            f"Run `python tools/sync_fingerprints.py` to populate."
        )
        _FINGERPRINTS = []
        return _FINGERPRINTS
    try:
        data = json.loads(_FP_PATH.read_text(encoding="utf-8"))
        fps = data.get("fingerprints", [])
        if not fps:
            _FP_LOG.warning(
                f"fingerprints.json at {_FP_PATH} is empty; using hand-typed pools."
            )
        else:
            _FP_LOG.info(f"loaded {len(fps)} real-device fingerprints from {_FP_PATH}")
        _FINGERPRINTS = fps
        return fps
    except Exception as e:
        _FP_LOG.warning(f"failed to load fingerprints.json ({e!r}); using hand-typed pools.")
        _FINGERPRINTS = []
        return []


def random_fingerprint() -> dict | None:
    """Pick one full real-device fingerprint, or None if the pool is empty.
    All other random_*() helpers derive from this so a session stays
    internally consistent across UA / viewport / DPR / brand-version.
    Callers should prefer calling this once and passing the result through.

    Only mobile fingerprints (is_mobile or Android platform) are selected.
    The extension reads the real device's WebGL extensions from __wmFp so
    any ARM GPU is supported — no longer restricted to Mali-G72 MP3.
    """
    pool = _load_fingerprints()
    if not pool:
        return None
    # `(x or {})` at every level because synced fingerprints can have explicit
    # None at *any* layer — `uad`, `navigator`, or the leaf `platform` itself
    # (iOS + desktop captures the projection emits null for). `.get(k, default)`
    # only uses the default when the key is MISSING, not present-but-None.
    def _platform(container, key='platform'):
        return ((container or {}).get(key) or '')
    mobile = [
        fp for fp in pool
        if _platform(fp.get('uad')).lower() == 'android'
        or _platform(fp.get('navigator')) == 'Linux armv81'
    ]
    return random.choice(mobile if mobile else pool)


def random_mobile_ua(fp: dict | None = None) -> str:
    """Pick a mobile UA. If a fingerprint is passed (preferred), uses that;
    otherwise picks a random fingerprint, or falls back to WALMART_MOBILE_UAS."""
    fp = fp or random_fingerprint()
    if fp is not None:
        return fp["ua"]
    return random.choice(WALMART_MOBILE_UAS)


# Per-session header variance. INKIRU's PHONE_VELOCITY check clusters by
# device-fingerprint similarity even on the mobile lane, so concurrent workers
# vary along UA / dpr / viewport. **accept-language is intentionally NOT
# varied**: the request impersonates `PerimeterX Android SDK/3.3.0` inside an
# Android WebView, and that stack sends a bare `en-US` with no q-tiers. We
# verified this empirically against powhttp captures on 2026-05-05 — across
# 9 SignUp POSTs, every success used bare `en-US` and every q-value variant
# (`en-US,en;q=0.9` etc.) was rejected with PHONE_VELOCITY_CHECK_INKIRU_FAILED.
# INKIRU appears to flag the q-value form as desktop-Chrome behavior
# inconsistent with the claimed mobile UA. dpr is safe to vary — confirmed
# values 2.5 / 2.625 / 3.0 / 3.5 all in the success set.
_DPR_POOL = ("2.0", "2.5", "2.625", "2.75", "3.0", "3.5")


def random_accept_language() -> str:
    """Always returns the bare `en-US` form. Multi-tier accept-language
    (`en-US,en;q=0.9`) trips INKIRU because real PerimeterX Android SDK /
    Android WebView clients send a single locale token. Kept as a function
    rather than a constant so callers don't have to be rewritten if we ever
    re-introduce variance along this axis."""
    return "en-US"


def random_dpr(fp: dict | None = None) -> str:
    """Return DPR as a string. Sourced from the picked fingerprint if
    available; otherwise from _DPR_POOL."""
    fp = fp or random_fingerprint()
    if fp is not None:
        return f'{fp["viewport"]["dpr"]:g}'
    return random.choice(_DPR_POOL)


# Plausible (width, height, device_scale_factor) tuples for the patchright
# warm-up's browser context. Each row matches a real Android handset class so
# the JS-side fingerprint (window.innerWidth, devicePixelRatio, navigator info)
# is internally consistent with our mobile UA pool. TMX cross-checks
# devicePixelRatio against the UA's implied class — picking a Pixel 8 UA with
# dpr=3.5 (Samsung-class) would be a self-inflicted mismatch. We don't bind
# rows to specific UAs because the UA pool spans many device codes and the
# overlap is wide enough that any row from this pool pairs plausibly.
_MOBILE_VIEWPORT_POOL = (
    (360, 780, 3.0),    # Galaxy S22 / Pixel 6 class
    (393, 852, 3.0),    # Galaxy S23 / S24 class
    (412, 869, 3.5),    # Galaxy S20+ / OnePlus class
    (412, 915, 2.625),  # Pixel 7 / 8 / Pixel 7 Pro
    (412, 915, 3.0),    # Galaxy S20 Ultra / Note class
    (360, 800, 3.0),    # Galaxy A54 / mid-range
    (393, 873, 3.0),    # Galaxy S23 FE
    (414, 896, 3.0),    # Larger Android (e.g. Note/Ultra subset)
    (393, 851, 2.75),   # OnePlus 11 / Xiaomi class
    (384, 854, 2.625),  # Pixel mid
)


def random_mobile_viewport(fp: dict | None = None) -> tuple[int, int, float]:
    """Return (width, height, devicePixelRatio). Sourced from the picked
    fingerprint if available; otherwise from _MOBILE_VIEWPORT_POOL."""
    fp = fp or random_fingerprint()
    if fp is not None:
        v = fp["viewport"]
        return (v["width"], v["height"], float(v["dpr"]))
    return random.choice(_MOBILE_VIEWPORT_POOL)


# Backward-compat: WALMART_MOBILE_UA was the single fixed UA before we started
# rotating. Kept as an explicit fallback for any path that doesn't have a
# session-scoped UA available. Prefer `random_mobile_ua()` everywhere new.
WALMART_MOBILE_UA = WALMART_MOBILE_UAS[0]
WALMART_ADS_CLIENT_ID = "c4b410cf-8cc6-4316-991c-2f961fe76147"
WALMART_ADS_CALLBACK = "https://advertising.walmart.com/signin/walmart/verifyToken"
WALMART_TENANT_ID = "elh9ie"
WALMART_PLATFORM_VERSION = (
    "usweb-1.259.0-c82332cb767cf846f7e946aee5d0208726d34dbc-4291857r"
)
WALMART_GRAPHQL_URL = "https://identity.walmart.com/orchestra/idp/graphql"
WALMART_LOGIN_PAGE = "https://identity.walmart.com/account/login"
WALMART_SIGNUP_PAGE = "https://identity.walmart.com/account/signup"
WALMART_VERIFY_PAGE = "https://identity.walmart.com/account/verifyyouraccount"

# Walmart Connect Ad Center entry-point constants. These are the values the
# qemu Chrome 109 bot capture used (powhttp entries 01KQX0PWSRPDM1QSQQMEVX4FA1
# → 01KQX0Q44Y90ATQQJW9HWS5DQ6 → 01KQX0Q4MXVXG3D1DEQKTRRVA4 →
# 01KQX0Q5WV3NPKD3D2DHC26FJX). The ad-center has a different `client_id`
# (`d8e4dc23-...`) than the identity tenant (`c4b410cf-...`); the redirect
# chain `/signin/auth/?type=walmart` → `/signin/walmart/auth-request` →
# identity.walmart.com/account/login is what bridges the two and is what
# Walmart's risk engine expects to see on the SignUp call.
WALMART_AD_CENTER_URL = "https://advertising.walmart.com/"
WALMART_AD_CLIENT_ID = "d8e4dc23-caef-4401-9e36-fa89422644a2"
WALMART_AD_PLUGIN_AUTH_URL = "https://advertising.walmart.com/adtech-plugin-auth"

# Email pre-flight: triggered when the user types email + Enter on
# /account/login. Walmart cross-references this against the SignUp POST —
# a SignUp without a prior GetLoginOptions in the same session looks
# abnormal to the risk engine. Body sample: powhttp entry 01KQWE5HJZ5058SF26JGMQY970.
GET_LOGIN_OPTIONS_QUERY = (
    "query GetLoginOptions($input:UserOptionsInput!){getLoginOptions(input:$input){"
    "loginOptions{...LoginOptionsFragment}canUseEmailOTP phoneCollectionRequired "
    "authCode errors{...LoginOptionsErrorFragment}}}"
    "fragment LoginOptionsFragment on LoginOptions{loginId loginIdType emailId "
    "phoneNumber{number countryCode isoCountryCode}canUsePassword canUsePhoneOTP "
    "canUseEmailOTP loginPhoneLastFour maskedPhoneNumberDetails{loginPhoneLastFour "
    "countryCode isoCountryCode}loginMaskedEmailId signInPreference loginPreference "
    "lastLoginPreference hasRemainingFactors isPhoneConnected otherAccountsWithPhone "
    "loginMaskedEmailId hasPasskeyOnProfile accountDomain residencyRegion{"
    "residencyCountryCode residencyRegionCode}isIdentityMergeRequired "
    "requiresTokenBasedPasswordSetup}"
    "fragment LoginOptionsErrorFragment on IdentityLoginOptionsError{code message version}"
)

# /signup-page module fetch: triggered automatically when the SPA navigates
# to /account/signup after GetLoginOptions returns "email not registered".
# This GraphQL fetches the page-content layout (logo, headings, fields,
# password rules) — but the real value to us is firing it makes the SignUp
# POST look natural. Body sample: powhttp entry 01KQWE5MQH394S7J33SHRAVJBH.
GET_SIGNUP_MODULE_QUERY = (
    "query getSignUpModule( $pageType:String! $tenant:String! $tempo:JSON "
    "$isCustomModuleEnabled:Boolean = false ){"
    "contentLayout(channel:\"WWW\" pageType:$pageType tenant:$tenant){"
    "modules(tempo:$tempo){name type version status schedule{start end priority "
    "expEnabled}triggers{pageType pageId zone inheritable}targeting "
    "configs{__typename...on TempoWM_GLASSWWWSignUpConfigs{logo{alt assetId "
    "assetName clickThrough{type value rawValue tag}height src title width size "
    "contentType}headingText{headingTitle}inputFields{inputFieldPlaceholder "
    "inputFieldLabel emptyInputFieldError invalidInputError}passwordReqs "
    "passwordReqsList{requirement requirementMet}checkboxes{checboxLabel "
    "checkboxValue checkboxDescription checkboxInfo{info}}termsAndPrivacyText "
    "links{link{linkText title clickThrough{type value rawValue}}}createAcctButton{"
    "createAcctButtonLabel}signInButton{signInText signInButtonLabel}"
    "hideMarketingEmailCheckboxByRegions legalNoticeText{title fontColor "
    "textFontWeight textFontSize legalNoticeRegion}}"
    "...UnifiedBannerFragment...SignInHeaderFragment @include(if:$isCustomModuleEnabled)"
    "...SignUpProgressBarFragment @include(if:$isCustomModuleEnabled)}"
    "publishedDate moduleId module_id matchedTrigger{pageType pageId zone "
    "inheritable}}layouts{id layout}}}"
    "fragment UnifiedBannerFragment on TempoWM_GLASSWWWUnifiedBannerConfigs{"
    "unifiedBannerType:bannerType backgroundColor isMobileConfigSame "
    "isMobileLayoutSame isBannerClickable skinnyBannerBackgroundColor "
    "skinnyBannerPersonalization titlePOVBackgroundColor titlePOVIsDash "
    "aspectRatio{desktop{aspectRatio width height}mobile{aspectRatio width height}}"
    "image{desktop{alt assetId assetName height src title width size contentType "
    "uid clickThrough{type value rawValue tag}}mobile{alt assetId assetName "
    "height src title width size contentType uid clickThrough{type value rawValue "
    "tag}}}config{borderRadius padding{paddingAll paddingHorizontal paddingVertical}"
    "alignment{justifyContent alignItems}}mobileConfig{borderRadius padding{"
    "paddingAll paddingHorizontal paddingVertical}alignment{justifyContent "
    "alignItems}}layout{options stacked{imageSection{padding{paddingAll "
    "paddingHorizontal paddingVertical}}textSection{width height alignment{"
    "justifyContent alignItems}}}vertical{imageSection{position width height}"
    "textSection{position width height alignment{justifyContent alignItems}}}"
    "horizontal{imageSection{position width height}textSection{position width "
    "height alignment{justifyContent alignItems}}}}mobileLayout{options stacked{"
    "textSection{width height alignment{justifyContent alignItems}}imageSection{"
    "padding{paddingAll paddingHorizontal paddingVertical}}}vertical{textSection{"
    "position width height alignment{justifyContent alignItems}}imageSection{"
    "position width height}}horizontal{textSection{position width height "
    "alignment{justifyContent alignItems}}imageSection{position width height}}}"
    "bannerClickThroughUrl{linkText title uid clickThrough{type value rawValue tag}}"
    "eyebrow{text isMobileConfigSame config{width fontWeight fontStyle fontColor "
    "lineHeight lineClamp ellipsis fontSize{value breakpoint}alignment{"
    "justifyContent alignItems}margin{marginAll{value breakpoint}marginHorizontal{"
    "value breakpoint}marginVertical{value breakpoint}marginTop{value breakpoint}"
    "marginRight{value breakpoint}marginBottom{value breakpoint}marginLeft{"
    "value breakpoint}}}mobileConfig{width fontWeight fontStyle fontColor "
    "lineHeight lineClamp ellipsis fontSize{value breakpoint}alignment{alignItems "
    "justifyContent}margin{marginAll{value breakpoint}marginHorizontal{value "
    "breakpoint}marginVertical{value breakpoint}marginTop{value breakpoint}"
    "marginRight{value breakpoint}marginBottom{value breakpoint}marginLeft{value "
    "breakpoint}}}}unifiedBannerTitle:title{text isMobileConfigSame config{width "
    "fontWeight fontStyle fontColor lineHeight lineClamp ellipsis fontSize{value "
    "breakpoint}alignment{justifyContent alignItems}margin{marginLeft{value "
    "breakpoint}marginBottom{value breakpoint}marginRight{value breakpoint}"
    "marginTop{value breakpoint}marginVertical{value breakpoint}marginHorizontal{"
    "value breakpoint}marginAll{value breakpoint}}}mobileConfig{width fontWeight "
    "fontStyle fontColor lineHeight lineClamp ellipsis fontSize{value breakpoint}"
    "alignment{justifyContent alignItems}margin{marginLeft{value breakpoint}"
    "marginBottom{value breakpoint}marginRight{value breakpoint}marginTop{value "
    "breakpoint}marginVertical{value breakpoint}marginHorizontal{value breakpoint}"
    "marginAll{value breakpoint}}}}skinnyBannerBannerCta{ctaLinks{ctaLink{linkText "
    "title uid clickThrough{type value rawValue tag}}}config{isPill fontSize "
    "fontColor alignment{justifyContent alignItems}}}skinnyBannerSubTitle{text "
    "config{fontSize fontWeight fontColor}}skinnyBannerTitle{text config{fontSize "
    "fontWeight fontColor}}skinnyBannerClickThroughUrl{linkText title uid "
    "clickThrough{type value rawValue tag}}titlePOVImage{mobile{alt assetId "
    "assetName height src title width size contentType uid clickThrough{type "
    "value rawValue tag}}desktop{alt assetId assetName height src title width "
    "size contentType uid clickThrough{type value rawValue tag}}}titlePOVSubTitle{"
    "text config{fontColor}}titlePOVTitle{text config{fontColor}}skinnyBannerImage{"
    "mobile{alt assetId assetName height src title width size contentType uid "
    "clickThrough{type value rawValue tag}}desktop{alt assetId assetName height "
    "src title width size contentType uid clickThrough{type value rawValue tag}}}"
    "skinnyBannerAspectRatio{mobile{aspectRatio width height}desktop{aspectRatio "
    "width height}}unifiedBannerCta:bannerCta{isMobileConfigSame ctaLinks{ctaLink{"
    "linkText title uid clickThrough{type value rawValue tag}}}mobileConfig{"
    "isPill width fontWeight fontStyle fontColor margin{marginLeft{value breakpoint}"
    "marginBottom{value breakpoint}marginRight{value breakpoint}marginTop{value "
    "breakpoint}marginVertical{value breakpoint}marginHorizontal{value breakpoint}"
    "marginAll{value breakpoint}}alignment{justifyContent alignItems}fontSize{"
    "value breakpoint}}config{isPill width fontWeight fontStyle fontColor margin{"
    "marginLeft{value breakpoint}marginBottom{value breakpoint}marginRight{value "
    "breakpoint}marginTop{value breakpoint}marginHorizontal{value breakpoint}"
    "marginVertical{value breakpoint}marginAll{value breakpoint}}alignment{"
    "justifyContent alignItems}fontSize{value breakpoint}}}disclaimer{text "
    "isMobileConfigSame mobileConfig{width fontWeight fontStyle fontColor "
    "lineHeight lineClamp ellipsis fontSize{value breakpoint}margin{marginLeft{"
    "value breakpoint}marginBottom{value breakpoint}marginRight{value breakpoint}"
    "marginTop{value breakpoint}marginVertical{value breakpoint}marginHorizontal{"
    "value breakpoint}marginAll{value breakpoint}}alignment{justifyContent "
    "alignItems}}config{width fontWeight fontStyle fontColor lineHeight lineClamp "
    "ellipsis margin{marginLeft{value breakpoint}marginBottom{value breakpoint}"
    "marginRight{value breakpoint}marginTop{value breakpoint}marginVertical{value "
    "breakpoint}marginHorizontal{value breakpoint}marginAll{value breakpoint}}"
    "alignment{justifyContent alignItems}fontSize{value breakpoint}}}"
    "unifiedBannerBody:body{text isMobileConfigSame mobileConfig{width fontWeight "
    "fontStyle fontColor lineHeight lineClamp ellipsis margin{marginLeft{value "
    "breakpoint}marginBottom{value breakpoint}marginRight{value breakpoint}"
    "marginTop{value breakpoint}marginVertical{value breakpoint}marginHorizontal{"
    "value breakpoint}marginAll{value breakpoint}}alignment{justifyContent "
    "alignItems}fontSize{value breakpoint}}config{width fontWeight fontStyle "
    "fontColor lineHeight lineClamp ellipsis fontSize{value breakpoint}margin{"
    "marginLeft{value breakpoint}marginBottom{value breakpoint}marginRight{value "
    "breakpoint}marginTop{value breakpoint}marginVertical{value breakpoint}"
    "marginHorizontal{value breakpoint}marginAll{value breakpoint}}alignment{"
    "justifyContent alignItems}}}unifiedBannerSubTitle:subTitle{mobileConfig{"
    "width fontWeight fontStyle fontColor lineHeight lineClamp ellipsis margin{"
    "marginLeft{value breakpoint}marginBottom{value breakpoint}marginRight{value "
    "breakpoint}marginTop{value breakpoint}marginVertical{value breakpoint}"
    "marginHorizontal{value breakpoint}marginAll{value breakpoint}}alignment{"
    "justifyContent alignItems}fontSize{value breakpoint}}isMobileConfigSame "
    "config{width fontWeight fontStyle fontColor lineHeight lineClamp ellipsis "
    "fontSize{value breakpoint}margin{marginLeft{value breakpoint}marginBottom{"
    "value breakpoint}marginRight{value breakpoint}marginTop{value breakpoint}"
    "marginVertical{value breakpoint}marginHorizontal{value breakpoint}marginAll{"
    "value breakpoint}}alignment{justifyContent alignItems}}text}}"
    "fragment SignInHeaderFragment on TempoWM_GLASSWWWWalmartBusinessHeaderConfigs{"
    "backgroundColor walmartBusinessLogo:logo{src assetName contentType height "
    "size width assetId title alt uid}title{text}}"
    "fragment SignUpProgressBarFragment on TempoWM_GLASSWWWB2BSignUpProgressBarConfigs{"
    "header{text bold url}titleList{title{text bold url isChecked}}}"
)

# Country-list pre-flights. The SPA calls these to populate the country/region
# dropdown on the login (V1) and signup (V2) pages. Walmart's risk engine
# expects to see the V1 hit while the SPA is mounted on /account/login (right
# after CCM bootstrap), and the V2 hit after the client-side route change to
# /account/signup. Body samples: powhttp entries 01KQX0Q9C6N59SQJEHKVPQS7MW
# (V1) and 01KQX0QXD80CED5Q5PDS1H2CGH (V2).
SHIPPING_COUNTRY_LIST_QUERY = (
    "query shippingCountryList{shippingCountryList{countryDetails{"
    "code phoneCode flagAssetUrl name}errors{code}}}"
)

SHIPPING_COUNTRY_LIST_V2_QUERY = (
    "query shippingCountryListV2($input:ShippingCountryAndRegionListInput!){"
    "shippingCountryListV2(input:$input){countryDetails{code phoneCode "
    "flagAssetUrl name regions{code lang name}}errors{code}}}"
)

SIGNUP_MUTATION_QUERY = (
    "mutation SignUp($input:SignUpInput!){signUp(input:$input){"
    "auth{...AuthFragment}authCode{authCode cid}errors{...ErrorFragment}"
    "generateOtpResult{...OtpResultFragment}isMandatory2FASetupRequired "
    "twoFALoginOptions{...TwoFALoginOptionsFragment}}}"
    "fragment AuthFragment on AuthResult{loginId loginIdType emailId "
    "phoneNumber{number countryCode}authCode identityToken}"
    "fragment ErrorFragment on IdentitySignUpError{code message}"
    "fragment OtpResultFragment on GenerateOTPResult{receiptId otpOperation "
    "otpType otherAccountsWithPhone action{alternateOption currentOption nextFactor}}"
    "fragment TwoFALoginOptionsFragment on TwoFALoginOptions{twoFALoginMethods{"
    "method isConfigured precedence identity{phoneNumber{number countryCode "
    "isoCountryCode}formattedMaskedPhoneNumber emailId maskedEmailId}}}"
)


@dataclass
class WalmartSSOContext:
    state: str
    challenge: str
    # Verifier defaults to empty: when the SSO context is resolved via the
    # advertising.walmart.com → identity.walmart.com redirect chain (the bot
    # path), Walmart's `/signin/walmart/auth-request` keeps the verifier
    # server-side (encoded into the `wmt-login-cdvrf` cookie) and we never
    # see it. SignUp doesn't require the verifier — only the challenge and
    # state — so we leave it empty in that path. `WalmartSSOContext.fresh()`
    # still mints a real one for the diagnostic / no-chain path because the
    # downstream verifyToken handoff (run by another component) will need it.
    verifier: str = ""
    scope: str = "openid email offline_access"
    client_id: str = WALMART_ADS_CLIENT_ID
    callback_url: str = WALMART_ADS_CALLBACK

    @classmethod
    def fresh(cls) -> "WalmartSSOContext":
        verifier = secrets.token_urlsafe(64)[:64]
        challenge = (
            base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
            .rstrip(b"=")
            .decode()
        )
        return cls(state=str(uuid.uuid4()), verifier=verifier, challenge=challenge)

    def _query_string(self) -> str:
        return urlencode(
            {
                "scope": self.scope,
                "redirect_uri": self.callback_url,
                "client_id": self.client_id,
                "tenant_id": WALMART_TENANT_ID,
                "code_challenge": self.challenge,
                "state": self.state,
                "tp": "ads",
            },
            quote_via=quote,
        )

    def page_url(self) -> str:
        """The /account/signup URL — used for `wm_page_url`/`referer` on the initial SignUp."""
        return f"{WALMART_SIGNUP_PAGE}?{self._query_string()}"

    def login_page_url(self) -> str:
        """The /account/login URL — used for `wm_page_url`/`referer` on `query GetLoginOptions`."""
        return f"{WALMART_LOGIN_PAGE}?{self._query_string()}"

    def verify_page_url(self) -> str:
        """The /account/verifyyouraccount URL — used for `wm_page_url`/`referer` on OTP submission."""
        return f"{WALMART_VERIFY_PAGE}?{self._query_string()}"


@dataclass
class SignUpResult:
    success: bool
    # Initial-SignUp output — present after the first call.
    receipt_id: str | None = None
    otp_operation: str | None = None
    otp_channel: str | None = None
    # OTP-submission output — present after the second call (with stepUpOptions).
    auth_code: str | None = None
    identity_token: str | None = None
    cid: str | None = None
    # The UA Parallax used to issue the PX cookie on the initial SignUp call.
    # The OTP-submission POST must echo it back so PX cookie parity holds.
    user_agent: str | None = None
    # accept-language and dpr chosen at session start. Threaded through to the
    # OTP submission so the second POST presents the same fingerprint as the
    # first. Without this, INKIRU sees a UA-stable session that suddenly
    # changes its language preference / pixel density between SignUp and
    # OTP — an obvious mid-session mutation.
    accept_language: str | None = None
    dpr: str | None = None
    # Failure / debug.
    error_code: str | None = None
    error_message: str | None = None
    http_status: int | None = None
    raw_response_body: str | None = None
