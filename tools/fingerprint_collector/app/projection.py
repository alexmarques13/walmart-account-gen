"""Project a full collector capture payload to the bot-consumable shape that
`user_data/fingerprints.json` carries. The bot doesn't need the raw event
streams or canvas data URLs — just the values its shims will read.
"""
from __future__ import annotations

from typing import Any


def _percentiles(values: list[float], pcts: tuple[float, ...] = (25, 50, 75)) -> dict[str, float]:
    if not values:
        return {f"p{int(p)}": 0 for p in pcts}
    vals = sorted(values)
    out: dict[str, float] = {}
    for p in pcts:
        if len(vals) == 1:
            out[f"p{int(p)}"] = vals[0]
            continue
        idx = (len(vals) - 1) * (p / 100)
        lo = int(idx); hi = min(lo + 1, len(vals) - 1)
        frac = idx - lo
        out[f"p{int(p)}"] = round(vals[lo] * (1 - frac) + vals[hi] * frac, 2)
    return out


def _build_accept_language(languages: list[str]) -> str:
    if not languages:
        return "en-US"
    if len(languages) == 1:
        return languages[0]
    parts = [languages[0]]
    for i, lang in enumerate(languages[1:], 1):
        q = round(max(0.1, 1.0 - i * 0.1), 1)
        parts.append(f"{lang};q={q}")
    return ",".join(parts)


def _behavioral_baseline(behavioral: dict[str, Any]) -> dict[str, Any]:
    keys = behavioral.get("keystrokes") or []
    pointers = behavioral.get("pointer_events") or []

    # Also pull pointer samples out of press_and_hold presses when the
    # giveaway flow is used (which doesn't set top-level pointer_events).
    if not pointers:
        for press in (behavioral.get("press_and_hold") or {}).get("presses") or []:
            for s in press.get("samples") or []:
                pointers.append({"t": s.get("t", 0), "x": s.get("x", 0), "y": s.get("y", 0)})

    dwells = [k["upAt"] - k["downAt"] for k in keys
              if isinstance(k.get("downAt"), (int, float))
              and isinstance(k.get("upAt"), (int, float))]

    flights = []
    for prev, curr in zip(keys, keys[1:]):
        if (isinstance(prev.get("upAt"), (int, float))
                and isinstance(curr.get("downAt"), (int, float))):
            flights.append(curr["downAt"] - prev["upAt"])

    vels = []
    for prev, curr in zip(pointers, pointers[1:]):
        dt = (curr.get("t", 0) - prev.get("t", 0))
        if dt > 0:
            dx = (curr.get("x", 0) - prev.get("x", 0))
            dy = (curr.get("y", 0) - prev.get("y", 0))
            vels.append(((dx * dx + dy * dy) ** 0.5) / dt)

    return {
        "keystroke_dwell_ms": _percentiles(dwells, (25, 50, 75)),
        "keystroke_flight_ms": _percentiles(flights, (25, 50, 75)),
        "pointer_velocity_px_per_ms": _percentiles(vels, (50, 90)),
    }


def _slider_baseline(behavioral: dict[str, Any]) -> dict[str, Any] | None:
    """Project DataDome-compatible slider behavioral stats.

    DataDome slider POST fields (stable keys):
      m_m_c      = total mousemove count during drag
      m_s_c      = smooth-move count (no sharp direction reversal)
      m_c_c      = click count (1 for a single drag gesture)
      es_mumdn   = mean inter-event interval (ms)
      es_sigmdn  = std-dev inter-event interval (ms)
      es_distmdn = median per-step Euclidean distance (px)
      es_angsmdn = start direction angle (degrees, atan2)
      es_angemdn = end direction angle (degrees, atan2)
    """
    sl = (behavioral.get("slider") or {})
    if not sl:
        return None
    st = sl.get("stats") or {}
    if not st:
        return None
    return {
        "m_m_c":      st.get("m_m_c", 0),
        "m_s_c":      st.get("m_s_c", 0),
        "m_c_c":      st.get("m_c_c", 1),
        "es_mumdn":   st.get("es_mumdn", 0),
        "es_sigmdn":  st.get("es_sigmdn", 0),
        "es_distmdn": st.get("es_distmdn", 0),
        "es_angsmdn": st.get("es_angsmdn", 0),
        "es_angemdn": st.get("es_angemdn", 0),
        "total_dx_px":  st.get("total_dx_px", 0),
        "total_dy_px":  st.get("total_dy_px", 0),
        "duration_ms":  st.get("duration_ms", 0),
        "sample_count": sl.get("sample_count", 0),
    }


def _project_tls(tls: dict[str, Any]) -> dict[str, Any]:
    """Trim the TrackMe echo to the fields a wreq TlsOptions/Http2Options profile needs."""
    if not tls or tls.get("error"):
        return {"error": tls.get("error")} if tls else {}
    return {
        "ja3": tls.get("ja3"), "ja3_hash": tls.get("ja3_hash"),
        "ja4": tls.get("ja4"), "ja4_r": tls.get("ja4_r"),
        "peetprint": tls.get("peetprint"), "peetprint_hash": tls.get("peetprint_hash"),
        "akamai_fp": tls.get("akamai_fp"), "akamai_fp_hash": tls.get("akamai_fp_hash"),
        "http_version": tls.get("http_version"), "tls_version": tls.get("tls_version"),
        "ciphers": tls.get("ciphers"), "extensions": tls.get("extensions"),
    }


def project_to_bot_shape(capture_id: int, payload: dict[str, Any]) -> dict[str, Any]:
    nav = payload.get("navigator", {})
    uad = payload.get("userAgentData", {})
    sc = payload.get("screen", {})
    win = payload.get("window", {})
    wgl = payload.get("webgl", {})
    behavioral = payload.get("behavioral") or {}

    out: dict[str, Any] = {
        "id": f"fp_{capture_id}",
        "label": (payload.get("meta") or {}).get("label"),
        "ua": nav.get("userAgent", ""),
        "accept_language": _build_accept_language(nav.get("languages") or []),
        "uad": {
            "model": uad.get("model"),
            "platform": uad.get("platform"),
            "platformVersion": uad.get("platformVersion"),
            "architecture": uad.get("architecture"),
            "bitness": uad.get("bitness"),
            "uaFullVersion": uad.get("uaFullVersion"),
            "brands": uad.get("brands", []),
            "fullVersionList": uad.get("fullVersionList", []),
        },
        "navigator": {
            "platform": nav.get("platform"),
            "hardwareConcurrency": nav.get("hardwareConcurrency"),
            "deviceMemory": nav.get("deviceMemory"),
            "maxTouchPoints": nav.get("maxTouchPoints"),
            "languages": nav.get("languages", []),
            "doNotTrack": nav.get("doNotTrack"),
            "pluginCount": len(nav.get("plugins") or []),
            "pdfViewerEnabled": nav.get("pdfViewerEnabled", False),
        },
        "viewport": {
            "width": sc.get("width", 0),
            "height": sc.get("height", 0),
            "dpr": win.get("devicePixelRatio", 1),
        },
        # P1: screen dimensions DataDome captures (rs_w, rs_h, rs_cd, rs_pd)
        "screen_extra": {
            "colorDepth": sc.get("colorDepth"),
            "pixelDepth": sc.get("pixelDepth"),
            "orientationType": (sc.get("orientation") or {}).get("type"),
            "availWidth": sc.get("availWidth"),
            "availHeight": sc.get("availHeight"),
        },
        "webgl": {
            "vendor": wgl.get("vendor"),
            "renderer": wgl.get("renderer"),
            "unmaskedVendor": wgl.get("unmaskedVendor"),
            "unmaskedRenderer": wgl.get("unmaskedRenderer"),
            # Full getParameter map + version/extensions — replayed verbatim by the
            # interstitial vm shim (which calls gl.getParameter itself; returning 0 for
            # anything a real GPU exposes is a bot tell). webgl2 too.
            "version": wgl.get("version"),
            "shadingLanguageVersion": wgl.get("shadingLanguageVersion"),
            "extensions": wgl.get("extensions", []),
            "params": wgl.get("params", {}),
            "paramsNum": wgl.get("paramsNum", {}),
            "contextAttributes": wgl.get("contextAttributes"),
            "webgl2": {
                "version": (payload.get("webgl2") or {}).get("version"),
                "shadingLanguageVersion": (payload.get("webgl2") or {}).get("shadingLanguageVersion"),
                "extensions": (payload.get("webgl2") or {}).get("extensions", []),
                "params": (payload.get("webgl2") or {}).get("params", {}),
                "paramsNum": (payload.get("webgl2") or {}).get("paramsNum", {}),
            },
        },
        # P0: canvas + audio hashes — key DD fingerprint signals (tags flow).
        # For the interstitial vm we also need the RAW outputs (see canvas/audio below).
        "canvas_hash": (payload.get("canvas") or {}).get("hash"),
        "audio_hash": (payload.get("audio") or {}).get("hash"),
        # Raw render/measurement outputs the interstitial vm replays verbatim so the
        # in-browser recomputation matches this device (hashes alone aren't injectable).
        "canvas": {
            "dataUrl": (payload.get("canvas") or {}).get("dataUrl"),
            "geometry_dataUrl": (payload.get("canvas") or {}).get("geometry_dataUrl"),
        },
        "audio_sample": (payload.get("audio") or {}).get("sample"),
        "font_metrics": (payload.get("fonts") or {}).get("metrics", {}),
        # DataDome's OWN canvas probes rendered on this device (static + 9 LCG seeds),
        # PNG-encoded getImageData. The interstitial vm shim replays these verbatim so
        # DataDome's in-browser canvas hash over this device's rasterization matches.
        "dd_canvas": payload.get("dd_canvas") or {},
        # DataDome's exact plv3 font-width probe (string "mmmmmmmmmwwwwwww" @50px, 47 fonts)
        # measured on this device — the shim returns these offsetWidths so plv3 matches.
        "dd_fonts": payload.get("dd_fonts") or {},
        # Real device TLS/HTTP2 fingerprint (via tls.peet.ws) — a wreq custom TLS
        # profile is built from this to reproduce the phone's exact ClientHello.
        "tls": _project_tls(payload.get("tls") or {}),
        # P2: NetInfo (connection type, downlink, rtt)
        "connection": payload.get("connection") or {},
        "fonts_present": (payload.get("fonts") or {}).get("present", []),
        "timezone": (payload.get("timezone") or {}).get("iana"),
        "permissions": payload.get("permissions") or {},
        # Mobile GPU profile — WebGPU adapter info (o7AxtL in DD plv2)
        "webgpu": {
            "vendor": (payload.get("webgpu") or {}).get("vendor"),
            "architecture": (payload.get("webgpu") or {}).get("architecture"),
            "device": (payload.get("webgpu") or {}).get("device"),
            "description": (payload.get("webgpu") or {}).get("description"),
        },
        # GPU precision format results — GFZEGB/H1yIBp/dZDUJL in DD plv2
        "shader_precisions": payload.get("shader_precisions") or {},
        # Pointer/hover media queries — differentiates touch vs desktop
        "media_queries": payload.get("media_queries") or {},
        # System font enumeration (queryLocalFonts or canvas fallback)
        "system_fonts": payload.get("system_fonts") or {},
        # Keyboard layout map
        "keyboard": payload.get("keyboard") or {},
        # Speech synthesis voices
        "speech": payload.get("speech") or {},
        # Battery
        "battery": payload.get("battery") or {},
        # Device motion/orientation sensors
        "sensors": payload.get("sensors") or {},
        # Performance memory / timing
        "performance": payload.get("performance") or {},
        "behavioral_baseline": _behavioral_baseline(behavioral),
    }

    slider = _slider_baseline(behavioral)
    if slider is not None:
        out["slider_behavior"] = slider

    return out
