"""Pydantic models for the fingerprint capture payload.

Permissive on input — the capture page may evolve faster than the server.
Extra fields are kept (`model_config = ConfigDict(extra="allow")`) so we
don't reject new fields a newer client sends.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


_BASE = ConfigDict(extra="allow")


class Meta(BaseModel):
    model_config = _BASE
    client_ts: int | None = None
    label: str | None = None
    notes: str | None = None
    collector_version: str | None = None
    entry_name: str | None = None
    entry_phone: str | None = None
    entry_email: str | None = None


class Navigator(BaseModel):
    model_config = _BASE
    userAgent: str
    platform: str | None = None
    languages: list[str] = Field(default_factory=list)
    hardwareConcurrency: int | None = None
    deviceMemory: int | float | None = None
    maxTouchPoints: int | None = None
    doNotTrack: str | None = None


class UserAgentData(BaseModel):
    model_config = _BASE
    mobile: bool | None = None
    model: str | None = None
    platform: str | None = None
    brands: list[dict[str, Any]] = Field(default_factory=list)


class CapturePayload(BaseModel):
    model_config = _BASE
    meta: Meta = Field(default_factory=Meta)
    navigator: Navigator
    userAgentData: UserAgentData = Field(default_factory=UserAgentData)
    # Everything else is held as raw dicts. They're not load-bearing for
    # routing / denormalization; the projection step (Task 12) reads them.
    screen: dict[str, Any] = Field(default_factory=dict)
    window: dict[str, Any] = Field(default_factory=dict)
    webgl: dict[str, Any] = Field(default_factory=dict)
    webgl2: dict[str, Any] = Field(default_factory=dict)
    canvas: dict[str, Any] = Field(default_factory=dict)
    audio: dict[str, Any] = Field(default_factory=dict)
    fonts: dict[str, Any] = Field(default_factory=dict)
    timezone: dict[str, Any] = Field(default_factory=dict)
    behavioral: dict[str, Any] = Field(default_factory=dict)
    # Mobile GPU profile signals (Task 14 — DD interstitial cross-check)
    webgpu: dict[str, Any] = Field(default_factory=dict)
    shader_precisions: dict[str, Any] = Field(default_factory=dict)
    media_queries: dict[str, Any] = Field(default_factory=dict)
    system_fonts: dict[str, Any] = Field(default_factory=dict)
    keyboard: dict[str, Any] = Field(default_factory=dict)
    speech: dict[str, Any] = Field(default_factory=dict)
    tls: dict[str, Any] = Field(default_factory=dict)
    dd_canvas: dict[str, Any] = Field(default_factory=dict)
    dd_fonts: dict[str, Any] = Field(default_factory=dict)
    sensors: dict[str, Any] = Field(default_factory=dict)
    performance: dict[str, Any] = Field(default_factory=dict)


# Edge UAs contain BOTH "Chrome/N" and "Edg/N" and Chrome typically appears
# earlier in the string, so a single greedy regex always picks Chrome. Check
# Edge first via a separate pattern, then fall through to the rest.
_UA_EDGE_RE = re.compile(r"Edg/(\d+)")
_UA_BRAND_RE = re.compile(r"(Chrome|Firefox|Safari)/(\d+)")


def _parse_ua_brand_major(ua: str) -> tuple[str | None, int | None]:
    ua = ua or ""
    if m := _UA_EDGE_RE.search(ua):
        try:
            return "Edge", int(m.group(1))
        except ValueError:
            return "Edge", None
    if m := _UA_BRAND_RE.search(ua):
        try:
            return m.group(1), int(m.group(2))
        except ValueError:
            return m.group(1), None
    return None, None


def extract_denormalized(p: CapturePayload) -> dict[str, Any]:
    """Pull the columns the server stores alongside the JSON blob — used by
    /admin filtering and the SQL indexes. Best-effort; missing fields are
    None.
    """
    brand, major = _parse_ua_brand_major(p.navigator.userAgent)
    return {
        "ua_string": p.navigator.userAgent,
        "ua_brand": brand,
        "ua_major": major,
        "platform": p.navigator.platform,
        "model": p.userAgentData.model,
        "is_mobile": 1 if p.userAgentData.mobile else 0,
    }


def payload_sha(p: CapturePayload) -> str:
    """Stable canonical hash for dedup. Excludes server-set IP and timestamp
    so identical fingerprints from the same device (re-submit) collide.
    """
    canonical = json.dumps(
        p.model_dump(mode="json"),
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
