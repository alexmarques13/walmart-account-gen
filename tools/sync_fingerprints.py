"""Sync harvested fingerprints from the collector → user_data/fingerprints.json.

Usage (CLI):
    python tools/sync_fingerprints.py
    python tools/sync_fingerprints.py --label my-pixel-7
    python tools/sync_fingerprints.py --since 2026-05-20

Usage (programmatic — called by app.py's hourly loop):
    from tools.sync_fingerprints import sync
    summary = sync()   # raises on hard failure, returns dict on success

Reads COLLECTOR_URL from user_data/config.txt (e.g. https://fp.godlycode.store).
Falls back to DEFAULT_COLLECTOR_URL if not set. Writes user_data/fingerprints.json
atomically; bot reads at startup.
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import sys
from collections import Counter
from pathlib import Path

import httpx

from utils.root import get_bundle_root, get_project_root

DEFAULT_COLLECTOR_URL = "https://fp.godlycode.store"


def _ensure_projection_importable() -> None:
    """Make `app.projection` importable.

    In dev, it lives at <repo>/tools/fingerprint_collector/app/projection.py
    and the parent dir needs to be on sys.path.

    In a PyInstaller onefile .exe, the same tree is bundled to
    sys._MEIPASS/tools/fingerprint_collector/ (see walmart.spec datas).
    """
    candidates = [
        Path(get_bundle_root()) / "tools" / "fingerprint_collector",
        Path(__file__).resolve().parent / "fingerprint_collector",
    ]
    for p in candidates:
        if p.exists() and str(p) not in sys.path:
            sys.path.insert(0, str(p))


def _read_collector_url() -> str:
    cfg = Path(get_project_root()) / "user_data" / "config.txt"
    if cfg.exists():
        for line in cfg.read_text(encoding="utf-8").splitlines():
            if line.startswith("COLLECTOR_URL="):
                v = line.split("=", 1)[1].strip()
                if v:
                    return v
    return os.environ.get("COLLECTOR_URL", "").strip() or DEFAULT_COLLECTOR_URL


def _fetch(url: str, params: dict[str, str]) -> list[dict]:
    with httpx.Client(timeout=30) as c:
        r = c.get(f"{url.rstrip('/')}/export", params=params)
        r.raise_for_status()
        return r.json()


def _atomic_write(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
    os.replace(tmp, path)


def sync(label: str | None = None, since: str | None = None) -> dict:
    """Pull captures, project, write fingerprints.json atomically.

    Returns a summary dict on success: {total, new, unchanged, chrome_major,
    out_path, collector_url}. Raises on collector errors or zero-row responses
    (caller should catch and log)."""
    _ensure_projection_importable()
    from app.projection import project_to_bot_shape  # noqa: E402

    url = _read_collector_url()
    params: dict[str, str] = {}
    if label:
        params["label"] = label
    if since:
        params["since"] = since

    rows = _fetch(url, params)
    if not rows:
        raise RuntimeError(f"no captures returned from {url} (params={params})")

    # Curation gate 1: only labeled captures make it into the bot pool.
    labeled = [r for r in rows if r.get("label")]

    # Curation gate 2: drop Firefox/Gecko captures. wreq impersonates Chromium
    # TLS, so pairing a Firefox brand list with a Chromium TLS handshake creates
    # a trivial INKIRU mismatch. Collector keeps them; bot pool excludes them.
    def _is_chromium(row: dict) -> bool:
        ua = (row.get("ua_string")
              or row.get("payload", {}).get("navigator", {}).get("userAgent")
              or "")
        return "Firefox/" not in ua

    chromium = [r for r in labeled if _is_chromium(r)]
    fingerprints = [project_to_bot_shape(r["id"], r["payload"]) for r in chromium]

    out_path = Path(get_project_root()) / "user_data" / "fingerprints.json"
    existing_ids: set[str] = set()
    if out_path.exists():
        try:
            existing_ids = {fp["id"] for fp in json.loads(out_path.read_text())["fingerprints"]}
        except Exception:
            pass

    payload = {
        "version": 1,
        "synced_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "fingerprints": fingerprints,
    }
    _atomic_write(out_path, payload)

    new_count = sum(1 for fp in fingerprints if fp["id"] not in existing_ids)
    chrome_major = Counter(
        (fp["ua"].split("Chrome/")[1].split(".")[0] if "Chrome/" in fp["ua"] else "?")
        for fp in fingerprints
    )
    return {
        "total": len(fingerprints),
        "new": new_count,
        "unchanged": len(fingerprints) - new_count,
        "dropped_unlabeled": len(rows) - len(labeled),
        "dropped_gecko": len(labeled) - len(chromium),
        "chrome_major": dict(chrome_major),
        "out_path": str(out_path),
        "collector_url": url,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--label")
    ap.add_argument("--since")
    args = ap.parse_args()

    try:
        s = sync(label=args.label, since=args.since)
    except Exception as e:
        print(f"sync: {e}", file=sys.stderr)
        return 1

    if s["dropped_unlabeled"]:
        print(f"sync: skipping {s['dropped_unlabeled']} unlabeled captures (curation gate: label)")
    if s["dropped_gecko"]:
        print(f"sync: dropping {s['dropped_gecko']} Firefox/Gecko captures (curation gate: TLS engine)")
    print(
        f"sync: {s['total']} fingerprints "
        f"({s['new']} new, {s['unchanged']} unchanged); "
        f"chrome_major: {s['chrome_major']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
