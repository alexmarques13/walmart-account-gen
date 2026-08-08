"""
Persistent queue session store — SQLite-backed.
Tracks active queue positions so they can be resumed on restart or cancelled.
"""
import sqlite3
import time
from pathlib import Path

from utils.root import get_project_root

_DB_PATH = Path(get_project_root()) / "user_data" / "queue_state.db"

_DDL = """
CREATE TABLE IF NOT EXISTS queue_sessions (
    email           TEXT NOT NULL,
    event_id        TEXT NOT NULL,
    waiting_room_id TEXT NOT NULL,
    queue_id        TEXT NOT NULL,
    seid            TEXT NOT NULL,
    sets            INTEGER NOT NULL,
    qet             TEXT NOT NULL,
    cid_param       TEXT NOT NULL,
    site_domain     TEXT NOT NULL,
    source_url      TEXT NOT NULL,
    target_url      TEXT NOT NULL,
    layout_name     TEXT NOT NULL,
    enqueued_at     INTEGER NOT NULL,
    status          TEXT NOT NULL DEFAULT 'active',
    PRIMARY KEY (email, event_id)
)
"""


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(_DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def _init_db():
    with _connect() as conn:
        conn.execute(_DDL)


def save_queue_session(
    *,
    email: str,
    event_id: str,
    waiting_room_id: str,
    queue_id: str,
    seid: str,
    sets: int,
    qet: str,
    cid_param: str,
    site_domain: str,
    source_url: str,
    target_url: str,
    layout_name: str,
) -> None:
    _init_db()
    with _connect() as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO queue_sessions
                (email, event_id, waiting_room_id, queue_id, seid, sets, qet,
                 cid_param, site_domain, source_url, target_url, layout_name,
                 enqueued_at, status)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active')
            """,
            (
                email, event_id, waiting_room_id, queue_id, seid, sets, qet,
                cid_param, site_domain, source_url, target_url, layout_name,
                int(time.time()),
            ),
        )


def get_active_session(email: str, event_id: str) -> dict | None:
    _init_db()
    with _connect() as conn:
        row = conn.execute(
            "SELECT * FROM queue_sessions WHERE email = ? AND event_id = ? AND status = 'active'",
            (email, event_id),
        ).fetchone()
        return dict(row) if row else None


def mark_session_status(email: str, event_id: str, status: str) -> None:
    _init_db()
    with _connect() as conn:
        conn.execute(
            "UPDATE queue_sessions SET status = ? WHERE email = ? AND event_id = ?",
            (status, email, event_id),
        )
