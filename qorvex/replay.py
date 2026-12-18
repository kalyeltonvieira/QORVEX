"""Durable replay protection using SQLite uniqueness and atomic transactions."""
from __future__ import annotations

import sqlite3
import time
from contextlib import closing
from pathlib import Path


class ReplayStore:
    """Stores accepted sender/message IDs until their signed expiry time."""

    def __init__(self, database: str | Path):
        self.database = Path(database)
        self.database.parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS accepted_messages (
                    sender_id TEXT NOT NULL,
                    message_id TEXT NOT NULL,
                    expires_at INTEGER NOT NULL,
                    received_at INTEGER NOT NULL,
                    PRIMARY KEY(sender_id, message_id)
                )
            """)

    def _connect(self):
        db = sqlite3.connect(self.database, timeout=30, isolation_level=None)
        db.execute("PRAGMA synchronous=FULL")
        return db

    def consume(self, sender_id: str, message_id: str, expires_at: int, now: int | None = None) -> bool:
        """Atomically mark a message ID as consumed. False means it was already received."""
        current = int(time.time()) if now is None else now
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                db.execute("DELETE FROM accepted_messages WHERE expires_at < ?", (current,))
                db.execute(
                    "INSERT INTO accepted_messages(sender_id, message_id, expires_at, received_at) VALUES (?, ?, ?, ?)",
                    (sender_id, message_id, expires_at, current),
                )
                db.execute("COMMIT")
                return True
            except sqlite3.IntegrityError:
                db.execute("ROLLBACK")
                return False
            except Exception:
                db.execute("ROLLBACK")
                raise
