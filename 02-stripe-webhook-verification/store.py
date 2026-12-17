from __future__ import annotations

import sqlite3
import time
from pathlib import Path


class IdempotencyStore:
    """
    Durable replay-protection and idempotency store backed by SQLite (WAL mode).
    Uses the same atomic claim / stale-lease reclaim / failed-retry SQL pattern
    as Postgres so migrating to Postgres only swaps the driver.
    """

    def __init__(
        self,
        db_path: str | Path = "webhook_events.db",
        *,
        stale_lease_seconds: int = 300,
    ) -> None:
        if stale_lease_seconds <= 0:
            raise ValueError("stale_lease_seconds must be a positive integer.")
        self.db_path = str(db_path)
        self.stale_lease_seconds = stale_lease_seconds
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=5.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 5000;")
        return conn

    def _init_db(self) -> None:
        conn = self._connect()
        try:
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS stripe_webhook_events (
                    event_id TEXT PRIMARY KEY,
                    event_type TEXT NOT NULL,
                    status TEXT NOT NULL CHECK (status IN ('processing', 'completed', 'failed')),
                    error_message TEXT,
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL
                );
                """
            )
        finally:
            conn.close()

    def claim_event(
        self,
        event_id: str,
        event_type: str,
        *,
        now: int | None = None,
    ) -> bool:
        """
        Atomically claim an event for processing.

        Returns True if this caller owns execution (fresh event, previously failed,
        or stale processing lease). Returns False if completed or actively processing.
        """
        ts = int(time.time()) if now is None else now
        stale_cutoff = ts - self.stale_lease_seconds

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            row = conn.execute(
                """
                INSERT INTO stripe_webhook_events (
                    event_id, event_type, status, error_message, created_at, updated_at
                )
                VALUES (?, ?, 'processing', NULL, ?, ?)
                ON CONFLICT(event_id) DO UPDATE SET
                    status = 'processing',
                    error_message = NULL,
                    updated_at = excluded.updated_at
                WHERE stripe_webhook_events.status = 'failed'
                   OR (
                       stripe_webhook_events.status = 'processing'
                       AND stripe_webhook_events.updated_at <= ?
                   )
                RETURNING event_id;
                """,
                (event_id, event_type, ts, ts, stale_cutoff),
            ).fetchone()
            conn.execute("COMMIT;")
            return row is not None
        except Exception:
            conn.execute("ROLLBACK;")
            raise
        finally:
            conn.close()

    def mark_completed(self, event_id: str, *, now: int | None = None) -> None:
        ts = int(time.time()) if now is None else now
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute(
                """
                UPDATE stripe_webhook_events
                SET status = 'completed',
                    error_message = NULL,
                    updated_at = ?
                WHERE event_id = ?;
                """,
                (ts, event_id),
            )
            conn.execute("COMMIT;")
        except Exception:
            conn.execute("ROLLBACK;")
            raise
        finally:
            conn.close()

    def mark_failed(
        self,
        event_id: str,
        error_message: str,
        *,
        now: int | None = None,
    ) -> None:
        ts = int(time.time()) if now is None else now
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute(
                """
                UPDATE stripe_webhook_events
                SET status = 'failed',
                    error_message = ?,
                    updated_at = ?
                WHERE event_id = ?;
                """,
                (error_message[:1000], ts, event_id),
            )
            conn.execute("COMMIT;")
        except Exception:
            conn.execute("ROLLBACK;")
            raise
        finally:
            conn.close()

    def get_event(self, event_id: str) -> dict[str, object] | None:
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT * FROM stripe_webhook_events WHERE event_id = ?;",
                (event_id,),
            ).fetchone()
            return dict(row) if row is not None else None
        finally:
            conn.close()