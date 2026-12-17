from __future__ import annotations

import sqlite3
import time
import uuid
from pathlib import Path
from typing import Literal

ClaimOutcome = Literal["claimed", "in_progress", "completed"]


class IdempotencyStore:
    """
    Durable replay-protection and idempotency store backed by SQLite (WAL mode).
    Uses atomic claim / stale-lease reclaim / failed-retry SQL plus a fencing
    claim_token so stale workers cannot overwrite a reclaimed lease.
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
                    claim_token TEXT,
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
    ) -> tuple[ClaimOutcome, str | None]:
        """
        Atomically claim an event for processing.

        Returns ('claimed', token) if this caller owns execution, ('completed', None)
        if already finalized, or ('in_progress', None) if another active lease holds it.
        """
        ts = int(time.time()) if now is None else now
        stale_cutoff = ts - self.stale_lease_seconds
        token = uuid.uuid4().hex

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            row = conn.execute(
                """
                INSERT INTO stripe_webhook_events (
                    event_id, event_type, status, claim_token, error_message, created_at, updated_at
                )
                VALUES (?, ?, 'processing', ?, NULL, ?, ?)
                ON CONFLICT(event_id) DO UPDATE SET
                    status = 'processing',
                    claim_token = excluded.claim_token,
                    error_message = NULL,
                    updated_at = excluded.updated_at
                WHERE stripe_webhook_events.status = 'failed'
                   OR (
                       stripe_webhook_events.status = 'processing'
                       AND stripe_webhook_events.updated_at <= ?
                   )
                RETURNING claim_token;
                """,
                (event_id, event_type, token, ts, ts, stale_cutoff),
            ).fetchone()
            if row is not None:
                conn.execute("COMMIT;")
                return "claimed", str(row["claim_token"])

            existing = conn.execute(
                "SELECT status FROM stripe_webhook_events WHERE event_id = ?;",
                (event_id,),
            ).fetchone()
            conn.execute("COMMIT;")
            if existing is not None and existing["status"] == "completed":
                return "completed", None
            return "in_progress", None
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK;")
            raise
        finally:
            conn.close()

    def mark_completed(
        self,
        event_id: str,
        claim_token: str,
        *,
        now: int | None = None,
    ) -> bool:
        ts = int(time.time()) if now is None else now
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            cursor = conn.execute(
                """
                UPDATE stripe_webhook_events
                SET status = 'completed',
                    claim_token = NULL,
                    error_message = NULL,
                    updated_at = ?
                WHERE event_id = ?
                  AND status = 'processing'
                  AND claim_token = ?;
                """,
                (ts, event_id, claim_token),
            )
            conn.execute("COMMIT;")
            return cursor.rowcount == 1
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK;")
            raise
        finally:
            conn.close()

    def mark_failed(
        self,
        event_id: str,
        claim_token: str,
        error_message: str,
        *,
        now: int | None = None,
    ) -> bool:
        ts = int(time.time()) if now is None else now
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            cursor = conn.execute(
                """
                UPDATE stripe_webhook_events
                SET status = 'failed',
                    claim_token = NULL,
                    error_message = ?,
                    updated_at = ?
                WHERE event_id = ?
                  AND status = 'processing'
                  AND claim_token = ?;
                """,
                (error_message[:1000], ts, event_id, claim_token),
            )
            conn.execute("COMMIT;")
            return cursor.rowcount == 1
        except Exception:
            if conn.in_transaction:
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