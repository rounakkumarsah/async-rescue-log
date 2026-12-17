from __future__ import annotations

import json
import os
from collections.abc import Callable, Sequence
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from starlette.concurrency import run_in_threadpool

from store import IdempotencyStore
from verifier import WebhookVerificationError, verify_stripe_signature


async def _read_raw_body_limited(request: Request, max_bytes: int) -> bytes:
    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            parsed_length = int(content_length)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Invalid Content-Length header.") from exc
        if parsed_length < 0:
            raise HTTPException(status_code=400, detail="Invalid Content-Length header.")
        if parsed_length > max_bytes:
            raise HTTPException(status_code=413, detail="Payload too large.")

    buf = bytearray()
    async for chunk in request.stream():
        buf.extend(chunk)
        if len(buf) > max_bytes:
            raise HTTPException(status_code=413, detail="Payload too large.")
    return bytes(buf)


def create_app(
    *,
    signing_secrets: Sequence[str] | None = None,
    db_path: str | Path | None = None,
    store: IdempotencyStore | None = None,
    tolerance_seconds: int = 300,
    stale_lease_seconds: int = 300,
    max_body_bytes: int = 1_048_576,
    now_fn: Callable[[], int] | None = None,
    event_handler: Callable[[dict[str, object]], None] | None = None,
) -> FastAPI:
    if signing_secrets is None:
        env_val = os.getenv("STRIPE_WEBHOOK_SECRETS", "")
        resolved_secrets = [s.strip() for s in env_val.split(",") if s.strip()]
    else:
        resolved_secrets = [s.strip() for s in signing_secrets if s.strip()]

    if not resolved_secrets:
        raise RuntimeError(
            "STRIPE_WEBHOOK_SECRETS must be configured (comma-separated for key rotation)."
        )

    resolved_db = db_path or os.getenv("WEBHOOK_DB_PATH", "webhook_events.db")
    event_store = store or IdempotencyStore(
        resolved_db,
        stale_lease_seconds=stale_lease_seconds,
    )

    app = FastAPI(title="Stripe Webhook Verification & Replay Protection")

    @app.post("/webhooks/stripe")
    async def stripe_webhook(request: Request) -> dict[str, str]:
        raw_body = await _read_raw_body_limited(request, max_body_bytes)
        sig_header = request.headers.get("stripe-signature", "")
        current_now = now_fn() if now_fn is not None else None

        try:
            verify_stripe_signature(
                raw_body,
                sig_header,
                resolved_secrets,
                tolerance_seconds=tolerance_seconds,
                now=current_now,
            )
        except WebhookVerificationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise HTTPException(status_code=400, detail="Invalid JSON payload.") from exc

        if not isinstance(payload, dict):
            raise HTTPException(status_code=400, detail="Webhook payload must be a JSON object.")

        event_id = payload.get("id")
        event_type = payload.get("type")
        if not isinstance(event_id, str) or not event_id.strip():
            raise HTTPException(status_code=400, detail="Missing valid event 'id'.")
        if not isinstance(event_type, str) or not event_type.strip():
            raise HTTPException(status_code=400, detail="Missing valid event 'type'.")

        outcome, claim_token = await run_in_threadpool(
            event_store.claim_event,
            event_id,
            event_type,
            now=current_now,
        )
        if outcome == "completed":
            return {"status": "duplicate_ignored", "event_id": event_id}
        if outcome == "in_progress":
            raise HTTPException(
                status_code=409,
                detail="Event is currently being processed; retry later.",
            )
        assert claim_token is not None

        if event_handler is not None:
            try:
                await run_in_threadpool(event_handler, payload)
            except Exception as exc:
                await run_in_threadpool(
                    event_store.mark_failed,
                    event_id,
                    claim_token,
                    str(exc),
                    now=current_now,
                )
                raise HTTPException(
                    status_code=500,
                    detail="Downstream event processing failed; safe to retry.",
                ) from exc

        committed = await run_in_threadpool(
            event_store.mark_completed,
            event_id,
            claim_token,
            now=current_now,
        )
        if not committed:
            raise HTTPException(
                status_code=409,
                detail="Processing lease was lost before completion.",
            )
        return {"status": "processed", "event_id": event_id}

    return app