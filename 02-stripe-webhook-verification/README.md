# Rescue #02: Stripe Raw-Body Signature Verification & Durable Replay Protection

## Failure Modes Solved
1. **Broken HMAC Verification:** Parsing JSON via `request.json()` or Pydantic before verifying re-serializes whitespace/key order and rejects valid Stripe signatures. Verification runs strictly on raw `bytes` (bounded to `1 MiB` via streaming read) before JSON decoding.
2. **In-Memory Deduplication Loss:** In-memory `set()` stores wipe on restarts and break across workers. Events are persisted in SQLite (WAL mode) with atomic `INSERT ... ON CONFLICT ... DO UPDATE ... RETURNING` claim semantics matching Case Study #1's Postgres gate.
3. **Replay, Clock Drift & Header Ambiguity:** Enforces symmetric timestamp window (`abs(now - t) <= 300s`), rejects duplicate `t=` keys, compares signatures via `hmac.compare_digest`, and accepts comma-separated secrets for zero-downtime key rotation.

## Known Production Caveats
- **At-least-once crash window:** If `event_handler` completes an external side effect and the worker crashes before `mark_completed()`, stale-lease reclamation (`300s`) can re-run the event on retry. Pair this gate with idempotency keys on downstream API calls.
- **Single-node storage:** SQLite (WAL mode) is used here for zero-dependency reproducible tests. Multi-instance or serverless deployments require swapping `store.py` to Postgres/Supabase using the same `ON CONFLICT ... DO UPDATE ... RETURNING` query.
- **Test client warning:** Test runs currently show a `StarletteDeprecationWarning` regarding `httpx` with `starlette.testclient` (suggesting `httpx2`); dependencies are pinned to the exact verified versions below.

## Files
- [verifier.py](./verifier.py) — Raw-body HMAC-SHA256 verification, timestamp tolerance, duplicate `t=` guard, multi-secret rotation
- [store.py](./store.py) — Durable SQLite WAL idempotency store (`processing` / `completed` / `failed` + stale-lease reclaim)
- [main.py](./main.py) — FastAPI app factory with streaming `1 MiB` payload cap and verify-before-parse flow
- [test_webhook.py](./test_webhook.py) — 9 reproducible `pytest` cases (valid, tampered, expired/future timestamp, duplicate, key rotation, failure recovery, stale lease, `413`, duplicate `t=`)
- [requirements.txt](./requirements.txt) — Exact tested Python dependencies

## Run Tests (Reproducible)
```bat
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pytest -v
```

Verified on Windows 11, Python 3.12.10: `9 passed, 1 warning in 2.41s`.

## Run Server Locally
Because `main.py` exposes a factory (`create_app`), pass `--factory` to `uvicorn`:
```bat
set STRIPE_WEBHOOK_SECRETS=whsec_your_secret_here
.\.venv\Scripts\python.exe -m uvicorn main:create_app --factory --port 8000
```