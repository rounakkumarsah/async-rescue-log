# Rescue #02: Stripe Raw-Body Signature Verification & Durable Replay Protection

## Failure Modes Solved
1. **Broken HMAC Verification:** Parsing JSON via `request.json()` or Pydantic before verifying re-serializes whitespace/key order and rejects valid Stripe signatures. Verification runs strictly on raw `bytes` (bounded to `1 MiB` via streaming read, with negative `Content-Length` rejected) before JSON decoding.
2. **In-Memory Deduplication & Race Conditions:** In-memory `set()` stores wipe on restarts and break across workers. Events are persisted in SQLite (WAL mode) with atomic `INSERT ... ON CONFLICT ... DO UPDATE ... RETURNING` claim semantics and a `claim_token` fencing column so expired workers cannot overwrite reclaimed leases.
3. **In-Flight False ACKs & Event-Loop Blocking:** Active `processing` events return `409 Conflict` instead of a misleading `200 OK`; `200 duplicate_ignored` is returned only after `completed` is committed. Sync SQLite and handler calls run via `run_in_threadpool` to avoid stalling the asyncio loop, and rollbacks are guarded with `conn.in_transaction`.
4. **Replay, Clock Drift & Header Abuse:** Enforces symmetric timestamp window (`abs(now - t) <= 300s`), rejects duplicate `t=` keys, accepts only unsigned ASCII digits for timestamps, caps header size (`8192` bytes) and `v1=` count (`10`), compares signatures via `hmac.compare_digest`, and supports comma-separated secrets for zero-downtime key rotation.

## Known Production Caveats
- **At-least-once crash window:** If `event_handler` completes an external side effect and the worker crashes before `mark_completed()`, stale-lease reclamation (`300s`) can re-run the event on retry. Pair this gate with idempotency keys on downstream API calls.
- **Single-node storage & no TTL pruning:** SQLite (WAL mode) handles single-host threads in these reproducible tests. Multi-instance or serverless deployments require swapping `store.py` to Postgres/Supabase using the same `ON CONFLICT ... DO UPDATE ... RETURNING` + `claim_token` fencing query, plus periodic retention cleanup.
- **Test client warning:** Test runs currently show a `StarletteDeprecationWarning` regarding `httpx` with `starlette.testclient` (suggesting `httpx2`); dependencies are pinned to the exact verified versions below.

## Files
- [verifier.py](./verifier.py) — Raw-body HMAC-SHA256 verification, timestamp tolerance, header DoS/ASCII `t=` guards, multi-secret rotation
- [store.py](./store.py) — Durable SQLite WAL idempotency store (`processing` / `completed` / `failed`, `claim_token` fencing, stale-lease reclaim)
- [main.py](./main.py) — FastAPI app factory with streaming `1 MiB` payload cap, `run_in_threadpool` isolation, and `409` in-flight response
- [test_webhook.py](./test_webhook.py) — 13 reproducible `pytest` cases (valid, tampered, expired/future timestamp, duplicate, key rotation, failure recovery, stale lease, `413`, duplicate `t=`, `409` in-flight, stale-worker fencing overwrite, 5-thread concurrent race, header DoS/non-ASCII `t=`)
- [requirements.txt](./requirements.txt) — Exact tested Python dependencies

## Run Tests (Reproducible)
Windows (PowerShell/CMD):
```bat
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pytest -v
```

Linux/macOS:
```bash
python3 -m venv .venv
./.venv/bin/python -m pip install -r requirements.txt
./.venv/bin/python -m pytest -v
```

Verified on Windows 11, Python 3.12.10: `13 passed, 1 warning in 0.89s`.

## Run Server Locally
Because `main.py` exposes a factory (`create_app`), pass `--factory` to `uvicorn`:

Windows (CMD):
```bat
set STRIPE_WEBHOOK_SECRETS=whsec_your_secret_here
.\.venv\Scripts\python.exe -m uvicorn main:create_app --factory --port 8000
```

Windows (PowerShell):
```powershell
$env:STRIPE_WEBHOOK_SECRETS = "whsec_your_secret_here"
.\.venv\Scripts\python.exe -m uvicorn main:create_app --factory --port 8000
```

Linux/macOS:
```bash
STRIPE_WEBHOOK_SECRETS=whsec_your_secret_here ./.venv/bin/python -m uvicorn main:create_app --factory --port 8000
```
