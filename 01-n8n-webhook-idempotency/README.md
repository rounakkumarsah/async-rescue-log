# Rescue #01: Preventing Duplicate Side Effects on n8n Webhook Retries

## The Failure Mode
A webhook triggers an n8n workflow that sends an email/invoice (Step 3) and updates a CRM (Step 4). Step 4 times out. The upstream sender (e.g., Stripe) never receives a `200 OK` in time and retries the webhook. Step 3 executes again—sending duplicate emails or double-charging—while n8n logs both runs as `success`.

## Root Cause
1. Holding the webhook HTTP connection open until all downstream side effects finish.
2. No atomic deduplication gate before executing non-idempotent actions.

## The Fix

1. **Atomic Postgres Claim Gate (Write-Before-ACK):** Execute `INSERT ... ON CONFLICT (event_id) DO UPDATE` *before* returning `200 OK`. Fresh events are claimed atomically; `completed` or active `processing` duplicates return 0 rows and exit cleanly; `failed` events or stale `processing` leases (> 5 min) are automatically reclaimed on retry.
2. **Immediate ACK:** Respond `200 OK` right after the durable Postgres claim succeeds, decoupling upstream webhook timeouts from slow downstream side effects without risking silent data loss.
3. **Status Finalization & Dead-Letter Path:** Update `status = 'completed'` on side-effect success, or route failures via node-level error output (`Continue (using error output)`) to `Mark Failed`, recording `status = 'failed'` and `error_message` for safe retry recovery.

## Exact SQL Gate (Used in n8n Postgres Node)

```sql
INSERT INTO webhook_idempotency (event_id, source, status, payload)
VALUES ($1, 'stripe', 'processing', $2::jsonb)
ON CONFLICT (event_id) DO UPDATE
SET status = 'processing',
    error_message = NULL,
    updated_at = NOW()
WHERE webhook_idempotency.status = 'failed'
   OR (webhook_idempotency.status = 'processing' AND webhook_idempotency.updated_at < NOW() - INTERVAL '5 minutes')
RETURNING event_id;

```

## Files
- **Database Schema:** [schema.sql](./schema.sql)
- **n8n Workflow Export:** [01-n8n-webhook-idempotency.json](./01-n8n-webhook-idempotency.json)
