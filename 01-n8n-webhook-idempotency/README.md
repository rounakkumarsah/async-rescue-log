# Rescue #01: Preventing Duplicate Side Effects on n8n Webhook Retries

## The Failure Mode
A webhook triggers an n8n workflow that sends an email/invoice (Step 3) and updates a CRM (Step 4). Step 4 times out. The upstream sender (e.g., Stripe) never receives a `200 OK` in time and retries the webhook. Step 3 executes again—sending duplicate emails or double-charging—while n8n logs both runs as `success`.

## Root Cause
1. Holding the webhook HTTP connection open until all downstream side effects finish.
2. No atomic deduplication gate before executing non-idempotent actions.

## The Fix
1. **Immediate ACK:** Respond `200 OK` immediately after persisting the event, decoupling upstream timeouts from downstream execution.
2. **Atomic Postgres Claim Gate:** Use `INSERT ... ON CONFLICT (event_id) DO NOTHING RETURNING event_id`. Only the first worker gets a returned row and proceeds; all retries return 0 rows and exit cleanly.
3. **Status Finalization:** Update `status = 'completed'` on success, or `'failed'` with `error_message` via an Error Trigger branch.

## Exact SQL Gate (Used in n8n Postgres Node)
```sql
INSERT INTO webhook_idempotency (event_id, source, status, payload)
VALUES ($1, 'stripe', 'processing', $2::jsonb)
ON CONFLICT (event_id) DO NOTHING
RETURNING event_id;
