-- Atomic idempotency & dead-letter table for n8n webhook executions
CREATE TABLE IF NOT EXISTS webhook_idempotency (
    event_id TEXT PRIMARY KEY,
    source TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('processing', 'completed', 'failed')),
    payload JSONB NOT NULL,
    error_message TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Index for monitoring stuck 'processing' runs (stale lease detection)
CREATE INDEX IF NOT EXISTS idx_webhook_status_created
ON webhook_idempotency (status, created_at)
WHERE status = 'processing';
