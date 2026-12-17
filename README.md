# Async Rescue Log

Production-grade fixes for high-urgency automation & backend failures:
- **n8n / Make.com:** Webhook idempotency, retry loops, dead-letter handling
- **Supabase:** Auth loops, Row-Level Security (RLS) policy hardening
- **Stripe:** Raw-body signature verification & replay protection

## Case Studies

1. [n8n Webhook Idempotency & Duplicate-Send Prevention](./01-n8n-webhook-idempotency) — Stops duplicate emails/charges on webhook timeout retries using a Postgres atomic claim-before-ACK gate, stale-lease reclamation, and node-level `Mark Failed` recovery.
2. [Stripe Raw-Body Signature Verification & Replay Protection](./02-stripe-webhook-verification) — FastAPI webhook service verifying raw bytes with `hmac.compare_digest`, timestamp tolerance, secret rotation, durable SQLite WAL idempotency, and 13 reproducible `pytest` cases.
3. [Multi-Tenant Supabase RLS & SECURITY DEFINER Hardening](./03-supabase-rls-hardening) — Reproduces 4 multi-tenant RLS/RPC exploits on PostgreSQL 16 and verifies an idempotent hardening migration (column-level grants, locked `search_path`, `app_metadata` admin scoping, and `SECURITY INVOKER` RPC).
