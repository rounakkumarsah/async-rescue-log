# Async Rescue Log

Production-grade fixes for high-urgency automation & backend failures:
- **n8n / Make.com:** Webhook idempotency, retry loops, dead-letter handling
- **Supabase:** Auth loops, Row-Level Security (RLS) policy hardening
- **Stripe:** Raw-body signature verification & replay protection

## Case Studies
1. [n8n Webhook Idempotency & Duplicate-Send Prevention](./01-n8n-webhook-idempotency) — Stops duplicate emails/charges on webhook timeout retries using a Postgres atomic claim gate.
