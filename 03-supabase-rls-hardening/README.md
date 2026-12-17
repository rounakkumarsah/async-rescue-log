# Rescue #03: Multi-Tenant Supabase RLS & SECURITY DEFINER Hardening

## Failure Modes Solved
1. **RLS Enabled, Data Still Public:** `USING (true)` policies leave every tenant's rows readable to both `authenticated` and `anon` roles. Hardened policies target `TO authenticated` explicitly and revoke broad default grants from `PUBLIC` and `anon`.
2. **Cross-Tenant `INSERT` & `UPDATE` Reassignment:** Checking only `created_by = auth.uid()` allows users to reassign rows into another tenant's `org_id` or forge `INSERT` rows. Fixed with strict `WITH CHECK` policies plus column-level `GRANT UPDATE (amount_cents, status)` so `id`, `org_id`, and `created_by` cannot be altered client-side.
3. **Admin Escalation via `user_metadata`:** Supabase lets users modify `user_metadata` themselves via `auth.updateUser()`. Hardened `DELETE` checks server-controlled `app_metadata.role = 'admin'` scoped to `is_org_member(org_id)`.
4. **Unprotected `SECURITY DEFINER` RPC:** `get_org_revenue` bypassed RLS with a mutable `search_path`, no membership check, and default `PUBLIC` `EXECUTE` privileges. Replaced with `SECURITY INVOKER`, `SET search_path = ''`, an explicit `42501` authorization guard, and `REVOKE ALL ... FROM PUBLIC, anon`.
5. **Recursive Membership Policies & Unindexed Filters:** Introduces a locked-down `is_org_member(p_org_id)` helper (`SECURITY DEFINER`, `SET search_path = ''`, binds `(SELECT auth.uid())`) to prevent RLS recursion on `memberships`, alongside supporting indexes (`idx_memberships_user_org`, `idx_invoices_org_id`).

## Known Scope Boundaries
- **Minimal Postgres shim:** Tests run against real PostgreSQL 16 using `00_supabase_shim.sql` (`auth.uid()`, `auth.jwt()`, `anon`, `authenticated`). Full Supabase GoTrue (JWT signing) and PostgREST HTTP layers are not started in this test harness.
- **No `FORCE ROW LEVEL SECURITY`:** Table owner / migration roles keep standard owner privileges while app traffic connects as `anon` or `authenticated`. If your app connects directly as the table owner, use a dedicated non-owner role or carefully validate `FORCE ROW LEVEL SECURITY`.
- **Static `memberships` management:** Client roles have `SELECT`-only access on `memberships` so users cannot self-promote; invites and role changes must run through a server-side endpoint or service role.

## Files
- [00_supabase_shim.sql](./00_supabase_shim.sql) — Minimal `auth.uid()` / `auth.jwt()` / `anon` / `authenticated` shim
- [01_vulnerable_schema.sql](./01_vulnerable_schema.sql) — Broken multi-tenant schema, RPC, and deterministic seed data
- [verify_vulnerable.sql](./verify_vulnerable.sql) — Reproduces all 4 exploit groups (exits `0` only when leaks succeed)
- [02_hardened_fix.sql](./02_hardened_fix.sql) — Idempotent hardening migration
- [verify_hardened.sql](./verify_hardened.sql) — Verifies catalog invariants, `anon` denial, tenant isolation, column grants, `user_metadata` block, and scoped `app_metadata` admin delete

## Run Locally with Docker (Zero Host `psql` Required)
PowerShell (from `03-supabase-rls-hardening`):
```powershell
docker run --rm -d --name pg-rls-test -e POSTGRES_PASSWORD=testpassword -e POSTGRES_DB=rls_demo -v "${PWD}:/work:ro" postgres:16-alpine
do { Start-Sleep -Milliseconds 500; docker exec pg-rls-test pg_isready -U postgres -d rls_demo } until ($LASTEXITCODE -eq 0)

docker exec pg-rls-test psql -U postgres -d rls_demo -v ON_ERROR_STOP=1 -f /work/00_supabase_shim.sql
docker exec pg-rls-test psql -U postgres -d rls_demo -v ON_ERROR_STOP=1 -f /work/01_vulnerable_schema.sql
docker exec pg-rls-test psql -U postgres -d rls_demo -v ON_ERROR_STOP=1 -f /work/verify_vulnerable.sql
docker exec pg-rls-test psql -U postgres -d rls_demo -v ON_ERROR_STOP=1 -f /work/02_hardened_fix.sql
docker exec pg-rls-test psql -U postgres -d rls_demo -v ON_ERROR_STOP=1 -f /work/verify_hardened.sql

docker stop pg-rls-test
```

Linux/macOS (`psql` installed or same `docker exec` flow):
```bash
docker run --rm -d --name pg-rls-test -e POSTGRES_PASSWORD=testpassword -e POSTGRES_DB=rls_demo -v "$(pwd):/work:ro" postgres:16-alpine
until docker exec pg-rls-test pg_isready -U postgres -d rls_demo; do sleep 0.5; done
for f in 00_supabase_shim.sql 01_vulnerable_schema.sql verify_vulnerable.sql 02_hardened_fix.sql verify_hardened.sql; do
  docker exec pg-rls-test psql -U postgres -d rls_demo -v ON_ERROR_STOP=1 -f "/work/$f"
done
docker stop pg-rls-test
```
