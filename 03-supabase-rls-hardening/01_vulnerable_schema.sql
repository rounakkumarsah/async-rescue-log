-- Intentionally vulnerable multi-tenant schema mirroring common Supabase/vibe-coded bugs:
--   1. Overly permissive SELECT policy USING (true) exposing all tenants (including anon).
--   2. Missing org/owner checks on INSERT + broad table grants.
--   3. UPDATE checks only created_by, allowing cross-tenant org_id reassignment.
--   4. Admin DELETE policy trusting user-editable JWT user_metadata.
--   5. SECURITY DEFINER RPC with mutable search_path, no auth check, and PUBLIC EXECUTE.

DROP FUNCTION IF EXISTS public.get_org_revenue(uuid);
DROP TABLE IF EXISTS public.invoices;
DROP TABLE IF EXISTS public.memberships;
DROP TABLE IF EXISTS public.organizations;

CREATE TABLE public.organizations (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE public.memberships (
    org_id uuid NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    user_id uuid NOT NULL,
    role text NOT NULL DEFAULT 'member' CHECK (role IN ('member', 'admin')),
    PRIMARY KEY (org_id, user_id)
);

CREATE TABLE public.invoices (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    created_by uuid NOT NULL,
    amount_cents bigint NOT NULL CHECK (amount_cents >= 0),
    status text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'paid', 'void')),
    created_at timestamptz NOT NULL DEFAULT now()
);

-- Mimic Supabase's default broad grants on public schema tables.
GRANT ALL ON TABLE public.organizations, public.memberships, public.invoices TO anon, authenticated;

-- Turn on RLS (gives false confidence while policies below stay broken).
ALTER TABLE public.organizations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;

-- Bug 1: USING (true) leaks every tenant's invoices to authenticated AND anon users.
CREATE POLICY invoices_select_all
    ON public.invoices
    FOR SELECT
    USING (true);

-- Bug 2: INSERT has no tenant or owner check.
CREATE POLICY invoices_insert_any
    ON public.invoices
    FOR INSERT
    WITH CHECK (true);

-- Bug 3: UPDATE checks only created_by, so user_a can reassign their invoice into org_b.
CREATE POLICY invoices_update_creator
    ON public.invoices
    FOR UPDATE
    USING (created_by = auth.uid());

-- Bug 4: DELETE trusts user_metadata, which users can self-edit via auth.updateUser().
CREATE POLICY invoices_delete_fake_admin
    ON public.invoices
    FOR DELETE
    USING ((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin');

-- Bug 5: SECURITY DEFINER bypasses RLS, lacks locked search_path and auth check,
-- and inherits default EXECUTE grant to PUBLIC (including anon).
CREATE OR REPLACE FUNCTION public.get_org_revenue(p_org_id uuid)
RETURNS bigint
LANGUAGE sql
SECURITY DEFINER
AS $$
    SELECT COALESCE(SUM(amount_cents), 0)::bigint
    FROM public.invoices
    WHERE org_id = p_org_id;
$$;

-- Deterministic seed data (two isolated tenants).
INSERT INTO public.organizations (id, name) VALUES
    ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'Org Alpha'),
    ('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', 'Org Beta');

INSERT INTO public.memberships (org_id, user_id, role) VALUES
    ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', '11111111-1111-1111-1111-111111111111', 'member'),
    ('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', '22222222-2222-2222-2222-222222222222', 'member');

INSERT INTO public.invoices (id, org_id, created_by, amount_cents, status) VALUES
    ('10000000-0000-0000-0000-000000000001', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', '11111111-1111-1111-1111-111111111111', 1000, 'paid'),
    ('20000000-0000-0000-0000-000000000002', 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', '22222222-2222-2222-2222-222222222222', 9500, 'paid');
