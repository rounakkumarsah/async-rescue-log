-- Idempotent hardening migration fixing all 5 failure modes.

-- 1. Drop broken policies.
DROP POLICY IF EXISTS invoices_select_all ON public.invoices;
DROP POLICY IF EXISTS invoices_insert_any ON public.invoices;
DROP POLICY IF EXISTS invoices_update_creator ON public.invoices;
DROP POLICY IF EXISTS invoices_delete_fake_admin ON public.invoices;
DROP POLICY IF EXISTS invoices_select_org ON public.invoices;
DROP POLICY IF EXISTS invoices_insert_org ON public.invoices;
DROP POLICY IF EXISTS invoices_update_org ON public.invoices;
DROP POLICY IF EXISTS invoices_delete_org_admin ON public.invoices;
DROP POLICY IF EXISTS organizations_select_member ON public.organizations;
DROP POLICY IF EXISTS memberships_select_org ON public.memberships;

-- 2. Enforce least-privilege grants (revoke Supabase-style default broad grants).
REVOKE ALL ON TABLE public.organizations, public.memberships, public.invoices
    FROM PUBLIC, anon, authenticated;

GRANT SELECT ON TABLE public.organizations, public.memberships TO authenticated;
GRANT SELECT, INSERT, DELETE ON TABLE public.invoices TO authenticated;
-- Column-level UPDATE prevents reassigning id, org_id, or created_by.
GRANT UPDATE (amount_cents, status) ON TABLE public.invoices TO authenticated;

-- 3. Locked-down SECURITY DEFINER membership helper (avoids policy recursion on memberships).
-- Takes ONLY target_org_id; always binds caller via auth.uid() rather than a user-supplied UUID.
CREATE OR REPLACE FUNCTION public.is_org_member(p_org_id uuid)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
    SELECT EXISTS (
        SELECT 1
        FROM public.memberships AS m
        WHERE m.org_id = p_org_id
          AND m.user_id = (SELECT auth.uid())
    );
$$;

REVOKE ALL ON FUNCTION public.is_org_member(uuid) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.is_org_member(uuid) TO authenticated;

-- 4. Ensure RLS is enabled on all exposed tables.
ALTER TABLE public.organizations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;

-- 5. Tenant-scoped policies targeting TO authenticated explicitly.
CREATE POLICY organizations_select_member
    ON public.organizations
    FOR SELECT
    TO authenticated
    USING (public.is_org_member(id));

-- No client-side INSERT/UPDATE/DELETE policies on memberships: managed server-side only.
CREATE POLICY memberships_select_org
    ON public.memberships
    FOR SELECT
    TO authenticated
    USING (user_id = (SELECT auth.uid()) OR public.is_org_member(org_id));

CREATE POLICY invoices_select_org
    ON public.invoices
    FOR SELECT
    TO authenticated
    USING (public.is_org_member(org_id));

CREATE POLICY invoices_insert_org
    ON public.invoices
    FOR INSERT
    TO authenticated
    WITH CHECK (
        public.is_org_member(org_id)
        AND created_by = (SELECT auth.uid())
    );

CREATE POLICY invoices_update_org
    ON public.invoices
    FOR UPDATE
    TO authenticated
    USING (public.is_org_member(org_id))
    WITH CHECK (public.is_org_member(org_id));

-- Delete requires org membership AND server-controlled app_metadata.role = 'admin'.
-- Never trust user_metadata in RLS.
CREATE POLICY invoices_delete_org_admin
    ON public.invoices
    FOR DELETE
    TO authenticated
    USING (
        public.is_org_member(org_id)
        AND COALESCE((SELECT auth.jwt() -> 'app_metadata' ->> 'role'), '') = 'admin'
    );

-- 6. Replace SECURITY DEFINER RPC with SECURITY INVOKER + explicit authz guard + locked search_path.
CREATE OR REPLACE FUNCTION public.get_org_revenue(p_org_id uuid)
RETURNS bigint
LANGUAGE plpgsql
STABLE
SECURITY INVOKER
SET search_path = ''
AS $$
BEGIN
    IF (SELECT auth.uid()) IS NULL OR NOT public.is_org_member(p_org_id) THEN
        RAISE EXCEPTION 'forbidden: caller is not a member of org %', p_org_id
            USING ERRCODE = '42501';
    END IF;

    RETURN (
        SELECT COALESCE(SUM(i.amount_cents), 0)::bigint
        FROM public.invoices AS i
        WHERE i.org_id = p_org_id
    );
END;
$$;

REVOKE ALL ON FUNCTION public.get_org_revenue(uuid) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.get_org_revenue(uuid) TO authenticated;

-- 7. Indexes for RLS filter columns.
CREATE INDEX IF NOT EXISTS idx_memberships_user_org
    ON public.memberships (user_id, org_id);
CREATE INDEX IF NOT EXISTS idx_invoices_org_id
    ON public.invoices (org_id);
