-- Verifies all 5 failure modes are blocked after applying 02_hardened_fix.sql.
-- Exits 0 ONLY when every security assertion passes.

-- 1. Catalog invariants: RLS enabled, RPC is SECURITY INVOKER + search_path locked, anon revoked.
DO $$
DECLARE
    v_unprotected int;
    v_rpc_secdef boolean;
    v_rpc_search_path_locked boolean;
    v_helper_search_path_locked boolean;
BEGIN
    SELECT count(*) INTO v_unprotected
    FROM pg_class c
    JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = 'public'
      AND c.relkind = 'r'
      AND c.relname IN ('organizations', 'memberships', 'invoices')
      AND NOT c.relrowsecurity;
    IF v_unprotected <> 0 THEN
        RAISE EXCEPTION 'Found % tables without RLS enabled', v_unprotected;
    END IF;

    SELECT p.prosecdef,
           EXISTS (
               SELECT 1 FROM unnest(COALESCE(p.proconfig, ARRAY[]::text[])) cfg
               WHERE cfg IN ('search_path=', 'search_path=""')
           )
    INTO v_rpc_secdef, v_rpc_search_path_locked
    FROM pg_proc p
    JOIN pg_namespace n ON n.oid = p.pronamespace
    WHERE n.nspname = 'public' AND p.proname = 'get_org_revenue';
    IF v_rpc_secdef IS DISTINCT FROM false OR NOT v_rpc_search_path_locked THEN
        RAISE EXCEPTION 'get_org_revenue must be SECURITY INVOKER with empty search_path';
    END IF;

    SELECT EXISTS (
               SELECT 1 FROM unnest(COALESCE(p.proconfig, ARRAY[]::text[])) cfg
               WHERE cfg IN ('search_path=', 'search_path=""')
           )
    INTO v_helper_search_path_locked
    FROM pg_proc p
    JOIN pg_namespace n ON n.oid = p.pronamespace
    WHERE n.nspname = 'public' AND p.proname = 'is_org_member';
    IF NOT v_helper_search_path_locked THEN
        RAISE EXCEPTION 'is_org_member must lock search_path to empty';
    END IF;

    IF has_function_privilege('anon', 'public.get_org_revenue(uuid)', 'EXECUTE')
       OR has_function_privilege('anon', 'public.is_org_member(uuid)', 'EXECUTE') THEN
        RAISE EXCEPTION 'anon must not have EXECUTE privilege on RPC or helper';
    END IF;

    RAISE NOTICE 'PASS: catalog RLS, search_path, and anon EXECUTE checks';
END
$$;

-- 2. anon blocked from invoices table and RPC.
BEGIN;
SELECT set_config('request.jwt.claims', '{}', true);
SET LOCAL ROLE anon;
DO $$
BEGIN
    BEGIN
        PERFORM 1 FROM public.invoices;
        RAISE EXCEPTION 'FAIL: anon SELECT on invoices should have failed';
    EXCEPTION WHEN insufficient_privilege THEN
        NULL;
    END;

    BEGIN
        PERFORM public.get_org_revenue('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb');
        RAISE EXCEPTION 'FAIL: anon call to get_org_revenue should have failed';
    EXCEPTION WHEN insufficient_privilege THEN
        NULL;
    END;

    RAISE NOTICE 'PASS: anon blocked from invoices and get_org_revenue';
END
$$;
ROLLBACK;

-- 3. Authenticated tenant isolation + INSERT/UPDATE/membership/RPC protections.
BEGIN;
SELECT set_config('request.jwt.claims', '{"sub":"11111111-1111-1111-1111-111111111111"}', true);
SET LOCAL ROLE authenticated;
DO $$
DECLARE
    v_inv_count int;
    v_org_count int;
    v_updated int;
    v_rev bigint;
BEGIN
    SELECT count(*) INTO v_inv_count FROM public.invoices;
    IF v_inv_count <> 1 THEN
        RAISE EXCEPTION 'FAIL: user_a expected 1 invoice, got %', v_inv_count;
    END IF;

    SELECT count(*) INTO v_org_count FROM public.organizations;
    IF v_org_count <> 1 THEN
        RAISE EXCEPTION 'FAIL: user_a expected 1 org, got %', v_org_count;
    END IF;

    BEGIN
        INSERT INTO public.invoices (org_id, created_by, amount_cents, status)
        VALUES ('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', '11111111-1111-1111-1111-111111111111', 500, 'open');
        RAISE EXCEPTION 'FAIL: cross-tenant INSERT should have failed';
    EXCEPTION WHEN insufficient_privilege THEN
        NULL;
    END;

    BEGIN
        INSERT INTO public.invoices (org_id, created_by, amount_cents, status)
        VALUES ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', '22222222-2222-2222-2222-222222222222', 500, 'open');
        RAISE EXCEPTION 'FAIL: forged created_by INSERT should have failed';
    EXCEPTION WHEN insufficient_privilege THEN
        NULL;
    END;

    INSERT INTO public.invoices (org_id, created_by, amount_cents, status)
    VALUES ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', '11111111-1111-1111-1111-111111111111', 250, 'open');

    BEGIN
        UPDATE public.invoices
        SET org_id = 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb'
        WHERE id = '10000000-0000-0000-0000-000000000001';
        RAISE EXCEPTION 'FAIL: org_id UPDATE reassignment should have failed';
    EXCEPTION WHEN insufficient_privilege THEN
        NULL;
    END;

    UPDATE public.invoices SET status = 'void' WHERE id = '10000000-0000-0000-0000-000000000001';
    GET DIAGNOSTICS v_updated = ROW_COUNT;
    IF v_updated <> 1 THEN
        RAISE EXCEPTION 'FAIL: own-org status UPDATE expected 1 row, got %', v_updated;
    END IF;

    UPDATE public.invoices SET status = 'void' WHERE id = '20000000-0000-0000-0000-000000000002';
    GET DIAGNOSTICS v_updated = ROW_COUNT;
    IF v_updated <> 0 THEN
        RAISE EXCEPTION 'FAIL: cross-tenant status UPDATE expected 0 rows, got %', v_updated;
    END IF;

    BEGIN
        INSERT INTO public.memberships (org_id, user_id, role)
        VALUES ('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', '11111111-1111-1111-1111-111111111111', 'admin');
        RAISE EXCEPTION 'FAIL: client membership INSERT should have failed';
    EXCEPTION WHEN insufficient_privilege THEN
        NULL;
    END;

    BEGIN
        PERFORM public.get_org_revenue('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb');
        RAISE EXCEPTION 'FAIL: cross-tenant RPC should have failed';
    EXCEPTION WHEN insufficient_privilege THEN
        NULL;
    END;

    v_rev := public.get_org_revenue('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa');
    IF v_rev <> 1250 THEN
        RAISE EXCEPTION 'FAIL: own-org RPC expected 1250, got %', v_rev;
    END IF;

    RAISE NOTICE 'PASS: authenticated isolation, column grants, membership lock, and RPC guard';
END
$$;
ROLLBACK;

-- 4. Spoofed user_metadata.role = 'admin' cannot delete invoices.
BEGIN;
SELECT set_config(
    'request.jwt.claims',
    '{"sub":"11111111-1111-1111-1111-111111111111","user_metadata":{"role":"admin"}}',
    true
);
SET LOCAL ROLE authenticated;
DO $$
DECLARE
    v_deleted int;
BEGIN
    DELETE FROM public.invoices WHERE id = '10000000-0000-0000-0000-000000000001';
    GET DIAGNOSTICS v_deleted = ROW_COUNT;
    IF v_deleted <> 0 THEN
        RAISE EXCEPTION 'FAIL: spoofed user_metadata deleted own invoice';
    END IF;

    DELETE FROM public.invoices WHERE id = '20000000-0000-0000-0000-000000000002';
    GET DIAGNOSTICS v_deleted = ROW_COUNT;
    IF v_deleted <> 0 THEN
        RAISE EXCEPTION 'FAIL: spoofed user_metadata deleted Org Beta invoice';
    END IF;

    RAISE NOTICE 'PASS: spoofed user_metadata DELETE blocked';
END
$$;
ROLLBACK;

-- 5. Server-controlled app_metadata.role = 'admin' can delete ONLY own org invoice.
BEGIN;
SELECT set_config(
    'request.jwt.claims',
    '{"sub":"11111111-1111-1111-1111-111111111111","app_metadata":{"role":"admin"}}',
    true
);
SET LOCAL ROLE authenticated;
DO $$
DECLARE
    v_deleted int;
BEGIN
    DELETE FROM public.invoices WHERE id = '20000000-0000-0000-0000-000000000002';
    GET DIAGNOSTICS v_deleted = ROW_COUNT;
    IF v_deleted <> 0 THEN
        RAISE EXCEPTION 'FAIL: app_metadata admin deleted another org invoice';
    END IF;

    DELETE FROM public.invoices WHERE id = '10000000-0000-0000-0000-000000000001';
    GET DIAGNOSTICS v_deleted = ROW_COUNT;
    IF v_deleted <> 1 THEN
        RAISE EXCEPTION 'FAIL: app_metadata admin expected to delete 1 own-org invoice, got %', v_deleted;
    END IF;

    RAISE NOTICE 'PASS: app_metadata admin scoped strictly to own org';
END
$$;
ROLLBACK;
