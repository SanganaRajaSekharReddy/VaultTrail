-- =============================================================================
-- Migration 002: Deny-by-Default RLS & Privilege Hardening
-- Enables Row-Level Security (with no permissive anonymous/authenticated policies)
-- and revokes direct table/sequence privileges from PUBLIC, anon, and authenticated.
-- =============================================================================

BEGIN;

-- Enable Row-Level Security on all VaultTrail tables (deny-by-default)
ALTER TABLE public.users ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.documents ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.document_permissions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.sharing_links ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.audit_logs ENABLE ROW LEVEL SECURITY;

DO $$
BEGIN
  IF EXISTS (
    SELECT 1
    FROM information_schema.tables
    WHERE table_schema = 'public' AND table_name = 'schema_migrations'
  ) THEN
    ALTER TABLE public.schema_migrations ENABLE ROW LEVEL SECURITY;
  END IF;
END;
$$;

-- Revoke table and sequence access from the SQL keyword PUBLIC
REVOKE ALL ON TABLE public.users FROM PUBLIC;
REVOKE ALL ON TABLE public.documents FROM PUBLIC;
REVOKE ALL ON TABLE public.document_permissions FROM PUBLIC;
REVOKE ALL ON TABLE public.sharing_links FROM PUBLIC;
REVOKE ALL ON TABLE public.audit_logs FROM PUBLIC;

DO $$
BEGIN
  IF EXISTS (
    SELECT 1
    FROM information_schema.tables
    WHERE table_schema = 'public' AND table_name = 'schema_migrations'
  ) THEN
    REVOKE ALL ON TABLE public.schema_migrations FROM PUBLIC;
  END IF;
END;
$$;

REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC;
ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON SEQUENCES FROM PUBLIC;

-- Revoke table and sequence access from Supabase client roles (when present)
DO $$
DECLARE
  target_role TEXT;
BEGIN
  FOREACH target_role IN ARRAY ARRAY['anon', 'authenticated']
  LOOP
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = target_role) THEN
      EXECUTE format('REVOKE ALL ON TABLE public.users FROM %I', target_role);
      EXECUTE format('REVOKE ALL ON TABLE public.documents FROM %I', target_role);
      EXECUTE format('REVOKE ALL ON TABLE public.document_permissions FROM %I', target_role);
      EXECUTE format('REVOKE ALL ON TABLE public.sharing_links FROM %I', target_role);
      EXECUTE format('REVOKE ALL ON TABLE public.audit_logs FROM %I', target_role);

      IF EXISTS (
        SELECT 1
        FROM information_schema.tables
        WHERE table_schema = 'public' AND table_name = 'schema_migrations'
      ) THEN
        EXECUTE format('REVOKE ALL ON TABLE public.schema_migrations FROM %I', target_role);
      END IF;

      EXECUTE format('REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM %I', target_role);
      EXECUTE format(
        'ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON TABLES FROM %I',
        target_role
      );
      EXECUTE format(
        'ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON SEQUENCES FROM %I',
        target_role
      );
    END IF;
  END LOOP;
END;
$$;

COMMIT;
