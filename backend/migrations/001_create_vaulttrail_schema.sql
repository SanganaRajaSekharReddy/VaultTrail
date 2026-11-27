-- =============================================================================
-- Migration 001: VaultTrail Core Security & Document Schema
-- Non-destructive, transactional schema creation for users, documents,
-- document_permissions, sharing_links, and tamper-evident audit_logs.
-- =============================================================================

BEGIN;

-- 1. Users table (4 RBAC roles, bcrypt password hashes, lockout metadata)
CREATE TABLE IF NOT EXISTS public.users (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  email TEXT NOT NULL UNIQUE,
  full_name TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'Employee',
  is_active BOOLEAN NOT NULL DEFAULT TRUE,
  failed_login_attempts INTEGER NOT NULL DEFAULT 0,
  locked_until TIMESTAMPTZ NULL,
  last_login_at TIMESTAMPTZ NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT chk_users_email_format CHECK (
    email = LOWER(TRIM(email)) AND POSITION('@' IN email) > 1
  ),
  CONSTRAINT chk_users_full_name_length CHECK (
    LENGTH(TRIM(full_name)) BETWEEN 1 AND 150
  ),
  CONSTRAINT chk_users_password_hash_length CHECK (
    LENGTH(password_hash) >= 50
  ),
  CONSTRAINT chk_users_role_valid CHECK (
    role IN ('Admin', 'Manager', 'Employee', 'Auditor')
  ),
  CONSTRAINT chk_users_failed_attempts_non_negative CHECK (
    failed_login_attempts >= 0
  )
);

CREATE INDEX IF NOT EXISTS idx_users_role ON public.users (role);
CREATE INDEX IF NOT EXISTS idx_users_is_active ON public.users (is_active);

-- 2. Documents table (private storage references + SHA-256 content hashes)
CREATE TABLE IF NOT EXISTS public.documents (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  owner_id UUID NOT NULL REFERENCES public.users(id) ON DELETE RESTRICT,
  title TEXT NOT NULL,
  original_filename TEXT NOT NULL,
  mime_type TEXT NOT NULL,
  size_bytes BIGINT NOT NULL,
  sha256_hash CHAR(64) NOT NULL,
  storage_bucket TEXT NOT NULL DEFAULT 'vault-private',
  storage_object_path TEXT NOT NULL UNIQUE,
  is_archived BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT chk_documents_title_length CHECK (
    LENGTH(TRIM(title)) BETWEEN 1 AND 255
  ),
  CONSTRAINT chk_documents_filename_safe CHECK (
    LENGTH(TRIM(original_filename)) BETWEEN 1 AND 255
    AND original_filename !~ '(\.\.|/|\\)'
  ),
  CONSTRAINT chk_documents_mime_non_empty CHECK (
    LENGTH(TRIM(mime_type)) > 0
  ),
  CONSTRAINT chk_documents_size_positive CHECK (
    size_bytes > 0
  ),
  CONSTRAINT chk_documents_sha256_hex CHECK (
    sha256_hash ~ '^[0-9a-f]{64}$'
  ),
  CONSTRAINT chk_documents_storage_bucket_non_empty CHECK (
    LENGTH(TRIM(storage_bucket)) > 0
  ),
  CONSTRAINT chk_documents_storage_path_safe CHECK (
    LENGTH(TRIM(storage_object_path)) > 0
    AND storage_object_path !~ '\.\.'
  )
);

CREATE INDEX IF NOT EXISTS idx_documents_owner_id ON public.documents (owner_id);
CREATE INDEX IF NOT EXISTS idx_documents_sha256_hash ON public.documents (sha256_hash);
CREATE INDEX IF NOT EXISTS idx_documents_created_at ON public.documents (created_at DESC);

-- 3. Document Permissions table (explicit per-user authorization grants)
CREATE TABLE IF NOT EXISTS public.document_permissions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  document_id UUID NOT NULL REFERENCES public.documents(id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  permission_level TEXT NOT NULL DEFAULT 'read',
  granted_by UUID NOT NULL REFERENCES public.users(id) ON DELETE RESTRICT,
  expires_at TIMESTAMPTZ NULL,
  revoked_at TIMESTAMPTZ NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT uq_document_permissions_doc_user UNIQUE (document_id, user_id),
  CONSTRAINT chk_document_permissions_level CHECK (
    permission_level IN ('read', 'write', 'manage')
  ),
  CONSTRAINT chk_document_permissions_expiry CHECK (
    expires_at IS NULL OR expires_at > created_at
  ),
  CONSTRAINT chk_document_permissions_revoked CHECK (
    revoked_at IS NULL OR revoked_at >= created_at
  )
);

CREATE INDEX IF NOT EXISTS idx_document_permissions_user_id
  ON public.document_permissions (user_id);
CREATE INDEX IF NOT EXISTS idx_document_permissions_document_id
  ON public.document_permissions (document_id);

-- 4. Sharing Links table (SHA-256 token hashes, expiration, revocation)
CREATE TABLE IF NOT EXISTS public.sharing_links (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  document_id UUID NOT NULL REFERENCES public.documents(id) ON DELETE CASCADE,
  created_by UUID NOT NULL REFERENCES public.users(id) ON DELETE RESTRICT,
  token_hash CHAR(64) NOT NULL UNIQUE,
  label TEXT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  is_revoked BOOLEAN NOT NULL DEFAULT FALSE,
  revoked_at TIMESTAMPTZ NULL,
  revoked_by UUID NULL REFERENCES public.users(id) ON DELETE RESTRICT,
  max_access_count INTEGER NULL,
  access_count INTEGER NOT NULL DEFAULT 0,
  last_accessed_at TIMESTAMPTZ NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT chk_sharing_links_token_hash_hex CHECK (
    token_hash ~ '^[0-9a-f]{64}$'
  ),
  CONSTRAINT chk_sharing_links_label_length CHECK (
    label IS NULL OR LENGTH(TRIM(label)) <= 120
  ),
  CONSTRAINT chk_sharing_links_expires_after_create CHECK (
    expires_at > created_at
  ),
  CONSTRAINT chk_sharing_links_revocation_consistency CHECK (
    (is_revoked = FALSE AND revoked_at IS NULL)
    OR (is_revoked = TRUE AND revoked_at IS NOT NULL)
  ),
  CONSTRAINT chk_sharing_links_max_access_positive CHECK (
    max_access_count IS NULL OR max_access_count > 0
  ),
  CONSTRAINT chk_sharing_links_access_count_bounds CHECK (
    access_count >= 0
    AND (max_access_count IS NULL OR access_count <= max_access_count)
  )
);

CREATE INDEX IF NOT EXISTS idx_sharing_links_document_id ON public.sharing_links (document_id);
CREATE INDEX IF NOT EXISTS idx_sharing_links_created_by ON public.sharing_links (created_by);
CREATE INDEX IF NOT EXISTS idx_sharing_links_expires_at ON public.sharing_links (expires_at);

-- 5. Audit Logs table (append-only SHA-256 hash chain)
CREATE TABLE IF NOT EXISTS public.audit_logs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  sequence_no BIGINT GENERATED ALWAYS AS IDENTITY UNIQUE,
  actor_id UUID NULL REFERENCES public.users(id) ON DELETE RESTRICT,
  actor_role TEXT NULL,
  action TEXT NOT NULL,
  resource_type TEXT NOT NULL,
  resource_id UUID NULL,
  status TEXT NOT NULL,
  ip_address INET NULL,
  user_agent TEXT NULL,
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
  previous_hash CHAR(64) NOT NULL,
  entry_hash CHAR(64) NOT NULL UNIQUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT chk_audit_logs_actor_role_valid CHECK (
    actor_role IS NULL
    OR actor_role IN ('Admin', 'Manager', 'Employee', 'Auditor', 'System', 'Anonymous')
  ),
  CONSTRAINT chk_audit_logs_action_non_empty CHECK (
    LENGTH(TRIM(action)) BETWEEN 1 AND 100
  ),
  CONSTRAINT chk_audit_logs_resource_type_non_empty CHECK (
    LENGTH(TRIM(resource_type)) BETWEEN 1 AND 64
  ),
  CONSTRAINT chk_audit_logs_status_valid CHECK (
    status IN ('SUCCESS', 'DENIED', 'FAILURE')
  ),
  CONSTRAINT chk_audit_logs_metadata_object CHECK (
    jsonb_typeof(metadata) = 'object'
  ),
  CONSTRAINT chk_audit_logs_previous_hash_hex CHECK (
    previous_hash ~ '^[0-9a-f]{64}$'
  ),
  CONSTRAINT chk_audit_logs_entry_hash_hex CHECK (
    entry_hash ~ '^[0-9a-f]{64}$'
  )
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_actor_id ON public.audit_logs (actor_id);
CREATE INDEX IF NOT EXISTS idx_audit_logs_action_created
  ON public.audit_logs (action, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_resource
  ON public.audit_logs (resource_type, resource_id);

-- 6. Automatic updated_at maintenance trigger
CREATE OR REPLACE FUNCTION public.vaulttrail_set_updated_at()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
  NEW.updated_at = NOW();
  RETURN NEW;
END;
$$;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_trigger WHERE tgname = 'trg_users_set_updated_at'
  ) THEN
    CREATE TRIGGER trg_users_set_updated_at
      BEFORE UPDATE ON public.users
      FOR EACH ROW
      EXECUTE FUNCTION public.vaulttrail_set_updated_at();
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_trigger WHERE tgname = 'trg_documents_set_updated_at'
  ) THEN
    CREATE TRIGGER trg_documents_set_updated_at
      BEFORE UPDATE ON public.documents
      FOR EACH ROW
      EXECUTE FUNCTION public.vaulttrail_set_updated_at();
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_trigger WHERE tgname = 'trg_document_permissions_set_updated_at'
  ) THEN
    CREATE TRIGGER trg_document_permissions_set_updated_at
      BEFORE UPDATE ON public.document_permissions
      FOR EACH ROW
      EXECUTE FUNCTION public.vaulttrail_set_updated_at();
  END IF;
END;
$$;

-- 7. Append-only protection trigger for audit_logs (blocks UPDATE/DELETE)
CREATE OR REPLACE FUNCTION public.vaulttrail_prevent_audit_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
  RAISE EXCEPTION 'audit_logs is append-only; updates and deletions are prohibited';
END;
$$;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_trigger WHERE tgname = 'trg_audit_logs_append_only'
  ) THEN
    CREATE TRIGGER trg_audit_logs_append_only
      BEFORE UPDATE OR DELETE ON public.audit_logs
      FOR EACH ROW
      EXECUTE FUNCTION public.vaulttrail_prevent_audit_mutation();
  END IF;
END;
$$;

COMMIT;
