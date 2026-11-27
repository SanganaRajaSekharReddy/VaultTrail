# VaultTrail Architecture Specification

## 1. System Components

- **Frontend (`frontend/`):** React 19 + Vite + Tailwind CSS v4 SPA communicating strictly via authenticated `credentials: 'include'` requests and `X-CSRF-Token` headers. Zero secrets or storage credentials exist in client code.
- **API Server (`backend/src/`):** Express.js application hardened with `helmet` (`Referrer-Policy: no-referrer`), strict single-origin `cors`, `cookie-parser`, fixed-window rate limiters, Zod input validation, and centralized generic error handling.
- **Database (`backend/migrations/`):** PostgreSQL 17 with Row-Level Security enabled on all tables (`002_security_rls_and_privileges.sql`), zero permissive client-role policies (`PUBLIC`/`anon`/`authenticated` revoked), and an append-only `BEFORE UPDATE OR DELETE` trigger on `audit_logs`.
- **Private File Storage (`backend/src/config/storage.js`):** Supabase Storage private bucket (`vault-private`) accessed exclusively by the backend using `SUPABASE_SERVICE_ROLE_KEY`.

---

## 2. Database Entity Overview

1. `public.users` — UUID PK, normalized unique email, `password_hash` (bcrypt >= 12), `role` (`Admin` | `Manager` | `Employee` | `Auditor`), `is_active`, `failed_login_attempts`, `locked_until`, `last_login_at`.
2. `public.user_sessions` — UUID PK (`sid`/`jti`), `user_id` FK, `expires_at`, `revoked_at` for instant server-side logout/deactivation/role-change invalidation.
3. `public.documents` — UUID PK, `owner_id` FK, sanitized `original_filename`, verified `mime_type`, `size_bytes`, lowercase 64-hex `sha256_hash`, randomized `storage_object_path`.
4. `public.document_permissions` — Explicit per-user access grants (`read` | `write` | `manage`) with optional `expires_at` and `revoked_at`.
5. `public.sharing_links` — SHA-256 `token_hash` (never plaintext token), `expires_at`, `is_revoked` + `revoked_at`, `max_access_count`, `access_count`.
6. `public.audit_logs` — Strictly ordered via `sequence_no BIGINT GENERATED ALWAYS AS IDENTITY`, linking `previous_hash` -> `entry_hash` across canonical JSON payloads.

---

## 3. Tamper-Evident Audit Hash Chain

Every security-relevant action acquires a transaction-scoped PostgreSQL advisory lock (`pg_advisory_xact_lock(90421099)`), fetches the latest `entry_hash` (or `0x00...00` genesis hash), canonicalizes metadata keys deterministically (immune to `JSONB` key reordering), and computes:

```text
entry_hash = SHA256(JSON.stringify([
  previous_hash,
  created_at_iso,
  actor_id,
  actor_role,
  action,
  resource_type,
  resource_id,
  status,
  canonical_sorted_metadata
]))
```

Verification (`GET /api/audit/verify`) walks every row in `sequence_no ASC` order and reports either `integrity: "verified"` or pinpoints the exact `sequenceNo` and reason (`BROKEN_CHAIN_LINK` or `ENTRY_HASH_MISMATCH`).
