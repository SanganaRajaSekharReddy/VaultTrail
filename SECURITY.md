# Security Policy & Architecture Review

## Supported Scope

VaultTrail is currently at `v0.1.0` (development / pre-release). Security fixes target the active source tree across `backend/` and `frontend/`.

## Reporting a Vulnerability

If you discover a security vulnerability in VaultTrail:

1. **Do not open a public GitHub issue** for unpatched vulnerabilities.
2. Contact the repository maintainer privately with:
   - Affected component, endpoint, or file path
   - Reproduction steps or proof-of-concept (without destructive payloads or real credentials)
   - Observed impact vs. expected security control
3. Allow reasonable time to verify, patch, and issue a fix before public disclosure.

---

## Implemented Security Controls

### 1. Authentication & Session Security
- **Password Hashing:** `bcrypt` with minimum cost factor `12`, minimum length `12` characters, and explicit `72`-byte UTF-8 rejection (`backend/src/utils/password.js`) to avoid silent truncation.
- **Session Binding:** Explicit `HS256` JWT validation (`iss`, `aud`, `exp`) backed by `public.user_sessions` (`backend/migrations/003_create_user_sessions.sql`), allowing immediate revocation upon logout, Admin account deactivation, or role changes.
- **Cookie & CSRF Hardening:** Access JWT stored in `HttpOnly; SameSite=Strict` cookies (`Secure` enforced in production); state-changing endpoints require matching Double-Submit `X-CSRF-Token` headers (`>= 32` characters, verified with `crypto.timingSafeEqual`).
- **Brute-Force Protection:** 5 consecutive failed logins trigger an atomic 15-minute account lockout (`HTTP 423`), paired with per-IP fixed-window rate limiters (`HTTP 429`).

### 2. Server-Side Authorization (RBAC & Ownership)
- **Deny-by-Default (`backend/src/config/rbac.js`):** Unknown/missing roles resolve to `[]` permissions.
- **Role Isolation:** Enforced server-side via `requireRole()` and `requirePermission()` (`backend/src/middleware/rbac.middleware.js`).
- **Admin Safeguards:** `preventSelfModification()` blocks Admins from editing their own role or account status using normalized case-insensitive UUID matching (`HTTP 403`).
- **Auditor Separation of Duties:** `Auditor` accounts hold read-only audit/monitoring permissions (`audit:read`, `audit:verify`, `security:monitor`) and are explicitly blocked from uploading documents (`403`) or receiving document share permissions (`400`).

### 3. Private Document Storage & Sharing
- **Private Bucket Only:** Documents are stored exclusively in Supabase private storage (`vault-private`) via backend service-role calls (`SUPABASE_SERVICE_ROLE_KEY` never reaches the browser).
- **Binary & Content Validation (`backend/src/utils/fileValidator.js`):** Rejects executables (`MZ`, `ELF`, `Mach-O`, `#!`), path traversal filenames, mismatched MIME headers, >`10 MB` payloads, invalid ZIPs disguised as `.docx`, and active `<script>`/`<?php`/HTML payloads in `.txt`.
- **Integrity & Safe Downloads:** Computes and verifies SHA-256 digests constantly before streaming with `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff`.
- **Expiring Share Links:** Generates 256-bit random tokens, stores only SHA-256 `token_hash` values in `sharing_links`, enforces expiration timestamps and optional max download counts atomically, and returns `HTTP 410 Gone` on expired, revoked, or exhausted links.

### 4. Tamper-Evident Audit Ledger
- **Hash Chaining (`backend/src/utils/auditHash.js`):** Canonicalizes sorted-key JSON payloads (deterministic across PostgreSQL `JSONB`) and chains entries from `GENESIS_HASH` (`previous_hash -> entry_hash`) under `pg_advisory_xact_lock(90421099)`.
- **Append-Only Enforcement:** Protected at the database layer via `trg_audit_logs_append_only` (`BEFORE UPDATE OR DELETE`).
- **Secret Hygiene:** `sanitizeAuditMetadata()` strips sensitive credential fields (`password`, `token`, `jwt`, `secret`, `cookie`, `database_url`, `service_role_key`) before persistence.

---

## Known Security & Operational Limitations

1. **Live Verification & Mocked CI Boundaries:**
   - All live backend services (PostgreSQL Session Pooler with strict TLS, migrations `001`–`003`, RLS schema verification, private Supabase Storage `vault-private`, Auth/CSRF, Vault upload/download/SHA-256 verify, Sharing grants/revocation/expiry/caps, Admin/Auditor RBAC, and SHA-256 Audit Chain verification) have been verified end-to-end against live Supabase infrastructure using disposable test records.
   - Automated unit/HTTP test suites (`53/53`) and GitHub Actions CI run with mocked DB repositories and Storage mocks so verification remains offline and deterministic without embedding secrets. Interactive browser-level UI E2E tests are not yet automated.
2. **File Validation Is Not Antivirus Scanning:**
   - Upload validation verifies binary signatures, OOXML structure, UTF-8 text safety, and `10 MB` size limits, but does **not** run third-party antivirus/malware scanning (e.g., ClamAV) on allowed file formats such as PDF macros or embedded images.
3. **Single-Instance Rate Limiting Store:**
   - `backend/src/middleware/rateLimit.js` maintains counters in process memory. Horizontal multi-instance production deployments should replace the store with Redis or a shared gateway rate limiter.
4. **Bearer Share Links Without Sign-In:**
   - Expiring `/api/shares/:token` links rely on cryptographic possession of a 256-bit random token combined with expiration, download caps, revocation, and rate limiting (`30 req / 15 min`), rather than mandatory recipient login. Sensitive internal collaboration should use explicit `document_permissions` instead.
5. **Client Appearance Storage:**
   - Theme preferences (`themeId`, `customAccent`) are saved to `localStorage` (`vaulttrail.appearance.v1`). Authentication tokens, CSRF secrets, passwords, and user objects are never stored in browser `localStorage`.
