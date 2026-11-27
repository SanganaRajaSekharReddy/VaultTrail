# VaultTrail — AI Fix & Engineering Log

This log documents architectural decisions, issues encountered during development, root causes, and applied fixes.

---

## Phase 1 — Foundation & Scaffolding

### Entry 001 — Windows PowerShell Execution & Dependency Setup
- **Date:** 2026-11-26
- **Phase:** Phase 1
- **Context:** Setting up Node.js/Express (`backend/`) and React/Vite/Tailwind CSS (`frontend/`) on Windows PowerShell.
- **Notes:**
  - Used `npm.cmd` in PowerShell to avoid PowerShell execution policy blocks on `npm.ps1`.
  - Configured Vite dev proxy (`/api` -> `http://localhost:5000`) so the frontend health check works cleanly during local development without exposing internal backend configuration.
  - Added `helmet` and strict `cors` origin configuration to the Express app from Phase 1 as baseline HTTP hardening.
- **Status:** Active

---

## Phase 2A — Database Connectivity

### Entry 002 — Strict TLS Certificate Verification & Safe Pool Error Handling
- **Date:** 2026-11-26
- **Phase:** Phase 2A
- **Context:** Configuring `pg.Pool` for Supabase PostgreSQL Session Pooler without disabling TLS verification or leaking database errors.
- **Notes:**
  - `pg-connection-string` treats `?sslmode=require` loosely unless overridden. `buildPoolConfig()` explicitly sets `ssl: { rejectUnauthorized: true, minVersion: 'TLSv1.2' }` so full certificate validation is always enforced.
  - `GET /api/health/db` catches connection/query failures, logs only a sanitized error code (`err.code || 'DB_UNAVAILABLE'`) server-side, and returns HTTP `503` with a generic message (`Database connection unavailable`).
  - Added `*.env` to `.gitignore` so both `.env` and `backend/vault.env` are excluded from Git tracking.
- **Verification Observations:**
  - Automated suite (`npm.cmd test` in `backend/`): 6/6 tests passed (`0` failures).
  - Frontend build (`npm.cmd run build` in `frontend/`): built cleanly in `1.00s`.
  - Live server check: `backend/.env` was not present on disk during initial verification, so `GET /api/health/db` safely returned HTTP `503`.
- **Status:** Active

### Entry 003 — Supabase Pooler TLS Chain & Authentication Diagnosis
- **Date:** 2026-11-26
- **Phase:** Phase 2A
- **Context:** Diagnosed live `GET /api/health/db` HTTP `503` failure after `backend/.env` was populated.
- **Root Causes Identified:**
  1. **TLS Root CA (`SELF_SIGNED_CERT_IN_CHAIN`):** Supabase's session pooler (`aws-1-ap-southeast-1.pooler.supabase.com:5432`) presents a certificate chain signed by `Supabase Root 2021 CA` (SHA-256 fingerprint `80:70:25:AD:50:D4:ED:21:9D:2C:9C:7D:29:9C:00:4F:82:4E:B0:0C:F7:F6:5A:FE:F6:07:D0:7B:72:E6:CA:FA`), which is not in Node's default public Mozilla CA bundle.
  2. **Database Password Authentication (`28P01`):** Once TLS verification succeeded with the Supabase Root 2021 CA, PostgreSQL rejected authentication with `28P01 password authentication failed for user "postgres"`. Inspection confirmed the password segment in `backend/.env` is wrapped in literal square brackets `[...]` (from Supabase's `[YOUR-PASSWORD]` template) and even with brackets removed in memory, the password was rejected by Supabase (`28P01`).
- **Fix Applied:**
  - Added verified public `Supabase Root 2021 CA` certificate at `backend/src/config/certs/prod-ca-2021.crt` and updated `buildSslConfig()` in `backend/src/config/db.js` to include it alongside `tls.rootCertificates` while keeping `rejectUnauthorized: true` and `minVersion: 'TLSv1.2'`.
  - Did **not** modify `backend/.env` or database credentials (requires user update/approval).
- **Status:** TLS fixed and verified; awaiting valid DB password in `backend/.env` for live `200` confirmation.

---

## Phase 2B — Secure PostgreSQL Schema

### Entry 004 — Transactional Schema Migrations, Deny-by-Default RLS, and Append-Only Audit Trigger
- **Date:** 2026-11-26
- **Phase:** Phase 2B
- **Context:** Implementing version-controlled migrations for `users`, `documents`, `document_permissions`, `sharing_links`, and `audit_logs` on Supabase PostgreSQL 17.12.
- **Design Choices:**
  - Verified via `pg_roles` that `anon` and `authenticated` have `rolbypassrls = false` while `postgres` and `service_role` have `rolbypassrls = true`. Enabling Row-Level Security (`ENABLE ROW LEVEL SECURITY`) with zero permissive policies plus revoking privileges from `PUBLIC`, `anon`, and `authenticated` enforces deny-by-default for client/anonymous access while allowing the backend (`postgres`) to enforce server-side RBAC.
  - Added `sequence_no BIGINT GENERATED ALWAYS AS IDENTITY UNIQUE` and a `BEFORE UPDATE OR DELETE` trigger (`vaulttrail_prevent_audit_mutation`) on `audit_logs` for deterministic hash-chain ordering and tamper resistance.
  - Added `backend/src/db/migrate.js` with SHA-256 migration checksum verification in `public.schema_migrations` and `backend/src/db/verifySchema.js` for live schema/RLS verification.
- **Verification Observations:**
  - `npm.cmd test` in `backend/`: **11/11 tests passed** (`0` failed, `0` skipped).
  - Live migration execution (`npm.cmd run migrate`) was not completed because unsandboxed execution of that command was denied; `npm.cmd run migrate` and `npm.cmd run verify:schema` remain ready to run against the live database.
- **Status:** Implemented and unit-tested; live DB apply pending.

### Entry 005 — PostgreSQL `PUBLIC` Keyword Quoting (`42704`) & Windows `verifySchema.js` Entrypoint Fix
- **Date:** 2026-11-26
- **Phase:** Phase 2B
- **Context:** Running `npm.cmd run migrate` failed at `002_security_rls_and_privileges.sql` with `42704 role "PUBLIC" does not exist`, and `npm.cmd run verify:schema` exited without output on Windows.
- **Database State Check:**
  - Verified `001_create_vaulttrail_schema.sql` (`checksum_sha256: 902b47c325bef0d38f329b455dc1c7b8714f64ac7c4a481a9a8ebc6529e597cb`) was already applied and untouched so its checksum remains intact.
  - `002_security_rls_and_privileges.sql` had rolled back cleanly and was not recorded in `schema_migrations`.
- **Root Causes & Fixes:**
  1. `002_security_rls_and_privileges.sql` used `format('... FROM %I', 'PUBLIC')`, which quoted `PUBLIC` as a role identifier `"PUBLIC"`. Updated `002` to revoke privileges using the unquoted SQL keyword `PUBLIC` directly, while keeping `%I` for `anon` and `authenticated`.
  2. `backend/src/db/verifySchema.js` used `new URL(process.argv[1], 'file://').href`, which fails to match `import.meta.url` on Windows drive paths (`C:\...`), and filtered `pg_trigger` with `LIKE 'public.%'` (omitted by `regclass::text` when `public` is in `search_path`). Replaced entrypoint detection with `pathToFileURL(path.resolve(argv1)).href`, fixed the `pg_trigger` query to join `pg_class` on `relnamespace = 'public'::regnamespace`, expanded `anon` checks across all 5 sensitive tables, and ensured `process.exitCode = 1` on failures.
- **Verification Observations:**
  - `npm.cmd test` in `backend/`: **14/14 tests passed** (`0` failed, `0` skipped), including regression tests for `PUBLIC` keyword handling, Windows `pathToFileURL` CLI resolution, and `verifyDatabaseSchema` pass/fail paths.
  - Confirmed `node src/db/verifySchema.js` executes and returns exit code `1` on failure instead of silently exiting `0`.
- **Status:** Completed and verified on live database (`6` tables, `49` constraints, `26` indexes, `4` triggers, RLS enabled on all `6` tables, `anon` denied on all `5` sensitive tables).

---

## Phase 2C — Secure User Registration & Password Hashing

### Entry 006 — Registration Endpoint Hardening, UTF-8 72-Byte Guard, and Rate Limiting
- **Date:** 2026-11-26
- **Phase:** Phase 2C
- **Context:** Implementing `POST /api/auth/register` with `bcrypt` (>= 12 rounds), Zod validation, SQLi/privilege-escalation protection, and dark-themed UI.
- **Security Controls Implemented:**
  - Enforced `MIN_PASSWORD_LENGTH = 12` and `MAX_PASSWORD_BYTES = 72` (measured via `Buffer.byteLength(password, 'utf8')`) in both Zod schema and `backend/src/utils/password.js` to prevent silent bcrypt truncation on multi-byte UTF-8 passwords.
  - Applied `.strict()` Zod schema so client-supplied `role` (or any extra field) is rejected with HTTP `400`, AND hardcoded `'Employee'` inside `createEmployeeUser()` SQL `VALUES ($1, $2, $3, 'Employee')`.
  - Applied `16kb` JSON body limit on `/api/auth`, custom fixed-window per-IP rate limiting (`429`), generic `409` duplicate email response, and centralized generic `400`/`413`/`500` error handling.
- **Test Note:** Initial `hashPassword` multi-byte test used `'🔐'.repeat(20)` whose UTF-16 `.length` is `40` (surrogate pairs) rather than `20`; updated test to `'é'.repeat(40)` (`40` chars, `80` UTF-8 bytes) to demonstrate byte-length enforcement accurately.
- **Status:** Verified via backend tests and frontend production build.

---

## Phase 2D — Secure Login & JWT Authentication

### Entry 007 — JWT Verification, Server-Side Sessions, CSRF Protection, and Lockout
- **Date:** 2026-11-26
- **Phase:** Phase 2D
- **Context:** Implementing `POST /api/auth/login`, `GET /api/auth/me`, `POST /api/auth/logout`, `GET /api/auth/csrf`, account lockout, and protected React dashboard without touching `backend/.env`.
- **Security Controls Implemented:**
  - Verified existing `public.users` rows contain valid 60-character cost-12 bcrypt hashes without displaying hashes or secrets.
  - Added `backend/migrations/003_create_user_sessions.sql` (`public.user_sessions`) with RLS enabled and `PUBLIC`/`anon`/`authenticated` privileges revoked so logout and session expiration are enforced server-side.
  - Configured `backend/src/config/jwt.js` to enforce `HS256`, `issuer`, `audience`, and `exp` validation, requiring `JWT_SECRET` (>= 32 chars) in production and using a process-scoped `crypto.randomBytes(64)` secret in development when `JWT_SECRET` is absent from `backend/.env`.
  - Issued `HttpOnly; SameSite=Strict` access cookies (`Secure` in production) paired with a Double-Submit `vaulttrail_csrf_token` cookie checked in constant time (`crypto.timingSafeEqual`) via `requireCsrf`.
  - Implemented atomic 5-attempt / 15-minute lockout (`423 Locked`), constant-time dummy bcrypt check on nonexistent emails, login rate limiting (`429`), and frontend protected dashboard with session expiration recovery.
- **Status:** Automated tests and frontend build passed; migration `003_create_user_sessions.sql` ready for live apply via `npm.cmd run migrate`.

---

## Phase 2E — Role-Based Access Control (RBAC)

### Entry 008 — Server-Side RBAC Middleware, Admin Management, and First-Admin Bootstrap CLI
- **Date:** 2026-11-26
- **Phase:** Phase 2E
- **Context:** Implementing deny-by-default RBAC across `Admin`, `Manager`, `Employee`, and `Auditor` roles, Admin user/role management, self-modification blocks, role-specific frontend dashboard tabs, and secure Admin bootstrap CLI.
- **Security Controls Implemented:**
  - Defined centralized role-to-permission mappings in `backend/src/config/rbac.js` (`ROLES`, `ROLE_PERMISSIONS`, `hasPermission`) with deny-by-default fallback for unknown/missing roles.
  - Added reusable `requireRole()`, `requirePermission()`, and `preventSelfModification()` middleware in `backend/src/middleware/rbac.middleware.js` returning `401` when unauthenticated and `403` when unauthorized or attempting self-role/status changes.
  - Added Admin routes (`backend/src/routes/admin.routes.js`) protected by `authenticate`, `requireRole('Admin')`, `requireCsrf`, and `preventSelfModification()`, revoking all active sessions immediately when an Admin deactivates an account.
  - Added `backend/src/db/bootstrapAdmin.js` (`npm.cmd run bootstrap:admin`) using masked terminal prompts, advisory transaction lock (`pg_advisory_xact_lock`), `bcrypt` cost >= `12`, and strict refusal if any `Admin` account already exists.
- **Verification Observations:**
  - Verified Phase 2D session persistence across sequential authenticated requests and immediate server-side session revocation on logout (`401` on replay) and deactivation in automated tests.
  - Automated backend tests and frontend production build passed after all edits.
- **Status:** Implemented and unit/integration-tested; live DB migration `003` + Admin bootstrap await valid `DATABASE_URL` password in `backend/.env`.

---

## Phase 2F — Authentication & Authorization Security Validation

### Entry 009 — Security Audit Fixes: Case-Insensitive Self-Edit Check, Stale-Role JWT Invalidation, CSRF Length, and No-Store Headers
- **Date:** 2026-11-27
- **Phase:** Phase 2F
- **Context:** Adversarial security review across all 10 authentication and authorization validation categories.
- **Vulnerabilities / Gaps Discovered & Fixed:**
  1. **Uppercase UUID Self-Modification Bypass:** `preventSelfModification()` previously compared `targetUserId === req.auth.userId` case-sensitively, whereas PostgreSQL accepts uppercase UUIDs (`'AAAA...'::uuid = 'aaaa...'::uuid`). Normalized both IDs with `.trim().toLowerCase()`.
  2. **Stale Role Persistence Across Role Changes:** `PATCH /api/admin/users/:userId/role` did not revoke existing sessions, and `authenticate` did not cross-check `payload.role === user.role`. Added `revokeAllUserSessionsFn` on role updates and enforced `payload.role === user.role` in `authenticate`.
  3. **Weak Cookie-Tossed CSRF Token Acceptance:** `requireCsrf` previously allowed any non-empty matching token length. Enforced `MIN_CSRF_TOKEN_LENGTH = 32`.
  4. **Caching & Reflected 404 Path:** Added `noStoreCache` (`Cache-Control: no-store`, `Pragma: no-cache`) to `/api/auth`, `/api/admin`, and `/api/rbac`, and removed `req.originalUrl` reflection from the `404` fallback message in `app.js`.
- **Verification Observations:**
  - Verified all 10 validation categories in automated tests (`security.phase2f.test.js` + existing suites) and confirmed frontend production build succeeded.
- **Status:** Verified and completed.

---

## Phase 3 — Private Document Vault

### Entry 010 — Binary Signature Validation, Private Storage Rollback, IDOR Protection, and SHA-256 Download Verification
- **Date:** 2026-11-27
- **Phase:** Phase 3
- **Context:** Implementing authenticated private document upload, listing, metadata inspection, integrity verification, and download using PostgreSQL `documents`/`document_permissions` and Supabase private Storage.
- **Security Controls Implemented:**
  - Enforced strict binary signature & content validation (`backend/src/utils/fileValidator.js`) for PDF (`%PDF-` + `%%EOF`), PNG (`IHDR`), JPEG (`FF D8 FF ... FF D9`), DOCX (ZIP local/central directory check requiring `[Content_Types].xml` and `word/`), and TXT (strict UTF-8 with no NUL/control bytes or active `<script>`/`<?php`/HTML payloads), blocking `MZ`/ELF/Mach-O/`#!` executables and path traversal filenames.
  - Applied `requireCsrf` before `multer` memory buffering (`10 MB` cap), randomized non-guessable `vault/<uuid>/<random>.<ext>` keys, and automatic private storage object cleanup if PostgreSQL metadata insertion fails.
  - Enforced server-side RBAC (`documents:upload` / `documents:read_own`), ownership/explicit `document_permissions` checks (preventing IDOR), and live constant-time SHA-256 comparison prior to streaming downloads with `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff`.
  - Kept `SUPABASE_URL` and `SUPABASE_SERVICE_ROLE_KEY` strictly server-side; `backend/.env` left unmodified (manual bucket & key setup documented).
- **Note on Limitations:** Binary signature & content checks do not constitute antivirus/antimalware scanning; no malware scanner is integrated yet.
- **Status:** Automated backend tests and frontend build passed; awaiting manual Supabase Storage bucket/env configuration for live storage testing.

---

### Entry 011 — Phase 3 Storage Configuration & Stale Process Diagnosis
- **Date:** 2026-11-27
- **Phase:** Phase 3
- **Context:** Investigated `"Private document storage is not configured"` error during uploads.
- **Root Causes Identified:**
  1. **Stale Running Backend Process:** `PID 22540` (started `09:57:14 AM`) remained bound to port `5000` after `backend/.env` was edited at `10:01:52 AM` (`node --watch` does not restart on `.env` changes), and a second `npm run dev` instance (`10:03:40 AM`) could not bind port `5000`.
  2. **Overwritten Keys in `backend/.env`:** The `10:01:52 AM` edit left only 3 lines (`SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, `SUPABASE_STORAGE_BUCKET`), removing `PORT`, `FRONTEND_URL`, and `DATABASE_URL`.
  3. **Invalid `SUPABASE_SERVICE_ROLE_KEY` Format:** `SUPABASE_SERVICE_ROLE_KEY` in `backend/.env` is 19 characters (`serviceRoleLooksJwtOrSb: false`), causing Supabase Storage `getBucket()` / `list()` to fail with `403 Invalid Compact JWS`.
- **Fix Applied:**
  - Hardened `getStorageConfig()` in `backend/src/config/storage.js` to validate URL placeholders and verify `SUPABASE_SERVICE_ROLE_KEY` matches a 3-segment Compact JWS (`eyJ...`) or `sb_secret_...` key format (`>= 32` chars), failing closed with `503 STORAGE_CONFIG_INVALID`.
  - Added regression tests in `backend/tests/documents.vault.test.js`.
- **Status:** Code validation hardened and tested; requires restoring `PORT`/`FRONTEND_URL`/`DATABASE_URL` + valid `service_role` key in `backend/.env` and restarting the single backend process.

### Entry 012 — Full Stack Diagnosis, Duplicate Watcher Cleanup, and Live Credential Audit
- **Date:** 2026-11-27
- **Phase:** Full Audit (Tasks 1–7)
- **Actions & Observations:**
  - Stopped duplicate backend `node --watch` watcher (`PID 12192` / `PID 22640`), leaving a single backend (`PID 29312` on port `5000`) and single frontend Vite dev server (`PID 8400` on `[::1]:5173`).
  - Verified `backend/.env` has 10 lines with zero duplicate keys (`NODE_ENV`, `PORT`, `FRONTEND_URL`, `DATABASE_URL`, `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, `SUPABASE_STORAGE_BUCKET`) and is ignored by `.gitignore`.
  - Verified live API (`GET /api/health` -> `200`), frontend (`GET http://[::1]:5173/` -> `200`), and Vite-to-backend proxy (`GET http://[::1]:5173/api/health` -> `200`).
  - Verified automated backend tests (`45/45` passed) and frontend production build (`1.09s`).
  - **Remaining Live Blockers (External Credentials in `backend/.env`):**
    1. Live PostgreSQL `SELECT 1` and `GET /api/health/db` returned `28P01` (`503`) with the current 12-character password in `DATABASE_URL`.
    2. `SUPABASE_SERVICE_ROLE_KEY` in `backend/.env` is a 19-character placeholder (`isPlaceholderWord: true`), causing `getStorageConfig()` to fail closed with `STORAGE_CONFIG_INVALID`.
- **Status:** Automated & local server checks passed; live Supabase DB and Storage integration blocked pending valid credentials in `backend/.env`.

### Entry 013 — Live Supabase Storage Verified (`vault-private`), Persistent `JWT_SECRET` Generated, Single Backend Restarted
- **Date:** 2026-11-27
- **Phase:** Phase 3 Live Verification
- **Actions & Observations:**
  - Generated and appended a 96-hex-character `JWT_SECRET` (48 random bytes) to `backend/.env` without modifying existing entries or printing the secret.
  - Verified live Supabase Storage authentication with `SUPABASE_SERVICE_ROLE_KEY` (41-char `sb_secret_...` key), confirmed `vault-private` exists with `isPublic: false`, and passed live upload → SHA-256 download verification → object cleanup (`removePrivateObject`).
  - Stopped stale backend processes and started a single backend instance on port `5000` (`[VaultTrail API] Server listening on http://localhost:5000`).
  - Live PostgreSQL `SELECT 1` and `GET /api/health/db` continued returning `28P01` (`password authentication failed for user "postgres"`) against the current 12-character password in `backend/.env`'s `DATABASE_URL`, blocking live migration `003` application and live DB-backed Phase 3 API E2E.
- **Status:** Storage, JWT secret, single-server restart, automated tests (`45/45`), and frontend build passed; live PostgreSQL remains blocked on `28P01` in `backend/.env`.

---

## Phases 4–8 — Sharing, Tamper-Evident Audit Trail, Monitoring, Hardening & Deployment Docs

### Entry 014 — Direct/Pooler Diagnostics Pause, `JWT_SECRET` Restoration, and Phases 4–8 Implementation
- **Date:** 2026-11-27
- **Phases:** Phases 4, 5, 6, 7, and 8
- **Context:** Direct IPv6 host timed out and Supabase Session Pooler continued returning `28P01` (`password authentication failed for user "postgres"`) even after separate-parameter `pg` tests with freshly entered credentials. Per user direction, PostgreSQL authentication troubleshooting was paused so feature development and automated verification could proceed cleanly.
- **Implementation Summary:**
  1. **Environment Hygiene:** Verified/restored persistent 96-hex-char `JWT_SECRET` in `backend/.env` without overwriting existing PostgreSQL or Supabase Storage configuration.
  2. **Phase 4 (Secure Document Sharing):** Implemented `sharing.validator.js`, `sharing.repository.js`, `sharing.routes.js`, `document.repository.js` permission updates, `DocumentSharingModal.jsx`, and `ShareAccessView.jsx` (`document_permissions` access grants/revocations excluding `Auditor`, SHA-256 `token_hash` expiring/max-use/revocable `sharing_links`, HTTP `410 Gone` on expired/revoked links).
  3. **Phase 5 (Tamper-Evident Audit Trail):** Implemented `auditHash.js` (deterministic canonical JSONB sorting + SHA-256 chaining), `audit.repository.js` (advisory lock `pg_advisory_xact_lock(90421099)`), `audit.service.js` (secret-redacting `sanitizeAuditMetadata()` and fail-safe audit emission), and wired audit events across auth, admin, documents, and sharing routes plus `/api/audit/logs` and `/api/audit/verify`.
  4. **Phase 6 (Security Monitoring):** Implemented `detectSuspiciousActivity()`, `/api/audit/monitoring`, and `SecurityMonitor.jsx` (`Admin`/`Auditor` telemetry cards, anomaly alert feed, chain verification banner, and filterable audit table).
  5. **Phase 7 & Phase 8 (Hardening, Tests & Docs):** Added Helmet `referrerPolicy: 'no-referrer'`, React `ErrorBoundary.jsx`, automated unit/integration test suites (`sharing.phase4.test.js`, `audit.monitoring.phase5_6.test.js`), GitHub-ready `README.md`, `docs/ARCHITECTURE.md`, and `docs/DEPLOYMENT.md`.
- **Verification Scope & Remaining Blockers:** Automated suites ran against mocked repositories/storage during initial Phase 4–8 completion prior to resolving live `DATABASE_URL` and Storage keys (see Entry 015 below for full live resolution).

### Entry 015 — Live PostgreSQL & Storage Recovery, CLI Hardening, Full Live E2E & GitHub Prep
- **Date:** 2026-11-27
- **Phases:** Infrastructure Repair, UI Redesign & Theme Customizer, Full Live E2E
- **Actions & Fixes Applied:**
  1. Diagnosed `test:db-auth` `ENOTFOUND` errors to placeholder values inside `backend/.env`'s `DATABASE_URL` (`hostname` / `postgres.projectref`) and added automatic `SUPABASE_URL` project-ref recovery plus Supabase Connect panel pooler confirmation inside `backend/src/db/testDbConnection.js`.
  2. After interactive `npm.cmd run test:db-auth` passed for both Direct and Session Pooler and updated `DATABASE_URL`, generated a persistent 96-hex-char `JWT_SECRET` in `backend/.env` and created `npm.cmd run configure:storage` (`backend/src/db/configureStorageKey.js`) to restore and verify private bucket `vault-private` (`isPublic: false`) via masked terminal input.
  3. Confirmed migrations `001`–`003` and `verify:schema` passed (`7` RLS tables, `4` triggers, `6` `anon`-denied tables), preserved existing `Admin` (`1`) and `Employee` accounts untouched, and executed full live E2E integration verification across `/api/health`, `/api/health/db`, document upload/verify/download, permission grants/revocations, expiring/capped/revoked sharing links (`410`), IDOR/RBAC denial (`403`), Admin/Auditor lifecycle + revocation (`401`), and live SHA-256 audit chain integrity (`verified`).
  4. Cleaned up disposable test storage objects and document records and deactivated disposable test accounts while keeping `audit_logs` intact.
