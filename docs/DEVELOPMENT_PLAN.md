# VaultTrail — Development Plan

## Project Overview

**VaultTrail** is a secure document management web application with a tamper-evident audit trail. Every sensitive operation (authentication, authorization failures, document upload/download, sharing link creation/revocation) is recorded in a SHA-256 hash-chained audit ledger so any post-hoc tampering can be cryptographically detected.

---

## Technology Stack

- **Frontend:** React, Vite, Tailwind CSS
- **Backend:** Node.js, Express.js
- **Database & Storage:** PostgreSQL with Supabase (Private Storage Buckets)
- **Authentication:** JWT + bcrypt password hashing
- **Audit Integrity:** SHA-256 hash chaining (`prev_hash` + canonical event payload)

---

## Phased Delivery Roadmap

### Phase 1 — Foundation & Environment Setup (Completed)
- Inspect and structure workspace (`frontend/`, `backend/`, `docs/`).
- Initialize React + Vite + Tailwind CSS dark-themed landing page.
- Initialize Node.js + Express backend with `helmet`, `cors`, and `GET /api/health`.
- Configure `.gitignore` and `.env.example` with zero hardcoded secrets.
- Establish baseline documentation (`DEVELOPMENT_PLAN.md`, `SECURITY_TESTS.md`, `AI_FIX_LOG.md`).
- Verify frontend dev/build and backend health-check endpoint locally.

### Phase 2A — Database Connectivity (Completed)
- Create environment loader (`backend/src/config/env.js`) reading `backend/.env` and validating `DATABASE_URL` URI syntax without logging secrets.
- Create reusable `pg.Pool` module (`backend/src/config/db.js`) with strict TLS certificate verification (`rejectUnauthorized: true`, `minVersion: 'TLSv1.2'`) and `testDatabaseConnection()` executing `SELECT 1 AS ok`.
- Add `GET /api/health/db` route (`backend/src/routes/health.routes.js`) returning HTTP `200` when connected and sanitized HTTP `503` when unavailable.
- Add Database Connectivity indicator to the frontend health dashboard (`frontend/src/App.jsx`).
- Add automated unit and integration tests (`backend/tests/health.db.test.js`) using `node --test`.

### Phase 2B — Secure PostgreSQL Database Schema (Completed)
- Version-controlled SQL migrations in `backend/migrations/`:
  - `001_create_vaulttrail_schema.sql`: creates `users`, `documents`, `document_permissions`, `sharing_links`, and `audit_logs` inside an explicit `BEGIN; ... COMMIT;` transaction with UUID primary keys, foreign keys, `CHECK` constraints, indexes, `updated_at` triggers, and an append-only mutation-prevention trigger on `audit_logs`.
  - `002_security_rls_and_privileges.sql`: enables Row-Level Security (RLS) on all tables (deny-by-default) and revokes table, sequence, and default privileges from `PUBLIC`, `anon`, and `authenticated`.
- Live database verification passed (`6` tables, `49` constraints, `26` indexes, `4` triggers, RLS enabled on all `6` tables, `anon` denied on all `5` sensitive tables).

### Phase 2C — Secure User Registration & Password Hashing (Completed)
- Password hashing and verification utility (`backend/src/utils/password.js`) enforcing `bcrypt` cost factor >= `12`, minimum `12`-character length, and bcrypt's `72`-byte UTF-8 limit.
- Strict Zod input validation (`backend/src/validators/auth.validator.js`) normalizing emails, rejecting disallowed fields (e.g., client-supplied `role`), and enforcing byte/length constraints.
- `POST /api/auth/register` (`backend/src/routes/auth.routes.js` + `backend/src/repositories/user.repository.js`) with `16kb` JSON body limit, per-IP registration rate limiting (`429`), parameterized SQL queries (`$1, $2, $3`), hardcoded `'Employee'` role, safe duplicate handling (`409` without account leakage), and zero `password_hash` exposure.
- Dark-themed registration UI (`frontend/src/components/RegisterForm.jsx`) integrated into `frontend/src/App.jsx`.

### Phase 2D — Secure Login, JWT Authentication & Session Invalidation (Completed)
- Added migration `003_create_user_sessions.sql` for revocable server-side sessions (`public.user_sessions`) with RLS enabled and `PUBLIC`/`anon`/`authenticated` privileges revoked.
- Implemented JWT utility (`backend/src/config/jwt.js`) enforcing explicit `HS256` algorithm, `issuer`, `audience`, and expiration validation without hardcoded static secrets.
- Implemented `HttpOnly`, `SameSite=Strict`, production `Secure` cookies (`backend/src/utils/cookies.js`), Double-Submit CSRF middleware (`requireCsrf`), and server-verified authentication middleware (`authenticate` in `backend/src/middleware/auth.middleware.js`).
- Implemented `POST /api/auth/login`, `GET /api/auth/me`, `GET /api/auth/csrf`, and `POST /api/auth/logout` with login rate limiting (`429`), constant-time mitigation for missing emails, generic auth errors (`401`), and atomic 5-failure / 15-minute account lockout (`423`).
- Added dark-themed `LoginForm` and `ProtectedDashboard` components in `frontend/src/`.

### Phase 2E — Role-Based Access Control (RBAC) (Completed)
- Central deny-by-default role and permission definitions (`backend/src/config/rbac.js`) for `Admin`, `Manager`, `Employee`, and `Auditor`.
- Reusable authorization middleware (`backend/src/middleware/rbac.middleware.js`): `requireRole()`, `requirePermission()`, and `preventSelfModification()` returning HTTP `401` when unauthenticated and HTTP `403` when lacking permissions or attempting self-modification.
- Admin-only user & role management routes (`backend/src/routes/admin.routes.js`: `GET /api/admin/users`, `PATCH /api/admin/users/:userId/role`, `PATCH /api/admin/users/:userId/status` with CSRF protection and immediate session revocation on deactivation) and role-gated RBAC endpoints (`backend/src/routes/rbac.routes.js`).
- Secure interactive Admin bootstrap CLI (`backend/src/db/bootstrapAdmin.js`, `npm.cmd run bootstrap:admin`) with zero hardcoded credentials and advisory lock enforcing single-admin bootstrap.
- Role-specific dashboard navigation, permission pills, and Admin user-management UI in `frontend/src/components/ProtectedDashboard.jsx` and `frontend/src/components/AdminUserManagement.jsx`.

### Phase 2F — Authentication & Authorization Security Validation (Completed)
- Audited authentication, JWT, CSRF, RBAC, and error-handling flows across all 10 security validation domains.
- Fixed identified security gaps:
  - Normalized UUID comparisons in `preventSelfModification()` (`rbac.middleware.js`) to prevent uppercase UUID bypasses.
  - Revoked all target-user sessions when an Admin updates a user's role (`admin.routes.js`) and rejected JWTs whose `role` claim no longer matches the user's database role (`auth.middleware.js`).
  - Enforced minimum 32-character CSRF token length in `requireCsrf` to resist weak-cookie-tossing forgery.
  - Added `Cache-Control: no-store` / `Pragma: no-cache` headers (`noStoreCache`) on `/api/auth`, `/api/admin`, and `/api/rbac`, and eliminated request-URL reflection from the `404` fallback handler (`app.js`).
- Added Phase 2F regression suite (`backend/tests/security.phase2f.test.js`) and verified all backend tests and frontend production build pass.

### Phase 3 — Private Document Vault (Completed)
- Integrated server-side private Supabase Storage client (`backend/src/config/storage.js`) using `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, and private bucket `vault-private` (never exposed to the frontend).
- Implemented binary signature & content validation (`backend/src/utils/fileValidator.js`) allowing PDF, DOCX (OOXML ZIP directory verification), TXT (UTF-8 / non-script), PNG, and JPEG up to `10 MB`, blocking executables, scripts, spoofed MIME types, and path traversal, and generating randomized `vault/<uuid>/<random>.<ext>` object paths.
- Implemented `POST /api/documents`, `GET /api/documents`, `GET /api/documents/:documentId`, `GET /api/documents/:documentId/verify`, and `GET /api/documents/:documentId/download` (`backend/src/routes/documents.routes.js` + `backend/src/repositories/document.repository.js`) enforcing authentication, CSRF, RBAC (`documents:upload` / `documents:read_own`), ownership/explicit `document_permissions`, orphan object cleanup on DB error, and SHA-256 integrity verification on download.
- Built dark-themed `DocumentsVault` UI (`frontend/src/components/DocumentsVault.jsx`) with real `XMLHttpRequest` upload progress, metadata drawer, SHA-256 integrity verification, and authenticated Blob downloads.

### Phase 4 — Secure Document Sharing, Permissions & Expiring Links (Implemented & Verified Live)
- Implemented `backend/src/validators/sharing.validator.js`, `backend/src/repositories/sharing.repository.js`, and `backend/src/routes/sharing.routes.js`.
- Enforced server-side document permission grants/revocations (`document_permissions` for `read`, `write`, `manage` access levels) with RBAC separation blocking `Auditor` from document sharing grants.
- Implemented expiring, max-access-capped, and revocable share links (`sharing_links`) storing only SHA-256 hashed tokens (`token_hash`) and returning HTTP `410 Gone` for expired, revoked, or exhausted links.
- Built `DocumentSharingModal.jsx`, `SecureSharingHub.jsx`, and `ShareAccessView.jsx` (`/?share=<token>` route) with Blob downloads.

### Phase 5 — Tamper-Evident Audit Trail (SHA-256 Hash Chaining) (Implemented & Verified Live)
- Implemented deterministic canonical JSON serialization (`backend/src/utils/auditHash.js`) and advisory-locked append-only ledger persistence (`backend/src/repositories/audit.repository.js` using `pg_advisory_xact_lock(90421099)`).
- Wired audit event recording (`backend/src/services/audit.service.js`) across authentication, lockout, RBAC admin updates, document vault uploads/downloads/tamper checks, and sharing actions with sensitive key redaction.
- Built `/api/audit/logs` and `/api/audit/verify` endpoints restricted to `Admin` and `Auditor` to detect `BROKEN_CHAIN_LINK` or `ENTRY_HASH_MISMATCH`.

### Phase 6 — Security Monitoring Dashboard & Anomaly Detection (Implemented & Verified Live)
- Added rule-based anomaly detection (`detectSuspiciousActivity()` in `backend/src/services/audit.service.js`) and `/api/audit/monitoring` endpoint telemetry.
- Built `SecurityMonitor.jsx` and `AuditLogsView.jsx` (available to `Admin` and `Auditor` roles) with chain verification banner, telemetry breakdown chart, anomaly alerts, and expandable audit log table.

### Phase 7 — Security Hardening, Dropbox UI Redesign, Theme Customizer & Tests (Implemented)
- Added `referrerPolicy: { policy: 'no-referrer' }` in Helmet (`backend/src/app.js`), `ErrorBoundary.jsx`, `ErrorPage.jsx`, Dropbox-inspired light-first SaaS redesign (`#0061FF` accent, Lucide icons, collapsible sidebar, List/Grid Vault), and 7-theme `ThemeContext.jsx` + `AppearanceSettings.jsx`.
- Verified `53/53` automated backend tests and React/Vite production build.

### Phase 8 — GitHub Documentation, CI & Live E2E Verification (Completed)
- Created GitHub-ready `README.md`, `SECURITY.md`, `.github/workflows/ci.yml`, `docs/screenshots/README.md`, `docs/ARCHITECTURE.md`, and `docs/DEPLOYMENT.md`.
- Resolved `DATABASE_URL` placeholder/auth setup (`test:db-auth`), restored `JWT_SECRET` and `SUPABASE_SERVICE_ROLE_KEY` (`configure:storage`), verified live migrations `001`–`003` + `verify:schema`, and completed full live E2E integration testing across Auth, Vault, Sharing, RBAC, Admin, and Audit Monitoring.
