# VaultTrail — Security Tests & Verification Matrix

This document tracks security test cases across all development phases. Each test records expected security behavior, verification steps, and pass/fail status.

---

## Phase 1 Baseline Security Checks

| ID | Category | Test Case | Expected Result | Status |
|---|---|---|---|---|
| SEC-P1-01 | Secrets Hygiene | Scan repository for hardcoded passwords, API keys, or tokens | Zero secrets present in source code or `.env.example` | Passed |
| SEC-P1-02 | Git Hygiene | Verify `.gitignore` excludes `.env`, `.env.local`, and `node_modules` | Sensitive and generated files are ignored by Git | Passed |
| SEC-P1-03 | HTTP Security Headers | Request `GET /api/health` and inspect headers | `helmet` headers present (e.g., `X-Content-Type-Options: nosniff`, `X-Frame-Options`) | Passed |
| SEC-P1-04 | Information Disclosure | Inspect `GET /api/health` response body | Returns only non-sensitive metadata (`status`, `service`, `version`, `environment`, `timestamp`, `uptimeSeconds`) | Passed |
| SEC-P1-05 | CORS Policy | Check Express CORS configuration | Only configured `FRONTEND_URL` origin is allowed | Passed |

---

## Phase 2A Database Connectivity Security Checks

| ID | Category | Test Case | Expected Result | Observed Result | Status |
|---|---|---|---|---|---|
| SEC-P2A-01 | TLS Enforcement | Verify `buildSslConfig()` and `buildPoolConfig()` certificate settings | `rejectUnauthorized: true` and `minVersion: 'TLSv1.2'` enforced | Verified via automated tests (`npm.cmd test`: 2 assertions passed) | Passed |
| SEC-P2A-02 | Config Validation | Pass missing or malformed `DATABASE_URL` to `buildPoolConfig()` | Throws sanitized `DB_CONFIG_INVALID` error without logging URI | Verified via automated test (`npm.cmd test`) | Passed |
| SEC-P2A-03 | DB Health (Connected) | Call `GET /api/health/db` when `SELECT 1` succeeds | Returns HTTP `200` with `{ status: 'ok', database: 'connected', latencyMs, timestamp }` | Verified via automated integration test (`npm.cmd test`: HTTP `200`, `nosniff` header) | Passed |
| SEC-P2A-04 | DB Health (Unavailable / Error Leakage) | Call `GET /api/health/db` when DB throws error containing URI/password | Returns HTTP `503` with generic message; zero credentials, hostnames, or SQL error codes leaked | Verified via automated integration test (`npm.cmd test`: HTTP `503`, zero sensitive strings in body) and live server probe (`503` when `backend/.env` absent) | Passed |
| SEC-P2A-05 | Live DB Connection (`SELECT 1`) | Probe `GET /api/health/db` against configured `backend/.env` | Returns HTTP `200` when valid `DATABASE_URL` is configured in `backend/.env` | TLS verified (`prod-ca-2021.crt`, `rejectUnauthorized: true`); blocked on `28P01 password authentication failed` from `backend/.env` (live endpoint safely returned HTTP `503`) | Blocked (`28P01` in `backend/.env`) |
| SEC-P2A-06 | Secrets & Git Hygiene | Verify `*.env` / `backend/.env` ignored by Git and absent from frontend code | No `.env` files tracked by Git; no `DATABASE_URL` references in `frontend/` | Verified via `git status --short -uall` and `git check-ignore` | Passed |

---

## Phase 2B Database Schema & Access Hardening Checks

| ID | Category | Test Case | Expected Result | Observed Result | Status |
|---|---|---|---|---|---|
| SEC-P2B-01 | Transactional Non-Destructive DDL | Inspect SQL migrations for `BEGIN`/`COMMIT` and absence of `DROP TABLE`/`TRUNCATE`/`DELETE FROM` | All migrations run inside transactions with no destructive statements | Verified by automated test (`npm.cmd test`: 14/14 tests passed) | Passed |
| SEC-P2B-02 | Schema & RBAC Constraints | Verify `users`, `documents`, `document_permissions`, `sharing_links`, `audit_logs`, 4 roles, `password_hash`, SHA-256 fields, and `previous_hash`/`entry_hash` | All 5 tables, UUID PKs, FKs, role checks, and hex hash constraints exist | Verified by automated SQL structure tests (`npm.cmd test`) | Passed |
| SEC-P2B-03 | Append-Only Audit Protection | Verify `audit_logs` has `BEFORE UPDATE OR DELETE` trigger blocking mutations | `UPDATE` and `DELETE` on `audit_logs` raise an exception | Verified in live DB (`verify:schema`: `trg_audit_logs_append_only` present) | Passed |
| SEC-P2B-04 | Deny-by-Default RLS & Anon Block | Enable RLS on all tables and revoke privileges from `PUBLIC` (unquoted), `anon`, `authenticated` | `anon` and `authenticated` cannot read/write sensitive tables | Verified in live DB (`verify:schema`: RLS enabled on all 6 tables, `anon` denied on all 5 sensitive tables) | Passed |
| SEC-P2B-05 | Migration Integrity & Rollback | Test `runMigrations()` idempotency, checksum mismatch rejection, and `ROLLBACK` on SQL failure | Re-running skips applied files; edited applied SQL throws checksum error; broken SQL rolls back | Verified via automated tests (`npm.cmd test`) and live migration run | Passed |

---

## Phase 2C User Registration & Password Hashing Security Checks

| ID | Category | Test Case | Expected Result | Observed Result | Status |
|---|---|---|---|---|---|
| SEC-P2C-01 | Password Hashing | Hash password with `bcrypt` cost >= `12`, min `12` chars, and `72`-byte UTF-8 boundary | Hash starts with `$2b$12$`; >72-byte inputs rejected even when `.length <= 72` | Verified via `npm.cmd test` (`getBcryptCost`, `hashPassword`, `verifyPassword`) | Passed |
| SEC-P2C-02 | Input Validation & Normalization | Send short password, >72-byte password, invalid email, blank name, or uppercase email | Invalid payloads return `400`; valid email is trimmed and lowercased | Verified via `npm.cmd test` | Passed |
| SEC-P2C-03 | Privilege Escalation Prevention | Submit `role: 'Admin'`, `'Manager'`, or `'Auditor'` to `POST /api/auth/register` | Rejected with `400` by strict Zod schema; repository hardcodes `'Employee'` | Verified via `npm.cmd test` | Passed |
| SEC-P2C-04 | Duplicate Account Enumeration Protection | Trigger PostgreSQL `23505` duplicate email constraint | Returns HTTP `409` with generic message; omits email, constraint name, and role | Verified via `npm.cmd test` | Passed |
| SEC-P2C-05 | SQL Injection Prevention | Submit SQLi-like payload (`Robert'); DROP TABLE users;--`) | Parameterized query (`$1, $2, $3`) binds input safely without interpolating SQL | Verified via `npm.cmd test` | Passed |
| SEC-P2C-06 | Hash & Secret Non-Disclosure | Inspect `201` response and `500` error response | `passwordHash`/`password_hash` omitted; `500` returns generic error | Verified via `npm.cmd test` | Passed |
| SEC-P2C-07 | Rate Limiting & Body Limit | Exceed rate limit and send >`16kb` JSON payload | Rate limit returns `429` with `Retry-After`; >`16kb` body returns `413` | Verified via `npm.cmd test` | Passed |

---

## Phase 2D Secure Login, JWT & Session Security Checks

| ID | Category | Test Case | Expected Result | Observed Result | Status |
|---|---|---|---|---|---|
| SEC-P2D-01 | JWT Algorithm & Tampering | Verify `verifyAccessToken()` with `alg=none`, tampered payload, wrong secret, and expired JWT | All invalid/tampered/expired tokens are rejected (`HS256`, `iss`, `aud` enforced) | Verified via automated test (`npm.cmd test`) | Passed |
| SEC-P2D-02 | Cookie & Secret Hardening | Check `HttpOnly`, `SameSite=Strict`, production `Secure`, and missing/short `JWT_SECRET` in production | `HttpOnly` + `SameSite=Strict` set; prod requires `Secure` and >=32-char `JWT_SECRET` | Verified via automated test (`npm.cmd test`) | Passed |
| SEC-P2D-03 | Invalid Credentials | Login with unknown email or wrong password | Generic HTTP `401` (`Invalid email or password.`) without enumerating accounts | Verified via automated test (`npm.cmd test`) | Passed |
| SEC-P2D-04 | Account Lockout | Trigger 5 consecutive failed logins, then retry with correct password | 5th failure locks account (`423`); 6th attempt with valid password stays blocked (`423`) | Verified via automated test (`npm.cmd test`) | Passed |
| SEC-P2D-05 | CSRF Protection | Call `POST /api/auth/logout` with valid auth cookie but missing/wrong `X-CSRF-Token` | Returns HTTP `403` and keeps session unrevoked until valid CSRF header is supplied | Verified via automated test (`npm.cmd test`) | Passed |
| SEC-P2D-06 | Server-Side Session Invalidation | Call `POST /api/auth/logout` with valid CSRF token, then replay captured JWT cookie on `GET /api/auth/me` | Logout revokes session (`200`); replayed JWT returns `401` | Verified via automated test (`npm.cmd test`) | Passed |
| SEC-P2D-07 | Login Rate Limiting | Exceed configured login attempts per IP | Returns HTTP `429` with `Retry-After` header | Verified via automated test (`npm.cmd test`) | Passed |
| SEC-P2D-08 | Existing DB Hash Integrity | Inspect `public.users` password hashes without displaying values | Existing rows hold valid 60-char `$2b$12$` bcrypt hashes | Verified directly against live DB (`validBcryptCost12Plus: true` on all existing rows) | Passed |

---

## Phase 2E Role-Based Access Control (RBAC) Security Checks

| ID | Category | Test Case | Expected Result | Observed Result | Status |
|---|---|---|---|---|---|
| SEC-P2E-01 | Deny-by-Default Model | Query `getPermissionsForRole()` / `hasPermission()` with unknown or null roles | Returns empty permissions (`[]`) and `false` | Verified via automated test (`npm.cmd test`) | Passed |
| SEC-P2E-02 | Unauthenticated Access | Call `/api/rbac/*` and `/api/admin/*` routes without valid JWT session | Returns HTTP `401 Unauthorized` | Verified via automated test (`npm.cmd test`) | Passed |
| SEC-P2E-03 | Privilege Escalation & Role Boundaries | `Employee`, `Manager`, and `Auditor` call Admin endpoints or cross-role endpoints | Returns HTTP `403 Forbidden`; registration stays hardcoded `'Employee'` | Verified via automated test (`npm.cmd test`) | Passed |
| SEC-P2E-04 | Self-Modification Prevention | Admin calls `PATCH /api/admin/users/:selfId/role` or `/status` | Blocked with HTTP `403 Forbidden` | Verified via automated test (`npm.cmd test`) | Passed |
| SEC-P2E-05 | Account Deactivation Revocation | Admin deactivates another user via `PATCH /api/admin/users/:id/status` | Immediately revokes all active user sessions; subsequent `/api/auth/me` returns `401` | Verified via automated test (`npm.cmd test`) | Passed |
| SEC-P2E-06 | Secure Admin Bootstrap | Run `bootstrapFirstAdmin()` when `admin_count = 0`, then re-run | Creates first Admin with bcrypt cost >= `12`; second run aborts (`ADMIN_ALREADY_EXISTS`) | Verified via automated test (`npm.cmd test`) | Passed |
| SEC-P2E-07 | Phase 2D Session Persistence & Logout | Verify sequential `/api/auth/me` + `/api/rbac/permissions` calls, then `POST /api/auth/logout` | Sequential authenticated requests return `200`; post-logout replay returns `401` | Verified via automated test (`npm.cmd test`) | Passed |

---

## Phase 2F Authentication & Authorization Validation Checks

| ID | Category | Test Case | Expected Result | Observed Result | Status |
|---|---|---|---|---|---|
| SEC-P2F-01 | SQL Injection Protection | Submit SQLi payloads in login/admin inputs and verify parameterized SQL | Invalid emails/UUIDs rejected (`400`); repository queries bind `$1`, `$2` parameters | Verified via automated tests (`npm.cmd test`) | Passed |
| SEC-P2F-02 | JWT Tampering, Expiry & Stale Role | Test tampered signature, `alg=none`, expired JWT, and JWT with stale `role` claim | All rejected (`401`) and cookie cleared | Verified via automated tests (`npm.cmd test`) | Passed |
| SEC-P2F-03 | CSRF Protection | Test missing `X-CSRF-Token`, mismatched token, and weak `<32`-char cookie-tossing token | Rejected with `403 Forbidden` across `/logout` and `/api/admin/*` | Verified via automated tests (`npm.cmd test`) | Passed |
| SEC-P2F-04 | Brute-Force & Lockout | Trigger 5 consecutive failed logins + exceed login rate limit | Locks account for 15 min (`423`) and enforces IP rate limit (`429`) | Verified via automated tests (`npm.cmd test`) | Passed |
| SEC-P2F-05 | Privilege Escalation Prevention | Client-supplied `role: 'Admin'` on `/register`; `Employee` calling `/api/admin/users` | Registration returns `400`; Employee-to-Admin returns `403 Forbidden: insufficient role permissions.` | Verified via live check and automated tests (`npm.cmd test`) | Passed |
| SEC-P2F-06 | Unauthorized API Access | Call `/api/auth/me`, `/api/auth/logout`, `/api/rbac/*`, `/api/admin/*` unauthenticated | Returns `401 Unauthorized` | Verified via automated tests (`npm.cmd test`) | Passed |
| SEC-P2F-07 | Session Expiration & Logout Revocation | Revoke session on `/logout` or role change; expire session server-side | Subsequent requests return `401` immediately | Verified via automated tests (`npm.cmd test`) | Passed |
| SEC-P2F-08 | Admin Self-Modification Prevention | Admin calls `/api/admin/users/<UPPERCASE_SELF_ID>/role` or `/status` | Blocked with `403 Forbidden` regardless of UUID casing | Verified via automated regression tests (`npm.cmd test`) | Passed |
| SEC-P2F-09 | Manager & Auditor Enforcement | Cross-test `/api/rbac/manager/overview` and `/api/rbac/audit/overview` across all 4 roles | Strictly `200` for authorized roles and `403` for unauthorized roles | Verified via automated tests (`npm.cmd test`) | Passed |
| SEC-P2F-10 | Information Leakage & Cache Hardening | Inspect `Cache-Control: no-store`, `404` non-reflection, and `500` generic errors | `no-store` set on auth/RBAC/admin; `404` does not reflect URL; no secrets/hashes leaked | Verified via automated tests (`npm.cmd test`) | Passed |

---

## Phase 3 Private Document Vault Security Checks

| ID | Category | Test Case | Expected Result | Observed Result | Status |
|---|---|---|---|---|---|
| SEC-P3-01 | File Signature & Executable Blocking | Upload disguised PE (`MZ`), ELF, `#!` script, HTML `<script>` in `.txt`, plain ZIP as `.docx`, and MIME mismatch | Rejected (`400`) by `validateDocumentUpload()` | Verified via automated tests (`npm.cmd test`) | Passed |
| SEC-P3-02 | Size & Path Traversal Limits | Upload `> 10 MB` file and `../../etc/passwd.txt` filename | Rejected with `413` (oversized) and `400` (traversal) | Verified via automated tests (`npm.cmd test`) | Passed |
| SEC-P3-03 | Private Storage & Orphan Rollback | Simulate DB insert failure after private storage upload; verify storage config fail-closed | Uploaded storage object is removed cleanly; missing storage env throws `503` (`STORAGE_CONFIG_INVALID`) | Verified via automated tests (`npm.cmd test`) | Passed |
| SEC-P3-04 | IDOR & RBAC Separation | `Employee B` requests `Employee A`'s document; `Auditor` attempts document upload/list; unauthenticated request | `Employee B` receives `403`; `Auditor` receives `403`; unauthenticated receives `401` | Verified via automated tests (`npm.cmd test`) | Passed |
| SEC-P3-05 | SHA-256 Integrity & Safe Download | Tamper private storage bytes after upload, then call `/verify` and `/download` | `/verify` reports `integrity: 'tampered'`; `/download` aborts (`500`); valid download sets `attachment`, `nosniff`, `no-store` | Verified via automated tests (`npm.cmd test`) | Passed |
| SEC-P3-LIVE-STG | Live Supabase Storage Bucket & RW | Call `getBucket('vault-private')`, upload, download + SHA-256 verify, and delete test file | `isPublic: false`; upload, download SHA-256 match, and cleanup succeed | Verified live (`isPublic: false`, `58` bytes uploaded, SHA-256 matched, object removed cleanly) | Passed |
| SEC-P3-LIVE-DB | Live PostgreSQL & Phase 3 E2E | Run live `SELECT 1`, confirm `001`–`003` applied, and run live `/api/documents` E2E against DB + `vault-private` | `SELECT 1` succeeds, `003` applied, live upload/SHA-256/download/IDOR pass | Verified live (`GET /api/health/db` `200`, `7` RLS tables, upload `201`, verify `verified`, download exact match, IDOR `403`, disposable cleanup) | Passed (Live) |

---

## Phase 4 Secure Document Sharing & Revocation Security Checks

| ID | Category | Test Case | Expected Result | Observed Result | Status |
|---|---|---|---|---|---|
| SEC-P4-01 | Document Permission Boundaries | Grant `read`/`write`/`manage` permissions via owner; verify unauthorized user or `Auditor` cannot grant or receive document access | Owner/manager grant succeeds (`201`); non-owner or `Auditor` rejected (`403` / `400`) | Verified via mocked automated tests (`sharing.phase4.test.js`) | Passed (Mocked DB) |
| SEC-P4-02 | Expiring Share Links (`token_hash`) | Create expiring link; verify raw token is hashed with SHA-256 and never stored plaintext | DB receives `token_hash` only; active link previews (`200`) and streams with verified SHA-256 | Verified via mocked automated tests (`sharing.phase4.test.js`) | Passed (Mocked DB) |
| SEC-P4-03 | Expired, Exhausted & Revoked Links | Access expired link, max-access-exhausted link, or manually revoked link | Returns HTTP `410 Gone` and prevents download | Verified via mocked automated tests (`sharing.phase4.test.js`) | Passed (Mocked DB) |
| SEC-P4-04 | CSRF & RBAC on Sharing Endpoints | Call grant/revoke share endpoints without CSRF or as `Auditor` | Rejected with `403 Forbidden` | Verified via mocked automated tests (`sharing.phase4.test.js`) | Passed (Mocked DB) |

---

## Phase 5 & Phase 6 Tamper-Evident Audit Chain & Security Monitoring Checks

| ID | Category | Test Case | Expected Result | Observed Result | Status |
|---|---|---|---|---|---|
| SEC-P5-01 | Canonical JSONB & Genesis Chain | Append sequential audit events with out-of-order JSONB metadata keys | `previous_hash` links cleanly from `GENESIS_HASH`; `verifyAuditLogChain()` reports valid | Verified via mocked automated tests (`audit.monitoring.phase5_6.test.js`) | Passed (Mocked DB) |
| SEC-P5-02 | Tamper & Deletion Detection | Modify a historical row payload or delete an intermediate row | `verifyAuditLogChain()` fails closed and pinpoints `ENTRY_HASH_MISMATCH` / `BROKEN_CHAIN_LINK` | Verified via mocked automated tests (`audit.monitoring.phase5_6.test.js`) | Passed (Mocked DB) |
| SEC-P5-03 | Audit Metadata Secret Redaction | Record audit event containing `password`, `token`, `secret`, `cookie`, `jwt`, or DB key fields | Sensitive fields redacted (`[REDACTED]`) before hashing and storage | Verified via mocked automated tests (`audit.monitoring.phase5_6.test.js`) | Passed (Mocked DB) |
| SEC-P6-01 | Audit & Monitoring RBAC + Alerts | Access `/api/audit/*` as `Employee`/`Manager`/`Auditor`/`Admin`; trigger brute-force/tamper bursts | `Employee`/`Manager` receive `403`; `Auditor`/`Admin` receive `200` telemetry & anomaly alerts | Verified via mocked automated tests (`audit.monitoring.phase5_6.test.js`) | Passed (Mocked DB) |
| SEC-P46-LIVE | Live PostgreSQL E2E (Phases 2D–6) | Run `SELECT 1`, `verify:schema`, and live Sharing/Admin/Auditor/Audit E2E against live Supabase | Live DB accepts queries, enforces RLS/RBAC, expiring/revoked shares return `410`, audit chain verified | Verified live (`test:db-auth` passed, `verify:schema` passed, grants/revokes, max-use/revoked/expired links `410`, Admin/Auditor RBAC + revocations `401`, audit chain `verified`) | Passed (Live) |
