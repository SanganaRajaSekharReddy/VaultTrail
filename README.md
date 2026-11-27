# VaultTrail — Secure Document Vault with Tamper-Evident Audit Trail

VaultTrail is a full-stack secure document management platform built with **server-side RBAC**, **private Supabase Storage**, **binary file signature validation**, **expiring & revocable sharing links**, an **append-only SHA-256 hash-chained audit ledger**, and a **Dropbox-inspired multi-theme workspace UI**.

**Live Application:** [https://vault-trail.vercel.app/](https://vault-trail.vercel.app/)

> **Verification Status:** Automated backend unit/integration tests (`53/53` with mocked DB/Storage) and the frontend production build pass, **and** live end-to-end integration tests against Supabase PostgreSQL (Session Pooler + strict TLS) and private Supabase Storage (`vault-private`) have been verified — see [Testing & Live Integration Status](#testing--live-integration-status) below.

---

## Core Features

- **Role-Based Dashboards & Deny-by-Default RBAC:** Tailored navigation and server-verified permissions for `Admin`, `Manager`, `Employee`, and `Auditor` roles, with strict separation of duties blocking `Auditor` accounts from document uploads or share grants and preventing Admin self-modification (`HTTP 403`).
- **Private Document Vault:** Authenticated upload, listing (List & Grid views), metadata inspection, on-demand SHA-256 verification, and authenticated Blob downloads with zero public bucket URLs.
- **Strict File Validation:** Allows PDF, DOCX, TXT, PNG, and JPEG up to `10 MB`; validates binary magic bytes, OOXML structure, and UTF-8 text integrity; blocks disguised executables (`MZ`, `ELF`, `Mach-O`, `#!`) and `<script>`/`<?php`/HTML payloads; and rolls back orphaned storage objects on DB errors.
- **Secure Sharing & Expiring Links:** Explicit per-user document grants (`read`, `write`, `manage`) plus cryptographically random 256-bit expiring share links stored strictly as SHA-256 `token_hash` values with max-download caps and immediate revocation (`HTTP 410 Gone`).
- **Tamper-Evident SHA-256 Audit Ledger:** Appends security and vault events in canonical sorted-key JSON order chained from `GENESIS_HASH` (`previous_hash -> entry_hash`) under PostgreSQL advisory locking (`pg_advisory_xact_lock`) and a `BEFORE UPDATE OR DELETE` append-only trigger.
- **Security Monitoring & User Administration:** Auditor/Admin telemetry dashboard tracking brute-force bursts, lockouts, denied RBAC/IDOR probes, hash failures, and chain verification status (`GET /api/audit/verify`), plus Admin user lifecycle controls.
- **Theme Customizer:** Live-switchable UI across 7 built-in themes, custom accent color picker with automatic contrast text adjustment, Light/Dark/System mode toggle, and non-sensitive `localStorage` persistence.

---

## Technology Stack

| Layer | Technologies |
|---|---|
| **Frontend** | React `19`, Vite `6`, Tailwind CSS `v4` (`@tailwindcss/vite`), Lucide React (`lucide-react`), React Context + CSS Custom Properties |
| **Backend API** | Node.js (ESM), Express `4.21`, Helmet `8`, CORS, Cookie Parser, Multer `2.5`, Zod `4` |
| **Authentication & Crypto** | `bcrypt` (`^6.0.0`, cost >= `12`), `jsonwebtoken` (`HS256`), Node `crypto` (SHA-256, `timingSafeEqual`), server-side `user_sessions` |
| **Database & Storage** | PostgreSQL (`pg` `^8.23.1`, strict TLS via Supabase Root CA + Row-Level Security), Supabase Storage (`@supabase/supabase-js` private bucket `vault-private`) |
| **CI / Testing** | Node built-in test runner (`node --test`), GitHub Actions ([`.github/workflows/ci.yml`](./.github/workflows/ci.yml)) |

---

## Architecture Diagram

```mermaid
flowchart LR
  Browser["Browser SPA (React 19 + ThemeContext + Tailwind v4)"] -->|"HttpOnly JWT + X-CSRF-Token"| API["Express API (Helmet + Rate Limiters + Zod + RBAC)"]
  API -->|"TLS + Parameterized SQL"| PG["PostgreSQL (RLS + user_sessions + documents + sharing_links)"]
  API -->|"Service Role Key (Server-Only)"| Storage["Supabase Private Bucket (vault-private)"]
  API -->|"pg_advisory_xact_lock + SHA-256 Chain"| Audit["audit_logs (previous_hash -> entry_hash, append-only trigger)"]
```

For database entity details and canonical hash computation rules, see [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md).

---

## Security Controls Summary

| Domain | Control Implemented |
|---|---|
| **Passwords** | `bcrypt` cost >= `12`, minimum `12` characters, `72`-byte UTF-8 rejection before hashing, masked CLI prompts (`bootstrap:admin`, `reset:admin-password`) |
| **Sessions & CSRF** | `HttpOnly; SameSite=Strict` JWT cookies (`Secure` in prod), DB-tracked `user_sessions` for logout/deactivation/role-change revocation, Double-Submit CSRF (`>= 32` chars, `timingSafeEqual`) |
| **Authorization** | Deny-by-default RBAC middleware (`401` unauthenticated, `403` unauthorized), IDOR ownership + permission checks, Admin self-modification blocks across UUID casing |
| **Storage & Sharing** | Private bucket only, randomized `vault/<uuid>/<random>.<ext>` keys, `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, hashed `token_hash` share links |
| **Audit & Headers** | `Referrer-Policy: no-referrer`, `Cache-Control: no-store` on sensitive routes, sensitive metadata redaction, canonical SHA-256 hash chain verification |

Full security analysis, responsible disclosure guidelines, and known limitations are documented in [SECURITY.md](./SECURITY.md).

---

## UI Themes & Theme Customizer

VaultTrail uses a centralized CSS variable system managed by [`ThemeContext.jsx`](./frontend/src/context/ThemeContext.jsx) and configured via the **Appearance Settings** modal ([`AppearanceSettings.jsx`](./frontend/src/components/AppearanceSettings.jsx)), accessible from the **Palette** icon in the top navigation bar on both public and authenticated workspace pages.

### Available Themes

| # | Theme | Mode | Default Accent | Visual Profile |
|---|---|---|---|---|
| 1 | **Dropbox Light** | Light | `#0061FF` | Default clean `#FFFFFF` canvas, `#F7F8FA` sidebar, `#1E1919` ink, crisp `#E5E7EB` hairlines |
| 2 | **Midnight Blue** | Dark | `#3B82F6` | Deep navy (`#0B1220` / `#111C33`) low-light workspace with cool slate typography |
| 3 | **Glass Dark** | Dark | `#38BDF8` | Charcoal base (`#0D1117`) with subtle translucent frosted cards and headers (`12px` blur) |
| 4 | **Emerald Green** | Dark | `#10B981` | Deep forest canvas (`#071510` / `#0E261E`) paired with emerald highlights |
| 5 | **Warm Beige** | Light | `#0061FF` | Warm paper surface (`#F7F3EB` / `#EFE9DD`) with dark espresso typography (`#26211B`) |
| 6 | **Pure Black** | Dark | `#3B82F6` | High-contrast OLED black (`#000000`) surfaces with neutral hairline borders |
| 7 | **System Default** | Dynamic | `#0061FF` | Automatically tracks OS `prefers-color-scheme` (`Dropbox Light` or `Midnight Blue`) |

### Customizer Capabilities
- **Visual Preview Cards:** Miniature thumbnails showing sidebar, card, and primary action contrast for all 7 themes.
- **Custom Accent Picker:** Preset swatches + native color picker (`<input type="color">`) that dynamically recalculates hover tints, focus rings, and accessible button text contrast (`#FFFFFF` vs `#1E1919`).
- **Light / Dark / System Toggle & Reset:** Quick color-mode switcher and one-click **Reset to default** restoring Dropbox Light (`#0061FF`).
- **Privacy-Safe Persistence:** Only `{ themeId, customAccent }` is saved to `localStorage` under `vaulttrail.appearance.v1`. Credentials and session tokens are never stored in `localStorage`.

---

## Installation & Local Setup

### Prerequisites
- Node.js `>= 20` (tested with Node `22` / CI targeting Node `22`)
- PostgreSQL / Supabase database + private Supabase Storage bucket (`vault-private`)

### 1. Configure Environment Variables
Copy placeholders from [`.env.example`](./.env.example) into `backend/.env` (never commit real `.env` files):

```ini
NODE_ENV=development
PORT=5000
FRONTEND_URL=http://localhost:5173
DATABASE_URL=postgresql://postgres.<project-ref>:<url-encoded-password>@aws-0-<region>.pooler.supabase.com:5432/postgres
JWT_SECRET=<64+-hex-character-random-secret>
SUPABASE_URL=https://<project-ref>.supabase.co
SUPABASE_SERVICE_ROLE_KEY=<service-role-secret-key>
SUPABASE_STORAGE_BUCKET=vault-private
```

### 2. Install Dependencies

```bash
# Backend
cd backend && npm install

# Frontend
cd ../frontend && npm install
```

*(On Windows PowerShell, use `npm.cmd install`.)*

### 3. Database Migrations, RLS Verification & First Admin Bootstrap

```bash
cd backend
npm run migrate
npm run verify:schema
npm run bootstrap:admin
```

### 4. Start Development Servers

```bash
# Terminal 1 — Backend API (http://localhost:5000)
cd backend && npm run dev

# Terminal 2 — Frontend SPA (http://localhost:5173, proxies /api -> localhost:5000)
cd frontend && npm run dev
```

---

## Testing & Live Integration Status

### Automated Verification (CI & Local)
- **Backend Automated Tests (`cd backend && npm test`):** Runs `node --test tests/*.test.js` (`53` test cases across password hashing, JWT/CSRF hardening, RBAC, Phase 2F adversarial checks, file signature validation, document vault, expiring share links, SHA-256 hash chaining, security monitoring, `configure:storage`, `test:db-auth`, and Admin CLI flows).
  - **Scope Note:** Automated unit/HTTP suite tests mock database repositories and Storage calls so CI runs offline deterministically without secrets.
- **Frontend Production Build (`cd frontend && npm run build`):** Bundles React 19 + Tailwind CSS v4 + Lucide UI (`vite build`).
- **GitHub Actions CI:** Automatically runs both checks on pushes and pull requests to `main` / `master` ([`.github/workflows/ci.yml`](./.github/workflows/ci.yml)).

### Live Integration Verification (Verified Against Supabase)
- **PostgreSQL & Schema (`SELECT 1`, `migrate`, `verify:schema`):** Verified live over Session Pooler with strict TLS (`prod-ca-2021.crt`, `rejectUnauthorized: true`). Migrations `001`–`003` applied with matching SHA-256 checksums, RLS enabled on all `7` tables, `4` triggers active (`trg_audit_logs_append_only`), and `anon` denied across all `6` sensitive tables.
- **Supabase Private Storage (`vault-private`):** Verified `isPublic: false`, live document upload (`201`), live SHA-256 verification & authenticated download (`200` with exact byte match), and disposable file cleanup.
- **Live Auth, RBAC, Sharing, Admin & Audit E2E (Disposable Test Accounts):** Verified live registration, `HttpOnly` + CSRF login/logout revocation, IDOR protection (`403`), per-user permission grants/revocations (`201 -> 200 -> 403`), sharing link download caps (`200 -> 410`), revocation (`410`), expiration (`410`), Admin user/role management with self-edit block (`403`) and role-change/deactivation session revocation (`401`), Auditor isolation (`403` on Vault / `200` on Audit & Monitoring), and live SHA-256 hash chain verification (`verified`). All disposable test objects and accounts were cleaned up/deactivated with `audit_logs` preserved.
- **Note on Existing Accounts:** Existing `Admin` and `Employee` account passwords were preserved untouched; Admin API & Auditor HTTP checks used temporary role elevation/restoration solely on a freshly created disposable test account (`is_active = FALSE` after test). Interactive Playwright/UI smoke checks across all 7 themes in a headless browser have not been automated yet.

---

## Project Screenshots

> All published screenshots below were security-reviewed to confirm zero exposed passwords, API keys, personal emails, or active share tokens. See [the screenshot audit index](./docs/screenshots/README.md) for details on excluded captures.

### 1. Public Landing & Security Architecture
Overview page presenting real-time API/database connectivity diagnostics, core security pillars, and the server-enforced RBAC role model (shown in the **Warm Beige** theme with a custom accent).

![VaultTrail Security Architecture Overview](./docs/screenshots/landing-security-architecture.png)

### 2. Role-Based Employee Dashboard
Dropbox-inspired authenticated workspace featuring a collapsible left sidebar, global search bar, live database status indicator, theme switcher, and least-privilege role capabilities (`Employee`).

![VaultTrail Employee Dashboard](./docs/screenshots/employee-dashboard-warm-beige.png)

### 3. Private Documents Vault
Authenticated file management interface displaying verified document type, size, SHA-256 digest prefix, and controls for metadata inspection, integrity verification, secure sharing, and private downloads.

![VaultTrail Documents Vault List](./docs/screenshots/documents-vault-list.png)

### 4. Automated GitHub Actions CI
Continuous integration workflow automatically executing the backend test suite and frontend production build on repository pushes and pull requests.

![VaultTrail GitHub Actions CI](./docs/screenshots/github-actions-ci-passing.png)

---

## Screenshots & Documentation Index

- **Screenshot Index & Security Audit:** [`docs/screenshots/README.md`](./docs/screenshots/README.md)
- **Security Policy & Limitations:** [`SECURITY.md`](./SECURITY.md)
- **Architecture Specification:** [`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md)
- **Production Deployment Guide:** [`docs/DEPLOYMENT.md`](./docs/DEPLOYMENT.md)
- **Security Test Matrix:** [`docs/SECURITY_TESTS.md`](./docs/SECURITY_TESTS.md)
- **Development Roadmap:** [`docs/DEVELOPMENT_PLAN.md`](./docs/DEVELOPMENT_PLAN.md)
- **Engineering & Fix Log:** [`docs/AI_FIX_LOG.md`](./docs/AI_FIX_LOG.md)
