# VaultTrail Production Deployment Guide

## 1. Pre-Deployment Security Checklist

- [ ] **PostgreSQL Credentials & Migrations:** Confirm live `DATABASE_URL` connects with TLS (`prod-ca-2021.crt`, `rejectUnauthorized: true`) and run `npm.cmd run migrate` + `npm.cmd run verify:schema` to ensure migrations `001`–`003` and RLS are active.
- [ ] **Strong `JWT_SECRET`:** Set a unique 64+ hex character random `JWT_SECRET` in the server environment (production fails closed if `JWT_SECRET` is missing or `< 32` chars).
- [ ] **HTTPS & Cookies:** Serve both frontend and backend over HTTPS, set `NODE_ENV=production` (automatically enables `Secure` cookie flag on `vaulttrail_access_token` and `vaulttrail_csrf_token`), and configure `FRONTEND_URL` to the exact HTTPS frontend origin.
- [ ] **Supabase Private Bucket:** Confirm `vault-private` has **Public bucket = OFF** and zero permissive `anon` / `authenticated` Storage policies. Keep `SUPABASE_SERVICE_ROLE_KEY` strictly on the backend server.
- [ ] **First Admin Bootstrap:** Run `npm.cmd run bootstrap:admin` once in a secure shell to provision the initial `Admin` account.
- [ ] **Rate Limiting for Multi-Instance Deployments:** If running more than 1 backend replica, replace the in-memory `rateLimit.js` store with a shared Redis store.
- [ ] **Malware Scanning (Optional Future Hardening):** Current upload validation checks binary signatures, structure, and size (`<= 10 MB`); integrate an AV scanner (e.g., ClamAV) if required by compliance policy.

---

## 2. Build & Runtime Commands

### Frontend Static Build (`frontend/`)
```powershell
npm.cmd ci
npm.cmd run build
# Output directory: frontend/dist/
```
Set `VITE_API_BASE_URL` if the API is hosted on a separate subdomain (with matching CORS `FRONTEND_URL` on the backend), or route `/api/*` via a reverse proxy on the same domain so `SameSite=Strict` cookies operate first-party.

### Backend Server (`backend/`)
```powershell
npm.cmd ci --omit=dev
npm.cmd run migrate
npm.cmd start
```

### Post-Deploy Verification
1. `GET /api/health` → HTTP `200` (`status: "ok"`)
2. `GET /api/health/db` → HTTP `200` (`database: "connected"`)
3. Sign in as bootstrapped `Admin` → confirm `Security & Audit` tab shows `Integrity Status: VERIFIED`.
