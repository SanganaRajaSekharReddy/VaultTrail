# VaultTrail Screenshot Checklist

Place sanitized PNG/WebP screenshots inside this directory (`docs/screenshots/`) before publishing screenshots in `README.md`.

> **Sanitization Rule:** Before capturing screenshots, verify that no `.env` contents, raw connection URIs, internal tokens, share URLs with live tokens, or real user credentials appear in the viewport or browser DevTools.

## Core Pages & Flows

- [ ] `01-landing-dropbox-light.png` — Public landing page (`Overview`), live `/api/health` + `/api/health/db` diagnostic card, and RBAC matrix
- [ ] `02-login-page.png` — Split SaaS sign-in page with CSRF/cookie security context
- [ ] `03-register-page.png` — Registration form showing live 12-char and 72 UTF-8 byte indicators
- [ ] `04-admin-dashboard.png` — Admin workspace overview with collapsible left sidebar and top navigation bar
- [ ] `05-documents-vault-list.png` — Documents Vault in List view with upload panel and SHA-256 fingerprints
- [ ] `06-documents-vault-grid.png` — Documents Vault in Grid view with type filter active
- [ ] `07-secure-sharing-modal.png` — Per-document team permissions and expiring share link controls
- [ ] `08-share-access-view.png` — Public `?share=<token>` verification and download page
- [ ] `09-audit-logs-expanded.png` — Audit Logs view showing `previous_hash -> entry_hash` and expanded metadata drawer
- [ ] `10-security-monitoring.png` — Security Monitoring telemetry cards, event distribution chart, and hash chain banner
- [ ] `11-user-management.png` — Admin User & Role Management table with self-edit safeguard indicator
- [ ] `12-error-page.png` — Clean 404 / 403 / 503 error recovery state

## Theme Customizer Previews

- [ ] `theme-01-appearance-modal.png` — Appearance Settings modal opened from top-bar Palette trigger
- [ ] `theme-02-dropbox-light.png` — Default Dropbox Light theme (`#FFFFFF` / `#0061FF`)
- [ ] `theme-03-midnight-blue.png` — Midnight Blue dark theme
- [ ] `theme-04-glass-dark.png` — Glass Dark subtle frosted-surface theme
- [ ] `theme-05-emerald-green.png` — Emerald Green dark theme
- [ ] `theme-06-warm-beige.png` — Warm Beige theme
- [ ] `theme-07-pure-black.png` — Pure Black OLED theme
- [ ] `theme-custom-accent.png` — Custom accent color applied across sidebar, buttons, and brand mark
