# VaultTrail Screenshot Index & Security Audit

This directory stores visual captures for VaultTrail. Every screenshot is inspected prior to publication for **passwords, API keys, personal emails, active sharing tokens, and confidential content**.

> **Git Safety Rule:** Files prefixed with `flagged-*` contain sensitive test artifacts (personal email addresses or share link tokens) and are **excluded from `README.md`** and ignored by `.gitignore` so they are not published accidentally.

---

## Published Screenshots (Verified Safe)

| Filename | Page / Feature | Theme / Context | Security Audit |
|---|---|---|---|
| [`landing-security-architecture.png`](./landing-security-architecture.png) | Public Landing — Security Architecture & Server-Enforced Role Model | Warm Beige + custom accent (`API Online`, `DB Connected`) | **Safe** — no emails, credentials, or tokens |
| [`employee-dashboard-warm-beige.png`](./employee-dashboard-warm-beige.png) | Employee Dashboard & Collapsible Workspace Shell | Warm Beige (`Employee`, `3 perms`, `DB Connected`) | **Safe** — display handle only; no email or secrets |
| [`documents-vault-list.png`](./documents-vault-list.png) | Documents Vault (List View, SHA-256 Prefix, Vault Controls) | Warm Beige | **Safe** — filename + truncated hash only; no contents, email, or keys |
| [`github-actions-ci-passing.png`](./github-actions-ci-passing.png) | GitHub Actions CI (`Backend Automated Tests` & `Frontend Production Build`) | GitHub Actions dark UI | **Safe** — public repo CI output only |

---

## Flagged & Excluded Screenshots (Do Not Publish)

| Local Filename | Visual Content | Security Issue Flagged | Remediation Before Re-Capture |
|---|---|---|---|
| `flagged-login-email-exposed.png` | Sign-in form (`Warm Beige`) | Exposes a personal Gmail address in the email input field | Use a synthetic placeholder like `demo.employee@example.com` |
| `flagged-sharing-email-exposed.png` | Secure Sharing Team Member Access | Exposes personal Gmail address under granted permissions | Grant test access to a disposable `@example.com` demo address |
| `flagged-share-token-and-email-exposed.png` | Secure Sharing Link Generation & Links List | Exposes live 64-character share link URL (`?share=...`) for an `Active` link AND a personal Gmail address | Revoke link before capture or blur/redact token + use synthetic `@example.com` email |
| `flagged-share-preview-token-exposed.png` | Public Share Access Preview (`0 / 1` downloads used) | Exposes active 64-char share token in browser URL bar and token input box | Mask token string and URL bar before capture |
| `flagged-share-expired-token-exposed.png` | Public Share Link Exhausted / Revoked `410` Alert | Displays share token string in URL bar/input and downloaded personal resume filename | Mask token and use a generic `Sample-Policy.pdf` test document |
| `flagged-appearance-modal-partial-email.png` | Appearance Settings Theme Customizer Modal (7 themes + `#850000` accent) | Partial personal email address visible behind modal backdrop (`Team Member Access` card) | Open Appearance Settings from Landing or Employee Dashboard home (no emails on screen) |

---

## Remaining Sanitized Screenshots Checklist

Capture clean, sanitized replacements (using `@example.com` accounts and generic `Sample-Policy.pdf` filenames) for these remaining views:

- [ ] `login-page.png` — Split SaaS sign-in screen (with synthetic `@example.com` email)
- [ ] `register-page.png` — Registration form showing 12-char and 72 UTF-8 byte validation
- [ ] `appearance-settings-modal.png` — Theme Customizer showing all 7 theme thumbnails over a clean background
- [ ] `secure-sharing-sanitized.png` — Team permissions & expiring share link panel without exposed real emails/active tokens
- [ ] `share-access-expired.png` — Public `?share=<redacted>` expired/revoked `410` view
- [ ] `admin-dashboard.png` & `user-management.png` — Admin workspace & User/Role directory
- [ ] `audit-logs-expanded.png` & `security-monitoring.png` — Hash-chained Audit Ledger and Telemetry Charts
- [ ] `theme-midnight-blue.png`, `theme-glass-dark.png`, `theme-emerald-green.png`, `theme-pure-black.png` — Dark theme showcase captures
