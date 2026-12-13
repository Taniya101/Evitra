# Security Policy

EviTra handles digital evidence, so security is a core requirement, not an add-on.
The full threat model is in [DESIGN.md §10](DESIGN.md#10-security-architecture).

## Summary of protections

- **Authentication:** invite-only accounts, Argon2id password hashing, mandatory TOTP 2FA, admin-issued recovery links.
- **Authorization:** role permissions *and* case assignment checked server-side on every request;
  four-eyes approval for reports and disposal.
- **Sessions:** server-side, revocable; cookies are `HttpOnly`, `Secure`, `SameSite=Lax`; CSRF tokens on all forms.
- **Evidence:** per-file AES-256-GCM encryption, no plaintext temporary files (uploads and downloads are
  buffered with throw-away keys), crypto-shredding on disposal, analysis in an isolated worker.
- **Integrity:** hash-chained, append-only audit log; Merkle roots anchored on a public blockchain.
- **Web:** strict Content-Security-Policy, HSTS, no inline scripts, generic error pages.
- **Supply chain:** pinned dependencies, pip-audit, Bandit, CodeQL, Gitleaks and Dependabot in CI.

## OWASP ASVS 5.0 coverage

A chapter-level self-assessment against the
[OWASP Application Security Verification Standard 5.0](https://owasp.org/www-project-application-security-verification-standard/).
Every ✅ is backed by automated tests in `tests/`. This is a self-assessment, not an independent audit.

| ASVS 5.0 chapter | Status | How EviTra addresses it |
|---|---|---|
| V1 Encoding & Sanitization | ✅ | Jinja autoescaping everywhere; ORM bound parameters only; CSV export neutralises formulas; log lines can't be forged with newlines |
| V2 Validation & Business Logic | ✅ | Server-side form validation; case workflow is a state machine — steps can't be skipped; four-eyes rule enforced in code |
| V3 Web Frontend Security | ✅ | Strict CSP (no inline script/style), `frame-ancestors 'none'`, `nosniff`, `Referrer-Policy: no-referrer`, HSTS, `__Host-` cookie in production |
| V4 API & Web Service | N/A | No public API yet |
| V5 File Handling | ✅ | Size limit; random server-side names outside web root; magic-byte check; downloads only as attachments; no plaintext temp files; all parsing in a sandboxed worker with OS resource limits, no network and no secrets |
| V6 Authentication | ✅ | Invite-only; Argon2id; ≥12-char passwords with common/contextual checks; mandatory TOTP with replay protection; lockout; generic errors; admin-issued recovery forces 2FA re-enrolment |
| V7 Session Management | ✅ | Server-side, revocable sessions; only token hashes stored; new token after 2FA; idle + absolute timeouts; sign-out-everywhere; disabled users lose sessions instantly |
| V8 Authorization | ✅ | Deny-by-default for every endpoint; role permissions + case assignment checked server-side; 404 for objects outside a user's scope (no ID probing) |
| V9 Self-contained Tokens | N/A | No JWTs by design |
| V10 OAuth & OIDC | N/A | Not used |
| V11 Cryptography | ✅ | AES-256-GCM for data at rest with per-file keys; associated data binds ciphertext to its record; key IDs and a `rotate-keys` command; SHA-256 for integrity |
| V12 Secure Communication | ✅ | HTTPS enforced with HSTS in production |
| V13 Configuration | ✅ | All secrets from environment; app refuses to start with weak/missing keys or SQLite in production; pinned dependencies; pip-audit + Dependabot |
| V14 Data Protection | ✅ | Evidence encrypted at rest; crypto-shredding planned at disposal (step 6); `Cache-Control: no-store`; data minimisation by design |
| V15 Secure Coding & Architecture | ✅ | Threat model in DESIGN.md; Bandit, CodeQL, Gitleaks in CI; tests on SQLite and PostgreSQL |
| V16 Security Logging & Error Handling | ✅ | Hash-chained, append-only audit log (DB triggers); `verify-audit` command for monitoring; generic error pages, details only in server logs |
| V17 WebRTC | N/A | Not used |

## Known limitations

- Blockchain anchoring proves data was unchanged *since anchoring*, not that it was genuine before intake.
- Anchors are on a public testnet.

## Reporting a vulnerability

Please **do not** open a public issue. Report it privately through GitHub's
**Security → Report a vulnerability** on this repository. Include steps to reproduce and the
impact. You will receive a response within 7 days.
