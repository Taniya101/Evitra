# Security Policy

EviTra handles digital evidence, so security is a core requirement, not an add-on.
The full threat model is in [DESIGN.md §10](DESIGN.md#10-security-architecture).

## Summary of protections

- **Authentication:** invite-only accounts, Argon2id password hashing, mandatory TOTP 2FA.
- **Authorization:** role permissions *and* case assignment checked server-side on every request;
  four-eyes approval for reports and disposal.
- **Sessions:** server-side, revocable; cookies are `HttpOnly`, `Secure`, `SameSite=Lax`; CSRF tokens on all forms.
- **Evidence:** per-file AES-256-GCM encryption, crypto-shredding on disposal, analysis in an
  isolated worker with no network access.
- **Integrity:** hash-chained, append-only audit log; Merkle roots anchored on a public blockchain.
- **Web:** strict Content-Security-Policy, HSTS, no inline scripts, generic error pages.
- **Supply chain:** pinned dependencies, pip-audit, Bandit, CodeQL, Gitleaks and Dependabot in CI.

## Known limitations

- Blockchain anchoring proves data was unchanged *since anchoring*, not that it was genuine before intake.
- Anchors are on a public testnet.

## Reporting a vulnerability

Please **do not** open a public issue. Report it privately through GitHub's
**Security → Report a vulnerability** on this repository. Include steps to reproduce and the
impact. You will receive a response within 7 days.
