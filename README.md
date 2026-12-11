# EviTra

![CI](https://github.com/Taniya101/evitra/actions/workflows/ci.yml/badge.svg)

**Digital evidence examination with a verifiable chain of custody.**

EviTra examines working copies of digital evidence with local, deterministic forensic tools,
records every action in a tamper-evident audit log, and anchors integrity proofs on a public
blockchain so anyone can verify them without trusting EviTra's server.

- **No AI.** Same input, same output, every time — results an independent examiner can reproduce.
- **Integrity you can prove.** Browser + server hashing, acquisition-hash check, Merkle-batched anchors.
- **Built for the courtroom.** Aligned with ACPO principles, ISO/IEC 27037 and the Section 63
  certificate requirements of the Bharatiya Sakshya Adhiniyam, 2023.

📄 Full architecture, roles, workflow and threat model: **[DESIGN.md](DESIGN.md)**
🔒 Security policy: **[SECURITY.md](SECURITY.md)**

## Status

| Step | Area | Status |
|---|---|---|
| 1 | Foundation — config, layout, security headers, CI | ✅ Done |
| 2 | Authentication — invites, Argon2id, TOTP, roles | ✅ Done |
| 3 | Cases, workflow, audit log | ⏳ Next |
| 4 | Evidence intake and encryption | — |
| 5 | Analysis tools (isolated worker) | — |
| 6 | Reports, peer review, disposal | — |
| 7 | Blockchain anchoring | — |
| 8 | Receipts and public Verify page | — |
| 9 | Hardening and polish | — |

## Run locally

Requires Python 3.12+ (Docker optional, for PostgreSQL).

```bash
git clone https://github.com/Taniya101/evitra.git
cd evitra
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt

cp .env.example .env               # Windows: copy .env.example .env
# Fill in SECRET_KEY and DATA_ENCRYPTION_KEY — generate each with:
#   python -c "import secrets; print(secrets.token_hex(32))"

flask --app wsgi db upgrade        # create the database tables
flask --app wsgi create-admin      # first lab admin (prompts for a password)
flask --app wsgi run               # http://127.0.0.1:5000
```

Run the tests and security checks:

```bash
pytest
bandit -r app -ll
pip-audit -r requirements.txt
```

## Accounts and access

- **Invite-only.** The first admin is created from the command line; everyone else joins through a
  single-use invite link that expires after 24 hours.
- **Passwords** hashed with Argon2id. **2FA (TOTP) is mandatory** and set up at first sign-in.
- **Server-side sessions**: signing out, changing a password or disabling a user ends sessions immediately.
- **Deny by default**: every page needs a signed-in user with 2FA unless it is explicitly public.
- **Six roles with separation of duties** — e.g. the lab admin manages people but cannot open evidence.

## Security checks on every push

| Check | What it catches |
|---|---|
| **pytest** | Behaviour, including security headers and error-page leaks |
| **Bandit** | Insecure Python patterns |
| **pip-audit** | Dependencies with known vulnerabilities |
| **Gitleaks** | Secrets accidentally committed |
| **CodeQL** | Injection and data-flow vulnerabilities |
| **Dependabot** | Outdated dependencies |

## Configuration

All configuration comes from environment variables — nothing is hardcoded.
See [`.env.example`](.env.example). In production the app refuses to start without a strong
`SECRET_KEY` and a PostgreSQL database.

## License

MIT — see [LICENSE](LICENSE).
