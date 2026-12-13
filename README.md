<p align="center"><img src="docs/logo.svg" width="72" alt="EviTra logo"></p>

<h1 align="center">EviTra</h1>

<p align="center"><strong>Evidence examination with a chain of custody you can prove.</strong></p>

<p align="center"><img src="https://github.com/Taniya101/evitra/actions/workflows/ci.yml/badge.svg" alt="CI"></p>

![EviTra dashboard](docs/screenshots/dashboard.png)

EviTra examines working copies of digital evidence with local, deterministic forensic tools,
records every action in a tamper-evident audit log, and anchors integrity proofs on a public
blockchain so anyone can verify them without trusting EviTra's server.

- **No AI.** Same input, same output, every time — results an independent examiner can reproduce.
- **Integrity you can prove.** Browser + server hashing, acquisition-hash check, Merkle-batched anchors.
- **Built for the courtroom.** Aligned with ACPO principles, ISO/IEC 27037 and the Section 63
  certificate requirements of the Bharatiya Sakshya Adhiniyam, 2023.

## Who it's for

Commercial suites like Magnet AXIOM and EnCase are powerful and expensive. EviTra is aimed at the gap
they leave: **small cyber cells, college forensics labs and independent examiners** who need a free,
self-hosted way to keep a provable chain of custody, run reproducible first-pass analysis safely, and
prepare hash data for a **Section 63 (Bharatiya Sakshya Adhiniyam) certificate**.

## Screenshots

| Sign in | A case through the workflow |
|---|---|
| ![Sign in](docs/screenshots/sign-in.png) | ![Case](docs/screenshots/case.png) |
| **Sandboxed examination (error level analysis)** | **Audit chain verification** |
| ![Examination](docs/screenshots/examination-ela.png) | ![Audit](docs/screenshots/audit-verify.png) |

Every hash has a small colour **fingerprint seal** beside it, so matching values can be spotted at a
glance without reading 64 characters. The logo is built from the same cells; its last cell is the
"integrity verified" teal.

## Try it with demo data

```bash
flask --app wsgi db upgrade
flask --app wsgi seed-demo        # fills an EMPTY database with fictional cases, users and evidence
```

The demo cases (UPI fraud, sextortion, ransomware, phishing SMS, data leak, job scam) are entirely
fictional, but go through the real code paths: evidence is hashed and encrypted, tools run in the
sandbox, and every step is in the audit chain. The command prints each demo account's 2FA key.

📄 Full architecture, roles, workflow and threat model: **[DESIGN.md](DESIGN.md)**
🔒 Security policy: **[SECURITY.md](SECURITY.md)**

## Status

| Step | Area | Status |
|---|---|---|
| 1 | Foundation — config, layout, security headers, CI | ✅ Done |
| 2 | Authentication — invites, Argon2id, TOTP, roles | ✅ Done |
| 3 | Cases, workflow, audit log | ✅ Done |
| 4 | Evidence intake and encryption | ✅ Done |
| 4.5 | Hardening — no plaintext temp files, account recovery, key rotation, ASVS mapping | ✅ Done |
| 5 | Sandboxed analysis tools, reproduction, examiner notes | ✅ Done |
| 5.5 | Visual identity, logo, hash fingerprint seals, demo data | ✅ Done |
| 5.6 | Five more tools (hex, email, PDF, archive, SQLite), button system, confirmations, crypto-shredding at disposal | ✅ Done |
| 5.7 | Cross-case indicator search | ✅ Done |
| 6 | Versioned reports, peer-review approval, print/PDF, Section 63 certificate data | ✅ Done |
| 7 | Blockchain anchoring | ⏳ Next |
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

Useful commands:

```bash
flask --app wsgi verify-audit      # re-verify the audit chain (exit code 1 if broken)
flask --app wsgi rotate-keys       # re-encrypt secrets after changing DATA_ENCRYPTION_KEY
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

## Cases and the audit log

- **Case workflow as a state machine:** Submitted → Intake verified → Assigned → Under examination →
  Peer review → Report approved → Working copy disposed → Closed. Steps can't be skipped, and each one
  can only be taken by the right person (e.g. only the *assigned* reviewer can approve, and the reviewer
  must be a different person from the examiner).
- **Object-level access control:** examiners and reviewers only see cases they're assigned to; case
  officers only see their own requests. Anything else returns 404, so case IDs can't be probed.
- **Hash-chained audit log:** every sign-in, view, assignment and workflow step is recorded with the
  hash of the previous entry. Auditors can re-verify the whole chain in one click.
- **Append-only in the database itself:** triggers in SQLite and PostgreSQL reject any `UPDATE`,
  `DELETE` or `TRUNCATE` on the audit table — tested in CI.

## Evidence intake

- **Two independent hashes:** the submitter's browser computes SHA-256 before upload; the server computes
  MD5, SHA-1 and SHA-256 while the file streams in. If they differ, the upload was damaged or altered
  in transit and is rejected.
- **Acquisition-hash check:** the hash from the imaging log (FTK Imager, Cellebrite…) must match, or the
  file is rejected as not being the acquired evidence. Rejections are recorded in the audit log too.
- **Encrypted as it is written:** every working copy gets its own AES-256-GCM key; the key is wrapped
  with the master key. Files are stored under random names with owner-only permissions.
- **File-signature check:** magic bytes are compared with the extension (an `.exe` renamed to `.jpg` is flagged).
- **Controlled download:** only the assigned examiner and reviewer can download. The file is decrypted,
  re-hashed and compared with the intake SHA-256 before a single byte is released; every download is logged.

## Examination in a sandbox

Suspect files are hostile input, so EviTra never parses them inside the web app. Each of the ten tools —
**EXIF & GPS metadata, strings & IOCs (incl. UPI IDs), hex viewer, entropy, error level analysis, email
header analysis, PDF inspector, archive inspector (zip bombs, macros), SQLite inspector (Android SMS,
WhatsApp) and YARA** — runs in a fresh
worker process with no secrets, no network, no file writes and hard CPU/memory/time limits. The test suite
throws deliberately malicious "tools" at it (memory bombs, network calls, fork attempts, crashes…) and
proves every one is contained, even with the innermost layer switched off.

Every run records tool version, settings, input hash and output hash, so a reviewer can re-run it and
EviTra shows **"Reproduced"** when the result is identical. Examiner notes are append-only.

## Reports and Section 63 data

The examiner writes the report inside EviTra. Every save is a new, append-only **version** that freezes
the evidence hashes and every tool run it relies on, and is hashed itself. A case can't go to peer review
without a report; when the reviewer approves, that exact version is locked and its hash recorded in the
audit log. Reports print (or save as PDF) on clean A4 pages. A **Section 63 data sheet** collects each
record's MD5/SHA-1/SHA-256, acquisition details and custody events for the expert to verify and sign —
EviTra prepares the data, it does not replace the certificate.

## Cross-case search

Type a UPI ID, phone number, IP, URL, email or hash in the top bar. EviTra searches evidence hashes,
every tool finding and examiner notes — **only in cases you're allowed to see** — and warns when the same
indicator appears in more than one case, so linked complaints can be investigated together. Every search
is recorded in the audit log.

## Security checks on every push

| Check | What it catches |
|---|---|
| **pytest** (SQLite + PostgreSQL) | Behaviour: access control, 2FA, workflow rules, audit-chain tamper detection |
| **Bandit** | Insecure Python patterns |
| **pip-audit** | Dependencies with known vulnerabilities |
| **Gitleaks** | Secrets accidentally committed |
| **CodeQL** | Injection and data-flow vulnerabilities |
| **Migrations** | Database migrations apply, roll back and re-apply cleanly on PostgreSQL |
| **Dependabot** | Outdated dependencies |

## Configuration

All configuration comes from environment variables — nothing is hardcoded.
See [`.env.example`](.env.example). In production the app refuses to start without a strong
`SECRET_KEY` and a PostgreSQL database.

## License

MIT — see [LICENSE](LICENSE). Fonts: IBM Plex (SIL Open Font License). Icons: Lucide (ISC).
