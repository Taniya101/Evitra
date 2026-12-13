# EviTra — Design Document

**EviTra** is a web platform for examining digital evidence with a verifiable chain of custody.
Files are analysed with local, deterministic forensic tools; every action is recorded in a
tamper-evident audit log; and integrity proofs are anchored on a public blockchain so anyone
can later verify that evidence and reports were not altered.

> Status: design approved, build starting. This document is the source of truth — code is
> reviewed against it page by page.

---

## 1. Core principles

1. **Integrity is provable, not claimed.** Every integrity claim the app makes can be checked by
   a third party without trusting EviTra's server.
2. **Reproducibility.** An independent examiner must be able to repeat any examination and get
   the same result (ACPO Principle 3, ISO/IEC 27037).
3. **Data minimisation.** EviTra holds only short-lived, encrypted *working copies*. Master
   evidence stays with the lab's evidence custodian.
4. **Least privilege & separation of duties.** No single person controls evidence, findings,
   approvals and logs.
5. **No AI.** All analysis is local and deterministic — same input, same output, every time. No
   evidence or derived data is ever sent to third-party services.
6. **Nothing hardcoded.** All configuration and secrets come from environment variables. The repo
   is public.
7. **$0 to run.** Free, open-source tools; blockchain on a public testnet.

### Non-goals
- EviTra is **not** an evidence vault for master copies.
- EviTra does **not** replace the expert. It prepares data for the expert to verify and sign.
- The blockchain **detects** tampering; it does not prevent it. Prevention is access control.

---

## 2. Legal and standards context

| Reference | What it requires | How EviTra supports it |
|---|---|---|
| **ACPO Principles 1–4** | Don't alter original data; audit trail sufficient for a third party to reproduce results | Working copies only; full audit log; tool + version recorded per finding |
| **ISO/IEC 27037** | Identification, collection, acquisition, preservation of digital evidence | Acquisition hash verified at intake; custody events logged |
| **ISO/IEC 17025** | Validated tools, documented methods | Tool name, version and parameters stored with every result |
| **Bharatiya Sakshya Adhiniyam 2023, s.63(4) & Schedule** | Certificate for electronic records: Part A (party) and Part B (expert), including the record's hash value (MD5 / SHA-1 / SHA-256) | EviTra pre-fills certificate data (hashes in all three algorithms, acquisition details, custody history) for the expert to verify and sign |

---

## 3. Roles and permissions

Accounts are **invite-only**. A lab admin creates users; there is no public sign-up.

| Role | Can | Cannot |
|---|---|---|
| **Lab admin** | Invite / disable users, assign roles | Access any evidence or findings |
| **Case officer** (requester) | Submit a request and evidence, receive the approved report | Analyse, view work in progress |
| **Evidence custodian** | Record intake, verify acquisition hash, assign cases, approve disposal | Analyse evidence |
| **Examiner** | Analyse assigned working copies, write notes, draft report | Approve own report, dispose evidence alone |
| **Technical reviewer** | Reproduce findings, approve / reject report | Review a case they examined |
| **Auditor / QA** | Read everything, verify audit chain and anchors | Change anything |

### Two checks on every request
1. **Role permission** — e.g. `evidence:analyse`, enforced by a `@require_permission(...)` decorator.
2. **Case assignment** — the user must be assigned to *this* case. Prevents IDOR (changing an ID
   in the URL to reach another case).

Both are enforced **server-side**. Hiding a button is not access control.

### Four-eyes rule
- Report approval: reviewer ≠ examiner.
- Working-copy disposal: approved by custodian.

---

## 4. Case workflow (state machine)

```
Submitted → Intake verified → Assigned → Under examination → Peer review
         → Report approved → Working copy disposed → Closed
                      ↑______ rejected by reviewer ______|
```

Every transition is an audit event. Invalid transitions are rejected by the server.

| Step | Who may take it | Precondition |
|---|---|---|
| Submitted → Intake verified | Evidence custodian | *(step 4: a verified evidence item)* |
| Intake verified → Assigned | Evidence custodian | Examiner and a different reviewer assigned |
| Assigned → Under examination | The assigned examiner | — |
| Under examination → Peer review | The assigned examiner | *(step 6: a draft report)* |
| Peer review → Report approved | The assigned reviewer | — |
| Peer review → Under examination | The assigned reviewer | Written reason |
| Report approved → Working copy disposed | Evidence custodian | *(step 6: crypto-shred done)* |
| Working copy disposed → Closed | Evidence custodian | — |

Assignments can change until the report goes to peer review; after that they are frozen.

Irreversible or binding steps (approving a report, disposal, closing) need an explicit confirmation that
states the consequence; the server rejects the step without it. A step whose precondition isn't met is
shown disabled with the reason and a link to fix it. **Disposal crypto-shreds every working copy**: the
wrapped key is erased and the encrypted file deleted, while hashes and analysis results remain.
Reassignment never deletes the old assignment — it is ended, so the history of who had access remains.

### Who can see a case
- Custodian and auditor: all cases. Case officer: cases they requested.
- Examiner / reviewer: only cases they are **currently** assigned to.
- Lab admin: none.
- A case the user may not see returns **404**, not 403, so IDs cannot be probed.

---

## 5. Evidence lifecycle

1. **Submit.** The case officer uploads the working copy and enters the **acquisition hash** from
   the imaging log (e.g. FTK Imager). The browser computes SHA-256 locally (Web Crypto API) before
   upload.
2. **Intake verification.** The server re-hashes the file (MD5, SHA-1, SHA-256).
   Browser hash ≠ server hash → rejected (corrupted / tampered in transit).
   Server hash ≠ acquisition hash → rejected (not the acquired evidence).
3. **Encrypt at rest.** Each file is encrypted with its own random key (AES-256-GCM) *while it streams
   in*, so the plaintext is never written to the evidence folder. That key is wrapped by a master key
   held only in the environment, with the stored file name as associated data. Files are stored under
   random names (`<random>.bin`, mode 0600), outside the web root. Rejected uploads are deleted
   immediately; only the rejection and both hashes are kept, in the audit log.
4. **Examine.** Every time the file is decrypted (download now, analysis in step 5) it is re-hashed
   and compared with the intake SHA-256 before anything is released; a mismatch or failed GCM tag is
   refused and recorded as `evidence.integrity_failure`. Only the assigned examiner and reviewer may
   download, always as `application/octet-stream` attachments.
5. **Report.** The report is hashed; the reviewer approves it.
6. **Dispose (crypto-shred).** On custodian approval the file's key is destroyed and the ciphertext
   deleted. Without the key any leftover copy (backups, SSD remnants) is unreadable.
   Working copies also **auto-expire** after a configurable period.

The master copy remains with the custodian under the lab's retention policy, so the examination
can always be reproduced.

---

## 6. Blockchain anchoring

### What the chain is for
A public, timestamped notary. It proves *"this exact data existed at this time and has not been
changed since."* It does **not** store evidence and does **not** prove evidence was genuine before
intake.

### What goes on-chain
Only **Merkle roots** — one 32-byte value per batch. Nothing identifying: no names, case numbers,
user IDs or raw file hashes.

### Leaves in each batch
- `SHA-256(salt ‖ evidence_sha256)` — salted so that someone who already owns a file cannot look it
  up on-chain to learn it was investigated. The salt is only in the receipt.
- `SHA-256(salt ‖ report_sha256)` for approved reports.
- The current **head hash of the audit log**.

### Batching (keeps cost at $0 and scales)
Leaves collected over a period (e.g. hourly) → Merkle tree → one transaction anchors the root.
Each item gets a **Merkle proof** in its receipt, so it can be verified independently.

### Contract (Solidity, Sepolia testnet)
```solidity
contract EviTraAnchor {
    address public owner;
    address public anchorer;                 // EviTra's hot wallet
    mapping(uint256 => bytes32) public roots;
    uint256 public batchCount;

    event Anchored(uint256 indexed batchId, bytes32 root, uint256 timestamp);

    function anchor(bytes32 root) external onlyAnchorer returns (uint256 batchId);
    function rotateAnchorer(address next) external onlyOwner;
}
```
Past roots can never be changed or deleted. A stolen anchorer key can only add junk batches; the
owner rotates it.

### Honest status
Items show **"Pending anchor"** until the transaction is confirmed. The app never claims
"secured on blockchain" before that.

---

## 7. Audit log

- Every event: who, role, action, target (by hash/ID), UTC timestamp, IP, and the
  **previous entry's hash**. Each entry's hash covers all of these → a hash chain.
- Views and downloads are logged, not only changes.
- The audit log is **append-only at the database level**: triggers reject every `UPDATE`, `DELETE`
  and `TRUNCATE` on `audit_events`, whoever runs them. In production the app should connect as a role
  that does not own the table, so it cannot drop the triggers either.
- Appends are serialised by locking a single "chain head" row, so two requests can never chain onto
  the same previous entry. The head also makes deletion of the newest entries detectable locally.
- **Verify chain** re-computes every hash from the first entry; auditors can run it at any time.
- The chain's head hash is anchored with every batch. Editing or deleting any entry breaks the chain
  and no longer matches the anchor.
- Identities stay in the private database; only hashes reach the chain.

---

## 8. Analysis tools

All local, deterministic, and run in the sandboxed worker (§10.3). The web app never parses evidence itself.

| Tool | What it does |
|---|---|
| Metadata & EXIF | Format, dimensions, EXIF tags, camera, timestamps, GPS position (decimal) |
| Strings & IOCs | ASCII + UTF-16 strings; URLs, emails, **UPI IDs**, IPv4, Indian phone numbers, Bitcoin and Ethereum addresses with offsets |
| Entropy | Shannon entropy overall and per 64 KB block, with a chart — flags encrypted/packed regions |
| Error Level Analysis | JPEG re-save difference map. Presented as an indicator, never proof |
| Hex viewer | 4 KB pages of hex + ASCII at any offset, plus the last 32 bytes |
| Email header analysis | `.eml` parsing: From/Reply-To/Return-Path mismatches, spoofed display names, SPF/DKIM/DMARC results, Received chain with IPs, links, attachment SHA-256 |
| PDF inspector | pdfid-style counts of `/JavaScript`, `/OpenAction`, `/Launch`, `/EmbeddedFile`, `/XFA`…, `#`-obfuscated names, incremental updates, linked URIs. Nothing is rendered |
| Archive inspector | ZIP/OOXML/APK listing **without extraction**: compression ratios (zip bombs), encrypted entries, path traversal, executables, double extensions, VBA macros |
| SQLite inspector | Read-only in-memory open (connection made before the sandbox locks, data loaded after); tables, counts, samples; recognises Android `mmssms.db` and WhatsApp `msgstore.db` messages; runaway queries aborted |
| YARA | Bundled rules (test signature, UPX, injection APIs, encoded PowerShell, ransom notes, credential stealers). Report-only: evidence is never quarantined or deleted |

Planned: OCR (Tesseract) and ClamAV need external binaries, so they will run in a separate container worker.

Every run stores: tool, tool version (including the YARA rule-set hash), parameters, input SHA-256,
canonical JSON output and its SHA-256, duration, who ran it, and which sandbox layers were active.
Before each run the working copy is decrypted, re-hashed and compared with the intake SHA-256.

**Reproduction:** during peer review the assigned reviewer re-runs tools. If the tool version, settings
and input match an earlier run, EviTra shows whether the output hash is identical ("Reproduced") or not.

Examiner notes are **contemporaneous and append-only**: timestamped, hashed, and protected by database
triggers — to correct a note, add a new one. Analysis runs are append-only the same way.

## 9. Receipts, verification, Section 63 data

- **Integrity receipt** (PDF + JSON): evidence ID, hashes, salt, Merkle proof, batch ID, transaction
  hash, block time, report hash, examiner, reviewer. Signed with the server's **Ed25519** key.
- **Public Verify page** (no login): the user drops in the file and receipt; the browser hashes the
  file locally, rebuilds the leaf, walks the Merkle proof and compares the root with the contract.
  The file never leaves the user's machine.
- **Reports**: append-only revisions; each freezes the text, evidence hashes and successful tool runs as
  canonical JSON and stores its SHA-256. Review requires a report; approval locks the latest revision
  (`reports.approved_revision_id`) and records its hash in the audit log for anchoring in step 7.
  The requesting officer can read the report only after approval.
- **Section 63 certificate data**: a printable sheet per case with every record's MD5/SHA-1/SHA-256,
  acquisition details and custody events, clearly marked as data for the expert — not a certificate.

---

## 10. Security architecture

### 10.1 Threat model

| Threat | Actor | Mitigation |
|---|---|---|
| Stolen password / phishing | Outsider | Mandatory TOTP 2FA, rate limiting, lockout, new-device alerts, short sessions |
| Rogue examiner | Insider | Case assignment, four-eyes, all access logged, anchored findings |
| DB tampering | Insider / outsider | Hash-chained log + anchor; append-only DB role |
| Server breach | Outsider | No masters on server; per-file encryption; short retention |
| Malicious evidence file | Suspect | Sandboxed worker (§10.3) |
| XSS via evidence content | Suspect | Autoescaping everywhere, strict CSP |
| IDOR | Any user | Case-assignment check on every request |
| SQL injection | Outsider / suspect | ORM parameters, allowlists, least-privilege DB role (§10.4) |
| CSRF / token attacks | Outsider | §10.5 |
| Stolen wallet key | Outsider | Cannot alter past anchors; key rotation |
| Forged receipt | Anyone | Ed25519 signature + on-chain check |
| Ransomware / server loss | Outsider | Masters offline; backups; anchors survive on-chain |
| Upload flooding | Outsider | Size limits, rate limits, job queue |

### 10.2 Authentication
- Passwords hashed with **Argon2id**; minimum length, checked against common-password lists.
- **TOTP 2FA mandatory** for every role that touches evidence; codes cannot be reused in the same window.
- Invite tokens: 32 random bytes, **stored hashed**, single-use, expire after 24 hours (configurable),
  shown to the admin once. The first admin is created from the command line, never the web.
- 2FA is enrolled at first sign-in; the pending secret is stored encrypted until a valid code confirms it.
- Lockout after 5 failed password or 2FA attempts (15 minutes). Error messages never reveal whether an
  email exists, and unknown emails are checked against a dummy hash so timing reveals nothing either.
- **Deny by default:** every endpoint requires a signed-in user who passed 2FA unless it is on an
  explicit public list (sign-in, invite acceptance, Verify, health).

### 10.3 Malicious files and the analysis sandbox
- Evidence is never executed, never served inline: `Content-Type: application/octet-stream`,
  `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`.
- Parsers (EXIF, image libraries) are the main attack surface — e.g. ExifTool CVE-2021-22204,
  ImageTragick CVE-2016-3714. So every tool runs in a **fresh worker process** with layered containment:

| Layer | Enforced by | What it stops |
|---|---|---|
| Separate process, empty environment, empty working directory, stdin/stdout only | OS | Access to keys, database, config, other evidence |
| CPU, memory, file-size (0), open-file, process and core-dump limits | OS (`setrlimit`) | Infinite loops, memory bombs, writing files, fork bombs, evidence in core dumps |
| Network namespace with no interfaces (where the kernel permits) | OS | Any network access |
| Wall-clock timeout, 8 MB output cap, strict JSON parsing | Parent process | Hangs, output floods, malformed results |
| Python audit hook | Worker | Sockets, subprocesses, file writes/deletes, native libraries (`ctypes`) |

- The test suite runs deliberately hostile "tools" (CPU spin, memory bomb, network, subprocess, file write,
  environment read, output flood, crash, native code) and proves each is contained — and re-runs them
  with the audit hook **off** to prove the OS layers hold on their own.
- Production hardening (step 9): run the worker in its own container with `--network none`, a read-only
  filesystem, all capabilities dropped and a seccomp profile.
- Archives: limits on extracted size, nesting depth and file count (zip bombs) — when archive tools are added.
- Malware samples can be downloaded as password-protected archives to protect examiner machines (planned).

### 10.4 SQL injection
- SQLAlchemy ORM / bound parameters only. No f-strings in SQL.
- User-controlled sort / filter fields mapped through allowlists.
- **All extracted evidence data is untrusted forever** (second-order injection: filenames, EXIF,
  email headers come from the suspect).
- App DB role cannot drop tables or modify the audit log.
- Errors shown to users are generic; details go to the server log only.

### 10.5 Sessions and tokens
- **Server-side sessions** (stored in the database), so disabling a user ends their sessions immediately.
  No JWT. Only the SHA-256 of the session token is stored; the cookie uses the `__Host-` prefix in
  production. The token is replaced after 2FA (prevents session fixation).
- Cookies: `HttpOnly`, `Secure`, `SameSite=Lax`; session ID regenerated at login; idle and absolute timeouts.
- CSRF tokens on every state-changing form (Flask-WTF).
- Token comparisons with `hmac.compare_digest()`.
- `Referrer-Policy: no-referrer` so tokens in URLs don't leak.

### 10.6 Web hardening
- HTTPS only with HSTS.
- Strict Content-Security-Policy (no inline scripts), `X-Frame-Options: DENY`.
- Rate limiting on login, upload and verify endpoints.

### 10.7 Secrets
- All secrets (`SECRET_KEY`, DB URL, master encryption key, wallet key, Ed25519 key) in environment
  variables; `.env` is git-ignored; `.env.example` documents them with no real values.
- The wallet holds testnet funds only.

---

## 11. Showing it's secure (for anyone reviewing the repo)

- `SECURITY.md` — threat model summary and how to report a vulnerability.
- CI on every push (GitHub Actions, free for public repos):
  - **Bandit** (Python security lint), **pip-audit** (vulnerable dependencies),
    **gitleaks** (committed secrets), **CodeQL** (code scanning), **Dependabot** updates.
  - Automated tests for access control: every role × every route, including IDOR attempts.
  - Contract tests for `EviTraAnchor`.
- Security headers verified against a public header scanner.
- README badges for build, tests and scans.

---

## 12. User interface

Styled after professional forensic suites (EnCase, Magnet AXIOM): dense, neutral, tool-like.

- **Top module bar** following the workflow: Dashboard → Cases → Intake → Examine → Review → Audit →
  Verify → Admin. Once roles exist, each user only sees the modules their role allows.
- **Case context bar** showing the open case, evidence item and its integrity state.
- **Module sidebar** that changes per module.
- **Examination workspace** in three panes: evidence items · artifacts · details.
- **Status bar** with server state, environment, chain network, anchor queue and a live UTC clock
  (all forensic timestamps are UTC).
- Pages show honest empty states, never sample data.

## 13. Tech stack

| Layer | Choice |
|---|---|
| Backend | Python, Flask, SQLAlchemy, Flask-WTF, Flask-Limiter |
| Database | PostgreSQL (SQLite allowed for local dev only) |
| Crypto | `cryptography` (AES-GCM, Ed25519), `argon2-cffi`, `pyotp` |
| Analysis | ExifTool, Pillow, Tesseract, ClamAV, YARA — in an isolated worker |
| Blockchain | Solidity, Foundry or Hardhat, `web3.py`, Sepolia testnet |
| Frontend | Server-rendered Jinja templates, minimal JS (Web Crypto for hashing) |
| Dev / deploy | Docker Compose locally; free-tier hosting |

### Data model (initial)
`users`, `sessions`, `invites`, `cases`, `case_assignments`, `evidence`, `evidence_keys`,
`analysis_results`, `examiner_notes`, `reports`, `audit_events`, `anchor_batches`, `anchor_leaves`.

---

## 14. Build plan

1. **Foundation** — repo layout, config from env, base layout and styling, CI with security scans.
2. **Authentication** — invites, Argon2id, TOTP, server-side sessions, roles and permissions.
3. **Cases and workflow** — state machine, assignments, audit log.
4. **Evidence intake** — browser + server hashing, acquisition-hash check, encryption at rest.
5. **Analysis** — isolated worker and tools, notes.
6. **Reports and review** — drafting, peer review, Section 63 data, disposal (crypto-shred).
7. **Blockchain** — contract, Merkle batching, anchoring job.
8. **Receipts and public Verify page.**
9. **Hardening and polish** — headers, rate limits, SECURITY.md, docs.

---

## 15. Known limitations

- The chain proves data was unchanged since anchoring, not that it was genuine before intake.
- Running on a testnet: anchors are public and permanent, but not on a production network.
- Security depends on correct deployment (HTTPS, secrets management). Configuration is documented
  in `.env.example` and the README.
