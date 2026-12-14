"""`flask seed-demo` — fill an EMPTY database with realistic, entirely fictional cases.

Everything is synthetic: names, phone numbers, UPI IDs, wallets and files are
invented for demonstration (IP addresses use documentation ranges). The data
goes through the same code paths as real use — evidence is hashed, encrypted
and checked against its acquisition hash, tools run in the sandbox, every step
is written to the audit chain — so the demo shows the real system working.
"""
import hashlib
import io
import secrets
from datetime import timedelta

import click
import pyotp
from flask import Flask, current_app

from . import audit, crypto
from .analysis.models import AnalysisRun, ExaminerNote
from .analysis.sandbox import run_tool
from .analysis.tools import TOOLS
from .auth.models import User
from .auth.passwords import hash_password, password_problems
from .cases import workflow
from .cases.models import Case, CaseAssignment
from .evidence import signatures, storage
from .evidence.models import Evidence
from .extensions import db
from .timeutil import utcnow

PEOPLE = [
    ("admin", "Priya Nair", "admin"),
    ("officer", "Insp. Ravi Kumar", "officer"),
    ("custodian", "Anita Rao", "custodian"),
    ("examiner", "Taniya", "examiner"),
    ("examiner2", "Arjun Mehta", "examiner"),
    ("reviewer", "Imran Shaikh", "reviewer"),
    ("auditor", "Meera Iyer", "auditor"),
]


# ---------------------------------------------------------------- synthetic evidence

def _edited_screenshot() -> bytes:
    from PIL import ExifTags, Image, ImageDraw
    img = Image.new("RGB", (540, 960), (246, 247, 251))
    d = ImageDraw.Draw(img)
    d.rectangle((0, 0, 540, 120), fill=(98, 52, 196))
    d.rectangle((40, 200, 500, 260), fill=(230, 233, 240))
    d.rectangle((40, 300, 500, 420), fill=(255, 255, 255), outline=(220, 220, 230))
    d.rectangle((40, 460, 500, 520), fill=(62, 179, 120))
    exif = img.getexif()
    exif[0x010F], exif[0x0110], exif[0x0132] = "Apple", "iPhone 13", "2026:11:28 21:14:09"
    exif[ExifTags.IFD.GPSInfo] = {1: "N", 2: (17.0, 26.0, 51.1), 3: "E", 4: (78.0, 26.0, 33.8)}
    first = io.BytesIO()
    img.save(first, "JPEG", quality=92, exif=exif)
    # Simulate the edit: paste a separately compressed patch over the "amount" field.
    edited = Image.open(io.BytesIO(first.getvalue())).convert("RGB")
    patch = Image.new("RGB", (260, 70), (255, 255, 255))
    ImageDraw.Draw(patch).rectangle((10, 15, 240, 55), fill=(30, 30, 40))
    pb = io.BytesIO()
    patch.save(pb, "JPEG", quality=55)
    edited.paste(Image.open(io.BytesIO(pb.getvalue())), (140, 325))
    out = io.BytesIO()
    edited.save(out, "JPEG", quality=92, exif=exif)
    return out.getvalue()


CHAT_EXPORT = """WhatsApp Chat with +91 98480 12345 (exported)
28/11/2026, 20:41 - Unknown: hi dear, i have ur private pics. pay or i send to ur family
28/11/2026, 20:43 - Unknown: send 15000 to quickpay.helpdesk@oksbi within 1 hour
28/11/2026, 20:47 - Unknown: or bitcoin bc1q9vza2e8x573nczrlzms0wvx3gsqjx7vavgkx0l
28/11/2026, 20:52 - Unknown: proof here https://drive-share.example/v/8f2k1
28/11/2026, 20:58 - Unknown: or call my agent 7032119876
28/11/2026, 21:03 - Unknown: last warning. contact backup id mr.recovery@ybl
""".encode()

RANSOM_NOTE = ("!!! ALL YOUR FILES HAVE BEEN ENCRYPTED !!!\r\n\r\nYour patient records, images and backups are "
               "encrypted with military grade crypto.\r\nTo decrypt your files you must pay 0.5 bitcoin to:\r\n"
               "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh\r\n\r\nDownload Tor Browser and visit our portal. "
               "Your private key will be deleted in 72 hours.\r\nContact: decryptor-support@onionmail.example\r\n"
               ).encode()

FAKE_DROPPER = (b"MZ\x90\x00\x03\x00\x00\x00" + b"\x00" * 56 + b"This program cannot be run in DOS mode.\r\n" +
                b"UPX0\x00\x00UPX1\x00\x00UPX!" +
                b"\x00VirtualAllocEx\x00WriteProcessMemory\x00CreateRemoteThread\x00" +
                b"powershell -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA\x00" +
                b"http://203.0.113.77/payload.bin\x00" + bytes(range(256)) * 64)

def _phishing_email() -> bytes:
    return b"""Received: from mail.sbi-kyc-update.example (unknown [198.51.100.23]) by mx.victim-mail.example; Tue, 2 Dec 2026 09:12:01 +0530
Received: from [10.0.0.5] (helo=localhost) by mail.sbi-kyc-update.example; Tue, 2 Dec 2026 09:11:58 +0530
Authentication-Results: mx.victim-mail.example; spf=fail smtp.mailfrom=sbi-kyc-update.example; dkim=none; dmarc=fail
From: "alerts@onlinesbi.example" <noreply@sbi-kyc-update.example>
Reply-To: support@kyc-helpdesk.example
Return-Path: <bounce@bulk-mailer.example>
To: resident@victim-mail.example
Subject: URGENT: YONO account blocked - update PAN today
Date: Tue, 2 Dec 2026 09:11:55 +0530
Message-ID: <8812.4471@sbi-kyc-update.example>
MIME-Version: 1.0
Content-Type: text/plain; charset=utf-8

Dear customer, your YONO account will be blocked today.
Update your PAN here: https://sbi-kyc-update.example/login
Helpline: 7032119876
"""


def _sms_database() -> bytes:
    import sqlite3
    c = sqlite3.connect(":memory:")
    c.execute("CREATE TABLE sms (_id INTEGER PRIMARY KEY, address TEXT, date INTEGER, type INTEGER, body TEXT)")
    rows = [("VK-SBIINB", 1764647520000, 1, "Dear customer your SBI YONO account will be blocked today. Update PAN: "
             "https://sbi-kyc-update.example/login"),
            ("AX-HDFCBK", 1764655800000, 1, "HDFC: Rs 49,999 debited. If not you call 7032119876 immediately"),
            ("+917032119876", 1764656100000, 2, "I didn't make this payment, please help"),
            ("+917032119876", 1764656220000, 1, "Sir share the OTP to reverse the transaction"),
            ("JD-ELECTR", 1764765300000, 1, "Your electricity will be disconnected tonight. Call officer 9123456780")]
    c.executemany("INSERT INTO sms (address, date, type, body) VALUES (?, ?, ?, ?)", rows)
    c.execute("CREATE TABLE threads (_id INTEGER PRIMARY KEY, recipient_ids TEXT, message_count INTEGER)")
    c.commit()
    return c.serialize()


def _macro_document() -> bytes:
    import zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr("word/document.xml", "<w:document>Offer letter - enable editing to view</w:document>")
        z.writestr("word/vbaProject.bin", b"\xd0\xcf\x11\xe0 AutoOpen Shell powershell -w hidden" + b"\x00" * 512)
        z.writestr("docProps/app.xml", "<Properties><Application>Microsoft Office Word</Application></Properties>")
    return buf.getvalue()


SMS_EXPORT = """address,date,body
VK-SBIINB,2026-12-02 09:12,Dear customer your SBI YONO account will be blocked today. Update PAN: https://sbi-kyc-update.example/login
AX-HDFCBK,2026-12-02 11:40,HDFC: Rs 49,999 debited. If not you call 7032119876 immediately
JD-ELECTR,2026-12-03 18:05,Your electricity will be disconnected tonight. Call officer 9123456780 or pay at bills.tsspdcl-online.example
""".encode()

HR_EXPORT = ("employee_id,name,pan_last4,salary_band,email\n" +
             "".join(f"E{1000 + i},Employee {i},{(i * 37) % 9000 + 1000},B{i % 5},emp{i}@company.example\n"
                     for i in range(1, 400))).encode()

FAKE_OFFER = (b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n1 0 obj << /Type /Catalog /OpenAction 2 0 R >> endobj\n"
              b"2 0 obj << /S /J#61vaScript /JS (app.launchURL('http://hire-now.example/pay', true)) >> endobj\n"
              b"3 0 obj << /URI (http://hire-now.example/register) >> endobj\n"
              b"BT (Congratulations! Selected for Data Entry role. Pay registration fee Rs 2,499 to "
              b"hr.onboarding@okicici and email documents to careers-desk@hire-now.example) ET\n%%EOF\n")


CASES = [
    {"title": "Altered UPI payment screenshot", "category": "financial_fraud", "priority": "urgent",
     "ref": "FIR 412/2026, Cyberabad", "target": "under_examination",
     "desc": "Victim reports the seller sent a payment screenshot showing Rs 48,000; bank shows no credit.",
     "evidence": [("Payment screenshot from victim's iPhone", "IMG_2041.jpg", _edited_screenshot,
                   "Cellebrite UFED 7.69")],
     "runs": [("examiner", ["metadata", "ela", "strings"])],
     "notes": [("examiner", "Opened IMG_2041.jpg. EXIF intact: iPhone 13, 28 Nov 21:14, GPS near Kukatpally. "
                            "ELA shows a sharply bounded block over the amount field — consistent with a "
                            "pasted, separately compressed patch. Requesting the bank statement to confirm.")]},
    {"title": "Sextortion messages via WhatsApp", "category": "harassment", "priority": "urgent",
     "ref": "Complaint 88/2026", "target": "peer_review",
     "desc": "Victim received threats demanding payment. Chat exported from victim's phone.",
     "evidence": [("WhatsApp chat export", "chat_export.txt", lambda: CHAT_EXPORT, "Magnet ACQUIRE 2.71")],
     "runs": [("examiner", ["strings", "yara"]), ("reviewer", ["strings"])],
     "notes": [("examiner", "Strings tool extracted 2 UPI IDs (oksbi, ybl), 1 Bitcoin address, 1 phone number "
                            "and 1 URL. Recommend requests to NPCI/banks for the UPI handles.")]},
    {"title": "Ransomware at a diagnostic clinic", "category": "cyber_intrusion", "priority": "urgent",
     "ref": "Incident IR-2026-031", "target": "report_approved",
     "desc": "Reception PC files encrypted; ransom note and a suspicious executable recovered.",
     "evidence": [("Ransom note from desktop", "READ_ME_NOW.txt", lambda: RANSOM_NOTE, "FTK Imager 4.7.1"),
                  ("Suspicious executable from %TEMP%", "svch0st.exe", lambda: FAKE_DROPPER, "FTK Imager 4.7.1")],
     "runs": [("examiner", ["yara", "entropy", "strings"]), ("reviewer", ["yara"])],
     "notes": [("examiner", "YARA flags UPX packing, process-injection APIs and an encoded PowerShell command "
                            "in svch0st.exe; ransom note matches the ransom-note rule. C2 candidate "
                            "203.0.113.77 (documentation range in this demo).")]},
    {"title": "Bank KYC phishing campaign (email and SMS)", "category": "financial_fraud", "priority": "routine",
     "ref": "Complaint 102/2026", "target": "under_examination",
     "desc": "Several residents received fake KYC emails and SMS messages; one lost Rs 49,999.",
     "evidence": [("Phishing email from victim's inbox", "URGENT_YONO_blocked.eml", _phishing_email,
                   "Mail export (hash verified)"),
                  ("Android SMS database", "mmssms.db", _sms_database, "Oxygen Forensic 16.1")],
     "runs": [("examiner", ["email", "sqlite", "strings"])],
     "notes": [("examiner", "Email fails SPF and DMARC; Reply-To and Return-Path point to other domains and the "
                            "display name impersonates the bank. SMS database shows the victim being asked for an "
                            "OTP by the same number given in the email (7032119876).")]},
    {"title": "HR data leaked from employee laptop", "category": "data_theft", "priority": "routine",
     "ref": "Internal INV-07", "target": "assigned",
     "desc": "Employee list found on a paste site; laptop collected for examination.",
     "evidence": [("Exported HR spreadsheet", "employees_q3.csv", lambda: HR_EXPORT, "FTK Imager 4.7.1")]},
    {"title": "Fake job offer and registration fee", "category": "financial_fraud", "priority": "routine",
     "ref": "Complaint 117/2026", "target": "under_examination",
     "desc": "Student paid a registration fee after a fake offer letter.",
     "evidence": [("Offer letter PDF", "offer_letter.pdf", lambda: FAKE_OFFER, "Manual export (hash verified)"),
                  ("'Onboarding form' attachment", "Onboarding_Form.docm", _macro_document,
                   "Manual export (hash verified)")],
     "runs": [("examiner", ["pdf", "archive", "hex"])]},
    {"title": "Cyberstalking via fake Instagram profiles", "category": "harassment", "priority": "routine",
     "ref": "Complaint 121/2026", "target": "submitted", "desc": "Awaiting device seizure.", "evidence": []},
]


# ---------------------------------------------------------------- helpers

def _acquired_at(case, item_number):
    """A plausible imaging time: a day or two before the evidence reaches the lab, a little apart per item.
    It is a value the submitter types in, so dating it earlier is realistic. Audit times are always real."""
    return (utcnow() - timedelta(days=1 + case.id % 3, hours=3)
            + timedelta(minutes=17 * (item_number - 1))).replace(second=0, microsecond=0)


def _add_evidence(case, submitter, description, filename, data, tool) -> Evidence:
    stored = storage.store_encrypted(io.BytesIO(data), current_app.config["EVIDENCE_DIR"])
    description_sig, mismatch = signatures.detect(stored.head, filename)
    n = (db.session.query(db.func.max(Evidence.item_number)).filter_by(case_id=case.id).scalar() or 0) + 1
    ev = Evidence(case_id=case.id, item_number=n, description=description, original_filename=filename,
                  size_bytes=stored.size, md5=stored.md5, sha1=stored.sha1, sha256=stored.sha256,
                  client_sha256=stored.sha256, acquisition_algorithm="sha256", acquisition_hash=stored.sha256,
                  imaging_tool=tool, acquired_at=_acquired_at(case, n), stored_name=stored.stored_name,
                  key_wrapped=crypto.encrypt(stored.key.hex(), f"evidence:{stored.stored_name}"),
                  file_signature=(description_sig + (" — extension mismatch" if mismatch else ""))[:80],
                  submitted_by_id=submitter.id, status="hash_verified")
    db.session.add(ev)
    db.session.commit()
    audit.record("evidence.received", f"case:{case.id}", actor=submitter, item=ev.label,
                 evidence=f"evidence:{ev.id}", sha256=ev.sha256, size=ev.size_bytes, demo="yes")
    return ev


def _run(ev, user, tool, data):
    import json
    result = run_tool(tool, data, filename=ev.original_filename)
    output = json.dumps(result.output, sort_keys=True, separators=(",", ":"), ensure_ascii=False) \
        if result.output is not None else None
    run = AnalysisRun(evidence_id=ev.id, tool=tool, tool_version=TOOLS[tool].version()[:120], parameters="{}",
                      input_sha256=ev.sha256, status=result.status, output=output,
                      output_sha256=hashlib.sha256(output.encode()).hexdigest() if output else None,
                      error=result.error[:500] or None,
                      sandbox=json.dumps(result.layers, sort_keys=True, separators=(",", ":")),
                      duration_ms=result.duration_ms, run_by_id=user.id, run_by_role=user.role)
    db.session.add(run)
    db.session.commit()
    audit.record("analysis.run", f"case:{ev.case_id}", actor=user, evidence=f"evidence:{ev.id}", run=run.id,
                 tool=tool, status=run.status, output_sha256=run.output_sha256 or "")


def _step(case, user, name):
    t = workflow.apply(user, case, name)
    db.session.commit()
    audit.record("case.transition", f"case:{case.id}", actor=user, step=t.name, to=t.target)


def _write_report(case, author, spec):
    from .reports.models import Report, ReportRevision
    from .reports.routes import _canonical, build_snapshot
    notes = " ".join(text for _, text in spec.get("notes", []))
    text = {"summary": f"Examination of {len(case.evidence)} item(s) for: {case.title}.",
            "scope": "Working copies were verified against their acquisition hashes, then examined with the "
                     "tools listed below inside EviTra's sandbox.",
            "findings": notes or "See tool runs below.",
            "conclusion": "Findings are consistent with the complaint. They show what the evidence contains; "
                          "they do not by themselves identify who created it."}
    report = Report(case_id=case.id)
    db.session.add(report)
    db.session.flush()
    snapshot = _canonical(build_snapshot(case, text))
    rev = ReportRevision(report_id=report.id, version=1, author_id=author.id, snapshot=snapshot,
                         sha256=hashlib.sha256(snapshot.encode()).hexdigest())
    db.session.add(rev)
    db.session.commit()
    db.session.refresh(case)
    audit.record("report.revised", f"case:{case.id}", actor=author, version=1, sha256=rev.sha256)
    return rev


ORDER = ["submitted", "intake_verified", "assigned", "under_examination", "peer_review", "report_approved"]


# ---------------------------------------------------------------- command

def register_cli(app: Flask) -> None:
    @app.cli.command("seed-demo")
    @click.option("--password", help="Password for every demo account (prompted if omitted)")
    def seed_demo(password: str | None):
        """Fill an EMPTY database with fictional demo cases and users."""
        if app.config.get("EVITRA_ENV") == "production":
            raise click.ClickException("Refusing to seed demo data in production.")
        if User.query.first() is not None:
            raise click.ClickException("The database already has users. Demo data only goes into an empty database.")
        password = password or click.prompt("Password for all demo accounts", hide_input=True,
                                            confirmation_prompt=True)
        problems = password_problems(password)
        if problems:
            raise click.ClickException(" ".join(problems))

        users, secrets_out = {}, []
        for key, name, role in PEOPLE:
            u = User(email=f"{key}@demo.evitra.example", name=name, role=role,
                     password_hash=hash_password(password))
            db.session.add(u)
            db.session.flush()
            secret = pyotp.random_base32()
            u.totp_secret_enc = crypto.encrypt(secret, f"totp:{u.id}")
            users[key] = u
            secrets_out.append((u.email, role, secret))
        db.session.commit()
        for u in users.values():
            audit.record("user.created_demo", f"user:{u.id}", role=u.role)

        for spec in CASES:
            officer, custodian = users["officer"], users["custodian"]
            examiner, reviewer = users["examiner"], users["reviewer"]
            case = Case(case_number="TMP-" + secrets.token_hex(8), title=spec["title"], category=spec["category"],
                        priority=spec["priority"], external_ref=spec["ref"], description=spec["desc"],
                        requested_by_id=officer.id, status="submitted")
            db.session.add(case)
            db.session.flush()
            case.case_number = f"EVT-{case.created_at.year}-{case.id:05d}"
            db.session.commit()
            audit.record("case.created", f"case:{case.id}", actor=officer, case_number=case.case_number, demo="yes")

            items = [(_add_evidence(case, officer, d, f, make(), t), make) for d, f, make, t in spec["evidence"]]
            target = ORDER.index(spec["target"])
            if target >= 1:
                _step(case, custodian, "verify_intake")
            if target >= 2:
                for role_on_case, person in (("examiner", examiner), ("reviewer", reviewer)):
                    db.session.add(CaseAssignment(case_id=case.id, user_id=person.id, role_on_case=role_on_case,
                                                  assigned_by_id=custodian.id))
                db.session.commit()
                db.session.refresh(case)
                audit.record("case.assigned", f"case:{case.id}", actor=custodian, examiner=f"user:{examiner.id}",
                             reviewer=f"user:{reviewer.id}")
                _step(case, custodian, "assign")
            if target >= 3:
                _step(case, examiner, "start_examination")
                for who, tools in spec.get("runs", []):
                    if who == "examiner":
                        for ev, make in items:
                            data = make()
                            for tool in tools:
                                _run(ev, examiner, tool, data)
                for who, text in spec.get("notes", []):
                    ev = items[0][0]
                    note = ExaminerNote(evidence_id=ev.id, author_id=users[who].id, body=text,
                                        body_sha256=hashlib.sha256(text.encode()).hexdigest())
                    db.session.add(note)
                    db.session.commit()
                    audit.record("note.added", f"case:{case.id}", actor=users[who], note=note.id)
            if target >= 4:
                _write_report(case, examiner, spec)
                _step(case, examiner, "submit_for_review")
                for who, tools in spec.get("runs", []):
                    if who == "reviewer":
                        for ev, make in items:
                            data = make()
                            for tool in tools:
                                _run(ev, reviewer, tool, data)
            if target >= 5:
                _step(case, reviewer, "approve_report")
                case.report.approved_revision_id = case.report.latest.id
                db.session.commit()
                audit.record("report.approved", f"case:{case.id}", actor=reviewer, version=case.report.latest.version,
                             sha256=case.report.latest.sha256)
            click.echo(f"  {case.case_number}  {workflow.STATES[case.status]:<20} {case.title}")

        click.echo("\nDemo accounts (all fictional). Add each 2FA key to an authenticator app:")
        for email, role, secret in secrets_out:
            click.echo(f"  {role:<10} {email:<32} 2FA key: {secret}")
        click.echo("\nAll accounts use the password you entered.")
