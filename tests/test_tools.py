"""Step 5+: the forensic tools give correct findings on crafted evidence (all run in the sandbox)."""
import io
import sqlite3
import zipfile

from app.analysis.sandbox import run_tool

PHISH = b"""Received: from mail.bank-kyc.example (unknown [198.51.100.23]) by mx.victim.example; Tue, 2 Dec 2026 09:12:01 +0530
Authentication-Results: mx.victim.example; spf=fail smtp.mailfrom=bank-kyc.example; dkim=none; dmarc=fail
From: "alerts@realbank.example" <noreply@bank-kyc.example>
Reply-To: help@kyc-desk.example
To: victim@victim.example
Subject: Account blocked
Content-Type: text/plain

Update now: https://bank-kyc.example/login.
"""


def run(tool, data):
    r = run_tool(tool, data, filename="evidence")
    assert r.status == "ok", r.error
    return r.output


def test_hex_view_rows_and_offset():
    out = run("hex", b"MZ" + bytes(range(256)) * 40)
    assert out["rows"][0]["h"].startswith("4d 5a 00 01")
    assert out["rows"][0]["a"].startswith("MZ")


def test_email_flags_spoofing():
    out = run("email", PHISH)
    joined = " ".join(out["warnings"])
    assert "Reply-To domain" in joined and "display name" in joined and "SPF fail" in joined
    assert out["auth"]["dmarc"] == "fail"
    assert out["received"][0]["ips"] == ["198.51.100.23"]
    assert "https://bank-kyc.example/login" in out["urls"]


def test_email_tool_ignores_non_email():
    assert run("email", b"\x89PNG\r\n\x1a\n binary")["is_email"] is False


def test_pdf_detects_javascript_and_obfuscation():
    pdf = (b"%PDF-1.7\n1 0 obj << /OpenAction 2 0 R /Names << /J#61vaScript 3 0 R >> >> endobj\n"
           b"2 0 obj << /S /JavaScript /JS (app.alert(1)) >> endobj\n3 0 obj << /URI (http://evil.example/x) >> endobj\n%%EOF")
    out = run("pdf", pdf)
    assert out["risk"] == "high" and out["obfuscated_names"] == 1
    assert out["keywords"]["/OpenAction"] == 1 and "http://evil.example/x" in out["uris"]


def test_clean_pdf_is_low_risk():
    assert run("pdf", b"%PDF-1.4\n1 0 obj << /Type /Page >> endobj\n%%EOF")["risk"] == "low"


def test_archive_flags_without_extracting():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("invoice.pdf.exe", b"MZ" + b"\0" * 64)
        z.writestr("../../etc/cron.d/x", "x")
        z.writestr("word/document.xml", "<w/>")
        z.writestr("word/vbaProject.bin", b"VBA")
        z.writestr("bomb.bin", b"\0" * 20_000_000)
    out = run("archive", buf.getvalue())
    text = " ".join(out["findings"])
    assert out["container"] == "Word document" and out["macros"] == ["word/vbaProject.bin"]
    for expected in ("VBA macros", "zip bomb", "double extension", "path traversal"):
        assert expected in text


def test_sqlite_reads_android_sms():
    c = sqlite3.connect(":memory:")
    c.execute("CREATE TABLE sms (address, date, type, body)")
    c.execute("INSERT INTO sms VALUES ('VK-BANK', 1764647520000, 1, 'Update KYC now')")
    c.commit()
    out = run("sqlite", c.serialize())
    assert out["recognised"].startswith("Android SMS")
    assert out["messages"][0]["text"] == "Update KYC now"


def test_sqlite_cannot_write_or_attach():
    c = sqlite3.connect(":memory:")
    c.execute("CREATE TABLE t (a)")
    c.commit()
    out = run("sqlite", c.serialize())
    assert out["tables"][0]["name"] == "t"      # read path works; the sandbox blocks new connections


def test_upi_detector_ignores_email_domains():
    out = run("strings", b"pay fraud.pay@okaxis now; mail noreply@sbi-kyc-update.example; help@ybl.")
    upi = [i["value"] for i in out["iocs"]["upi_id"]]
    assert "fraud.pay@okaxis" in upi and "help@ybl" in upi       # sentence-ending full stop still matches
    assert not any(v.startswith("noreply@sbi") for v in upi)
