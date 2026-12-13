"""Step 4: evidence intake, hash verification, encryption at rest, controlled download."""
import hashlib
import os
import re

import pytest

from app.audit import verify_chain
from app.audit.models import AuditEvent
from app.cases.models import Case
from app.evidence.models import Evidence
from app.extensions import db
from conftest import EVIDENCE_BYTES, upload_evidence

NEW_CASE = {"title": "Ransomware on office PC", "category": "cyber_intrusion", "priority": "urgent"}


@pytest.fixture
def setup(make_user, as_user):
    users = {r: make_user(r) for r in ("officer", "custodian", "examiner", "reviewer", "auditor")}
    users["examiner2"] = make_user("examiner", email="examiner2@lab.test")
    c = {k: as_user(u) for k, u in users.items()}
    r = c["officer"].post("/cases/new", data=NEW_CASE)
    case = db.session.get(Case, int(re.search(r"/cases/(\d+)", r.headers["Location"]).group(1)))
    return users, c, case


def _assign(c, case, users):
    c["custodian"].post(f"/cases/{case.id}/assign",
                        data={"examiner": users["examiner"].id, "reviewer": users["reviewer"].id})


# ---------- intake checks ----------

def test_accepted_upload_records_all_hashes(setup):
    _, c, case = setup
    assert upload_evidence(c["officer"], case.id).status_code == 302
    ev = Evidence.query.one()
    assert ev.sha256 == hashlib.sha256(EVIDENCE_BYTES).hexdigest()
    assert ev.sha1 == hashlib.sha1(EVIDENCE_BYTES).hexdigest()
    assert ev.md5 == hashlib.md5(EVIDENCE_BYTES).hexdigest()
    assert ev.item_number == 1 and ev.label.endswith("/01")
    assert ev.file_signature.startswith("PNG image")
    assert AuditEvent.query.filter_by(action="evidence.received").count() == 1


def test_transit_mismatch_rejected_and_nothing_stored(app, setup):
    _, c, case = setup
    r = upload_evidence(c["officer"], case.id, browser_hash="a" * 64)
    assert r.status_code == 422
    assert Evidence.query.count() == 0
    assert os.listdir(app.config["EVIDENCE_DIR"]) == []
    assert AuditEvent.query.filter_by(action="evidence.rejected").count() == 1


def test_acquisition_mismatch_rejected(app, setup):
    _, c, case = setup
    r = upload_evidence(c["officer"], case.id, acquisition="b" * 64)
    assert r.status_code == 422
    assert Evidence.query.count() == 0
    assert os.listdir(app.config["EVIDENCE_DIR"]) == []


@pytest.mark.parametrize("algorithm", ["md5", "sha1"])
def test_other_acquisition_algorithms(setup, algorithm):
    _, c, case = setup
    assert upload_evidence(c["officer"], case.id, algorithm=algorithm).status_code == 302
    assert Evidence.query.one().acquisition_algorithm == algorithm


def test_wrong_length_acquisition_hash_rejected(setup):
    _, c, case = setup
    r = upload_evidence(c["officer"], case.id, algorithm="md5", acquisition="c" * 64)
    assert r.status_code == 200          # form error, re-shown
    assert Evidence.query.count() == 0


def test_extension_mismatch_flagged(setup):
    _, c, case = setup
    upload_evidence(c["officer"], case.id, content=b"MZ\x90\x00" + b"\x00" * 500, filename="holiday.jpg")
    assert "extension mismatch" in Evidence.query.one().file_signature


# ---------- encryption at rest ----------

def test_file_is_encrypted_on_disk(app, setup):
    _, c, case = setup
    upload_evidence(c["officer"], case.id)
    ev = Evidence.query.one()
    raw = open(os.path.join(app.config["EVIDENCE_DIR"], ev.stored_name), "rb").read()
    assert b"screenshot of UPI payment page" not in raw
    assert not raw[12:].startswith(b"\x89PNG")
    assert oct(os.stat(os.path.join(app.config["EVIDENCE_DIR"], ev.stored_name)).st_mode)[-3:] == "600"
    assert ev.stored_name != "payment.png" and "payment" not in ev.stored_name


def test_per_file_keys_are_wrapped(setup):
    _, c, case = setup
    upload_evidence(c["officer"], case.id)
    upload_evidence(c["officer"], case.id, content=EVIDENCE_BYTES + b"2")
    a, b = Evidence.query.order_by(Evidence.id).all()
    assert a.key_wrapped != b.key_wrapped
    assert len(a.key_wrapped) > 64          # wrapped (nonce + ciphertext + tag), not a raw key


# ---------- who may submit ----------

def test_other_officer_cannot_submit(setup, make_user, as_user):
    _, _, case = setup
    other = as_user(make_user("officer", email="officer2@lab.test"))
    assert upload_evidence(other, case.id).status_code == 404


def test_no_evidence_after_intake_closed(setup):
    users, c, case = setup
    upload_evidence(c["officer"], case.id)
    c["custodian"].post(f"/cases/{case.id}/transition/verify_intake")
    upload_evidence(c["officer"], case.id, content=b"late addition")
    assert Evidence.query.count() == 1


def test_examiner_cannot_submit(setup):
    _, c, case = setup
    assert upload_evidence(c["examiner"], case.id).status_code == 403


# ---------- controlled download ----------

def test_assigned_examiner_downloads_identical_file(setup):
    users, c, case = setup
    upload_evidence(c["officer"], case.id)
    _assign(c, case, users)
    ev = Evidence.query.one()
    r = c["examiner"].get(f"/evidence/{ev.id}/download")
    assert r.status_code == 200
    assert r.data == EVIDENCE_BYTES
    assert r.mimetype == "application/octet-stream"
    assert r.headers["Content-Disposition"].startswith("attachment")
    assert AuditEvent.query.filter_by(action="evidence.downloaded").count() == 1


def test_unassigned_examiner_cannot_download(setup):
    users, c, case = setup
    upload_evidence(c["officer"], case.id)
    _assign(c, case, users)
    ev = Evidence.query.one()
    assert c["examiner2"].get(f"/evidence/{ev.id}/download").status_code == 404


@pytest.mark.parametrize("role", ["officer", "custodian", "auditor"])
def test_non_examiners_cannot_download(setup, role):
    users, c, case = setup
    upload_evidence(c["officer"], case.id)
    _assign(c, case, users)
    ev = Evidence.query.one()
    assert c[role].get(f"/evidence/{ev.id}/download").status_code == 403


def test_tampered_file_is_refused(app, setup):
    users, c, case = setup
    upload_evidence(c["officer"], case.id)
    _assign(c, case, users)
    ev = Evidence.query.one()
    path = os.path.join(app.config["EVIDENCE_DIR"], ev.stored_name)
    data = bytearray(open(path, "rb").read())
    data[40] ^= 0x01                          # flip one bit of ciphertext
    open(path, "wb").write(bytes(data))
    r = c["examiner"].get(f"/evidence/{ev.id}/download")
    assert r.status_code == 500
    assert b"screenshot" not in r.data
    assert AuditEvent.query.filter_by(action="evidence.integrity_failure").count() == 1
    assert verify_chain().ok


def test_text_files_recognised():
    from app.evidence.signatures import detect
    assert detect(b"!!! ALL YOUR FILES HAVE BEEN ENCRYPTED !!!\r\n", "READ_ME.txt") == ("Plain text", False)
    assert detect(b"powershell -enc AAAA", "invoice.pdf") == ("Plain text", True)
