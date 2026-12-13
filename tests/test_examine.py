"""Step 5: examination workspace — sandboxed runs, reproduction, append-only notes."""
import io
import json
import os
import re

import pytest
from PIL import ExifTags, Image
from sqlalchemy.exc import DatabaseError

from app.analysis.models import AnalysisRun, ExaminerNote
from app.audit import verify_chain
from app.audit.models import AuditEvent
from app.cases.models import Case
from app.evidence.models import Evidence
from app.extensions import db
from conftest import upload_evidence, write_report


def _jpeg_with_gps() -> bytes:
    img = Image.new("RGB", (64, 48), (30, 60, 120))
    exif = img.getexif()
    exif[0x010F], exif[0x0110] = "Apple", "iPhone 14"
    exif[ExifTags.IFD.GPSInfo] = {1: "N", 2: (17.0, 23.0, 6.36), 3: "E", 4: (78.0, 29.0, 12.6)}
    buf = io.BytesIO()
    img.save(buf, "JPEG", quality=95, exif=exif)
    return buf.getvalue()


JPEG = _jpeg_with_gps()


@pytest.fixture
def lab(make_user, as_user):
    users = {r: make_user(r) for r in ("officer", "custodian", "examiner", "reviewer", "auditor")}
    users["examiner2"] = make_user("examiner", email="examiner2@lab.test")
    c = {k: as_user(u) for k, u in users.items()}
    r = c["officer"].post("/cases/new", data={"title": "Doctored photo", "category": "other", "priority": "routine"})
    case = db.session.get(Case, int(re.search(r"/cases/(\d+)", r.headers["Location"]).group(1)))
    upload_evidence(c["officer"], case.id, content=JPEG, filename="IMG_0001.jpg")
    c["custodian"].post(f"/cases/{case.id}/assign",
                        data={"examiner": users["examiner"].id, "reviewer": users["reviewer"].id})
    for who, step in (("custodian", "verify_intake"), ("custodian", "assign"), ("examiner", "start_examination")):
        c[who].post(f"/cases/{case.id}/transition/{step}")
    db.session.refresh(case)
    assert case.status == "under_examination"
    return users, c, case, Evidence.query.one()


def _run(client, ev, tool, **params):
    return client.post(f"/examine/evidence/{ev.id}/run/{tool}", data=params)


def test_examiner_runs_metadata_in_sandbox(lab):
    _, c, case, ev = lab
    assert _run(c["examiner"], ev, "metadata").status_code == 302
    run = AnalysisRun.query.one()
    out = json.loads(run.output)
    assert run.status == "ok" and run.input_sha256 == ev.sha256
    assert out["exif"]["Model"] == "iPhone 14"
    assert out["gps"]["latitude"] == pytest.approx(17.3851, abs=1e-4)
    assert json.loads(run.sandbox)["audit_hook"] is True
    assert AuditEvent.query.filter_by(action="analysis.run").count() == 1
    page = c["examiner"].get(f"/examine/evidence/{ev.id}").data.decode()
    assert "iPhone 14" in page and "17.3851" in page


@pytest.mark.parametrize("tool", ["metadata", "strings", "hex", "entropy", "ela", "email", "pdf", "archive", "sqlite", "yara"])
def test_every_tool_runs(lab, tool):
    _, c, _, ev = lab
    _run(c["examiner"], ev, tool)
    run = AnalysisRun.query.one()
    assert run.status == "ok", run.error
    assert c["examiner"].get(f"/examine/evidence/{ev.id}?run={run.id}").status_code == 200


def test_runs_are_deterministic(lab):
    _, c, _, ev = lab
    _run(c["examiner"], ev, "ela")
    _run(c["examiner"], ev, "ela")
    a, b = AnalysisRun.query.order_by(AnalysisRun.id).all()
    assert a.output_sha256 == b.output_sha256
    assert "Reproduced" in c["examiner"].get(f"/examine/evidence/{ev.id}?run={b.id}").data.decode()


def test_reviewer_reproduces_during_peer_review(lab):
    _, c, case, ev = lab
    _run(c["examiner"], ev, "strings")
    assert _run(c["reviewer"], ev, "strings").status_code == 302
    assert AnalysisRun.query.count() == 1                     # not during examination
    write_report(c["examiner"], case.id)
    c["examiner"].post(f"/cases/{case.id}/transition/submit_for_review")
    _run(c["reviewer"], ev, "strings")
    first, second = AnalysisRun.query.order_by(AnalysisRun.id).all()
    assert second.run_by_role == "reviewer" and first.output_sha256 == second.output_sha256
    assert _run(c["examiner"], ev, "strings") and AnalysisRun.query.count() == 2   # examiner locked out now


def test_unassigned_examiner_cannot_see_or_run(lab):
    _, c, _, ev = lab
    assert c["examiner2"].get(f"/examine/evidence/{ev.id}").status_code == 404
    assert _run(c["examiner2"], ev, "metadata").status_code == 404


def test_auditor_reads_but_cannot_run(lab):
    _, c, _, ev = lab
    _run(c["examiner"], ev, "entropy")
    assert c["auditor"].get(f"/examine/evidence/{ev.id}").status_code == 200
    assert _run(c["auditor"], ev, "entropy").status_code == 403


@pytest.mark.parametrize("role", ["officer", "custodian"])
def test_other_roles_have_no_access(lab, role):
    _, c, _, ev = lab
    assert c[role].get(f"/examine/evidence/{ev.id}").status_code == 403


def test_unknown_tool_rejected(lab):
    _, c, _, ev = lab
    assert _run(c["examiner"], ev, "selftest.environment").status_code == 404
    assert AnalysisRun.query.count() == 0


def test_tampered_evidence_is_never_analysed(app, lab):
    _, c, _, ev = lab
    path = os.path.join(app.config["EVIDENCE_DIR"], ev.stored_name)
    data = bytearray(open(path, "rb").read())
    data[30] ^= 0xFF
    open(path, "wb").write(bytes(data))
    _run(c["examiner"], ev, "metadata")
    assert AnalysisRun.query.count() == 0
    assert AuditEvent.query.filter_by(action="evidence.integrity_failure").count() == 1


def test_notes_are_append_only(lab):
    _, c, _, ev = lab
    _run(c["examiner"], ev, "entropy")
    c["examiner"].post(f"/examine/evidence/{ev.id}/notes", data={"body": "Opened IMG_0001.jpg; EXIF intact."})
    note = ExaminerNote.query.one()
    assert note.body.startswith("Opened")
    with pytest.raises(DatabaseError):
        db.session.execute(db.text("UPDATE examiner_notes SET body='rewritten'"))
        db.session.commit()
    db.session.rollback()
    with pytest.raises(DatabaseError):
        db.session.execute(db.text("DELETE FROM analysis_runs"))
        db.session.commit()
    db.session.rollback()
    assert verify_chain().ok
