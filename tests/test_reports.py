"""Step 6: reports — versioned, hashed, append-only, approved by the reviewer; Section 63 data."""
import json
import re

import pytest
from sqlalchemy.exc import DatabaseError

from app.audit.models import AuditEvent
from app.cases.models import Case
from app.evidence.models import Evidence
from app.extensions import db
from app.reports.models import ReportRevision
from conftest import upload_evidence, write_report


@pytest.fixture
def lab(make_user, as_user):
    users = {r: make_user(r) for r in ("officer", "custodian", "examiner", "reviewer", "auditor")}
    users["examiner2"] = make_user("examiner", email="examiner2@lab.test")
    c = {k: as_user(u) for k, u in users.items()}
    r = c["officer"].post("/cases/new", data={"title": "Report test", "category": "other", "priority": "routine"})
    case = db.session.get(Case, int(re.search(r"/cases/(\d+)", r.headers["Location"]).group(1)))
    upload_evidence(c["officer"], case.id)
    c["custodian"].post(f"/cases/{case.id}/assign",
                        data={"examiner": users["examiner"].id, "reviewer": users["reviewer"].id})
    for who, step in (("custodian", "verify_intake"), ("custodian", "assign"), ("examiner", "start_examination")):
        c[who].post(f"/cases/{case.id}/transition/{step}")
    c["examiner"].post(f"/examine/evidence/{Evidence.query.one().id}/run/entropy")
    db.session.refresh(case)
    return users, c, case


def _status(case):
    db.session.refresh(case)
    return case.status


def test_report_versions_are_hashed_snapshots(lab):
    _, c, case = lab
    assert write_report(c["examiner"], case.id).status_code == 302
    write_report(c["examiner"], case.id, conclusion="Revised conclusion with limits stated.")
    v1, v2 = ReportRevision.query.order_by(ReportRevision.version).all()
    snap = json.loads(v1.snapshot)
    assert v1.sha256 != v2.sha256
    assert snap["evidence"][0]["sha256"] == Evidence.query.one().sha256
    assert snap["runs"][0]["tool"] == "Entropy"
    assert json.loads(v2.snapshot)["text"]["conclusion"].startswith("Revised")
    assert AuditEvent.query.filter_by(action="report.revised").count() == 2


def test_revisions_are_append_only(lab):
    _, c, case = lab
    write_report(c["examiner"], case.id)
    with pytest.raises(DatabaseError):
        db.session.execute(db.text("UPDATE report_revisions SET snapshot='{}'"))
        db.session.commit()
    db.session.rollback()


def test_required_sections(lab):
    _, c, case = lab
    write_report(c["examiner"], case.id, findings="")
    assert ReportRevision.query.count() == 0


@pytest.mark.parametrize("who", ["examiner2", "reviewer", "custodian"])
def test_only_assigned_examiner_writes(lab, who):
    _, c, case = lab
    r = write_report(c[who], case.id)
    assert r.status_code in (302, 403, 404)
    assert ReportRevision.query.count() == 0


def test_review_needs_a_report(lab):
    _, c, case = lab
    c["examiner"].post(f"/cases/{case.id}/transition/submit_for_review")
    assert _status(case) == "under_examination"
    write_report(c["examiner"], case.id)
    c["examiner"].post(f"/cases/{case.id}/transition/submit_for_review")
    assert _status(case) == "peer_review"


def test_approval_locks_the_report(lab):
    _, c, case = lab
    write_report(c["examiner"], case.id)
    c["examiner"].post(f"/cases/{case.id}/transition/submit_for_review")
    c["reviewer"].post(f"/cases/{case.id}/transition/approve_report", data={"confirmed": "yes"})
    db.session.refresh(case)
    rev = case.report.latest
    assert case.report.approved_revision_id == rev.id
    assert AuditEvent.query.filter_by(action="report.approved").one().details.find(rev.sha256) > 0
    write_report(c["examiner"], case.id, summary="Sneaky change after approval")
    assert ReportRevision.query.count() == 1


def test_officer_sees_report_only_after_approval(lab):
    _, c, case = lab
    write_report(c["examiner"], case.id)
    assert c["officer"].get(f"/reports/case/{case.id}").status_code == 403
    c["examiner"].post(f"/cases/{case.id}/transition/submit_for_review")
    c["reviewer"].post(f"/cases/{case.id}/transition/approve_report", data={"confirmed": "yes"})
    assert c["officer"].get(f"/reports/case/{case.id}").status_code == 200


def test_print_and_section63(lab):
    _, c, case = lab
    write_report(c["examiner"], case.id)
    ev = Evidence.query.one()
    printed = _text(c["auditor"].get(f"/reports/case/{case.id}/print"))
    assert "DRAFT" in printed and ev.sha256 in printed
    assert "Not approved — this is a draft" in printed
    s63 = _text(c["auditor"].get(f"/reports/case/{case.id}/section63"))
    assert ev.md5 in s63 and ev.sha1 in s63 and ev.sha256 in s63
    assert "not a certificate" in s63


def _text(response) -> str:
    """Page HTML with the hash break points (<wbr>) removed, so full hashes can be searched for."""
    return response.data.decode().replace("<wbr>", "")


def test_printed_report_names_the_approval_and_explains_its_hash(lab):
    users, c, case = lab
    write_report(c["examiner"], case.id)
    c["examiner"].post(f"/cases/{case.id}/transition/submit_for_review")
    c["reviewer"].post(f"/cases/{case.id}/transition/approve_report", data={"confirmed": "yes"})
    db.session.refresh(case)
    rev = case.report.latest
    event = AuditEvent.query.filter_by(action="report.approved").one()
    printed = _text(c["auditor"].get(f"/reports/case/{case.id}/print"))
    assert f"{users['reviewer'].name} (reviewer), {event.created_at.strftime('%Y-%m-%d %H:%M:%S')} UTC" in printed
    assert f"Audit log entry #{event.id}" in printed
    assert rev.sha256 in printed and "not of this PDF" in printed
    assert users["reviewer"].email not in printed          # the label's e-mail part is not printed
    assert f"{case.case_number} · examination report v{rev.version}" in printed   # running footer


def test_hashes_break_only_between_groups(lab):
    _, c, case = lab
    write_report(c["examiner"], case.id)
    ev = Evidence.query.one()
    html = c["auditor"].get(f"/reports/case/{case.id}/print").data.decode()
    grouped = "<wbr>".join(ev.sha256[i:i + 8] for i in range(0, 64, 8))
    assert f'<span class="hexwrap">{grouped}</span>' in html
