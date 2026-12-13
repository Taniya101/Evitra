"""Step 3: cases, object-level access control and the workflow state machine."""
import re

import pytest

from app.audit import verify_chain
from app.audit.models import AuditEvent
from app.cases.models import Case
from app.extensions import db
from conftest import upload_evidence, write_report

NEW_CASE = {"title": "Phishing complaint – bank", "category": "financial_fraud", "priority": "routine",
            "external_ref": "FIR 123/2026", "description": "Examine the complainant's phone."}


@pytest.fixture
def team(make_user, as_user):
    users = {r: make_user(r) for r in ("officer", "custodian", "examiner", "reviewer", "auditor", "admin")}
    users["examiner2"] = make_user("examiner", email="examiner2@lab.test")
    clients = {k: as_user(u) for k, u in users.items()}
    return users, clients


def _create_case(client) -> Case:
    r = client.post("/cases/new", data=NEW_CASE)
    assert r.status_code == 302
    case_id = int(re.search(r"/cases/(\d+)", r.headers["Location"]).group(1))
    return db.session.get(Case, case_id)


def _step(client, case, name, confirmed=True, **data):
    if confirmed:
        data.setdefault("confirmed", "yes")
    return client.post(f"/cases/{case.id}/transition/{name}", data=data)


def _assign(client, case, examiner, reviewer):
    return client.post(f"/cases/{case.id}/assign", data={"examiner": examiner.id, "reviewer": reviewer.id})


def _status(case) -> str:
    db.session.refresh(case)
    return case.status


# ---------- creation ----------

def test_officer_creates_case(team):
    users, c = team
    case = _create_case(c["officer"])
    assert re.fullmatch(r"EVT-\d{4}-\d{5}", case.case_number)
    assert case.status == "submitted" and case.requested_by_id == users["officer"].id
    assert AuditEvent.query.filter_by(action="case.created", target=f"case:{case.id}").count() == 1


@pytest.mark.parametrize("role", ["examiner", "reviewer", "auditor", "admin"])
def test_other_roles_cannot_create_cases(team, role):
    _, c = team
    assert c[role].post("/cases/new", data=NEW_CASE).status_code == 403


# ---------- object-level access (IDOR) ----------

def test_unassigned_examiner_gets_404(team):
    _, c = team
    case = _create_case(c["officer"])
    assert c["examiner"].get(f"/cases/{case.id}").status_code == 404


def test_officer_sees_only_own_cases(team, make_user, as_user):
    _, c = team
    case = _create_case(c["officer"])
    other_officer = as_user(make_user("officer", email="officer2@lab.test"))
    assert other_officer.get(f"/cases/{case.id}").status_code == 404
    assert case.case_number.encode() not in other_officer.get("/cases/").data


def test_admin_cannot_see_cases(team):
    _, c = team
    case = _create_case(c["officer"])
    assert c["admin"].get(f"/cases/{case.id}").status_code == 403


def test_custodian_and_auditor_see_all(team):
    _, c = team
    case = _create_case(c["officer"])
    assert c["custodian"].get(f"/cases/{case.id}").status_code == 200
    assert c["auditor"].get(f"/cases/{case.id}").status_code == 200


def test_case_views_are_logged(team):
    users, c = team
    case = _create_case(c["officer"])
    c["auditor"].get(f"/cases/{case.id}")
    assert AuditEvent.query.filter_by(action="case.viewed", actor_id=users["auditor"].id).count() == 1


def test_removed_examiner_loses_access(team):
    users, c = team
    case = _create_case(c["officer"])
    _assign(c["custodian"], case, users["examiner"], users["reviewer"])
    assert c["examiner"].get(f"/cases/{case.id}").status_code == 200
    _assign(c["custodian"], case, users["examiner2"], users["reviewer"])
    assert c["examiner"].get(f"/cases/{case.id}").status_code == 404
    assert c["examiner2"].get(f"/cases/{case.id}").status_code == 200


# ---------- assignment rules ----------

def test_only_custodian_assigns(team):
    users, c = team
    case = _create_case(c["officer"])
    assert _assign(c["officer"], case, users["examiner"], users["reviewer"]).status_code == 403
    assert case.assignee("examiner") is None


def test_wrong_role_cannot_be_assigned(team):
    users, c = team
    case = _create_case(c["officer"])
    _assign(c["custodian"], case, users["reviewer"], users["examiner"])   # roles swapped
    db.session.refresh(case)
    assert case.assignee("examiner") is None


# ---------- workflow ----------

def _run_to(c, users, case, target):
    order = [
        ("custodian", "verify_intake", {}), ("custodian", "assign", {}),
        ("examiner", "start_examination", {}), ("examiner", "submit_for_review", {}),
        ("reviewer", "approve_report", {}), ("custodian", "dispose", {}), ("custodian", "close", {}),
    ]
    if not case.evidence:
        assert upload_evidence(c["officer"], case.id).status_code == 302
    _assign(c["custodian"], case, users["examiner"], users["reviewer"])
    for who, step, data in order:
        if _status(case) == target:
            return
        if step == "submit_for_review" and not case.report:
            assert write_report(c["examiner"], case.id).status_code == 302
            db.session.refresh(case)
        _step(c[who], case, step, **data)
    assert _status(case) == target


def test_full_workflow(team):
    users, c = team
    case = _create_case(c["officer"])
    _run_to(c, users, case, "closed")
    assert _status(case) == "closed"
    steps = [e.details for e in AuditEvent.query.filter_by(action="case.transition", target=f"case:{case.id}")]
    assert len(steps) == 7
    assert verify_chain().ok


def test_steps_cannot_be_skipped(team):
    users, c = team
    case = _create_case(c["officer"])
    _step(c["custodian"], case, "close")
    assert _status(case) == "submitted"
    assert AuditEvent.query.filter_by(action="case.transition_denied").count() == 1


def test_intake_needs_verified_evidence(team):
    users, c = team
    case = _create_case(c["officer"])
    _step(c["custodian"], case, "verify_intake")
    assert _status(case) == "submitted"
    upload_evidence(c["officer"], case.id)
    _step(c["custodian"], case, "verify_intake")
    assert _status(case) == "intake_verified"


def test_assignment_needed_before_confirming(team):
    users, c = team
    case = _create_case(c["officer"])
    upload_evidence(c["officer"], case.id)
    _step(c["custodian"], case, "verify_intake")
    _step(c["custodian"], case, "assign")
    assert _status(case) == "intake_verified"


def test_only_assigned_examiner_starts_examination(team):
    users, c = team
    case = _create_case(c["officer"])
    _run_to(c, users, case, "assigned")
    _step(c["custodian"], case, "start_examination")
    assert _status(case) == "assigned"
    _step(c["examiner"], case, "start_examination")
    assert _status(case) == "under_examination"


def test_examiner_cannot_approve_own_report(team):
    users, c = team
    case = _create_case(c["officer"])
    _run_to(c, users, case, "peer_review")
    _step(c["examiner"], case, "approve_report")
    assert _status(case) == "peer_review"
    _step(c["reviewer"], case, "approve_report")
    assert _status(case) == "report_approved"


def test_rejection_requires_reason(team):
    users, c = team
    case = _create_case(c["officer"])
    _run_to(c, users, case, "peer_review")
    _step(c["reviewer"], case, "reject_report", reason="short")
    assert _status(case) == "peer_review"
    _step(c["reviewer"], case, "reject_report", reason="Hash table missing for item 2; please add.")
    assert _status(case) == "under_examination"


def test_assignments_frozen_after_review(team):
    users, c = team
    case = _create_case(c["officer"])
    _run_to(c, users, case, "peer_review")
    _assign(c["custodian"], case, users["examiner2"], users["reviewer"])
    db.session.refresh(case)
    assert case.assignee("examiner").id == users["examiner"].id


def test_auditor_cannot_change_anything(team):
    users, c = team
    case = _create_case(c["officer"])
    _step(c["auditor"], case, "verify_intake")
    assert _status(case) == "submitted"
    assert _assign(c["auditor"], case, users["examiner"], users["reviewer"]).status_code == 403


def test_dashboard_queue_shows_next_step(team):
    users, c = team
    case = _create_case(c["officer"])
    assert case.case_number not in c["custodian"].get("/").data.decode()   # nothing to do without evidence
    upload_evidence(c["officer"], case.id)
    html = c["custodian"].get("/").data.decode()
    assert case.case_number in html and "Mark intake verified" in html


def test_irreversible_steps_need_confirmation(team):
    users, c = team
    case = _create_case(c["officer"])
    _run_to(c, users, case, "report_approved")
    _step(c["custodian"], case, "dispose", confirmed=False)
    assert _status(case) == "report_approved"
    _step(c["custodian"], case, "dispose")
    assert _status(case) == "disposed"


def test_blocked_step_explains_why(team):
    users, c = team
    case = _create_case(c["officer"])
    html = c["custodian"].get(f"/cases/{case.id}").data.decode()
    assert "disabled" in html and "Add at least one evidence item" in html


def test_disposal_crypto_shreds_working_copies(app, team):
    import os

    from app.evidence.models import Evidence
    users, c = team
    case = _create_case(c["officer"])
    _run_to(c, users, case, "report_approved")
    ev = Evidence.query.filter_by(case_id=case.id).one()
    path = os.path.join(app.config["EVIDENCE_DIR"], ev.stored_name)
    assert os.path.exists(path)
    _step(c["custodian"], case, "dispose")
    db.session.refresh(ev)
    assert ev.status == "disposed" and ev.key_wrapped is None and ev.stored_name is None
    assert not os.path.exists(path)
    assert ev.sha256                                   # the record of what was examined remains
    assert AuditEvent.query.filter_by(action="evidence.crypto_shredded").count() == 1
    assert c["examiner"].get(f"/evidence/{ev.id}/download").status_code in (403, 404)
