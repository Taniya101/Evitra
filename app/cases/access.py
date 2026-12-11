"""Object-level access control: WHICH cases a user may see (design doc §3).

The role says what kind of action a user may take; this module decides
whether they may touch *this* case. A user who cannot see a case gets a 404,
not a 403 — so guessing IDs in the URL doesn't even confirm a case exists.
"""
from flask import abort

from ..extensions import db
from .models import Case, CaseAssignment


def visible_cases(user):
    """Query of the cases this user may see."""
    q = Case.query
    if user is None or not user.can("cases:view"):
        return q.filter(db.false())
    if user.can("cases:manage") or user.can("audit:read"):       # custodian, auditor
        return q
    if user.can("evidence:submit"):                              # case officer: own requests only
        return q.filter(Case.requested_by_id == user.id)
    # examiner / reviewer: only cases they are currently assigned to
    assigned = (db.session.query(CaseAssignment.case_id)
                .filter(CaseAssignment.user_id == user.id, CaseAssignment.ended_at.is_(None)))
    return q.filter(Case.id.in_(assigned))


def get_case_or_404(user, case_id: int) -> Case:
    case = visible_cases(user).filter(Case.id == case_id).one_or_none()
    if case is None:
        abort(404)
    return case
