"""Case workflow as a state machine (design doc §4).

Every allowed move is listed in TRANSITIONS. Anything not listed is
impossible, whoever asks. Each transition says who may perform it and what
must be true first; the server checks both on every request.

A report must be saved before review; approval locks the approved report
revision, and disposal crypto-shreds the working copies.
"""
from collections import OrderedDict
from dataclasses import dataclass
from typing import Callable

STATES = OrderedDict([
    ("submitted", "Submitted"),
    ("intake_verified", "Intake verified"),
    ("assigned", "Assigned"),
    ("under_examination", "Under examination"),
    ("peer_review", "Peer review"),
    ("report_approved", "Report approved"),
    ("disposed", "Working copy disposed"),
    ("closed", "Closed"),
])

# Assignments may change until the report goes to review; after that the
# people who did the work are fixed in the record.
ASSIGNABLE_STATES = {"submitted", "intake_verified", "assigned", "under_examination"}


class WorkflowError(Exception):
    pass


def _is_custodian(user, case) -> bool:
    return user.can("cases:manage")


def _is_assigned(role_on_case: str, permission: str):
    def check(user, case) -> bool:
        assignee = case.assignee(role_on_case)
        return assignee is not None and assignee.id == user.id and user.can(permission)
    return check


_examiner = _is_assigned("examiner", "evidence:analyse")
_reviewer = _is_assigned("reviewer", "reports:review")


def _has_verified_evidence(case) -> str | None:
    if not any(e.status == "hash_verified" for e in case.evidence):
        return "Add at least one evidence item that passed the hash checks first."
    return None


def _has_report(case) -> str | None:
    report = getattr(case, "report", None)
    if report is None or not report.revisions:
        return "Write and save the examination report first."
    return None


def _needs_both_assigned(case) -> str | None:
    ex, rv = case.assignee("examiner"), case.assignee("reviewer")
    if ex is None or rv is None:
        return "Assign both an examiner and a reviewer first."
    if ex.id == rv.id:                          # four-eyes rule
        return "The reviewer must be a different person from the examiner."
    return None


@dataclass(frozen=True)
class Transition:
    name: str
    label: str
    source: str
    target: str
    allowed: Callable
    precondition: Callable | None = None
    needs_reason: bool = False
    style: str = "primary"
    confirm: str = ""            # consequence shown next to a required checkbox; empty = routine step
    fix_hint: str = ""           # how to unblock it when the precondition fails


TRANSITIONS = (
    Transition("verify_intake", "Mark intake verified", "submitted", "intake_verified", _is_custodian,
               _has_verified_evidence, fix_hint="evidence"),
    Transition("assign", "Confirm assignment", "intake_verified", "assigned", _is_custodian,
               _needs_both_assigned, fix_hint="assignments"),
    Transition("start_examination", "Start examination", "assigned", "under_examination", _examiner),
    Transition("submit_for_review", "Submit for peer review", "under_examination", "peer_review", _examiner,
               _has_report, fix_hint="report"),
    Transition("approve_report", "Approve report", "peer_review", "report_approved", _reviewer,
               confirm="Approving records that you reproduced and agree with the findings. The examiner and "
                       "reviewer for this case can no longer be changed."),
    Transition("reject_report", "Return to examiner", "peer_review", "under_examination", _reviewer,
               needs_reason=True, style="danger"),
    Transition("dispose", "Approve working-copy disposal", "report_approved", "disposed", _is_custodian,
               style="danger",
               confirm="The encrypted working copies of this case's evidence will be destroyed and cannot be "
                       "recovered from EviTra. The master copies held by the custodian are not affected."),
    Transition("close", "Close case", "disposed", "closed", _is_custodian,
               confirm="Closing makes the case read-only. Its audit history stays available to auditors."),
)

BY_NAME = {t.name: t for t in TRANSITIONS}


def available(user, case) -> list[Transition]:
    return [t for t in TRANSITIONS if t.source == case.status and t.allowed(user, case)]


def blocked_reason(t: Transition, case) -> str | None:
    """Why an allowed step can't be taken yet (shown next to a disabled button)."""
    return t.precondition(case) if t.precondition else None


def apply(user, case, name: str, reason: str = "") -> Transition:
    t = BY_NAME.get(name)
    if t is None or t.source != case.status:
        raise WorkflowError("That step is not possible from the case's current state.")
    if not t.allowed(user, case):
        raise WorkflowError("You are not allowed to perform this step on this case.")
    if t.precondition:
        problem = t.precondition(case)
        if problem:
            raise WorkflowError(problem)
    if t.needs_reason and len(reason.strip()) < 10:
        raise WorkflowError("Give a reason (at least 10 characters).")
    case.status = t.target
    return t


def state_index(status: str) -> int:
    return list(STATES).index(status)
