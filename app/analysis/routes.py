"""Examination workspace: run sandboxed tools, reproduce results, keep notes."""
import hashlib
import json

from flask import (Blueprint, abort, current_app, flash, g, redirect, render_template, request,
                   url_for)

from .. import audit, crypto
from ..auth.forms import ConfirmForm
from ..auth.permissions import require_permission
from ..cases.access import get_case_or_404, visible_cases
from ..cases.models import Case
from ..evidence import storage
from ..evidence.models import Evidence
from ..extensions import db, limiter
from ..navigation import BY_KEY
from .models import AnalysisRun, ExaminerNote
from .sandbox import Limits, run_tool
from .tools import TOOLS

bp = Blueprint("examine", __name__, url_prefix="/examine")

TOOL_PARAMS = {"strings": {"min_length": (4, 64, 6)}, "ela": {"quality": (50, 98, 90)},
               "hex": {"offset": (0, 2 ** 40, 0)}}


# ---------- who may do what ----------

def _is(user, case, role_on_case, permission) -> bool:
    person = case.assignee(role_on_case)
    return person is not None and person.id == user.id and user.can(permission)


def can_run(user, ev: Evidence) -> bool:
    """Examiner analyses during examination; the reviewer re-runs tools during
    peer review to reproduce the findings independently."""
    if ev.status != "hash_verified":
        return False
    case = ev.case
    return ((case.status == "under_examination" and _is(user, case, "examiner", "evidence:analyse")) or
            (case.status == "peer_review" and _is(user, case, "reviewer", "reports:review")))


def can_view(user, ev: Evidence) -> bool:
    case = ev.case
    return (_is(user, case, "examiner", "evidence:analyse") or _is(user, case, "reviewer", "reports:review")
            or user.can("reports:read"))


def _load(evidence_id: int) -> Evidence:
    ev = db.session.get(Evidence, evidence_id) or abort(404)
    get_case_or_404(g.user, ev.case_id)          # 404 if the case isn't visible to this user
    if not can_view(g.user, ev):
        abort(403)
    return ev


def _params(tool: str) -> dict:
    out = {}
    for name, (low, high, default) in TOOL_PARAMS.get(tool, {}).items():
        value = request.form.get(name, type=int)
        out[name] = default if value is None else max(low, min(high, value))
    return out


def _canonical(output: dict) -> str:
    return json.dumps(output, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


# ---------- pages ----------

@bp.get("/")
@require_permission("evidence:analyse", "reports:review", "reports:read")
def index():
    cases = visible_cases(g.user).filter(Case.status.in_(["under_examination", "peer_review",
                                                           "report_approved"])).all()
    items = [ev for c in cases for ev in c.evidence if can_view(g.user, ev)]
    return render_template("examine/index.html", module=BY_KEY["examine"], items=items, can_run=can_run)


@bp.get("/evidence/<int:evidence_id>")
@require_permission("evidence:analyse", "reports:review", "reports:read")
def item(evidence_id: int):
    ev = _load(evidence_id)
    runs = ev.runs.order_by(AnalysisRun.id.desc()).all()
    selected = None
    if (run_id := request.args.get("run", type=int)) is not None:
        selected = next((r for r in runs if r.id == run_id), None)
    elif runs:
        selected = runs[0]
    output = json.loads(selected.output) if selected and selected.output else None
    reproduction = _reproduction(selected, runs) if selected else None
    return render_template("examine/item.html", module=BY_KEY["examine"], ev=ev, case=ev.case, runs=runs,
                           selected=selected, output=output, reproduction=reproduction, tools=TOOLS,
                           tool_params=TOOL_PARAMS, can_run=can_run(g.user, ev), confirm=ConfirmForm())


def _reproduction(run: AnalysisRun, runs: list) -> dict | None:
    """Compare with earlier successful runs of the same tool, version, settings and input."""
    if run.status != "ok":
        return None
    same = [r for r in runs if r.id < run.id and r.status == "ok" and r.tool == run.tool
            and r.tool_version == run.tool_version and r.parameters == run.parameters
            and r.input_sha256 == run.input_sha256]
    if not same:
        return None
    first = same[-1]
    return {"run": first, "match": first.output_sha256 == run.output_sha256}


# ---------- actions ----------

@bp.post("/evidence/<int:evidence_id>/run/<tool>")
@require_permission("evidence:analyse", "reports:review")
@limiter.limit("60 per hour")
def run(evidence_id: int, tool: str):
    ev = _load(evidence_id)
    if not ConfirmForm().validate_on_submit():
        abort(400)
    if tool not in TOOLS:
        abort(404)
    if not can_run(g.user, ev):
        flash("Tools can be run by the assigned examiner during examination, or by the assigned "
              "reviewer during peer review.", "error")
        return redirect(url_for("examine.item", evidence_id=ev.id))

    params = _params(tool)
    key = bytes.fromhex(crypto.decrypt(ev.key_wrapped, f"evidence:{ev.stored_name}"))
    try:   # decrypt, re-hash and compare with the intake SHA-256 BEFORE any tool sees the bytes
        plain = storage.decrypt_verified(current_app.config["EVIDENCE_DIR"], ev.stored_name, key, ev.sha256)
    except storage.IntegrityError as err:
        audit.record("evidence.integrity_failure", f"case:{ev.case_id}", evidence=f"evidence:{ev.id}",
                     error=str(err))
        flash("The stored working copy failed its integrity check. Nothing was analysed; the custodian "
              "must investigate.", "error")
        return redirect(url_for("examine.item", evidence_id=ev.id))
    with plain:
        data = plain.read()

    cfg = current_app.config
    result = run_tool(tool, data, filename=ev.original_filename, params=params,
                      limits=Limits(wall_seconds=cfg["ANALYSIS_WALL_SECONDS"], cpu_seconds=cfg["ANALYSIS_CPU_SECONDS"],
                                    memory_mb=cfg["ANALYSIS_MEMORY_MB"]))
    del data
    output = _canonical(result.output) if result.output is not None else None
    record = AnalysisRun(
        evidence_id=ev.id, tool=tool, tool_version=TOOLS[tool].version()[:120], parameters=_canonical(params),
        input_sha256=ev.sha256, status=result.status, output=output,
        output_sha256=hashlib.sha256(output.encode()).hexdigest() if output else None,
        error=result.error[:500] or None, sandbox=_canonical(result.layers), duration_ms=result.duration_ms,
        run_by_id=g.user.id, run_by_role=g.user.role,
    )
    db.session.add(record)
    db.session.commit()
    audit.record("analysis.run", f"case:{ev.case_id}", evidence=f"evidence:{ev.id}", run=record.id, tool=tool,
                 status=record.status, output_sha256=record.output_sha256 or "")
    if record.status == "ok":
        flash(f"{TOOLS[tool].label} finished in {record.duration_ms} ms.", "success")
    else:
        flash(f"{TOOLS[tool].label}: {record.status_label.lower()} — {record.error}", "error")
    return redirect(url_for("examine.item", evidence_id=ev.id, run=record.id))


@bp.post("/evidence/<int:evidence_id>/notes")
@require_permission("evidence:analyse", "reports:review")
@limiter.limit("120 per hour")
def add_note(evidence_id: int):
    ev = _load(evidence_id)
    if not ConfirmForm().validate_on_submit():
        abort(400)
    body = (request.form.get("body") or "").strip()
    if not can_run(g.user, ev):
        flash("Notes can be added while you are actively examining or reviewing this item.", "error")
    elif not 3 <= len(body) <= 5000:
        flash("A note must be between 3 and 5000 characters.", "error")
    else:
        note = ExaminerNote(evidence_id=ev.id, author_id=g.user.id, body=body,
                            body_sha256=hashlib.sha256(body.encode()).hexdigest())
        db.session.add(note)
        db.session.commit()
        audit.record("note.added", f"case:{ev.case_id}", evidence=f"evidence:{ev.id}", note=note.id,
                     body_sha256=note.body_sha256)
        flash("Note recorded. Notes can't be edited or deleted — add a new one to correct it.", "success")
    return redirect(url_for("examine.item", evidence_id=ev.id))
