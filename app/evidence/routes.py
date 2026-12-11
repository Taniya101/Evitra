"""Evidence intake and controlled download (design doc §5)."""
from flask import (Blueprint, abort, current_app, flash, g, redirect, render_template, send_file,
                   url_for)
from werkzeug.utils import secure_filename

from .. import audit, crypto
from ..auth.permissions import require_permission
from ..cases.access import get_case_or_404, visible_cases
from ..cases.models import Case
from ..extensions import db, limiter
from ..navigation import BY_KEY
from . import signatures, storage
from .forms import EvidenceForm
from .models import Evidence

bp = Blueprint("evidence", __name__)


# ---------- rules ----------

def can_submit(user, case: Case) -> bool:
    if case.status != "submitted":
        return False
    if user.can("cases:manage"):
        return True
    return user.can("evidence:submit") and case.requested_by_id == user.id


def can_download(user, ev: Evidence) -> bool:
    """Only the people doing the examination — the assigned examiner and the
    assigned reviewer (who must be able to reproduce the findings)."""
    if ev.status != "hash_verified":
        return False
    case = ev.case
    ex, rv = case.assignee("examiner"), case.assignee("reviewer")
    return ((ex is not None and ex.id == user.id and user.can("evidence:analyse")) or
            (rv is not None and rv.id == user.id and user.can("reports:review")))


def _key_label(ev_stored_name: str) -> str:
    return f"evidence:{ev_stored_name}"


# ---------- intake ----------

@bp.get("/intake/")
@require_permission("evidence:submit", "evidence:intake")
def intake():
    cases = [c for c in visible_cases(g.user).filter(Case.status == "submitted").order_by(Case.created_at).all()
             if can_submit(g.user, c)]
    recent = (Evidence.query.join(Case).filter(Case.id.in_(visible_cases(g.user).with_entities(Case.id)))
              .order_by(Evidence.submitted_at.desc()).limit(20).all())
    return render_template("evidence/intake.html", module=BY_KEY["intake"], cases=cases, recent=recent)


@bp.route("/intake/<int:case_id>", methods=["GET", "POST"])
@require_permission("evidence:submit", "evidence:intake")
@limiter.limit("30 per hour", methods=["POST"])
def submit(case_id: int):
    case = get_case_or_404(g.user, case_id)
    if not can_submit(g.user, case):
        flash("Evidence can only be added by the requesting officer or the custodian while the case is "
              "awaiting intake.", "error")
        return redirect(url_for("cases.detail", case_id=case.id))

    form = EvidenceForm()
    if form.validate_on_submit():
        upload = form.file.data
        original = (upload.filename or "unnamed")[:255]
        algorithm = form.acquisition_algorithm.data
        acquisition_hash = form.acquisition_hash.data.strip().lower()
        directory = current_app.config["EVIDENCE_DIR"]

        stored = storage.store_encrypted(upload.stream, directory)

        problem = None
        if stored.size == 0:
            problem = ("empty_file", "The file is empty.")
        elif stored.sha256 != form.client_sha256.data:
            problem = ("transit_mismatch",
                       "The file the server received doesn't match what your browser hashed. It was damaged "
                       "or altered in transit — nothing was stored. Try again.")
        elif getattr(stored, algorithm) != acquisition_hash:
            problem = ("acquisition_mismatch",
                       "This file's hash doesn't match the acquisition hash from the imaging log. It is not "
                       "the acquired evidence — nothing was stored.")
        if problem:
            storage.remove(directory, stored.stored_name)
            audit.record("evidence.rejected", f"case:{case.id}", reason=problem[0], filename=original,
                         server_sha256=stored.sha256, browser_sha256=form.client_sha256.data,
                         acquisition=f"{algorithm}:{acquisition_hash}")
            flash(problem[1], "error")
            return render_template("evidence/submit.html", module=BY_KEY["intake"], case=case, form=form), 422

        description, mismatch = signatures.detect(stored.head, original)
        next_item = (db.session.query(db.func.max(Evidence.item_number)).filter_by(case_id=case.id).scalar() or 0) + 1
        ev = Evidence(
            case_id=case.id, item_number=next_item, description=form.description.data.strip(),
            original_filename=original, size_bytes=stored.size,
            md5=stored.md5, sha1=stored.sha1, sha256=stored.sha256, client_sha256=form.client_sha256.data,
            acquisition_algorithm=algorithm, acquisition_hash=acquisition_hash,
            imaging_tool=form.imaging_tool.data.strip(), acquired_at=form.acquired_at.parsed,
            stored_name=stored.stored_name,
            key_wrapped=crypto.encrypt(stored.key.hex(), _key_label(stored.stored_name)),
            file_signature=(description + (" — extension mismatch" if mismatch else ""))[:80],
            submitted_by_id=g.user.id, status="hash_verified",
        )
        db.session.add(ev)
        db.session.commit()
        audit.record("evidence.received", f"case:{case.id}", item=ev.label, evidence=f"evidence:{ev.id}",
                     sha256=ev.sha256, size=ev.size_bytes, signature=ev.file_signature)
        flash(f"Evidence {ev.label} received. Hashes match the acquisition hash; the working copy is "
              "encrypted at rest.", "success")
        return redirect(url_for("cases.detail", case_id=case.id))

    return render_template("evidence/submit.html", module=BY_KEY["intake"], case=case, form=form)


# ---------- controlled download ----------

@bp.get("/evidence/<int:evidence_id>/download")
@require_permission("evidence:analyse", "reports:review")
@limiter.limit("60 per hour")
def download(evidence_id: int):
    ev = db.session.get(Evidence, evidence_id) or abort(404)
    get_case_or_404(g.user, ev.case_id)                 # 404 if the case isn't visible to this user
    if not can_download(g.user, ev):
        abort(403)
    key = bytes.fromhex(crypto.decrypt(ev.key_wrapped, _key_label(ev.stored_name)))
    try:
        plain = storage.decrypt_verified(current_app.config["EVIDENCE_DIR"], ev.stored_name, key, ev.sha256)
    except storage.IntegrityError as err:
        audit.record("evidence.integrity_failure", f"case:{ev.case_id}", evidence=f"evidence:{ev.id}",
                     error=str(err))
        abort(500)
    audit.record("evidence.downloaded", f"case:{ev.case_id}", evidence=f"evidence:{ev.id}", sha256=ev.sha256)
    name = f"{ev.case.case_number}_{ev.item_number:02d}_{secure_filename(ev.original_filename) or 'evidence'}"
    # Always a download, never rendered in the browser (design doc §10.3).
    return send_file(plain, mimetype="application/octet-stream", as_attachment=True, download_name=name)
