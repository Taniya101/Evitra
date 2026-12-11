"""Audit log pages: browse, verify the chain, export."""
import csv
import io

from flask import Blueprint, Response, render_template, request

from ..auth.permissions import require_permission
from ..navigation import BY_KEY
from . import record, verify_chain
from .models import AuditEvent

bp = Blueprint("audit", __name__, url_prefix="/audit")

PAGE_SIZE = 50


def _filtered():
    q = AuditEvent.query
    action = (request.args.get("action") or "").strip()[:64]
    target = (request.args.get("target") or "").strip()[:64]
    if action:
        q = q.filter(AuditEvent.action.startswith(action))
    if target:
        q = q.filter(AuditEvent.target == target)
    return q, action, target


@bp.get("/")
@require_permission("audit:read")
def events():
    q, action, target = _filtered()
    page = max(request.args.get("page", 1, type=int), 1)
    pagination = q.order_by(AuditEvent.id.desc()).paginate(page=page, per_page=PAGE_SIZE, error_out=False)
    return render_template("audit/events.html", module=BY_KEY["audit"], pagination=pagination,
                           action=action, target=target)


@bp.get("/verify")
@require_permission("audit:read")
def verify():
    report = verify_chain()
    record("audit.chain_verified", "audit", ok=report.ok, checked=report.checked)
    return render_template("audit/verify.html", module=BY_KEY["audit"], report=report)


def _csv_safe(value) -> str:
    """Neutralise spreadsheet formulas (CSV injection): a cell starting with
    = + - @ could run as a formula when an auditor opens the export in Excel."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


@bp.get("/export.csv")
@require_permission("audit:read")
def export_csv():
    q, _, _ = _filtered()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["seq", "time_utc", "actor", "role", "action", "target", "ip", "details",
                     "prev_hash", "entry_hash"])
    for e in q.order_by(AuditEvent.id).yield_per(500):
        writer.writerow([_csv_safe(v) for v in (
            e.id, e.created_at.isoformat(timespec="seconds"), e.actor_label, e.actor_role, e.action,
            e.target, e.ip, e.details, e.prev_hash, e.entry_hash)])
    record("audit.exported", "audit")
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=evitra-audit-log.csv"})
