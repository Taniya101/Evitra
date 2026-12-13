"""Cross-case search: find an indicator (UPI ID, phone, IP, URL, email, hash…) everywhere it appears —
evidence hashes, tool findings and examiner notes — across the cases the user is allowed to see.

Linking one scammer's UPI handle or phone number across several complaints is often what turns
separate small cases into one investigation.
"""
import re

from flask import Blueprint, g, render_template, request

from . import audit
from .analysis.models import AnalysisRun, ExaminerNote
from .analysis.tools import TOOLS
from .auth.permissions import require_permission
from .cases.access import visible_cases
from .cases.models import Case
from .evidence.models import Evidence
from .extensions import db, limiter
from .navigation import BY_KEY

bp = Blueprint("search", __name__)

MIN_LENGTH = 4
_HEX = re.compile(r"[0-9a-f]{8,64}")


def _like(value: str) -> str:
    """Escape LIKE wildcards so the user's text is matched literally."""
    return "%" + value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


LABELS = {"url": "URL", "email": "Email", "upi_id": "UPI ID", "ipv4": "IPv4", "phone_in": "Indian phone number",
          "bitcoin": "Bitcoin address", "ethereum": "Ethereum address", "text": "Message", "party": "Party",
          "uris": "Linked URL", "urls": "Link", "value": "Value"}


def _matches(output: str, needle: str, limit: int = 3) -> list[str]:
    """Readable findings that contain the search text, e.g. 'Indian phone number: 7032119876'."""
    import json
    hits, low = [], needle.lower()

    def walk(node, label):
        if len(hits) >= limit:
            return
        if isinstance(node, dict):
            for k, v in node.items():
                walk(v, label if k in ("value", "first_offset") else k)
        elif isinstance(node, list):
            for v in node:
                walk(v, label)
        elif isinstance(node, str) and low in node.lower():
            text = node if len(node) <= 160 else _snippet(node, needle, 60)
            entry = f"{LABELS.get(label, label.replace('_', ' ').capitalize())}: {text}"
            if entry not in hits:
                hits.append(entry)
    try:
        walk(json.loads(output), "value")
    except ValueError:
        return [_snippet(output, needle)]
    return hits or [_snippet(output, needle)]


def _snippet(text: str, needle: str, width: int = 70) -> str:
    i = text.lower().find(needle.lower())
    if i < 0:
        return ""
    start, end = max(0, i - width), min(len(text), i + len(needle) + width)
    return ("…" if start else "") + text[start:end] + ("…" if end < len(text) else "")


@bp.get("/search")
@require_permission("cases:view", "reports:read")
@limiter.limit("60 per minute")
def search():
    q = (request.args.get("q") or "").strip()[:200]
    results = {"evidence": [], "findings": [], "notes": [], "cases": []}
    linked = []
    if len(q) >= MIN_LENGTH:
        case_ids = visible_cases(g.user).with_entities(Case.id)
        pattern = _like(q)
        low = q.lower()

        results["cases"] = (visible_cases(g.user)
                            .filter(db.or_(Case.case_number.ilike(pattern, escape="\\"),
                                           Case.title.ilike(pattern, escape="\\"),
                                           Case.external_ref.ilike(pattern, escape="\\")))
                            .limit(50).all())

        if _HEX.fullmatch(low):
            results["evidence"] = (Evidence.query.filter(Evidence.case_id.in_(case_ids))
                                   .filter(db.or_(Evidence.sha256.startswith(low), Evidence.sha1.startswith(low),
                                                  Evidence.md5.startswith(low)))
                                   .limit(50).all())

        runs = (AnalysisRun.query.join(Evidence).filter(Evidence.case_id.in_(case_ids))
                .filter(AnalysisRun.status == "ok", AnalysisRun.output.ilike(pattern, escape="\\"))
                .order_by(AnalysisRun.id.desc()).limit(200).all())
        seen = set()
        for run in runs:                      # one hit per evidence item and tool (latest run)
            key = (run.evidence_id, run.tool)
            if key in seen:
                continue
            seen.add(key)
            results["findings"].append({"run": run, "tool": TOOLS[run.tool].label if run.tool in TOOLS else run.tool,
                                        "matches": _matches(run.output, q)})

        results["notes"] = (ExaminerNote.query.join(Evidence).filter(Evidence.case_id.in_(case_ids))
                            .filter(ExaminerNote.body.ilike(pattern, escape="\\")).limit(50).all())

        found_in = {}
        for item in ([r["run"].evidence for r in results["findings"]] + results["evidence"]
                     + [n.evidence for n in results["notes"]]):
            found_in.setdefault(item.case_id, item.case)
        linked = sorted(found_in.values(), key=lambda c: c.case_number)
        audit.record("search.performed", "search", query=q, cases_matched=len(linked))

    return render_template("search/results.html", module=BY_KEY["cases"], q=q, results=results, linked=linked,
                           min_length=MIN_LENGTH)
