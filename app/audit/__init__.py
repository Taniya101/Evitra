"""Hash-chained, append-only audit log (design doc §7).

Every security-relevant action calls `record(...)`. Entries are chained:
each one stores the previous entry's hash, and its own hash covers all of
its fields plus that previous hash. In step 7 the chain head is anchored
on the blockchain, so even deleting the newest entries becomes detectable.
"""
import hashlib
import json
from dataclasses import dataclass

from flask import current_app, g, has_request_context, request

from ..extensions import db
from ..timeutil import utcnow
from .models import GENESIS_HASH, AuditEvent, AuditHead

__all__ = ["record", "verify_chain", "AuditEvent", "ChainReport"]


def _canonical(event: AuditEvent) -> str:
    return json.dumps({
        "seq": event.id,
        "created_at": event.created_at.isoformat(timespec="microseconds"),
        "actor_id": event.actor_id,
        "actor_label": event.actor_label,
        "actor_role": event.actor_role,
        "action": event.action,
        "target": event.target,
        "ip": event.ip,
        "details": event.details,
        "prev_hash": event.prev_hash,
    }, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_hash(event: AuditEvent) -> str:
    return hashlib.sha256(_canonical(event).encode()).hexdigest()


def _clean(value) -> str:
    # Stop log injection: user-supplied text must not be able to fake new log lines.
    return str(value).replace("\r", "\\r").replace("\n", "\\n")[:500]


def _head() -> AuditHead:
    head = db.session.query(AuditHead).filter_by(id=1).with_for_update().one_or_none()
    if head is None:
        head = AuditHead(id=1, last_id=0, last_hash=GENESIS_HASH)
        db.session.add(head)
        db.session.flush()
    return head


def record(action: str, target: str = "", actor=None, **details) -> AuditEvent:
    """Append an event and commit it.

    Committing here means the event is saved even if the caller later fails —
    for forensics, a record of an attempted action is better than none.
    """
    user = actor
    ip = None
    if has_request_context():
        user = user or getattr(g, "user", None)
        ip = (request.remote_addr or "")[:45]
    label = f"{user.name} <{user.email}>" if user else ("system" if not has_request_context() else "anonymous")

    head = _head()
    event = AuditEvent(
        id=head.last_id + 1,
        created_at=utcnow(),
        actor_id=user.id if user else None,
        actor_label=label[:160],
        actor_role=user.role if user else None,
        action=action,
        target=_clean(target)[:64],
        ip=ip,
        details=json.dumps({k: _clean(v) for k, v in details.items()}, sort_keys=True, ensure_ascii=False),
        prev_hash=head.last_hash,
    )
    event.entry_hash = compute_hash(event)
    db.session.add(event)
    head.last_id = event.id
    head.last_hash = event.entry_hash
    db.session.commit()

    current_app.logger.info("AUDIT #%s %s target=%s actor=%s", event.id, action, event.target, label)
    return event


@dataclass
class ChainReport:
    ok: bool
    checked: int
    head_hash: str
    broken_at: int | None = None
    reason: str = ""


def verify_chain() -> ChainReport:
    """Recompute every hash from the first entry to the last."""
    expected_prev = GENESIS_HASH
    expected_seq = 1
    checked = 0
    for event in AuditEvent.query.order_by(AuditEvent.id).yield_per(500):
        if event.id != expected_seq:
            return ChainReport(False, checked, expected_prev, expected_seq, "An entry is missing from the sequence.")
        if event.prev_hash != expected_prev:
            return ChainReport(False, checked, expected_prev, event.id, "Link to the previous entry is broken.")
        if compute_hash(event) != event.entry_hash:
            return ChainReport(False, checked, expected_prev, event.id, "Entry contents were changed after recording.")
        expected_prev = event.entry_hash
        expected_seq += 1
        checked += 1

    head = db.session.get(AuditHead, 1)
    if head is not None and (head.last_id != checked or head.last_hash != expected_prev):
        return ChainReport(False, checked, expected_prev, checked + 1,
                           "The newest entries were removed (chain head does not match).")
    return ChainReport(True, checked, expected_prev)


def details_items(raw: str) -> list[tuple[str, str]]:
    """Template helper: the non-empty key/value pairs of an event's details."""
    try:
        data = json.loads(raw or "{}")
    except ValueError:
        return [("raw", raw)]
    return [(k, v) for k, v in sorted(data.items()) if v not in ("", None)]
