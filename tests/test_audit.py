"""Step 3: hash-chained, append-only audit log."""
import pytest
from sqlalchemy.exc import DatabaseError

from app.audit import record, verify_chain
from app.audit.models import AuditEvent, AuditHead
from app.extensions import db


def _drop_triggers():
    # Simulates an attacker with full database control who removes the protection.
    if db.engine.dialect.name == "postgresql":
        db.session.execute(db.text("DROP TRIGGER audit_events_no_change ON audit_events"))
    else:
        db.session.execute(db.text("DROP TRIGGER audit_events_no_update"))
        db.session.execute(db.text("DROP TRIGGER audit_events_no_delete"))
    db.session.commit()


def test_entries_are_chained(app):
    a = record("test.one", "x:1")
    b = record("test.two", "x:2")
    assert a.prev_hash == "0" * 64
    assert b.prev_hash == a.entry_hash
    assert verify_chain().ok


def test_update_blocked_by_database(app):
    record("test.one")
    with pytest.raises(DatabaseError):
        db.session.execute(db.text("UPDATE audit_events SET action='forged' WHERE id=1"))
        db.session.commit()
    db.session.rollback()


def test_delete_blocked_by_database(app):
    record("test.one")
    with pytest.raises(DatabaseError):
        db.session.execute(db.text("DELETE FROM audit_events"))
        db.session.commit()
    db.session.rollback()


def test_edited_entry_is_detected(app):
    for i in range(5):
        record("test.event", f"x:{i}")
    _drop_triggers()
    db.session.execute(db.text("UPDATE audit_events SET target='x:99' WHERE id=3"))
    db.session.commit()
    report = verify_chain()
    assert not report.ok and report.broken_at == 3


def test_deleted_middle_entry_is_detected(app):
    for i in range(5):
        record("test.event", f"x:{i}")
    _drop_triggers()
    db.session.execute(db.text("DELETE FROM audit_events WHERE id=2"))
    db.session.commit()
    report = verify_chain()
    assert not report.ok and report.broken_at == 2


def test_deleted_newest_entry_is_detected(app):
    for i in range(3):
        record("test.event", f"x:{i}")
    _drop_triggers()
    db.session.execute(db.text("DELETE FROM audit_events WHERE id=3"))
    db.session.commit()
    assert not verify_chain().ok


def test_user_input_cannot_forge_log_lines(app):
    e = record("test.event", "x:1", note="evil\nAUDIT forged line")
    assert "\n" not in e.details


def test_sign_in_is_audited(app, make_user, login):
    user = make_user()
    login(user)
    actions = [e.action for e in AuditEvent.query.order_by(AuditEvent.id)]
    assert "auth.password_ok" in actions and "auth.login" in actions
    assert verify_chain().ok


def test_auditor_can_view_and_verify(make_user, as_user):
    c = as_user(make_user("auditor"))
    assert c.get("/audit/").status_code == 200
    r = c.get("/audit/verify")
    assert b"Chain intact" in r.data


def test_csv_export_neutralises_formulas(make_user, as_user):
    c = as_user(make_user("auditor"))
    record("test.event", "=HYPERLINK(\"http://evil\")")
    body = c.get("/audit/export.csv").data.decode()
    assert "'=HYPERLINK" in body


def test_examiner_cannot_read_audit_log(make_user, as_user):
    c = as_user(make_user("examiner"))
    assert c.get("/audit/").status_code == 403
    assert c.get("/audit/export.csv").status_code == 403
