from ..extensions import db
from ..timeutil import utcnow

GENESIS_HASH = "0" * 64


class AuditEvent(db.Model):
    """One entry in the hash-chained audit log (design doc §7).

    entry_hash = SHA-256(canonical JSON of this entry's fields + prev_hash).
    Changing any field of any entry changes its hash, which no longer matches
    the next entry's prev_hash — so tampering is detectable.

    The table is append-only: database triggers (see the migration) reject
    every UPDATE and DELETE, whoever runs them.
    """
    __tablename__ = "audit_events"

    id = db.Column(db.Integer, primary_key=True)              # sequence number
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow, index=True)
    actor_id = db.Column(db.Integer, db.ForeignKey("users.id"), index=True)
    actor_label = db.Column(db.String(160), nullable=False)    # name/role at the time — survives renames
    actor_role = db.Column(db.String(20))
    action = db.Column(db.String(64), nullable=False, index=True)
    target = db.Column(db.String(64), nullable=False, default="", index=True)   # e.g. "case:12"
    ip = db.Column(db.String(45))
    details = db.Column(db.Text, nullable=False, default="{}")  # canonical JSON
    prev_hash = db.Column(db.String(64), nullable=False)
    entry_hash = db.Column(db.String(64), nullable=False, unique=True)


class AuditHead(db.Model):
    """Single row holding the latest entry. Locking it serialises appends,
    so two requests can never both chain onto the same previous entry."""
    __tablename__ = "audit_head"

    id = db.Column(db.Integer, primary_key=True)
    last_id = db.Column(db.Integer, nullable=False, default=0)
    last_hash = db.Column(db.String(64), nullable=False, default=GENESIS_HASH)


# ---------- Append-only enforcement in the database itself ----------
# Even someone with direct SQL access through the app's connection cannot
# edit or delete audit entries. (In production the app should also connect
# as a role that does not own the table, so it cannot drop the triggers.)

SQLITE_TRIGGERS = [
    """CREATE TRIGGER IF NOT EXISTS audit_events_no_update BEFORE UPDATE ON audit_events
       BEGIN SELECT RAISE(ABORT, 'audit_events is append-only'); END""",
    """CREATE TRIGGER IF NOT EXISTS audit_events_no_delete BEFORE DELETE ON audit_events
       BEGIN SELECT RAISE(ABORT, 'audit_events is append-only'); END""",
]

POSTGRES_TRIGGERS = [
    """CREATE OR REPLACE FUNCTION audit_events_append_only() RETURNS trigger AS $$
       BEGIN RAISE EXCEPTION 'audit_events is append-only'; END; $$ LANGUAGE plpgsql""",
    """CREATE TRIGGER audit_events_no_change BEFORE UPDATE OR DELETE ON audit_events
       FOR EACH ROW EXECUTE FUNCTION audit_events_append_only()""",
    """CREATE TRIGGER audit_events_no_truncate BEFORE TRUNCATE ON audit_events
       FOR EACH STATEMENT EXECUTE FUNCTION audit_events_append_only()""",
]


def _install_triggers(target, connection, **_):
    statements = {"sqlite": SQLITE_TRIGGERS, "postgresql": POSTGRES_TRIGGERS}.get(connection.dialect.name, [])
    for sql in statements:
        connection.exec_driver_sql(sql)


db.event.listen(AuditEvent.__table__, "after_create", _install_triggers)
