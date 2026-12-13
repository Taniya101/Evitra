from ..extensions import db
from ..timeutil import utcnow

RUN_STATUSES = {
    "ok": "Completed",
    "failed": "Failed",
    "timeout": "Timed out",
    "killed": "Stopped by sandbox",
    "output_too_large": "Output too large",
}


class AnalysisRun(db.Model):
    """One tool run on one evidence item — enough to reproduce it exactly.

    input_sha256 proves which bytes the tool saw (the file is re-verified
    before every run); output_sha256 lets a reviewer re-run the same tool and
    show the result is identical.
    """
    __tablename__ = "analysis_runs"

    id = db.Column(db.Integer, primary_key=True)
    evidence_id = db.Column(db.Integer, db.ForeignKey("evidence.id"), nullable=False, index=True)
    tool = db.Column(db.String(40), nullable=False)
    tool_version = db.Column(db.String(120), nullable=False)
    parameters = db.Column(db.Text, nullable=False, default="{}")
    input_sha256 = db.Column(db.String(64), nullable=False)
    status = db.Column(db.String(20), nullable=False)
    output = db.Column(db.Text)                       # canonical JSON
    output_sha256 = db.Column(db.String(64))
    error = db.Column(db.String(500))
    sandbox = db.Column(db.Text, nullable=False, default="{}")   # containment layers that were active
    duration_ms = db.Column(db.Integer, nullable=False, default=0)
    run_by_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    run_by_role = db.Column(db.String(20), nullable=False)
    started_at = db.Column(db.DateTime, nullable=False, default=utcnow)

    evidence = db.relationship("Evidence", backref=db.backref("runs", lazy="dynamic"))
    run_by = db.relationship("User")

    @property
    def status_label(self) -> str:
        return RUN_STATUSES.get(self.status, self.status)


class ExaminerNote(db.Model):
    """Contemporaneous notes: timestamped and append-only (see triggers below)."""
    __tablename__ = "examiner_notes"

    id = db.Column(db.Integer, primary_key=True)
    evidence_id = db.Column(db.Integer, db.ForeignKey("evidence.id"), nullable=False, index=True)
    author_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    body = db.Column(db.Text, nullable=False)
    body_sha256 = db.Column(db.String(64), nullable=False)

    evidence = db.relationship("Evidence", backref=db.backref("notes", lazy="selectin",
                                                              order_by="ExaminerNote.created_at"))
    author = db.relationship("User")


# Notes and analysis runs are part of the evidential record: append-only in the database.
_TABLES = ("examiner_notes", "analysis_runs")
SQLITE_TRIGGERS = [
    f"""CREATE TRIGGER IF NOT EXISTS {t}_no_{op} BEFORE {op.upper()} ON {t}
        BEGIN SELECT RAISE(ABORT, '{t} is append-only'); END"""
    for t in _TABLES for op in ("update", "delete")
]
POSTGRES_TRIGGERS = [
    """CREATE OR REPLACE FUNCTION evidential_append_only() RETURNS trigger AS $$
       BEGIN RAISE EXCEPTION USING MESSAGE = TG_TABLE_NAME || ' is append-only'; END; $$ LANGUAGE plpgsql""",
] + [
    f"""CREATE TRIGGER {t}_no_change BEFORE UPDATE OR DELETE ON {t}
        FOR EACH ROW EXECUTE FUNCTION evidential_append_only()"""
    for t in _TABLES
]


def _install(target, connection, **_):
    stmts = {"sqlite": [s for s in SQLITE_TRIGGERS if target.name in s],
             "postgresql": [POSTGRES_TRIGGERS[0]] + [s for s in POSTGRES_TRIGGERS[1:] if f" ON {target.name}" in s]
             }.get(connection.dialect.name, [])
    for sql in stmts:
        connection.exec_driver_sql(sql)


for _model in (AnalysisRun, ExaminerNote):
    db.event.listen(_model.__table__, "after_create", _install)
