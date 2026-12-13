from ..extensions import db
from ..timeutil import utcnow


class Report(db.Model):
    """The examination report for one case. Its text lives in append-only revisions."""
    __tablename__ = "reports"

    id = db.Column(db.Integer, primary_key=True)
    case_id = db.Column(db.Integer, db.ForeignKey("cases.id"), nullable=False, unique=True)
    approved_revision_id = db.Column(db.Integer, db.ForeignKey("report_revisions.id", use_alter=True,
                                                               name="fk_reports_approved_revision"))
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)

    case = db.relationship("Case", backref=db.backref("report", uselist=False))
    revisions = db.relationship("ReportRevision", back_populates="report", order_by="ReportRevision.version",
                                foreign_keys="ReportRevision.report_id", lazy="selectin")
    approved_revision = db.relationship("ReportRevision", foreign_keys=[approved_revision_id], post_update=True)

    @property
    def latest(self):
        return self.revisions[-1] if self.revisions else None


class ReportRevision(db.Model):
    """One saved version of a report — never edited, never deleted (DB triggers).

    `snapshot` is the complete report as it stood when saved: the examiner's text
    PLUS the evidence hashes and the analysis runs (tool versions, input and
    output hashes) it relies on. `sha256` is the hash of that snapshot, so an
    approved report can later be proven unchanged — and anchored on-chain (step 7).
    """
    __tablename__ = "report_revisions"

    id = db.Column(db.Integer, primary_key=True)
    report_id = db.Column(db.Integer, db.ForeignKey("reports.id"), nullable=False, index=True)
    version = db.Column(db.Integer, nullable=False)
    author_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    snapshot = db.Column(db.Text, nullable=False)          # canonical JSON
    sha256 = db.Column(db.String(64), nullable=False)

    report = db.relationship("Report", back_populates="revisions", foreign_keys=[report_id])
    author = db.relationship("User")

    __table_args__ = (db.UniqueConstraint("report_id", "version", name="uq_report_revision_version"),)


SQLITE_TRIGGERS = [
    f"""CREATE TRIGGER IF NOT EXISTS report_revisions_no_{op} BEFORE {op.upper()} ON report_revisions
        BEGIN SELECT RAISE(ABORT, 'report_revisions is append-only'); END"""
    for op in ("update", "delete")
]
POSTGRES_TRIGGERS = [
    """CREATE OR REPLACE FUNCTION evidential_append_only() RETURNS trigger AS $$
       BEGIN RAISE EXCEPTION USING MESSAGE = TG_TABLE_NAME || ' is append-only'; END; $$ LANGUAGE plpgsql""",
    """CREATE TRIGGER report_revisions_no_change BEFORE UPDATE OR DELETE ON report_revisions
       FOR EACH ROW EXECUTE FUNCTION evidential_append_only()""",
]


def _install(target, connection, **_):
    for sql in {"sqlite": SQLITE_TRIGGERS, "postgresql": POSTGRES_TRIGGERS}.get(connection.dialect.name, []):
        connection.exec_driver_sql(sql)


db.event.listen(ReportRevision.__table__, "after_create", _install)
