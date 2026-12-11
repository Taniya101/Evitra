from ..extensions import db
from ..timeutil import utcnow

ALGORITHMS = {"sha256": "SHA-256", "sha1": "SHA-1", "md5": "MD5"}
HEX_LENGTH = {"sha256": 64, "sha1": 40, "md5": 32}

STATUSES = {
    "hash_verified": "Hash verified",
    "disposed": "Disposed (crypto-shredded)",
}


class Evidence(db.Model):
    """One evidence item (a working copy) attached to a case."""
    __tablename__ = "evidence"

    id = db.Column(db.Integer, primary_key=True)
    case_id = db.Column(db.Integer, db.ForeignKey("cases.id"), nullable=False, index=True)
    item_number = db.Column(db.Integer, nullable=False)               # 1, 2, 3 … within the case
    description = db.Column(db.String(300), nullable=False)
    original_filename = db.Column(db.String(255), nullable=False)      # display only, never used as a path
    size_bytes = db.Column(db.BigInteger, nullable=False)

    # Hashes computed by the server while the file streamed in
    md5 = db.Column(db.String(32), nullable=False)
    sha1 = db.Column(db.String(40), nullable=False)
    sha256 = db.Column(db.String(64), nullable=False, index=True)
    client_sha256 = db.Column(db.String(64), nullable=False)          # computed in the submitter's browser

    # From the imaging log (e.g. FTK Imager)
    acquisition_algorithm = db.Column(db.String(8), nullable=False)
    acquisition_hash = db.Column(db.String(64), nullable=False)
    imaging_tool = db.Column(db.String(120), nullable=False)
    acquired_at = db.Column(db.DateTime, nullable=False)

    # Encrypted storage
    stored_name = db.Column(db.String(64), unique=True)               # random; NULL after disposal
    key_wrapped = db.Column(db.Text)                                   # per-file key, wrapped; NULL after disposal
    file_signature = db.Column(db.String(80))                         # detected from magic bytes

    status = db.Column(db.String(20), nullable=False, default="hash_verified")
    submitted_by_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    submitted_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    disposed_at = db.Column(db.DateTime)

    case = db.relationship("Case", backref=db.backref("evidence", lazy="selectin", order_by="Evidence.item_number"))
    submitted_by = db.relationship("User")

    __table_args__ = (db.UniqueConstraint("case_id", "item_number", name="uq_evidence_case_item"),)

    @property
    def label(self) -> str:
        return f"{self.case.case_number}/{self.item_number:02d}"

    @property
    def status_label(self) -> str:
        return STATUSES.get(self.status, self.status)

    @property
    def acquisition_label(self) -> str:
        return ALGORITHMS.get(self.acquisition_algorithm, self.acquisition_algorithm)
