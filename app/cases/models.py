from ..extensions import db
from ..timeutil import utcnow

CATEGORIES = {
    "financial_fraud": "Financial fraud",
    "cyber_intrusion": "Cyber intrusion",
    "data_theft": "Data theft / leak",
    "harassment": "Harassment / threats",
    "ip_theft": "Intellectual property",
    "internal": "Internal investigation",
    "other": "Other",
}

PRIORITIES = {"routine": "Routine", "urgent": "Urgent"}


class Case(db.Model):
    __tablename__ = "cases"

    id = db.Column(db.Integer, primary_key=True)
    case_number = db.Column(db.String(32), unique=True, nullable=False, index=True)
    title = db.Column(db.String(200), nullable=False)
    category = db.Column(db.String(32), nullable=False)
    priority = db.Column(db.String(16), nullable=False, default="routine")
    external_ref = db.Column(db.String(100))          # e.g. FIR / complaint number
    description = db.Column(db.Text)
    status = db.Column(db.String(32), nullable=False, default="submitted", index=True)

    requested_by_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    updated_at = db.Column(db.DateTime, nullable=False, default=utcnow, onupdate=utcnow)

    requested_by = db.relationship("User")
    assignments = db.relationship("CaseAssignment", back_populates="case", lazy="selectin",
                                  order_by="CaseAssignment.assigned_at")

    @property
    def category_label(self) -> str:
        return CATEGORIES.get(self.category, self.category)

    @property
    def priority_label(self) -> str:
        return PRIORITIES.get(self.priority, self.priority)

    def current(self, role_on_case: str):
        """The active assignment for 'examiner' or 'reviewer', if any."""
        for a in self.assignments:
            if a.role_on_case == role_on_case and a.ended_at is None:
                return a
        return None

    def assignee(self, role_on_case: str):
        a = self.current(role_on_case)
        return a.user if a else None


class CaseAssignment(db.Model):
    """Who works on a case. Assignments are never deleted — reassigning ends
    the old one, so the history of who had access stays visible."""
    __tablename__ = "case_assignments"

    id = db.Column(db.Integer, primary_key=True)
    case_id = db.Column(db.Integer, db.ForeignKey("cases.id"), nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    role_on_case = db.Column(db.String(16), nullable=False)      # examiner | reviewer
    assigned_by_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    assigned_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    ended_at = db.Column(db.DateTime)

    case = db.relationship("Case", back_populates="assignments")
    user = db.relationship("User", foreign_keys=[user_id])
    assigned_by = db.relationship("User", foreign_keys=[assigned_by_id])
