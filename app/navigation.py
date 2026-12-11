"""Navigation map — one place that defines every module and its sidebar.

The UI follows the forensic workflow, left to right:
Dashboard → Cases → Intake → Examine → Review → Audit → Verify → Admin.
Once roles exist (step 2), each module will only show for roles allowed to use it.
"""
from dataclasses import dataclass, field


@dataclass(frozen=True)
class SideItem:
    label: str
    hint: str = ""


@dataclass(frozen=True)
class Module:
    key: str
    label: str
    endpoint: str
    roles: tuple[str, ...]          # who will see it once auth exists
    sidebar: tuple[tuple[str, tuple[SideItem, ...]], ...] = field(default_factory=tuple)


MODULES: tuple[Module, ...] = (
    Module("dashboard", "Dashboard", "main.dashboard",
           ("admin", "officer", "custodian", "examiner", "reviewer", "auditor"),
           (("Overview", (SideItem("My queue"), SideItem("Integrity status"), SideItem("Recent activity"))),)),
    Module("cases", "Cases", "main.cases",
           ("officer", "custodian", "examiner", "reviewer", "auditor"),
           (("Cases", (SideItem("All cases"), SideItem("Assigned to me"), SideItem("Awaiting review"),
                       SideItem("Closed"))),)),
    Module("intake", "Intake", "main.intake",
           ("officer", "custodian"),
           (("Evidence intake", (SideItem("Submit evidence"), SideItem("Pending verification"),
                                 SideItem("Rejected submissions"))),)),
    Module("examine", "Examine", "main.examine",
           ("examiner",),
           (("Examination", (SideItem("Evidence items"), SideItem("Artifacts"), SideItem("Hash & signature"),
                             SideItem("Metadata"), SideItem("Strings & IOCs"), SideItem("Image analysis"),
                             SideItem("Malware scan"), SideItem("Examiner notes"))),)),
    Module("review", "Review", "main.review",
           ("reviewer", "examiner"),
           (("Reports", (SideItem("Drafts"), SideItem("Awaiting peer review"), SideItem("Approved"),
                         SideItem("Section 63 data"))),)),
    Module("audit", "Audit", "main.audit",
           ("admin", "auditor", "custodian"),
           (("Audit", (SideItem("Event log"), SideItem("Chain verification"), SideItem("Anchors"),
                       SideItem("Custody timeline"))),)),
    Module("verify", "Verify", "main.verify",
           ("public",),
           (("Verification", (SideItem("Verify a file"), SideItem("Verify a receipt"))),)),
    Module("admin", "Admin", "main.admin",
           ("admin",),
           (("Administration", (SideItem("Users"), SideItem("Invites"), SideItem("Roles & permissions"),
                                SideItem("Retention policy"))),)),
)

BY_KEY = {m.key: m for m in MODULES}
