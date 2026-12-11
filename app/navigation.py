"""Navigation map — one place that defines every module and its sidebar.

The UI follows the forensic workflow, left to right:
Dashboard → Cases → Intake → Examine → Review → Audit → Verify → Admin.
Each module only shows for users whose role grants one of its permissions.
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
    permissions: tuple[str, ...]    # visible if the user has ANY of these ("*" = any signed-in user)
    sidebar: tuple[tuple[str, tuple[SideItem, ...]], ...] = field(default_factory=tuple)


MODULES: tuple[Module, ...] = (
    Module("dashboard", "Dashboard", "main.dashboard",
           ("*",),
           (("Overview", (SideItem("My queue"), SideItem("Integrity status"), SideItem("Recent activity"))),)),
    Module("cases", "Cases", "main.cases",
           ("cases:view",),
           (("Cases", (SideItem("All cases"), SideItem("Assigned to me"), SideItem("Awaiting review"),
                       SideItem("Closed"))),)),
    Module("intake", "Intake", "main.intake",
           ("evidence:submit", "evidence:intake"),
           (("Evidence intake", (SideItem("Submit evidence"), SideItem("Pending verification"),
                                 SideItem("Rejected submissions"))),)),
    Module("examine", "Examine", "main.examine",
           ("evidence:analyse",),
           (("Examination", (SideItem("Evidence items"), SideItem("Artifacts"), SideItem("Hash & signature"),
                             SideItem("Metadata"), SideItem("Strings & IOCs"), SideItem("Image analysis"),
                             SideItem("Malware scan"), SideItem("Examiner notes"))),)),
    Module("review", "Review", "main.review",
           ("reports:draft", "reports:review", "reports:read"),
           (("Reports", (SideItem("Drafts"), SideItem("Awaiting peer review"), SideItem("Approved"),
                         SideItem("Section 63 data"))),)),
    Module("audit", "Audit", "main.audit",
           ("audit:read",),
           (("Audit", (SideItem("Event log"), SideItem("Chain verification"), SideItem("Anchors"),
                       SideItem("Custody timeline"))),)),
    Module("verify", "Verify", "main.verify",
           ("public",),
           (("Verification", (SideItem("Verify a file"), SideItem("Verify a receipt"))),)),
    Module("admin", "Admin", "admin.users",
           ("users:manage",),
           (("Administration", (SideItem("Users"), SideItem("Invites"), SideItem("Roles & permissions"),
                                SideItem("Retention policy"))),)),
)

BY_KEY = {m.key: m for m in MODULES}


def visible_modules(user) -> list[Module]:
    """Modules shown in the top bar. Hiding a tab is only convenience —
    every route also checks permissions on the server."""
    out = []
    for m in MODULES:
        if "public" in m.permissions:
            out.append(m)
        elif user is None:
            continue
        elif "*" in m.permissions or any(user.can(p) for p in m.permissions):
            out.append(m)
    return out
