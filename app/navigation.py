"""Navigation map — one place that defines every module and its sidebar.

The UI follows the forensic workflow, left to right:
Dashboard → Cases → Intake → Examine → Review → Audit → Verify → Admin.
Each module only shows for users whose role grants one of its permissions.
"""
from dataclasses import dataclass, field


@dataclass(frozen=True)
class SideItem:
    label: str
    endpoint: str = ""                          # empty = not built yet (shown greyed out)
    args: tuple[tuple[str, str], ...] = ()      # query arguments, e.g. (("status", "closed"),)

    def is_active(self, endpoint: str, request_args) -> bool:
        if endpoint != self.endpoint:
            return False
        wanted = dict(self.args)
        current = {k: v for k, v in request_args.items() if k not in ("page", "q")}
        return current == wanted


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
           (("Overview", (SideItem("Overview", "main.dashboard"), SideItem("Your account", "auth.account"))),)),
    Module("cases", "Cases", "cases.list_cases",
           ("cases:view",),
           (("Cases", (SideItem("All cases", "cases.list_cases"),
                       SideItem("Mine", "cases.list_cases", (("scope", "mine"),)),
                       SideItem("Awaiting review", "cases.list_cases", (("status", "peer_review"),)),
                       SideItem("Closed", "cases.list_cases", (("status", "closed"),)),
                       SideItem("New case", "cases.new_case"))),)),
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
    Module("audit", "Audit", "audit.events",
           ("audit:read",),
           (("Audit", (SideItem("Event log", "audit.events"), SideItem("Chain verification", "audit.verify"),
                       SideItem("Anchors"))),)),
    Module("verify", "Verify", "main.verify",
           ("public",),
           (("Verification", (SideItem("Verify a file"), SideItem("Verify a receipt"))),)),
    Module("admin", "Admin", "admin.users",
           ("users:manage",),
           (("Administration", (SideItem("Users & invites", "admin.users"), SideItem("Retention policy"))),)),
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
