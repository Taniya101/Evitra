"""Roles and permissions (design doc §3).

Separation of duties: the admin manages people but never touches evidence;
the examiner handles evidence but cannot change permissions or approve their
own report. Case-level checks (is this user assigned to this case?) are added
in step 3 on top of these role checks.
"""
from functools import wraps

from flask import abort, g

ROLES = {
    "admin": "Lab admin",
    "officer": "Case officer",
    "custodian": "Evidence custodian",
    "examiner": "Examiner",
    "reviewer": "Technical reviewer",
    "auditor": "Auditor",
}

PERMISSIONS: dict[str, frozenset[str]] = {
    "admin": frozenset({"users:manage", "audit:read"}),
    "officer": frozenset({"cases:view", "evidence:submit"}),
    "custodian": frozenset({"cases:view", "cases:manage", "evidence:intake", "evidence:dispose", "audit:read"}),
    "examiner": frozenset({"cases:view", "evidence:analyse", "reports:draft"}),
    "reviewer": frozenset({"cases:view", "reports:review"}),
    "auditor": frozenset({"cases:view", "reports:read", "audit:read"}),
}


def has_permission(role: str | None, permission: str) -> bool:
    return permission in PERMISSIONS.get(role or "", frozenset())


def require_permission(*permissions: str):
    """Allow the request if the signed-in user holds ANY of the given permissions."""
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            user = getattr(g, "user", None)
            if user is None or not any(has_permission(user.role, p) for p in permissions):
                abort(403)
            return view(*args, **kwargs)
        return wrapped
    return decorator
