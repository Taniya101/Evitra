"""Audit events.

For now events are written to the application log. In step 3 this function
becomes the hash-chained, append-only audit log (design doc §7) — callers
won't need to change.
"""
from flask import current_app, g, has_request_context, request


def record(action: str, target: str = "", **details) -> None:
    actor = "anonymous"
    ip = "-"
    if has_request_context():
        user = getattr(g, "user", None)
        actor = f"user:{user.id}" if user else "anonymous"
        ip = request.remote_addr or "-"
    extra = " ".join(f"{k}={_clean(v)}" for k, v in details.items())
    current_app.logger.info("AUDIT action=%s target=%s actor=%s ip=%s %s",
                            action, _clean(target), actor, ip, extra)


def _clean(value) -> str:
    # Stop log injection: user-supplied text must not be able to fake new log lines.
    return str(value).replace("\r", "\\r").replace("\n", "\\n")[:200]
