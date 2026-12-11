"""All timestamps are UTC. Stored without tzinfo so SQLite and PostgreSQL behave the same."""
from datetime import datetime, timezone


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)
