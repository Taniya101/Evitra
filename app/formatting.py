"""Small display helpers shared by the web pages and the printed documents."""
import re

from markupsafe import Markup

_HEX = re.compile(r"[0-9a-fA-F]{8,128}")


def hexwrap(value: str | None, group: int = 8) -> Markup | str:
    """A hash that may only break between groups of `group` characters.

    The characters stay unseparated, so copying the hash still gives the exact
    value; the browser just gets permitted break points (<wbr>) instead of
    splitting it anywhere. Anything that is not plain hex is returned unchanged
    (and so is escaped by Jinja as usual).
    """
    if not value or not _HEX.fullmatch(value):
        return value or ""
    parts = [value[i:i + group] for i in range(0, len(value), group)]
    return Markup('<span class="hexwrap">' + "<wbr>".join(parts) + "</span>")  # nosec B704 — validated hex only


def bytesize(value: int | None, exact: bool = False) -> str:
    """'364 bytes', '16.7 kB', or with exact=True '16.7 kB (16,658 bytes)'. Decimal units."""
    if value is None:
        return "—"
    n = int(value)
    if n < 1000:
        return "1 byte" if n == 1 else f"{n} bytes"
    size = float(n)
    for unit in ("kB", "MB", "GB", "TB"):
        size /= 1000
        if size < 1000 or unit == "TB":
            break
    short = f"{size:.1f} {unit}"
    return f"{short} ({n:,} bytes)" if exact else short
