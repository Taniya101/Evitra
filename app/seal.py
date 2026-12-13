"""Hash fingerprints: a small colour grid drawn deterministically from a hash.

Comparing two 64-character hashes by eye is slow and error-prone. Each SHA-256
in the UI also gets a 4×4 "seal" coloured from its first 16 bytes, so an
examiner can tell at a glance whether two values match. The full hash is
always shown alongside — the seal is a visual aid, never a replacement.
"""
import re

from markupsafe import Markup

_HEX = re.compile(r"[0-9a-fA-F]{32,128}")

# Eight hues chosen to stay distinct from each other on the dark slate background.
PALETTE = ("#8B7CFF", "#3DD9A4", "#F2B544", "#FF6B6B", "#5AB8F0", "#E58CDB", "#A3D65C", "#F08A4B")


def seal(value: str | None, size: int = 16) -> Markup:
    # Only hexadecimal hashes are drawn. Anything else produces no output at all,
    # so no user-controlled text can ever reach the HTML built below.
    if not value or not _HEX.fullmatch(value):
        return Markup("")
    cell = size / 4
    rects = []
    for i in range(16):
        byte = int(value[i * 2:i * 2 + 2], 16)
        x, y = (i % 4) * cell, (i // 4) * cell
        rects.append(f'<rect x="{x:g}" y="{y:g}" width="{cell:g}" height="{cell:g}" fill="{PALETTE[byte % 8]}"/>')
    return Markup(  # nosec B704 — built only from validated hex digits and constants
        f'<svg class="seal" width="{size}" height="{size}" viewBox="0 0 {size} {size}" '
        f'role="img" aria-label="Fingerprint of {value[:8].lower()}">' + "".join(rects) + "</svg>")
