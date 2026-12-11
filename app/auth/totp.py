"""Time-based one-time passwords (RFC 6238), compatible with Google Authenticator / Authy."""
import hmac
import time

import pyotp
import segno

STEP_SECONDS = 30


def new_secret() -> str:
    return pyotp.random_base32()


def provisioning_uri(secret: str, email: str, issuer: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=email, issuer_name=issuer)


def qr_data_uri(uri: str) -> str:
    # Rendered as an inline SVG data URI: no external QR service ever sees the secret.
    return segno.make(uri, error="m").svg_data_uri(scale=5, dark="#000000", light="#ffffff")


def match(secret: str, code: str, last_step: int | None) -> int | None:
    """Return the time step the code belongs to, or None.

    Accepts the previous, current and next 30-second window (clock drift),
    but never a step at or before the last accepted one — so a code that was
    already used (or shoulder-surfed) cannot be replayed.
    """
    code = (code or "").strip().replace(" ", "")
    if len(code) != 6 or not code.isdigit():
        return None
    totp = pyotp.TOTP(secret)
    current = int(time.time() // STEP_SECONDS)
    for step in (current - 1, current, current + 1):
        if last_step is not None and step <= last_step:
            continue
        if hmac.compare_digest(totp.at(step * STEP_SECONDS), code):
            return step
    return None
