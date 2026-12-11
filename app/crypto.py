"""Field-level encryption with AES-256-GCM.

Used for secrets stored in the database (e.g. 2FA seeds). Each value gets a
fresh random nonce, and an "associated data" label binds the ciphertext to
the record it belongs to, so it cannot be copied onto another user's row.
"""
import base64
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import current_app

NONCE_BYTES = 12


def _cipher() -> AESGCM:
    return AESGCM(bytes.fromhex(current_app.config["DATA_ENCRYPTION_KEY"]))


def encrypt(plaintext: str, label: str) -> str:
    nonce = os.urandom(NONCE_BYTES)
    ct = _cipher().encrypt(nonce, plaintext.encode(), label.encode())
    return base64.urlsafe_b64encode(nonce + ct).decode()


def decrypt(token: str, label: str) -> str:
    raw = base64.urlsafe_b64decode(token.encode())
    try:
        return _cipher().decrypt(raw[:NONCE_BYTES], raw[NONCE_BYTES:], label.encode()).decode()
    except InvalidTag as exc:  # wrong key, wrong record, or tampered value
        raise ValueError("Encrypted value failed integrity check") from exc
