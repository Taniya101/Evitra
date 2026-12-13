"""Field-level encryption with AES-256-GCM, with key rotation.

Used for secrets stored in the database: 2FA seeds and the per-file keys that
encrypt evidence. Each value gets a fresh random nonce, and an "associated
data" label binds the ciphertext to the record it belongs to, so it cannot be
copied onto another row.

Stored format:  v1:<key id>:<base64(nonce | ciphertext | tag)>

The key id is the first 8 hex characters of SHA-256(key) — enough to pick the
right key, useless for recovering it. To rotate the master key:

  1. Set DATA_ENCRYPTION_KEY to a new key and move the old one into
     DATA_ENCRYPTION_KEYS_OLD (comma-separated). Everything still decrypts.
  2. Run `flask rotate-keys` — every value is re-encrypted with the new key.
  3. Remove the old key from DATA_ENCRYPTION_KEYS_OLD.
"""
import base64
import hashlib
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import current_app

NONCE_BYTES = 12
PREFIX = "v1"


def key_id(key: bytes) -> str:
    return hashlib.sha256(key).hexdigest()[:8]


def _current_key() -> bytes:
    return bytes.fromhex(current_app.config["DATA_ENCRYPTION_KEY"])


def _all_keys() -> list[bytes]:
    old = current_app.config.get("DATA_ENCRYPTION_KEYS_OLD") or ""
    return [_current_key()] + [bytes.fromhex(k.strip()) for k in old.split(",") if k.strip()]


def encrypt(plaintext: str, label: str) -> str:
    key = _current_key()
    nonce = os.urandom(NONCE_BYTES)
    ct = AESGCM(key).encrypt(nonce, plaintext.encode(), label.encode())
    return f"{PREFIX}:{key_id(key)}:{base64.urlsafe_b64encode(nonce + ct).decode()}"


def decrypt(token: str, label: str) -> str:
    if token.startswith(PREFIX + ":"):
        _, kid, body = token.split(":", 2)
        candidates = [k for k in _all_keys() if key_id(k) == kid]
    else:                                    # values written before key ids existed
        body, candidates = token, _all_keys()
    raw = base64.urlsafe_b64decode(body.encode())
    for key in candidates:
        try:
            return AESGCM(key).decrypt(raw[:NONCE_BYTES], raw[NONCE_BYTES:], label.encode()).decode()
        except InvalidTag:
            continue
    # wrong key, wrong record, or tampered value
    raise ValueError("Encrypted value failed integrity check (or its key is not configured)")


def needs_rewrap(token: str) -> bool:
    return not token.startswith(f"{PREFIX}:{key_id(_current_key())}:")
