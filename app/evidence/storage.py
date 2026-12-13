"""Encrypted storage for evidence working copies (design doc §5).

Each file gets its own random 256-bit key and is encrypted with AES-256-GCM
while it streams in — the plaintext is hashed on the way through and never
written to EviTra's evidence folder. On disk a file is:

    nonce (12 bytes) | ciphertext | GCM tag (16 bytes)

The per-file key is itself encrypted ("wrapped") with DATA_ENCRYPTION_KEY and
stored in the database. Destroying that wrapped key makes every copy of the
file — backups, SSD remnants — permanently unreadable (crypto-shredding).
"""
import hashlib
import os
import io
import secrets
from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from .ephemeral import EphemeralFile

CHUNK = 1024 * 1024
NONCE_BYTES = 12
TAG_BYTES = 16


@dataclass
class StoredFile:
    stored_name: str
    size: int
    md5: str
    sha1: str
    sha256: str
    key: bytes
    head: bytes          # first bytes of the plaintext, for file-signature checks


class IntegrityError(Exception):
    """The stored file failed decryption or no longer matches its recorded hash."""


def _path(directory: str, stored_name: str) -> str:
    if not stored_name.endswith(".bin") or os.path.basename(stored_name) != stored_name:
        raise ValueError("Invalid stored name")          # defence against path traversal
    return os.path.join(directory, stored_name)


def store_encrypted(stream, directory: str) -> StoredFile:
    os.makedirs(directory, mode=0o700, exist_ok=True)
    key = os.urandom(32)
    nonce = os.urandom(NONCE_BYTES)
    encryptor = Cipher(algorithms.AES(key), modes.GCM(nonce)).encryptor()
    md5, sha1, sha256 = hashlib.md5(usedforsecurity=False), hashlib.sha1(usedforsecurity=False), hashlib.sha256()
    stored_name = secrets.token_hex(16) + ".bin"
    path = _path(directory, stored_name)
    size = 0
    head = b""

    # O_EXCL: never overwrite; 0o600: readable only by the app's own user.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(nonce)
            while chunk := stream.read(CHUNK):
                if len(head) < 64:
                    head += chunk[:64 - len(head)]
                size += len(chunk)
                md5.update(chunk)
                sha1.update(chunk)
                sha256.update(chunk)
                out.write(encryptor.update(chunk))
            out.write(encryptor.finalize())
            out.write(encryptor.tag)
    except BaseException:
        remove(directory, stored_name)
        raise
    return StoredFile(stored_name, size, md5.hexdigest(), sha1.hexdigest(), sha256.hexdigest(), key, head)


def decrypt_verified(directory: str, stored_name: str, key: bytes, expected_sha256: str):
    """Decrypt into an EphemeralFile (never plaintext on disk) and check it against
    the recorded SHA-256 before anything is released. Returns a readable file at the start."""
    path = _path(directory, stored_name)
    with open(path, "rb") as f:
        f.seek(0, os.SEEK_END)
        total = f.tell()
        if total < NONCE_BYTES + TAG_BYTES:
            raise IntegrityError("Stored file is truncated.")
        f.seek(total - TAG_BYTES)
        tag = f.read(TAG_BYTES)
        f.seek(0)
        nonce = f.read(NONCE_BYTES)
        decryptor = Cipher(algorithms.AES(key), modes.GCM(nonce, tag)).decryptor()
        remaining = total - NONCE_BYTES - TAG_BYTES
        out = EphemeralFile()
        digest = hashlib.sha256()
        try:
            while remaining > 0:
                chunk = f.read(min(CHUNK, remaining))
                remaining -= len(chunk)
                plain = decryptor.update(chunk)
                digest.update(plain)
                out.write(plain)
            decryptor.finalize()                  # raises if the ciphertext was altered
        except Exception as exc:
            out.close()
            raise IntegrityError("Stored file failed authenticated decryption.") from exc
    if digest.hexdigest() != expected_sha256:
        out.close()
        raise IntegrityError("Decrypted file does not match its recorded SHA-256.")
    out.seek(0)
    return io.BufferedReader(out, buffer_size=CHUNK)


def remove(directory: str, stored_name: str) -> None:
    try:
        os.remove(_path(directory, stored_name))
    except FileNotFoundError:
        pass
