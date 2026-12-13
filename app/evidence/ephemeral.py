"""Temporary files that are encrypted with a throw-away key.

Problem: while an upload arrives, Werkzeug (the library under Flask) buffers
any file larger than 500 KB in a normal temporary file — so for a few seconds
the *plaintext* evidence sits in /tmp, where a crash, a backup or another
process could capture it. The same applied to decrypting a file for download.

Fix: every temporary buffer is an EphemeralFile. Bytes are encrypted with
AES-256-CTR before they touch the disk, using a random key that exists only in
this process's memory. When the file is closed (or the process dies) the key
is gone, and whatever is left on disk is unreadable noise.

CTR mode is used because it allows reading and writing at any position, which
a file-like object needs; integrity of the evidence itself is still protected
by AES-GCM and the SHA-256 checks in storage.py.
"""
import io
import os
import tempfile

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

_BLOCK = 16
_COUNTER_SPACE = 1 << 128


class EphemeralFile(io.RawIOBase):
    def __init__(self):
        super().__init__()
        self._file = tempfile.TemporaryFile()
        self._key = os.urandom(32)
        self._counter0 = int.from_bytes(os.urandom(16), "big")
        self._pos = 0

    # --- keystream positioned at any byte offset ---
    def _cipher_at(self, pos: int):
        counter = (self._counter0 + pos // _BLOCK) % _COUNTER_SPACE
        ctx = Cipher(algorithms.AES(self._key), modes.CTR(counter.to_bytes(16, "big"))).encryptor()
        skip = pos % _BLOCK
        if skip:
            ctx.update(b"\0" * skip)
        return ctx

    # --- io.RawIOBase interface ---
    def readable(self) -> bool:
        return True

    def writable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def write(self, data) -> int:
        data = bytes(data)
        self._file.seek(self._pos)
        self._file.write(self._cipher_at(self._pos).update(data))
        self._pos += len(data)
        return len(data)

    def readinto(self, buffer) -> int:
        self._file.seek(self._pos)
        chunk = self._file.read(len(buffer))
        if not chunk:
            return 0
        plain = self._cipher_at(self._pos).update(chunk)
        buffer[:len(plain)] = plain
        self._pos += len(plain)
        return len(plain)

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        if whence == io.SEEK_SET:
            pos = offset
        elif whence == io.SEEK_CUR:
            pos = self._pos + offset
        else:
            self._file.seek(0, io.SEEK_END)
            pos = self._file.tell() + offset
        if pos < 0:
            raise ValueError("negative seek position")
        self._pos = pos
        return pos

    def tell(self) -> int:
        return self._pos

    def close(self) -> None:
        if not self.closed:
            self._file.close()
            self._key = b""
        super().close()
