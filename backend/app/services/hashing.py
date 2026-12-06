"""Hash calculation utilities."""
from __future__ import annotations

import hashlib
import mimetypes


def compute(data: bytes) -> dict:
    return {
        "sha256": hashlib.sha256(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "md5": hashlib.md5(data).hexdigest(),
        "size": len(data),
    }


def guess_mime(filename: str | None, data: bytes) -> str:
    if filename:
        guessed, _ = mimetypes.guess_type(filename)
        if guessed:
            return guessed
    if data[:2] == b"MZ":
        return "application/x-dosexec"
    if data[:4] == b"\x7fELF":
        return "application/x-executable"
    return "application/octet-stream"