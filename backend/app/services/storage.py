"""Object storage abstraction.

v0.1 stores blobs on the local filesystem under STORAGE_DIR. The interface
(save/load/path) mirrors what an S3/MinIO implementation would provide, so a
MinIO-backed variant can be swapped in without touching callers.
"""
from __future__ import annotations

from pathlib import Path

from ..config import settings


def _root() -> Path:
    settings.storage_dir.mkdir(parents=True, exist_ok=True)
    return settings.storage_dir


def _rel(kind: str, sha256: str) -> str:
    return f"{kind}/{sha256[:2]}/{sha256}"


def save_sample(data: bytes, sha256: str) -> str:
    return save_blob("samples", data, sha256)


def save_evidence(data: bytes, sha256: str) -> str:
    return save_blob("evidence", data, sha256)


def save_blob(kind: str, data: bytes, sha256: str) -> str:
    rel = _rel(kind, sha256)
    full = _root() / rel
    if not full.exists():
        full.parent.mkdir(parents=True, exist_ok=True)
        full.write_bytes(data)
    return rel


def load(rel_path: str) -> bytes:
    full = _root() / rel_path
    return full.read_bytes()


def path_of(rel_path: str) -> Path:
    return _root() / rel_path