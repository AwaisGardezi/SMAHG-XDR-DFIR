"""S3/MinIO object storage with local filesystem fallback.

When MINIO_ENDPOINT is configured, blobs are stored in S3-compatible
object storage. Otherwise falls back to the local filesystem.
"""
from __future__ import annotations

import hashlib
import logging
from pathlib import Path

from ..config import settings

logger = logging.getLogger("smahg.s3")

_s3_client = None
_s3_available = False
#: Set once a connection attempt has definitively failed. Without it every
#: `load`/`save` re-attempts the connection, and a MinIO that is configured but
#: simply down turns every sample analysis into one stalled network round-trip
#: after another (observed: the analysis thread parked for ~25 s *per call* on
#: an unreachable `localhost:9000` before falling back to the filesystem).
_s3_failed = False
_bucket_name = "smahg"


def reset() -> None:
    """Forget the cached client/probe (tests, or after config changes)."""
    global _s3_client, _s3_available, _s3_failed
    _s3_client = None
    _s3_available = False
    _s3_failed = False


def _get_s3():
    global _s3_client, _s3_available, _s3_failed, _bucket_name
    if _s3_client is not None:
        return _s3_client
    if _s3_failed:
        return None
    if not settings.minio_endpoint:
        _s3_available = False
        return None
    _bucket_name = settings.s3_bucket or _bucket_name
    try:
        import boto3
        from botocore.config import Config

        _s3_client = boto3.client(
            "s3",
            endpoint_url=f"http://{settings.minio_endpoint}",
            aws_access_key_id=settings.minio_access_key,
            aws_secret_access_key=settings.minio_secret_key,
            # Short, bounded timeouts: object storage is an optimization with a
            # local-filesystem fallback, so a slow endpoint must fail fast rather
            # than hold the caller. The defaults (60 s connect, 3 retries) can
            # stall a single analysis for minutes.
            config=Config(
                signature_version="s3v4",
                connect_timeout=2,
                read_timeout=5,
                retries={"max_attempts": 1, "mode": "standard"},
            ),
            region_name=settings.minio_region or "us-east-1",
        )
        try:
            _s3_client.head_bucket(Bucket=_bucket_name)
        except Exception:
            _s3_client.create_bucket(Bucket=_bucket_name)
        _s3_available = True
        logger.info("S3/MinIO connected: %s", settings.minio_endpoint)
    except Exception as exc:
        logger.warning("S3/MinIO unavailable (%s) — using local filesystem", exc)
        _s3_client = None
        _s3_available = False
        _s3_failed = True
    return _s3_client


def is_s3_available() -> bool:
    _get_s3()
    return _s3_available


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
    client = _get_s3()
    if client and _s3_available:
        try:
            client.put_object(
                Bucket=_bucket_name, Key=rel, Body=data,
                ContentType="application/octet-stream",
            )
            return rel
        except Exception as exc:
            logger.warning("S3 put failed, falling back to local: %s", exc)
    full = _root() / rel
    if not full.exists():
        full.parent.mkdir(parents=True, exist_ok=True)
        full.write_bytes(data)
    return rel


def load(rel_path: str) -> bytes:
    client = _get_s3()
    if client and _s3_available:
        try:
            resp = client.get_object(Bucket=_bucket_name, Key=rel_path)
            return resp["Body"].read()
        except Exception as exc:
            logger.warning("S3 get failed, falling back to local: %s", exc)
    return (_root() / rel_path).read_bytes()


def delete_blob(rel_path: str) -> bool:
    client = _get_s3()
    if client and _s3_available:
        try:
            client.delete_object(Bucket=_bucket_name, Key=rel_path)
            return True
        except Exception:
            return False
    full = _root() / rel_path
    if full.exists():
        full.unlink()
        return True
    return False


def path_of(rel_path: str) -> Path:
    return _root() / rel_path


def get_presigned_url(rel_path: str, expires_in: int = 3600) -> str:
    client = _get_s3()
    if client and _s3_available:
        try:
            return client.generate_presigned_url(
                "get_object",
                Params={"Bucket": _bucket_name, "Key": rel_path},
                ExpiresIn=expires_in,
            )
        except Exception:
            pass
    return str(_root() / rel_path)
