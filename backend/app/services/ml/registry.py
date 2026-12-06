"""Model discovery, integrity checking and cached loading.

The active artefact lives in ``settings.ml_model_dir`` as three files::

    sentinel.txt     LightGBM text model
    manifest.json    provenance, metrics, calibration, thresholds
    manifest.sig     Ed25519 envelope over canonical(manifest.json)

The manifest is signed by the installation key (see :mod:`.attestation`). Its
``model_sha256`` is checked against the bytes that are actually loaded — a model
swapped on disk cannot inherit the manifest's provenance. An unsigned or
mismatched model is refused unless the operator explicitly allows it, and a
verdict produced in that mode records that it was unsigned.

No import of LightGBM happens at module import time: the platform stays usable
(and the ML stage says SKIPPED) when the optional runtime is not installed.
"""
from __future__ import annotations

import hashlib
import json
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ...config import settings
from . import attestation

MODEL_FILENAME = "sentinel.txt"
MANIFEST_FILENAME = "manifest.json"
SIGNATURE_FILENAME = "manifest.sig"

_cache_lock = threading.RLock()
_cache: dict[str, Any] = {"key": None, "model": None}


class ModelUnavailable(RuntimeError):
    """No usable model, with a reason fit for a SKIPPED stage or API response."""


@dataclass
class LoadedModel:
    booster: Any
    manifest: dict = field(default_factory=dict)
    path: str = ""
    sha256: str = ""
    signature_valid: bool = False
    signature_key_id: str = ""
    warnings: list[str] = field(default_factory=list)

    @property
    def name(self) -> str:
        return str(self.manifest.get("name") or "sentinel-ember")

    @property
    def version(self) -> str:
        return str(self.manifest.get("version") or "unknown")

    @property
    def feature_count(self) -> int:
        return int(self.manifest.get("feature_count") or 2381)

    @property
    def feature_version(self) -> int:
        return int(self.manifest.get("feature_version") or 2)


def model_dir() -> Path:
    return Path(settings.ml_model_dir)


def paths() -> dict[str, Path]:
    root = model_dir()
    return {
        "model": root / MODEL_FILENAME,
        "manifest": root / MANIFEST_FILENAME,
        "signature": root / SIGNATURE_FILENAME,
    }


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_manifest() -> dict:
    path = paths()["manifest"]
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


def manifest_verification(manifest: dict | None = None) -> dict:
    """Verify ``manifest.sig`` against the installation's public key."""
    manifest = manifest if manifest is not None else read_manifest()
    signature_path = paths()["signature"]
    if not manifest:
        return {"valid": False, "reason": "manifest missing", "checks": [], "key_id": ""}
    try:
        envelope = json.loads(signature_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"valid": False, "reason": "signature file missing", "checks": [], "key_id": ""}
    result = attestation.verify_document(manifest, envelope)
    return {
        **result,
        "reason": "" if result["valid"] else "manifest signature did not verify",
        "envelope": envelope,
    }


def status() -> dict:
    """Everything the console needs to describe the installed model honestly."""
    p = paths()
    installed = all(path.exists() for path in p.values())
    base: dict[str, Any] = {
        "enabled": bool(settings.ml_enabled),
        "installed": installed,
        "available": False,
        "reason": "",
        "model": {},
        "integrity": {},
        "metrics": {},
        "thresholds": {},
        "calibration": {},
        "training": {},
        "paths": {key: str(value) for key, value in p.items()},
        "warnings": [],
    }
    if not settings.ml_enabled:
        base["reason"] = "machine-learning stage disabled by configuration"
        return base
    if not installed:
        base["reason"] = (
            "no model installed — run scripts/fetch_ember.py and "
            "scripts/train_sentinel.py --install"
        )
        return base

    manifest = read_manifest()
    if not manifest:
        base["reason"] = "manifest.json is missing or not valid JSON"
        return base

    actual_sha = _sha256_file(p["model"])
    declared_sha = str(manifest.get("model_sha256") or "")
    verification = manifest_verification(manifest)
    signature_valid = bool(verification.get("valid"))
    warnings: list[str] = []

    if declared_sha != actual_sha:
        warnings.append("model file digest does not match the manifest")
    if not signature_valid:
        warnings.append("manifest signature did not verify")

    trusted = signature_valid and declared_sha == actual_sha
    if not trusted and not settings.ml_allow_unsigned:
        base["reason"] = (
            "model integrity check failed: "
            + ("digest mismatch" if declared_sha != actual_sha else "unsigned manifest")
        )
        base["warnings"] = warnings
        return base

    try:
        import lightgbm  # noqa: F401, PLC0415
    except Exception as exc:  # noqa: BLE001
        base["reason"] = f"LightGBM runtime unavailable: {exc}"
        base["warnings"] = warnings
        return base

    base.update({
        "available": True,
        "model": {
            "name": manifest.get("name", "sentinel-ember"),
            "version": manifest.get("version", "unknown"),
            "algorithm": manifest.get("algorithm", "LightGBM"),
            "feature_version": manifest.get("feature_version", 2),
            "feature_count": manifest.get("feature_count", 2381),
            "created_at": manifest.get("created_at"),
            "source": manifest.get("source", ""),
            "license": manifest.get("license", ""),
            "notes": manifest.get("notes", []),
        },
        "integrity": {
            "model_sha256": actual_sha,
            "declared_sha256": declared_sha,
            "digest_matches": declared_sha == actual_sha,
            "signature_valid": signature_valid,
            "signature_key_id": verification.get("key_id", ""),
            "trusted": trusted,
            "public_key_sha256": attestation.sha256_hex(
                attestation.public_key_pem().encode("ascii")
            ),
            "verification": {
                "valid": verification.get("valid", False),
                "reason": verification.get("reason", ""),
                "checks": verification.get("checks", []),
            },
        },
        "metrics": manifest.get("metrics") or {},
        "thresholds": manifest.get("thresholds") or {},
        "calibration": manifest.get("calibration") or {},
        "training": manifest.get("training") or {},
        "warnings": warnings,
    })
    return base


def load() -> LoadedModel:
    """Load the active model, or raise :class:`ModelUnavailable` with the reason."""
    if not settings.ml_enabled:
        raise ModelUnavailable("machine-learning stage disabled by configuration")

    p = paths()
    if not p["model"].exists() or not p["manifest"].exists():
        raise ModelUnavailable("no model installed")

    manifest = read_manifest()
    if not manifest:
        raise ModelUnavailable("manifest.json is missing or invalid")

    actual_sha = _sha256_file(p["model"])
    declared_sha = str(manifest.get("model_sha256") or "")
    if declared_sha != actual_sha:
        raise ModelUnavailable("model SHA-256 does not match manifest")

    verification = manifest_verification(manifest)
    signature_valid = bool(verification.get("valid"))
    if not signature_valid and not settings.ml_allow_unsigned:
        raise ModelUnavailable("manifest signature did not verify (unsigned model refused)")

    try:
        import lightgbm as lgb  # noqa: PLC0415
    except Exception as exc:  # noqa: BLE001
        raise ModelUnavailable(f"LightGBM runtime unavailable: {exc}") from exc

    stat = p["model"].stat()
    cache_key = f"{actual_sha}:{signature_valid}:{stat.st_mtime_ns}"
    with _cache_lock:
        if _cache["key"] == cache_key and _cache["model"] is not None:
            return _cache["model"]

    try:
        booster = lgb.Booster(model_file=str(p["model"]))
    except Exception as exc:  # noqa: BLE001
        raise ModelUnavailable(f"LightGBM could not load the model: {exc}") from exc

    expected = int(manifest.get("feature_count") or 2381)
    if int(booster.num_feature()) != expected:
        raise ModelUnavailable(
            f"model expects {booster.num_feature()} features, manifest declares {expected}"
        )

    loaded = LoadedModel(
        booster=booster,
        manifest=manifest,
        path=str(p["model"]),
        sha256=actual_sha,
        signature_valid=signature_valid,
        signature_key_id=str(verification.get("key_id") or ""),
        warnings=[] if signature_valid else ["unsigned model accepted by configuration"],
    )
    with _cache_lock:
        _cache["key"] = cache_key
        _cache["model"] = loaded
    return loaded


def clear_cache() -> None:
    with _cache_lock:
        _cache["key"] = None
        _cache["model"] = None
