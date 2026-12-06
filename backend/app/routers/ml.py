"""Sentinel ML console API: status, models, prediction and verification.

The endpoints deliberately separate three things a security tool usually blurs:

* **Predicting** a file is an action; it is role-gated and audited.
* **Verifying** a prediction is a read of signed evidence; the stored payload is
  re-hashed and the Ed25519 signature re-checked on every call rather than being
  trusted because the row says `signature_valid`.
* **Publishing the key** is unauthenticated. A signature nobody can check is
  theatre, so the installation's public key is served without a login. It is a
  public key; it reveals nothing about the case corpus.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile, status
from fastapi.responses import JSONResponse
from sqlalchemy import or_
from sqlalchemy.orm import Session

from ..config import settings
from ..database import get_db
from ..models import Role, Sample, User
from ..models_ml import MLModel, MLPrediction
from ..security import get_current_user, require_roles
from ..services import audit
from ..services.ml import attestation, registry, sentinel

router = APIRouter(prefix="/ml", tags=["sentinel-ml"])

_PREDICT_ROLES = (
    Role.MALWARE_ANALYST,
    Role.DFIR_ANALYST,
    Role.SOC_MANAGER,
    Role.THREAT_INTEL_ANALYST,
)


def _public_prediction(record: MLPrediction) -> dict:
    return sentinel.serialize(record) or {}


@router.get("/status")
def ml_status(
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    """Installed-model state, integrity, thresholds and corpus counters.

    ``available`` is the only field a caller should gate a verdict on. Every
    other field is explanatory: an operator needs to see *why* the pipeline
    reported SKIPPED without reading server logs.
    """
    data = registry.status()
    data["predictions"] = db.query(MLPrediction).count()
    data["models_registered"] = db.query(MLModel).count()
    data["settings"] = {
        "enabled": bool(settings.ml_enabled),
        "model_dir": str(settings.ml_model_dir),
        "max_sample_mb": int(settings.ml_max_sample_mb),
        "allow_unsigned": bool(settings.ml_allow_unsigned),
        "risk_adjustment_enabled": bool(settings.ml_risk_adjustment_enabled),
        "risk_adjustment_max": float(settings.ml_risk_adjustment_max),
        "bands": {
            "uncertain_low": float(settings.ml_uncertain_low),
            "decision": float(settings.ml_threshold),
            "malicious": float(settings.ml_malicious_threshold),
        },
    }
    data["attestation"] = {
        "algorithm": "Ed25519",
        "key_id": attestation.key_id(),
        "public_key_sha256": attestation.sha256_hex(
            attestation.public_key_pem().encode("ascii")
        ),
    }
    return data


@router.get("/models")
def ml_models(
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    """Every model artefact this installation has ever scored with."""
    rows = db.query(MLModel).order_by(MLModel.id.desc()).all()
    return {
        "models": [
            {
                "name": row.name,
                "version": row.version,
                "algorithm": row.algorithm,
                "feature_version": row.feature_version,
                "feature_count": row.feature_count,
                "sha256": row.model_sha256,
                "source": row.source,
                "license": row.license,
                "signature_valid": bool(row.signature_valid),
                "signature_key_id": row.signature_key_id,
                "active": bool(row.active),
                "metrics": row.metrics or {},
                "installed_at": row.installed_at.isoformat() if row.installed_at else None,
            }
            for row in rows
        ]
    }


@router.get("/public-key")
def ml_public_key():
    """The installation's Ed25519 public key, for independent verification."""
    pem = attestation.public_key_pem()
    return {
        "algorithm": "Ed25519",
        "key_id": attestation.key_id(),
        "public_key_pem": pem,
        "public_key_sha256": attestation.sha256_hex(pem.encode("ascii")),
        "usage": (
            "Verify attestation.payload_sha256 against sha256(canonical_json(payload)) "
            "and the signature over the same bytes. The payload binds the sample "
            "SHA-256, model SHA-256, feature SHA-256 and verdict."
        ),
    }


@router.post("/reload")
def ml_reload(
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(Role.SOC_MANAGER, Role.MALWARE_ANALYST)),
):
    """Drop the cached booster and re-validate the artefact on disk."""
    registry.clear_cache()
    data = registry.status()
    audit.audit(db, user, "ml.model.reload", "ml_model", data.get("model", {}).get("version", ""), data)
    return data


def _read_limited(upload: UploadFile, limit: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = upload.file.read(1024 * 1024)
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail=(
                    f"sample is larger than the {settings.ml_max_sample_mb} MB "
                    "machine-learning limit"
                ),
            )
        chunks.append(chunk)
    return b"".join(chunks)


@router.post("/predict")
async def ml_predict(
    file: UploadFile = File(..., description="PE file to score; it is not stored as evidence"),
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(*_PREDICT_ROLES)),
):
    """Score an uploaded PE and store a signed prediction record.

    The file itself is read into memory and discarded. The prediction row holds
    only the digest, the feature digest and the signed verdict, so an analyst can
    hand the attestation to a third party without retaining the sample.
    """
    limit = max(1, int(settings.ml_max_sample_mb)) * 1024 * 1024
    data = _read_limited(file, limit)
    if not data:
        raise HTTPException(status_code=400, detail="uploaded file is empty")
    result = sentinel.analyze_bytes(
        data, filename=file.filename or "uploaded.bin"
    )
    if not result.get("available"):
        # 503 for "the model is not installed/available" is more useful than a
        # 200 with an empty verdict; the reason tells the operator what to fix.
        raise HTTPException(status_code=503, detail=result.get("reason", "model unavailable"))
    sentinel.persist_prediction(db, result)
    audit.audit(
        db, user, "ml.predict", "ml_prediction",
        result.get("prediction_id", ""),
        {
            "sha256": (result.get("sample") or {}).get("sha256"),
            "label": (result.get("verdict") or {}).get("label"),
            "probability": (result.get("probabilities") or {}).get("calibrated"),
            "ephemeral": True,
        },
    )
    return result


@router.post("/samples/{sample_ref}/predict")
def ml_predict_sample(
    sample_ref: str,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(*_PREDICT_ROLES)),
):
    """Score a sample already in the corpus and store a signed prediction."""
    sample = (
        db.query(Sample)
        .filter(or_(Sample.sample_id == sample_ref, Sample.sha256 == sample_ref))
        .first()
    )
    if sample is None:
        raise HTTPException(status_code=404, detail="sample not found")
    result = sentinel.analyze_sample(sample)
    if not result.get("available"):
        raise HTTPException(status_code=503, detail=result.get("reason", "model unavailable"))
    sentinel.persist_prediction(db, result, sample=sample)
    audit.audit(
        db, user, "ml.predict", "sample", sample.sample_id,
        {
            "sha256": sample.sha256,
            "prediction_id": result.get("prediction_id"),
            "label": (result.get("verdict") or {}).get("label"),
        },
    )
    return result


@router.get("/predictions")
def ml_predictions(
    sample_sha256: str | None = Query(None, min_length=64, max_length=64),
    limit: int = Query(25, ge=1, le=200),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    query = db.query(MLPrediction)
    if sample_sha256:
        query = query.filter(MLPrediction.sample_sha256 == sample_sha256.lower())
    rows = query.order_by(MLPrediction.id.desc()).limit(limit).all()
    return {"predictions": [_public_prediction(row) for row in rows]}


@router.get("/predictions/{prediction_id}")
def ml_prediction(
    prediction_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    record = (
        db.query(MLPrediction)
        .filter(MLPrediction.prediction_id == prediction_id)
        .first()
    )
    if record is None:
        raise HTTPException(status_code=404, detail="prediction not found")
    return {
        "prediction": _public_prediction(record),
        "verification": sentinel.verify_prediction(record),
    }


@router.get("/predictions/{prediction_id}/verify")
def ml_verify(
    prediction_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    """Re-verify the stored payload against the signature and the row."""
    record = (
        db.query(MLPrediction)
        .filter(MLPrediction.prediction_id == prediction_id)
        .first()
    )
    if record is None:
        raise HTTPException(status_code=404, detail="prediction not found")
    return sentinel.verify_prediction(record)


@router.get("/predictions/{prediction_id}/bundle")
def ml_bundle(
    prediction_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    """Portable JSON bundle: payload, signature, public key, instructions."""
    record = (
        db.query(MLPrediction)
        .filter(MLPrediction.prediction_id == prediction_id)
        .first()
    )
    if record is None:
        raise HTTPException(status_code=404, detail="prediction not found")
    return JSONResponse(
        content=sentinel.verification_bundle(record),
        headers={
            "Content-Disposition": f'attachment; filename="{prediction_id}.attestation.json"'
        },
    )
