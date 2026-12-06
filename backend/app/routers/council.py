"""CONSILIUM API — the model council and the falsification receipt.

Four routes:

``GET  /council/status``          roster, per-learner metrics, calibration, lift claim
``POST /council/score``           upload a PE → council decision + falsification receipt
``POST /council/score/sample/{ref}`` the same, for an already-stored sample
``POST /council/falsify``         a receipt for the shipped Sentinel booster alone

Scoring runs the council and then the counterfactual, both CPU-bound, so both
happen in the threadpool. Nothing is persisted: a council score is a derived
view of a model that is already signed, and the receipt is reproducible from the
same bytes and the same artefact.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from ..config import settings
from ..database import get_db
from ..models import Role, Sample, User
from ..security import get_current_user, require_roles
from ..services import s3_storage as storage
from ..services.audit import audit
from ..services.ml import council, falsifier
from ..services.ml.ember_features import EMBERFeatureExtractor

router = APIRouter(prefix="/council", tags=["council"])

_SCORE_ROLES = (
    Role.MALWARE_ANALYST,
    Role.DFIR_ANALYST,
    Role.THREAT_INTEL_ANALYST,
    Role.SOC_MANAGER,
)

_EXTRACTOR = EMBERFeatureExtractor()


def _limit_bytes() -> int:
    return max(1, int(settings.max_upload_mb)) * 1024 * 1024


async def _read_upload(file: UploadFile) -> bytes:
    data = await file.read(_limit_bytes() + 1)
    if not data:
        raise HTTPException(status_code=400, detail="Empty file")
    if len(data) > _limit_bytes():
        raise HTTPException(
            status_code=413,
            detail=f"File exceeds the {settings.max_upload_mb} MB scoring limit",
        )
    return data


def _score(data: bytes, filename: str, *, alpha: float, falsify: bool) -> dict:
    """Score one file. Blocking; the caller runs it in the threadpool."""
    try:
        model = council.load()
    except council.CouncilUnavailable as exc:
        return {
            "available": False,
            "reason": str(exc),
            "filename": filename,
            "size": len(data),
            "roster": council.roster(),
        }

    extraction = _EXTRACTOR.extract(data)
    if not extraction.parsed:
        return {
            "available": False,
            "reason": (
                "the council is trained on PE features and this file did not parse as a PE: "
                f"{extraction.parse_error or 'not a PE file'}"
            ),
            "filename": filename,
            "size": len(data),
        }

    vector = extraction.vector
    score = model.score_one(vector, alpha=alpha)
    payload = {
        "available": True,
        "reason": "",
        "filename": filename,
        "size": len(data),
        "model": {
            "engine": council.ENGINE,
            "combiner": model.combiner,
            "signature_valid": bool(model.manifest.get("signature_valid")),
            "digest": model.manifest.get("digest"),
            "provenance": model.manifest.get("provenance") or {},
        },
        **score,
    }
    if falsify:
        payload["falsification"] = falsifier.explain_council(model, vector)
    return payload


@router.get("/status")
def read_status(_: User = Depends(get_current_user)) -> dict:
    return council.status()


@router.get("/report")
def read_report(_: User = Depends(get_current_user)) -> dict:
    """The full training report — every number the roster was chosen on."""
    try:
        model = council.load()
    except council.CouncilUnavailable as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return model.manifest


@router.post("/score")
async def score_upload(
    file: UploadFile = File(...),
    alpha: float = 0.05,
    falsify: bool = True,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(*_SCORE_ROLES)),
    request: Request = None,
) -> dict:
    data = await _read_upload(file)
    if not 0.0 < alpha < 1.0:
        raise HTTPException(status_code=400, detail="alpha must be between 0 and 1")
    result = await run_in_threadpool(
        _score, data, file.filename or "sample.bin", alpha=alpha, falsify=falsify
    )
    if result.get("available"):
        audit(
            db,
            user,
            "council_score",
            "council",
            result.get("label", ""),
            {
                "filename": file.filename or "",
                "size": len(data),
                "probability": result.get("probability"),
                "decision": result.get("decision"),
                "alpha": alpha,
            },
            request.client.host if request and request.client else "",
        )
        db.commit()
    return result


@router.post("/score/sample/{sample_ref}")
async def score_sample(
    sample_ref: str,
    alpha: float = 0.05,
    falsify: bool = True,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(*_SCORE_ROLES)),
    request: Request = None,
) -> dict:
    sample = db.query(Sample).filter(
        (Sample.sample_id == sample_ref) | (Sample.sha256 == sample_ref)
    ).first()
    if sample is None:
        try:
            sample = db.get(Sample, int(sample_ref))
        except (ValueError, TypeError):
            sample = None
    if sample is None:
        raise HTTPException(status_code=404, detail="Sample not found")
    if not sample.storage_path:
        raise HTTPException(status_code=409, detail="Sample has no stored bytes")
    try:
        data = await run_in_threadpool(storage.load, sample.storage_path)
    except (OSError, ValueError) as exc:
        raise HTTPException(status_code=410, detail=f"Stored bytes are unavailable: {exc}") from exc
    if not data:
        raise HTTPException(status_code=410, detail="Stored sample is empty")
    if len(data) > _limit_bytes():
        raise HTTPException(status_code=413, detail="Stored sample exceeds the scoring limit")

    result = await run_in_threadpool(
        _score, data, sample.filename or "sample.bin", alpha=alpha, falsify=falsify
    )
    result["sample_id"] = sample.sample_id
    if result.get("available"):
        audit(
            db,
            user,
            "council_score_sample",
            "council",
            sample.sample_id,
            {
                "probability": result.get("probability"),
                "decision": result.get("decision"),
                "alpha": alpha,
            },
            request.client.host if request and request.client else "",
        )
        db.commit()
    return result


@router.post("/falsify")
async def falsify_upload(
    file: UploadFile = File(...),
    max_features: int = falsifier.DEFAULT_MAX_FEATURES,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(*_SCORE_ROLES)),
    request: Request = None,
) -> dict:
    data = await _read_upload(file)
    bounded = max(1, min(int(max_features), 64))
    result = await run_in_threadpool(falsifier.falsify_bytes, data, max_features=bounded)
    if result.get("available"):
        audit(
            db,
            user,
            "falsify",
            "council",
            "sentinel",
            {
                "filename": file.filename or "",
                "support_size": result.get("support_size"),
                "flipped": result.get("flipped"),
            },
            request.client.host if request and request.client else "",
        )
        db.commit()
    return result
