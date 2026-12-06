"""AEGIS — Adversarial Evasion Arena API.

Seven routes expose the arena without touching the main analysis pipeline:

``GET  /arena/mutators``       the mutation catalogue (what the platform will try)
``POST /arena/stress``         upload bytes and run a full stress trial now
``POST /arena/sample/{ref}``   stress an already-stored sample
``GET  /arena/report/{run_id}`` read a persisted stress report
``GET  /arena/recent``         arena history for the landing view
``GET  /arena/ledger``         detector reliability from persisted runs only
``POST /arena/verify``         verify an exported Ed25519 certificate

A stress run executes the full autopsy pipeline once per mutant, so it is
CPU-bound: the work happens in the threadpool, never on the event loop. Raw
sample bytes and mutant bytes are never returned and never written — only the
report is persisted, keyed by a deterministic run id.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from ..config import settings
from ..database import get_db
from ..models import Role, Sample, User
from ..security import get_current_user, require_roles
from ..services import s3_storage as storage
from ..services.audit import audit
from ..services.autopsy import arena, arena_store, evasion

router = APIRouter(prefix="/arena", tags=["arena"])

_SCAN_ROLES = (
    Role.MALWARE_ANALYST,
    Role.DFIR_ANALYST,
    Role.THREAT_INTEL_ANALYST,
    Role.SOC_MANAGER,
)

MAX_STEPS = 24
MIN_STEPS = 4


def _limit_bytes() -> int:
    return max(1, int(settings.max_upload_mb)) * 1024 * 1024


async def _read_upload(file: UploadFile) -> bytes:
    data = await file.read(_limit_bytes() + 1)
    if not data:
        raise HTTPException(status_code=400, detail="Empty file")
    if len(data) > _limit_bytes():
        raise HTTPException(
            status_code=413,
            detail=f"File exceeds the {settings.max_upload_mb} MB arena limit",
        )
    return data


def _clamp_steps(value: int) -> int:
    return max(MIN_STEPS, min(int(value), MAX_STEPS))


def _finish(report: dict, *, db: Session, user: User, action: str, request: Request | None, detail: dict) -> dict:
    summary = arena_store.save(report)
    audit(
        db,
        user,
        action,
        "arena",
        report.get("run_id", ""),
        detail
        | {
            "robustness": summary.get("robustness"),
            "grade": summary.get("grade"),
            "mutants": summary.get("mutants"),
        },
        request.client.host if request and request.client else "",
    )
    db.commit()
    return report


@router.get("/mutators")
def mutator_catalog(_: User = Depends(get_current_user)) -> dict:
    return {
        "mutators": evasion.catalog(),
        "families": evasion.FAMILIES,
        "risk_classes": evasion.RISK_CLASSES,
        "engine": arena.ENGINE_VERSION,
        "limits": {
            "max_steps": MAX_STEPS,
            "default_steps": 18,
            "generations": 2,
            "max_upload_mb": settings.max_upload_mb,
            "budget_seconds": 150,
        },
        "note": (
            "Mutations are deterministic: the same sample and seed always produce "
            "byte-identical mutants, so any table here can be reproduced."
        ),
    }


@router.post("/stress")
async def stress_upload(
    file: UploadFile = File(...),
    seed: int = Form(1337),
    max_steps: int = Form(18),
    generations: int = Form(2),
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(*_SCAN_ROLES)),
    request: Request = None,
) -> dict:
    data = await _read_upload(file)
    try:
        report = await run_in_threadpool(
            arena.stress,
            data,
            file.filename or "sample.bin",
            seed=seed,
            max_steps=_clamp_steps(max_steps),
            generations=2 if generations >= 2 else 1,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return _finish(
        report,
        db=db,
        user=user,
        action="arena_stress",
        request=request,
        detail={"filename": file.filename or "", "size": len(data), "seed": seed},
    )


@router.post("/sample/{sample_ref}")
async def stress_sample(
    sample_ref: str,
    seed: int = Query(1337),
    max_steps: int = Query(18),
    generations: int = Query(2),
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(*_SCAN_ROLES)),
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
        raise HTTPException(
            status_code=413,
            detail=f"Stored sample exceeds the {settings.max_upload_mb} MB arena limit",
        )
    try:
        report = await run_in_threadpool(
            arena.stress,
            data,
            sample.filename or "sample.bin",
            seed=seed,
            max_steps=_clamp_steps(max_steps),
            generations=2 if generations >= 2 else 1,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return _finish(
        report,
        db=db,
        user=user,
        action="arena_sample",
        request=request,
        detail={"sample_id": sample.sample_id, "size": len(data), "seed": seed},
    )


@router.get("/recent")
def recent_runs(
    limit: int = Query(20, ge=1, le=arena_store.MAX_RECENT),
    _: User = Depends(get_current_user),
) -> dict:
    return {"runs": arena_store.recent(limit)}


@router.get("/ledger")
def reliability_ledger(_: User = Depends(get_current_user)) -> dict:
    return arena.ledger()


@router.get("/report/{run_id}")
def read_report(
    run_id: str,
    _: User = Depends(get_current_user),
) -> dict:
    try:
        report = arena_store.load(run_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if report is None:
        raise HTTPException(status_code=404, detail="Arena report not found")
    return report


class CertificateRequest(BaseModel):
    payload: dict = Field(..., description="The signed AEGIS verdict payload")
    envelope: dict = Field(..., description="The Ed25519 envelope produced by the arena")


@router.post("/verify")
def verify_certificate(body: CertificateRequest, _: User = Depends(get_current_user)) -> dict:
    """Re-verify a certificate against this installation's public key.

    The check is deliberately strict: an envelope signed by any other key fails,
    so a tampered payload cannot be re-signed with the attacker's own key and
    presented as this platform's attestation.
    """
    return arena.verify_certificate(body.payload, body.envelope)
