"""STRATA API — route an artefact to a reverse-engineering playbook.

Six routes:

``GET  /strata/targets``          the class catalogue and phase vocabulary
``GET  /strata/playbook/{id}``    one class's six-phase method
``POST /strata/plan``             upload bytes → route → pre-filled playbook
``POST /strata/plan/sample/{ref}`` same, for an already-stored sample
``GET  /strata/coverage``         which phases this platform executes itself
``GET  /strata/audit``            structural self-check of the doctrine

Planning runs a bounded autopsy to pre-fill the fingerprint phase, so it is
CPU-bound and happens in the threadpool. Nothing is persisted: a plan is a
derived view, and the autopsy report it borrows from is already stored under
its own digest.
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
from ..services.strata import (
    audit_doctrine,
    catalog,
    coverage,
    plan as build_plan,
    playbook,
)

router = APIRouter(prefix="/strata", tags=["strata"])

_PLAN_ROLES = (
    Role.MALWARE_ANALYST,
    Role.DFIR_ANALYST,
    Role.THREAT_INTEL_ANALYST,
    Role.SOC_MANAGER,
)


def _limit_bytes() -> int:
    return max(1, int(settings.max_upload_mb)) * 1024 * 1024


async def _read_upload(file: UploadFile) -> bytes:
    data = await file.read(_limit_bytes() + 1)
    if not data:
        raise HTTPException(status_code=400, detail="Empty file")
    if len(data) > _limit_bytes():
        raise HTTPException(
            status_code=413,
            detail=f"File exceeds the {settings.max_upload_mb} MB planning limit",
        )
    return data


@router.get("/targets")
def target_catalog(_: User = Depends(get_current_user)) -> dict:
    return catalog()


@router.get("/coverage")
def coverage_matrix(_: User = Depends(get_current_user)) -> dict:
    return coverage()


@router.get("/audit")
def doctrine_audit(_: User = Depends(get_current_user)) -> dict:
    defects = audit_doctrine()
    return {
        "clean": not defects,
        "defects": defects,
        "note": (
            "Every class must define all six phases, end each phase with a decision "
            "checkpoint, and name either a tool, a platform module or an explicit "
            "external dependency."
        ),
    }


@router.get("/playbook/{target_id}")
def read_playbook(target_id: str, _: User = Depends(get_current_user)) -> dict:
    try:
        return playbook(target_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=f"Unknown target class: {target_id}") from exc


@router.post("/plan")
async def plan_upload(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(*_PLAN_ROLES)),
    request: Request = None,
) -> dict:
    data = await _read_upload(file)
    try:
        result = await run_in_threadpool(build_plan, data, file.filename or "sample.bin")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    audit(
        db,
        user,
        "strata_plan",
        "strata",
        result.get("id", ""),
        {
            "filename": file.filename or "",
            "size": len(data),
            "chosen": result.get("id"),
            "confidence": (result.get("routing") or {}).get("confidence"),
        },
        request.client.host if request and request.client else "",
    )
    db.commit()
    return result


@router.post("/plan/sample/{sample_ref}")
async def plan_sample(
    sample_ref: str,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(*_PLAN_ROLES)),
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
            detail=f"Stored sample exceeds the {settings.max_upload_mb} MB planning limit",
        )
    try:
        result = await run_in_threadpool(build_plan, data, sample.filename or "sample.bin")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    audit(
        db,
        user,
        "strata_plan_sample",
        "strata",
        result.get("id", ""),
        {
            "sample_id": sample.sample_id,
            "size": len(data),
            "chosen": result.get("id"),
        },
        request.client.host if request and request.client else "",
    )
    db.commit()
    return result
