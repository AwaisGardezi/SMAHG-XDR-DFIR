"""VERITAS API — evidence-bound, Merkle-attested analysis reporting.

``GET  /veritas/schema``                 claim kinds, support states, binding rule
``POST /veritas/build``                  upload → bounded autopsy → attested ledger
``POST /veritas/sample/{sample_ref}`     ledger for an already-stored sample
``POST /veritas/verify``                 verify any exported ledger

Every build runs a bounded autopsy in the threadpool, so a slow file cannot
block the event loop. Nothing is persisted: the ledger is a signed derivation
of an analysis report, and the report itself is already stored under its digest.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from ..config import settings
from ..database import get_db
from ..models import Role, Sample, User
from ..security import get_current_user, require_roles
from ..services import s3_storage as storage
from ..services.audit import audit
from ..services.autopsy import engine as autopsy
from ..services.veritas import audit_schema, build_report, verify_report

router = APIRouter(prefix="/veritas", tags=["veritas"])

_BUILD_ROLES = (
    Role.MALWARE_ANALYST,
    Role.DFIR_ANALYST,
    Role.THREAT_INTEL_ANALYST,
    Role.SOC_MANAGER,
)
MAX_NARRATIVE = 12_000


def _limit_bytes() -> int:
    return max(1, int(settings.max_upload_mb)) * 1024 * 1024


async def _read_upload(file: UploadFile) -> bytes:
    data = await file.read(_limit_bytes() + 1)
    if not data:
        raise HTTPException(status_code=400, detail="Empty file")
    if len(data) > _limit_bytes():
        raise HTTPException(
            status_code=413,
            detail=f"File exceeds the {settings.max_upload_mb} MB reporting limit",
        )
    return data


def _analyse(data: bytes, filename: str) -> dict:
    report = autopsy.analyze(
        data,
        filename,
        budget_seconds=8.0,
        include_yara=False,
        include_ml=False,
    )
    return report


def _build(data: bytes, filename: str, narrative: str) -> dict:
    return build_report(_analyse(data, filename), narrative=narrative)


@router.get("/schema")
def schema(_: User = Depends(get_current_user)) -> dict:
    return audit_schema()


@router.post("/build")
async def build_upload(
    file: UploadFile = File(...),
    narrative: str = Form(""),
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(*_BUILD_ROLES)),
    request: Request = None,
) -> dict:
    if len(narrative) > MAX_NARRATIVE:
        raise HTTPException(status_code=413, detail=f"Narrative exceeds {MAX_NARRATIVE} characters")
    data = await _read_upload(file)
    result = await run_in_threadpool(_build, data, file.filename or "sample.bin", narrative)
    audit(
        db,
        user,
        "veritas_build",
        "veritas",
        result["sample"].get("sha256", ""),
        {
            "filename": file.filename or "",
            "size": len(data),
            "claims": result["coverage"]["claims"],
            "struck": result["coverage"]["unsupported"],
            "narrative_chars": len(narrative),
        },
        request.client.host if request and request.client else "",
    )
    db.commit()
    return result


@router.post("/sample/{sample_ref}")
async def build_sample(
    sample_ref: str,
    narrative: str = Form(""),
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(*_BUILD_ROLES)),
    request: Request = None,
) -> dict:
    if len(narrative) > MAX_NARRATIVE:
        raise HTTPException(status_code=413, detail=f"Narrative exceeds {MAX_NARRATIVE} characters")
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
        raise HTTPException(status_code=413, detail="Stored sample exceeds the reporting limit")
    result = await run_in_threadpool(_build, data, sample.filename or "sample.bin", narrative)
    audit(
        db,
        user,
        "veritas_build",
        "veritas",
        result["sample"].get("sha256", ""),
        {
            "sample_ref": sample_ref,
            "claims": result["coverage"]["claims"],
            "struck": result["coverage"]["unsupported"],
        },
        request.client.host if request and request.client else "",
    )
    db.commit()
    return result


@router.post("/verify")
def verify(payload: dict, _: User = Depends(get_current_user)) -> dict:
    return verify_report(payload)
