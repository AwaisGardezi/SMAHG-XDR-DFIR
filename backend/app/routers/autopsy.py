"""Universal autopsy API.

Five routes make the laboratory usable without touching the main analysis
pipeline:

``POST /autopsy/scan``          upload bytes and analyse them now
``POST /autopsy/sample/{ref}``  re-analyse an already-stored sample
``GET  /autopsy/report/{sha}``  read a persisted report
``GET  /autopsy/recent``        landing-page history
``GET  /autopsy/formats``       the capability matrix

Analysis is CPU-bound, so it runs in the threadpool rather than blocking the
event loop. The raw sample is never returned and never written by this router;
only the JSON report is persisted, under the sample's SHA-256.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, UploadFile
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from ..config import settings
from ..database import get_db
from ..models import Role, Sample, User
from ..security import get_current_user, require_roles
from ..services import s3_storage as storage
from ..services.audit import audit
from ..services.autopsy import analyze, format_matrix as format_catalog
from ..services.autopsy import store

router = APIRouter(prefix="/autopsy", tags=["autopsy"])

_SCAN_ROLES = (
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
            detail=f"File exceeds the {settings.max_upload_mb} MB autopsy limit",
        )
    return data


def _finish(report: dict, *, db: Session, user: User, action: str, request: Request | None, detail: dict) -> dict:
    summary = store.save(report)
    audit(
        db,
        user,
        action,
        "autopsy",
        report.get("report_id", ""),
        detail | {"verdict": summary.get("verdict"), "format": summary.get("format")},
        request.client.host if request and request.client else "",
    )
    db.commit()
    return report


@router.get("/formats")
def format_matrix(_: User = Depends(get_current_user)) -> dict:
    return {
        "formats": format_catalog(),
        "engine": "smahg.autopsy/v1",
        "limits": {
            "max_upload_mb": settings.max_upload_mb,
            "analysis_budget_seconds": 20,
        },
        "note": "Formats are identified from magic bytes, not the filename extension.",
    }


@router.post("/scan")
async def scan_upload(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(*_SCAN_ROLES)),
    request: Request = None,
) -> dict:
    data = await _read_upload(file)
    try:
        report = await run_in_threadpool(analyze, data, file.filename or "sample.bin")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return _finish(
        report,
        db=db,
        user=user,
        action="autopsy_scan",
        request=request,
        detail={"filename": file.filename or "", "size": len(data)},
    )


@router.post("/sample/{sample_ref}")
async def scan_sample(
    sample_ref: str,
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
            detail=f"Stored sample exceeds the {settings.max_upload_mb} MB autopsy limit",
        )
    try:
        report = await run_in_threadpool(analyze, data, sample.filename or "sample.bin")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return _finish(
        report,
        db=db,
        user=user,
        action="autopsy_sample",
        request=request,
        detail={"sample_id": sample.sample_id, "size": len(data)},
    )


@router.get("/recent")
def recent_reports(
    limit: int = Query(20, ge=1, le=store.MAX_RECENT),
    _: User = Depends(get_current_user),
) -> dict:
    return {"reports": store.recent(limit)}


@router.get("/report/{report_id}")
def read_report(
    report_id: str,
    _: User = Depends(get_current_user),
) -> dict:
    try:
        report = store.load(report_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if report is None:
        raise HTTPException(status_code=404, detail="Autopsy report not found")
    return report
