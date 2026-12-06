"""Evidence management with chain-of-custody integrity verification."""
from __future__ import annotations

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile
from sqlalchemy.orm import Session

from ..config import settings
from ..database import get_db
from ..models import Case, Evidence, Role, User
from ..schemas import EvidenceOut
from ..security import require_roles
from ..services import hashing, s3_storage as storage
from ..services.audit import audit
from ..services.idgen import next_id

router = APIRouter(tags=["evidence"])


@router.post("/cases/{case_number}/evidence", status_code=201, response_model=EvidenceOut)
async def upload_evidence(
    case_number: str,
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(Role.DFIR_ANALYST, Role.SOC_MANAGER)),
    request: Request = None,
):
    case = db.query(Case).filter(Case.case_number == case_number).first()
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found")
    data = await file.read(settings.max_upload_mb * 1024 * 1024 + 1)
    if not data:
        raise HTTPException(status_code=400, detail="Empty file")
    if len(data) > settings.max_upload_mb * 1024 * 1024:
        raise HTTPException(status_code=413, detail="File exceeds size limit")

    hashes = hashing.compute(data)
    rel = storage.save_evidence(data, hashes["sha256"])
    evidence = Evidence(
        evidence_number=next_id(db, "EVIDENCE", "EVD"),
        case_id=case.id,
        filename=file.filename or "evidence.bin",
        **hashes,
        mime_type=hashing.guess_mime(file.filename, data),
        acquired_by=user.username,
        source=f"upload:{user.username}",
        action="Imported",
        integrity_status="VERIFIED",
        storage_path=rel,
    )
    db.add(evidence)
    db.commit()
    audit(db, user, "evidence_import", "evidence", evidence.evidence_number,
          {"case": case.case_number, "sha256": hashes["sha256"]},
          request.client.host if request else "")
    return evidence


@router.get("/cases/{case_number}/evidence", response_model=list[EvidenceOut])
def list_evidence(
    case_number: str,
    db: Session = Depends(get_db),
    _: User = Depends(require_roles(Role.VIEWER, Role.DFIR_ANALYST, Role.SOC_MANAGER)),
):
    case = db.query(Case).filter(Case.case_number == case_number).first()
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found")
    return (
        db.query(Evidence)
        .filter(Evidence.case_id == case.id)
        .order_by(Evidence.acquired_at.desc())
        .all()
    )


@router.post("/evidence/{evidence_number}/verify")
def verify_evidence(
    evidence_number: str,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(Role.DFIR_ANALYST, Role.SOC_MANAGER)),
):
    evidence = (
        db.query(Evidence).filter(Evidence.evidence_number == evidence_number).first()
    )
    if evidence is None:
        raise HTTPException(status_code=404, detail="Evidence not found")
    try:
        data = storage.load(evidence.storage_path)
        computed = hashing.compute(data)["sha256"]
    except FileNotFoundError:
        evidence.integrity_status = "MISMATCH"
        db.commit()
        audit(db, user, "evidence_verify", "evidence", evidence.evidence_number,
              {"verified": False, "reason": "file missing"})
        return {
            "evidence_number": evidence.evidence_number,
            "verified": False,
            "stored_sha256": evidence.sha256,
            "computed_sha256": None,
            "integrity_status": evidence.integrity_status,
            "reason": "stored object missing",
        }

    verified = computed == evidence.sha256
    evidence.integrity_status = "VERIFIED" if verified else "MISMATCH"
    db.commit()
    audit(db, user, "evidence_verify", "evidence", evidence.evidence_number,
          {"verified": verified})
    return {
        "evidence_number": evidence.evidence_number,
        "verified": verified,
        "stored_sha256": evidence.sha256,
        "computed_sha256": computed,
        "integrity_status": evidence.integrity_status,
    }