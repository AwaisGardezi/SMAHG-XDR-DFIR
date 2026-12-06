"""Case management routes."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import Case, Role, Sample, User
from ..schemas import AttachSampleIn, CaseCreate, CaseOut, CaseUpdate
from ..security import get_current_user, require_roles
from ..services.audit import audit
from ..services.idgen import next_id
from ..services.webhook_events import dispatch_webhook

router = APIRouter(prefix="/cases", tags=["cases"])


def _case_dict(c: Case) -> dict:
    return {
        "case_number": c.case_number,
        "title": c.title,
        "description": c.description,
        "severity": c.severity,
        "status": c.status,
        "assigned_to": c.assigned_to,
        "created_at": c.created_at.isoformat() if c.created_at else None,
        "updated_at": c.updated_at.isoformat() if c.updated_at else None,
    }


@router.post("", status_code=201, response_model=CaseOut)
def create_case(
    body: CaseCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(Role.DFIR_ANALYST, Role.SOC_MANAGER)),
    request: Request = None,
):
    severity = body.severity.upper()
    if severity not in ("LOW", "MEDIUM", "HIGH", "CRITICAL"):
        raise HTTPException(status_code=422, detail="Invalid severity")
    case = Case(
        case_number=next_id(db, "CASE", "DFIR"),
        title=body.title,
        description=body.description,
        severity=severity,
        status=body.status.upper(),
        assigned_to=body.assigned_to,
        created_by=user.id,
    )
    db.add(case)
    db.commit()
    audit(db, user, "case_create", "cases", case.case_number, {"severity": severity},
          request.client.host if request else "")
    # Dispatch webhook
    try:
        from ..tenancy import current_org_id
        org_id = current_org_id()
        if org_id:
            dispatch_webhook(org_id, "case.created", {
                "case_number": case.case_number,
                "title": case.title,
                "severity": severity,
            }, db=db)
    except Exception:
        pass
    return case


@router.get("", response_model=list[CaseOut])
def list_cases(
    severity: str | None = None,
    status: str | None = None,
    q: str | None = None,
    limit: int = 50,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    query = db.query(Case)
    if severity:
        query = query.filter(Case.severity == severity.upper())
    if status:
        query = query.filter(Case.status == status.upper())
    if q:
        like = f"%{q}%"
        query = query.filter(
            (Case.title.ilike(like)) | (Case.case_number.ilike(like))
        )
    return query.order_by(Case.updated_at.desc()).limit(min(limit, 200)).all()


@router.get("/{case_number}")
def case_detail(
    case_number: str,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    case = db.query(Case).filter(Case.case_number == case_number).first()
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found")
    return {
        **_case_dict(case),
        "evidence": [
            {
                "evidence_number": e.evidence_number,
                "filename": e.filename,
                "sha256": e.sha256,
                "sha1": e.sha1,
                "md5": e.md5,
                "size": e.size,
                "mime_type": e.mime_type,
                "acquired_by": e.acquired_by,
                "acquired_at": e.acquired_at.isoformat() if e.acquired_at else None,
                "source": e.source,
                "action": e.action,
                "integrity_status": e.integrity_status,
            }
            for e in case.evidence
        ],
        "samples": [
            {
                "sample_id": s.sample_id,
                "filename": s.filename,
                "sha256": s.sha256,
                "status": s.status,
                "risk_score": s.risk_score,
                "risk_level": s.risk_level,
                "verdict": s.verdict,
            }
            for s in case.samples
        ],
        "timeline": [
            {
                "id": t.id,
                "event_type": t.event_type,
                "source": t.source,
                "description": t.description,
                "severity": t.severity,
                "confidence": t.confidence,
                "metadata": t.meta,
                "timestamp": t.timestamp.isoformat() if t.timestamp else None,
            }
            for t in sorted(case.timeline, key=lambda x: x.timestamp or x.id)
        ],
    }


@router.patch("/{case_number}", response_model=CaseOut)
def update_case(
    case_number: str,
    body: CaseUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(Role.DFIR_ANALYST, Role.SOC_MANAGER)),
):
    case = db.query(Case).filter(Case.case_number == case_number).first()
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found")
    updates = body.model_dump(exclude_unset=True)
    if "severity" in updates and updates["severity"]:
        updates["severity"] = updates["severity"].upper()
    if "status" in updates and updates["status"]:
        updates["status"] = updates["status"].upper()
    for key, value in updates.items():
        if value is not None:
            setattr(case, key, value)
    db.commit()
    audit(db, user, "case_update", "cases", case.case_number, updates)
    return case


@router.post("/{case_number}/samples", response_model=CaseOut)
def attach_sample(
    case_number: str,
    body: AttachSampleIn,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(Role.DFIR_ANALYST, Role.MALWARE_ANALYST, Role.SOC_MANAGER)),
):
    case = db.query(Case).filter(Case.case_number == case_number).first()
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found")
    sample = db.query(Sample).filter(
        (Sample.sample_id == body.sample_id) | (Sample.sha256 == body.sample_id)
    ).first()
    if sample is None:
        raise HTTPException(status_code=404, detail="Sample not found")
    if sample not in case.samples:
        case.samples.append(sample)
        db.commit()
        audit(db, user, "case_attach_sample", "cases", case.case_number,
              {"sample": sample.sample_id})
    return case