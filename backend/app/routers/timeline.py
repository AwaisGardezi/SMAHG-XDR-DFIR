"""Unified timeline: analysis events, evidence actions and analyst notes
all land in one event stream per case."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import Case, Role, TimelineEvent, User
from ..schemas import TimelineCreate, TimelineEventOut
from ..security import get_current_user, require_roles

router = APIRouter(prefix="/timeline", tags=["timeline"])


@router.get("", response_model=list[TimelineEventOut])
def get_timeline(
    case_number: str | None = None,
    sample_id: str | None = None,
    limit: int = 200,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    query = db.query(TimelineEvent)
    if case_number:
        case = db.query(Case).filter(Case.case_number == case_number).first()
        if case is None:
            raise HTTPException(status_code=404, detail="Case not found")
        query = query.filter(TimelineEvent.case_id == case.id)
    if sample_id:
        query = query.filter(TimelineEvent.sample_id == sample_id)
    events = query.order_by(TimelineEvent.timestamp.desc()).limit(min(limit, 500)).all()
    return [
        {
            "id": e.id,
            "event_type": e.event_type,
            "source": e.source,
            "description": e.description,
            "severity": e.severity,
            "confidence": e.confidence,
            "metadata": e.meta or {},
            "timestamp": e.timestamp.isoformat() if e.timestamp else None,
        }
        for e in events
    ]


@router.post("", status_code=201, response_model=TimelineEventOut)
def add_timeline_event(
    case_number: str,
    body: TimelineCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(Role.DFIR_ANALYST, Role.SOC_MANAGER)),
):
    case = db.query(Case).filter(Case.case_number == case_number).first()
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found")
    event = TimelineEvent(
        case_id=case.id,
        event_type=body.event_type,
        source=f"analyst:{user.username}",
        description=body.description,
        severity=body.severity.upper(),
        confidence=body.confidence,
        meta=body.metadata,
    )
    db.add(event)
    db.commit()
    return {
        "id": event.id,
        "event_type": event.event_type,
        "source": event.source,
        "description": event.description,
        "severity": event.severity,
        "confidence": event.confidence,
        "metadata": event.meta or {},
        "timestamp": event.timestamp.isoformat() if event.timestamp else None,
    }