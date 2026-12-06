"""Dashboard aggregation endpoint."""
from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy import func
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import Analysis, Case, IOC, SandboxRun, Sample, User
from ..security import get_current_user
from ..services import malwarebazaar, news as news_service
from ..services.sandbox import status as sandbox_status

router = APIRouter(tags=["dashboard"])

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]


@router.get("/dashboard")
def dashboard(db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    severity_counts = dict(
        db.query(Case.severity, func.count(Case.id)).group_by(Case.severity).all()
    )
    analysis_status = dict(
        db.query(Analysis.status, func.count(Analysis.id)).group_by(Analysis.status).all()
    )
    risk_buckets = dict(
        db.query(Sample.risk_level, func.count(Sample.id)).group_by(Sample.risk_level).all()
    )
    verdict_counts = dict(
        db.query(Sample.verdict, func.count(Sample.id)).group_by(Sample.verdict).all()
    )

    recent_cases = (
        db.query(Case).order_by(Case.updated_at.desc()).limit(8).all()
    )
    incidents = []
    for case in recent_cases:
        incidents.append(
            {
                "case_number": case.case_number,
                "title": case.title,
                "severity": case.severity,
                "status": case.status,
                "updated_at": case.updated_at.isoformat() if case.updated_at else None,
                "samples": len(case.samples),
                "evidence": len(case.evidence),
            }
        )

    recent_samples = (
        db.query(Sample).order_by(Sample.created_at.desc()).limit(10).all()
    )
    samples = [
        {
            "sample_id": s.sample_id,
            "filename": s.filename,
            "sha256": s.sha256,
            "status": s.status,
            "risk_score": s.risk_score,
            "risk_level": s.risk_level,
            "verdict": s.verdict,
            "created_at": s.created_at.isoformat() if s.created_at else None,
        }
        for s in recent_samples
    ]

    # Threat-intel news (with images) for the dashboard desk.
    news_items = news_service.list_items(db, limit=5)

    # MalwareBazaar feed (live when the key works, local corpus otherwise).
    intel_feed = malwarebazaar.recent(db, limit=8)

    # Latest sandbox detonations + backend posture.
    recent_runs = (
        db.query(SandboxRun).order_by(SandboxRun.id.desc()).limit(5).all()
    )
    runs = []
    for r in recent_runs:
        runs.append(
            {
                "run_id": r.run_id,
                "backend": r.backend,
                "status": r.status,
                "duration_ms": r.duration_ms,
                "process_count": r.process_count,
                "file_event_count": r.file_event_count,
                "network_event_count": r.network_event_count,
                "artifact_count": len(r.artifacts or []),
                "sample": {
                    "sample_id": r.sample.sample_id if r.sample else None,
                    "filename": r.sample.filename if r.sample else "",
                    "verdict": r.sample.verdict if r.sample else "",
                    "risk_score": r.sample.risk_score if r.sample else None,
                }
                if r.sample
                else None,
                "created_at": r.created_at.isoformat() if r.created_at else None,
            }
        )

    return {
        "counts": {
            "cases": db.query(func.count(Case.id)).scalar() or 0,
            "samples": db.query(func.count(Sample.id)).scalar() or 0,
            "analyses": db.query(func.count(Analysis.id)).scalar() or 0,
            "iocs": db.query(func.count(IOC.id)).scalar() or 0,
            "by_severity": {sev: severity_counts.get(sev, 0) for sev in SEVERITIES},
            "analyses_by_status": analysis_status,
            "risk_distribution": {
                k: risk_buckets.get(k, 0)
                for k in ["Critical", "High", "Medium", "Low", "Informational"]
            },
            "verdicts": verdict_counts,
        },
        "active_incidents": incidents,
        "recent_samples": samples,
        "news": [news_service.item_to_dict(i) for i in news_items],
        "intel_feed": intel_feed,
        "sandbox": {
            "status": sandbox_status(),
            "runs": runs,
        },
    }