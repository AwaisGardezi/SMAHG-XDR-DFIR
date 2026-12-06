"""Confidence Envelope routes.

The envelope is computed from the report model on demand rather than stored.
That is deliberate and matches how the report itself is served: the envelope is
a *reading of the evidence*, so if a rule or the scoring model is revised and
the analysis re-derived, the envelope must change with it. A cached grade would
keep certifying evidence that no longer exists.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import Analysis, User
from ..security import get_current_user
from ..services import confidence as confidence_service
from ..services import report as report_service

router = APIRouter(tags=["confidence"])

#: How many analyses the portfolio view grades in one pass. Envelope
#: computation is pure and fast (no I/O beyond the report queries), but the
#: portfolio must stay bounded so a large tenant cannot turn one request into a
#: full-table scan of every analysis ever run.
_PORTFOLIO_LIMIT = 40


def _resolve(db: Session, analysis_ref: str) -> Analysis:
    analysis = db.query(Analysis).filter(Analysis.analysis_id == analysis_ref).first()
    if analysis is None:
        try:
            analysis = db.get(Analysis, int(analysis_ref))
        except (ValueError, TypeError):
            analysis = None
    if analysis is None:
        raise HTTPException(status_code=404, detail="Analysis not found")
    return analysis


@router.get("/analyses/{analysis_ref}/confidence")
def analysis_confidence(
    analysis_ref: str,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    """The confidence envelope for one analysis."""
    analysis = _resolve(db, analysis_ref)
    return confidence_service.assess(report_service.build(db, analysis))


@router.get("/confidence/portfolio")
def confidence_portfolio(
    limit: int = 20,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    """Fleet view: grade the most recent analyses and roll them up.

    Returns the per-analysis envelopes as well as the aggregate, because the
    aggregate alone hides which sample is the weak link — and the weak link is
    the only part of a portfolio an analyst can act on.
    """
    limit = max(1, min(int(limit), _PORTFOLIO_LIMIT))
    rows = (
        db.query(Analysis)
        .filter(Analysis.status.in_(("COMPLETED", "FAILED")))
        .order_by(Analysis.created_at.desc())
        .limit(limit)
        .all()
    )

    envelopes = []
    for analysis in rows:
        envelope = confidence_service.assess(report_service.build(db, analysis))
        envelope["filename"] = analysis.sample.filename if analysis.sample else ""
        envelope["sha256"] = analysis.sample.sha256 if analysis.sample else ""
        envelope["status"] = analysis.status
        envelope["risk_score"] = (analysis.risk_breakdown or {}).get("score")
        envelopes.append(envelope)

    return {
        "aggregate": confidence_service.summarise(envelopes),
        "analyses": envelopes,
    }
