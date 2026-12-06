"""Advanced analytics and statistics endpoints.

Provides rich data for dashboards, reporting, and threat landscape analysis.
"""
from __future__ import annotations

from datetime import datetime, timezone, timedelta

from fastapi import APIRouter, Depends, Query
from sqlalchemy import String, cast, func
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import (
    Analysis, AuditLog, IOC, Sample, SandboxRun, User, YARAMatch,
)
from ..security import get_current_user

router = APIRouter(prefix="/analytics", tags=["analytics"])


def _day(column):
    """A timestamp column bucketed to its calendar day, as ``'YYYY-MM-DD'``.

    ``cast(column, Date)`` is the obvious spelling and it is wrong on the
    default SQLite database: the stored value is an ISO string, SQLite's DATE
    affinity coerces it to the leading integer (``2026``), and SQLAlchemy's
    Date result processor then raises ``TypeError: fromisoformat: argument must
    be str`` — a 500 on ``/analytics/trends`` for every row in range. Casting to
    text and slicing the date prefix is portable (SQLite and PostgreSQL both
    implement ``substr``) and needs no result processor, because the output is
    already the string the chart wants.
    """
    return func.substr(cast(column, String), 1, 10)


@router.get("/overview")
def analytics_overview(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Platform-wide analytics overview."""
    now = datetime.now(timezone.utc)
    d7 = now - timedelta(days=7)
    d30 = now - timedelta(days=30)

    total_samples = db.query(func.count(Sample.id)).scalar() or 0
    total_analyses = db.query(func.count(Analysis.id)).scalar() or 0
    total_iocs = db.query(func.count(IOC.id)).scalar() or 0
    total_yara = db.query(func.count(YARAMatch.id)).scalar() or 0
    total_sandbox = db.query(func.count(SandboxRun.id)).scalar() or 0

    week_samples = db.query(func.count(Sample.id)).filter(Sample.created_at >= d7).scalar() or 0
    week_analyses = db.query(func.count(Analysis.id)).filter(Analysis.created_at >= d7).scalar() or 0
    week_iocs = db.query(func.count(IOC.id)).filter(IOC.first_seen >= d7).scalar() or 0

    # Threat distribution by verdict
    verdict_counts = db.query(
        Sample.verdict, func.count(Sample.id)
    ).group_by(Sample.verdict).all()

    # Risk distribution
    risk_counts = db.query(
        Sample.risk_level, func.count(Sample.id)
    ).group_by(Sample.risk_level).all()

    # Top YARA families
    top_families = db.query(
        YARAMatch.family, func.count(YARAMatch.id)
    ).filter(YARAMatch.family != "").group_by(
        YARAMatch.family
    ).order_by(func.count(YARAMatch.id).desc()).limit(10).all()

    # Top ATT&CK techniques
    from ..models import AttackObservation
    top_techniques = db.query(
        AttackObservation.technique_id,
        AttackObservation.technique_name,
        func.count(AttackObservation.id),
    ).group_by(
        AttackObservation.technique_id, AttackObservation.technique_name
    ).order_by(func.count(AttackObservation.id).desc()).limit(10).all()

    return {
        "totals": {
            "samples": total_samples,
            "analyses": total_analyses,
            "iocs": total_iocs,
            "yara_matches": total_yara,
            "sandbox_runs": total_sandbox,
        },
        "last_7_days": {
            "samples": week_samples,
            "analyses": week_analyses,
            "iocs": week_iocs,
        },
        "verdict_distribution": {v: c for v, c in verdict_counts},
        "risk_distribution": {r: c for r, c in risk_counts},
        "top_yara_families": [{"family": f, "count": c} for f, c in top_families],
        "top_attack_techniques": [
            {"id": tid, "name": tname, "count": c} for tid, tname, c in top_techniques
        ],
    }


@router.get("/trends")
def analytics_trends(
    days: int = Query(30, ge=1, le=365),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Daily trend data for charts."""
    now = datetime.now(timezone.utc)
    start = now - timedelta(days=days)

    samples_by_day = db.query(
        _day(Sample.created_at).label("day"),
        func.count(Sample.id),
    ).filter(Sample.created_at >= start).group_by("day").order_by("day").all()

    analyses_by_day = db.query(
        _day(Analysis.created_at).label("day"),
        func.count(Analysis.id),
    ).filter(Analysis.created_at >= start).group_by("day").order_by("day").all()

    return {
        "samples": [{"date": str(d), "count": c} for d, c in samples_by_day],
        "analyses": [{"date": str(d), "count": c} for d, c in analyses_by_day],
    }


@router.get("/ioc-topology")
def ioc_topology(
    limit: int = Query(50, ge=1, le=200),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """IOC correlation topology — which IOCs appear together."""
    from collections import defaultdict
    cooccurrence = defaultdict(int)

    recent_analyses = db.query(Analysis).order_by(
        Analysis.created_at.desc()
    ).limit(500).all()

    for analysis in recent_analyses:
        iocs = db.query(IOC).filter(IOC.analysis_id == analysis.id).all()
        values = sorted(set(ioc.value for ioc in iocs))
        for i in range(len(values)):
            for j in range(i + 1, len(values)):
                key = f"{values[i]}||{values[j]}"
                cooccurrence[key] += 1

    top = sorted(cooccurrence.items(), key=lambda x: x[1], reverse=True)[:limit]
    edges = []
    for key, count in top:
        src, tgt = key.split("||")
        edges.append({"source": src, "target": tgt, "weight": count})

    return {"edges": edges, "total_analyses": len(recent_analyses)}


@router.get("/user-activity")
def user_activity(
    limit: int = Query(20, ge=1, le=100),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """User activity leaderboard."""
    from sqlalchemy import desc
    top_users = db.query(
        AuditLog.username,
        func.count(AuditLog.id),
    ).group_by(AuditLog.username).order_by(
        desc(func.count(AuditLog.id))
    ).limit(limit).all()

    return {
        "users": [{"username": u, "actions": c} for u, c in top_users],
    }
