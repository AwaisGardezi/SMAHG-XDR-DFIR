"""Evidence-guided exhibition dossiers built ONLY from persisted platform data.

There are no scenarios, fixtures or synthetic events in this module. Every
signal, verdict, score and reference comes from a real Sample/Analysis/Detection/
BehaviorEvent/TimelineEvent row. The frontend uses these dossiers for the
MalwareMind Lab so a visitor explores the platform's own evidence rather than a
story invented for the demo.

Exhibition Innovation: Real-time risk visualization, family attribution heatmap,
and IOC correlation insights for presentation-ready malware analysis.

PDF Report Generation: Standalone PDF reports for static, dynamic (sandbox), and
AI/ML analysis results, downloadable from any analysis view.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func
from sqlalchemy.orm import Session, aliased

from ..database import get_db
from ..models import Analysis, BehaviorEvent, Detection, Sample, TimelineEvent, YARAMatch, IOC
from ..security import get_current_user
from ..services.pdf_report import generate_analysis_pdf
from ..services.report import LIMITATIONS

router = APIRouter(tags=["exhibition"])

SEVERITY_WEIGHT = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def _signal_id(prefix: str, key: object) -> str:
    return f"{prefix}-{str(key)}"


def _behaviour_state(events: list, skipped: str) -> tuple[str, bool]:
    """Classify the telemetry actually recorded for an analysis."""
    if not events:
        return ("Absent" if skipped else "Empty"), False
    return "Recorded", True


def build_dossier(db: Session, analysis: Analysis) -> dict:
    """Derive one evidence dossier from persisted rows. No network, no writes."""
    sample = analysis.sample
    detections = list(analysis.detections)
    events = (
        db.query(BehaviorEvent)
        .filter(BehaviorEvent.analysis_id == analysis.id)
        .order_by(BehaviorEvent.timestamp.asc())
        .all()
    )
    timeline = (
        db.query(TimelineEvent)
        .filter(TimelineEvent.analysis_id == analysis.id)
        .order_by(TimelineEvent.timestamp.asc())
        .all()
    )

    skipped_reason = ""
    stage = next((s for s in analysis.stages if s.name == "BEHAVIOR_PROCESSING"), None)
    if stage is not None and stage.status in ("SKIPPED", "FAILED"):
        skipped_reason = str((stage.detail or {}).get("reason") or stage.status)

    state, observed = _behaviour_state(events, skipped_reason)
    risk = analysis.risk_breakdown or {}
    # Same rule as services/report.build(): the analysis breakdown is
    # authoritative. `samples.verdict/risk_score` is a denormalised copy of the
    # LATEST analysis, so reading it here labels a historical BENIGN run as
    # SUSPICIOUS and corrupts the comparison story.
    risk_score = float(
        risk["score"] if risk.get("score") is not None else (sample.risk_score or 0)
    )
    verdict = str(risk.get("verdict") or sample.verdict or "PENDING")
    risk_level = str(risk.get("level") or sample.risk_level or "PENDING")

    signals: list[dict] = []
    for d in detections:
        evidence = d.evidence or []
        for i, item in enumerate(evidence[:3]):
            signals.append(
                {
                    "id": _signal_id("DET", f"{d.id}-{i}"),
                    "time": _iso(d.created_at),
                    "type": "detection",
                    "actor": d.detection_id,
                    "target": str(item),
                    "source": f"Detection engine · {d.technique_id or 'no technique'}",
                    "severity": d.severity,
                    "confidence": float(d.confidence or 0),
                    "certainty": "Inferred",
                    "note": f"{d.name}: {d.description or 'rule match'} "
                    f"(tactic: {d.tactic or 'unknown'}). Detection {d.detection_id}, {d.count} occurrence(s).",
                }
            )

    for e in events:
        weight = SEVERITY_WEIGHT.get((e.severity or "INFO").upper(), 0)
        if weight < 2:
            continue
        signals.append(
            {
                "id": _signal_id("EVT", e.id),
                "time": _iso(e.timestamp),
                "type": e.event_type,
                "actor": e.process or "unknown process",
                "target": e.target or "",
                "source": f"{e.source or 'telemetry'} · run {e.run_id or 'n/a'}",
                "severity": e.severity,
                "confidence": float(e.confidence or 0),
                "certainty": "Observed",
                "note": (
                    f"Recorded event {e.id} at {_iso(e.timestamp)} by {e.source or 'telemetry'}; "
                    f"pid {e.pid if e.pid is not None else 'n/a'}, "
                    f"parent {e.parent_pid if e.parent_pid is not None else 'n/a'}."
                )
                + (f" Command: {e.command_line[:200]}" if e.command_line else ""),
            }
        )

    for t in timeline:
        weight = SEVERITY_WEIGHT.get((t.severity or "INFO").upper(), 0)
        if weight < 2:
            continue
        signals.append(
            {
                "id": _signal_id("TL", t.id),
                "time": _iso(t.timestamp),
                "type": t.event_type,
                "actor": t.source or "platform",
                "target": t.description,
                "source": "Case timeline",
                "severity": t.severity,
                "confidence": float(t.confidence or 0),
                "certainty": "Observed",
                "note": f"Timeline entry {t.id}; source {t.source or 'platform'}.",
            }
        )

    signals.sort(key=lambda s: (s.get("time") or "", s["id"]))

    counts = Counter(e.event_type for e in events)
    severity_counts = Counter((d.severity or "MEDIUM").upper() for d in detections)

    unknowns: list[str] = []
    if not observed:
        unknowns.append(
            skipped_reason
            or "No behaviour events were recorded for this analysis; an outcome cannot be inferred."
        )
    if not detections:
        unknowns.append("No analyst-facing detection fired for this analysis.")
    if not observed and not detections:
        unknowns.append("The verdict rests on static analysis only; dynamic behaviour is unverified.")
    if risk_score and risk_score < 40:
        unknowns.append("Low aggregate risk does not exclude behaviour outside the observation window.")

    next_steps: list[str] = []
    if not observed:
        next_steps.append("Run a live detonation to collect process, file, registry and network telemetry.")
    if not detections:
        next_steps.append("Re-derive detections after telemetry is present, then review rule coverage.")
    next_steps.append("Open the full analysis report for the complete evidence chain and limitations.")
    next_steps.append("Attach the sample to an investigation case to preserve chain of custody.")

    breakdown = risk.get("contributions") or {}
    return {
        "dossier_id": analysis.analysis_id,
        "analysis_id": analysis.analysis_id,
        "sample_ref": sample.sample_id,
        "sample_filename": sample.filename,
        "sample_sha256": sample.sha256,
        "verdict": verdict,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "status": analysis.status,
        "completed_at": _iso(analysis.completed_at),
        "telemetry": state,
        "observed": observed,
        "skipped_reason": skipped_reason,
        "signal_count": len(signals),
        "event_count": len(events),
        "detection_count": len(detections),
        "severity_counts": dict(severity_counts),
        "event_counts": dict(counts.most_common(8)),
        "risk_contributions": {
            name: {"points": value.get("points"), "max": value.get("max"), "reasons": value.get("reasons", [])[:4]}
            for name, value in breakdown.items()
        },
        "signals": signals,
        "unknowns": unknowns,
        "next": next_steps,
        "limitations": LIMITATIONS,
    }


@router.get("/exhibition/dossiers")
def exhibition_dossiers(
    db: Session = Depends(get_db), _=Depends(get_current_user)
) -> dict:
    """Return real, read-only dossiers for every completed analysis."""
    analyses = (
        db.query(Analysis)
        .filter(Analysis.status == "COMPLETED")
        # `completed_at` is the natural presentation order, but a completed row
        # can legitimately carry NULL there (migrated data, a test fixture, a
        # run finalised by recovery). `created_at` keeps those visible at the
        # top instead of silently pushing them past the 30-row window.
        .order_by(func.coalesce(Analysis.completed_at, Analysis.created_at).desc())
        .limit(30)
        .all()
    )
    dossiers = [build_dossier(db, analysis) for analysis in analyses]
    return {
        "source": "persisted SMAHG analyses",
        "count": len(dossiers),
        "dossiers": dossiers,
    }


@router.get("/exhibition/risk-radar")
def exhibition_risk_radar(
    db: Session = Depends(get_db), _=Depends(get_current_user)
) -> dict:
    """Render a risk-radar chart data for exhibition display.

    Shows the distribution of risk scores across all completed analyses,
    grouped by verdict level, with interactive drill-down into individual
    analyses for exhibition purposes.
    """
    # Fetch all completed analyses with risk_breakdown
    rows = (
        db.query(Analysis.risk_breakdown, Analysis.id, Sample.sample_id, Sample.filename)
        .join(Sample, Analysis.sample_id == Sample.id)
        .filter(Analysis.status == "COMPLETED")
        .all()
    )

    # Build distribution in Python for reliable JSON handling
    distribution = {
        "critical": {"count": 0, "avg_score": 0, "range": "85-100"},
        "high": {"count": 0, "avg_score": 0, "range": "70-84"},
        "medium": {"count": 0, "avg_score": 0, "range": "50-69"},
        "low": {"count": 0, "avg_score": 0, "range": "30-49"},
        "informational": {"count": 0, "avg_score": 0, "range": "0-29"},
    }

    scores_by_level: dict[str, list[float]] = {
        "critical": [],
        "high": [],
        "medium": [],
        "low": [],
        "informational": [],
    }

    for row in rows:
        risk = row.risk_breakdown or {}
        level = (risk.get("level") or "Unknown").lower()
        score = risk.get("score") or 0

        if level in distribution:
            distribution[level]["count"] += 1
            scores_by_level[level].append(float(score))

    # Calculate average scores
    for level in distribution:
        scores = scores_by_level[level]
        if scores:
            distribution[level]["avg_score"] = round(sum(scores) / len(scores), 1)

    # Top 5 most risky analyses
    # Sort by risk_score in Python since risk_breakdown JSON handling is unreliable in SQL
    top_raw = (
        db.query(Analysis, Sample)
        .join(Sample, Analysis.sample_id == Sample.id)
        .filter(Analysis.status == "COMPLETED")
        .all()
    )

    # Build a sort key: use risk_breakdown score if available, otherwise sample risk_score
    def sort_key(item):
        analysis, sample = item
        risk = analysis.risk_breakdown or {}
        score = risk.get("score") or (sample.risk_score or 0)
        return float(score)

    sorted_top = sorted(top_raw, key=sort_key, reverse=True)[:5]

    top_risk = []
    for analysis, sample in sorted_top:
        risk = analysis.risk_breakdown or {}
        risk_score = float(risk.get("score", sample.risk_score or 0))
        top_risk.append(
            {
                "analysis_id": analysis.analysis_id,
                "sample_ref": sample.sample_id,
                "filename": sample.filename,
                "risk_score": risk_score,
                "verdict": risk.get("verdict") or sample.verdict or "PENDING",
            }
        )

    # IOC type distribution across all analyses
    # Fetch sample IDs from completed analyses, then count IOC types in Python
    completed_samples = (
        db.query(Sample.id, Sample.filename)
        .filter(Analysis.status == "COMPLETED")
        .join(Analysis, Analysis.sample_id == Sample.id)
        .distinct()
        .all()
    )

    # Collect all sample IDs
    sample_ids = [s.id for s in completed_samples]

    # Count IOC types across these samples
    ioc_type_counts = (
        db.query(IOC.type, func.count().label("count"))
        .filter(IOC.sample_id.in_(sample_ids))
        .group_by(IOC.type)
        .order_by(func.count().desc())
        .limit(10)
        .all()
    ) if sample_ids else []

    ioc_distribution = {row.type: row.count for row in ioc_type_counts}

    # Total analyses count
    total_analyses = db.query(func.count(Analysis.id)).filter(
        Analysis.status == "COMPLETED"
    ).scalar() or 0

    return {
        "risk_distribution": distribution,
        "top_risk_analyses": top_risk,
        "ioc_distribution": ioc_distribution,
        "total_analyses": int(total_analyses),
    }


@router.get("/exhibition/family-heatmap")
def exhibition_family_heatmap(
    db: Session = Depends(get_db), _=Depends(get_current_user)
) -> dict:
    """Generate a family attribution heatmap for exhibition display.

    Shows YARA rule family matches across all completed analyses, enabling
    visual exploration of which malware families the platform detects most
    frequently and their severity distribution.
    """
    from ..services.yara_library import enabled_rules

    # Get all YARA matches from completed analyses
    # Use select_from to explicitly establish the left side for YARAMatch join
    yara_family_data = (
        db.query(YARAMatch.family, YARAMatch.severity, func.count().label("count"))
        .select_from(Analysis)
        .join(YARAMatch, YARAMatch.analysis_id == Analysis.id)
        .filter(Analysis.status == "COMPLETED")
        .group_by(YARAMatch.family, YARAMatch.severity)
        .order_by(func.count().desc())
        .limit(50)
        .all()
    )

    # Build heatmap data: family -> severity -> count
    heatmap: dict[str, dict[str, int]] = {}
    for family, severity, count in yara_family_data:
        if family not in heatmap:
            heatmap[family] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        sev_key = (severity or "MEDIUM").upper()
        if sev_key in heatmap[family]:
            heatmap[family][sev_key] = int(count)

    # Sort families by total match count
    sorted_families = sorted(
        heatmap.keys(), key=lambda f: sum(heatmap[f].values()), reverse=True
    )[:20]  # Top 20 families

    heatmap_data = {family: heatmap[family] for family in sorted_families}

    return {
        "source": "persisted YARA matches from SMAHG analyses",
        "families": [
            {
                "name": family,
                "total_matches": sum(heatmap_data[family].values()),
                "severity_distribution": heatmap_data[family],
            }
            for family in sorted_families
        ],
        "total_analyses_analyzed": int(
            db.query(func.count()).select_from(Analysis).filter(Analysis.status == "COMPLETED").scalar()
        ),
    }


@router.get("/exhibition/pdf/static/{analysis_id}")
def exhibition_pdf_static(
    analysis_id: int,
    db: Session = Depends(get_db), _=Depends(get_current_user),
) -> dict:
    """Download a PDF report for static analysis of the given analysis ID."""
    try:
        pdf_bytes = generate_analysis_pdf(
            analysis_id=analysis_id,
            analysis_type="static",
            title="Static Analysis Report",
        )
        import base64
        return {
            "filename": f"static_analysis_{analysis_id}.pdf",
            "content_base64": base64.b64encode(pdf_bytes).decode("utf-8"),
            "mime_type": "application/pdf",
        }
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"PDF generation failed: {str(e)}")


@router.get("/exhibition/pdf/dynamic/{analysis_id}")
def exhibition_pdf_dynamic(
    analysis_id: int,
    db: Session = Depends(get_db), _=Depends(get_current_user),
) -> dict:
    """Download a PDF report for dynamic/sandbox analysis of the given analysis ID."""
    try:
        pdf_bytes = generate_analysis_pdf(
            analysis_id=analysis_id,
            analysis_type="dynamic",
            title="Dynamic (Sandbox) Analysis Report",
        )
        import base64
        return {
            "filename": f"dynamic_analysis_{analysis_id}.pdf",
            "content_base64": base64.b64encode(pdf_bytes).decode("utf-8"),
            "mime_type": "application/pdf",
        }
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"PDF generation failed: {str(e)}")


@router.get("/exhibition/pdf/ml/{analysis_id}")
def exhibition_pdf_ml(
    analysis_id: int,
    db: Session = Depends(get_db), _=Depends(get_current_user),
) -> dict:
    """Download a PDF report for AI/ML prediction analysis of the given analysis ID."""
    try:
        pdf_bytes = generate_analysis_pdf(
            analysis_id=analysis_id,
            analysis_type="ml",
            title="AI/ML Prediction Report",
        )
        import base64
        return {
            "filename": f"ml_prediction_{analysis_id}.pdf",
            "content_base64": base64.b64encode(pdf_bytes).decode("utf-8"),
            "mime_type": "application/pdf",
        }
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"PDF generation failed: {str(e)}")


@router.get("/exhibition/pdf/{analysis_id}")
def exhibition_pdf_all(
    analysis_id: int,
    analysis_type: str = "all",
    db: Session = Depends(get_db), _=Depends(get_current_user),
) -> dict:
    """Download a PDF report for all analysis types of the given analysis ID."""
    try:
        pdf_bytes = generate_analysis_pdf(
            analysis_id=analysis_id,
            analysis_type=analysis_type,
            title="Full Analysis Report",
        )
        import base64
        return {
            "filename": f"analysis_{analysis_id}.pdf",
            "content_base64": base64.b64encode(pdf_bytes).decode("utf-8"),
            "mime_type": "application/pdf",
        }
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"PDF generation failed: {str(e)}")