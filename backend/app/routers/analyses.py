"""Analysis listing routes, and the investigation report.

The report is rendered from the stored analysis on demand rather than served
from a frozen copy. That is deliberate: findings on this platform are *derived*
data, so a re-derivation that changes a detection must change the report too.
A cached document would keep describing findings that no longer exist — the
exact failure mode `rederive` exists to prevent.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import Analysis, Role, User
from ..security import get_current_user, get_media_user, require_roles
from ..services import analyzer
from ..services import report as report_service
from ..services import report_pdf as report_pdf_service

router = APIRouter(prefix="/analyses", tags=["analyses"])

#: Stages whose completion means a report can be produced. Any analysis that
#: finished the pipeline has one; older rows that predate the stage still render,
#: because rendering reads whatever evidence was stored.
_REPORT_STAGE = "REPORT_GENERATION"


def _serialize(a: Analysis) -> dict:
    return {
        "analysis_id": a.analysis_id,
        "sample_id": a.sample_id,
        "status": a.status,
        "current_stage": a.current_stage,
        "error": a.error,
        "risk_breakdown": a.risk_breakdown,
        "summary": a.summary,
        "has_report": any(s.name == _REPORT_STAGE and s.status == "COMPLETED" for s in a.stages),
        "report_url": f"/api/v1/analyses/{a.analysis_id}/report.html",
        "report_pdf_url": f"/api/v1/analyses/{a.analysis_id}/report.pdf",
        "created_at": a.created_at.isoformat() if a.created_at else None,
        "started_at": a.started_at.isoformat() if a.started_at else None,
        "completed_at": a.completed_at.isoformat() if a.completed_at else None,
        "stages": [
            {
                "name": s.name,
                "status": s.status,
                "detail": s.detail,
                "error": s.error,
                "started_at": s.started_at.isoformat() if s.started_at else None,
                "finished_at": s.finished_at.isoformat() if s.finished_at else None,
            }
            for s in a.stages
        ],
    }


def _resolve(db: Session, analysis_ref: str) -> Analysis:
    """Look an analysis up by public id, falling back to the numeric primary key."""
    analysis = db.query(Analysis).filter(Analysis.analysis_id == analysis_ref).first()
    if analysis is None:
        try:
            analysis = db.get(Analysis, int(analysis_ref))
        except (ValueError, TypeError):
            analysis = None
    if analysis is None:
        raise HTTPException(status_code=404, detail="Analysis not found")
    return analysis


@router.get("")
def list_analyses(
    status: str | None = None,
    limit: int = 50,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    query = db.query(Analysis).order_by(Analysis.created_at.desc())
    if status:
        query = query.filter(Analysis.status == status.upper())
    return [_serialize(a) for a in query.limit(min(limit, 200)).all()]


@router.get("/{analysis_ref}")
def analysis_detail(
    analysis_ref: str,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    return _serialize(_resolve(db, analysis_ref))


@router.post("/{analysis_ref}/resume")
def resume_analysis(
    analysis_ref: str,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(Role.MALWARE_ANALYST, Role.SOC_MANAGER)),
):
    """Re-run a FAILED analysis in place, keeping its id and stored evidence.

    A detonation that dies because the host was busy is an environmental fault,
    not a verdict — the sample deserves a second attempt without becoming a new
    analysis. Returns 409 when the row is not in a resumable state, so a
    double-click cannot start two pipelines over one row.
    """
    analysis = _resolve(db, analysis_ref)
    try:
        result = analyzer.resume(analysis.id)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return result


@router.get("/{analysis_ref}/report")
def analysis_report(
    analysis_ref: str,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    """The full investigation report as structured JSON."""
    analysis = _resolve(db, analysis_ref)
    return report_service.build(db, analysis)


@router.get("/{analysis_ref}/report.html")
def analysis_report_html(
    analysis_ref: str,
    db: Session = Depends(get_db),
    _: User = Depends(get_media_user),
):
    """The report as a standalone, printable HTML document.

    Authenticated through `get_media_user`, so a browser can open it directly
    (`?token=`) and an analyst can read or print it without going through the
    SPA — the document is the deliverable, not a JSON payload the UI re-renders.
    """
    analysis = _resolve(db, analysis_ref)
    document = report_service.render_html(report_service.build(db, analysis))
    return Response(
        content=document,
        media_type="text/html; charset=utf-8",
        headers={
            "Content-Disposition": (
                f'inline; filename="{analysis.analysis_id}-report.html"'
            )
        },
    )


@router.get("/{analysis_ref}/report.pdf")
def analysis_report_pdf(
    analysis_ref: str,
    db: Session = Depends(get_db),
    _: User = Depends(get_media_user),
):
    """The report as a detailed, self-contained PDF document.

    Rendered from the same model the HTML endpoint uses and with the same
    dependency-free generator the pipeline writes at the end of an analysis, so
    the on-demand download and the stored artefact are byte-for-byte the same
    document. Authenticated through `get_media_user` so a browser can open it
    directly with `?token=`, exactly like `report.html`.
    """
    analysis = _resolve(db, analysis_ref)
    document = report_pdf_service.render_pdf(report_service.build(db, analysis))
    return Response(
        content=document,
        media_type="application/pdf",
        headers={
            "Content-Disposition": (
                f'inline; filename="{analysis.analysis_id}-report.pdf"'
            )
        },
    )


@router.get("/{analysis_ref}/report.md")
def analysis_report_markdown(
    analysis_ref: str,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    """The report as Markdown, for pasting into a ticket or a case note."""
    analysis = _resolve(db, analysis_ref)
    document = report_service.render_markdown(report_service.build(db, analysis))
    return Response(
        content=document,
        media_type="text/markdown; charset=utf-8",
        headers={
            "Content-Disposition": (
                f'attachment; filename="{analysis.analysis_id}-report.md"'
            )
        },
    )
