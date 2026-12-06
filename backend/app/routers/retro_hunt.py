"""Retro-hunting API.

The hunt itself lives in :mod:`app.services.retro_hunt`; these endpoints decide
who may launch one, what it covers, and how its findings are read back. The
distinction from re-derivation is deliberate and worth restating at the edge:
re-derive refreshes *one analysis* from telemetry it already holds, while a hunt
applies the *current rule set to the whole historical corpus* and reports only
what is newly true. A YARA rule shipped after a sample was analysed is invisible
to re-derive and only appears here.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import func
from sqlalchemy.orm import Session

from ..config import settings
from ..database import get_db
from ..models import HuntFinding, RetroHunt, Sample, User, YARARule
from ..security import HUNT_ROLES, require_roles
from ..services import retro_hunt as hunt_service
from ..services.audit import audit

router = APIRouter(prefix="/retro", tags=["retro-hunt"])


class HuntRequest(BaseModel):
    """A manual hunt request. Every field is optional — the defaults hunt the
    whole current rule set over the most recent ``retro_hunt_max_samples``."""

    kinds: list[str] | None = Field(
        default=None,
        description="Detectors to run: yara, sigma, intel. Defaults to all enabled.",
    )
    limit: int | None = Field(
        default=None, ge=1, le=5000,
        description="Max samples to examine. Defaults to retro_hunt_max_samples.",
    )
    recheck_intel: bool | None = Field(
        default=None,
        description=(
            "Re-check sample hashes against the provider. Off by default; a "
            "hunt should not silently become a throttled network job."
        ),
    )


def _get_hunt(db: Session, hunt_ref: str) -> RetroHunt:
    hunt = db.query(RetroHunt).filter(RetroHunt.hunt_id == hunt_ref).first()
    if hunt is None:
        try:
            hunt = db.get(RetroHunt, int(hunt_ref))
        except (ValueError, TypeError):
            hunt = None
    if hunt is None:
        raise HTTPException(status_code=404, detail="Hunt not found")
    return hunt


def _hunt_to_dict(hunt: RetroHunt, *, include_findings: bool = False) -> dict:
    out = {
        "hunt_id": hunt.hunt_id,
        "status": hunt.status,
        "kinds": hunt.kinds or [],
        "triggered_by": hunt.triggered_by,
        "samples_scanned": hunt.samples_scanned,
        "rules_scanned": hunt.rules_scanned,
        "findings_total": hunt.findings_total,
        "summary": hunt.summary or {},
        "error": hunt.error or "",
        "started_at": hunt.started_at.isoformat() if hunt.started_at else None,
        "completed_at": hunt.completed_at.isoformat() if hunt.completed_at else None,
    }
    if include_findings:
        out["findings"] = [_finding_to_dict(f) for f in hunt.findings]
    return out


def _finding_to_dict(f: HuntFinding) -> dict:
    return {
        "id": f.id,
        "hunt_id": f.hunt.hunt_id if f.hunt else None,
        "kind": f.kind,
        "sample_id": f.sample_id,
        "analysis_id": f.analysis_id,
        "rule_name": f.rule_name,
        "severity": f.severity,
        "technique_id": f.technique_id,
        "detail": f.detail or {},
        "created_at": f.created_at.isoformat() if f.created_at else None,
    }


@router.post("/hunt")
def run_hunt(
    body: HuntRequest,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(*HUNT_ROLES)),
):
    """Run a hunt now. Synchronous: the response is the completed hunt.

    A corpus hunt is bounded by ``retro_hunt_max_samples`` so the call has a
    ceiling, but it is not free — it re-reads sample bytes and re-compiles the
    rule set. That cost is why it takes an operator role rather than being a
    GET anyone can trigger.
    """
    if body.kinds is not None:
        invalid = [k for k in body.kinds if k not in hunt_service.KINDS]
        if invalid:
            raise HTTPException(
                status_code=422,
                detail=f"Unknown detector(s): {', '.join(invalid)}. "
                f"Valid: {', '.join(hunt_service.KINDS)}",
            )
        if not body.kinds:
            raise HTTPException(status_code=422, detail="kinds must not be empty")

    # Materialize the detector set rather than leaving `None` to mean "all": the
    # intel gate below has to be able to remove one, and a route that returns a
    # null `kinds` makes "what actually ran" unreadable from the response.
    kinds = list(body.kinds) if body.kinds is not None else list(hunt_service.KINDS)
    recheck = (
        body.recheck_intel
        if body.recheck_intel is not None
        else settings.retro_hunt_recheck_intel
    )
    # Intel is removed unless explicitly asked for, at the *route* rather than by
    # a service default: an automatic hunt and a manual one that omits the flag
    # must behave the same, and neither may reach the network by accident.
    if not recheck:
        kinds = [k for k in kinds if k != "intel"]

    limit = body.limit if body.limit is not None else settings.retro_hunt_max_samples
    result = hunt_service.run(db, kinds=kinds, limit=limit, triggered_by=user.username)
    audit(
        db, user, "retro_hunt_run", "retro_hunts", result.get("hunt_id", ""),
        {"kinds": result.get("kinds"), "findings": result.get("findings")},
    )
    return result


@router.get("/hunts")
def list_hunts(
    limit: int = Query(50, ge=1, le=500),
    status: str | None = None,
    db: Session = Depends(get_db),
    _: User = Depends(require_roles(*HUNT_ROLES)),
):
    """Hunt history, newest first — what each rule change actually caught."""
    query = db.query(RetroHunt).order_by(RetroHunt.started_at.desc())
    if status:
        query = query.filter(RetroHunt.status == status.upper())
    total = query.count()
    hunts = query.limit(limit).all()
    return {"count": len(hunts), "total": total, "hunts": [_hunt_to_dict(h) for h in hunts]}


@router.get("/findings")
def list_findings(
    limit: int = Query(100, ge=1, le=1000),
    kind: str | None = None,
    severity: str | None = None,
    sample_ref: str | None = None,
    db: Session = Depends(get_db),
    _: User = Depends(require_roles(*HUNT_ROLES)),
):
    """Every novel finding across every hunt, filtered.

    This is the operator's worklist: the union of what the current rule set
    finds that the stored records did not, regardless of which hunt produced it.
    """
    query = db.query(HuntFinding).order_by(HuntFinding.created_at.desc())
    if kind:
        query = query.filter(HuntFinding.kind == kind)
    if severity:
        query = query.filter(HuntFinding.severity == severity.upper())
    if sample_ref:
        sample = db.query(Sample).filter(
            (Sample.sample_id == sample_ref) | (Sample.sha256 == sample_ref)
        ).first()
        if sample is None:
            raise HTTPException(status_code=404, detail="Sample not found")
        query = query.filter(HuntFinding.sample_id == sample.id)
    total = query.count()
    rows = query.limit(limit).all()
    return {
        "count": len(rows),
        "total": total,
        "findings": [_finding_to_dict(f) for f in rows],
    }


@router.get("/hunts/{hunt_ref}")
def get_hunt(
    hunt_ref: str,
    db: Session = Depends(get_db),
    _: User = Depends(require_roles(*HUNT_ROLES)),
):
    return _hunt_to_dict(_get_hunt(db, hunt_ref), include_findings=True)


@router.get("/status")
def retro_status(
    db: Session = Depends(get_db),
    _: User = Depends(require_roles(*HUNT_ROLES)),
):
    """Whether hunts are armed and what the last one did."""
    last = db.query(RetroHunt).order_by(RetroHunt.started_at.desc()).first()
    total_hunts = db.query(func.count(RetroHunt.id)).scalar() or 0
    total_findings = db.query(func.count(HuntFinding.id)).scalar() or 0
    by_kind = dict(
        db.query(HuntFinding.kind, func.count(HuntFinding.id))
        .group_by(HuntFinding.kind)
        .all()
    )
    return {
        "enabled": settings.retro_hunt_enabled,
        "interval_minutes": settings.retro_hunt_interval_minutes,
        "max_samples": settings.retro_hunt_max_samples,
        "recheck_intel_default": settings.retro_hunt_recheck_intel,
        "detectors": list(hunt_service.KINDS),
        "total_hunts": total_hunts,
        "total_findings": total_findings,
        "findings_by_kind": by_kind,
        "last_hunt": _hunt_to_dict(last) if last else None,
    }


@router.get("/index")
def retro_index(
    db: Session = Depends(get_db),
    _: User = Depends(require_roles(*HUNT_ROLES)),
):
    """Describe what a hunt covers and, importantly, how it stays quiet.

    The `novelty` block is the contract: each detector reports only a delta over
    what is already stored, so an operator can read a completed hunt as "this is
    new" instead of "this is everything", which is the whole point of a hunt.
    """
    rules_enabled = (
        db.query(func.count(YARARule.id)).filter(YARARule.enabled.is_(True)).scalar() or 0
    )
    return {
        "detectors": list(hunt_service.KINDS),
        "novelty": {
            "yara": "match with no stored YARAMatch for (sample, rule); persisted to the sample's latest analysis",
            "sigma": "detection the current rules prove but no stored Detection row holds; not written back (rederive owns that)",
            "intel": "hash verdict changed vs the stored IntelRecord; opt-in, provider-gated",
        },
        "defaults": {
            "enabled": settings.retro_hunt_enabled,
            "interval_minutes": settings.retro_hunt_interval_minutes,
            "max_samples": settings.retro_hunt_max_samples,
            "recheck_intel": settings.retro_hunt_recheck_intel,
        },
        "yara_rules_enabled": rules_enabled,
        "notes": {
            "vs_rederive": (
                "rederive refreshes one analysis from stored telemetry and never "
                "re-runs YARA; a hunt is the only path a post-analysis rule has "
                "to a historical sample"
            ),
            "offline_safe": (
                "a detector that cannot run reports itself as unavailable rather "
                "than returning zero, so 'found nothing' is never 'could not ask'"
            ),
            "idempotent": (
                "re-running a hunt after its findings are persisted yields no new "
                "findings — the persisted YARAMatch is what makes it non-novel"
            ),
        },
    }