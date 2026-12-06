"""ATT&CK Navigator layer export endpoints.

The layer is built and validated in :mod:`app.services.navigator_export`.
These endpoints only decide *what* to describe and report what had to be
corrected — the technique IDs, tactic shortnames and score semantics have
already been checked against the ATT&CK release the layer declares.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import Analysis, AttackObservation, User
from ..security import EXPORT_ROLES, require_roles
from ..services import attack_index, navigator_export as nav
from .samples import _get_sample

router = APIRouter(prefix="/navigator", tags=["attack-navigator"])


def _report_headers(report: dict) -> dict:
    """Surface the report as scalars — the layer itself must stay pure JSON."""
    validation = report.get("validation") or {}
    return {
        "X-SMAHG-Techniques": str(report.get("entries", 0)),
        "X-SMAHG-Observations": str(report.get("input", 0)),
        "X-SMAHG-Merged": str(report.get("merged", 0)),
        "X-SMAHG-Tactic-Corrected": str(len(report.get("tactic_corrected") or [])),
        "X-SMAHG-Unknown-Techniques": str(len(report.get("unknown_techniques") or [])),
        "X-SMAHG-Revoked": str(len(report.get("revoked_deprecated") or [])),
        "X-SMAHG-Parents-Added": str(len(report.get("parents_added") or [])),
        "X-SMAHG-Attack-Version": attack_index.ATTACK_VERSION,
        "X-SMAHG-Validated": "true" if validation.get("ok") else "false",
    }


def _observations(db: Session, *, sample_ref: str | None, analysis_id: int | None,
                  limit: int | None) -> tuple[list[AttackObservation], str]:
    """Resolve which observations to describe, and what the layer is *of*.

    Returns ``(observations, label)`` where the label names the scope in the
    layer's description, so a layer is never mistaken for the whole corpus.
    """
    if analysis_id is not None:
        analysis = db.get(Analysis, analysis_id)
        if analysis is None:
            raise HTTPException(status_code=404, detail="Analysis not found")
        query = db.query(AttackObservation).filter(
            AttackObservation.analysis_id == analysis_id
        )
        label = f"analysis {analysis_id}"
    elif sample_ref:
        # Reused rather than re-implemented: samples.py already resolves the
        # three accepted forms (sample_id, sha256, numeric primary key), and a
        # second copy here would drift from it.
        sample = _get_sample(db, sample_ref)
        ids = [row[0] for row in db.query(Analysis.id).filter(Analysis.sample_id == sample.id).all()]
        query = db.query(AttackObservation).filter(
            AttackObservation.analysis_id.in_(ids or [-1])
        )
        label = f"sample {sample.sha256[:12]} ({len(ids)} analysis/analyses)"
    else:
        query = db.query(AttackObservation)
        label = "the whole corpus"

    query = query.order_by(AttackObservation.timestamp.desc())
    if limit is not None:
        query = query.limit(limit)
    return query.all(), label


def _describe(label: str, report: dict) -> str:
    bits = [
        f"ATT&CK Navigator layer for {label}.",
        f"Technique IDs and tactic shortnames validated against ATT&CK "
        f"{attack_index.ATTACK_VERSION}.",
        "Score is observation confidence x 100 (max across observations).",
    ]
    if report.get("tactic_corrected"):
        bits.append(
            f"{len(report['tactic_corrected'])} technique(s) were stored under a tactic they "
            "do not have and were re-filed onto one they do."
        )
    if report.get("parents_added"):
        bits.append(
            f"{len(report['parents_added'])} parent technique(s) were added unscored so their "
            "scored sub-techniques are visible."
        )
    if report.get("unknown_techniques"):
        bits.append(
            f"{len(report['unknown_techniques'])} technique(s) are not in this ATT&CK "
            "release and were dropped."
        )
    return " ".join(bits)


@router.get("/export")
def export_layer(
    sample_ref: str | None = Query(None, description="sample id, sha256, or prefix"),
    analysis_id: int | None = Query(None, ge=1),
    limit: int | None = Query(None, ge=1, le=20000,
                              description="safety cap on observations read"),
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(*EXPORT_ROLES)),
):
    """Export ATT&CK observations as a Navigator layer (format 4.5).

    Only observations whose technique exists in the declared ATT&CK release are
    emitted; revoked techniques, unknown IDs and unusable tactics are counted in
    the ``X-SMAHG-*`` response headers rather than dropped silently.

    A layer that fails validation is not served at all — it returns 500 with the
    problems listed, because a layer that loads but places a technique under the
    wrong tactic is worse than no export.
    """
    observations, label = _observations(
        db, sample_ref=sample_ref, analysis_id=analysis_id, limit=limit
    )
    layer, report = nav.build_layer(
        [
            {
                "technique_id": o.technique_id,
                "technique_name": o.technique_name,
                "tactic": o.tactic,
                "source": o.source,
                "confidence": o.confidence,
                "evidence": o.evidence,
            }
            for o in observations
        ],
        name=f"SMAHG — {label}",
        description="",
    )
    layer["description"] = _describe(label, report)

    validation = report["validation"]
    if not validation["ok"]:
        raise HTTPException(
            status_code=500,
            detail={
                "error": "generated layer failed validation",
                "problems": validation["errors"][:20],
                "parser_reason": validation.get("parser_reason"),
            },
        )

    headers = _report_headers(report)
    headers["Content-Disposition"] = "attachment; filename=smahg_navigator_layer.json"
    if validation.get("parser") is None:
        # Be explicit rather than reporting a bare "validated": the semantic
        # checks ran, the type/structure layer did not.
        headers["X-SMAHG-Parser"] = "unavailable"
    else:
        headers["X-SMAHG-Parser"] = validation["parser"]

    return JSONResponse(content=layer, media_type="application/json", headers=headers)


@router.get("/index")
def attack_index_status(
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(*EXPORT_ROLES)),
):
    """Report the ATT&CK reference data the exporter validates against.

    Includes the audit of our own hand-maintained technique table against that
    release, so the drift that filed eight techniques under the removed
    ``Defense Evasion`` tactic is visible instead of waiting to be noticed.
    """
    from ..services.attck import ATTACK_TECHNIQUES

    return {
        "attack_version": attack_index.ATTACK_VERSION,
        "available": attack_index.is_available(),
        "provenance": attack_index.provenance(),
        "tactic_order": attack_index.tactic_order(),
        "technique_count": len(attack_index.techniques()),
        "mapping_audit": attack_index.audit_mapping(ATTACK_TECHNIQUES),
    }
