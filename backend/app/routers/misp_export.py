"""MISP event export endpoints.

The event is built and validated in :mod:`app.services.misp_export`. These
endpoints only decide *what* to describe and report what had to be left out —
every attribute in the response has already passed MISP's construction gate, its
value validator and the shipped strict JSON schema.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import Analysis, AttackObservation, IOC, Sample, User, YARAMatch, YARARule
from ..security import EXPORT_ROLES, require_roles
from ..services import attack_index, misp_export as misp
from .samples import _get_sample

router = APIRouter(prefix="/misp", tags=["misp"])


def _report_headers(report: dict) -> dict:
    """Surface the report as scalars — the event itself must stay pure MISP."""
    validation = report.get("validation") or {}
    skipped = sum((report.get("skipped_types") or {}).values()) + len(
        report.get("skipped_yara") or []
    )
    return {
        "X-SMAHG-Attributes": str(report.get("attributes", 0)),
        "X-SMAHG-To-Ids": str(report.get("to_ids", 0)),
        "X-SMAHG-Excluded-Filtered": str(report.get("excluded_filtered", 0)),
        # Rows never judged benign but that the scorer's own rules refuse.
        # Reported separately from the filtered count so an operator can see the
        # corpus still holds unscored rows rather than reading one reassuring
        # number — the same split stix_export makes, for the same reason.
        "X-SMAHG-Excluded-Noise": str(report.get("excluded_noise", 0)),
        "X-SMAHG-Skipped": str(skipped),
        # Values the type could carry but that are not of that type — a `domain`
        # holding a filename. Kept out of `X-SMAHG-Skipped` on purpose: that
        # count means "add a mapping", this one means "stop the extractor
        # producing this". The same split cef_export makes, for the same reason.
        "X-SMAHG-Invalid-Values": str(sum((report.get("invalid_values") or {}).values())),
        "X-SMAHG-Merged": str(report.get("merged", 0)),
        "X-SMAHG-Unscored": str(report.get("unscored", 0)),
        "X-SMAHG-Attack-Tags": str(report.get("attack_tags", 0)),
        "X-SMAHG-Unknown-Techniques": str(len(report.get("unknown_techniques") or [])),
        "X-SMAHG-Revoked": str(len(report.get("revoked_deprecated") or [])),
        "X-SMAHG-Misp-Format": misp.MISP_FORMAT,
        "X-SMAHG-Validated": "true" if validation.get("ok") else "false",
    }


def _scope(
    db: Session, *, sample_ref: str | None, analysis_id: int | None, limit: int | None
) -> dict:
    """Resolve what the event describes, and gather every row it needs.

    ``limit`` is a safety cap on rows *read*, not a page size — the same
    distinction :mod:`app.routers.stix_export` documents. Most IOC rows are types
    with no MISP mapping (``encoded_blob``, ``api_usage``), so capping the query
    and then filtering would let a small page come back empty while the
    collection is full.
    """
    sample = None
    if analysis_id is not None:
        analysis = db.get(Analysis, analysis_id)
        if analysis is None:
            raise HTTPException(status_code=404, detail="Analysis not found")
        sample = db.get(Sample, analysis.sample_id)
        ids: list[int] | None = [analysis.id]
        label = f"analysis {analysis.analysis_id}"
        stamp = analysis.completed_at or analysis.created_at
    elif sample_ref:
        # Reused rather than re-implemented: samples.py already resolves the
        # three accepted forms (sample_id, sha256, numeric primary key).
        sample = _get_sample(db, sample_ref)
        ids = [
            row[0]
            for row in db.query(Analysis.id).filter(Analysis.sample_id == sample.id).all()
        ]
        label = f"sample {sample.sha256[:12]} ({len(ids)} analysis/analyses)"
        stamp = sample.created_at
    else:
        ids = None
        label = "the whole corpus"
        stamp = None

    def _q(query):
        return query.limit(limit).all() if limit is not None else query.all()

    ioc_query = db.query(IOC)
    match_query = db.query(YARAMatch)
    obs_query = db.query(AttackObservation)
    if ids is not None:
        # `in_([])` is a valid, always-false filter; the `or [-1]` guard is only
        # here because an empty `in_` reads as a mistake to the next reader.
        scope_ids = ids or [-1]
        ioc_query = ioc_query.filter(IOC.analysis_id.in_(scope_ids))
        match_query = match_query.filter(YARAMatch.analysis_id.in_(scope_ids))
        obs_query = obs_query.filter(AttackObservation.analysis_id.in_(scope_ids))

    iocs = _q(ioc_query.order_by(IOC.first_seen.desc()))
    matches = _q(match_query.order_by(YARAMatch.created_at.desc()))
    observations = _q(obs_query.order_by(AttackObservation.timestamp.desc()))

    # A YARA match is only exportable as a `yara` attribute if we still hold the
    # rule source, so fetch it in one query rather than per match.
    rule_content: dict[str, str] = {}
    if matches:
        names = {m.rule_name for m in matches}
        rule_content = {
            r.name: r.content
            for r in db.query(YARARule).filter(YARARule.name.in_(names)).all()
        }

    # Queried in full rather than derived from the window above: the same value
    # can be filtered in one analysis and not in another, and the benign verdict
    # should hold for the indicator regardless of which row we happened to load.
    filtered_values = {
        (str(t), str(v).lower())
        for t, v in db.query(IOC.type, IOC.value).filter(IOC.filtered.is_(True)).all()
    }

    sample_hashes = None
    if sample is not None:
        sample_hashes = {
            "sha256": sample.sha256 or "",
            "md5": sample.md5 or "",
            "sha1": sample.sha1 or "",
            "filename": sample.filename or "",
        }

    return {
        "iocs": iocs,
        "yara_matches": matches,
        "observations": observations,
        "rule_content": rule_content,
        "filtered_values": filtered_values,
        "sample_hashes": sample_hashes,
        "scope": label,
        "risk_score": sample.risk_score if sample is not None else None,
        "timestamp": stamp,
    }


@router.get("/export")
def export_event(
    sample_ref: str | None = Query(None, description="sample id, sha256, or prefix"),
    analysis_id: int | None = Query(None, ge=1),
    tlp: str = Query(misp.DEFAULT_TLP, description="TLP marking for the event"),
    limit: int | None = Query(None, ge=1, le=20000,
                              description="safety cap on rows read"),
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(*EXPORT_ROLES)),
):
    """Export platform data as a validated MISP event (format 2.4).

    Indicators already judged benign are excluded, duplicate attributes are
    merged, and every attribute is checked against MISP's own type vocabulary,
    its value validator and the shipped strict JSON schema before anything is
    emitted. The ``X-SMAHG-*`` response headers report what was left out, so a
    smaller event is never mistaken for a complete one.

    An event that fails validation is not served at all — it returns 500 with the
    problems listed, because an event that loads but carries an attribute MISP
    cannot act on is worse than no export.
    """
    gathered = _scope(db, sample_ref=sample_ref, analysis_id=analysis_id, limit=limit)
    scope = gathered.pop("scope")
    try:
        event, report = misp.build_event(scope=scope, tlp=tlp, **gathered)
    except ValueError as exc:
        # An unknown TLP marking is a bad request, not a server failure.
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    result = misp.validate_event(event)
    report["validation"] = result
    if not result["ok"]:
        raise HTTPException(
            status_code=500,
            detail={
                "error": "generated MISP event failed validation",
                "problems": result["errors"][:20],
                "schema_errors": result["schema_errors"][:10],
                "construction_errors": result["construction_errors"][:10],
                "value_errors": result["value_errors"][:10],
            },
        )

    headers = _report_headers(report)
    headers["Content-Disposition"] = "attachment; filename=smahg_misp_event.json"
    for name, key in (
        ("X-SMAHG-Schema", "schema"),
        ("X-SMAHG-Construction", "construction"),
        ("X-SMAHG-Value-Check", "value"),
    ):
        # "unavailable" rather than omitted: a caller that reads only
        # `X-SMAHG-Validated` cannot otherwise tell which layer was absent.
        headers[name] = result[key] or "unavailable"

    # The MISP core format wraps the event in `Event`, which is also what the
    # shipped schema's root requires — the same document serves both.
    return JSONResponse(
        content={"Event": event}, media_type="application/json", headers=headers
    )


@router.get("/index")
def misp_index(
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(*EXPORT_ROLES)),
):
    """Report the reference data the exporter validates against, and its gaps.

    Two things are surfaced that would otherwise only show up as a quietly
    smaller export: the audit of :data:`misp_export.TYPE_MAP` against the
    vocabulary ``pymisp`` ships, and which IOC types the corpus actually holds
    that have no MISP mapping at all.
    """
    describe = misp.describe_types()
    stored_types = sorted({str(t) for (t,) in db.query(IOC.type).distinct().all()})
    return {
        "misp_format": misp.MISP_FORMAT,
        "org": {"name": misp.MISP_ORG_NAME, "uuid": misp.MISP_ORG_UUID},
        "tlp_levels": list(misp.TLP_LEVELS),
        "to_ids_min": misp.TO_IDS_MIN,
        "attack_version": attack_index.ATTACK_VERSION,
        "vocabulary_available": describe is not None,
        "type_count": len(describe["types"]) if describe else 0,
        "category_count": len(describe["categories"]) if describe else 0,
        "mapping_audit": misp.mapping_audit(),
        "type_map": {
            ours: {"misp_type": misp_type, "category": category}
            for ours, (misp_type, category) in misp.TYPE_MAP.items()
        },
        "corpus_coverage": {
            "stored_types": stored_types,
            # The honest gap: an IOC type with no MISP mapping is skipped, and
            # `X-SMAHG-Skipped` on an export is the only other place it appears.
            "unmapped": [t for t in stored_types if t not in misp.TYPE_MAP],
        },
        "gates": {
            "schema": f"MISP format {misp.MISP_FORMAT} schema.json (draft-04, strict)",
            "construction": "pymisp MISPEvent/MISPAttribute(strict=True)",
            "value": "pymisp.tools.AttributeValidationTool.validate(...) is True",
        },
    }
