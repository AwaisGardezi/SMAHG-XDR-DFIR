"""CEF / syslog export endpoints.

The lines are built and validated in :mod:`app.services.cef_export`. These
endpoints only decide *what* to describe and report what had to be left out —
every line in the response has already been parsed back, round-tripped and
checked against the shipped field dictionary before anything is served.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import (
    Analysis,
    AttackObservation,
    Detection,
    IOC,
    Sample,
    User,
    YARAMatch,
)
from ..security import EXPORT_ROLES, require_roles
from ..services import attack_index, cef_export as cef
from .samples import _get_sample

router = APIRouter(prefix="/cef", tags=["cef"])

#: A CEF record is one line; the file is those lines. Named ``.log`` because
#: that is what a collector's file reader expects to be pointed at.
_MEDIA_TYPE = "text/plain; charset=utf-8"


def _report_headers(report: dict) -> dict:
    """Surface the report as scalars — the body must stay pure CEF."""
    validation = report.get("validation") or {}
    skipped = sum((report.get("skipped_types") or {}).values())
    by_category = report.get("by_category") or {}
    return {
        "X-SMAHG-Records": str(report.get("records", 0)),
        "X-SMAHG-Detections": str(by_category.get(cef.CATEGORY_DETECTION, 0)),
        "X-SMAHG-Indicators": str(by_category.get(cef.CATEGORY_INDICATOR, 0)),
        "X-SMAHG-Yara": str(by_category.get(cef.CATEGORY_YARA, 0)),
        "X-SMAHG-Techniques": str(by_category.get(cef.CATEGORY_TECHNIQUE, 0)),
        "X-SMAHG-Excluded-Filtered": str(report.get("excluded_filtered", 0)),
        # Rows never judged benign but that the scorer's own rules refuse.
        # Kept apart from the filtered count for the same reason stix_export and
        # misp_export keep them apart: one reassuring number would hide that the
        # corpus still holds unscored rows.
        "X-SMAHG-Excluded-Noise": str(report.get("excluded_noise", 0)),
        "X-SMAHG-Skipped": str(skipped),
        # Values the type claims to be but are not — a `domain` holding
        # `payload.exe`. Kept apart from `Skipped`, which means "no CEF field
        # for this type": one needs a mapping, the other needs the extractor
        # to stop producing it.
        "X-SMAHG-Invalid-Values": str(sum((report.get("invalid_values") or {}).values())),
        "X-SMAHG-Merged": str(report.get("merged", 0)),
        "X-SMAHG-Unscored": str(report.get("unscored", 0)),
        "X-SMAHG-Folded-Observations": str(report.get("folded_observations", 0)),
        # A record with no severity is not an alert. Reported so a caller can see
        # how much of the file is context rather than signal.
        "X-SMAHG-Severity-Unknown": str(report.get("severity_unknown", 0)),
        "X-SMAHG-Truncated": str(sum((report.get("truncated") or {}).values())),
        "X-SMAHG-Cef-Version": cef.CEF_VERSION,
        "X-SMAHG-Validated": "true" if validation.get("ok") else "false",
    }


def _scope(
    db: Session, *, sample_ref: str | None, analysis_id: int | None, limit: int | None
) -> dict:
    """Resolve what the file describes, and gather every row it needs.

    ``limit`` is a safety cap on rows *read*, not a page size — the same
    distinction :mod:`app.routers.misp_export` documents. Types with no CEF
    mapping are skipped after the query, so capping first would let a small page
    come back empty while the collection is full.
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
    det_query = db.query(Detection)
    if ids is not None:
        # `in_([])` is a valid, always-false filter; the `or [-1]` guard is only
        # here because an empty `in_` reads as a mistake to the next reader.
        scope_ids = ids or [-1]
        ioc_query = ioc_query.filter(IOC.analysis_id.in_(scope_ids))
        match_query = match_query.filter(YARAMatch.analysis_id.in_(scope_ids))
        obs_query = obs_query.filter(AttackObservation.analysis_id.in_(scope_ids))
        det_query = det_query.filter(Detection.analysis_id.in_(scope_ids))

    iocs = _q(ioc_query.order_by(IOC.first_seen.desc()))
    matches = _q(match_query.order_by(YARAMatch.created_at.desc()))
    observations = _q(obs_query.order_by(AttackObservation.timestamp.desc()))
    detections = _q(det_query.order_by(Detection.created_at.desc()))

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
        "detections": detections,
        "yara_matches": matches,
        "observations": observations,
        "filtered_values": filtered_values,
        "sample_hashes": sample_hashes,
        "scope": label,
        "timestamp": stamp,
    }


@router.get("/export")
def export_lines(
    sample_ref: str | None = Query(None, description="sample id, sha256, or prefix"),
    analysis_id: int | None = Query(None, ge=1),
    kind: list[str] | None = Query(
        None, description="restrict to one or more record categories"
    ),
    limit: int | None = Query(None, ge=1, le=20000, description="safety cap on rows read"),
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(*EXPORT_ROLES)),
):
    """Export platform findings as validated CEF lines.

    One record per finding: detections (which carry the severity), indicators
    (which carry a score instead), YARA matches and the ATT&CK observations no
    detection already covers. Indicators already judged benign are excluded by
    the same predicate the STIX and MISP exporters call, duplicate indicators are
    merged, and every line is parsed back, round-tripped and checked against the
    shipped CEF field dictionary before it is served.

    A file that fails validation is not served at all — it returns 500 with the
    problems listed, because a record a collector mis-reads is worse than no
    export. The ``X-SMAHG-*`` headers report what was left out, so a shorter file
    is never mistaken for a complete one.
    """
    wanted = None
    if kind:
        wanted = {k.strip() for k in kind if k and k.strip()}
        unknown = sorted(wanted - set(cef.CATEGORIES))
        if unknown:
            raise HTTPException(
                status_code=400,
                detail=f"unknown kind(s) {unknown}; expected one of {list(cef.CATEGORIES)}",
            )

    gathered = _scope(db, sample_ref=sample_ref, analysis_id=analysis_id, limit=limit)
    scope = gathered.pop("scope")
    lines, report = cef.build_lines(scope=scope, kinds=wanted, **gathered)

    result = cef.validate_lines(lines)
    report["validation"] = result
    if not result["ok"]:
        raise HTTPException(
            status_code=500,
            detail={
                "error": "generated CEF lines failed validation",
                "problems": result["errors"][:20],
                "grammar_errors": result["grammar_errors"][:10],
                "roundtrip_errors": result["roundtrip_errors"][:10],
                "field_errors": result["field_errors"][:10],
                "semantic_errors": result["semantic_errors"][:10],
            },
        )

    headers = _report_headers(report)
    headers["Content-Disposition"] = "attachment; filename=smahg_cef.log"
    for name, key in (
        ("X-SMAHG-Grammar", "grammar"),
        ("X-SMAHG-Roundtrip", "roundtrip"),
        ("X-SMAHG-Field-Check", "fields"),
        ("X-SMAHG-Semantics", "semantics"),
        ("X-SMAHG-Dictionary", "dictionary"),
    ):
        # "unavailable" rather than omitted: a caller that reads only
        # `X-SMAHG-Validated` cannot otherwise tell which layer was absent.
        headers[name] = result[key] or "unavailable"

    # A log file ends with a newline; each line is one record and nothing else.
    body = "".join(f"{line}\n" for line in lines)
    return Response(content=body, media_type=_MEDIA_TYPE, headers=headers)


@router.get("/index")
def cef_index(
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(*EXPORT_ROLES)),
):
    """Report the reference data the exporter validates against, and its gaps.

    Two things are surfaced that would otherwise only show up as a record a
    collector rejects: the audit of every field this exporter emits against the
    shipped dictionary, and which IOC types the corpus actually holds that have
    no CEF field meaning what they are.
    """
    stored_types = sorted({str(t) for (t,) in db.query(IOC.type).distinct().all()})
    return {
        "cef_version": cef.CEF_VERSION,
        "device": {
            "vendor": cef.DEVICE_VENDOR,
            "product": cef.DEVICE_PRODUCT,
            "version": cef.DEVICE_VERSION,
        },
        "attack_version": attack_index.ATTACK_VERSION,
        "severities": {
            "map": dict(cef.SEVERITY_MAP),
            "unknown": cef.SEVERITY_UNKNOWN,
            "valid_strings": list(cef.SEVERITY_STRINGS),
            "bands": "0-3 Low, 4-6 Medium, 7-8 High, 9-10 Very-High",
        },
        "categories": list(cef.CATEGORIES),
        "custom_fields": dict(cef.CUSTOM_FIELDS),
        "field_audit": cef.field_audit(),
        "type_map": dict(cef.TYPE_MAP),
        "corpus_coverage": {
            "stored_types": stored_types,
            # The honest gap: a type with no CEF field is skipped, and
            # `X-SMAHG-Skipped` on an export is the only other place it appears.
            "unmapped": [t for t in stored_types if t not in cef.TYPE_MAP],
        },
        "gates": {
            "grammar": "cef_export.parse_line — split on unescaped delimiters, one record per line",
            "roundtrip": "build_line(parse_line(line)) == line, byte for byte",
            "fields": "cefevent.extensions.extension_dictionary (names, data types, lengths)",
            "semantics": "severity bands, csN/c6aN label pairing, IPv4-vs-IPv6 field choice",
        },
        "notes": {
            "no_parser_anywhere": (
                "no CEF parser exists in any library; cefevent is a writer only, "
                "so the grammar gate is implemented here"
            ),
            "device_direction": (
                "omitted deliberately — the spec defines only 0=inbound and "
                "1=outbound and the platform does not observe a direction"
            ),
            "spaces": "not escaped; the CEF Implementation Standard says they are legal",
        },
    }
