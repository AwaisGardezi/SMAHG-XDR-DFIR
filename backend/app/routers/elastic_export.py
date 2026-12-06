"""Elastic ECS export endpoints.

The documents are built and validated in
:mod:`app.services.elastic_export`. These endpoints only decide *what* to
describe and report what had to be left out — every document in the response has
already been checked against the published ECS schema before anything is served.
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
from ..services import attack_index, ecs_index, elastic_export as ecs
from .samples import _get_sample

router = APIRouter(prefix="/elastic", tags=["elastic-ecs"])

#: The Elasticsearch bulk format is newline-delimited JSON. Named ``.ndjson``
#: because that is the extension a collector and a bulk uploader both expect.
_MEDIA_TYPE = "application/x-ndjson"


def _report_headers(report: dict) -> dict:
    """Surface the report as scalars — the body must stay pure NDJSON."""
    validation = report.get("validation") or {}
    by_category = report.get("by_category") or {}
    skipped = sum((report.get("skipped_types") or {}).values())
    return {
        "X-SMAHG-Documents": str(report.get("documents", 0)),
        "X-SMAHG-Detections": str(by_category.get(ecs.CATEGORY_DETECTION, 0)),
        "X-SMAHG-Indicators": str(by_category.get(ecs.CATEGORY_INDICATOR, 0)),
        "X-SMAHG-Yara": str(by_category.get(ecs.CATEGORY_YARA, 0)),
        "X-SMAHG-Observations": str(by_category.get(ecs.CATEGORY_OBSERVATION, 0)),
        "X-SMAHG-Excluded-Filtered": str(report.get("excluded_filtered", 0)),
        # Kept apart from the filtered count for the same reason stix_export,
        # misp_export and cef_export keep them apart: one reassuring number
        # would hide that the corpus still holds unscored rows.
        "X-SMAHG-Excluded-Noise": str(report.get("excluded_noise", 0)),
        "X-SMAHG-Skipped": str(skipped),
        "X-SMAHG-Invalid-Values": str(sum((report.get("invalid_values") or {}).values())),
        "X-SMAHG-Merged": str(report.get("merged", 0)),
        "X-SMAHG-Unscored": str(report.get("unscored", 0)),
        # Values filed in `labels` rather than in a `threat.indicator.*` field,
        # because ECS has no field meaning what they are. A caller reading only
        # X-SMAHG-Indicators cannot otherwise tell that some of those values will
        # not be found by a query against `threat.*`.
        "X-SMAHG-Custom-Filed": str(report.get("custom_filed", 0)),
        "X-SMAHG-Folded-Observations": str(report.get("folded_observations", 0)),
        "X-SMAHG-Severity-Absent": str(report.get("severity_absent", 0)),
        # A timestamp this platform did not observe. Reported so a defaulted
        # `@timestamp` is never mistaken for a recorded one.
        "X-SMAHG-Timestamp-Defaulted": str(report.get("timestamp_defaulted", 0)),
        # Values longer than their field's declared `ignore_above`: stored, but
        # NOT indexed. There is no error anywhere in Elasticsearch when this
        # happens, so the count has to travel with the export.
        "X-SMAHG-Unindexed-Values": str(sum((report.get("unindexed_values") or {}).values())),
        "X-SMAHG-Ecs-Version": ecs.ECS_VERSION,
        "X-SMAHG-Validated": "true" if validation.get("ok") else "false",
    }


def _scope(
    db: Session, *, sample_ref: str | None, analysis_id: int | None, limit: int | None
) -> dict:
    """Resolve what the file describes, and gather every row it needs.

    ``limit`` is a safety cap on rows *read*, not a page size — the same
    distinction :mod:`app.routers.misp_export` and :mod:`app.routers.cef_export`
    document. Values that cannot be represented are dropped after the query, so
    capping first would let a small page come back empty while the collection is
    full.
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
def export_documents(
    sample_ref: str | None = Query(None, description="sample id, sha256, or prefix"),
    analysis_id: int | None = Query(None, ge=1),
    kind: list[str] | None = Query(
        None, description="restrict to one or more document categories"
    ),
    limit: int | None = Query(None, ge=1, le=20000, description="safety cap on rows read"),
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(*EXPORT_ROLES)),
):
    """Export platform findings as ECS documents in Elasticsearch bulk format.

    One document per finding: detections (``event.kind: alert`` under
    ``intrusion_detection``), YARA matches (``alert`` under ``malware``),
    indicators (``enrichment`` under ``threat``), and the ATT&CK observations no
    detection already covers. Indicators already judged benign are excluded by
    the same predicate the STIX, MISP and CEF exporters call, duplicate
    indicators are merged, and every document is checked against the published
    ECS schema before it is served.

    An export that violates the schema is not served at all — it returns 500
    with the problems listed, because a document Elasticsearch mangles on ingest
    is worse than no export. The ``X-SMAHG-*`` headers report what was left out
    **and what will not be indexed**, so a shorter file is never mistaken for a
    complete one.

    The body is newline-delimited documents with no ``_bulk`` action line: the
    index name is the caller's decision, not the exporter's.
    """
    wanted = None
    if kind:
        wanted = {k.strip() for k in kind if k and k.strip()}
        known = {
            ecs.CATEGORY_DETECTION,
            ecs.CATEGORY_INDICATOR,
            ecs.CATEGORY_YARA,
            ecs.CATEGORY_OBSERVATION,
        }
        unknown = sorted(wanted - known)
        if unknown:
            raise HTTPException(
                status_code=400,
                detail=f"unknown kind(s) {unknown}; expected one of {sorted(known)}",
            )

    gathered = _scope(db, sample_ref=sample_ref, analysis_id=analysis_id, limit=limit)
    scope = gathered.pop("scope")
    documents, report = ecs.build_documents(scope=scope, kinds=wanted, **gathered)

    result = ecs.validate_documents(documents)
    report["validation"] = result
    if not result["ok"]:
        raise HTTPException(
            status_code=500,
            detail={
                "error": "generated ECS documents failed schema validation",
                "problems": result["errors"][:20],
                "required_errors": result["required_errors"][:10],
                "field_errors": result["field_errors"][:10],
                "vocabulary_errors": result["vocabulary_errors"][:10],
                "type_errors": result["type_errors"][:10],
            },
        )

    headers = _report_headers(report)
    headers["Content-Disposition"] = "attachment; filename=smahg_ecs.ndjson"
    for name, key in (
        ("X-SMAHG-Required", "required"),
        ("X-SMAHG-Field-Check", "fields"),
        ("X-SMAHG-Vocabulary", "vocabulary"),
        ("X-SMAHG-Types", "types"),
        ("X-SMAHG-Schema", "schema"),
    ):
        # "unavailable" rather than omitted: a caller that reads only
        # `X-SMAHG-Validated` cannot otherwise tell which layer was absent.
        headers[name] = result[key] or "unavailable"

    return Response(content=ecs.to_ndjson(documents), media_type=_MEDIA_TYPE, headers=headers)


@router.get("/index")
def ecs_index_info(
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(*EXPORT_ROLES)),
):
    """Report the schema the exporter validates against, and its gaps.

    Two things are surfaced that would otherwise only show up as a document
    Elasticsearch accepts but cannot search: the audit of every field this
    exporter emits against the ECS schema, and which IOC types the corpus holds
    that land in ``labels`` rather than in a schema field.
    """
    stored_types = sorted({str(t) for (t,) in db.query(IOC.type).distinct().all()})
    mapped = set(ecs.INDICATOR_FIELDS)
    custom = set(ecs.CUSTOM_FILED_TYPES)
    return {
        "ecs_version": ecs.ECS_VERSION,
        "schema": {
            "available": ecs_index.is_available(),
            "provenance": ecs_index.provenance(),
            "required": ecs_index.required_fields(),
            "fieldset_count": len(ecs_index.fieldsets()),
        },
        "data_stream": {
            "type": ecs.DATA_STREAM_TYPE,
            "dataset": ecs.DATASET,
            "namespace": ecs.NAMESPACE,
            "note": (
                "data_stream.* are constant_keyword in ECS: every document in one "
                "index must agree, so these are pinned rather than configurable per export"
            ),
        },
        "kinds": {
            "detection": ecs.KIND_ALERT,
            "yara": ecs.KIND_ALERT,
            "indicator": ecs.KIND_ENRICHMENT,
            "observation": ecs.KIND_EVENT,
            "reserved": list(ecs.RESERVED_KINDS),
            "note": (
                "event.kind:signal is reserved by ECS — the schema states ingestion "
                "pipelines must not emit it — so the gate refuses it"
            ),
        },
        "categories": {
            "detection": [ecs.CATEGORY_DETECTION, ecs.event_type_for(ecs.CATEGORY_DETECTION, ecs.PREFERRED_TYPE)],
            "yara": [ecs.CATEGORY_YARA, ecs.event_type_for(ecs.CATEGORY_YARA, ecs.PREFERRED_TYPE)],
            "indicator": [ecs.CATEGORY_INDICATOR, ecs.event_type_for(ecs.CATEGORY_INDICATOR, ecs.INDICATOR_TYPE)],
            "observation": [ecs.CATEGORY_OBSERVATION, ecs.event_type_for(ecs.CATEGORY_OBSERVATION, ecs.PREFERRED_TYPE)],
            "note": (
                "each event.type is read from the schema's expected_event_types for "
                "its category, not chosen — the pairing is not uniform"
            ),
        },
        "severity": {
            "map": dict(ecs.SEVERITY_MAP),
            "bands": {k: list(v) for k, v in ecs.SEVERITY_BANDS.items()},
            "note": (
                "event.severity is source-defined in ECS; this uses Kibana's own "
                "detection-rule bands with each band's top as the value"
            ),
        },
        "attack_version": attack_index.ATTACK_VERSION,
        "field_audit": ecs.field_audit(),
        "indicator_map": {k: v[0] for k, v in ecs.INDICATOR_FIELDS.items()},
        "corpus_coverage": {
            "stored_types": stored_types,
            "mapped": [t for t in stored_types if t in mapped],
            "custom_filed": [t for t in stored_types if t in custom],
            # Uses the exporter's own predicate rather than re-deriving it, so the
            # endpoint and the export cannot disagree about what "unmapped" means.
            "unmapped": [t for t in stored_types if not ecs.is_mapped_type(t)],
        },
        "gates": {
            "required": "the schema's own `required` list, read from the index",
            "fields": "every dotted key exists in the ECS field reference",
            "vocabulary": "closed vocabularies, category/type pairing, reserved kinds",
            "types": "value type per field, and data_stream.* constancy",
            "unindexed": (
                "reported, not enforced: a value longer than its field's ignore_above "
                "is stored but not indexed, and truncating it would put a value on "
                "the wire that was never observed"
            ),
        },
        "notes": {
            "no_offline_validator": (
                "no offline validator for an ECS document exists — the elasticsearch "
                "client is a client, not a schema checker — so the published schema "
                "is the authority and the gate is derived from it"
            ),
            "no_bulk_action_line": (
                "documents only; the index name is the caller's decision, so no "
                "_bulk action line is emitted"
            ),
        },
    }
