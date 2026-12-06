"""Splunk HEC export endpoints.

The envelopes are built and validated in :mod:`app.services.splunk_export`. These
endpoints only decide *what* to describe and report what had to be left out.

The response body is exactly the payload for
``POST <collector>/services/collector/event`` with an
``Authorization: Splunk <token>`` header — newline-delimited JSON, nothing else.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import User
from ..security import EXPORT_ROLES, require_roles
from ..services import ecs_index, elastic_export as ecs, splunk_export as hec
# The same row-scoping the Elastic export uses, imported rather than copied: the
# two exporters serve the same findings, so a second copy of this query could
# only ever drift from the first and make the two SIEMs disagree.
from .elastic_export import _scope

router = APIRouter(prefix="/splunk", tags=["splunk-hec"])

#: HEC reads newline-delimited JSON.
_MEDIA_TYPE = "application/x-ndjson"


def _report_headers(report: dict) -> dict:
    """Surface the report as scalars — the body must stay pure NDJSON."""
    validation = report.get("validation") or {}
    by_category = report.get("by_category") or {}
    skipped = sum((report.get("skipped_types") or {}).values())
    return {
        "X-SMAHG-Events": str(report.get("envelopes", 0)),
        "X-SMAHG-Detections": str(by_category.get(ecs.CATEGORY_DETECTION, 0)),
        "X-SMAHG-Indicators": str(by_category.get(ecs.CATEGORY_INDICATOR, 0)),
        "X-SMAHG-Yara": str(by_category.get(ecs.CATEGORY_YARA, 0)),
        "X-SMAHG-Observations": str(by_category.get(ecs.CATEGORY_OBSERVATION, 0)),
        "X-SMAHG-Excluded-Filtered": str(report.get("excluded_filtered", 0)),
        "X-SMAHG-Excluded-Noise": str(report.get("excluded_noise", 0)),
        "X-SMAHG-Skipped": str(skipped),
        "X-SMAHG-Invalid-Values": str(sum((report.get("invalid_values") or {}).values())),
        "X-SMAHG-Merged": str(report.get("merged", 0)),
        "X-SMAHG-Unscored": str(report.get("unscored", 0)),
        "X-SMAHG-Custom-Filed": str(report.get("custom_filed", 0)),
        "X-SMAHG-Folded-Observations": str(report.get("folded_observations", 0)),
        "X-SMAHG-Sourcetype": str(report.get("sourcetype", hec.SOURCETYPE)),
        "X-SMAHG-Source": str(report.get("source", hec.SOURCE)),
        # Empty means "the token's default index applies", which is a real value
        # rather than a missing one — so it is reported as such.
        "X-SMAHG-Index": str(report.get("index") or "token-default"),
        "X-SMAHG-Host": str(report.get("host") or "token-default"),
        "X-SMAHG-Ecs-Version": ecs.ECS_VERSION,
        "X-SMAHG-Validated": "true" if validation.get("ok") else "false",
    }


@router.get("/export")
def export_events(
    sample_ref: str | None = Query(None, description="sample id, sha256, or prefix"),
    analysis_id: int | None = Query(None, ge=1),
    kind: list[str] | None = Query(
        None, description="restrict to one or more document categories"
    ),
    limit: int | None = Query(None, ge=1, le=20000, description="safety cap on rows read"),
    index: str | None = Query(
        None, description="target Splunk index; omit to use the HEC token's default"
    ),
    host: str | None = Query(
        None, description="value for the event's host field; omit to use the token's default"
    ),
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(*EXPORT_ROLES)),
):
    """Export platform findings as a Splunk HEC payload.

    The event payloads are ECS documents — the same ones
    ``GET /api/v1/elastic/export`` serves — so Splunk and Elasticsearch see
    identical field names for the same finding. Indicators already judged benign
    are excluded by the same predicate every other exporter calls, duplicate
    indicators are merged, and every envelope is checked against the documented
    HEC contract before it is served.

    A payload that fails validation is not served at all: it returns 500 with the
    problems listed, because HEC either rejects a malformed batch outright or
    indexes it somewhere unusable, and both are worse than no export. The
    ``X-SMAHG-*`` headers report what was left out.

    ``index`` and ``host`` are deliberately unset by default so the HEC token's
    own defaults apply — see the service module for why neither is invented here.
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
    envelopes, report = hec.build_events(
        index=index, host=host, scope=scope, kinds=wanted, **gathered
    )

    result = hec.validate_events(envelopes)
    report["validation"] = result
    if not result["ok"]:
        raise HTTPException(
            status_code=500,
            detail={
                "error": "generated HEC payload failed validation",
                "problems": result["errors"][:20],
                "envelope_errors": result["envelope_errors"][:10],
                "time_errors": result["time_errors"][:10],
                "size_errors": result["size_errors"][:10],
                "payload_errors": result["payload_errors"][:10],
                "content_errors": result["content_errors"][:10],
            },
        )

    headers = _report_headers(report)
    headers["Content-Disposition"] = "attachment; filename=smahg_hec.ndjson"
    for name, key in (
        ("X-SMAHG-Envelope", "envelope"),
        ("X-SMAHG-Time", "time"),
        ("X-SMAHG-Size", "size"),
        ("X-SMAHG-Payload", "payload"),
    ):
        headers[name] = result[key] or "unavailable"
    # The inner document is validated too, so a caller can see which layer of
    # *which* gate failed rather than a single opaque "false".
    content = result.get("content") or {}
    for name, key in (
        ("X-SMAHG-Content-Required", "required"),
        ("X-SMAHG-Content-Fields", "fields"),
        ("X-SMAHG-Content-Vocabulary", "vocabulary"),
        ("X-SMAHG-Content-Types", "types"),
    ):
        headers[name] = (content.get(key) if content else None) or "unavailable"

    return Response(content=hec.to_ndjson(envelopes), media_type=_MEDIA_TYPE, headers=headers)


@router.get("/index")
def hec_index(
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(*EXPORT_ROLES)),
):
    """Report the contract this exporter validates against, and its gaps.

    The envelope audit is the whole answer to "what does HEC accept?", which is
    short enough to state completely — and the two omissions are explained
    rather than merely absent, because "we did not send a host" is only
    defensible if the reason is visible.
    """
    return {
        "endpoint": "POST <collector>/services/collector/event",
        "content_type": "application/json",
        "authorization": "Splunk <HEC token>",
        "audit": hec.envelope_audit(),
        "document_schema": {
            "shared_with": "/api/v1/elastic/export",
            "ecs_version": ecs.ECS_VERSION,
            "ecs_schema_available": ecs_index.is_available(),
            "note": (
                "the event payload is an ECS document, so both SIEMs see identical "
                "field names for the same finding; content is validated with the "
                "same gate the Elastic export uses"
            ),
        },
        "gates": {
            "envelope": "only documented HEC keys; `event` present on every line",
            "time": "epoch seconds — a value at or above 10**12 is milliseconds and is refused",
            "size": f"per-event byte length against HEC's {hec.MAX_EVENT_BYTES}-byte default",
            "payload": "non-empty, and one event per line",
            "content": "the shared ECS gate, run over the event payloads",
        },
    }
