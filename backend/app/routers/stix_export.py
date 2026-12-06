"""STIX 2.1 / TAXII export endpoints.

The conversion and its validation live in :mod:`app.services.stix_export`. These
endpoints only resolve *what* to export and report what could not be exported —
every object in the response has already been round-tripped through a real STIX
parser, and anything that failed it was dropped rather than shipped.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import IOC, AttackObservation, User, YARAMatch, YARARule
from ..security import EXPORT_ROLES, require_roles
from ..services import stix_export as stix

router = APIRouter(prefix="/stix", tags=["stix-taxii"])

#: Kept as a module-level alias so existing callers/tests keep working; the
#: policy itself now lives in one place (``security.EXPORT_ROLES``).
_EXPORT_ROLES = EXPORT_ROLES


def _report_headers(report: dict) -> dict:
    """Surface the report as scalars — the bundle itself must stay pure STIX."""
    skipped = (
        sum((report.get("skipped_types") or {}).values())
        + sum((report.get("rejected_values") or {}).values())
        + len(report.get("skipped_yara") or [])
    )
    return {
        "X-SMAHG-Objects": str(report.get("objects", 0)),
        "X-SMAHG-Excluded-Filtered": str(report.get("excluded_filtered", 0)),
        # Rows we never judged but the scorer's own rules refuse. Reported
        # separately from the filtered count so an operator can see the corpus
        # has unscored rows rather than reading a single reassuring number.
        "X-SMAHG-Excluded-Noise": str(report.get("excluded_noise", 0)),
        "X-SMAHG-Skipped": str(skipped),
        "X-SMAHG-Dropped-Invalid": str(len(report.get("dropped_invalid") or [])),
        "X-SMAHG-Validated": "true" if report.get("validated") else "false",
    }


def _gather(db: Session, *, row_limit: int | None, include_iocs: bool, include_yara: bool,
            include_attack: bool) -> dict:
    """Load candidate rows. ``row_limit`` is a safety cap, not a page size.

    Deliberately *not* the caller's page size: most IOC rows are types with no
    STIX observable (`encoded_blob`, `api_usage`), so limiting the query to N
    rows and then filtering means a page can come back empty while the
    collection is full — and the newest rows in this corpus are exactly those
    types. The page size is applied to emitted objects in :func:`taxii_objects`.
    """
    def _q(query):
        return query.limit(row_limit).all() if row_limit is not None else query.all()

    iocs = (
        _q(db.query(IOC).order_by(IOC.first_seen.desc()))
        if include_iocs
        else []
    )
    matches = (
        _q(db.query(YARAMatch).order_by(YARAMatch.created_at.desc()))
        if include_yara
        else []
    )
    observations = (
        _q(db.query(AttackObservation).order_by(AttackObservation.timestamp.desc()))
        if include_attack
        else []
    )
    # A YARA match is only exportable as a YARA-pattern indicator if we still
    # have the rule source, so fetch it in one query rather than per match.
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
    return {
        "iocs": iocs,
        "yara_matches": matches,
        "observations": observations,
        "rule_content": rule_content,
        "filtered_values": filtered_values,
    }


@router.get("/export")
def export_stix(
    limit: int = Query(100, ge=1, le=1000),
    include_iocs: bool = Query(True),
    include_yara: bool = Query(True),
    include_attack: bool = Query(True),
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(*_EXPORT_ROLES)),
):
    """Export platform data as a validated STIX 2.1 bundle.

    Filtered (already-judged-benign) indicators are excluded, duplicate
    indicators and techniques are collapsed, and every object is validated
    before it is emitted. The response headers report what was left out —
    ``X-SMAHG-Excluded-Filtered``, ``X-SMAHG-Skipped``,
    ``X-SMAHG-Dropped-Invalid`` and ``X-SMAHG-Validated`` — so an empty or
    smaller bundle is never mistaken for a complete one.
    """
    bundle, report = stix.build_bundle(
        **_gather(
            db,
            row_limit=limit,
            include_iocs=include_iocs,
            include_yara=include_yara,
            include_attack=include_attack,
        )
    )
    headers = _report_headers(report)
    headers["Content-Disposition"] = (
        f"attachment; filename=smahg_stix_{bundle['id'][-12:]}.json"
    )
    return JSONResponse(
        content=bundle,
        media_type="application/stix+json;version=2.1",
        headers=headers,
    )


@router.get("/taxii/objects")
def taxii_objects(
    stix_type: str = Query("indicator", alias="type", description="STIX object type"),
    limit: int = Query(20, ge=1, le=100),
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(*_EXPORT_ROLES)),
):
    """TAXII 2.1 object envelope.

    The envelope is ``{"objects": [...], "more": bool}`` — the earlier version
    wrapped it in a STIX bundle, which is not what a TAXII client expects to
    page through.

    ``limit`` bounds the *objects returned*, and ``more`` reports whether the
    collection holds anything beyond them. Both were previously derived from the
    rows read, which made a full collection look empty: the newest IOC rows are
    types with no STIX observable, so a request for 20 returned
    ``{"objects": [], "more": false}`` while 35 indicators existed. A client that
    trusts ``more`` stops there and reports an empty feed.

    Limitation worth stating: this is an envelope-shaped convenience endpoint,
    not a real TAXII server. There is no cursor and no ``added_after`` filter, so
    paging re-reads the collection from the top — correct only because the
    ordering is stable within a request.
    """
    # One more than asked for, so `more` reflects the collection rather than a
    # guess: if the service can produce limit+1 objects, there is another page.
    page = limit + 1

    if stix_type == "indicator":
        gathered = _gather(db, row_limit=None, include_iocs=True, include_yara=True,
                           include_attack=False)
        bundle, _ = stix.build_bundle(
            iocs=gathered["iocs"],
            yara_matches=gathered["yara_matches"],
            rule_content=gathered["rule_content"],
            filtered_values=gathered["filtered_values"],
            limit=page,
        )
        objects = bundle["objects"]
    elif stix_type == "attack-pattern":
        gathered = _gather(db, row_limit=None, include_iocs=False, include_yara=False,
                           include_attack=True)
        bundle, _ = stix.build_bundle(observations=gathered["observations"], limit=page)
        objects = bundle["objects"]
    else:
        objects = []

    more = len(objects) > limit
    return {"objects": objects[:limit], "more": more}
