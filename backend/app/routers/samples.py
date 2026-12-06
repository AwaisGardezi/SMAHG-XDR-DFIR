"""Sample submission, detail, DNA similarity and re-analysis routes."""
from __future__ import annotations

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile
from sqlalchemy.orm import Session

from ..config import settings
from ..database import get_db
from ..models import (
    Analysis,
    AttackObservation,
    BehaviorEvent,
    Case,
    Detection,
    IntelRecord,
    IOC,
    Role,
    Sample,
    SandboxRun,
    StaticResult,
    TimelineEvent,
    User,
    YARAMatch,
)
from ..schemas import (
    AnalysisOut,
    AnalysisStageOut,
    AttackObservationOut,
    AttachSampleIn,
    BehaviorEventOut,
    CaseOut,
    DetectionOut,
    IntelRecordOut,
    IOCOut,
    SampleDetail,
    SampleOut,
    SandboxRunOut,
    SimilarSample,
    TimelineEventOut,
    YARAMatchOut,
)
from ..security import get_current_user, require_roles
from ..services import (
    analyzer,
    behavior_rules,
    detections as detections_service,
    dna as dna_service,
    hashing,
    sandbox as sandbox_service,
    s3_storage as storage,
)
from ..services.audit import audit
from ..services.idgen import next_id
from ..services.webhook_events import dispatch_webhook

try:
    from ..middleware.metrics import SAMPLE_UPLOADS
    _PROM_AVAILABLE = True
except ImportError:
    _PROM_AVAILABLE = False

router = APIRouter(prefix="/samples", tags=["samples"])


def _get_sample(db: Session, sample_ref: str) -> Sample:
    sample = db.query(Sample).filter(
        (Sample.sample_id == sample_ref) | (Sample.sha256 == sample_ref)
    ).first()
    if sample is None:
        try:
            sample = db.get(Sample, int(sample_ref))
        except (ValueError, TypeError):
            sample = None
    if sample is None:
        raise HTTPException(status_code=404, detail="Sample not found")
    return sample


def _intel_dict(r: IntelRecord) -> dict:
    return {
        "provider": r.provider,
        "object_type": r.object_type,
        "object_id": r.object_id,
        "verdict": r.verdict,
        "score": r.score,
        "categories": r.categories or [],
        "relationships": r.relationships or {},
        "first_seen": r.first_seen,
        "last_seen": r.last_seen,
        "raw_reference": r.raw_reference,
        "data": r.data or {},
        "retrieved_at": r.retrieved_at.isoformat() if r.retrieved_at else None,
    }


def _detection_dict(d: Detection) -> dict:
    """Shape a stored Detection like the rule engine's own output dicts.

    ``behavior_rules.summarize()`` expects the engine's field names, and the
    stored row is a superset of them, so this keeps one summary implementation
    rather than a second, drifting copy in the API layer.
    """
    return {
        "detection_id": d.detection_id,
        "name": d.name,
        "description": d.description,
        "severity": d.severity,
        "confidence": d.confidence,
        "technique_id": d.technique_id,
        "technique_name": d.technique_name,
        "tactic": d.tactic,
        "count": d.count,
        "evidence": d.evidence or [],
    }


@router.post("", status_code=201, response_model=SampleOut)
async def upload_sample(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(Role.MALWARE_ANALYST, Role.SOC_MANAGER)),
    request: Request = None,
):
    data = await file.read(settings.max_upload_mb * 1024 * 1024 + 1)
    if not data:
        raise HTTPException(status_code=400, detail="Empty file")
    if len(data) > settings.max_upload_mb * 1024 * 1024:
        raise HTTPException(
            status_code=413, detail=f"File exceeds {settings.max_upload_mb} MB limit"
        )

    hashes = hashing.compute(data)
    existing = db.query(Sample).filter_by(sha256=hashes["sha256"]).first()
    if existing:
        audit(
            db, user, "sample_upload_duplicate", "samples", existing.sample_id,
            {"sha256": hashes["sha256"]}, request.client.host if request else "",
        )
        return existing

    rel = storage.save_sample(data, hashes["sha256"])
    sample = Sample(
        sample_id=next_id(db, "SAMPLE", "SMP"),
        filename=file.filename or "sample.bin",
        **hashes,
        mime_type=hashing.guess_mime(file.filename, data),
        submitted_by=user.username,
        status="SUBMITTED",
        storage_path=rel,
    )
    db.add(sample)
    db.flush()
    analysis = Analysis(
        analysis_id=next_id(db, "ANALYSIS", "ANL"),
        sample_id=sample.id,
        status="SUBMITTED",
        current_stage="SUBMITTED",
    )
    db.add(analysis)
    db.commit()

    # Meter the upload against the workspace plan. Quotas were enforced nowhere
    # and nothing was ever recorded, so every usage figure the console displayed
    # was structurally zero — a billing screen that could not be right. Recording
    # is best-effort: a metering failure must never reject a submitted sample.
    try:
        from ..models_saas import Organization, OrganizationMember
        from ..services.usage import usage_service

        membership = (
            db.query(OrganizationMember)
            .filter(OrganizationMember.user_id == user.id)
            .order_by(OrganizationMember.id.asc())
            .first()
        )
        org = db.get(Organization, membership.organization_id) if membership else None
        if org is not None:
            usage_service.record_usage(db, org, "samples", 1)
    except Exception:  # noqa: BLE001
        pass

    audit(
        db, user, "sample_upload", "samples", sample.sample_id,
        {"sha256": hashes["sha256"], "size": len(data)}, request.client.host if request else "",
    )
    if _PROM_AVAILABLE:
        try:
            SAMPLE_UPLOADS.inc()
        except Exception:
            pass
    # Dispatch webhook
    try:
        from ..tenancy import current_org_id
        org_id = current_org_id()
        if org_id:
            dispatch_webhook(org_id, "sample.uploaded", {
                "sample_id": sample.sample_id,
                "sha256": hashes["sha256"],
                "filename": sample.filename,
                "size": len(data),
            }, db=db)
    except Exception:
        pass
    analyzer.schedule(analysis.id)
    return sample


@router.get("", response_model=list[SampleOut])
def list_samples(
    status: str | None = None,
    verdict: str | None = None,
    q: str | None = None,
    limit: int = 50,
    offset: int = 0,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    query = db.query(Sample)
    if status:
        query = query.filter(Sample.status == status.upper())
    if verdict:
        query = query.filter(Sample.verdict == verdict.upper())
    if q:
        like = f"%{q}%"
        query = query.filter(
            (Sample.filename.ilike(like))
            | (Sample.sha256.ilike(like))
            | (Sample.sample_id.ilike(like))
        )
    return (
        query.order_by(Sample.created_at.desc())
        .limit(min(limit, 200))
        .offset(offset)
        .all()
    )


@router.get("/{sample_ref}", response_model=SampleDetail)
def sample_detail(
    sample_ref: str,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    sample = _get_sample(db, sample_ref)
    analyses = (
        db.query(Analysis)
        .filter(Analysis.sample_id == sample.id)
        .order_by(Analysis.created_at.desc())
        .all()
    )
    latest = analyses[0] if analyses else None

    static: dict | None = None
    if latest:
        sr = (
            db.query(StaticResult)
            .filter(StaticResult.analysis_id == latest.id)
            .first()
        )
        static = sr.data if sr else None

    intel = (
        db.query(IntelRecord)
        .filter(IntelRecord.object_id == sample.sha256)
        .order_by(IntelRecord.retrieved_at.desc())
        .all()
    )
    yara_matches: list = []
    iocs: list = []
    attacks: list = []
    if latest:
        yara_matches = db.query(YARAMatch).filter(YARAMatch.analysis_id == latest.id).all()
        iocs = (
            db.query(IOC)
            .filter(IOC.analysis_id == latest.id)
            # Ranked, actionable-first — the same order the scorer produces, so
            # the UI leads with what is worth blocking instead of with whichever
            # indicator happened to be extracted first. `score.is_(None)` sorts
            # unscored rows last without relying on NULLS LAST support.
            .order_by(
                IOC.filtered.asc(),
                IOC.score.is_(None),
                IOC.score.desc(),
                IOC.first_seen.desc(),
            )
            .all()
        )
    attacks = (
        db.query(AttackObservation)
        .filter(AttackObservation.analysis_id == latest.id)
        .order_by(AttackObservation.confidence.desc())
        .all()
    )
    behavior_events: list = []
    detections: list = []
    detection_summary: dict | None = None
    sandbox_run: SandboxRun | None = None
    if latest:
        run = (
            db.query(SandboxRun)
            .filter(SandboxRun.analysis_id == latest.id)
            .order_by(SandboxRun.id.desc())
            .first()
        )
        if run is not None:
            sandbox_run = run
            behavior_events = (
                db.query(BehaviorEvent)
                .filter(BehaviorEvent.analysis_id == latest.id)
                .order_by(BehaviorEvent.id.asc())
                .all()
            )
        # Analyst-facing findings. Ordered worst-first so the UI can render the
        # report top-down without re-sorting.
        detections = (
            db.query(Detection)
            .filter(Detection.analysis_id == latest.id)
            .order_by(Detection.confidence.desc(), Detection.id.asc())
            .all()
        )
        if detections:
            detection_summary = behavior_rules.summarize(
                [_detection_dict(d) for d in detections]
            )

    timeline = (
        db.query(TimelineEvent)
        .filter(TimelineEvent.sample_id == sample.id)
        .order_by(TimelineEvent.timestamp.desc())
        .limit(100)
        .all()
    )

    from ..services.ml import sentinel as ml_sentinel  # noqa: PLC0415

    ml_record = ml_sentinel.latest_for_sample(db, sample.id)
    if ml_record is None and latest is not None:
        ml_record = ml_sentinel.latest_for_analysis(db, latest.id)

    return SampleDetail(
        sample=SampleOut.model_validate(sample),
        analyses=[AnalysisOut.model_validate(a) for a in analyses],
        latest_analysis=AnalysisOut.model_validate(latest) if latest else None,
        stages=[AnalysisStageOut.model_validate(s) for s in latest.stages] if latest else [],
        static=static,
        intel=[IntelRecordOut(**_intel_dict(r)) for r in intel],
        yara_matches=[YARAMatchOut.model_validate(m) for m in yara_matches],
        iocs=[IOCOut.model_validate(i) for i in iocs],
        attacks=[AttackObservationOut.model_validate(a) for a in attacks],
        behavior_events=[BehaviorEventOut.model_validate(e) for e in behavior_events],
        detections=[DetectionOut.model_validate(d) for d in detections],
        detection_summary=detection_summary,
        baseline=(sandbox_run.baseline if sandbox_run else None),
        sandbox_run=SandboxRunOut.model_validate(sandbox_run) if sandbox_run else None,
        timeline=[
            {
                "id": t.id,
                "event_type": t.event_type,
                "source": t.source,
                "description": t.description,
                "severity": t.severity,
                "confidence": t.confidence,
                "metadata": t.meta or {},
                "timestamp": t.timestamp.isoformat() if t.timestamp else None,
            }
            for t in timeline
        ],
        cases=[CaseOut.model_validate(c) for c in sample.cases],
        dna=sample.dna,
        ml=ml_sentinel.serialize(ml_record) if ml_record else None,
    )


@router.get("/{sample_ref}/dna")
def sample_dna(
    sample_ref: str,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    sample = _get_sample(db, sample_ref)
    if not sample.dna:
        raise HTTPException(status_code=404, detail="DNA not available yet")
    return {"sample_id": sample.sample_id, "dna": sample.dna}


@router.get("/{sample_ref}/similar", response_model=list[SimilarSample])
def similar_samples(
    sample_ref: str,
    limit: int = 8,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    sample = _get_sample(db, sample_ref)
    if not sample.dna:
        raise HTTPException(status_code=404, detail="DNA not available yet (analysis pending?)")
    others = (
        db.query(Sample)
        .filter(Sample.id != sample.id, Sample.dna.isnot(None))
        .all()
    )
    scored = dna_service.closest(sample.dna, [(o, o.dna) for o in others], limit=limit)
    return [
        SimilarSample(
            sample=SampleOut.model_validate(entry["sample"]),
            similarity=entry["similarity"],
        )
        for entry in scored
    ]


@router.post("/{sample_ref}/reanalyze", status_code=201, response_model=SampleOut)
async def reanalyze(
    sample_ref: str,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(Role.MALWARE_ANALYST, Role.SOC_MANAGER)),
):
    sample = _get_sample(db, sample_ref)
    analysis = Analysis(
        analysis_id=next_id(db, "ANALYSIS", "ANL"),
        sample_id=sample.id,
        status="SUBMITTED",
        current_stage="SUBMITTED",
    )
    db.add(analysis)
    sample.status = "SUBMITTED"
    sample.risk_score = None
    sample.risk_level = "PENDING"
    sample.verdict = "PENDING"
    db.commit()
    audit(db, user, "sample_reanalyze", "samples", sample.sample_id)
    analyzer.schedule(analysis.id)
    return sample


@router.post("/{sample_ref}/rederive")
def rederive_findings(
    sample_ref: str,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(Role.MALWARE_ANALYST, Role.SOC_MANAGER)),
):
    """Recompute detections + IOC ranking + ATT&CK mapping for **every** analysis.

    All three are derived from the rule set, the scorer and the mapping table —
    not from the sample — so after any of those changes every existing analysis
    holds stale findings. Re-running this refreshes them from the telemetry
    already on disk — no VM boot, no re-detonation — which is what makes shipping
    a rule update cheap.

    Staleness is a property of an *analysis*, not of a sample, and samples here
    have up to ten of them. This used to rederive only the most recent one and
    report success, leaving the other nine stale while the response looked
    complete. It now covers all of them and reports the count.

    The halves have different requirements: detections and the ATT&CK mapping
    need stored telemetry, IOC ranking does not. An analysis with no recorded run
    is still rederived, with ``detections_skipped`` carrying the reason — so a
    caller can tell "nothing fired" from "nothing was evaluated" — and its ATT&CK
    rows get their reference labels corrected rather than being dropped. It used
    to return 409 for the whole request, which left indicators permanently
    unscored.
    """
    sample = _get_sample(db, sample_ref)
    analyses = (
        db.query(Analysis)
        .filter(Analysis.sample_id == sample.id)
        .order_by(Analysis.created_at.desc())
        .all()
    )
    if not analyses:
        raise HTTPException(status_code=404, detail="No analysis to re-derive from")

    results = [analyzer.rederive_findings(db, a) for a in analyses]
    audit(db, user, "sample_rederive_findings", "samples", sample.sample_id)
    return {
        "ok": True,
        "analyses": len(results),
        "iocs": sum(r.get("iocs", 0) for r in results),
        "iocs_filtered": sum(r.get("iocs_filtered", 0) for r in results),
        "detections": sum(r.get("detections", 0) for r in results),
        # The reasons detections could not be redone, deduplicated — an operator
        # needs to know how many analyses were only partially refreshed.
        "detections_skipped": sorted(
            {r["detections_skipped"] for r in results if r.get("detections_skipped")}
        ),
        # "replayed" = the observation set was recomputed from stored inputs;
        # "labels-only" = no telemetry, so only reference labels were corrected.
        "attck": sum(r.get("attck", 0) for r in results),
        "attck_modes": sorted({r["attck_mode"] for r in results if r.get("attck_mode")}),
        "attck_repaired": sum(r.get("attck_repaired", 0) for r in results),
        "detail": results,
    }


@router.post("/rederive-all")
def rederive_all_findings(
    limit: int = 500,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(Role.MALWARE_ANALYST, Role.SOC_MANAGER)),
):
    """Re-derive findings across the corpus, newest analyses first.

    The per-sample route is the right tool for one sample; this is the one for
    the situation the invariant actually describes — a scorer, rule-set or
    mapping-table change that makes *every* stored analysis stale at once.
    Without it that operation has no API surface at all, and the corpus drifts
    out of step with the code that produced it until someone writes a one-off
    script.

    Bounded by ``limit`` and ordered newest-first, so a large corpus degrades to
    "the analyses you most likely care about" rather than to a timeout.
    """
    analyses = (
        db.query(Analysis).order_by(Analysis.created_at.desc()).limit(max(1, limit)).all()
    )
    results = [analyzer.rederive_findings(db, a) for a in analyses]
    audit(db, user, "corpus_rederive_findings", "analyses", f"{len(results)} analyses")
    return {
        "ok": True,
        "analyses": len(results),
        "iocs": sum(r.get("iocs", 0) for r in results),
        "iocs_filtered": sum(r.get("iocs_filtered", 0) for r in results),
        "detections": sum(r.get("detections", 0) for r in results),
        "detections_skipped": sorted(
            {r["detections_skipped"] for r in results if r.get("detections_skipped")}
        ),
        "attck": sum(r.get("attck", 0) for r in results),
        "attck_modes": sorted({r["attck_mode"] for r in results if r.get("attck_mode")}),
        "attck_repaired": sum(r.get("attck_repaired", 0) for r in results),
    }


@router.get("/{sample_ref}/detections")
def export_detections(
    sample_ref: str,
    download: bool = False,
    db: Session = Depends(get_db),
    user: User = Depends(
        require_roles(Role.MALWARE_ANALYST, Role.DFIR_ANALYST, Role.SOC_MANAGER)
    ),
):
    """Detection-as-code: deployable Sigma / YARA / Suricata rules for this sample.

    Detections are recomputed from the stored telemetry rather than read from the
    `Detection` rows, because generating a rule needs the evidence *events* and
    the stored rows do not carry them. Recomputing also keeps the export in step
    with the current rule set, exactly as `rederive` does.

    Every generated Sigma rule is round-tripped back through the rule engine: it
    is emitted only if it parses, fires on the behaviour it was derived from, and
    stays quiet on the rest of the run. Rules that fail are reported in
    `meta.sigma_validation` instead of being shipped silently.
    """
    sample = _get_sample(db, sample_ref)
    analysis = (
        db.query(Analysis)
        .filter(Analysis.sample_id == sample.id)
        .order_by(Analysis.created_at.desc())
        .first()
    )
    if analysis is None:
        raise HTTPException(status_code=404, detail="No analysis to export from")

    run = (
        db.query(SandboxRun)
        .filter(SandboxRun.analysis_id == analysis.id)
        .order_by(SandboxRun.id.desc())
        .first()
    )
    events = sandbox_service.stored_events(db, run) if run is not None else []
    if not events:
        raise HTTPException(
            status_code=409,
            detail="No behavioural telemetry recorded for this sample",
        )

    detections = behavior_rules.evaluate(events)
    iocs = [
        {"type": i.type, "value": i.value, "filtered": i.filtered}
        for i in db.query(IOC).filter(IOC.analysis_id == analysis.id).all()
    ]
    attacks = [
        {"technique_id": a.technique_id}
        for a in db.query(AttackObservation)
        .filter(AttackObservation.analysis_id == analysis.id)
        .all()
    ]
    yara_matches = [
        {"rule": m.rule_name}
        for m in db.query(YARAMatch)
        .filter(YARAMatch.analysis_id == analysis.id)
        .all()
    ]

    bundle = detections_service.generate(
        sample_id=sample.sample_id,
        filename=sample.filename,
        iocs=iocs,
        detections=detections,
        attacks=attacks,
        yara_matches=yara_matches,
        events=events,
    )
    audit(db, user, "sample_export_detections", "samples", sample.sample_id)
    if download:
        return detections_service.to_bundle_text(bundle)
    return bundle


@router.post("/{sample_ref}/attach", response_model=CaseOut)
def attach_to_case(
    sample_ref: str,
    body: AttachSampleIn,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(Role.DFIR_ANALYST, Role.MALWARE_ANALYST, Role.SOC_MANAGER)),
):
    sample = _get_sample(db, sample_ref)
    case = db.query(Case).filter(Case.case_number == body.sample_id).first()
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found")
    if case not in sample.cases:
        sample.cases.append(case)
        db.commit()
        audit(db, user, "sample_attach_case", "samples", sample.sample_id,
              {"case": case.case_number})
    return case