"""Threat intelligence routes.

MalwareBazaar, URLhaus, and ThreatFox are live (provider-normalized schema).
VirusTotal is exposed as an explicit "not configured" endpoint so the API
surface is stable and the v0.2 connector drops into the same IntelRecord schema.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import Analysis, IntelRecord, IntelSample, Role, Sample, User, UserAPIKey
from ..schemas import IntelSampleOut, SampleOut
from ..security import decrypt_api_key, get_current_user, require_roles
from ..services import analyzer, hashing, malwarebazaar, s3_storage as storage
from ..services import virustotal as vt_svc
from ..services.audit import audit
from ..services.idgen import next_id
from ..services import urlhaus, threatfox as threatfox_svc

router = APIRouter(tags=["intelligence"])


# --- User API key resolution --------------------------------------------------
def _resolve_key(db: Session, user: User, provider: str) -> str | None:
    """Get user's API key for a provider, or None."""
    record = db.query(UserAPIKey).filter(
        UserAPIKey.user_id == user.id,
        UserAPIKey.provider == provider,
    ).first()
    if record:
        try:
            return decrypt_api_key(record.api_key_encrypted)
        except Exception:
            return None
    return None


def _require_key(db: Session, user: User, provider: str) -> str:
    """Get user's API key or raise 400."""
    key = _resolve_key(db, user, provider)
    if not key:
        raise HTTPException(
            status_code=400,
            detail=f"API key required for {provider}. Add your key in Settings.",
        )
    return key


def _download_sample(sha256: str, api_key: str) -> bytes | None:
    """Fetch a sample from MalwareBazaar, mapping upstream failures to HTTP.

    Without this a rejected key (abuse.ch answers 403) would surface as a bare
    500 instead of telling the analyst their key is wrong.
    """
    try:
        return malwarebazaar.download_sample(sha256, api_key=api_key)
    except malwarebazaar.MalwareBazaarError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc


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


@router.get("/intelligence/{object_id}")
def intelligence_lookup(
    object_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    records = (
        db.query(IntelRecord)
        .filter(IntelRecord.object_id == object_id)
        .order_by(IntelRecord.retrieved_at.desc())
        .all()
    )
    return [_intel_dict(r) for r in records]


# NOTE: `/malwarebazaar/recent*` must be registered BEFORE `/malwarebazaar/{sha256}`
# so the static path isn't shadowed by the hash-param route (Starlette matches in
# registration order).
@router.get("/malwarebazaar/recent")
def malwarebazaar_recent(
    limit: int = 50,
    page: int = 1,
    page_size: int | None = None,
    refresh: bool = False,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Browse recent malware samples from the MalwareBazaar feed (paginated)."""
    key = _resolve_key(db, user, "malwarebazaar")
    return malwarebazaar.recent(db, limit=limit, force=refresh, page=page, page_size=page_size, api_key=key)


@router.post("/malwarebazaar/recent/refresh")
def malwarebazaar_recent_refresh(
    limit: int = 50,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(Role.THREAT_INTEL_ANALYST, Role.SOC_MANAGER)),
):
    key = _require_key(db, user, "malwarebazaar")
    result = malwarebazaar.recent(db, limit=limit, force=True, api_key=key)
    audit(db, user, "intel_feed_refresh", "intelligence", "malwarebazaar",
          {"count": result.get("count")})
    return result


@router.post("/malwarebazaar/{sha256}")
def malwarebazaar_refresh(
    sha256: str,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(Role.THREAT_INTEL_ANALYST, Role.SOC_MANAGER)),
):
    if len(sha256) != 64:
        raise HTTPException(status_code=422, detail="Expected a SHA256 hash")
    key = _require_key(db, user, "malwarebazaar")
    record = malwarebazaar.lookup(db, sha256, force=True, api_key=key)
    audit(db, user, "intel_refresh", "intelligence", sha256,
          {"provider": "malwarebazaar", "verdict": record.get("verdict")})
    return record


@router.get("/malwarebazaar/{sha256}")
def malwarebazaar_lookup(
    sha256: str,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    if len(sha256) != 64:
        raise HTTPException(status_code=422, detail="Expected a SHA256 hash")
    key = _resolve_key(db, user, "malwarebazaar")
    return malwarebazaar.lookup(db, sha256, api_key=key)


@router.post("/malwarebazaar/{sha256}/import", response_model=SampleOut)
def malwarebazaar_import(
    sha256: str,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(Role.MALWARE_ANALYST, Role.SOC_MANAGER)),
):
    """Download a MalwareBazaar sample and push it through the analysis pipeline."""
    if len(sha256) != 64:
        raise HTTPException(status_code=422, detail="Expected a SHA256 hash")
    key = _require_key(db, user, "malwarebazaar")
    data = _download_sample(sha256, key)
    if not data:
        raise HTTPException(status_code=502, detail="Download failed or hash not on MalwareBazaar.")
    hashes = hashing.compute(data)
    existing = db.query(Sample).filter_by(sha256=hashes["sha256"]).first()
    if existing:
        return existing
    intel = db.query(IntelSample).filter_by(sha256=sha256).first()
    filename = intel.filename if intel and intel.filename else (f"{hashes['sha256'][:12]}.bin")
    rel = storage.save_sample(data, hashes["sha256"])
    sample = Sample(
        sample_id=next_id(db, "SAMPLE", "SMP"),
        filename=filename,
        **hashes,
        mime_type=hashing.guess_mime(filename, data),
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
    if intel is not None:
        intel.imported = True
        intel.sample_id = sample.id
    db.commit()
    audit(db, user, "intel_sample_import", "samples", sample.sample_id,
          {"sha256": sha256, "signature": intel.signature if intel else ""})
    analyzer.schedule(analysis.id)
    return sample


# --- Batch import -----------------------------------------------------------
class BatchImportRequest(BaseModel):
    sha256_hashes: list[str] = Field(min_length=1, max_length=20)
    auto_analyze: bool = True


class BatchImportResult(BaseModel):
    sha256: str
    status: str  # "imported" | "already_exists" | "failed"
    sample_id: str | None = None
    error: str | None = None


@router.post("/malwarebazaar/batch/import")
def malwarebazaar_batch_import(
    body: BatchImportRequest,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(Role.MALWARE_ANALYST, Role.SOC_MANAGER)),
):
    """Import multiple MalwareBazaar samples in one request (max 20)."""
    key = _require_key(db, user, "malwarebazaar")
    results: list[dict] = []
    imported = 0
    for sha256 in body.sha256_hashes:
        sha256 = sha256.strip().lower()
        if len(sha256) != 64:
            results.append({"sha256": sha256, "status": "failed", "error": "Invalid SHA256 length"})
            continue
        existing = db.query(Sample).filter_by(sha256=sha256).first()
        if existing:
            results.append({
                "sha256": sha256,
                "status": "already_exists",
                "sample_id": existing.sample_id,
            })
            continue
        try:
            data = _download_sample(sha256, key)
            if not data:
                results.append({"sha256": sha256, "status": "failed", "error": "Download failed"})
                continue
            hashes = hashing.compute(data)
            intel = db.query(IntelSample).filter_by(sha256=sha256).first()
            filename = intel.filename if intel and intel.filename else (f"{sha256[:12]}.bin")
            rel = storage.save_sample(data, sha256)
            sample = Sample(
                sample_id=next_id(db, "SAMPLE", "SMP"),
                filename=filename,
                **hashes,
                mime_type=hashing.guess_mime(filename, data),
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
            if intel is not None:
                intel.imported = True
                intel.sample_id = sample.id
            db.commit()
        except malwarebazaar.MalwareBazaarError as exc:
            db.rollback()
            results.append({"sha256": sha256, "status": "failed", "error": str(exc)[:200]})
            continue
        except Exception as exc:
            db.rollback()
            results.append({"sha256": sha256, "status": "failed", "error": str(exc)[:200]})
            continue

        # Past this point the sample is committed, so nothing here may report it
        # as failed — scheduling is best-effort by design.
        imported += 1
        if body.auto_analyze:
            analyzer.schedule(analysis.id)
        results.append({"sha256": sha256, "status": "imported", "sample_id": sample.sample_id})

    audit(db, user, "batch_import", "samples", "malwarebazaar", {"count": imported})
    return {
        "total": len(body.sha256_hashes),
        "imported": imported,
        "results": results,
    }


@router.get("/virustotal/{sha256}")
def virustotal_lookup(
    sha256: str,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Look up a file hash on VirusTotal and return normalized intel record."""
    if len(sha256) != 64:
        raise HTTPException(status_code=422, detail="Expected a SHA256 hash")
    key = _resolve_key(db, user, "virustotal")
    if not key:
        return {
            "provider": "virustotal",
            "status": "not_configured",
            "message": "VirusTotal API key not configured. Add your key in Settings.",
            "object_id": sha256,
        }
    return vt_svc.lookup(db, sha256, api_key=key)


# --- URLhaus ------------------------------------------------------------------
@router.get("/urlhaus/recent")
def urlhaus_recent(
    page: int = 1,
    page_size: int = 100,
    limit: int | None = None,  # backward-compatible alias for page_size
    status: str = "all",       # all | online | offline
    refresh: bool = False,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Page through recent malicious URLs from the URLhaus feed (abuse.ch).

    One cached CSV pull backs every page — flip pages without re-downloading.
    """
    key = _resolve_key(db, user, "abusech")
    return urlhaus.recent_paged(
        page=page,
        page_size=page_size if page_size else (limit or 100),
        status_filter=status,
        force=refresh,
        api_key=key,
    )


@router.get("/urlhaus/lookup")
def urlhaus_lookup(
    url: str,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Look up a specific URL on URLhaus."""
    return urlhaus.lookup_url(url, api_key=_resolve_key(db, user, "abusech"))


# --- ThreatFox ----------------------------------------------------------------
@router.get("/threatfox/recent")
def threatfox_recent(
    days: int = 1,
    page: int = 1,
    page_size: int = 100,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Page through recent IOCs from ThreatFox (last N days, API caps at 1000)."""
    key = _resolve_key(db, user, "abusech")
    iocs = threatfox_svc.threatfox.get_iocs(days=days, limit=None, api_key=key)
    total = len(iocs)
    page_size_eff = min(max(10, page_size), 500)
    total_pages = max(1, (total + page_size_eff - 1) // page_size_eff)
    page = max(1, min(page, total_pages))
    return {
        "source": "threatfox",
        "days": days,
        "iocs": iocs[(page - 1) * page_size_eff : page * page_size_eff],
        "count": len(iocs[(page - 1) * page_size_eff : page * page_size_eff]),
        "page": page,
        "page_size": page_size_eff,
        "total": total,
        "total_pages": total_pages,
    }


@router.post("/threatfox/ingest")
def threatfox_ingest(
    days: int = 1,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(Role.THREAT_INTEL_ANALYST, Role.SOC_MANAGER)),
):
    """Ingest ThreatFox IOCs into the platform IOC database."""
    key = _require_key(db, user, "abusech")
    stats = threatfox_svc.threatfox.ingest_iocs(db, days=days, api_key=key)
    audit(db, user, "intel_ioc_ingest", "intelligence", "threatfox", stats)
    return stats


@router.get("/threatfox/search")
def threatfox_search(
    ioc: str,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Search ThreatFox for a specific IOC value."""
    key = _resolve_key(db, user, "abusech")
    results = threatfox_svc.threatfox.search_ioc(ioc, api_key=key)
    return {
        "source": "threatfox",
        "query": ioc,
        "count": len(results),
        "results": results,
    }


@router.get("/threatfox/malware")
def threatfox_malware(
    family: str,
    limit: int = 50,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Search ThreatFox IOCs by malware family."""
    key = _resolve_key(db, user, "abusech")
    results = threatfox_svc.threatfox.search_malware(family, limit=limit, api_key=key)
    return {
        "source": "threatfox",
        "malware_family": family,
        "count": len(results),
        "iocs": results,
    }


# --- IOC Feedback (false-positive / true-positive) -------------------------
class IOCFeedbackRequest(BaseModel):
    ioc_id: int
    verdict: str = Field(pattern=r"^(false_positive|true_positive|uncertain)$")
    confidence: float = Field(ge=0.0, le=1.0, default=1.0)
    notes: str = Field(default="", max_length=1024)


@router.post("/ioc/feedback")
def ioc_feedback(
    body: IOCFeedbackRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Submit analyst feedback on an IOC (false positive, true positive, or uncertain).

    Feedback is stored and used to improve IOC scoring accuracy over time.
    """
    from ..models import IOC, IOCFeedback

    ioc = db.query(IOC).filter(IOC.id == body.ioc_id).first()
    if not ioc:
        raise HTTPException(status_code=404, detail="IOC not found")

    # Check for existing feedback from this user on this IOC
    existing = (
        db.query(IOCFeedback)
        .filter(IOCFeedback.ioc_id == body.ioc_id, IOCFeedback.username == user.username)
        .first()
    )
    if existing:
        existing.verdict = body.verdict
        existing.confidence = body.confidence
        existing.notes = body.notes
    else:
        feedback = IOCFeedback(
            ioc_id=body.ioc_id,
            username=user.username,
            verdict=body.verdict,
            confidence=body.confidence,
            notes=body.notes,
        )
        db.add(feedback)

    # Update IOC filtered status based on feedback
    if body.verdict == "false_positive":
        ioc.filtered = True
        if "analyst_fp" not in (ioc.reasons or []):
            ioc.reasons = list(ioc.reasons or []) + ["analyst_fp"]
    elif body.verdict == "true_positive":
        ioc.filtered = False
        reasons = list(ioc.reasons or [])
        if "analyst_fp" in reasons:
            reasons.remove("analyst_fp")
        ioc.reasons = reasons

    db.commit()
    audit(db, user, "ioc_feedback", "intelligence", f"ioc:{body.ioc_id}",
          {"verdict": body.verdict, "ioc_type": ioc.type, "ioc_value": ioc.value[:100]})
    return {"status": "ok", "ioc_id": body.ioc_id, "verdict": body.verdict}


@router.get("/ioc/{ioc_id}/feedback")
def get_ioc_feedback(
    ioc_id: int,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    """Get all feedback for a specific IOC."""
    from ..models import IOC, IOCFeedback

    ioc = db.query(IOC).filter(IOC.id == ioc_id).first()
    if not ioc:
        raise HTTPException(status_code=404, detail="IOC not found")

    feedbacks = db.query(IOCFeedback).filter(IOCFeedback.ioc_id == ioc_id).all()
    return {
        "ioc_id": ioc_id,
        "ioc_type": ioc.type,
        "ioc_value": ioc.value,
        "feedback_count": len(feedbacks),
        "feedback": [
            {
                "id": f.id,
                "username": f.username,
                "verdict": f.verdict,
                "confidence": f.confidence,
                "notes": f.notes,
                "created_at": f.created_at.isoformat() if f.created_at else None,
            }
            for f in feedbacks
        ],
    }