"""Retro-hunting — apply the *current* rule set to the *historical* corpus.

Re-deriving (`analyzer.rederive_findings`) and retro-hunting are adjacent but not
the same operation, and conflating them is the mistake this module exists to
avoid:

* **Re-derive** refreshes one analysis from telemetry it already recorded. It
  replays behaviour rules and re-scores indicators, and it never touches sample
  bytes — so a YARA rule added *after* a sample was analysed has no path to that
  sample at all. That is the gap.
* **Retro-hunt** walks the whole corpus and answers "does the current rule set
  find anything new in what we already hold?". Its product is a **delta** — the
  novel hit — reported as a persistent finding, not a refresh of existing rows.

The novelty bar is deliberate. A hunt that re-reported every stored match would
bury the one new rule under the corpus's entire history, so each kind only emits
a finding when the current rule set sees something the stored records did not:

* **yara** — re-scan every stored sample's bytes with the enabled rules. A match
  whose rule has no stored `YARAMatch` for that sample is novel; it is persisted
  onto the sample's latest analysis (where the UI and the exports read matches
  from) and reported. This is the headline gap-bridge.
* **sigma** — replay each run's stored telemetry through the current behaviour
  rules and report detections that would fire now but are not stored. It does
  **not** rewrite `Detection` rows: `rederive` owns that, and two operations
  silently disagreeing about the detection set is worse than either. The finding
  is the alert; re-derive is the fix.
* **intel** — re-check each stored sample hash against refreshed intelligence and
  report verdict changes. Bounded to provider-normalized hash intel; it is
  skipped with a reason when no provider key is configured, so "found nothing" is
  never confused with "could not ask".

The whole module is offline-safe: with no YARA engine it reports the yara kind as
unavailable rather than empty, and the intel kind degrades to a skipped reason
instead of reaching the network on a host with no key.
"""
from __future__ import annotations

import logging

from sqlalchemy.orm import Session

from .. import models
from ..config import settings
from ..models import (
    Analysis,
    Detection,
    HuntFinding,
    IntelRecord,
    RetroHunt,
    Sample,
    SandboxRun,
    YARAMatch,
)
from . import (
    behavior_rules,
    malwarebazaar,
    sandbox as sandbox_service,
    storage,
    yara_engine,
    yara_library,
)
from .idgen import next_id

logger = logging.getLogger("smahg.retro_hunt")

#: Detector names a hunt can run. Ordered worst-first is meaningless here; the
#: order is the execution order, and the cheapest unambiguous work runs first.
KINDS = ("yara", "sigma", "intel")

#: Monotonic ordering of intel verdicts so a refresh can be judged as an upgrade
#: rather than a mere change. A malicious->unknown transition is almost always
#: the provider failing to answer, not the hash being exonerated, and a hunt
#: that alerted on it would cry wolf on every provider hiccup.
_VERDICT_RANK = {
    "unknown": 0,
    "unavailable": 0,
    "clean": 1,
    "benign": 1,
    "suspicious": 2,
    "known": 2,
    "malicious": 3,
}


def _hunt_yara(db: Session, *, limit: int | None) -> tuple[list[dict], dict]:
    """Re-scan stored samples with the current YARA rules; return novel matches.

    A match is novel when the sample has no stored `YARAMatch` under that rule —
    across *all* of the sample's analyses, not just the one the match will be
    attached to, because a rule that already fired on an older analysis of the
    same bytes is not news.
    """
    stats = {
        "rules": 0,
        "samples": 0,
        "skipped": 0,
        "scan_errors": 0,
        "unavailable": None,
    }
    if not yara_engine.engine_available():
        # Explicit, not an empty result: a hunt that could not run YARA must not
        # read as "YARA found nothing".
        stats["unavailable"] = "yara engine unavailable"
        return [], stats

    rules = yara_library.enabled_rules(db)
    stats["rules"] = len(rules)
    if not rules:
        return [], stats

    # Same loader as the analyzer and the warm-up: `compile_all` caches on a
    # fingerprint of the set, so a hunt that loaded its own set would miss the
    # cache the analyzer just populated — and `stats["rules"]` would stop
    # describing the rules the analyzer actually ran.
    compiled, errors = yara_engine.compile_all(yara_library.rule_payloads(rules))
    stats["scan_errors"] = len(errors)
    if not compiled:
        return [], stats

    rule_by_name = {r.name: r for r in rules}

    query = db.query(Sample).order_by(Sample.created_at.desc())
    samples = query.limit(limit).all() if limit is not None else query.all()

    findings: list[dict] = []
    for sample in samples:
        path = storage.path_of(sample.storage_path) if sample.storage_path else None
        if path is None or not path.exists():
            stats["skipped"] += 1
            continue
        stats["samples"] += 1
        latest = (
            db.query(Analysis)
            .filter(Analysis.sample_id == sample.id)
            .order_by(Analysis.created_at.desc())
            .first()
        )
        if latest is None:
            # Nowhere to attach a match and nothing it would surface against.
            stats["skipped"] += 1
            continue
        known = {
            name
            for (name,) in db.query(YARAMatch.rule_name)
            .join(Analysis, YARAMatch.analysis_id == Analysis.id)
            .filter(Analysis.sample_id == sample.id)
            .all()
        }
        try:
            raw = yara_engine.scan_file(path, compiled)
        except Exception as exc:  # pragma: no cover - defensive
            stats["scan_errors"] += 1
            logger.warning("retro-hunt scan failed for %s: %s", sample.sha256, exc)
            continue
        for match in raw:
            name = match["rule_name"]
            if name in known:
                continue
            rule = rule_by_name.get(match.get("source_rule") or name)
            db.add(
                YARAMatch(
                    analysis_id=latest.id,
                    rule_id=rule.id if rule else None,
                    rule_name=name,
                    family=rule.family if rule else "",
                    severity=(rule.severity if rule else "MEDIUM") or "MEDIUM",
                    tags=(rule.tags if rule else []) or [],
                    description=(rule.description if rule else "") or "",
                    matched_strings=match["matched_strings"][:10],
                )
            )
            known.add(name)
            findings.append(
                {
                    "kind": "yara",
                    "sample_id": sample.id,
                    "analysis_id": latest.id,
                    "rule_name": name,
                    "severity": (rule.severity if rule else "MEDIUM") or "MEDIUM",
                    "technique_id": "",
                    "detail": {
                        "sample_id": sample.sample_id,
                        "sha256": sample.sha256,
                        "filename": sample.filename,
                        "family": rule.family if rule else "",
                        "match_count": match.get("match_count", 0),
                        "matched_strings": match["matched_strings"][:3],
                    },
                }
            )
    return findings, stats


def _hunt_sigma(db: Session, *, limit: int | None) -> tuple[list[dict], dict]:
    """Replay stored telemetry through the current rules; report new detections.

    Read-only with respect to `Detection`: `rederive_findings` replaces the
    detection set for an analysis, and a hunt that also rewrote it would make the
    two operations race to different answers. The finding names the analysis so
    the operator can re-derive it.
    """
    stats = {"analyses": 0, "events": 0, "unavailable": None}
    query = db.query(SandboxRun).order_by(SandboxRun.id.desc())
    if limit is not None:
        query = query.limit(limit)
    runs = query.all()
    if not runs:
        return [], stats

    findings: list[dict] = []
    for run in runs:
        if run.analysis_id is None:
            continue
        analysis = db.get(Analysis, run.analysis_id)
        if analysis is None:
            continue
        events = sandbox_service.stored_events(db, run)
        if not events:
            continue
        stats["analyses"] += 1
        stats["events"] += len(events)
        detections = behavior_rules.evaluate(events)
        stored = {
            d.detection_id
            for d in db.query(Detection)
            .filter(Detection.analysis_id == analysis.id)
            .all()
        }
        for det in detections:
            if det["detection_id"] in stored:
                continue
            findings.append(
                {
                    "kind": "sigma",
                    "sample_id": analysis.sample_id,
                    "analysis_id": analysis.id,
                    "rule_name": det.get("name") or det["detection_id"],
                    "severity": det.get("severity") or "MEDIUM",
                    "technique_id": det.get("technique_id") or "",
                    "detail": {
                        "detection_id": det["detection_id"],
                        "name": det.get("name", ""),
                        "technique_id": det.get("technique_id", ""),
                        "tactic": det.get("tactic", ""),
                        "confidence": det.get("confidence"),
                        "count": det.get("count"),
                        "analysis_id": analysis.analysis_id,
                    },
                }
            )
    return findings, stats


def _hunt_intel(db: Session, *, limit: int | None) -> tuple[list[dict], dict]:
    """Re-check stored sample hashes against refreshed intelligence.

    Skipped with a reason when no provider key is configured, so the absence of
    findings is attributable to the provider rather than to a quiet corpus.
    """
    stats = {"providers": 0, "checked": 0, "unavailable": None}
    if not malwarebazaar.api_key_configured():
        stats["unavailable"] = "no MalwareBazaar API key configured"
        return [], stats
    stats["providers"] = 1

    query = db.query(Sample).order_by(Sample.created_at.desc())
    samples = query.limit(limit).all() if limit is not None else query.all()

    findings: list[dict] = []
    for sample in samples:
        stored = (
            db.query(IntelRecord)
            .filter(
                IntelRecord.provider == "malwarebazaar",
                IntelRecord.object_id == sample.sha256,
            )
            .order_by(IntelRecord.retrieved_at.desc())
            .first()
        )
        old_verdict = (stored.verdict if stored else None) or "unknown"
        try:
            fresh = malwarebazaar.lookup(db, sample.sha256, force=True)
        except Exception as exc:  # pragma: no cover - lookup is already graceful
            logger.warning("retro-hunt intel refresh failed for %s: %s", sample.sha256, exc)
            continue
        # `lookup` degrades to an `unknown` record on a network/API failure. That
        # "unknown" is the provider being unreachable, not the hash becoming
        # clean — treating it as a change would downgrade every malicious sample
        # to unknown the moment the provider had a bad day. The `data.error` key
        # is the tell; a corroborated provider response carries no such marker.
        if (fresh.get("data") or {}).get("error"):
            stats["unreachable"] = stats.get("unreachable", 0) + 1
            continue
        stats["checked"] += 1
        new_verdict = (fresh.get("verdict") or "unknown").lower()
        if new_verdict == old_verdict.lower():
            continue
        # Only an *upgrade* is a hunt finding. A drop to "unknown" with no error
        # marker still is not actionable, and re-alerting on it every sweep is
        # the noise a hunt exists to avoid.
        if _VERDICT_RANK.get(new_verdict, 0) <= _VERDICT_RANK.get(old_verdict.lower(), 0):
            continue
        findings.append(
            {
                "kind": "intel",
                "sample_id": sample.id,
                "analysis_id": None,
                "rule_name": fresh.get("relationships", {}).get("signature", "")
                or f"verdict:{old_verdict}->{new_verdict}",
                "severity": "HIGH" if new_verdict == "malicious" else "MEDIUM",
                "technique_id": "",
                "detail": {
                    "sample_id": sample.sample_id,
                    "sha256": sample.sha256,
                    "old_verdict": old_verdict,
                    "new_verdict": new_verdict,
                    "old_score": stored.score if stored else None,
                    "new_score": fresh.get("score"),
                    "signature": fresh.get("relationships", {}).get("signature", ""),
                },
            }
        )
    return findings, stats


_DETECTORS = {"yara": _hunt_yara, "sigma": _hunt_sigma, "intel": _hunt_intel}


def _persist(db: Session, hunt: RetroHunt, findings: list[dict]) -> None:
    for f in findings:
        db.add(
            HuntFinding(
                hunt_id=hunt.id,
                kind=f["kind"],
                sample_id=f.get("sample_id"),
                analysis_id=f.get("analysis_id"),
                rule_name=f.get("rule_name", "") or "",
                severity=f.get("severity", "MEDIUM") or "MEDIUM",
                technique_id=f.get("technique_id", "") or "",
                detail=f.get("detail") or {},
            )
        )


def _by_kind(findings: list[dict]) -> dict:
    out: dict[str, int] = {}
    for f in findings:
        out[f["kind"]] = out.get(f["kind"], 0) + 1
    return out


def _by_severity(findings: list[dict]) -> dict:
    out: dict[str, int] = {}
    for f in findings:
        sev = (f.get("severity") or "MEDIUM").upper()
        out[sev] = out.get(sev, 0) + 1
    return out


def _emit_alerts(db: Session, hunt: RetroHunt, findings: list[dict]) -> None:
    """Fan a completed hunt out to webhook subscribers, if any exist.

    The first real producer of the webhook events that were defined but never
    called. Silent when no organization has a subscribed endpoint.
    """
    try:
        from ..models_saas import Organization
        from .webhooks import webhook_service

        org_ids = [row[0] for row in db.query(Organization.id).all()]
        if not org_ids:
            return
        by_kind = _by_kind(findings)
        for org_id in org_ids:
            webhook_service.emit(
                db,
                org_id,
                "retro_hunt.completed",
                {
                    "hunt_id": hunt.hunt_id,
                    "findings": len(findings),
                    "by_kind": by_kind,
                    "samples_scanned": hunt.samples_scanned,
                },
            )
            yara_findings = [f for f in findings if f["kind"] == "yara"]
            if yara_findings:
                webhook_service.emit(
                    db,
                    org_id,
                    "alert.yara_match",
                    {
                        "hunt_id": hunt.hunt_id,
                        "count": len(yara_findings),
                        "findings": [
                            {
                                "rule_name": f["rule_name"],
                                "severity": f["severity"],
                                "sample": f["detail"].get("sample_id"),
                                "sha256": f["detail"].get("sha256"),
                            }
                            for f in yara_findings[:20]
                        ],
                    },
                )
    except Exception:  # pragma: no cover - alerting must never fail a hunt
        logger.warning("retro-hunt webhook emission failed", exc_info=True)


def run(
    db: Session,
    *,
    kinds: list[str] | None = None,
    limit: int | None = None,
    triggered_by: str = "manual",
) -> dict:
    """Run a corpus-wide hunt and persist its novel findings.

    ``kinds`` defaults to every detector. An unknown detector is rejected by the
    caller (the route validates it); here it is simply ignored so a direct
    service call cannot crash on a typo.
    """
    selected = [k for k in (kinds or list(KINDS)) if k in _DETECTORS]

    hunt = RetroHunt(
        hunt_id=next_id(db, "HUNT", "HUNT"),
        status="RUNNING",
        kinds=selected,
        triggered_by=triggered_by,
    )
    db.add(hunt)
    db.commit()
    db.refresh(hunt)

    findings: list[dict] = []
    summary: dict = {}
    samples_scanned = 0
    rules_scanned = 0
    try:
        for kind in selected:
            kind_findings, stats = _DETECTORS[kind](db, limit=limit)
            findings.extend(kind_findings)
            summary[kind] = stats
            if kind == "yara":
                samples_scanned = stats.get("samples", 0)
                rules_scanned = stats.get("rules", 0)
        _persist(db, hunt, findings)
        hunt.samples_scanned = samples_scanned
        hunt.rules_scanned = rules_scanned
        hunt.findings_total = len(findings)
        hunt.summary = {
            "by_kind": _by_kind(findings),
            "by_severity": _by_severity(findings),
            "detectors": summary,
        }
        hunt.status = "COMPLETED"
        hunt.completed_at = models.utcnow()
        db.commit()
        _emit_alerts(db, hunt, findings)
    except Exception as exc:  # noqa: BLE001 - a hunt must record its own failure
        db.rollback()
        hunt.status = "FAILED"
        hunt.error = f"{type(exc).__name__}: {exc}"
        hunt.completed_at = models.utcnow()
        db.commit()
        logger.exception("retro-hunt %s failed", hunt.hunt_id)
        return {"ok": False, "hunt_id": hunt.hunt_id, "status": "FAILED", "error": hunt.error}

    logger.info(
        "retro-hunt %s: %d novel findings across %d sample(s), %d rule(s)",
        hunt.hunt_id, len(findings), samples_scanned, rules_scanned,
    )
    return {
        "ok": True,
        "hunt_id": hunt.hunt_id,
        "status": hunt.status,
        "kinds": selected,
        "samples_scanned": samples_scanned,
        "rules_scanned": rules_scanned,
        "findings": len(findings),
        "by_kind": _by_kind(findings),
        "by_severity": _by_severity(findings),
        "detectors": summary,
    }


def run_in_background(*, kinds: list[str] | None = None, triggered_by: str = "scheduler") -> None:
    """Run a hunt on a daemon thread with its own session.

    Used by the scheduler and the post-rule-sync trigger so an automatic hunt
    never blocks a request or startup. The existing news scheduler is the
    template; a hunt is bounded the same way (`limit`) so a large corpus degrades
    to "the samples we most recently saw" instead of to a hung thread.
    """
    import threading

    def _worker() -> None:
        from ..database import SessionLocal

        db = SessionLocal()
        try:
            run(db, kinds=kinds, triggered_by=triggered_by)
        except Exception:  # pragma: no cover - defensive
            logger.exception("background retro-hunt failed")
        finally:
            db.close()

    threading.Thread(target=_worker, daemon=True).start()