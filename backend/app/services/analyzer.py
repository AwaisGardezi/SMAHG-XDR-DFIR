"""Analysis orchestrator — the sample analysis state machine.

SUBMITTED → HASHING → INTELLIGENCE_LOOKUP → STATIC_ANALYSIS → YARA_ANALYSIS →
SANDBOX_QUEUED → SANDBOX_RUNNING → BEHAVIOR_PROCESSING → ML_DETECTION →
IOC_EXTRACTION → CORRELATION → ATT&CK_MAPPING → RISK_SCORING →
REPORT_GENERATION → COMPLETED

Each stage writes an AnalysisStage row (RUNNING/COMPLETED/SKIPPED/FAILED) so
the UI renders real progress instead of "scanning". Sandbox stages are marked
SKIPPED in v0.1 (no sandbox configured); external intelligence failures
degrade to `unknown` records instead of failing the pipeline.

v0.1 runs the pipeline in a background thread per analysis. The production
upgrade path is Celery + Redis (queue → worker → sandbox → results → DB).

Live sandbox event streaming is supported via WebSocket at /api/v1/sandbox/runs/{run_id}/stream.
"""
from __future__ import annotations

import asyncio
import hashlib
import logging
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy.orm import Session

from ..config import settings
from ..database import SessionLocal
from ..models import (
    Analysis,
    AnalysisStage,
    AttackObservation,
    Detection,
    IOC,
    IntelRecord,
    Sample,
    SandboxRun,
    StaticResult,
    TimelineEvent,
    YARAMatch,
)
from . import (
    attack_index,
    attck,
    behavior_rules,
    capa_analysis,
    dna as dna_service,
    floss_analysis,
    ioc_extraction,
    ioc_scoring,
    malwarebazaar,
    memory_analysis,
    pcap_analysis,
    pe_analysis,
    risk as risk_service,
    sandbox as sandbox_service,
    strings as strings_service,
    yara_engine,
)
from .ml import sentinel as ml_sentinel
from . import s3_storage as storage
from .sandbox import telemetry as behavior_telemetry

logger = logging.getLogger("smahg.analyzer")

try:
    from ..middleware.metrics import ANALYSIS_COUNT, YARA_MATCHES
    _PROM_AVAILABLE = True
except ImportError:
    _PROM_AVAILABLE = False

STAGES = [
    "SUBMITTED",
    "HASHING",
    "INTELLIGENCE_LOOKUP",
    "STATIC_ANALYSIS",
    "YARA_ANALYSIS",
    "SANDBOX_QUEUED",
    "SANDBOX_RUNNING",
    "BEHAVIOR_PROCESSING",
    "ML_DETECTION",
    "IOC_EXTRACTION",
    "CORRELATION",
    "ATT&CK_MAPPING",
    "RISK_SCORING",
    "REPORT_GENERATION",
    "COMPLETED",
]
SANDBOX_STAGES = {"SANDBOX_QUEUED", "SANDBOX_RUNNING", "BEHAVIOR_PROCESSING"}


# --- Analysis Event Bus (lightweight pub/sub for notifications) --------------
import threading
import queue

_analysis_events: dict[str, list[queue.Queue]] = {}  # analysis_id -> list of subscriber queues
_event_lock = threading.Lock()


def subscribe_analysis(analysis_id: str) -> queue.Queue:
    """Subscribe to analysis status events. Returns a Queue that receives dicts."""
    q: queue.Queue = queue.Queue(maxsize=50)
    with _event_lock:
        _analysis_events.setdefault(analysis_id, []).append(q)
    return q


def unsubscribe_analysis(analysis_id: str, q: queue.Queue) -> None:
    """Unsubscribe from analysis events."""
    with _event_lock:
        subs = _analysis_events.get(analysis_id, [])
        if q in subs:
            subs.remove(q)
        if not subs:
            _analysis_events.pop(analysis_id, None)


def _emit_analysis_event(analysis_id: str, event: dict) -> None:
    """Broadcast an event to all subscribers of an analysis."""
    with _event_lock:
        subscribers = list(_analysis_events.get(analysis_id, []))
    for q in subscribers:
        try:
            q.put_nowait(event)
        except queue.Full:
            pass  # Drop if subscriber is too slow


class StageFailure(RuntimeError):
    """A stage failure that must fail the analysis, attributed to a named stage.

    `_run_stage_sandbox` is invoked while the loop is on SANDBOX_QUEUED, but a
    detonation that fails belongs to SANDBOX_RUNNING. Carrying the stage lets the
    loop's handler blame the step that actually broke instead of rewriting the
    queued stage — `_stage` upserts one row per name, so the wrong name would
    flip a COMPLETED stage to FAILED.
    """

    def __init__(self, stage: str, message: str) -> None:
        super().__init__(message)
        self.stage = stage

_running: set[int] = set()
_tasks: set = set()  # strong refs so background tasks are not garbage-collected

# The loop the app runs on, captured in the lifespan. Sync (`def`) endpoints are
# executed by FastAPI in a worker thread, where `asyncio.get_running_loop()`
# raises RuntimeError — so scheduling from them must hop back to this loop via
# `run_coroutine_threadsafe` (same pattern as `routers/sandbox.py`).
_main_loop: asyncio.AbstractEventLoop | None = None


def set_main_loop(loop: asyncio.AbstractEventLoop | None) -> None:
    global _main_loop
    _main_loop = loop


def schedule(analysis_id: int) -> None:
    """Create and track the background task for an analysis.

    The execution backend is chosen by `settings.analysis_execution_mode`:
    `celery` always enqueues, `inprocess` always runs here, and `auto` (the
    default) enqueues only when a *live Celery worker* answers the broker.

    Gating on a live worker rather than on broker reachability is the whole
    point: Redis is commonly running for caching while no Celery worker is, and
    an analysis enqueued into that gap never runs — it reads SUBMITTED forever
    while every individual step reports success.
    """
    from .celery_app import dispatch_task, worker_available

    mode = (settings.analysis_execution_mode or "auto").strip().lower()
    want_celery = mode == "celery" or (mode == "auto" and worker_available())
    if want_celery:
        try:
            result = dispatch_task("backend.app.services.analyzer.run", analysis_id)
            if result is not None:
                logger.info("Analysis %s dispatched via Celery", analysis_id)
                return
        except Exception:
            logger.warning(
                "Celery dispatch failed for analysis %s — running in-process",
                analysis_id,
                exc_info=True,
            )
    # Fallback to in-process async
    coro = run(analysis_id)
    try:
        loop: asyncio.AbstractEventLoop | None = asyncio.get_running_loop()
    except RuntimeError:
        loop = None

    if loop is not None:
        task = loop.create_task(coro)
    else:
        main = _main_loop
        if main is None or main.is_closed():
            coro.close()  # avoid "coroutine was never awaited"
            logger.error(
                "cannot schedule analysis %s: no event loop available "
                "(sync endpoint before startup, or loop already closed)",
                analysis_id,
            )
            return
        task = asyncio.run_coroutine_threadsafe(coro, main)

    _tasks.add(task)
    task.add_done_callback(_tasks.discard)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _stage(db: Session, analysis: Analysis, name: str, status: str, detail: dict | None = None, error: str = "") -> None:
    """Record stage progress. One row per stage: RUNNING is updated in place
    to COMPLETED/SKIPPED/FAILED rather than inserting duplicates."""
    row = (
        db.query(AnalysisStage)
        .filter(AnalysisStage.analysis_id == analysis.id, AnalysisStage.name == name)
        .first()
    )
    now = _now()
    if row is None:
        row = AnalysisStage(
            analysis_id=analysis.id, name=name, started_at=now, finished_at=now
        )
        db.add(row)
    row.status = status
    row.detail = detail
    row.error = error
    row.finished_at = now
    analysis.current_stage = name
    db.commit()

    # Emit event for WebSocket / notification subscribers
    _emit_analysis_event(analysis.analysis_id, {
        "type": "stage_update",
        "analysis_id": analysis.analysis_id,
        "stage": name,
        "status": status,
        "detail": detail,
        "error": error,
        "timestamp": now.isoformat() if now else None,
    })


def _timeline(
    db: Session,
    analysis: Analysis,
    sample: Sample,
    event_type: str,
    description: str,
    severity: str = "INFO",
    confidence: float = 1.0,
    meta: dict | None = None,
) -> None:
    case_id = sample.cases[0].id if sample.cases else None
    db.add(
        TimelineEvent(
            case_id=case_id,
            sample_id=sample.id,
            analysis_id=analysis.id,
            event_type=event_type,
            source="analysis",
            description=description,
            severity=severity,
            confidence=confidence,
            meta=meta or {},
        )
    )
    db.commit()


def _run_stage_hashing(db: Session, analysis: Analysis, sample: Sample) -> dict:
    _stage(db, analysis, "HASHING", "RUNNING")
    hashes = {
        "sha256": sample.sha256,
        "sha1": sample.sha1,
        "md5": sample.md5,
        "size": sample.size,
    }
    _stage(db, analysis, "HASHING", "COMPLETED", detail=hashes)
    _timeline(db, analysis, sample, "hash_computed", f"Sample hashed: {sample.sha256[:16]}…")
    return hashes


def _run_stage_intel(db: Session, analysis: Analysis, sample: Sample, context: dict) -> None:
    _stage(db, analysis, "INTELLIGENCE_LOOKUP", "RUNNING")
    # Connectivity is an explicit operator choice. Offline, nothing in the
    # pipeline reaches the network: the lookup serves only what is already
    # cached, and the stage records "not queried" rather than a transport error
    # so `unknown` never reads as "the provider had nothing".
    online = bool(settings.intel_online_enabled)
    records = []
    mb = malwarebazaar.lookup(db, sample.sha256, offline=not online)
    records.append(mb)
    if not online and mb.get("verdict") == "unknown":
        _stage(
            db, analysis, "INTELLIGENCE_LOOKUP", "SKIPPED",
            detail={
                "providers": [],
                "online": False,
                "reason": "offline mode: external intelligence lookup skipped",
            },
        )
    else:
        _stage(
            db, analysis, "INTELLIGENCE_LOOKUP", "COMPLETED",
            detail={"providers": ["malwarebazaar"], "verdict": mb.get("verdict"), "online": online},
        )
    context["intel"] = records
    if mb.get("verdict") == "malicious":
        _timeline(
            db, analysis, sample, "intel_lookup",
            f"MalwareBazaar attribution: {mb.get('relationships', {}).get('signature', 'unknown')}",
            severity="HIGH", confidence=0.9, meta={"provider": "malwarebazaar"},
        )
    else:
        _timeline(
            db, analysis, sample, "intel_lookup",
            "MalwareBazaar: no attribution (unknown or unreachable)", confidence=0.7,
        )


def _run_stage_static(db: Session, analysis: Analysis, sample: Sample, data: bytes, context: dict) -> None:
    if not settings.analysis_static_enabled:
        _stage(
            db, analysis, "STATIC_ANALYSIS", "SKIPPED",
            detail={"reason": "static analysis disabled by configuration"},
        )
        context["static"] = None
        return
    _stage(db, analysis, "STATIC_ANALYSIS", "RUNNING")
    result = pe_analysis.analyze(data)

    # CAPA + FLOSS are drop-in depth multipliers: they run on the same file
    # and produce ATT&CK-mapped capabilities + deobfuscated strings that pefile
    # and stdlib string extraction structurally cannot see.
    sample_path = storage.path_of(sample.storage_path)
    # Both tools are subprocess-bound and independent, so running them in
    # parallel makes the stage cost roughly the slower of the two instead of the
    # sum. Each is independently bounded (services/tool_run.py), which matters
    # because either one can fail to finish on a given host — paying two full
    # timeouts back-to-back is how a report takes four minutes instead of two.
    from concurrent.futures import ThreadPoolExecutor  # noqa: PLC0415

    with ThreadPoolExecutor(max_workers=2, thread_name_prefix="static-depth") as pool:
        capa_future = pool.submit(capa_analysis.analyze, sample_path)
        floss_future = pool.submit(floss_analysis.analyze, sample_path)
        try:
            capa = capa_future.result()
        except Exception as exc:  # noqa: BLE001 - a depth tool must not fail a stage
            capa = {"available": False, "reason": f"capa wrapper failed: {exc}"}
        try:
            floss = floss_future.result()
        except Exception as exc:  # noqa: BLE001
            floss = {"available": False, "reason": f"floss wrapper failed: {exc}"}

    result["capa"] = capa
    result["floss"] = floss

    db.add(StaticResult(analysis_id=analysis.id, data=result))
    db.commit()
    _stage(
        db, analysis, "STATIC_ANALYSIS", "COMPLETED",
        detail={
            "format": result.get("format"),
            "entropy": result.get("entropy"),
            "capa_capabilities": capa.get("capability_count") if capa.get("available") else None,
            "floss_strings": floss.get("total") if floss.get("available") else None,
            # Why a depth tool produced nothing is part of the result. Without
            # this a killed CAPA run (bounded at 120 s) and "not installed"
            # looked identical in the console: a silent gap in the evidence.
            "capa_reason": capa.get("reason") or "",
            "floss_reason": floss.get("reason") or "",
        },
    )
    context["static"] = result
    _timeline(db, analysis, sample, "static_analysis", f"Static analysis: {result.get('format')}")
    if capa.get("available") and capa.get("capabilities"):
        _timeline(
            db, analysis, sample, "capa_capabilities",
            f"CAPA: {capa['capability_count']} capability(s) identified",
            severity="MEDIUM",
        )
    if floss.get("available") and floss.get("strings"):
        hidden = floss.get("counts", {}).get("decoded", 0) + floss.get("counts", {}).get("stack", 0)
        if hidden:
            _timeline(
                db, analysis, sample, "floss_strings",
                f"FLOSS: {hidden} hidden string(s) recovered",
                severity="MEDIUM",
            )


def _run_stage_yara(db: Session, analysis: Analysis, sample: Sample, context: dict) -> None:
    _stage(db, analysis, "YARA_ANALYSIS", "RUNNING")
    from . import yara_library

    # Loaded through the shared helper so the analyzer, the retro hunt and the
    # boot-time warm-up compile the *same* set: `compile_all` keys its cache on a
    # fingerprint of that set, and three slightly different queries would mean
    # three different keys and no cache hits for anyone.
    rules = yara_library.enabled_rules(db)
    available = yara_engine.engine_available()
    matches = []
    if available and rules:
        compiled, errors = yara_engine.compile_all(yara_library.rule_payloads(rules))
        path = storage.path_of(sample.storage_path)
        raw_matches = yara_engine.scan_file(path, compiled)
        rule_by_name = {r.name: r for r in rules}
        for m in raw_matches:
            # Look up by the compile key, not the identifier inside the rule body:
            # the two differ whenever a rule's internal name is not the DB label.
            rule = rule_by_name.get(m.get("source_rule") or m["rule_name"])
            match = YARAMatch(
                analysis_id=analysis.id,
                rule_id=rule.id if rule else None,
                rule_name=m["rule_name"],
                family=rule.family if rule else "",
                severity=rule.severity if rule else "MEDIUM",
                tags=(rule.tags if rule else []) or [],
                description=(rule.description if rule else "") or "",
                matched_strings=m["matched_strings"][:10],
            )
            db.add(match)
            matches.append(
                {
                    "rule_name": m["rule_name"],
                    "family": rule.family if rule else "",
                    "severity": rule.severity if rule else "MEDIUM",
                    "tags": (rule.tags if rule else []) or [],
                    "match_count": m["match_count"],
                }
            )
        db.commit()
        if _PROM_AVAILABLE and matches:
            try:
                for _ in matches:
                    YARA_MATCHES.inc()
            except Exception:
                pass
        compile_errors = len(errors)
    else:
        compile_errors = 0 if available else 1

    _stage(
        db, analysis, "YARA_ANALYSIS", "COMPLETED",
        detail={
            "engine_available": available,
            "rules_scanned": len(rules) if available else 0,
            "matches": len(matches),
            "compile_errors": compile_errors,
        },
    )
    context["yara"] = matches
    context["yara_rules_count"] = len(rules)
    if matches:
        _timeline(db, analysis, sample, "yara_match", f"YARA: {len(matches)} rule(s) matched", severity="HIGH")


def _run_stage_sandbox(db: Session, analysis: Analysis, sample: Sample, data: bytes, context: dict) -> None:
    """SANDBOX_QUEUED -> SANDBOX_RUNNING -> BEHAVIOR_PROCESSING.

    Runs for real when a detonation backend is available (docker fallback,
    or qemu/vbox when a hypervisor is provisioned). Skipped only when no
    backend is present, with an explicit reason.

    Live sandbox event streaming is supported via WebSocket at
    /api/v1/sandbox/runs/{run_id}/stream.
    """
    if not settings.analysis_dynamic_enabled:
        for stage in sorted(SANDBOX_STAGES, key=lambda s: STAGES.index(s)):
            _stage(
                db, analysis, stage, "SKIPPED",
                detail={"reason": "dynamic analysis disabled by configuration"},
            )
        return

    # Preflight rather than `backend_available()`: the static check only proves a
    # base image exists, and on a host where the runtime is unreachable it said
    # "ready" while every detonation died 60 s later on SSH. Committing to a
    # stage we cannot finish turns an environmental fault into a FAILED analysis
    # and a wasted fifteen minutes, so the runtime conditions are checked first
    # and the stages are SKIPPED with the failing check named.
    pre = sandbox_service.preflight()
    if not pre.get("ok"):
        for stage in sorted(SANDBOX_STAGES, key=lambda s: STAGES.index(s)):
            _stage(
                db, analysis, stage, "SKIPPED",
                detail={
                    "reason": pre.get("reason") or "sandbox not ready",
                    "checks": pre.get("checks", []),
                },
            )
        return

    # SANDBOX_QUEUED — create the run row, or adopt an existing one.
    #
    # Evidence carry-over: a detonation answers a question about the *sample*,
    # so a COMPLETED run of the same bytes still on disk is the same evidence.
    # Adopting it costs seconds instead of fifteen minutes and cannot fail on a
    # memory-tight host — and it is the only path that can reach a run created
    # by the standalone `/sandbox/detonate` endpoint, which has no analysis to
    # belong to. The reuse is recorded in the stage detail and the timeline, so
    # a carried-over verdict is never presented as freshly observed.
    _stage(db, analysis, "SANDBOX_QUEUED", "RUNNING")
    reused = sandbox_service.find_reusable_run(db, sample)
    if reused is not None:
        run = reused
        result = sandbox_service.adopt_run(db, analysis, run)
        _stage(
            db, analysis, "SANDBOX_QUEUED", "COMPLETED",
            detail={
                "run_id": run.run_id,
                "backend": run.backend,
                "timeout_s": run.timeout_seconds,
                "reused": True,
            },
        )
        captured = run.finished_at.strftime("%Y-%m-%d %H:%M") if run.finished_at else "unknown"
        _timeline(
            db, analysis, sample, "sandbox_reused",
            f"Reusing completed detonation {run.run_id} ({run.backend}) — "
            f"{len(result['events'])} event(s) captured {captured} UTC",
            severity="INFO",
        )
        _stage(db, analysis, "SANDBOX_RUNNING", "RUNNING")
    else:
        run = sandbox_service.create_run(db, analysis, sample)
        _stage(
            db, analysis, "SANDBOX_QUEUED", "COMPLETED",
            detail={"run_id": run.run_id, "backend": run.backend, "timeout_s": run.timeout_seconds},
        )
        _timeline(db, analysis, sample, "sandbox_queued", f"Sandbox {run.run_id} queued ({run.backend})", severity="INFO")

        # SANDBOX_RUNNING — detonate and collect raw telemetry.
        _stage(db, analysis, "SANDBOX_RUNNING", "RUNNING")
        # The run row is RUNNING from here on. Record the thread that owns it: a
        # `BaseException` in the driver bypasses every `except Exception` between
        # here and the status transition at the end of `detonate()`, so without this
        # the run would read RUNNING for as long as the process lives.
        sandbox_service.register_worker(run.run_id)
        try:
            result = sandbox_service.detonate(db, run, data, sample.filename, sample.mime_type)
        finally:
            sandbox_service.unregister_worker(run.run_id)
    if result.get("skipped"):
        _stage(db, analysis, "SANDBOX_RUNNING", "SKIPPED", detail={"reason": result.get("error", "no backend")})
        _stage(db, analysis, "BEHAVIOR_PROCESSING", "SKIPPED", detail={"reason": "no backend"})
        return
    duration_ms = result.get("duration_ms")
    n_events = len(result.get("events") or [])
    run_error = result.get("error", "")
    # An environment fault (a stale clone holding the SSH port, host RAM short)
    # and a sample fault (an unsupported container) both end the run, but only
    # the first is worth retrying. Record which one this was so the console can
    # offer the right action instead of a generic "failed".
    failure_class = sandbox_service.classify_run_error(run_error) if run_error else ""
    # A run that could not unpack its container, or whose sample never reached
    # the VM, is a FAILURE — not a green "COMPLETED, 0 events" that leaves the
    # analyst guessing. The reason is carried into the stage + timeline.
    _stage(
        db, analysis, "SANDBOX_RUNNING", "FAILED" if run_error else "COMPLETED",
        detail={
            "run_id": run.run_id,
            "vm": result.get("vm_name", ""),
            "duration_ms": duration_ms,
            "exit_code": result.get("exit_code"),
            "events": n_events,
            "artifacts": len(result.get("artifacts") or []),
            "video": result.get("video", ""),
            **({"failure_class": failure_class} if failure_class else {}),
            **({"reused": True, "captured_at": run.finished_at.isoformat()} if result.get("_reused") else {}),
        },
        error=run_error,
    )
    if result.get("_reused"):
        _timeline(
            db, analysis, sample, "sandbox_completed",
            f"Carried over {n_events} event(s) from {run.run_id} ({run.backend}); "
            "no new detonation was required",
            severity="MEDIUM",
        )
    else:
        _timeline(
            db, analysis, sample, "sandbox_completed",
            f"Sandbox detonation {run.run_id} finished in {(duration_ms or 0) / 1000:.1f}s ({run.backend})"
            + (f" — FAILED: {run_error}" if run_error else ""),
            severity="HIGH" if run_error else "MEDIUM",
            meta={"error": run_error} if run_error else None,
        )

    # A detonation that failed did not answer the question the sandbox exists to
    # answer, so the analysis must not finish on a verdict. Static/intel results
    # are already stored and stay visible, but the run is FAILED and the reason
    # is carried up. Without this, an archive whose contents were never executed
    # is scored on the (inert) container and can come out BENIGN — a false
    # negative on real malware. Raising is the only path that sets
    # `analysis.status = "FAILED"`; the normal loop always ends COMPLETED.
    if run_error:
        raise StageFailure("SANDBOX_RUNNING", f"sandbox detonation failed: {run_error}")

    # PCAP + memory forensics — artifacts collected during detonation.
    # These run *after* the VM is destroyed so they don't block the live
    # console, and they feed additional IOCs into the same scoring pipeline.
    pcap_path = result.get("pcap", "")
    memory_path = result.get("memory_dump", "")
    if pcap_path:
        pcap = pcap_analysis.analyze(pcap_path)
        context["pcap"] = pcap
        if pcap.get("available") and pcap.get("iocs"):
            _timeline(
                db, analysis, sample, "pcap_analysis",
                f"PCAP: {len(pcap['iocs'])} network indicator(s) from capture",
                severity="MEDIUM",
            )
    if memory_path:
        mem = memory_analysis.analyze(memory_path)
        context["memory"] = mem
        if mem.get("available"):
            _timeline(
                db, analysis, sample, "memory_analysis",
                f"Memory: {mem['counts']['processes']} process(es), "
                f"{mem['counts']['malfind']} malfind hit(s)",
                severity="HIGH" if mem.get("suspicious") else "MEDIUM",
            )

    # BEHAVIOR_PROCESSING — normalize raw telemetry into unified events.
    #
    # `normalize()` already applies baseline subtraction (roadmap Tier 1.1): it
    # drops the events a clean snapshot also produces, deletes those rows and
    # records a summary on `run.baseline`. We *consume* that result rather than
    # subtracting again here — a second pass would be at best a no-op and at
    # worst strip genuine sample behaviour, and it would leave two competing
    # baseline summaries in the report.
    _stage(db, analysis, "BEHAVIOR_PROCESSING", "RUNNING")
    # A carried-over run was normalised and baseline-subtracted when it was
    # first produced. Running that pass again would subtract the same baseline
    # from already-subtracted telemetry — at best a no-op, at worst a second
    # deletion of genuine sample behaviour — so the stored rows are read as-is
    # and the run's own baseline summary is reused verbatim.
    if result.get("_reused"):
        normalized = sandbox_service.stored_events(db, run)
    else:
        normalized = sandbox_service.normalize(db, run, result)
    context["behavior_events"] = normalized
    context["artifacts"] = run.artifacts
    context["baseline"] = run.baseline or {
        "active": False,
        "source": "none",
        "suppressed": 0,
        "kept": len(normalized),
    }
    context["behavior_summary"] = behavior_telemetry.summarize(normalized)

    # Named detections over the normalized telemetry. These are deterministic
    # rule outputs (encoded-PowerShell, persistence writes, C2 beacons, ...),
    # each mapped to an ATT&CK technique with the evidence events that fired it
    # — the layer that turns a pile of events into a readable verdict.
    detections = behavior_rules.evaluate(normalized)
    context["detections"] = detections
    context["detection_summary"] = behavior_rules.summarize(detections)
    for row in _detection_rows(analysis.id, run.id, detections):
        db.add(row)
    if detections:
        db.commit()

    _stage(
        db, analysis, "BEHAVIOR_PROCESSING", "COMPLETED",
        detail={
            "run_id": run.run_id,
            "events": len(normalized),
            "baseline_suppressed": context["baseline"].get("suppressed", 0),
            "processes": context["behavior_summary"].get(
                "process_count", len(context["behavior_summary"].get("processes", []))
            ),
            "detections": len(detections),
            "detections_by_severity": context["detection_summary"]["by_severity"],
            **({"reused": True, "reused_from": result.get("_reused_from", "")} if result.get("_reused") else {}),
        },
    )
    if normalized:
        _timeline(
            db, analysis, sample, "behavior_processed",
            f"Behavior telemetry: {len(normalized)} event(s) normalized from sandbox",
            severity="MEDIUM",
        )
    for det in detections[:5]:
        _timeline(
            db, analysis, sample, "detection",
            f"{det['name']} ({det['severity']}, {det['technique_id']})"
            + (f" x{det['count']}" if det.get("count", 1) > 1 else ""),
            severity=det["severity"],
        )


def _run_stage_ml(db: Session, analysis: Analysis, sample: Sample, data: bytes, context: dict) -> None:
    """Score the sample with the locally installed Sentinel model.

    Runs *after* behavioural processing so the fusion block can compare the
    model with every deterministic signal the run produced. Missing model,
    non-PE input and oversized files are explicit SKIPPED outcomes — never a
    fabricated probability.
    """
    _stage(db, analysis, "ML_DETECTION", "RUNNING")
    if data:
        result = ml_sentinel.analyze_bytes(
            data, filename=sample.filename, sha256=sample.sha256
        )
    else:
        result = ml_sentinel.analyze_sample(sample)
    context["ml"] = result

    if not result.get("available"):
        _stage(
            db, analysis, "ML_DETECTION", "SKIPPED",
            detail={"reason": result.get("reason", "model unavailable")},
        )
        return

    fusion = ml_sentinel.fuse(
        result,
        yara=context.get("yara") or [],
        intel=context.get("intel") or [],
        detections=context.get("detections"),
        behavior_events=context.get("behavior_events"),
        static=context.get("static"),
    )
    result["fusion"] = fusion
    prediction_id = ""
    persistence_error = ""
    try:
        row = ml_sentinel.persist_prediction(
            db, result, analysis=analysis, sample=sample
        )
        prediction_id = row.prediction_id if row is not None else ""
    except Exception as exc:  # noqa: BLE001 - a storage failure must not lose the verdict
        persistence_error = str(exc)
        logger.warning("ML prediction could not be stored: %s", exc, exc_info=True)

    verdict = result.get("verdict") or {}
    _stage(
        db, analysis, "ML_DETECTION", "COMPLETED",
        detail={
            "prediction_id": prediction_id,
            "model": (result.get("model") or {}).get("version"),
            "model_sha256": (result.get("model") or {}).get("sha256"),
            "probability": (result.get("probabilities") or {}).get("calibrated"),
            "label": verdict.get("label"),
            "agreement": fusion.get("agreement"),
            "attestation_sha256": result.get("attestation_sha256", ""),
            "persistence_error": persistence_error,
        },
    )
    label = str(verdict.get("label") or "")
    if label in ("MALICIOUS", "SUSPICIOUS"):
        probability = (result.get("probabilities") or {}).get("calibrated", 0.0)
        _timeline(
            db, analysis, sample, "ml_assessment",
            f"Sentinel ML: {label} ({float(probability) * 100:.1f}% calibrated) — "
            f"{fusion.get('agreement')}",
            severity="HIGH" if label == "MALICIOUS" else "MEDIUM",
            meta={"prediction_id": prediction_id, "model": (result.get("model") or {}).get("version")},
        )


def _run_stage_iocs(db: Session, analysis: Analysis, sample: Sample, data: bytes, context: dict) -> None:
    _stage(db, analysis, "IOC_EXTRACTION", "RUNNING")
    strings = strings_service.classify(data)
    context["strings"] = strings
    iocs = ioc_extraction.extract(strings, context.get("static"))
    # Merge behavioral IOCs observed during detonation (network/file/registry).
    behavior_iocs = behavior_telemetry.extract_iocs(context.get("behavior_events") or [])
    iocs = iocs + [i for i in behavior_iocs if (i["type"], i["value"]) not in {(x["type"], x["value"]) for x in iocs}]
    # Merge PCAP-derived network IOCs (DNS, TLS SNI, flows) if available.
    pcap = context.get("pcap")
    if pcap and pcap.get("available"):
        pcap_iocs = pcap.get("iocs") or []
        iocs = iocs + [i for i in pcap_iocs if (i["type"], i["value"]) not in {(x["type"], x["value"]) for x in iocs}]

    # Rank the indicators: drop benign infrastructure (Microsoft update hosts,
    # CDNs, private ranges) and score the rest on the evidence behind it, so the
    # report leads with what is actually worth blocking. Benign entries are kept
    # but marked `filtered` so an analyst can still see what was excluded.
    scored = ioc_scoring.score_iocs(iocs, context.get("behavior_events") or [])
    for ioc in scored:
        if ioc.get("score") is not None:
            # The scorer's transparent confidence replaces the raw heuristic,
            # but only when it is more conservative — never inflate a signal.
            ioc["confidence"] = min(float(ioc.get("confidence") or 0.5), float(ioc["score"]))
    context["deployable_iocs"] = ioc_scoring.deployable(scored)

    for ioc in scored:
        db.add(
            IOC(
                analysis_id=analysis.id,
                sample_id=sample.id,
                case_id=sample.cases[0].id if sample.cases else None,
                type=ioc["type"],
                value=ioc["value"],
                source=ioc["source"],
                confidence=ioc["confidence"],
            )
        )
    db.commit()
    context["iocs"] = scored
    filtered = sum(1 for i in scored if i.get("filtered"))
    _stage(
        db, analysis, "IOC_EXTRACTION", "COMPLETED",
        detail={
            "total": len(scored),
            "from_behavior": len(behavior_iocs),
            "deployable": len(context["deployable_iocs"]),
            "filtered_benign": filtered,
        },
    )
    if scored:
        _timeline(
            db, analysis, sample, "ioc_extraction",
            f"{len(scored)} IOC(s) extracted ({len(behavior_iocs)} from behavior, "
            f"{len(context['deployable_iocs'])} deployable)",
            severity="MEDIUM",
        )


def _run_stage_correlation(db: Session, analysis: Analysis, sample: Sample, context: dict) -> None:
    _stage(db, analysis, "CORRELATION", "RUNNING")
    iocs = context.get("iocs") or []
    type_counts: dict[str, int] = {}
    for ioc in iocs:
        type_counts[ioc["type"]] = type_counts.get(ioc["type"], 0) + 1
    families = sorted({m.get("family") for m in (context.get("yara") or []) if m.get("family")})
    intel_families = [
        (r.get("relationships") or {}).get("signature")
        for r in (context.get("intel") or [])
        if r.get("relationships", {}).get("signature")
    ]
    behavior_summary = context.get("behavior_summary") or {}
    correlation = {
        "ioc_type_counts": type_counts,
        "total_iocs": len(iocs),
        "yara_families": families,
        "intel_families": intel_families,
        "behavior": {
            "events": behavior_summary.get("event_count", 0),
            "by_type": behavior_summary.get("by_type", {}),
            "processes": behavior_summary.get("processes", [])[:10],
        },
    }
    context["correlation"] = correlation
    _stage(db, analysis, "CORRELATION", "COMPLETED", detail=correlation)
    _timeline(db, analysis, sample, "correlation", f"Correlated {len(iocs)} IOCs across {len(type_counts)} types")


def _run_stage_attck(db: Session, analysis: Analysis, sample: Sample, context: dict) -> None:
    _stage(db, analysis, "ATT&CK_MAPPING", "RUNNING")
    observations = attck.map_findings(
        context.get("static"),
        context.get("yara") or [],
        context.get("intel") or [],
        context.get("iocs") or [],
        behavior_events=context.get("behavior_events") or [],
    )
    for obs in observations:
        db.add(
            AttackObservation(
                analysis_id=analysis.id,
                technique_id=obs["technique_id"],
                technique_name=obs["technique_name"],
                tactic=obs["tactic"],
                source=", ".join(obs["sources"]),
                evidence=obs["evidence"],
                confidence=obs["confidence"],
            )
        )
    db.commit()
    context["attacks"] = observations
    _stage(db, analysis, "ATT&CK_MAPPING", "COMPLETED", detail={"techniques": len(observations)})
    if observations:
        _timeline(db, analysis, sample, "attck_mapping", f"ATT&CK: {len(observations)} technique(s) mapped")


def _run_stage_risk(db: Session, analysis: Analysis, sample: Sample, context: dict) -> None:
    _stage(db, analysis, "RISK_SCORING", "RUNNING")
    result = risk_service.compute(
        context.get("static"),
        context.get("yara") or [],
        context.get("intel") or [],
        context.get("iocs") or [],
        strings=context.get("strings"),
        behavior_events=context.get("behavior_events") or [],
        artifacts=context.get("artifacts"),
    )
    # The ML signal is an *adjustment*, not a contribution to the deterministic
    # sum: it can raise a weak score when a confident model disagrees, never
    # lower one, and it is capped so it cannot create a High/Critical verdict on
    # its own. Keeping it outside `contributions` also leaves the documented
    # 110-point denominator and every historical score comparable.
    ml_result = context.get("ml") or {}
    signal = ml_sentinel.risk_signal(
        ml_result if ml_result.get("available") else None,
        base_score=result["score"],
        fusion=ml_result.get("fusion"),
    )
    if signal.get("applied"):
        result["base_score"] = result["score"]
        result["score"] = round(min(100.0, result["score"] + float(signal["points"])), 1)
        result["level"] = risk_service.level_for(result["score"])
        result["verdict"] = risk_service.verdict_for(result["score"])
    result["ml_signal"] = signal
    sample.risk_score = result["score"]
    sample.risk_level = result["level"]
    sample.verdict = result["verdict"]
    analysis.risk_breakdown = result
    db.commit()
    context["risk"] = result
    _stage(db, analysis, "RISK_SCORING", "COMPLETED", detail={"score": result["score"], "level": result["level"]})
    _timeline(
        db, analysis, sample, "risk_scoring",
        f"Risk score {result['score']}/100 — {result['level']}",
        severity=result["level"].upper(),
    )


def _run_stage_report(db: Session, analysis: Analysis, sample: Sample, context: dict) -> None:
    _stage(db, analysis, "REPORT_GENERATION", "RUNNING")
    risk = context.get("risk") or {}
    yara = context.get("yara") or []
    intel = context.get("intel") or []
    correlation = context.get("correlation") or {}
    attacks = context.get("attacks") or []

    families = set(correlation.get("yara_families") or [])
    for r in intel:
        sig = (r.get("relationships") or {}).get("signature")
        if sig:
            families.add(sig)

    findings: list[str] = []
    if families:
        findings.append(f"Family attribution: {', '.join(sorted(families))}")
    if yara:
        findings.append(f"{len(yara)} YARA rule(s) matched")
    if risk.get("level") in ("High", "Critical"):
        findings.append("High/critical risk posture")
    if attacks:
        findings.append(f"{len(attacks)} ATT&CK technique(s) mapped: {', '.join(a['technique_id'] for a in attacks[:5])}")
    ml = context.get("ml") or {}
    if ml.get("available"):
        verdict = ml.get("verdict") or {}
        probabilities = ml.get("probabilities") or {}
        findings.append(
            f"ML assessment: {verdict.get('label')} "
            f"({float(probabilities.get('calibrated') or 0) * 100:.1f}% calibrated; "
            f"{(ml.get('fusion') or {}).get('agreement', 'unfused')})"
        )

    summary = {
        "verdict": sample.verdict,
        "risk_score": risk.get("score"),
        "risk_level": risk.get("level"),
        "families": sorted(families),
        "findings": findings,
        "ioc_counts": correlation.get("ioc_type_counts") or {},
        "techniques": [{"id": a["technique_id"], "name": a["technique_name"], "tactic": a["tactic"]} for a in attacks],
        "intel": [
            {"provider": r.get("provider"), "verdict": r.get("verdict"), "signature": (r.get("relationships") or {}).get("signature")}
            for r in intel
        ],
    }
    analysis.summary = summary
    db.commit()
    context["summary"] = summary

    # Render the document itself, not just the digest. Best-effort by design: the
    # report is fully re-renderable from the stored analysis, so a write failure
    # must not fail an analysis whose findings are already persisted. The stage
    # detail records what was written, so the console can link to it and an
    # operator can verify the artefact's digest.
    detail: dict = {"findings": len(findings)}
    try:
        from . import report as report_service

        # Build the model once and render every artefact from it, so the HTML and
        # the PDF cannot describe two slightly different analyses.
        model = report_service.build(db, analysis, final_status="COMPLETED")
        dest_dir = Path(settings.report_dir)
        dest_dir.mkdir(parents=True, exist_ok=True)

        # HTML.
        # Hash the exact bytes that are written, and write them as bytes.
        # `write_text()` applies universal-newline translation, so on Windows
        # every `\n` in the document becomes `\r\n` and the file on disk is
        # longer — and hashes differently — from the string that was measured.
        # The stage detail then advertises a digest the artefact does not have,
        # which is a false integrity claim about the platform's own evidence.
        html_payload = report_service.render_html(model).encode("utf-8")
        html_dest = dest_dir / f"{analysis.analysis_id}.html"
        html_dest.write_bytes(html_payload)
        detail["report_path"] = str(html_dest)
        detail["report_bytes"] = len(html_payload)
        detail["report_sha256"] = hashlib.sha256(html_payload).hexdigest()

        # PDF — the detailed, self-contained artefact produced at the end of the
        # analysis (and therefore, when a detonation ran, at the end of it).
        if settings.report_pdf_enabled:
            from . import report_pdf as report_pdf_service

            pdf_payload = report_pdf_service.render_pdf(model)
            pdf_dest = dest_dir / f"{analysis.analysis_id}.pdf"
            pdf_dest.write_bytes(pdf_payload)
            detail["report_pdf_path"] = str(pdf_dest)
            detail["report_pdf_bytes"] = len(pdf_payload)
            detail["report_pdf_sha256"] = hashlib.sha256(pdf_payload).hexdigest()
    except Exception as exc:  # noqa: BLE001
        logger.warning("report artefact could not be written: %s", exc)
        detail["report_error"] = str(exc)

    _stage(db, analysis, "REPORT_GENERATION", "COMPLETED", detail=detail)
    _timeline(db, analysis, sample, "report_generated", f"Report generated — verdict: {sample.verdict}")


def _detection_rows(analysis_id: int, run_id: int | None, detections: list[dict]) -> list[Detection]:
    """Map rule-engine output dicts onto Detection rows.

    Shared by the live pipeline and `rederive_findings` so the two can never
    disagree about how a detection is stored.
    """
    return [
        Detection(
            analysis_id=analysis_id,
            run_id=run_id,
            detection_id=det["detection_id"],
            name=det["name"],
            description=det["description"],
            severity=det["severity"],
            confidence=det["confidence"],
            technique_id=det.get("technique_id") or "",
            technique_name=det.get("technique_name") or "",
            tactic=det.get("tactic") or "",
            count=int(det.get("count") or 1),
            evidence=det.get("evidence") or [],
        )
        for det in detections
    ]


def _attck_inputs(db: Session, analysis: Analysis, events: list[dict]) -> tuple:
    """Rebuild the inputs `map_findings` was originally given.

    Everything it reads is persisted, so the mapping can be replayed without the
    sample and without a VM: the static report, the YARA matches, the extracted
    indicators and the run's behaviour events.

    The intel record is read **straight from the stored row, not through
    `malwarebazaar.lookup`**. Two reasons, and the second is the important one:
    `lookup` falls through to the provider API on a cache miss, which would turn
    a corpus-wide re-derive into one network call per analysis and make the
    result depend on the network's mood at re-derive time; and `cached()` applies
    `intel_cache_hours`, so an expired-but-real record would read as "no intel"
    and the intel-derived techniques would vanish from the replay. We want the
    record the analysis actually saw, and it is already in the database.
    """
    static = analysis.static_result.data if analysis.static_result else None
    yara = [
        {
            "rule_name": m.rule_name,
            "family": m.family,
            "severity": m.severity,
            "tags": m.tags or [],
        }
        for m in analysis.yara_matches
    ]
    iocs = [{"type": i.type, "value": i.value} for i in analysis.iocs]

    intel: list[dict] = []
    sample = analysis.sample
    if sample is not None:
        record = (
            db.query(IntelRecord)
            .filter(
                IntelRecord.provider == "malwarebazaar",
                IntelRecord.object_id == sample.sha256,
            )
            .order_by(IntelRecord.retrieved_at.desc())
            .first()
        )
        if record is not None:
            try:
                intel = [malwarebazaar.record_to_dict(record)]
            except Exception as exc:  # pragma: no cover - shape guard
                logger.warning(
                    "intel record unusable while re-mapping ATT&CK for %s: %s",
                    analysis.analysis_id, exc,
                )
    return static, yara, intel, iocs


def _repair_observation_reference_data(db: Session, analysis: Analysis) -> int:
    """Re-render stored observations' name and tactic from the ATT&CK release.

    The fallback when there is no run to replay: the *technique set* stays as
    recorded (its evidence cannot be reproduced without telemetry, so guessing
    at it would be worse than leaving it), but the labels are reference data and
    are corrected. This matters because ATT&CK 19 removed the ``Defense Evasion``
    tactic — a stored T1027 row still claims it, and the API and the UI show that
    string verbatim even though the Navigator export was already repairing it on
    the way out.

    Returns the number of rows changed.
    """
    changed = 0
    rows = (
        db.query(AttackObservation)
        .filter(AttackObservation.analysis_id == analysis.id)
        .all()
    )
    for row in rows:
        name = attack_index.technique_name(row.technique_id)
        primary, _reason = attack_index.tactic_for(row.technique_id, None)
        tactic = attack_index.tactic_display(primary) if primary else row.tactic
        if row.technique_name != name or row.tactic != tactic:
            row.technique_name = name
            row.tactic = tactic
            changed += 1
    return changed


def rederive_findings(db: Session, analysis: Analysis) -> dict:
    """Recompute detections, IOC ranking and ATT&CK mapping from stored telemetry.

    Detections, IOC scores and ATT&CK observations are all *derived* data: they
    are a function of the rule set, the scorer and the mapping table, not of the
    sample. When any of those changes, an existing analysis's findings are stale
    — and the only alternative to this function is to re-detonate every sample in
    a VM, which costs minutes per sample.

    This replays the run's persisted behaviour events through the current rule
    engine and scorer and rewrites the derived rows. Raw telemetry, stage
    history and the risk verdict are left alone.

    The two halves have different requirements, and conflating them was a bug:
    detections are a function of the *telemetry*, so they need a run with stored
    events; IOC ranking is a function of the *indicator*, so it needs nothing but
    the row. Bailing out entirely when there is no run left 50 indicators in this
    corpus permanently unscored — which is exactly how `filtered` came to be
    missing on 168 of 211 rows, and how the STIX export ended up shipping vendor
    domains as malicious intel. Detections are now skipped and *reported* as
    skipped instead of taking the whole operation down with them.

    The ATT&CK mapping follows the same rule: replayed in full when a run exists,
    and otherwise reduced to correcting the reference labels on the rows already
    stored — never dropped, because the technique set is evidence and the labels
    are not.
    """
    run = (
        db.query(SandboxRun)
        .filter(SandboxRun.analysis_id == analysis.id)
        .order_by(SandboxRun.id.desc())
        .first()
    )
    if run is None and analysis.sample is not None:
        # An analysis whose sample was detonated through the standalone
        # `/sandbox/detonate` endpoint has no run of its own, but the sample's
        # completed run is still its evidence. Ignoring it meant the derived
        # findings were rebuilt with no telemetry while the telemetry sat on
        # disk, so detections were reported "skipped" for a sample that had
        # demonstrably been detonated.
        run = sandbox_service.find_reusable_run(db, analysis.sample)
    events = sandbox_service.stored_events(db, run) if run is not None else []

    detections: list[dict] = []
    summary = behavior_rules.summarize(detections)
    if run is not None:
        detections = behavior_rules.evaluate(events)
        summary = behavior_rules.summarize(detections)
        db.query(Detection).filter(Detection.analysis_id == analysis.id).delete(
            synchronize_session=False
        )
        for row in _detection_rows(analysis.id, run.id, detections):
            db.add(row)

    # Re-rank the stored indicators with the current scorer.
    iocs = db.query(IOC).filter(IOC.analysis_id == analysis.id).all()
    payload = [
        {"type": i.type, "value": i.value, "source": i.source, "confidence": i.confidence}
        for i in iocs
    ]
    scored = {
        (s.get("type"), s.get("value")): s
        for s in ioc_scoring.score_iocs(payload, events)
    }
    for row in iocs:
        s = scored.get((row.type, row.value))
        if not s:
            continue
        row.score = s.get("score")
        row.filtered = bool(s.get("filtered"))
        row.reasons = s.get("reasons") or []
        if s.get("score") is not None:
            row.confidence = min(float(row.confidence or 0.5), float(s["score"]))

    # Re-map ATT&CK. The mapping table is as much a part of the derived data as
    # the rule set and the scorer.
    observations: list[dict] = []
    repaired = 0
    if run is not None:
        static, yara, intel, attck_iocs = _attck_inputs(db, analysis, events)
        observations = attck.map_findings(
            static, yara, intel, attck_iocs, behavior_events=events
        )
        db.query(AttackObservation).filter(
            AttackObservation.analysis_id == analysis.id
        ).delete(synchronize_session=False)
        for obs in observations:
            db.add(
                AttackObservation(
                    analysis_id=analysis.id,
                    technique_id=obs["technique_id"],
                    technique_name=obs["technique_name"],
                    tactic=obs["tactic"],
                    source=", ".join(obs["sources"]),
                    evidence=obs["evidence"],
                    confidence=obs["confidence"],
                )
            )
        attck_mode = "replayed"
    else:
        repaired = _repair_observation_reference_data(db, analysis)
        attck_mode = "labels-only"

    db.commit()
    logger.info(
        "rederived findings for %s: %d detections, %d IOCs rescored, "
        "ATT&CK %s (%d techniques, %d labels repaired)%s",
        analysis.analysis_id,
        len(detections),
        len(iocs),
        attck_mode,
        len(observations),
        repaired,
        "" if run is not None else " (detections skipped: no sandbox run)",
    )
    return {
        "ok": True,
        "run_id": run.run_id if run is not None else None,
        "events": len(events),
        "detections": len(detections),
        "detections_by_severity": summary["by_severity"],
        # None when detections were redone; a reason string when they could not
        # be, so a caller can tell "nothing fired" from "nothing was evaluated".
        "detections_skipped": None if run is not None else "no sandbox run recorded",
        "iocs": len(iocs),
        "iocs_filtered": sum(1 for i in iocs if i.filtered),
        # "replayed" = the whole observation set was recomputed from stored
        # inputs; "labels-only" = no telemetry, so only the reference labels on
        # the existing rows were corrected.
        "attck_mode": attck_mode,
        "attck": len(observations),
        "attck_repaired": repaired,
    }


def _run_analysis_sync(analysis_id: int) -> None:
    db = SessionLocal()
    try:
        analysis = db.get(Analysis, analysis_id)
        if analysis is None or analysis.status in ("COMPLETED", "FAILED", "CANCELLED"):
            return
        sample = db.get(Sample, analysis.sample_id)
        if sample is None:
            analysis.status = "FAILED"
            analysis.error = "sample missing"
            db.commit()
            return

        analysis.status = "RUNNING"
        analysis.started_at = _now()
        _stage(db, analysis, "SUBMITTED", "COMPLETED", detail={"sample_id": sample.sample_id})
        db.commit()

        try:
            data = storage.load(sample.storage_path)
        except Exception as exc:
            logger.error("cannot load sample %s: %s", sample.sample_id, exc)
            analysis.status = "FAILED"
            analysis.error = f"storage error: {exc}"
            # Keep the sample in step with its analysis — otherwise it stays
            # SUBMITTED and the UI shows a spinner for a run that already died.
            sample.status = "FAILED"
            db.commit()
            return

        # An analysis that evaluates neither half cannot answer anything, and
        # finishing it COMPLETED would let an empty evidence set read as benign.
        # Refuse it loudly instead.
        if not settings.analysis_static_enabled and not settings.analysis_dynamic_enabled:
            reason = (
                "no analysis mode enabled: both static and dynamic analysis are "
                "disabled by configuration"
            )
            analysis.status = "FAILED"
            analysis.error = reason
            sample.status = "FAILED"
            db.commit()
            return

        context: dict = {}
        for stage in STAGES:
            if stage == "SUBMITTED":
                continue
            if analysis.status == "CANCELLED":
                break
            try:
                if stage == "HASHING":
                    _run_stage_hashing(db, analysis, sample)
                elif stage == "INTELLIGENCE_LOOKUP":
                    _run_stage_intel(db, analysis, sample, context)
                elif stage == "STATIC_ANALYSIS":
                    _run_stage_static(db, analysis, sample, data, context)
                elif stage == "YARA_ANALYSIS":
                    _run_stage_yara(db, analysis, sample, context)
                elif stage in SANDBOX_STAGES:
                    # The whole QUEUED -> RUNNING -> PROCESSING sequence runs
                    # once, when the first sandbox stage is reached.
                    if stage == "SANDBOX_QUEUED":
                        _run_stage_sandbox(db, analysis, sample, data, context)
                        # The guest VM is the memory-hungry half of the run, and
                        # a full copy of a large sample is dead weight it uses
                        # only as a fallback (the stored file is the real
                        # source). Drop the buffer before the VM boots, and
                        # re-read it for IOC extraction below.
                        if sample.size and sample.size > settings.analysis_max_sample_inmemory_mb * 1024 * 1024:
                            data = b""
                elif stage == "ML_DETECTION":
                    _run_stage_ml(db, analysis, sample, data, context)
                elif stage == "IOC_EXTRACTION":
                    if not data:
                        try:
                            data = storage.load(sample.storage_path)
                        except Exception as exc:  # noqa: BLE001
                            logger.warning("could not re-read sample for IOC extraction: %s", exc)
                    _run_stage_iocs(db, analysis, sample, data, context)
                elif stage == "CORRELATION":
                    _run_stage_correlation(db, analysis, sample, context)
                elif stage == "ATT&CK_MAPPING":
                    _run_stage_attck(db, analysis, sample, context)
                elif stage == "RISK_SCORING":
                    _run_stage_risk(db, analysis, sample, context)
                elif stage == "REPORT_GENERATION":
                    _run_stage_report(db, analysis, sample, context)
            except Exception as exc:
                # A StageFailure names the step that actually broke, which may
                # differ from the stage the loop is currently on (the sandbox
                # runs entirely under SANDBOX_QUEUED).
                failed_stage = getattr(exc, "stage", stage)
                logger.exception("analysis %s failed at stage %s", analysis.analysis_id, failed_stage)
                _stage(db, analysis, failed_stage, "FAILED", error=str(exc))
                analysis.status = "FAILED"
                analysis.error = f"{failed_stage}: {exc}"
                sample.status = "FAILED"
                db.commit()
                return

        # DNA feature vector (built after static + strings + behavior are available)
        try:
            sample.dna = dna_service.build_dna(
                context.get("static"), context.get("strings"), context.get("behavior_events") or []
            )
        except Exception as exc:  # pragma: no cover - defensive
            logger.warning("dna build failed: %s", exc)

        analysis.status = "COMPLETED"
        analysis.current_stage = "COMPLETED"
        analysis.completed_at = _now()
        sample.status = "COMPLETED"
        db.commit()
        if _PROM_AVAILABLE:
            try:
                ANALYSIS_COUNT.labels(status="completed").inc()
            except Exception:
                pass
        _stage(db, analysis, "COMPLETED", "COMPLETED", detail={"verdict": sample.verdict, "risk": sample.risk_score})
        _timeline(db, analysis, sample, "analysis_completed", f"Analysis completed — verdict {sample.verdict}", severity=sample.risk_level.upper())
    finally:
        db.close()


async def run(analysis_id: int) -> None:
    """Kick off (or join) an analysis run on a background thread."""
    if analysis_id in _running:
        return
    _running.add(analysis_id)
    try:
        await asyncio.to_thread(_run_analysis_sync, analysis_id)
    except BaseException as exc:  # noqa: BLE001 - a background task must fail visibly
        # The task is fire-and-forget, so an exception escaping here would be
        # swallowed by the event loop: the analysis row would read RUNNING
        # forever while every poll shows a spinner that never resolves. A crash
        # *before* the stage loop (opening the sample, committing the first
        # stage) is not covered by the pipeline's own failure path, so record it
        # here — and log it, because the traceback is the only clue to the cause.
        #
        # `BaseException`, not `Exception`: the stage loop guards each stage with
        # `except Exception`, so anything outside that hierarchy — a `SystemExit`
        # from a site-level hook, a `MemoryError` on a starved host — reaches
        # this frame and nothing else. With `except Exception` the analysis
        # stayed RUNNING and the report was never generated.
        logger.exception("analysis %s crashed outside the stage loop", analysis_id)
        _fail_analysis(analysis_id, f"internal error: {type(exc).__name__}: {exc}")
    finally:
        _running.discard(analysis_id)


def _fail_analysis(analysis_id: int, reason: str) -> None:
    """Mark an analysis (and its sample) FAILED if it is still non-terminal.

    Best-effort and crash-safe: it opens its own session so it can run from the
    except path of `run`, and a failure to write the failure must not raise out
    of a background task.
    """
    db = SessionLocal()
    try:
        analysis = db.get(Analysis, analysis_id)
        if analysis is None or analysis.status in TERMINAL_STATUSES:
            return
        analysis.status = "FAILED"
        analysis.error = reason
        analysis.completed_at = _now()
        sample = analysis.sample
        if sample is not None and sample.status not in TERMINAL_STATUSES:
            sample.status = "FAILED"
        db.commit()
    except Exception:  # noqa: BLE001 - must never raise from a task callback
        logger.exception("could not mark analysis %s failed", analysis_id)
    finally:
        db.close()


# Statuses from which an analysis can never advance on its own.
TERMINAL_STATUSES = ("COMPLETED", "FAILED", "CANCELLED")


def recover_stale_analyses(db: Session) -> list[str]:
    """Fail analyses left mid-flight by a crash, kill or restart.

    The pipeline runs on in-process threads (`schedule()` -> `asyncio.to_thread`),
    so nothing can survive the process exiting: any analysis that is not in a
    terminal state at startup is stale and will never advance. Without this, an
    analysis interrupted between `db.commit()` and `schedule()` — exactly what
    the MalwareBazaar import used to do when `schedule()` raised
    `no running event loop` — sits in SUBMITTED forever and the sample shows a
    spinner that never resolves.

    Mirrors `sandbox.recover_stale()`; returns the analysis ids it changed.
    """
    stale = (
        db.query(Analysis)
        .filter(Analysis.status.notin_(TERMINAL_STATUSES))
        .all()
    )
    if not stale:
        return []

    reason = "interrupted by a restart before the analysis finished"
    recovered: list[str] = []
    for analysis in stale:
        analysis.status = "FAILED"
        analysis.error = reason
        analysis.completed_at = _now()
        # Mirror the pipeline's own failure path: a sample whose analysis died
        # must not keep showing SUBMITTED, or the UI spins on it forever.
        sample = analysis.sample
        if sample is not None and sample.status not in TERMINAL_STATUSES:
            sample.status = "FAILED"
        for stage in analysis.stages:
            if stage.status == "RUNNING":
                stage.status = "FAILED"
                stage.error = stage.error or reason
                stage.finished_at = _now()
        recovered.append(analysis.analysis_id)
    db.commit()
    return recovered


def reconcile_sample_statuses(db: Session) -> list[str]:
    """Bring samples back in step with their analyses.

    A sample reads SUBMITTED until its analysis finishes, so any failure path
    that forgets to update it leaves a spinner that never resolves. Only samples
    whose analyses are *all* terminal are touched — a queued re-analysis means
    the sample is legitimately still in flight. Returns the sample ids changed.
    """
    stale = (
        db.query(Sample)
        .filter(Sample.status.notin_(TERMINAL_STATUSES))
        .all()
    )
    fixed: list[str] = []
    for sample in stale:
        analyses = sample.analyses
        if not analyses:
            continue
        if any(a.status not in TERMINAL_STATUSES for a in analyses):
            continue
        # Adopt the newest analysis' outcome, mapped onto the sample vocabulary.
        newest = max(analyses, key=lambda a: a.id)
        sample.status = "COMPLETED" if newest.status == "COMPLETED" else "FAILED"
        fixed.append(sample.sample_id)
    if fixed:
        db.commit()
    return fixed


# --- Celery task wrapper (sync) ---
def run_analysis_task(analysis_id: int) -> None:
    """Sync entry point for Celery workers. Runs the async analysis pipeline."""
    import asyncio
    try:
        loop = asyncio.get_running_loop()
        loop.run_until_complete(run(analysis_id))
    except RuntimeError:
        asyncio.run(run(analysis_id))

def _reset_derived(db: Session, analysis: Analysis) -> dict:
    """Drop the rows the pipeline is about to regenerate for `analysis`.

    Resume re-enters the pipeline for an analysis that already ran, so every
    table the stages *insert* into would either collide or duplicate:

    * `static_results` is unique per analysis, so a second run raised
      `UNIQUE constraint failed: static_results.analysis_id` and killed the
      whole resume — the analysis stayed FAILED with a database error instead of
      an analysis error.
    * `iocs`, `yara_matches`, `attack_observations`, `detections` and
      `behavior_events` have no uniqueness, so a second run would silently
      *double* every finding. A resumed sample would then score higher than the
      same sample analysed once — a data-integrity bug that looks like a
      detection.

    Analyst-authored rows are deliberately kept: timeline entries written by
    hand (`source` other than "analysis") and signed ML predictions are evidence
    of what a human concluded, not derived output, and deleting them would
    destroy work no re-run can recreate.
    """
    from ..models import (
        AttackObservation,
        BehaviorEvent,
        Detection,
        IOC,
        StaticResult,
        TimelineEvent,
        YARAMatch,
    )

    removed: dict[str, int] = {}
    for model, column in (
        (StaticResult, StaticResult.analysis_id),
        (YARAMatch, YARAMatch.analysis_id),
        (IOC, IOC.analysis_id),
        (AttackObservation, AttackObservation.analysis_id),
        (Detection, Detection.analysis_id),
        (BehaviorEvent, BehaviorEvent.analysis_id),
    ):
        count = db.query(model).filter(column == analysis.id).delete(synchronize_session=False)
        removed[model.__tablename__] = count

    # Only machine-written timeline entries: an analyst's note on this analysis
    # must survive a re-run.
    removed["timeline_events"] = (
        db.query(TimelineEvent)
        .filter(TimelineEvent.analysis_id == analysis.id, TimelineEvent.source == "analysis")
        .delete(synchronize_session=False)
    )
    db.commit()
    return removed


# --- Resume a failed analysis in place ---------------------------------------
def resume(analysis_id: int) -> dict:
    """Re-run a FAILED analysis **in place**, keeping its identity and evidence.

    `POST /samples/{id}/reanalyze` mints a *new* analysis, which is right when the
    analyst wants a fresh opinion. It is the wrong tool for a run that died on an
    environmental fault: a sample detonated eleven times would accumulate eleven
    analysis ids for one question, the case timeline fills with near-duplicates,
    and the failed id stays FAILED forever even though the sample is now clean.

    Resume instead resets the row to SUBMITTED and lets the pipeline re-enter.
    Stage records are upserted by name (`_stage`), so completed evidence is
    rewritten with the same result rather than duplicated, and a stage that
    previously FAILED gets a genuine second attempt. The failure that prompted
    the resume is preserved on the stage's own `error` field until it is
    overwritten by the new outcome.

    Returns a small summary so the caller can tell the operator what happened.
    """
    db = SessionLocal()
    try:
        analysis = db.get(Analysis, analysis_id)
        if analysis is None:
            raise ValueError(f"analysis {analysis_id} not found")
        if analysis_id in _running:
            raise ValueError("analysis is already running")
        if analysis.status not in ("FAILED", "RETRY"):
            raise ValueError(
                f"only a FAILED analysis can be resumed (status is {analysis.status})"
            )

        previous = analysis.error or ""
        failed_stages = [s.name for s in analysis.stages if s.status == "FAILED"]
        removed = _reset_derived(db, analysis)

        analysis.status = "SUBMITTED"
        analysis.current_stage = "SUBMITTED"
        analysis.error = ""
        analysis.completed_at = None
        analysis.started_at = None
        sample = analysis.sample
        if sample is not None:
            sample.status = "SUBMITTED"
            sample.risk_score = None
            sample.risk_level = "PENDING"
            sample.verdict = "PENDING"
        db.commit()

        schedule(analysis_id)
        logger.info(
            "resumed analysis %s (previous failure: %s)", analysis.analysis_id, previous[:120]
        )
        return {
            "resumed": True,
            "analysis_id": analysis.analysis_id,
            "previous_error": previous,
            "failed_stages": failed_stages,
            "reset": removed,
        }
    finally:
        db.close()
