"""Operations readiness — one honest answer to "is this deployment healthy?".

`/health` answers a liveness question for a load balancer: is the process up and
can it reach its database. That is the wrong question for an operator, and it was
actively misleading here: the health payload reported `sandbox: true` on a host
whose every detonation failed on SSH, because the check only proved a base image
existed on disk.

This router answers the questions an operator, an auditor or a buyer actually
asks before trusting the platform with evidence:

* **Can every subsystem do its job right now** — not "is it configured", but
  "does it answer". Each check returns a status, a latency and a reason.
* **What is the recent outcome of real work** — analyses completed and failed,
  detonation success rate, mean time to a verdict, and how many runs are sitting
  in a failed state that a resume would fix.
* **Which external providers are currently down** — the circuit breakers from
  `services.resilience`, including how long until the next probe.

Nothing here mutates evidence. The only write is `POST /breakers/reset`, which
clears in-memory failure counters so an operator can retry a provider
immediately instead of waiting out a cooldown.
"""
from __future__ import annotations

import shutil
import time
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func, text
from sqlalchemy.orm import Session

from ..config import settings
from ..database import SessionLocal, get_db
from ..models import Analysis, Role, SandboxRun, User, YARARule
from ..security import get_current_user, require_roles
from ..services import resilience
from ..services import sandbox as sandbox_service

router = APIRouter(prefix="/operations", tags=["operations"])

#: A subsystem that is not configured at all is `optional`, not `down`. An
#: air-gapped deployment with no SMTP is healthy, and calling it broken trains
#: operators to ignore the board.
OK, DEGRADED, DOWN, OPTIONAL = "ok", "degraded", "down", "optional"

_SEVERITY = {OK: 0, OPTIONAL: 1, DEGRADED: 2, DOWN: 3}


def _check(check_id: str, label: str, status: str, detail: str, latency_ms: float | None = None,
           **extra) -> dict:
    return {
        "id": check_id,
        "label": label,
        "status": status,
        "detail": detail,
        "latency_ms": round(latency_ms, 2) if latency_ms is not None else None,
        **extra,
    }


def _database(db: Session) -> dict:
    started = time.perf_counter()
    try:
        db.execute(text("SELECT 1"))
        latency = (time.perf_counter() - started) * 1000
        return _check("database", "Database", OK, "SELECT 1 answered", latency)
    except Exception as exc:  # noqa: BLE001
        return _check("database", "Database", DOWN, f"{type(exc).__name__}: {exc}")


def _storage(db: Session) -> dict:
    started = time.perf_counter()
    try:
        root = settings.storage_dir
        root.mkdir(parents=True, exist_ok=True)
        probe = root / ".write-probe"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
        latency = (time.perf_counter() - started) * 1000
        usage = shutil.disk_usage(str(settings.data_dir))
        free_gb = round(usage.free / (1024**3), 2)
        pct = round(usage.free / usage.total * 100, 1)
        # Below 2 GB free, a detonation's artefacts and a report write can fail
        # mid-run; that is a degraded condition worth showing before it bites.
        status = OK if free_gb >= 2 else DEGRADED
        return _check(
            "storage", "Object storage", status,
            f"writable, {free_gb} GB free ({pct}%)", latency, free_gb=free_gb, pct_free=pct,
        )
    except Exception as exc:  # noqa: BLE001
        return _check("storage", "Object storage", DOWN, f"{type(exc).__name__}: {exc}")


def _yara(db: Session) -> dict:
    started = time.perf_counter()
    try:
        from ..services import yara_engine

        available = yara_engine.engine_available()
        rules = db.query(YARARule).filter(YARARule.enabled.is_(True)).count()
        cache = (yara_engine.cache_info() or {}).get("rule_sets") or {}
        latency = (time.perf_counter() - started) * 1000
        if not available:
            # The engine degrades by design; the platform still analyses, but
            # detection coverage is materially reduced, so this is not "ok".
            return _check("yara", "YARA engine", DEGRADED,
                          f"native library unavailable — {rules} rule(s) loaded but not compiled",
                          latency, rules=rules)
        return _check(
            "yara", "YARA engine", OK,
            f"{rules} enabled rule(s), {cache.get('entries', 0)} compiled set(s) cached",
            latency, rules=rules, cache_entries=cache.get("entries", 0),
        )
    except Exception as exc:  # noqa: BLE001
        return _check("yara", "YARA engine", DOWN, f"{type(exc).__name__}: {exc}")


def _sandbox() -> dict:
    if not settings.sandbox_enabled:
        return _check("sandbox", "Detonation sandbox", OPTIONAL,
                      "disabled by configuration (SANDBOX_ENABLED=false)")
    started = time.perf_counter()
    try:
        pre = sandbox_service.preflight(force=True)
        latency = (time.perf_counter() - started) * 1000
        checks = pre.get("checks", [])
        tight = [c for c in checks if c["detail"].startswith("tight")]
        if pre.get("ok"):
            # Ready. A "tight" host-memory reading is carried in the detail rather
            # than promoted to DEGRADED: the check itself passed, because the
            # detonation path releases the compiled YARA corpus (~1.4 GB) before
            # the driver's own memory gate. Reporting DEGRADED for it made the
            # headline status flap with unrelated host activity — an operator
            # opening a browser is not an incident, and a board that cries wolf
            # on one is a board nobody reads.
            detail = f"{pre.get('backend')} ready"
            if tight:
                detail = f"{detail} — {tight[0]['detail']}"
            return _check("sandbox", "Detonation sandbox", OK, detail, latency, checks=checks)
        return _check("sandbox", "Detonation sandbox", DEGRADED,
                      pre.get("reason") or "not ready", latency, checks=checks)
    except Exception as exc:  # noqa: BLE001
        return _check("sandbox", "Detonation sandbox", DOWN, f"{type(exc).__name__}: {exc}")


def _cache() -> dict:
    """Redis is optional; a deployment without it is not unhealthy.

    Reads the verdict the startup probe cached rather than opening a socket:
    a readiness board that blocks for seconds on a service the platform does not
    require would be the very failure this console exists to surface.
    """
    if not settings.redis_url:
        return _check("cache", "Cache / broker", OPTIONAL, "not configured — in-process fallbacks")
    try:
        from ..services import redis_client

        if redis_client.is_available():
            return _check("cache", "Cache / broker", OK, "pool connected (startup probe)")
        return _check("cache", "Cache / broker", OPTIONAL,
                      "Redis unreachable — in-process fallbacks in use")
    except Exception as exc:  # noqa: BLE001
        return _check("cache", "Cache / broker", OPTIONAL, f"unavailable ({type(exc).__name__})")


def _sentinel() -> dict:
    try:
        from ..services.ml import registry

        status = registry.status()
        if status.get("available"):
            model = (status.get("model") or {}).get("version") or "active"
            return _check("sentinel", "Sentinel ML", OK, f"model {model} loaded",
                          model_version=str(model))
        if not status.get("installed"):
            return _check("sentinel", "Sentinel ML", DEGRADED,
                          status.get("reason") or "no trained model installed",
                          model_version=None)
        return _check("sentinel", "Sentinel ML", DEGRADED,
                      status.get("reason") or "model present but not loadable",
                      model_version=None)
    except Exception as exc:  # noqa: BLE001
        return _check("sentinel", "Sentinel ML", DEGRADED, f"unavailable ({type(exc).__name__})")


def _providers() -> dict:
    states = resilience.all_breakers()
    open_states = [b for b in states if b["state"] == "open"]
    if not states:
        return _check("providers", "External providers", OK,
                      "no provider called yet this session", providers=[])
    if open_states:
        names = ", ".join(b["name"] for b in open_states)
        return _check("providers", "External providers", DEGRADED,
                      f"circuit open: {names}", providers=states)
    return _check("providers", "External providers", OK,
                  f"{len(states)} provider(s) closed", providers=states)


def _outcome_window(db: Session, hours: int) -> dict:
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    rows = (
        db.query(Analysis.status, func.count(Analysis.id))
        .filter(Analysis.created_at >= since)
        .group_by(Analysis.status)
        .all()
    )
    counts = {status: n for status, n in rows}
    total = sum(counts.values())
    completed = counts.get("COMPLETED", 0)
    failed = counts.get("FAILED", 0)
    finished = completed + failed
    return {
        "window_hours": hours,
        "total": total,
        "completed": completed,
        "failed": failed,
        "running": counts.get("RUNNING", 0) + counts.get("SUBMITTED", 0),
        "success_rate": round(completed / finished * 100, 1) if finished else None,
    }


def _durations(db: Session) -> dict:
    rows = (
        db.query(Analysis.started_at, Analysis.completed_at)
        .filter(Analysis.status == "COMPLETED")
        .filter(Analysis.started_at.isnot(None), Analysis.completed_at.isnot(None))
        .order_by(Analysis.completed_at.desc())
        .limit(50)
        .all()
    )
    spans = [
        (completed - started).total_seconds()
        for started, completed in rows
        if completed and started and completed > started
    ]
    if not spans:
        return {"samples": 0, "mean_s": None, "p95_s": None}
    spans.sort()
    idx = min(len(spans) - 1, int(round(0.95 * (len(spans) - 1))))
    return {
        "samples": len(spans),
        "mean_s": round(sum(spans) / len(spans), 1),
        "p95_s": round(spans[idx], 1),
    }


def _detonations(db: Session) -> dict:
    since = datetime.now(timezone.utc) - timedelta(days=7)
    rows = (
        db.query(SandboxRun.status, func.count(SandboxRun.id))
        .filter(SandboxRun.created_at >= since)
        .group_by(SandboxRun.status)
        .all()
    )
    counts = {status: n for status, n in rows}
    completed = counts.get("COMPLETED", 0)
    failed = counts.get("FAILED", 0)
    finished = completed + failed
    return {
        "window_days": 7,
        "completed": completed,
        "failed": failed,
        "success_rate": round(completed / finished * 100, 1) if finished else None,
    }


@router.get("/readiness")
def readiness(
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    """Subsystem-by-subsystem readiness plus recent outcome metrics."""
    checks = [
        _database(db),
        _storage(db),
        _yara(db),
        _sandbox(),
        _cache(),
        _sentinel(),
        _providers(),
    ]

    # Overall health is decided by the subsystems the platform *requires*.
    # An optional subsystem (no Redis, no SMTP) must never make a fully working
    # deployment read as degraded — that trains operators to ignore the board,
    # which is worse than not having one.
    required = [c for c in checks if c["status"] != OPTIONAL]
    worst = max(required, key=lambda c: _SEVERITY[c["status"]]) if required else checks[0]
    overall = worst["status"]
    attention = [c for c in checks if c["status"] in (DEGRADED, DOWN)]

    failed_runs = (
        db.query(Analysis)
        .filter(Analysis.status == "FAILED")
        .order_by(Analysis.created_at.desc())
        .limit(10)
        .all()
    )

    return {
        "status": overall,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "version": settings.version,
        "environment": {
            "database": settings.database_url.split("://")[0],
            "sandbox_backend": settings.sandbox_backend,
            "execution_mode": settings.analysis_execution_mode,
            "offline": not bool(settings.malwarebazaar_api_key),
        },
        "checks": checks,
        "attention": [{"id": c["id"], "status": c["status"], "detail": c["detail"]} for c in attention],
        "outcome": {
            "analyses_24h": _outcome_window(db, 24),
            "analyses_7d": _outcome_window(db, 24 * 7),
            "durations": _durations(db),
            "detonations_7d": _detonations(db),
        },
        # A FAILED analysis is only actionable if the operator can see it and
        # retry it; listing the ids turns the metric into a to-do list.
        "resumable": [
            {
                "analysis_id": a.analysis_id,
                "sample_id": a.sample.sample_id if a.sample else None,
                "error": (a.error or "")[:240],
                "created_at": a.created_at.isoformat() if a.created_at else None,
            }
            for a in failed_runs
        ],
    }


@router.get("/breakers")
def breakers(_: User = Depends(get_current_user)):
    """Circuit-breaker state for every external provider touched this session."""
    return {"breakers": resilience.all_breakers()}


@router.post("/breakers/reset")
def reset_breakers(
    _: User = Depends(require_roles(Role.SOC_MANAGER)),
):
    """Clear breaker state so a recovered provider is retried immediately."""
    resilience.reset_all()
    return {"reset": True, "breakers": resilience.all_breakers()}
