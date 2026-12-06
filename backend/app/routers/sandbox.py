"""Sandbox API — backend status, detonation inspection and live streaming.

The WebSocket endpoint is the live "watching our sample get checked" engine
and speaks a small typed protocol rendered by the consoles (full-screen lab
and the embeddable panel):

    {"type":"meta", "run":{...}, "sample":{...}|null}   once, on connect
    {"type":"phase", "phase":"process|files|network|registry", "offset_ms":n}
    {"type":"event", ...}                                one normalized event
    {"type":"heartbeat", "phase":..., "offset_ms":n}
    {"type":"done", "status":..., "run":{...}, "summary":{...}}   at the end

`view=live` polls the DB while a run is still RUNNING; `view=replay` (default)
replays stored events with a natural cadence scaled by `?speed=`. The client
can pause/resume/change speed by sending "pause" | "resume" | "speed:<n>".
"""
from __future__ import annotations

import asyncio
import json
import logging
import random
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from starlette.websockets import WebSocketState

from ..config import settings
from ..database import SessionLocal, get_db
from ..models import BehaviorEvent, Sample, SandboxRun, User
from ..schemas import BehaviorEventOut, SandboxRunOut
from ..security import decode_token, get_current_user, get_media_user
from ..services import sandbox as sandbox_service
from ..services.idgen import next_id
from ..services.sandbox import status as get_sandbox_status

try:
    from ..middleware.metrics import SANDBOX_RUNS
    _PROM_AVAILABLE = True
except ImportError:
    _PROM_AVAILABLE = False

logger = logging.getLogger("smahg.sandbox.api")

router = APIRouter(prefix="/sandbox", tags=["sandbox"])

# Active WebSocket connections per run_id: {run_id: set[WebSocket]}
_active_ws: dict[str, set[WebSocket]] = {}

# The event loop the app runs on. Detonation happens on worker threads, so
# pushing to a WebSocket from there must go through `run_coroutine_threadsafe`
# against this loop — `asyncio.get_event_loop()` in a thread is a different
# (and usually closed) loop, which is why live pushes used to vanish silently.
_main_loop: asyncio.AbstractEventLoop | None = None


def set_main_loop(loop: asyncio.AbstractEventLoop | None) -> None:
    global _main_loop
    _main_loop = loop


def broadcast(run_id: str, payload: dict) -> None:
    """Thread-safe push of one message to every client watching this run."""
    sockets = list(_active_ws.get(run_id, set()))
    if not sockets:
        return
    loop = _main_loop
    if loop is None or loop.is_closed():
        return
    for ws in sockets:
        try:
            asyncio.run_coroutine_threadsafe(ws.send_json(payload), loop)
        except Exception:  # noqa: BLE001 - a dead socket must not stop the run
            pass


# Map normalized event type -> coarse lifecycle phase shown in the console.
_PHASE_BY_TYPE: dict[str, str] = {
    "process_created": "process",
    "process_attempt": "process",
    "sample_staged": "process",
    "sample_missing": "process",
    "sandbox_error": "process",
    "file_opened": "files",
    "file_written": "files",
    "file_deleted": "files",
    "file_renamed": "files",
    "dir_created": "files",
    "archive_extract": "files",
    "archive_extract_failed": "files",
    "network_socket": "network",
    "network_connect": "network",
    "network_send": "network",
    "network_recv": "network",
    "network_dns": "network",
    "registry_write": "registry",
}

_TERMINAL = {"COMPLETED", "FAILED", "SKIPPED"}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime | None) -> str:
    return dt.isoformat() if dt is not None else ""


def _find_recording(run_dir: Path) -> str:
    """Return the screen recording's real file name, or "".

    VirtualBox appends the screen index, so asking it for `recording.webm`
    actually produces `recording-screen0.webm`. Matching the exact name finds
    nothing, which is why a finished detonation used to offer no video to
    download. Resolve by pattern instead.
    """
    try:
        for pattern in ("recording*.webm", "recording*.mp4", "*.webm", "*.mp4"):
            for hit in sorted(run_dir.glob(pattern)):
                if hit.stat().st_size > 0:
                    return hit.name
    except OSError:
        pass
    return ""


def _run_meta(run: SandboxRun) -> dict:
    # Discover screenshots from run dir: the canonical before/after pair plus
    # any per-artifact shots the Windows driver saved during archive runs
    # (screenshot_before_a1.png, screenshot_after_a1.png, ...) and the periodic
    # `frame_*.png` captures sampled live from the VM framebuffer.
    screenshots: list[str] = []
    video = ""
    run_dir = settings.sandbox_workdir / "runs" / run.run_id
    if run_dir.exists():
        pngs = sorted(p.name for p in run_dir.glob("*.png"))
        # Before/after shots first (most meaningful), then the frame timeline.
        screenshots.extend([p for p in pngs if not p.startswith("frame_")])
        screenshots.extend([p for p in pngs if p.startswith("frame_")])
        video = _find_recording(run_dir)
    else:
        for name in ("screenshot_before.png", "screenshot_after.png"):
            tmp = Path(tempfile.gettempdir()) / f"smahg-win-{run.run_id}-{name}"
            if tmp.exists():
                screenshots.append(name)
    return {
        "run_id": run.run_id,
        "backend": run.backend,
        "vm_name": run.vm_name,
        "status": run.status,
        "created_at": _iso(run.created_at),
        "timeout_seconds": run.timeout_seconds,
        "started_at": _iso(run.started_at),
        "finished_at": _iso(run.finished_at),
        "duration_ms": run.duration_ms,
        "exit_code": run.exit_code,
        "process_count": run.process_count,
        "file_event_count": run.file_event_count,
        "network_event_count": run.network_event_count,
        "artifacts": run.artifacts or None,
        "screenshots": screenshots,
        "video": video,
        "has_evidence": bool(screenshots or video or run.artifacts),
        "baseline": _baseline_meta(run),
        "vrde_port": run.vrde_port,
        "error": run.error,
    }


def _baseline_meta(run: SandboxRun) -> dict:
    """Baseline-subtraction summary for a finished run (empty while pending)."""
    if run.baseline:
        return run.baseline
    try:
        from ..services.sandbox import baseline as baseline_service

        profile, key = baseline_service.for_run(run, run.backend)
        return {**baseline_service.describe(profile), "scope_key": key}
    except Exception:  # noqa: BLE001 - metadata must never break the endpoint
        return {"active": False, "source": "none"}


def _sample_meta(run: SandboxRun) -> dict | None:
    s = run.sample
    if s is None:
        return None
    return {
        "filename": s.filename,
        "sha256": s.sha256,
        "status": s.status,
        "verdict": s.verdict,
        "risk_score": s.risk_score,
    }


def _event_payload(ev: BehaviorEvent) -> dict:
    return {
        "type": "event",
        "id": ev.id,
        "event_type": ev.event_type,
        "source": ev.source,
        "process": ev.process,
        "pid": ev.pid,
        "parent_pid": ev.parent_pid,
        "command_line": ev.command_line,
        "target": ev.target,
        "severity": ev.severity,
        "confidence": ev.confidence,
        "detail": ev.detail or {},
        "timestamp": _iso(ev.timestamp),
    }


def _cadence(speed: float) -> float:
    """Comfortable per-event tempo. `speed` scales it (speed=2 -> 2x faster)."""
    base = 0.16 / max(0.25, speed)
    jitter = random.uniform(0.55, 1.45)
    return max(0.03, base * jitter)


@router.get("/status")
def sandbox_status(_: User = Depends(get_current_user)):
    """Which detonation backends are available and which one is selected."""
    return get_sandbox_status()


@router.get("/runs")
def list_runs(
    limit: int = Query(25, ge=1, le=100),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    """Recent detonations with the sample they executed — feeds the lab picker."""
    runs = db.query(SandboxRun).order_by(SandboxRun.id.desc()).limit(limit).all()
    return {"count": len(runs), "runs": [_run_summary(r) for r in runs]}


def _run_summary(run: SandboxRun) -> dict:
    return {"run": _run_meta(run), "sample": _sample_meta(run)}


class SandboxHistoryDeleteIn(BaseModel):
    """Run ids an analyst chose to remove from detonation history."""

    run_ids: list[str] = Field(default_factory=list)


def _audit_history_delete(
    db: Session, user: User, deleted: list[str], skipped: list[dict]
) -> None:
    from ..services.audit import audit as audit_log

    audit_log(
        db,
        user,
        "sandbox_history_delete",
        "sandbox",
        ",".join(deleted) if len(deleted) <= 5 else f"{len(deleted)} runs",
        {"deleted": deleted, "skipped": skipped},
    )


@router.delete("/runs/{run_id}")
def delete_sandbox_run(
    run_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Permanently delete one finished detonation and its evidence.

    The operator chooses what to keep: deleting a run removes its stored
    behaviour events, run directory (screenshots, video, artifacts, dumps),
    host-temp captures and disposable VM clone. RUNNING/QUEUED runs are
    refused with 409 — their worker still owns the row and the clone.
    """
    run = db.query(SandboxRun).filter(SandboxRun.run_id == run_id).first()
    if run is None:
        raise HTTPException(status_code=404, detail="Sandbox run not found")
    try:
        result = sandbox_service.delete_run(db, run)
    except sandbox_service.RunNotDeletableError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    _audit_history_delete(db, user, result["deleted"], result["skipped"])
    return result


@router.post("/runs/delete")
def delete_sandbox_runs(
    payload: SandboxHistoryDeleteIn,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Bulk-delete selected detonation runs, skipping active or unknown ones.

    A single active run in the selection must not block the rest: the finished
    runs the analyst chose are removed, and every skipped id is reported with
    the reason so the interface can explain exactly what stayed.
    """
    requested = list(dict.fromkeys(rid.strip() for rid in payload.run_ids if rid.strip()))
    if not requested:
        raise HTTPException(status_code=400, detail="Select at least one run to delete")
    if len(requested) > 200:
        raise HTTPException(status_code=400, detail="At most 200 runs can be deleted at once")

    deleted: list[str] = []
    skipped: list[dict] = []
    deleted_events = 0
    removed_dirs = 0
    removed_vms: list[str] = []
    freed_bytes = 0

    for run_id in requested:
        run = db.query(SandboxRun).filter(SandboxRun.run_id == run_id).first()
        if run is None:
            skipped.append({"run_id": run_id, "reason": "run not found"})
            continue
        try:
            result = sandbox_service.delete_run(db, run)
        except sandbox_service.RunNotDeletableError as exc:
            skipped.append({"run_id": run_id, "reason": str(exc)})
            continue
        except Exception as exc:  # noqa: BLE001 - one bad run must not sink the batch
            db.rollback()
            logger.exception("bulk history delete failed for %s", run_id)
            skipped.append(
                {"run_id": run_id, "reason": f"{type(exc).__name__}: {exc}"}
            )
            continue
        deleted.extend(result["deleted"])
        deleted_events += result["deleted_events"]
        removed_dirs += result["removed_run_dirs"]
        removed_vms.extend(result["removed_vms"])
        freed_bytes += result["freed_bytes"]

    if deleted:
        _audit_history_delete(db, user, deleted, skipped)
    return {
        "deleted": deleted,
        "skipped": skipped,
        "deleted_events": deleted_events,
        "removed_run_dirs": removed_dirs,
        "removed_vms": removed_vms,
        "freed_bytes": freed_bytes,
    }


def _run_detonation_background(run_id: str, sample_id: int, filename: str, mime_type: str, user_name: str, fast: bool = False):
    """Background task that performs the actual detonation and persists telemetry."""
    from ..database import SessionLocal
    from ..services.audit import audit as audit_log

    # Announce ownership before touching the row, so an unfinalised run can be
    # identified while this process is still alive (see `reconcile_abandoned`).
    sandbox_service.register_worker(run_id)
    db = SessionLocal()
    try:
        run = db.query(SandboxRun).filter(SandboxRun.run_id == run_id).first()
        if run is None:
            return
        sample = db.get(Sample, sample_id)
        if sample is None:
            return

        # In fast mode, override backend selection to force Docker for speed
        if fast and run.backend != "docker":
            run.backend = "docker"
            db.commit()

        result = sandbox_service.detonate(db, run, b"", filename, mime_type)
        if not result.get("skipped"):
            sandbox_service.normalize(db, run, result)

        # Dispatch webhook on completion
        try:
            from ..services.webhook_events import dispatch_webhook
            from ..tenancy import current_org_id
            org_id = current_org_id()
            if org_id:
                event = "sandbox.run.completed" if run.status == "COMPLETED" else "sandbox.run.failed"
                dispatch_webhook(org_id, event, {
                    "run_id": run.run_id,
                    "sample_id": sample.sample_id if sample else None,
                    "status": run.status,
                    "backend": run.backend,
                }, db=db)
        except Exception:
            pass

        # `audit()` expects a User ORM object (it reads `.id`/`.username`) —
        # passing the raw username string here used to crash with
        # "'str' object has no attribute 'id'" *after* a successful
        # detonation, flipping completed runs to FAILED in the except block.
        triggering_user = (
            db.query(User).filter(User.username == user_name).first()
        )
        audit_log(db, triggering_user, "sandbox_detonate", "sandbox", run.run_id,
                  {"sample": sample.sample_id if sample else "unknown",
                   "backend": run.backend,
                   "artifacts": len(run.artifacts or [])})
    except BaseException as exc:  # noqa: BLE001 - a run must always be finalised
        # `except Exception` is not sufficient here, and that is not theoretical:
        # a `SystemExit` raised by a site-level hook (or a `MemoryError` on a
        # starved host) passes straight through every `except Exception` in the
        # driver and this service, kills this thread, and leaves the run row at
        # RUNNING — with `finished_at=None` and no error — until the next
        # restart. Catching it costs nothing and turns a silently orphaned run
        # into a recorded failure that names the exception type.
        logger.exception("background detonation failed for run %s: %s", run_id, exc)
        try:
            run = db.query(SandboxRun).filter(SandboxRun.run_id == run_id).first()
            if run is not None and run.status not in _TERMINAL:
                run.status = "FAILED"
                run.error = f"background detonation error: {type(exc).__name__}: {exc}"
                run.finished_at = run.finished_at or datetime.now(timezone.utc)
                db.commit()
        except Exception:  # noqa: BLE001 - recording the failure must not raise
            logger.warning("could not mark run %s FAILED", run_id, exc_info=True)
        if _PROM_AVAILABLE:
            try:
                SANDBOX_RUNS.labels(status="failed").inc()
            except Exception:
                pass
    finally:
        sandbox_service.unregister_worker(run_id)
        db.close()


@router.post("/detonate/{sample_ref}", status_code=201)
def detonate_now(
    sample_ref: str,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    fast: bool = Query(False, description="Fast scan: short timeout, Docker-only, quick verdict"),
):
    """Detonate a sample immediately — a fresh, isolated run you can watch live.

    Runs the selected backend (Docker now; VM backends when provisioned) and
    persists the run + telemetry so the lab console can stream it in real time.
    Archive samples are extracted inside the sandbox and each artifact is
    detonated and scored per-file.

    **Fast scan mode** (`fast=true`):
    - Uses Docker backend only (fastest startup, skips VM checks)
    - Short timeout (10s instead of configured default)
    - Returns immediately with status=RUNNING so the client can connect to the
      WebSocket stream and watch telemetry arrive live.

    Normal detonation returns immediately with status=RUNNING as well.
    """
    sample = (
        db.query(Sample)
        .filter((Sample.sample_id == sample_ref) | (Sample.sha256 == sample_ref))
        .first()
    )
    if sample is None:
        raise HTTPException(status_code=404, detail="Sample not found")

    if fast:
        # Fast scan: always prefer Docker backend for quickest turnaround
        selected = "docker"
        timeout = 10  # 10-second timeout for quick scans
    else:
        selected = sandbox_service.pick_backend() or "none"
        timeout = settings.sandbox_timeout_seconds

    run = SandboxRun(
        run_id=next_id(db, "SANDBOX_RUN", "SBX"),
        analysis_id=None,
        sample_id=sample.id,
        backend=selected,
        status="QUEUED",
        timeout_seconds=timeout,
    )
    db.add(run)
    db.commit()
    db.refresh(run)

    # Launch the actual detonation in a background thread so this endpoint can
    # return immediately. The client then connects to the WebSocket stream and
    # watches telemetry arrive live while the run status is RUNNING.
    import threading
    run.status = "RUNNING"
    db.commit()
    if _PROM_AVAILABLE:
        try:
            SANDBOX_RUNS.labels(status="started").inc()
        except Exception:
            pass
    thread = threading.Thread(
        target=_run_detonation_background,
        args=(run.run_id, sample.id, sample.filename, sample.mime_type, user.username, fast),
        daemon=True,
    )
    thread.start()

    return {
        "run": _run_meta(run),
        "sample": _sample_meta(run),
        "artifacts": [],
    }


@router.get("/runs/{run_id}", response_model=SandboxRunOut)
def run_detail(
    run_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    run = db.query(SandboxRun).filter(SandboxRun.run_id == run_id).first()
    if run is None:
        raise HTTPException(status_code=404, detail="Sandbox run not found")
    return run


@router.get("/runs/{run_id}/events", response_model=list[BehaviorEventOut])
def run_events(
    run_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    run = db.query(SandboxRun).filter(SandboxRun.run_id == run_id).first()
    if run is None:
        raise HTTPException(status_code=404, detail="Sandbox run not found")
    return (
        db.query(BehaviorEvent)
        .filter(BehaviorEvent.run_id == run.id)
        .order_by(BehaviorEvent.id.asc())
        .all()
    )


@router.post("/runs/{run_id}/baseline")
def promote_baseline(
    run_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Learn a behavioural baseline from this run's stored events.

    A *control* detonation — a clean run with no sample, or any run an analyst
    trusts to represent the machine's own background activity — is promoted to
    the baseline for this execution scope (backend + base VM + image). Every
    later run on the same scope has these "operating system doing OS things"
    events subtracted, so the report shows the sample's behaviour instead of
    TrustedInstaller/WinSxS servicing noise.

    Baselines are keyed to the environment, so re-imaging the VM produces a new
    scope and the stale profile is ignored automatically.
    """
    from ..services.sandbox import baseline as baseline_service

    run = db.query(SandboxRun).filter(SandboxRun.run_id == run_id).first()
    if run is None:
        raise HTTPException(status_code=404, detail="Sandbox run not found")
    rows = (
        db.query(BehaviorEvent)
        .filter(BehaviorEvent.run_id == run.id)
        .order_by(BehaviorEvent.id.asc())
        .all()
    )
    if not rows:
        raise HTTPException(
            status_code=400,
            detail="This run has no stored events to learn a baseline from",
        )
    events = [
        {"event_type": r.event_type, "process": r.process, "target": r.target}
        for r in rows
    ]
    key = baseline_service.scope_key(
        run.backend, run.vm_name, settings.sandbox_vm_base_image
    )
    profile = baseline_service.build_baseline(events, source="learned")
    baseline_service.save(key, profile)

    from ..services.audit import audit as audit_log

    audit_log(
        db,
        user.username,
        "sandbox_baseline_promote",
        "sandbox",
        run.run_id,
        {"scope_key": key, "signatures": len(profile.get("counts") or {})},
    )
    return {"scope_key": key, "baseline": baseline_service.describe(profile)}


async def _send(ws: WebSocket, payload: dict) -> bool:
    """Send JSON unless the socket is gone. Returns False when it went nowhere.

    A browser that navigates away or unmounts closes the socket underneath us.
    The next `send_json` then raises `RuntimeError: Cannot call "send" once a
    close message has been sent` — not a `WebSocketDisconnect`, so it used to
    escape the handler and be logged as an ASGI application exception on every
    disconnect. Callers treat False as "client gone" and stop streaming.
    """
    if ws.client_state is not WebSocketState.CONNECTED:
        return False
    try:
        await ws.send_json(payload)
        return True
    except (WebSocketDisconnect, RuntimeError):
        return False


async def _stream_replay(
    ws: WebSocket,
    db: Session,
    run: SandboxRun,
    paused: asyncio.Event,
    speed_holder: dict,
    offset: dict,
) -> None:
    """Paced playback of persisted events — a watchable "detonation movie"."""
    events = (
        db.query(BehaviorEvent)
        .filter(BehaviorEvent.run_id == run.id)
        .order_by(BehaviorEvent.id.asc())
        .all()
    )
    last_phase: str | None = None
    for ev in events:
        phase = _PHASE_BY_TYPE.get(ev.event_type)
        if phase and phase != last_phase:
            last_phase = phase
            if not await _send(ws, {"type": "phase", "phase": phase, "offset_ms": round(offset["ms"])}):
                return  # client disconnected
        cadence = await _pace(ws, paused, speed_holder)
        if cadence is None:
            return  # client disconnected
        offset["ms"] += cadence * 1000
        if not await _send(ws, _event_payload(ev)):
            return


async def _stream_live(
    ws: WebSocket,
    db: Session,
    run: SandboxRun,
    paused: asyncio.Event,
    speed_holder: dict,
    offset: dict,
) -> None:
    """Watch a still-running detonation: poll the DB for newly persisted events."""
    last_id = 0
    last_phase: str | None = None
    while True:
        db.expire_all()
        run = db.query(SandboxRun).filter(SandboxRun.run_id == run.run_id).first()
        events = (
            db.query(BehaviorEvent)
            .filter(BehaviorEvent.run_id == run.id, BehaviorEvent.id > last_id)
            .order_by(BehaviorEvent.id.asc())
            .all()
        )
        for ev in events:
            phase = _PHASE_BY_TYPE.get(ev.event_type)
            if phase and phase != last_phase:
                last_phase = phase
                if not await _send(ws, {"type": "phase", "phase": phase, "offset_ms": round(offset["ms"])}):
                    return
            cadence = await _pace(ws, paused, speed_holder)
            if cadence is None:
                return
            offset["ms"] += cadence * 1000
            if not await _send(ws, _event_payload(ev)):
                return
            last_id = ev.id
        if run.status in _TERMINAL:
            return
        await asyncio.sleep(1.0)


async def _pace(ws: WebSocket, paused: asyncio.Event, speed_holder: dict) -> float | None:
    """Respect pause + speed controls. Returns cadence (s) or None if disconnected."""
    while paused.is_set():
        await asyncio.sleep(0.08)
    if ws.client_state is not WebSocketState.CONNECTED:
        return None
    try:
        cadence = _cadence(speed_holder["speed"])
        await asyncio.sleep(cadence)
        return cadence
    except Exception:
        return None


@router.websocket("/runs/{run_id}/stream")
async def run_event_stream(
    websocket: WebSocket,
    run_id: str,
    speed: float = Query(1.0, ge=0.25, le=4.0),
    view: str = Query("replay", pattern="^(replay|live)$"),
    token: str | None = Query(None, description="JWT (browsers cannot set WS headers)"),
):
    """Stream sandbox behavior events in real-time via WebSocket.

    Authenticated with the same JWT as the REST API, passed as `?token=` because
    the browser WebSocket API cannot set an `Authorization` header.
    """
    # ---- authenticate before upgrading ------------------------------------
    raw = token or websocket.headers.get("authorization", "").removeprefix("Bearer ").strip()
    try:
        if not raw:
            raise ValueError("no token")
        payload = decode_token(raw)
        db0 = SessionLocal()
        try:
            user = db0.get(User, int(payload["sub"]))
        finally:
            db0.close()
        if user is None or not user.is_active:
            raise ValueError("inactive user")
    except Exception as exc:  # noqa: BLE001
        logger.warning("sandbox stream rejected for run %s: %s", run_id, exc)
        await websocket.close(code=1008, reason="unauthorized")
        return

    await websocket.accept()
    _active_ws.setdefault(run_id, set()).add(websocket)

    db = SessionLocal()
    paused = asyncio.Event()
    speed_holder: dict = {"speed": speed}

    async def _control() -> None:
        """Read client controls: "pause" | "resume" | "speed:<n>"."""
        try:
            while True:
                msg = await websocket.receive_text()
                text = (msg or "").strip().lower()
                if text == "pause":
                    paused.set()
                elif text == "resume":
                    paused.clear()
                elif text.startswith("speed:"):
                    try:
                        speed_holder["speed"] = min(4.0, max(0.25, float(text.split(":", 1)[1])))
                    except ValueError:
                        pass
        except Exception:
            pass

    control_task = asyncio.create_task(_control())
    offset = {"ms": 0}
    try:
        run = db.query(SandboxRun).filter(SandboxRun.run_id == run_id).first()
        if run is None:
            await _send(websocket, {"type": "error", "detail": "Sandbox run not found"})
            await websocket.close()
            return

        if not await _send(websocket, {"type": "meta", "run": _run_meta(run), "sample": _sample_meta(run)}):
            return

        # A run that is still in flight is always streamed live, whatever the
        # client asked for. `view=replay` on a running run used to replay the
        # (then empty) stored events and immediately send `done`, so the console
        # said "finished" while the detonation was still going.
        if run.status not in _TERMINAL:
            await _stream_live(websocket, db, run, paused, speed_holder, offset)
        else:
            await _stream_replay(websocket, db, run, paused, speed_holder, offset)

        db.refresh(run)
        await _send(websocket, {"type": "done", "run": _run_meta(run), "summary": _summary(run)})
    except WebSocketDisconnect:
        pass
    finally:
        control_task.cancel()
        _active_ws.get(run_id, set()).discard(websocket)
        db.close()
        try:
            await websocket.close()
        except Exception:
            pass


def _summary(run: SandboxRun) -> dict:
    return {
        "status": run.status,
        "backend": run.backend,
        "duration_ms": run.duration_ms,
        "exit_code": run.exit_code,
        "process_count": run.process_count,
        "file_event_count": run.file_event_count,
        "network_event_count": run.network_event_count,
        "has_events": (run.process_count + run.file_event_count + run.network_event_count) > 0,
    }


@router.get("/runs/{run_id}/screenshots/{name}")
def download_screenshot(
    run_id: str,
    name: str,
    db: Session = Depends(get_db),
    _: User = Depends(get_media_user),
):
    """Serve a detonation screenshot / live frame (before, after, frame_0001, …).

    Authenticated via `get_media_user` so the browser can load it directly in an
    `<img>` (the JWT travels as `?token=`).
    """
    run = db.query(SandboxRun).filter(SandboxRun.run_id == run_id).first()
    if run is None:
        raise HTTPException(status_code=404, detail="Sandbox run not found")
    safe = _safe_media_name(name, ".png")
    run_dir = settings.sandbox_workdir / "runs" / run_id
    fpath = run_dir / safe
    if not fpath.exists():
        # Also check /tmp for VM-collected screenshots
        import tempfile
        fpath = Path(tempfile.gettempdir()) / f"smahg-win-{run_id}-{safe}"
    if not fpath.exists():
        raise HTTPException(status_code=404, detail="Screenshot not found")
    return FileResponse(
        str(fpath),
        media_type="image/png",
        filename=f"{run_id}_{safe}",
    )


@router.get("/runs/{run_id}/video")
def download_video(
    run_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(get_media_user),
):
    """Stream/download the detonation screen recording (WebM).

    Recorded host-side by VirtualBox (`videocap`) for the whole run — the
    "download the analysis video" deliverable.
    """
    run = db.query(SandboxRun).filter(SandboxRun.run_id == run_id).first()
    if run is None:
        raise HTTPException(status_code=404, detail="Sandbox run not found")
    run_dir = settings.sandbox_workdir / "runs" / run_id
    name = _find_recording(run_dir)
    if name:
        media = "video/mp4" if name.lower().endswith(".mp4") else "video/webm"
        return FileResponse(str(run_dir / name), media_type=media, filename=f"{run_id}_{name}")
    raise HTTPException(
        status_code=404,
        detail="No screen recording for this run (video capture disabled or the run failed)",
    )


@router.get("/runs/{run_id}/frames")
def list_frames(
    run_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    """List live framebuffer frames captured during a run.

    Returns filenames sorted newest-first so the UI can poll for the latest
    desktop view without re-downloading the whole timeline.
    """
    run = db.query(SandboxRun).filter(SandboxRun.run_id == run_id).first()
    if run is None:
        raise HTTPException(status_code=404, detail="Sandbox run not found")
    run_dir = settings.sandbox_workdir / "runs" / run_id
    frames: list[dict] = []
    if run_dir.exists():
        for p in sorted(run_dir.glob("frame_*.png"), key=lambda x: x.stat().st_mtime, reverse=True):
            frames.append({"name": p.name, "size": p.stat().st_size, "mtime": p.stat().st_mtime})
    return {"count": len(frames), "frames": frames}


@router.get("/runs/{run_id}/desktop")
def desktop_info(
    run_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    """Connection details for the live interactive desktop of a running VM.

    Returns the VRDE (RDP) port when the run used the Windows VirtualBox
    backend and VRDE was enabled. Analysts can connect their RDP client to
    ``localhost:<port>`` while the run is active. Also returns the latest
    framebuffer frame for a quick preview without an RDP client.
    """
    run = db.query(SandboxRun).filter(SandboxRun.run_id == run_id).first()
    if run is None:
        raise HTTPException(status_code=404, detail="Sandbox run not found")
    run_dir = settings.sandbox_workdir / "runs" / run_id
    latest_frame = ""
    if run_dir.exists():
        frames = sorted(run_dir.glob("frame_*.png"), key=lambda x: x.stat().st_mtime, reverse=True)
        if frames:
            latest_frame = frames[0].name
    return {
        "run_id": run.run_id,
        "status": run.status,
        "backend": run.backend,
        "vrde_enabled": run.vrde_port is not None,
        "vrde_port": run.vrde_port,
        "vrde_host": "127.0.0.1",
        "latest_frame": latest_frame,
    }


@router.get("/runs/{run_id}/evidence")
def download_evidence_bundle(
    run_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(get_media_user),
):
    """Download everything the run produced as one ZIP (evidence bundle).

    Contains `evidence.json`, the normalized behavior events, the screen
    recording, every screenshot/live frame and the extracted artifacts — so an
    analyst can archive or hand off a detonation in one click.
    """
    import io
    import zipfile

    run = db.query(SandboxRun).filter(SandboxRun.run_id == run_id).first()
    if run is None:
        raise HTTPException(status_code=404, detail="Sandbox run not found")
    run_dir = settings.sandbox_workdir / "runs" / run_id
    if not run_dir.exists():
        raise HTTPException(status_code=404, detail="Run directory not found")

    events = (
        db.query(BehaviorEvent)
        .filter(BehaviorEvent.run_id == run.id)
        .order_by(BehaviorEvent.id.asc())
        .all()
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "manifest.json",
            json.dumps(
                {
                    "run": _run_meta(run),
                    "sample": _sample_meta(run),
                    "summary": _summary(run),
                },
                indent=2,
                default=str,
            ),
        )
        zf.writestr(
            "events.json",
            json.dumps([_event_payload(e) for e in events], indent=2, default=str),
        )
        for path in sorted(run_dir.rglob("*")):
            if not path.is_file():
                continue
            rel = path.relative_to(run_dir).as_posix()
            # Skip the bulky inputs we already account for in the manifest.
            if rel in ("agent.ps1", "run_interactive.bat", "run_task.ps1"):
                continue
            try:
                zf.write(path, f"run/{rel}")
            except OSError:
                continue
    buf.seek(0)
    return StreamingResponse(
        buf,
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{run_id}_evidence.zip"'},
    )


def _safe_media_name(name: str, must_end: str) -> str:
    """Reject traversal and unexpected extensions for media downloads."""
    safe = name.replace("..", "").replace("/", "").replace("\\", "").strip()
    if not safe or not safe.lower().endswith(must_end):
        raise HTTPException(status_code=400, detail=f"Only {must_end} files supported")
    return safe