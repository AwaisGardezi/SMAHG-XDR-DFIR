"""Sandbox service — orchestration layer between the analyzer and backends.

Public surface used by the analyzer / API:
    status(), pick_backend(), backend_available()
    create_run(db, analysis, sample)
    detonate(db, run, data, filename, mime_type)
    normalize(db, run, result)

The analyzer drives the SANDBOX_QUEUED -> SANDBOX_RUNNING ->
BEHAVIOR_PROCESSING stages; the sandbox stages are SKIPPED only when no
detonation backend is actually available on this host.
"""
from __future__ import annotations

import logging
import shutil
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy.orm import Session

from ...config import settings
from ...database import SessionLocal
from ...models import Analysis, BehaviorEvent, Sample, SandboxRun
from ...services import s3_storage as storage
from ...services.idgen import next_id
from . import telemetry
from . import baseline as baseline_service
from .driver import drivers, pick, probe
from .local_driver import LocalDriver
from .vm_driver import QemuDriver, VboxDriver
from .windows_driver import WindowsVBoxDriver

logger = logging.getLogger("smahg.sandbox")

# Register built-in drivers.
from . import driver as _driver_registry

_driver_registry.register(LocalDriver())
_driver_registry.register(QemuDriver())
_driver_registry.register(VboxDriver())
_driver_registry.register(WindowsVBoxDriver())


# ---------------------------------------------------------------------------
# Worker liveness — a run must never be left claiming to be RUNNING.
# ---------------------------------------------------------------------------
# Detonations execute on in-process threads, and the status transition that
# closes a run out sits at the end of `detonate()`. Every guard above it is
# `except Exception`, so a `BaseException` raised anywhere in a driver — the
# `SystemExit` a site-level file-deletion hook raises when its helper times out,
# a `MemoryError` on a starved host — walks past all of them, kills the worker
# thread, and leaves the run row at its last committed status, which is RUNNING.
# Nothing ever revisits it: `recover_stale()` only runs at startup, so the run
# reads RUNNING until the next restart, with `finished_at=None` and no reason
# recorded. That is the platform misreporting its own state.
#
# Recording which thread owns a run makes the failure detectable while the
# process is still alive, which is what `reconcile_abandoned()` consumes.
_ACTIVE_WORKERS: dict[str, threading.Thread] = {}
_ACTIVE_STARTED: dict[str, float] = {}
# Run ids whose worker thread has *exited*. Kept after the thread is gone
# precisely so an unfinalised run can be told apart from one owned by another
# process (a multi-worker deployment has no local entry for its own runs).
_ACTIVE_FINISHED: set[str] = set()
_ACTIVE_LOCK = threading.Lock()


def register_worker(run_id: str, thread: threading.Thread | None = None) -> None:
    """Record the thread that owns ``run_id``, so an abandoned run is visible."""
    with _ACTIVE_LOCK:
        _ACTIVE_WORKERS[run_id] = thread or threading.current_thread()
        _ACTIVE_STARTED[run_id] = time.monotonic()
        _ACTIVE_FINISHED.discard(run_id)


def unregister_worker(run_id: str) -> None:
    """Note that the worker for ``run_id`` has exited.

    Deliberately does *not* forget the run: an exited worker whose row is still
    RUNNING is exactly the defect this exists to catch.
    """
    with _ACTIVE_LOCK:
        _ACTIVE_WORKERS.pop(run_id, None)
        _ACTIVE_FINISHED.add(run_id)


def worker_alive(run_id: str) -> bool:
    """True when a live thread still owns this run in *this* process."""
    with _ACTIVE_LOCK:
        thread = _ACTIVE_WORKERS.get(run_id)
    return bool(thread is not None and thread.is_alive())


def run_ceiling_seconds() -> float:
    """A generous upper bound for one detonation, in seconds.

    A healthy run is bounded by the boot wait plus the sample's execution
    budget; the slack absorbs guest preparation, the Sysmon install, teardown
    (dumping a 1 GB guest is slow) and a loaded host. Deliberately generous —
    this exists to stop a *wedged* run from sitting in RUNNING forever, not to
    police a slow one. A worker that finishes after the ceiling still overwrites
    the verdict, so a false positive here self-corrects.

    **The earlier formula was not generous enough, and a real run proved it.**
    ``boot + budget * 3 + 300`` gives 900 s. `SBX-2026-000077` — a *healthy*
    detonation that produced 5 processes and 21 network events — took **917 s**
    on a host with ~700 MB free, because the guest spent its time paging. The
    sweep failed it as abandoned at 900 s and the run overwrote the verdict at
    917 s: the self-correction worked, but for 17 seconds the platform reported
    a live detonation as abandoned, which is the exact mislabelling this
    function exists to prevent.

    Measured healthy durations on this host: 224 s, 418 s, 706 s, 917 s — and
    they grew as the host filled up, so the ceiling is now twice the worst
    observed rather than a multiple of a budget that no longer describes the
    real cost.

    Guest preparation contributes a *named* term rather than a per-step
    multiplier. It used to be invisible, which was fine only while the step
    budgets were small constants; now that they are generous (a paging guest
    needs minutes for a hardening script, and minutes again for each transfer),
    an unnamed term would let a healthy preparation run past the ceiling and be
    swept as abandoned — the §5.4 failure this function exists to prevent. The
    phase is separately bounded by `sandbox_guest_prep_budget_seconds`, so one
    term is exact.
    """
    boot = float(getattr(settings, "sandbox_vm_boot_wait_seconds", 420) or 420)
    budget = float(getattr(settings, "sandbox_timeout_seconds", 60) or 60)
    prep = float(getattr(settings, "sandbox_guest_prep_budget_seconds", 1800) or 1800)
    return max(1800.0, boot * 2 + budget * 6 + prep + 600.0)


def reconcile_abandoned(db: Session, *, ceiling_seconds: float | None = None) -> dict:
    """Fail RUNNING runs that no live worker can still be advancing.

    Three cases, in order of certainty:

    * the worker thread is known to have exited (we watched it happen) — the run
      was never finalised, so it is FAILED whatever the cause;
    * a registered worker is no longer alive — same conclusion;
    * no local record at all, because the run belongs to another process in a
      multi-worker deployment — leave it alone until it passes the ceiling, then
      fail it. Waiting keeps a multi-process deployment correct; the ceiling
      keeps it bounded.

    A worker that finishes *after* being failed here still overwrites the
    verdict when it reaches the end of `detonate()`, so a slow run that trips
    the ceiling self-corrects rather than being permanently mislabelled.
    """
    ceiling = float(ceiling_seconds if ceiling_seconds is not None else run_ceiling_seconds())
    now = time.monotonic()
    summary: dict = {"runs_failed": [], "reasons": {}}

    running = db.query(SandboxRun).filter(SandboxRun.status == "RUNNING").all()
    with _ACTIVE_LOCK:
        local_threads = dict(_ACTIVE_WORKERS)
        local_started = dict(_ACTIVE_STARTED)
        local_finished = set(_ACTIVE_FINISHED)

    for run in running:
        thread = local_threads.get(run.run_id)
        started = local_started.get(run.run_id)
        alive = bool(thread is not None and thread.is_alive())
        overran = started is not None and (now - started) > ceiling

        if alive and not overran:
            continue
        if alive:
            reason = (
                f"detonation exceeded the {int(ceiling)}s ceiling without "
                "finishing — the run was abandoned"
            )
        elif run.run_id in local_finished or thread is not None:
            reason = (
                "detonation worker exited without finalising the run — the "
                "sandbox driver failed in a way its own error handling could "
                "not report"
            )
        elif overran:
            reason = (
                f"detonation exceeded the {int(ceiling)}s ceiling without "
                "finishing — the run was abandoned"
            )
        else:
            # No local record and no ceiling breach: the run belongs to another
            # process and is still within its budget. Not ours to condemn.
            continue

        run.status = "FAILED"
        run.finished_at = _now()
        run.error = f"{run.error}; {reason}" if run.error else reason
        summary["runs_failed"].append(run.run_id)
        summary["reasons"][run.run_id] = reason

    if summary["runs_failed"]:
        db.commit()

    # Forget bookkeeping for runs that have reached a terminal state; the
    # tracking sets would otherwise grow with every run the process ever served.
    # Pruning is keyed on the *row's* status, never on "is there still a thread":
    # a finished worker has no thread by definition, and that entry is exactly
    # what identifies an unfinalised run.
    with _ACTIVE_LOCK:
        tracked = list(_ACTIVE_FINISHED | set(_ACTIVE_STARTED))
    if tracked:
        settled = {
            row.run_id
            for row in db.query(SandboxRun.run_id)
            .filter(SandboxRun.run_id.in_(tracked), SandboxRun.status != "RUNNING")
            .all()
        }
        if settled:
            with _ACTIVE_LOCK:
                for run_id in settled:
                    _ACTIVE_FINISHED.discard(run_id)
                    _ACTIVE_STARTED.pop(run_id, None)
    return summary


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _event_time(ev: dict) -> datetime:
    """The event's *own* time, falling back to now when it carries none.

    `BehaviorEvent.timestamp` was written as `_now()` unconditionally, which
    discarded the timing the driver reported and stamped every event in a run
    with the instant it happened to be inserted. For a streaming driver that is
    approximately right — events arrive as they occur — but for a driver that
    returns its telemetry in one batch at the end it makes every event in the run
    share a timestamp a few milliseconds wide.

    That silently disables every detection with a time dimension. `NETWORK_BEACONING`
    requires a mean gap of >=5s between callbacks to one target, so a batch driver
    could never fire it: the events were always simultaneous. `_epoch` in
    `behavior_rules` documents the same failure from the other side — it was
    taught to read this ISO string because reading only `ts_epoch` returned 0.0
    for every event the real pipeline produces — but the field it reads was
    itself being filled with insertion time, so the time dimension stayed
    decorative.

    Accepts the same shapes `behavior_rules._epoch` does: a numeric epoch (the
    in-memory drivers) or an ISO-8601 string (the trace parsers). An unparseable
    value falls back to now rather than raising — a bad timestamp must not cost
    the whole run.
    """
    raw = ev.get("timestamp")
    if isinstance(raw, (int, float)):
        try:
            return datetime.fromtimestamp(float(raw), tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return _now()
    if isinstance(raw, str) and raw.strip():
        try:
            parsed = datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
        except ValueError:
            return _now()
        # A naive value is UTC: the trace parsers emit UTC, and reading it as
        # local would shift a forensic timeline by the host's offset.
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    return _now()


def _broadcast(run_id: str, payload: dict) -> None:
    """Push one message to the live console.

    Imported lazily: `routers.sandbox` imports this package, so a module-level
    import would be circular.
    """
    try:
        from ...routers.sandbox import broadcast

        broadcast(run_id, payload)
    except Exception:  # noqa: BLE001 - streaming must never break a detonation
        logger.debug("broadcast failed for %s", run_id, exc_info=True)


class LiveRecorder:
    """Persists and streams telemetry *while* a detonation is still running.

    Two threads can produce events (the detonation thread and the host-side
    framebuffer sampler), so writes are serialized with a lock and each event
    gets its own short-lived session. This is what makes the live console
    genuinely live — previously every event was written only after the entire
    run finished, so the UI had nothing to show until it was already over.
    """

    def __init__(self, run: SandboxRun) -> None:
        self.run_pk = run.id
        self.run_id = run.run_id
        self.sample_id = run.sample_id
        self.analysis_id = run.analysis_id
        self._lock = threading.Lock()
        self.persisted = 0
        # Baseline subtraction applies to *persistence and reporting*, never to
        # the live trace: while a run is in flight the analyst watches the raw
        # firehose (minus the seed's obvious servicing noise), then the finished
        # record is diffed against the learned baseline.
        self._seed, _ = baseline_service.for_run(run, run.backend)
        self.suppressed = 0

    def event(self, ev: dict) -> None:
        if settings.sandbox_baseline_enabled:
            seed_noise = frozenset(
                (p or "").lower() for p in (self._seed.get("processes") or [])
            )
            if baseline_service.is_background(ev, seed_noise):
                self.suppressed += 1
                return
        row_id: int | None = None
        with self._lock:
            db = SessionLocal()
            try:
                row = BehaviorEvent(
                    run_id=self.run_pk,
                    sample_id=self.sample_id,
                    analysis_id=self.analysis_id,
                    event_type=(ev.get("event_type") or "other")[:64],
                    source=(ev.get("source") or "sandbox")[:64],
                    process=(ev.get("process") or "")[:255],
                    pid=ev.get("pid"),
                    parent_pid=ev.get("parent_pid"),
                    command_line=ev.get("command_line") or "",
                    target=(ev.get("target") or "")[:1024],
                    severity=ev.get("severity") or "INFO",
                    confidence=ev.get("confidence") or 0.8,
                    detail=ev.get("detail") or {},
                    timestamp=_event_time(ev),
                )
                db.add(row)
                db.commit()
                row_id = row.id
                self.persisted += 1
            except Exception:  # noqa: BLE001 - a bad event must not stop the run
                db.rollback()
                logger.warning("could not persist live event", exc_info=True)
            finally:
                db.close()
        payload = dict(ev)
        payload["type"] = "event"
        if row_id is not None:
            payload["id"] = row_id
        _broadcast(self.run_id, payload)

    def phase(self, name: str, **extra) -> None:
        _broadcast(self.run_id, {"type": "phase", "phase": name, **extra})


def _host_av() -> dict:
    """Host antivirus posture, or a neutral stub when the driver is unavailable."""
    try:
        from .windows_driver import defender_status

        return defender_status()
    except Exception:  # noqa: BLE001 - status must never break the endpoint
        return {}


def _host_memory() -> dict:
    """Host RAM posture, or a neutral stub when the driver is unavailable."""
    try:
        from .windows_driver import host_memory_status

        return host_memory_status()
    except Exception:  # noqa: BLE001 - status must never break the endpoint
        return {}


def status() -> dict:
    return {
        "enabled": settings.sandbox_enabled,
        "preferred_backend": settings.sandbox_backend,
        "backends": probe(),
        "selected": pick(settings.sandbox_backend).name if pick(settings.sandbox_backend) else None,
        "host_av": _host_av(),
        "host_memory": _host_memory(),
    }


def host_memory_status() -> dict:
    """Just the host-RAM half of `status()`, for callers that do not want the
    rest of it.

    `status()` also probes every backend and shells out for the host AV posture,
    which costs a PowerShell round trip. A caller asking "is this host about to
    be able to back a guest?" should not pay for that, and should not have to
    reach into the private `_host_memory` to avoid it.
    """
    return _host_memory()


def _release_host_memory_for_guest() -> None:
    """Free what this process holds that the guest is about to need.

    The compiled YARA rule set is the largest thing the server keeps resident —
    1266 community rules measure at ~1.4 GB — and the driver's host-memory
    preflight refuses to boot a clone unless `guest_mb x 0.5` of host RAM is
    free. Both requests are real. On a host that can only just afford one of
    them the detonation is refused for a reason that has nothing to do with the
    sample, and `SBX-2026-000088` shows what forcing it through anyway costs: a
    guest backed by the page file, a bugcheck, and fourteen minutes of SSH
    retries.

    Called from `detonate()` so *every* path gets it — the analysis pipeline and
    the direct `/sandbox/detonate` route alike. Deliberately conditional: on a
    host with RAM to spare this does nothing, so the warm cache keeps paying for
    itself where it can afford to. Nothing downstream of detonation scans with
    YARA, and `compile_all` rebuilds on demand, so the worst case is a ~16 s
    recompile against an 11-minute detonation.
    """
    try:
        mem = _host_memory() or {}
        if mem.get("sufficient") is not False:
            # True, or None because the host could not be measured. Neither is a
            # reason to throw away a warm cache.
            return
        from .. import yara_engine

        info = (yara_engine.cache_info() or {}).get("rule_sets") or {}
        if not info.get("entries"):
            return
        freed = yara_engine.clear_cache()
    except Exception:  # noqa: BLE001 - a tidy-up must never fail a detonation
        logger.debug("could not release host memory before detonation", exc_info=True)
        return
    logger.info(
        "host RAM is short for a %s MB guest (free=%s MB, need=%s MB): released "
        "%s compiled YARA rule set(s) before detonation to make room",
        mem.get("guest_mb"), mem.get("free_mb"), mem.get("required_free_mb"),
        freed.get("rule_sets"),
    )


def backend_available() -> tuple[bool, str]:
    if not settings.sandbox_enabled:
        return False, "sandbox disabled (SANDBOX_ENABLED=false)"
    d = pick(settings.sandbox_backend)
    if d is None:
        reasons = "; ".join(f"{b['backend']}: {b['reason']}" for b in probe())
        return False, f"no sandbox backend available ({reasons or 'none registered'})"
    return True, d.name


# ---------------------------------------------------------------------------
# Preflight — can this host *actually* detonate right now?
# ---------------------------------------------------------------------------
# `backend_available()` answers a static question: is a driver registered and is
# the base image provisioned? It said yes on a host where every detonation then
# died 60 s later with `ssh: connect to host 127.0.0.1 port 2222: Connection
# refused`, because the base VM's disk was fine and nothing checked whether the
# *runtime* could be reached. The console advertised a working sandbox, the
# pipeline committed to a stage it could not finish, and the analysis was marked
# FAILED for an environmental fault.
#
# `preflight()` closes that gap with checks that can only be answered at run
# time: is a previous clone still holding the SSH port, is the hypervisor
# answering, is there RAM for the guest. It is cached briefly because it shells
# out to VBoxManage and the answer cannot change meaningfully within seconds.
_PREFLIGHT_TTL_S = 30.0
_preflight_cache: dict = {"at": 0.0, "result": None, "key": None}
_preflight_lock = threading.Lock()


def _preflight_key() -> tuple:
    """Cache key over the settings the probe actually depends on.

    A plain time-based TTL is not enough: an operator who disables the sandbox,
    repoints the backend or changes the host port expects the next preflight to
    reflect it, and a stale `ok` for thirty seconds would let the pipeline commit
    to a stage that can no longer run. Keying the cache on those settings makes
    the invalidation automatic.

    Backend availability is part of the key for the same reason, and it is the
    part settings alone cannot express: a driver that disappears (a hypervisor
    stopped, a base image deleted) changes the answer without changing any
    setting. Leaving it out let a cached `ok` outlive the backend it described,
    which is precisely the "health check lied" failure this function exists to
    prevent.
    """
    available, _detail = backend_available()
    return (
        available,
        bool(settings.sandbox_enabled),
        settings.sandbox_backend,
        int(getattr(settings, "sandbox_vm_host_port", 2222) or 2222),
        str(getattr(settings, "sandbox_vm_base_image", "") or ""),
    )


def reset_preflight_cache() -> None:
    """Drop the cached preflight verdict (used by tests and by the API)."""
    with _preflight_lock:
        _preflight_cache["at"] = 0.0
        _preflight_cache["result"] = None
        _preflight_cache["key"] = None


def _port_in_use(port: int) -> bool:
    """True when something is already listening on `port` (loopback)."""
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.4)
        return sock.connect_ex(("127.0.0.1", port)) == 0


def _running_clones() -> list[str]:
    """Clone VMs currently registered as running, if VirtualBox is present."""
    from .windows_driver import CLONE_PREFIX, _find_vboxmanage

    vbox = _find_vboxmanage()
    if not vbox:
        return []
    try:
        import subprocess

        out = subprocess.run(
            [vbox, "list", "runningvms"],
            capture_output=True, text=True, timeout=15,
        )
    except Exception:  # noqa: BLE001 - a probe must never raise
        return []
    names: list[str] = []
    for line in (out.stdout or "").splitlines():
        name = line.split('"')[1] if '"' in line else ""
        if name.startswith(CLONE_PREFIX):
            names.append(name)
    return names


def preflight(force: bool = False) -> dict:
    """Report whether a detonation can start, with one entry per check.

    Returns::

        {"ok": bool, "reason": str, "backend": str|None,
         "checked_at": iso8601, "cached": bool, "checks": [{id, ok, detail}]}

    Every check is individually reported so the readiness console can show *which*
    precondition failed instead of a single opaque "sandbox unavailable".
    """
    now = time.time()
    key = _preflight_key()
    with _preflight_lock:
        cached = _preflight_cache["result"]
        if (
            not force
            and cached
            and _preflight_cache["key"] == key
            and (now - _preflight_cache["at"]) < _PREFLIGHT_TTL_S
        ):
            return {**cached, "cached": True}

    checks: list[dict] = []

    def add(check_id: str, ok: bool, detail: str) -> None:
        checks.append({"id": check_id, "ok": ok, "detail": detail})

    # `backend_available()` is the single definition of "a backend is registered,
    # enabled and provisioned" — it already folds in SANDBOX_ENABLED and the driver
    # probe. Re-asserting the flag as its own check here would let preflight
    # contradict the function it delegates to (a caller that has established the
    # backend is ready would still be told the sandbox is disabled), so the flag is
    # deliberately *not* a separate check. Only the runtime questions that
    # `backend_available()` cannot answer are added below.
    backend_ok, backend_detail = backend_available()
    driver = pick(settings.sandbox_backend) if backend_ok else None
    backend = driver.name if driver else None
    add("backend", backend_ok, backend_detail)

    if driver is not None and backend == "vbox-win10":
        clones = _running_clones()
        add(
            "no_stale_clone",
            not clones,
            "no clone running" if not clones else f"clone still running: {', '.join(clones[:3])}",
        )
        port = int(settings.sandbox_vm_host_port)
        busy = _port_in_use(port)
        # The port is expected to be free before a run: the driver binds it when
        # it boots the clone. Something already holding it means a previous run
        # never tore down, and this run would time out on SSH.
        add(
            "ssh_port_free",
            not busy,
            f"127.0.0.1:{port} free" if not busy else f"127.0.0.1:{port} already in use",
        )

    mem = _host_memory() or {}
    if mem.get("sufficient") is False:
        # Deliberately *not* a blocking failure. The detonation path calls
        # `_release_host_memory_for_guest()` before the driver's own memory gate,
        # and the compiled YARA corpus it drops measures ~1.4 GB — comfortably
        # more than the shortfall that makes `sufficient` false. Blocking here
        # would refuse runs that then succeed, which is worse than a warning: the
        # authoritative check is the driver's, and it runs after the release.
        # A genuinely hopeless host is still caught, because the release cannot
        # invent RAM that was never there.
        free_mb = mem.get("free_mb") or 0
        if free_mb < 256:
            add(
                "host_memory",
                False,
                f"free {free_mb} MB — below any workable floor for a "
                f"{mem.get('guest_mb')} MB guest",
            )
        else:
            add(
                "host_memory",
                True,
                f"tight: free {free_mb} MB, need {mem.get('required_free_mb')} MB — "
                "the detonation path releases the compiled YARA corpus first",
            )
    elif mem:
        add("host_memory", True, f"free {mem.get('free_mb')} MB")
    else:
        add("host_memory", True, "not measurable on this host")

    ok = all(c["ok"] for c in checks)
    failed = [c for c in checks if not c["ok"]]
    result = {
        "ok": ok,
        "reason": "" if ok else "; ".join(f"{c['id']}: {c['detail']}" for c in failed),
        "backend": backend,
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "cached": False,
        "checks": checks,
    }
    with _preflight_lock:
        _preflight_cache["at"] = now
        _preflight_cache["result"] = result
        _preflight_cache["key"] = key
    return result


def classify_run_error(error: str) -> str:
    """Split a detonation failure into `environment` or `sample`.

    The distinction decides what the analyst should do next: an environment fault
    is worth retrying (the host was busy, a stale clone held the port), while a
    sample fault — an unsupported container, a corrupted artifact — will fail the
    same way every time. Presenting both as "analysis failed" wastes the
    operator's attention.
    """
    text = (error or "").lower()
    env_markers = (
        "connection refused",
        "connection timed out",
        "no route to host",
        "could not deploy the in-guest agent",
        "ssh: connect",
        "vboxmanage",
        "out of memory",
        "cannot allocate memory",
        "host memory",
        "already in use",
        "no snapshots",
        "timed out waiting for guest",
    )
    if any(marker in text for marker in env_markers):
        return "environment"
    return "sample"


def pick_backend() -> str | None:
    d = pick(settings.sandbox_backend)
    return d.name if d else None


def recover_stale(db: Session, *, purge_orphans: bool = True) -> dict:
    """Reconcile the state a run leaves behind when it dies mid-flight.

    Detonation runs on in-process threads, so at startup every RUNNING/QUEUED
    row is stale by definition — the process that owned it is gone. Left alone
    those runs show as permanently "running" in the UI, and the clone VM they
    were using stays registered holding host port 2222, which makes the *next*
    detonation fail with an SSH timeout that looks unrelated to the real cause.

    Returns a summary so the caller can log exactly what was reclaimed.
    """
    summary: dict = {"runs_failed": [], "orphans_purged": []}

    stale = (
        db.query(SandboxRun)
        .filter(SandboxRun.status.in_(("RUNNING", "QUEUED")))
        .all()
    )
    for run in stale:
        note = "run interrupted — the platform restarted while this detonation was in flight"
        run.status = "FAILED"
        run.finished_at = _now()
        run.error = f"{run.error}; {note}" if run.error else note
        summary["runs_failed"].append(run.run_id)
    if stale:
        db.commit()

    if not purge_orphans:
        return summary

    # Deliberately not gated on driver availability: reclaiming a leftover VM is
    # exactly the situation where the readiness probe can be unhappy (VBoxSVC
    # still starting, a clone holding the SSH port), and the purge is best-effort
    # anyway. Find the driver that owns clones by capability, not by name.
    for d in drivers():
        reclaim = getattr(d, "reclaim_orphan_clones", None)
        if reclaim is None:
            continue
        try:
            summary["orphans_purged"].extend(reclaim())
        except Exception:  # noqa: BLE001 - recovery must never block startup
            logger.warning(
                "could not reclaim orphaned sandbox clones via %s", d.name, exc_info=True
            )
    return summary


class RunNotDeletableError(RuntimeError):
    """Raised when a run is still active and must not be purged."""


def _directory_size(path: Path) -> int:
    """Total bytes of the regular files under ``path`` (best effort)."""
    total = 0
    try:
        for child in path.rglob("*"):
            try:
                if child.is_file():
                    total += child.stat().st_size
            except OSError:
                continue
    except OSError:
        pass
    return total


def _remove_run_directory(run_id: str) -> tuple[int, bool]:
    """Delete one run's working directory; return (bytes freed, removed)."""
    run_dir = settings.sandbox_workdir / "runs" / run_id
    if not run_dir.exists():
        return 0, False
    freed = _directory_size(run_dir)
    try:
        shutil.rmtree(run_dir)
        return freed, True
    except OSError:
        logger.warning("could not remove sandbox run directory %s", run_dir, exc_info=True)
        return 0, False


def _remove_temp_captures(run_id: str) -> int:
    """Remove host-temp screenshots collected for a run; return bytes freed."""
    freed = 0
    try:
        for path in Path(tempfile.gettempdir()).glob(f"smahg-win-{run_id}-*"):
            try:
                if path.is_file():
                    freed += path.stat().st_size
                    path.unlink()
            except OSError:
                logger.debug("could not remove temp capture %s", path, exc_info=True)
    except OSError:
        pass
    return freed


def _purge_run_clone(vm_name: str) -> str:
    """Delete a run's disposable VM clone, returning its name when removed.

    Only names carrying the clone prefix are ever touched, so a malformed row
    cannot point this at the base image. VirtualBox may be temporarily busy;
    failure is logged and the stored run is still removed.
    """
    name = (vm_name or "").strip()
    if not name:
        return ""
    try:
        from .windows_driver import CLONE_PREFIX, WindowsVBoxDriver

        if not name.startswith(CLONE_PREFIX):
            return ""
        if WindowsVBoxDriver().purge_clone(name):
            return name
    except Exception:  # noqa: BLE001 - history cleanup must not fail the request
        logger.warning("could not purge sandbox clone %s", name, exc_info=True)
    return ""


def delete_run(db: Session, run: SandboxRun) -> dict:
    """Permanently remove one finished run and everything it produced.

    Active runs are refused: deleting the row underneath a live detonation
    would strand the worker and leave its clone holding the SSH port. For a
    terminal run this removes the stored telemetry, run directory, host-temp
    captures and (when still registered) the disposable VM clone.
    """
    if run.status in ("RUNNING", "QUEUED"):
        raise RunNotDeletableError(
            f"run {run.run_id} is still {run.status} — wait for it to finish "
            "before deleting its history"
        )

    run_id = run.run_id
    deleted_events = (
        db.query(BehaviorEvent)
        .filter(BehaviorEvent.run_id == run.id)
        .delete(synchronize_session=False)
    )
    removed_vm = _purge_run_clone(run.vm_name)
    freed_dir, removed_dir = _remove_run_directory(run_id)
    freed_temp = _remove_temp_captures(run_id)

    db.delete(run)
    db.commit()
    logger.info(
        "deleted sandbox run %s (%s events, %.2f MB, clone=%s)",
        run_id,
        deleted_events,
        (freed_dir + freed_temp) / (1024 ** 2),
        removed_vm or "none",
    )
    return {
        "run_id": run_id,
        "deleted": [run_id],
        "skipped": [],
        "deleted_events": int(deleted_events or 0),
        "removed_run_dirs": 1 if removed_dir else 0,
        "removed_vms": [removed_vm] if removed_vm else [],
        "freed_bytes": freed_dir + freed_temp,
    }


def create_run(db: Session, analysis: Analysis, sample: Sample) -> SandboxRun:
    run = SandboxRun(
        run_id=next_id(db, "SANDBOX_RUN", "SBX"),
        analysis_id=analysis.id,
        sample_id=sample.id,
        backend=pick_backend() or "none",
        status="QUEUED",
        timeout_seconds=settings.sandbox_timeout_seconds,
    )
    db.add(run)
    db.commit()
    db.refresh(run)
    return run


def detonate(db: Session, run: SandboxRun, data: bytes, filename: str, mime_type: str) -> dict:
    """Execute the sample through the selected driver and record the run row."""
    d = pick(settings.sandbox_backend)
    if d is None:
        run.status = "SKIPPED"
        run.error = "no sandbox backend available"
        db.commit()
        return {"events": [], "error": run.error, "skipped": True}

    run.status = "RUNNING"
    run.started_at = _now()
    run.backend = d.name
    db.commit()

    # The guest is about to ask the host for half its RAM. Anything this process
    # is holding that the guest needs should go first — the driver's preflight
    # runs inside `d.detonate` below and will refuse if the host is short.
    _release_host_memory_for_guest()

    run_dir = settings.sandbox_workdir / "runs" / run.run_id
    sample_path = storage.path_of(run.sample.storage_path) if run.sample else None
    # `is_file()`, not `exists()`: `Sample.storage_path` defaults to the empty
    # string and `storage.path_of("")` is the storage *root* — a directory, and
    # one that always exists. An existence check therefore never fires for a row
    # with no stored sample, and the driver is handed a directory to detonate.
    # The failure then surfaces as `IsADirectoryError` inside the driver, naming
    # neither the sample nor the real cause.
    if sample_path is None or not sample_path.is_file():
        # Fall back to the raw bytes handed in (covers in-memory fixtures).
        run_dir.mkdir(parents=True, exist_ok=True)
        sample_path = run_dir / "sample.bin"
        sample_path.write_bytes(data)

    # Live sink: drivers that support it stream telemetry as it happens.
    recorder = LiveRecorder(run)

    result = d.detonate(
        run_dir,
        sample_path,
        filename,
        mime_type,
        run.timeout_seconds,
        settings.sandbox_network_isolated,
        on_event=recorder.event,
        on_phase=recorder.phase,
    )
    events = result.get("events") or []
    run.duration_ms = result.get("duration_ms")
    run.exit_code = result.get("exit_code")
    run.vm_name = result.get("vm_name", "")
    run.artifacts = result.get("artifacts") or None
    run.vrde_port = result.get("vrde_port")
    run.output_path = str(run_dir / "trace.log")
    run.finished_at = _now()
    run.status = "COMPLETED" if result.get("error") == "" else "FAILED"
    run.error = result.get("error", "")
    db.commit()
    # Tell `normalize()` whether the driver already streamed everything to the
    # database, so it does not insert the same events a second time.
    result["_persisted_incrementally"] = recorder.persisted > 0
    result["_persisted_count"] = recorder.persisted
    result["_baseline_suppressed_live"] = recorder.suppressed
    # Retention: this run is the newest, so it keeps its artifacts; older runs
    # outside the keep window get their large dumps pruned. The analyzer still
    # reads this run's memory dump / pcap right after `detonate()` returns, and
    # the keep window guarantees they are still on disk for that.
    from . import retention as retention_service

    retention_service.prune_after_run(run.run_id)
    return result


def _recorded_events(db: Session, run: SandboxRun) -> list[dict]:
    """Read back the run's persisted events in the normalized dict shape."""
    rows = (
        db.query(BehaviorEvent)
        .filter(BehaviorEvent.run_id == run.id)
        .order_by(BehaviorEvent.id.asc())
        .all()
    )
    return [
        {
            "event_type": r.event_type,
            "source": r.source,
            "process": r.process,
            "pid": r.pid,
            "parent_pid": r.parent_pid,
            "command_line": r.command_line,
            "target": r.target,
            "severity": r.severity,
            "confidence": r.confidence,
            "detail": r.detail or {},
            "timestamp": r.timestamp.isoformat() if r.timestamp else "",
        }
        for r in rows
    ]


def stored_events(db: Session, run: SandboxRun) -> list[dict]:
    """Public accessor for a run's persisted telemetry.

    Lets derived-data consumers (detections, IOC ranking) recompute findings
    from telemetry that is already on disk, without re-detonating a VM.
    """
    return _recorded_events(db, run)


# ---------------------------------------------------------------------------
# Evidence carry-over — reuse a completed detonation instead of buying another
# ---------------------------------------------------------------------------
# A detonation answers a question about a *sample*, not about an analysis. The
# same bytes produce the same telemetry, so a second run of an identical sample
# is a re-purchase of evidence already on disk — and on a memory-tight host it
# is mostly a second chance to fail. Worse, the standalone `/sandbox/detonate`
# endpoint creates runs with `analysis_id = None`; those runs are complete and
# real but unreachable by the pipeline, which only ever asks for
# `SandboxRun.analysis_id == analysis.id`. The evidence existed and the verdict
# could not see it.
#
# `find_reusable_run` + `adopt_run` close both holes with one mechanism: the
# newest COMPLETED run for the same sample, inside the window, whose evidence is
# still on disk, is re-linked to the analysis and replayed. Everything
# downstream — behaviour normalisation, named detections, IOC extraction,
# ATT&CK mapping, risk scoring — runs unchanged, because it consumes events and
# not the act of having produced them.
def _run_dir(run: SandboxRun) -> Path:
    return settings.sandbox_workdir / "runs" / run.run_id


def find_reusable_run(
    db: Session, sample: Sample, exclude_analysis_id: int | None = None
) -> SandboxRun | None:
    """Newest COMPLETED run for `sample` that still has its evidence on disk.

    Returns None when reuse is disabled, when the window has elapsed, or when
    the run's directory is gone — an adopted run with no telemetry would render
    as "detonated, nothing happened", which is the exact false-negative this
    platform refuses to produce.
    """
    if not settings.sandbox_reuse_evidence:
        return None
    cutoff = datetime.now(timezone.utc) - timedelta(hours=max(1, settings.sandbox_reuse_window_hours))
    rows = (
        db.query(SandboxRun)
        .filter(
            SandboxRun.sample_id == sample.id,
            SandboxRun.status == "COMPLETED",
            SandboxRun.finished_at.isnot(None),
            SandboxRun.finished_at >= cutoff.replace(tzinfo=None),
        )
        .order_by(SandboxRun.id.desc())
        .limit(10)
        .all()
    )
    for run in rows:
        if exclude_analysis_id is not None and run.analysis_id == exclude_analysis_id:
            # Its own previous attempt: replaying it would report stale evidence
            # as new. A *different* analysis may still adopt it.
            continue
        if not _run_dir(run).is_dir():
            continue
        if not _recorded_events(db, run):
            # COMPLETED with no persisted telemetry is a run whose evidence did
            # not survive; adopting it would fabricate "no behaviour observed".
            continue
        return run
    return None


def adopt_run(db: Session, analysis: Analysis, run: SandboxRun) -> dict:
    """Re-link a completed run to `analysis` and return a detonate-shaped result.

    The returned dict is the same shape `detonate()` produces, so the analyzer's
    behaviour stage needs no special case: `_persisted_incrementally` is True
    (the events are already rows), and `_reused` tells the caller to read the
    stored baseline rather than subtract a second time.
    """
    previous = run.analysis_id
    run.analysis_id = analysis.id
    db.query(BehaviorEvent).filter(BehaviorEvent.run_id == run.id).update(
        {BehaviorEvent.analysis_id: analysis.id}, synchronize_session=False
    )
    db.commit()
    db.refresh(run)

    run_dir = _run_dir(run)
    pcap = run_dir / "capture.pcap"
    memory = run_dir / "memory.dmp"
    evidence_path = run_dir / "evidence.json"
    screenshots: list[str] = []
    video = ""
    artifacts: list[dict] = list(run.artifacts or [])
    if evidence_path.is_file():
        try:
            import json

            blob = json.loads(evidence_path.read_text(encoding="utf-8", errors="replace"))
            screenshots = [str(s) for s in (blob.get("screenshots") or [])]
            video = str(blob.get("video") or "")
            if not artifacts:
                artifacts = list(blob.get("artifacts") or [])
        except (OSError, ValueError) as exc:  # noqa: BLE001 - evidence must not block the pipeline
            logger.warning("could not read %s for reuse: %s", evidence_path, exc)

    return {
        "events": _recorded_events(db, run),
        "exit_code": run.exit_code,
        "duration_ms": run.duration_ms,
        "vm_name": run.vm_name,
        "error": "",
        "screenshots": screenshots,
        "video": video,
        "artifacts": artifacts,
        "pcap": str(pcap) if pcap.is_file() else "",
        "memory_dump": str(memory) if memory.is_file() else "",
        "_persisted_incrementally": True,
        "_persisted_count": len(_recorded_events(db, run)),
        "_baseline_suppressed_live": int((run.baseline or {}).get("live_suppressed") or 0),
        "_reused": True,
        "_reused_from": run.run_id,
        "_reused_previous_analysis_id": previous,
    }


def _recount(db: Session, run: SandboxRun, events: list[dict]) -> None:
    summary = telemetry.summarize(events)
    run.process_count = len(summary.get("processes", []))
    run.file_event_count = (
        summary.get("by_type", {}).get("file_written", 0)
        + summary.get("by_type", {}).get("file_opened", 0)
        + summary.get("by_type", {}).get("file_deleted", 0)
        + summary.get("by_type", {}).get("file_renamed", 0)
    )
    run.network_event_count = (
        summary.get("by_type", {}).get("network_connect", 0)
        + summary.get("by_type", {}).get("network_send", 0)
        + summary.get("by_type", {}).get("network_recv", 0)
        + summary.get("by_type", {}).get("network_dns", 0)
    )


def normalize(db: Session, run: SandboxRun, result: dict) -> list[dict]:
    """Persist normalized BehaviorEvents, subtract the baseline, recount.

    Streaming drivers (the Windows VM) already persisted each event as it
    happened via `LiveRecorder`; for those we only recompute the counters. For
    drivers that cannot stream we persist and broadcast the batch here, so the
    console still fills in.

    Baseline subtraction is applied to the **stored record and the counters**
    after the run finishes. Events below the learned baseline are deleted as
    noise; the rest are re-tagged with provenance so the UI can distinguish
    "confirmed baseline removal" from the conservative seed (no baseline yet).
    """
    events = result.get("events") or []
    if not result.get("_persisted_incrementally"):
        for ev in events:
            db.add(
                BehaviorEvent(
                    run_id=run.id,
                    sample_id=run.sample_id,
                    analysis_id=run.analysis_id,
                    event_type=ev.get("event_type", "other"),
                    source=ev.get("source", "sandbox"),
                    process=ev.get("process", ""),
                    pid=ev.get("pid"),
                    parent_pid=ev.get("parent_pid"),
                    command_line=ev.get("command_line", ""),
                    target=ev.get("target", ""),
                    severity=ev.get("severity", "INFO"),
                    confidence=ev.get("confidence", 0.8),
                    detail=ev.get("detail") or {},
                    timestamp=_event_time(ev),
                )
            )
        db.commit()
        for ev in events:
            payload = dict(ev)
            payload["type"] = "event"
            _broadcast(run.run_id, payload)

    # ---- baseline subtraction (post-run, against the learned profile) -------
    baseline_info = {"active": False, "source": "none", "suppressed": 0, "kept": 0}
    if settings.sandbox_baseline_enabled:
        baseline, key = baseline_service.for_run(run, run.backend)
        stored = _recorded_events(db, run)
        kept, suppressed = baseline_service.subtract(stored, baseline)
        if suppressed:
            from collections import Counter

            remaining = Counter(baseline_service.signature(k) for k in kept)
            dropped_ids: list[int] = []
            for row in run.behavior_events:
                sig = baseline_service.signature(
                    {
                        "event_type": row.event_type,
                        "process": row.process,
                        "target": row.target,
                    }
                )
                if remaining.get(sig, 0) > 0:
                    remaining[sig] -= 1
                else:
                    dropped_ids.append(row.id)
            if dropped_ids:
                db.query(BehaviorEvent).filter(
                    BehaviorEvent.id.in_(dropped_ids)
                ).delete(synchronize_session=False)
                db.commit()
        events = kept
        baseline_info = {
            **baseline_service.describe(baseline),
            "scope_key": key,
            "suppressed": suppressed,
            "kept": len(kept),
            "live_suppressed": int(result.get("_baseline_suppressed_live") or 0),
        }
        result["baseline"] = baseline_info
        run.baseline = baseline_info

    _recount(db, run, events)
    db.commit()
    return events