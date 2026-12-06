"""A detonation must never be left claiming to be RUNNING.

`detonate()` sets RUNNING first and the terminal status last, so every guard
between the two is load-bearing — and every one of them is `except Exception`.
A `BaseException` therefore passes through all of them, kills the worker thread,
and leaves the `SandboxRun` row at RUNNING with `finished_at=None` and no error.
Nothing revisits it, because startup recovery only helps a run that died with
the *process*.

That is not hypothetical. On 2026-09-26, `SBX-2026-000074` read RUNNING while
its clone VM had already been purged, `backend_err.log` carried the sandbox
hook's `SAFE_DELETE_BULK_GUARD_ERROR`, and `py-spy dump --pid <backend>` showed
the worker thread was gone — the thread had died from the `SystemExit(1)` that
hook raises when its helper exceeds its 10 s budget, and `except Exception`
could not see it.

Two independent repairs are pinned here:

* the worker always finalises its run, whatever kind of exception escapes;
* a sweep finds a run whose worker is gone, for the cases where even that fails.

The second is what makes the first's absence survivable — a worker killed in a
way that skips its own handler (a `finally` that itself dies, a future
cancellation, a bug in the handler) still cannot strand a run.
"""
from __future__ import annotations

import threading
import uuid

import pytest

from app import models
from app.config import settings
from app.database import Base, SessionLocal, engine
from app.services import sandbox as sandbox_service
from app.services.sandbox import driver as driver_registry
from app.services.sandbox.driver import SandboxDriver


@pytest.fixture(scope="module", autouse=True)
def _schema():
    """Unit tests of the run lifecycle, so the app lifespan is not run."""
    Base.metadata.create_all(bind=engine)
    yield


@pytest.fixture(scope="module")
def _workdir(tmp_path_factory):
    """Redirect `sandbox_workdir`: `conftest.py` does not, so runs would land in
    the repository's real `data/sandbox/`."""
    return tmp_path_factory.mktemp("run-lifecycle")


@pytest.fixture
def sandbox_env(monkeypatch, _workdir):
    """Enable the sandbox and make the test driver the selected backend.

    The backend is named explicitly rather than relying on registry order: on a
    host with VirtualBox installed the real Windows driver reports itself
    available, and auto-selection would try to boot a guest.
    """
    monkeypatch.setattr(settings, "sandbox_enabled", True)
    monkeypatch.setattr(settings, "sandbox_workdir", _workdir)

    def _install(driver: SandboxDriver, name: str) -> SandboxDriver:
        monkeypatch.setattr(
            driver_registry, "_registry", driver_registry.drivers() + [driver]
        )
        monkeypatch.setattr(settings, "sandbox_backend", name)
        return driver

    return _install


@pytest.fixture
def sample_and_run():
    """A sample and a RUNNING run row, removed again afterwards."""
    tag = uuid.uuid4().hex[:10]
    db = SessionLocal()
    sample = models.Sample(
        sample_id=f"SMP-LIFE-{tag}",
        filename="dropper.exe",
        sha256=(uuid.uuid4().hex + uuid.uuid4().hex)[:64],
        md5=uuid.uuid4().hex[:32],
        sha1=uuid.uuid4().hex[:40],
        size=8,
        mime_type="application/x-dosexec",
        status="ANALYZING",
    )
    db.add(sample)
    db.commit()
    db.refresh(sample)

    run = models.SandboxRun(
        run_id=f"SBX-LIFE-{tag}",
        analysis_id=None,
        sample_id=sample.id,
        backend="lifecycle-test",
        status="RUNNING",
        timeout_seconds=60,
    )
    db.add(run)
    db.commit()
    db.refresh(run)

    try:
        yield db, sample, run
    finally:
        db.rollback()
        db.query(models.BehaviorEvent).filter(
            models.BehaviorEvent.run_id == run.id
        ).delete(synchronize_session=False)
        db.query(models.SandboxRun).filter(
            models.SandboxRun.id == run.id
        ).delete(synchronize_session=False)
        db.query(models.Sample).filter(models.Sample.id == sample.id).delete(
            synchronize_session=False
        )
        db.commit()
        db.close()


class _ExplodingDriver(SandboxDriver):
    """Dies the way the real driver did — with a `BaseException`."""

    def __init__(self, exc: BaseException, name: str = "exploding") -> None:
        self.exc = exc
        self.name = name
        self.description = "Raises on detonate (tests only)"

    def available(self) -> tuple[bool, str]:
        return True, "always available"

    def detonate(self, *args, **kwargs):
        raise self.exc


def _reload(db, run):
    db.expire_all()
    return db.query(models.SandboxRun).filter(models.SandboxRun.id == run.id).one()


# ---------------------------------------------------------------------------
# The worker always finalises its run
# ---------------------------------------------------------------------------
def test_a_base_exception_from_the_driver_still_fails_the_run(
    sandbox_env, sample_and_run
):
    """The regression. Before the fix this row read RUNNING indefinitely."""
    from app.routers.sandbox import _run_detonation_background

    db, sample, run = sample_and_run
    sandbox_env(_ExplodingDriver(SystemExit(1)), "exploding")

    _run_detonation_background(
        run.run_id, sample.id, sample.filename, sample.mime_type, "admin"
    )

    row = _reload(db, run)
    assert row.status == "FAILED"
    assert row.finished_at is not None, "a finished run must be time-stamped"
    # The exception *type* is recorded, not just a message: "background
    # detonation error" alone would not distinguish the hook's SystemExit from a
    # driver bug, and the difference is the whole diagnosis.
    assert "SystemExit" in row.error


def test_an_ordinary_exception_still_fails_the_run(sandbox_env, sample_and_run):
    """The `BaseException` change must not regress the ordinary path."""
    from app.routers.sandbox import _run_detonation_background

    db, sample, run = sample_and_run
    sandbox_env(_ExplodingDriver(RuntimeError("guest never answered")), "exploding")

    _run_detonation_background(
        run.run_id, sample.id, sample.filename, sample.mime_type, "admin"
    )

    row = _reload(db, run)
    assert row.status == "FAILED"
    assert "guest never answered" in row.error


def test_the_worker_is_unregistered_even_when_it_dies(
    sandbox_env, sample_and_run
):
    """The registry must not leak an entry for a run that has ended."""
    from app.routers.sandbox import _run_detonation_background

    db, sample, run = sample_and_run
    sandbox_env(_ExplodingDriver(SystemExit(1)), "exploding")

    _run_detonation_background(
        run.run_id, sample.id, sample.filename, sample.mime_type, "admin"
    )

    assert sandbox_service.worker_alive(run.run_id) is False
    with sandbox_service._ACTIVE_LOCK:
        # Kept, deliberately: an exited worker is how an unfinalised run is
        # recognised. The sweep forgets it once the row is terminal.
        assert run.run_id in sandbox_service._ACTIVE_FINISHED


# ---------------------------------------------------------------------------
# The sweep catches what the handler cannot
# ---------------------------------------------------------------------------
def test_the_registry_reports_liveness(sample_and_run):
    _, _, run = sample_and_run

    sandbox_service.register_worker(run.run_id)
    try:
        assert sandbox_service.worker_alive(run.run_id) is True
    finally:
        sandbox_service.unregister_worker(run.run_id)

    assert sandbox_service.worker_alive(run.run_id) is False


def test_a_run_whose_worker_exited_is_failed_by_the_sweep(sample_and_run):
    db, _, run = sample_and_run
    # A worker that runs and then exits without touching the row — exactly what
    # a `BaseException` did to `_run_detonation_background`.
    worker = threading.Thread(target=lambda: None)
    sandbox_service.register_worker(run.run_id, worker)
    worker.start()
    worker.join()
    sandbox_service.unregister_worker(run.run_id)

    summary = sandbox_service.reconcile_abandoned(db)

    row = _reload(db, run)
    assert run.run_id in summary["runs_failed"]
    assert row.status == "FAILED"
    assert "without finalising" in row.error
    assert row.finished_at is not None


def test_a_run_whose_worker_is_still_running_is_left_alone(sample_and_run):
    """A live detonation must not be failed out from under itself."""
    db, _, run = sample_and_run
    release = threading.Event()
    worker = threading.Thread(target=release.wait)
    sandbox_service.register_worker(run.run_id, worker)
    worker.start()
    try:
        summary = sandbox_service.reconcile_abandoned(db)

        row = _reload(db, run)
        assert run.run_id not in summary["runs_failed"]
        assert row.status == "RUNNING"
    finally:
        release.set()
        worker.join()
        sandbox_service.unregister_worker(run.run_id)


def test_a_wedged_worker_is_failed_once_it_passes_the_ceiling(sample_and_run):
    """A thread that is alive but never returns must not hold a run forever."""
    db, _, run = sample_and_run
    release = threading.Event()
    worker = threading.Thread(target=release.wait)
    sandbox_service.register_worker(run.run_id, worker)
    worker.start()
    try:
        summary = sandbox_service.reconcile_abandoned(db, ceiling_seconds=0)

        row = _reload(db, run)
        assert run.run_id in summary["runs_failed"]
        assert row.status == "FAILED"
        assert "ceiling" in row.error
    finally:
        release.set()
        worker.join()
        sandbox_service.unregister_worker(run.run_id)


def test_a_run_owned_by_another_process_is_not_failed_early(sample_and_run):
    """A multi-worker deployment has no local entry for its own runs.

    Condemning a run merely because this process has no record of it would let
    one worker destroy another worker's live detonation, so absence of a record
    is not evidence on its own — only the ceiling can condemn it.
    """
    db, _, run = sample_and_run

    summary = sandbox_service.reconcile_abandoned(db)

    row = _reload(db, run)
    assert run.run_id not in summary["runs_failed"]
    assert row.status == "RUNNING"


def test_the_sweep_forgets_a_run_once_it_is_terminal(sample_and_run):
    """Bookkeeping must not grow without bound as runs come and go."""
    db, _, run = sample_and_run

    sandbox_service.register_worker(run.run_id)
    sandbox_service.unregister_worker(run.run_id)
    with sandbox_service._ACTIVE_LOCK:
        assert run.run_id in sandbox_service._ACTIVE_FINISHED

    # The row is still RUNNING, so this sweep fails it — and *that* is what
    # makes it forgettable, because the row is now terminal.
    sandbox_service.reconcile_abandoned(db)

    with sandbox_service._ACTIVE_LOCK:
        assert run.run_id not in sandbox_service._ACTIVE_FINISHED
        assert run.run_id not in sandbox_service._ACTIVE_STARTED


def test_a_completed_run_is_never_touched_by_the_sweep(sample_and_run):
    """A finished run must survive a sweep that uses the most aggressive
    ceiling — the sweep keys on status, not on the presence of a worker."""
    db, _, run = sample_and_run
    run.status = "COMPLETED"
    db.commit()

    summary = sandbox_service.reconcile_abandoned(db, ceiling_seconds=0)

    row = _reload(db, run)
    assert run.run_id not in summary["runs_failed"]
    assert row.status == "COMPLETED"


def test_the_ceiling_leaves_room_for_a_real_detonation(monkeypatch):
    """The ceiling exists to catch a wedged run, not to police a slow one.

    A healthy run costs the boot wait plus the sample's budget; teardown dumps
    the guest's RAM, which is slow. The ceiling must clear that comfortably or
    it would fail runs that are merely working.

    The old formula (`boot + budget * 3 + 300` = 900 s) did **not** clear it:
    `SBX-2026-000077` was a healthy detonation — 5 processes, 21 network events
    — that took 917 s on a host with ~700 MB free, so the sweep condemned a live
    run. The floor is therefore pinned to the measured worst case, not to a
    multiple of the execution budget.
    """
    monkeypatch.setattr(settings, "sandbox_vm_boot_wait_seconds", 420)
    monkeypatch.setattr(settings, "sandbox_timeout_seconds", 60)
    monkeypatch.setattr(settings, "sandbox_guest_prep_budget_seconds", 1800)

    ceiling = sandbox_service.run_ceiling_seconds()

    assert ceiling > 420 + 60
    # Measured healthy runs on this host: 224 s, 418 s, 706 s, and 917 s once the
    # host was down to ~700 MB free. The ceiling must clear the worst of those
    # with real room — the old 900 s did not, and condemned a live run.
    assert ceiling >= 1800
    assert ceiling >= 917 * 1.5
    # Guest preparation is its own phase and is *not* covered by the boot wait
    # or the sample's budget. `ANL-2026-000052` spent minutes there pushing tools
    # into a paging guest; a ceiling that ignored the phase would sweep a run
    # that was still legitimately deploying.
    assert ceiling >= 420 * 2 + 60 * 6 + 1800 + 600
