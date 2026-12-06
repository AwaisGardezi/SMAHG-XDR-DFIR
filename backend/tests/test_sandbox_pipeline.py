"""The detonation path, driven end to end without a hypervisor.

`test_api.py::test_full_analysis_pipeline` does run the whole pipeline — but
`conftest.py` pins `SANDBOX_ENABLED=false`, so its three sandbox stages come out
**SKIPPED** and nothing in the suite ever reaches `sandbox_service.detonate()`.
That is the layer that owns the hypervisor conversation, live event streaming,
baseline subtraction, and the translation of raw telemetry into detections — the
largest untested surface in the platform, and one that cannot be reached through
the API on a host that cannot boot a guest.

This file closes it from the other side. A deterministic driver is registered in
the **real** registry and the **real** orchestration is driven through it:
`create_run` -> `detonate` -> `LiveRecorder` -> `normalize` -> `behavior_rules`.
Nothing is mocked except the environment the driver would have talked to, so a
regression in the orchestration itself still fails here.

What this deliberately does *not* cover: the drivers' own command construction
(VBoxManage/ssh/docker argv), which needs the real binaries.
"""
from __future__ import annotations

import uuid
from pathlib import Path

import pytest

from app import models
from app.config import settings
from app.database import Base, SessionLocal, engine
from app.services import analyzer, storage
from app.services import sandbox as sandbox_service
from app.services.sandbox import driver as driver_registry
from app.services.sandbox.driver import SandboxDriver

# A plausible little payload. Contents do not matter to the orchestration; what
# matters is that the driver is handed *these* bytes and not a directory.
SAMPLE_BYTES = b"MZ\x90\x00" + b"\x00" * 64


# ---------------------------------------------------------------------------
# A deterministic detonation backend
# ---------------------------------------------------------------------------
class FakeDriver(SandboxDriver):
    """Implements the driver contract, including the optional live sinks.

    `on_event` / `on_phase` are the whole reason this can test the *live*
    property rather than only the final state: the driver calls them as
    telemetry is produced, exactly as the Windows driver does.
    """

    name = "fake"
    description = "Deterministic in-process backend (tests only)"

    def __init__(
        self,
        *,
        events: list[dict] | None = None,
        error: str = "",
        stream: bool = True,
        duration_ms: int = 1234,
        exit_code: int = 0,
        vm_name: str = "fake-vm",
        artifacts: list[dict] | None = None,
        video: str = "",
        after_event=None,
    ) -> None:
        self.events = [dict(e) for e in (events or [])]
        self.error = error
        self.stream = stream
        self.duration_ms = duration_ms
        self.exit_code = exit_code
        self.vm_name = vm_name
        self.artifacts = artifacts or []
        self.video = video
        # Called after each streamed event, with the event. Lets a test observe
        # the database *while the run is still in flight*.
        self.after_event = after_event
        self.calls: list[dict] = []
        self.phases: list[str] = []

    def available(self) -> tuple[bool, str]:
        return True, f"{self.name} driver (no hypervisor required)"

    def detonate(
        self, run_dir, sample_path, filename, mime_type, timeout, isolated,
        on_event=None, on_phase=None,
    ) -> dict:
        run_dir.mkdir(parents=True, exist_ok=True)
        (run_dir / "trace.log").write_text("fake trace\n", encoding="utf-8")
        sample_path = Path(sample_path)
        self.calls.append(
            {
                "run_dir": Path(run_dir),
                "sample_path": sample_path,
                "filename": filename,
                "mime_type": mime_type,
                "timeout": timeout,
                "isolated": isolated,
                "sample_is_file": sample_path.is_file(),
                "sample_bytes": (
                    sample_path.read_bytes() if sample_path.is_file() else b""
                ),
            }
        )

        if on_phase:
            self.phases.append("staging")
            on_phase("staging")
        if self.stream and on_event:
            for ev in self.events:
                on_event(ev)
                if self.after_event:
                    self.after_event(ev)
        if on_phase:
            self.phases.append("collected")
            on_phase("collected")

        return {
            "exit_code": self.exit_code,
            "duration_ms": self.duration_ms,
            "vm_name": self.vm_name,
            "raw_log": "fake trace\n",
            # A streaming driver still returns the full list — this mirrors
            # `windows_driver`, and it is what `normalize()` reads.
            "events": self.events,
            "screenshots": [],
            "video": self.video,
            "artifacts": self.artifacts,
            "error": self.error,
        }


def _event(event_type: str, **kw) -> dict:
    base = {
        "event_type": event_type,
        "source": "sandbox",
        "process": "dropper.exe",
        "pid": 4242,
        "parent_pid": 1000,
        "command_line": "dropper.exe",
        "target": "",
        "severity": "INFO",
        "confidence": 0.8,
        "detail": {},
        "timestamp": "2026-09-20T12:00:00+00:00",
    }
    base.update(kw)
    return base


#: Telemetry chosen to trip *named* rules, so the assertions are about the
#: detection layer rather than about event counts.
MALICIOUS_TELEMETRY = [
    _event(
        "process_created",
        process="powershell.exe",
        pid=5001,
        command_line="powershell.exe -nop -w hidden -enc SQBFAFgAKABOAGUAdwAtAE8AYgBqAGUAYwB0ACkA",
        severity="HIGH",
    ),
    _event(
        "registry_write",
        process="dropper.exe",
        pid=4242,
        target=r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run\Updater",
        severity="HIGH",
    ),
    *[
        _event(
            "network_connect",
            process="dropper.exe",
            pid=4242,
            target="c2.badhost.net:8443",
            severity="HIGH",
            # A real cadence, not a burst: `NETWORK_BEACONING` measures the
            # interval and jitter across the run and correctly refuses four
            # callbacks that share one timestamp.
            timestamp=f"2026-09-20T12:0{i}:00+00:00",
        )
        for i in range(5)
    ],
    _event(
        "file_written",
        process="dropper.exe",
        pid=4242,
        target="/etc/cron.d/persistence",
        severity="HIGH",
    ),
]


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
@pytest.fixture(scope="module", autouse=True)
def _schema():
    """These are unit tests of the orchestration, so the app lifespan is not run."""
    Base.metadata.create_all(bind=engine)
    yield


#: One stored sample for the whole module. Writing a fresh file per test would
#: create and then clean up ~21 of them, and this environment refuses a bulk
#: deletion (`SAFE_DELETE_BULK_CONFIRM_REQUIRED`, turn-scoped) — which surfaces
#: as *unrelated* tests failing later in the same run, since their own
#: `unlink()` calls then trip the guard. The bytes are what the assertions care
#: about, not the path.
_SAMPLE_REL = "samples/fake-fixture/dropper.exe"


@pytest.fixture(scope="module")
def _sample_on_disk():
    stored = storage.path_of(_SAMPLE_REL)
    stored.parent.mkdir(parents=True, exist_ok=True)
    stored.write_bytes(SAMPLE_BYTES)
    return _SAMPLE_REL


@pytest.fixture(scope="module")
def _workdir(tmp_path_factory):
    """The sandbox workdir for this module.

    `sandbox_workdir` is not redirected by `conftest.py`, so without this every
    run is written into the repository's real `data/sandbox/`.
    """
    return tmp_path_factory.mktemp("sandbox-runs")


@pytest.fixture
def sandbox_env(monkeypatch, _workdir):
    """Enable the sandbox and make the fake driver the selected backend.

    `sandbox_backend` is set to the fake's name rather than relying on registry
    order: on a host with VirtualBox installed the *real* Windows driver reports
    itself available, and auto-selection would then try to boot a guest.
    """
    monkeypatch.setattr(settings, "sandbox_enabled", True)
    monkeypatch.setattr(settings, "sandbox_backend", "fake")
    monkeypatch.setattr(settings, "sandbox_workdir", _workdir)

    def _install(driver: FakeDriver) -> FakeDriver:
        monkeypatch.setattr(
            driver_registry, "_registry", driver_registry.drivers() + [driver]
        )
        return driver

    return _install


@pytest.fixture
def case(_sample_on_disk):
    """An analysis over the shared stored sample, removed again afterwards."""
    tag = uuid.uuid4().hex[:10]
    db = SessionLocal()
    sample = models.Sample(
        sample_id=f"SMP-FAKE-{tag}",
        filename="dropper.exe",
        sha256=(uuid.uuid4().hex + uuid.uuid4().hex)[:64],
        md5=uuid.uuid4().hex[:32],
        sha1=uuid.uuid4().hex[:40],
        size=len(SAMPLE_BYTES),
        mime_type="application/x-dosexec",
        storage_path=_sample_on_disk,
        status="ANALYZING",
    )
    db.add(sample)
    db.commit()
    db.refresh(sample)

    analysis = models.Analysis(
        analysis_id=f"ANL-FAKE-{tag}", sample_id=sample.id, status="RUNNING"
    )
    db.add(analysis)
    db.commit()
    db.refresh(analysis)

    try:
        yield db, sample, analysis
    finally:
        db.rollback()
        db.query(models.BehaviorEvent).filter(
            models.BehaviorEvent.sample_id == sample.id
        ).delete(synchronize_session=False)
        db.query(models.Detection).filter(
            models.Detection.analysis_id == analysis.id
        ).delete(synchronize_session=False)
        db.query(models.AnalysisStage).filter(
            models.AnalysisStage.analysis_id == analysis.id
        ).delete(synchronize_session=False)
        db.query(models.TimelineEvent).filter(
            models.TimelineEvent.analysis_id == analysis.id
        ).delete(synchronize_session=False)
        db.query(models.SandboxRun).filter(
            models.SandboxRun.analysis_id == analysis.id
        ).delete(synchronize_session=False)
        db.query(models.Analysis).filter(
            models.Analysis.id == analysis.id
        ).delete(synchronize_session=False)
        db.query(models.Sample).filter(
            models.Sample.id == sample.id
        ).delete(synchronize_session=False)
        db.commit()
        db.close()


def _run(db, sample, analysis) -> dict:
    """Drive the real sandbox stage; the installed fake driver is what runs."""
    context: dict = {}
    analyzer._run_stage_sandbox(db, analysis, sample, SAMPLE_BYTES, context)
    return context


def _stages(db, analysis) -> dict[str, str]:
    return {
        row.name: row.status
        for row in db.query(models.AnalysisStage)
        .filter(models.AnalysisStage.analysis_id == analysis.id)
        .all()
    }


def _run_row(db, analysis) -> "models.SandboxRun":
    return (
        db.query(models.SandboxRun)
        .filter(models.SandboxRun.analysis_id == analysis.id)
        .one()
    )


# ---------------------------------------------------------------------------
# Availability and selection
# ---------------------------------------------------------------------------
def test_a_registered_driver_makes_the_sandbox_available(sandbox_env):
    sandbox_env(FakeDriver())

    ok, reason = sandbox_service.backend_available()

    assert ok is True
    assert reason == "fake"


def test_the_selected_backend_is_recorded_on_the_run_row(sandbox_env, case):
    db, sample, analysis = case
    sandbox_env(FakeDriver())

    _run(db, sample, analysis)

    run = _run_row(db, analysis)
    assert run.backend == "fake"
    assert run.status == "COMPLETED"


def test_the_driver_receives_the_stored_sample_bytes_and_the_configured_timeout(
    sandbox_env, case
):
    """The contract the analyzer promises the driver, asserted directly.

    A driver handed a path that is not a file, or a timeout of 0, produces
    telemetry for the wrong sample for the wrong duration — and nothing in the
    returned result would say so.
    """
    db, sample, analysis = case
    driver = sandbox_env(FakeDriver())

    _run(db, sample, analysis)

    call = driver.calls[0]
    assert call["filename"] == "dropper.exe"
    assert call["mime_type"] == "application/x-dosexec"
    assert call["timeout"] == settings.sandbox_timeout_seconds
    assert call["isolated"] == settings.sandbox_network_isolated
    assert call["sample_is_file"] is True, "the driver was handed a non-file path"
    assert call["sample_bytes"] == SAMPLE_BYTES


def test_a_sample_with_no_stored_path_falls_back_to_the_bytes_in_hand(
    sandbox_env, case
):
    """The documented fallback must actually be reachable.

    `detonate()` falls back to the in-memory bytes "covers in-memory fixtures",
    but `Sample.storage_path` defaults to `""` and `storage.path_of("")` returns
    the storage *root* — a directory, which exists. An `exists()` guard therefore
    never fires and the driver is handed a directory instead of a sample.
    """
    db, sample, analysis = case
    sample.storage_path = ""
    db.commit()

    driver = sandbox_env(FakeDriver())
    _run(db, sample, analysis)

    assert driver.calls[0]["sample_is_file"] is True
    assert driver.calls[0]["sample_bytes"] == SAMPLE_BYTES


# ---------------------------------------------------------------------------
# The live property — the reason LiveRecorder exists
# ---------------------------------------------------------------------------
def test_a_streaming_driver_persists_each_event_before_the_next_one(sandbox_env, case):
    """Regression: events must land *as they happen*, not in one batch at the end.

    `LiveRecorder` was written because every event used to be written only after
    the run finished, so the "live" console showed nothing until it was over. The
    assertion is the ordering, not the total: counting after each streamed event
    must give 1, 2, 3 — a batch-at-the-end implementation gives 0, 0, 0.
    """
    db, sample, analysis = case
    observed: list[int] = []

    def _peek(_ev):
        s = SessionLocal()
        try:
            observed.append(
                s.query(models.BehaviorEvent)
                .filter(models.BehaviorEvent.sample_id == sample.id)
                .count()
            )
        finally:
            s.close()

    events = [_event("file_written", target=f"/tmp/step{i}.bin") for i in range(3)]
    sandbox_env(FakeDriver(events=events, after_event=_peek))

    _run(db, sample, analysis)

    assert observed == [1, 2, 3], (
        f"events were not persisted as they streamed (saw {observed})"
    )


def test_a_streamed_run_is_not_persisted_a_second_time(sandbox_env, case):
    """`normalize()` must not re-insert what the live sink already wrote.

    The signal is `_persisted_incrementally`; without it every streamed event is
    duplicated, which doubles the counters and makes the console show each event
    twice.
    """
    db, sample, analysis = case
    events = [_event("file_written", target=f"/tmp/dup{i}.bin") for i in range(4)]
    sandbox_env(FakeDriver(events=events, stream=True))

    _run(db, sample, analysis)

    rows = (
        db.query(models.BehaviorEvent)
        .filter(models.BehaviorEvent.sample_id == sample.id)
        .count()
    )
    assert rows == len(events)


def test_a_non_streaming_driver_is_persisted_in_one_batch(sandbox_env, case):
    """A driver that cannot stream still fills the console — at the end."""
    db, sample, analysis = case
    events = [_event("file_written", target=f"/tmp/batch{i}.bin") for i in range(3)]
    sandbox_env(FakeDriver(events=events, stream=False))

    _run(db, sample, analysis)

    rows = (
        db.query(models.BehaviorEvent)
        .filter(models.BehaviorEvent.sample_id == sample.id)
        .count()
    )
    assert rows == len(events)


# ---------------------------------------------------------------------------
# The event's own clock must survive persistence
# ---------------------------------------------------------------------------
# `BehaviorEvent.timestamp` was `_now()` unconditionally, so every event in a run
# was stamped with the instant it was inserted. A streaming driver hides that
# (events arrive as they occur); a driver that returns its telemetry in one batch
# at the end does not — every event lands in the same millisecond. That silently
# disabled every detection with a time dimension, `NETWORK_BEACONING` included,
# which is why the beacon test above is the one that found it.
def test_a_stored_event_keeps_the_time_the_driver_reported(sandbox_env, case):
    db, sample, analysis = case
    when = "2026-09-20T08:15:30+00:00"
    events = [_event("file_written", target="/tmp/clock.bin", timestamp=when)]
    sandbox_env(FakeDriver(events=events, stream=False))

    _run(db, sample, analysis)

    row = (
        db.query(models.BehaviorEvent)
        .filter(models.BehaviorEvent.sample_id == sample.id)
        .one()
    )
    # SQLite round-trips `DateTime(timezone=True)` as a naive string, so the
    # offset is dropped on read; the *instant* is preserved, and
    # `behavior_rules._epoch` assumes UTC for a naive value, so the two agree.
    assert row.timestamp.replace(tzinfo=None).isoformat() == "2026-09-20T08:15:30"


def test_a_streamed_event_keeps_its_time_too(sandbox_env, case):
    """Both persistence paths must agree, or the two driver classes disagree."""
    db, sample, analysis = case
    when = "2026-09-20T08:15:30+00:00"
    events = [_event("file_written", target="/tmp/clock2.bin", timestamp=when)]
    sandbox_env(FakeDriver(events=events, stream=True))

    _run(db, sample, analysis)

    row = (
        db.query(models.BehaviorEvent)
        .filter(models.BehaviorEvent.sample_id == sample.id)
        .one()
    )
    assert row.timestamp.replace(tzinfo=None).isoformat() == "2026-09-20T08:15:30"


def test_a_numeric_epoch_timestamp_is_understood(sandbox_env, case):
    """The in-memory drivers report `ts_epoch`; `_epoch` reads it, so store it."""
    db, sample, analysis = case
    events = [_event("file_written", target="/tmp/epoch.bin", timestamp=1_789_899_600)]
    sandbox_env(FakeDriver(events=events, stream=False))

    _run(db, sample, analysis)

    row = (
        db.query(models.BehaviorEvent)
        .filter(models.BehaviorEvent.sample_id == sample.id)
        .one()
    )
    assert row.timestamp.year == 2026


def test_an_unusable_timestamp_falls_back_to_now_instead_of_failing(
    sandbox_env, case
):
    """A bad clock must cost one field, not the run."""
    db, sample, analysis = case
    events = [_event("file_written", target="/tmp/bad.bin", timestamp="not-a-date")]
    sandbox_env(FakeDriver(events=events, stream=False))

    context = _run(db, sample, analysis)

    assert len(context["behavior_events"]) == 1
    row = (
        db.query(models.BehaviorEvent)
        .filter(models.BehaviorEvent.sample_id == sample.id)
        .one()
    )
    assert row.timestamp is not None


# ---------------------------------------------------------------------------
# Telemetry -> detections (the payoff, unreachable with the sandbox disabled)
# ---------------------------------------------------------------------------
def test_telemetry_from_the_run_becomes_named_detections(sandbox_env, case):
    """The whole point of the sandbox: events in, named findings out.

    `test_full_analysis_pipeline` can never reach this — with `SANDBOX_ENABLED`
    false it has no telemetry, so `detections: 0` there means "nothing ran",
    not "nothing found".
    """
    db, sample, analysis = case
    sandbox_env(FakeDriver(events=MALICIOUS_TELEMETRY))

    context = _run(db, sample, analysis)

    found = {d["detection_id"] for d in context["detections"]}
    assert "EXEC_POWERSHELL_ENCODED" in found
    assert "PERSISTENCE_RUN_KEY" in found
    assert "NETWORK_BEACONING" in found

    stored = {
        row.detection_id
        for row in db.query(models.Detection)
        .filter(models.Detection.analysis_id == analysis.id)
        .all()
    }
    assert {"EXEC_POWERSHELL_ENCODED", "PERSISTENCE_RUN_KEY"} <= stored


def test_a_detection_carries_its_technique_and_severity(sandbox_env, case):
    """A detection without a technique is a log line, not a finding."""
    db, sample, analysis = case
    sandbox_env(FakeDriver(events=MALICIOUS_TELEMETRY))

    context = _run(db, sample, analysis)

    by_id = {d["detection_id"]: d for d in context["detections"]}
    assert by_id["EXEC_POWERSHELL_ENCODED"]["technique_id"] == "T1059.001"
    assert by_id["EXEC_POWERSHELL_ENCODED"]["severity"] == "HIGH"
    assert by_id["PERSISTENCE_RUN_KEY"]["technique_id"] == "T1547.001"


def test_a_clean_run_produces_events_but_no_detections(sandbox_env, case):
    """The other half of the assertion above: detections must be *earned*.

    Without this, a rule set that fired on everything would still pass the test
    above.
    """
    db, sample, analysis = case
    benign = [
        _event("file_opened", process="dropper.exe", target="/usr/lib/libc.so.6"),
        _event("process_created", process="dropper.exe", command_line="dropper.exe"),
    ]
    sandbox_env(FakeDriver(events=benign))

    context = _run(db, sample, analysis)

    assert context["detections"] == []
    assert len(context["behavior_events"]) == len(benign)


# ---------------------------------------------------------------------------
# The stage state machine
# ---------------------------------------------------------------------------
def test_the_three_sandbox_stages_complete_rather_than_skip(sandbox_env, case):
    """With a backend present, `SKIPPED` would be a lie."""
    db, sample, analysis = case
    sandbox_env(FakeDriver(events=MALICIOUS_TELEMETRY))

    _run(db, sample, analysis)

    stages = _stages(db, analysis)
    for name in ("SANDBOX_QUEUED", "SANDBOX_RUNNING", "BEHAVIOR_PROCESSING"):
        assert stages[name] == "COMPLETED", f"{name} was {stages[name]}"


def test_without_a_backend_the_stages_skip_with_a_reason(sandbox_env, case, monkeypatch):
    """The skipped path must still name why, rather than reporting success."""
    db, sample, analysis = case
    monkeypatch.setattr(settings, "sandbox_enabled", False)

    _run(db, sample, analysis)

    rows = (
        db.query(models.AnalysisStage)
        .filter(
            models.AnalysisStage.analysis_id == analysis.id,
            models.AnalysisStage.name.in_(
                ("SANDBOX_QUEUED", "SANDBOX_RUNNING", "BEHAVIOR_PROCESSING")
            ),
        )
        .all()
    )
    assert {r.status for r in rows} == {"SKIPPED"}
    assert all(r.detail.get("reason") for r in rows), "a skip without a reason"
    assert (
        db.query(models.SandboxRun)
        .filter(models.SandboxRun.analysis_id == analysis.id)
        .count()
        == 0
    )


def test_a_failed_detonation_fails_the_analysis_and_blames_the_running_stage(
    sandbox_env, case
):
    """A run that never executed must not finish on a verdict.

    Scoring the (inert) container of an archive whose contents were never
    executed can come out BENIGN — a false negative on real malware. The failure
    must also be attributed to SANDBOX_RUNNING, not to the queued stage the loop
    happens to be on.
    """
    db, sample, analysis = case
    sandbox_env(FakeDriver(error="guest never reported ready", stream=False))

    with pytest.raises(analyzer.StageFailure) as exc:
        _run(db, sample, analysis)

    assert exc.value.stage == "SANDBOX_RUNNING"
    assert "guest never reported ready" in str(exc.value)

    run = _run_row(db, analysis)
    assert run.status == "FAILED"
    assert "guest never reported ready" in (run.error or "")

    stages = _stages(db, analysis)
    assert stages["SANDBOX_QUEUED"] == "COMPLETED"
    assert stages["SANDBOX_RUNNING"] == "FAILED"
    assert "BEHAVIOR_PROCESSING" not in stages, "behavior ran on a failed detonation"


def test_a_run_that_produced_no_events_is_not_a_failure(sandbox_env, case):
    """Zero events with no error is a real (if dull) result, not a broken run."""
    db, sample, analysis = case
    sandbox_env(FakeDriver(events=[]))

    context = _run(db, sample, analysis)

    stages = _stages(db, analysis)
    assert stages["SANDBOX_RUNNING"] == "COMPLETED"
    assert stages["BEHAVIOR_PROCESSING"] == "COMPLETED"
    assert context["detections"] == []


# ---------------------------------------------------------------------------
# Counters and the recorded result
# ---------------------------------------------------------------------------
def test_the_run_row_records_what_the_driver_reported(sandbox_env, case):
    db, sample, analysis = case
    sandbox_env(
        FakeDriver(
            events=MALICIOUS_TELEMETRY, duration_ms=4321, exit_code=7, vm_name="smahg-fake"
        )
    )

    _run(db, sample, analysis)

    run = _run_row(db, analysis)
    assert run.duration_ms == 4321
    assert run.exit_code == 7
    assert run.vm_name == "smahg-fake"
    assert run.started_at is not None and run.finished_at is not None
    assert run.output_path, "the raw trace path must be recorded for evidence"


def test_the_event_counters_are_recomputed_from_the_telemetry(sandbox_env, case):
    """The counters drive the UI's summary; they are derived, not reported."""
    db, sample, analysis = case
    sandbox_env(FakeDriver(events=MALICIOUS_TELEMETRY))

    _run(db, sample, analysis)

    run = _run_row(db, analysis)
    # Two distinct processes appear in the telemetry: dropper.exe and powershell.exe.
    assert run.process_count == 2
    assert run.network_event_count == 5
    assert run.file_event_count == 1


def test_the_behavior_summary_is_available_to_the_rest_of_the_pipeline(sandbox_env, case):
    """Downstream stages read `context`, so the keys must be there."""
    db, sample, analysis = case
    sandbox_env(FakeDriver(events=MALICIOUS_TELEMETRY))

    context = _run(db, sample, analysis)

    assert context["behavior_events"]
    assert context["behavior_summary"]["event_count"] == len(MALICIOUS_TELEMETRY)
    assert "c2.badhost.net:8443" in context["behavior_summary"]["network_endpoints"]
    assert context["baseline"]["kept"] == len(MALICIOUS_TELEMETRY)
