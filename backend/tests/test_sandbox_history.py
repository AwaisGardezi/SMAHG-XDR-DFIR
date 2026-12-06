"""Selective detonation-history deletion.

The operator decides which finished runs to keep. Deleting one must remove
everything it stored — behaviour events, run directory, host-temp captures and
the disposable VM clone — while an active run is refused, and a bulk selection
must not let one active run block the finished runs beside it.
"""
from __future__ import annotations

import tempfile
import uuid
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.config import settings
from app.database import Base, SessionLocal, engine
from app.main import app
from app.models import AuditLog, BehaviorEvent, Sample, SandboxRun


def _login(client: TestClient) -> str:
    resp = client.post(
        "/api/v1/auth/login", data={"username": "admin", "password": "admin123"}
    )
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


def _headers(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture()
def workdir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(settings, "sandbox_workdir", tmp_path)
    return tmp_path


def _seed_run(
    *,
    status: str = "COMPLETED",
    events: int = 2,
    vm_name: str = "",
) -> tuple[str, Path]:
    """Create a sample, one run and its stored events on disk and in the DB."""
    Base.metadata.create_all(engine)
    tag = uuid.uuid4().hex[:10].upper()
    run_id = f"SBX-HIST-{tag}"
    db = SessionLocal()
    try:
        sample = Sample(
            sample_id=f"SMP-HIST-{tag}",
            filename=f"history-{tag}.exe",
            sha256=uuid.uuid4().hex + uuid.uuid4().hex,
            status="COMPLETED",
            verdict="SUSPICIOUS",
            risk_score=61.0,
            risk_level="High",
            mime_type="application/x-dosexec",
        )
        db.add(sample)
        db.flush()
        run = SandboxRun(
            run_id=run_id,
            sample_id=sample.id,
            backend="local",
            vm_name=vm_name,
            status=status,
            process_count=events,
        )
        db.add(run)
        db.flush()
        for index in range(events):
            db.add(
                BehaviorEvent(
                    run_id=run.id,
                    sample_id=sample.id,
                    event_type="process_created",
                    process="cmd.exe",
                    pid=100 + index,
                    target=f"C:\\smahg\\event-{index}.txt",
                )
            )
        db.commit()
    finally:
        db.close()

    run_dir = settings.sandbox_workdir / "runs" / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "recording-screen0.webm").write_bytes(b"video" * 128)
    (run_dir / "screenshot_before.png").write_bytes(b"png" * 64)
    (run_dir / "artifacts").mkdir()
    (run_dir / "artifacts" / "dropped.exe").write_bytes(b"MZ" + b"\x00" * 128)
    return run_id, run_dir


def _temp_capture(run_id: str) -> Path:
    path = Path(tempfile.gettempdir()) / f"smahg-win-{run_id}-screenshot_before.png"
    path.write_bytes(b"capture")
    return path


def _db_counts(run_id: str) -> tuple[bool, int]:
    db = SessionLocal()
    try:
        run = db.query(SandboxRun).filter(SandboxRun.run_id == run_id).first()
        if run is None:
            return False, 0
        count = (
            db.query(BehaviorEvent)
            .filter(BehaviorEvent.run_id == run.id)
            .count()
        )
        return True, count
    finally:
        db.close()


def test_delete_finished_run_removes_all_stored_evidence(workdir: Path):
    with TestClient(app) as client:
        token = _login(client)
        # A non-clone VM name must never reach the hypervisor: this is the
        # guard that keeps history deletion away from the base image.
        run_id, run_dir = _seed_run(vm_name="smahg-win10-base")
        capture = _temp_capture(run_id)

        response = client.delete(
            f"/api/v1/sandbox/runs/{run_id}", headers=_headers(token)
        )

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["run_id"] == run_id
    assert body["deleted"] == [run_id]
    assert body["skipped"] == []
    assert body["deleted_events"] == 2
    assert body["removed_run_dirs"] == 1
    assert body["removed_vms"] == []
    assert body["freed_bytes"] > 0
    assert not run_dir.exists()
    assert not capture.exists()
    assert _db_counts(run_id) == (False, 0)

    db = SessionLocal()
    try:
        audit_row = (
            db.query(AuditLog)
            .filter(
                AuditLog.action == "sandbox_history_delete",
                AuditLog.resource_id == run_id,
            )
            .first()
        )
        assert audit_row is not None
        assert audit_row.detail["deleted"] == [run_id]
    finally:
        db.close()


def test_active_run_cannot_be_deleted(workdir: Path):
    with TestClient(app) as client:
        token = _login(client)
        run_id, run_dir = _seed_run(status="RUNNING")

        response = client.delete(
            f"/api/v1/sandbox/runs/{run_id}", headers=_headers(token)
        )

    assert response.status_code == 409, response.text
    assert "still RUNNING" in response.json()["detail"]
    assert run_dir.exists()
    assert _db_counts(run_id) == (True, 2)

    # Leave the shared test database tidy.
    db = SessionLocal()
    try:
        run = db.query(SandboxRun).filter(SandboxRun.run_id == run_id).first()
        if run is not None:
            db.query(BehaviorEvent).filter(BehaviorEvent.run_id == run.id).delete()
            db.delete(run)
            db.commit()
    finally:
        db.close()


def test_bulk_delete_removes_chosen_runs_and_reports_skipped(workdir: Path):
    with TestClient(app) as client:
        token = _login(client)
        # Seed after startup: a QUEUED row that predates the app is deliberately
        # failed by sandbox recovery, and this test needs it to stay active.
        active_id, active_dir = _seed_run(status="QUEUED", events=1)
        first_id, first_dir = _seed_run(events=2)
        second_id, second_dir = _seed_run(events=3)
        unknown_id = "SBX-HIST-DOES-NOT-EXIST"
        response = client.post(
            "/api/v1/sandbox/runs/delete",
            headers=_headers(token),
            json={"run_ids": [first_id, active_id, second_id, unknown_id]},
        )

    assert response.status_code == 200, response.text
    body = response.json()
    assert sorted(body["deleted"]) == sorted([first_id, second_id])
    assert body["deleted_events"] == 5
    assert body["removed_run_dirs"] == 2

    reasons = {row["run_id"]: row["reason"] for row in body["skipped"]}
    assert active_id in reasons and "QUEUED" in reasons[active_id]
    assert unknown_id in reasons and "not found" in reasons[unknown_id]

    assert not first_dir.exists()
    assert not second_dir.exists()
    assert active_dir.exists()
    assert _db_counts(first_id) == (False, 0)
    assert _db_counts(second_id) == (False, 0)
    assert _db_counts(active_id) == (True, 1)

    db = SessionLocal()
    try:
        run = db.query(SandboxRun).filter(SandboxRun.run_id == active_id).first()
        if run is not None:
            db.query(BehaviorEvent).filter(BehaviorEvent.run_id == run.id).delete()
            db.delete(run)
            db.commit()
    finally:
        db.close()


def test_history_delete_requires_authentication(workdir: Path):
    with TestClient(app) as client:
        single = client.delete("/api/v1/sandbox/runs/SBX-HIST-UNAUTH")
        bulk = client.post(
            "/api/v1/sandbox/runs/delete",
            json={"run_ids": ["SBX-HIST-UNAUTH"]},
        )
    assert single.status_code == 401
    assert bulk.status_code == 401
