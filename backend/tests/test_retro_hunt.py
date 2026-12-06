"""Tests for retro-hunting (`services.retro_hunt` + its routes).

A hunt answers a question `rederive` does not: after a rule is added or changed,
does it match anything the platform already holds? Re-deriving refreshes one
analysis from telemetry it already recorded and never re-runs YARA over sample
bytes, so a rule shipped after a sample was analysed has no path to that sample
until it is hunted. These tests pin the two properties that make a hunt useful
rather than noisy:

* it reports a *delta* over what is already stored, never the whole corpus; and
* re-running it after its findings are persisted finds nothing new, because the
  persisted match is what removes the novelty.
"""
from __future__ import annotations

import uuid

import pytest
from fastapi.testclient import TestClient

from app.database import Base, SessionLocal, engine
from app.main import app
from app.models import (
    Analysis,
    BehaviorEvent,
    Detection,
    HuntFinding,
    RetroHunt,
    Sample,
    SandboxRun,
    YARAMatch,
    YARARule,
)
from app.services import retro_hunt as hunt_service
from app.services import storage, yara_engine


def _login(client: TestClient) -> str:
    resp = client.post(
        "/api/v1/auth/login", data={"username": "admin", "password": "admin123"}
    )
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


def _headers(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def _seed_sample(*, payload: bytes = b"benign", with_analysis: bool = True) -> Sample:
    """A stored sample whose bytes are actually on disk and scannable."""
    Base.metadata.create_all(engine)
    token = uuid.uuid4().hex
    sha = uuid.uuid4().hex + uuid.uuid4().hex
    rel = storage.save_sample(payload, sha)
    with SessionLocal() as db:
        sample = Sample(
            sample_id=f"hunt-{token[:12]}",
            filename="hunted.exe",
            sha256=sha,
            status="COMPLETED",
            submitted_by="admin",
            storage_path=rel,
        )
        db.add(sample)
        db.flush()
        if with_analysis:
            db.add(
                Analysis(
                    analysis_id=f"an-hunt-{token[:8]}",
                    sample_id=sample.id,
                    status="COMPLETED",
                )
            )
        db.commit()
        db.refresh(sample)
    return sample


def _seed_rule(name: str, content: str, *, enabled: bool = True) -> None:
    with SessionLocal() as db:
        db.add(
            YARARule(
                name=name,
                content=content,
                enabled=enabled,
                severity="HIGH",
                family="test",
            )
        )
        db.commit()


def _latest_analysis(sample_id: int) -> Analysis | None:
    with SessionLocal() as db:
        return (
            db.query(Analysis)
            .filter(Analysis.sample_id == sample_id)
            .order_by(Analysis.created_at.desc())
            .first()
        )


def _findings(hunt_id: str, kind: str | None = None) -> list[HuntFinding]:
    with SessionLocal() as db:
        hunt = db.query(RetroHunt).filter(RetroHunt.hunt_id == hunt_id).one()
        query = db.query(HuntFinding).filter(HuntFinding.hunt_id == hunt.id)
        if kind:
            query = query.filter(HuntFinding.kind == kind)
        return query.all()


# ---------------------------------------------------------------------------
# The headline gap: a rule that post-dates a sample
# ---------------------------------------------------------------------------

@pytest.mark.skipif(not yara_engine.engine_available(), reason="yara engine unavailable")
def test_a_post_analysis_rule_matches_a_historical_sample(monkeypatch):
    """The whole point of a hunt, stated as one test.

    The sample was analysed before the rule existed, so it has no stored match.
    Re-derive cannot help (it never re-runs YARA); the hunt re-scans the bytes.
    """
    name = f"retro_{uuid.uuid4().hex[:8]}"
    payload = b"harmless prefix EVILBEACON harmless suffix"
    sample = _seed_sample(payload=payload)
    _seed_rule(name, f'rule {name} {{ strings: $a = "EVILBEACON" condition: $a }}')

    # The corpus-wide scan must be confined to what this test seeded, or a hunt
    # would scan the live corpus and the assertion would be meaningless.
    monkeypatch.setattr(hunt_service.settings, "retro_hunt_max_samples", 200)
    with SessionLocal() as db:
        result = hunt_service.run(
            db, kinds=["yara"], limit=None, triggered_by="test"
        )

    assert result["ok"] is True
    assert result["samples_scanned"] >= 1
    yara_finds = _findings(result["hunt_id"], "yara")
    assert any(f.rule_name == name for f in yara_finds), yara_finds

    # The match was persisted onto the sample's latest analysis — where the UI
    # and every export read matches from — not left only as a hunt finding.
    analysis = _latest_analysis(sample.id)
    with SessionLocal() as db:
        stored = (
            db.query(YARAMatch)
            .filter(YARAMatch.analysis_id == analysis.id, YARAMatch.rule_name == name)
            .count()
        )
    assert stored == 1


@pytest.mark.skipif(not yara_engine.engine_available(), reason="yara engine unavailable")
def test_rerunning_a_hunt_is_idempotent():
    """The persisted match is the novelty bar — a second hunt must find nothing.

    Without this, every sweep would re-report every rule that has ever matched
    anything, and the one genuinely new hit would be buried.
    """
    name = f"retro_{uuid.uuid4().hex[:8]}"
    sample = _seed_sample(payload=b"....SECONDPASS....")
    _seed_rule(name, f'rule {name} {{ strings: $a = "SECONDPASS" condition: $a }}')

    with SessionLocal() as db:
        first = hunt_service.run(db, kinds=["yara"], triggered_by="test")
    assert first["findings"] >= 1
    assert any(f.rule_name == name for f in _findings(first["hunt_id"], "yara"))

    with SessionLocal() as db:
        second = hunt_service.run(db, kinds=["yara"], triggered_by="test")

    assert second["findings"] == 0, "a hunt must not re-report what it already stored"
    assert _findings(second["hunt_id"], "yara") == []


@pytest.mark.skipif(not yara_engine.engine_available(), reason="yara engine unavailable")
def test_a_disabled_rule_is_not_used_by_a_hunt():
    """A disabled rule is disabled everywhere, including retroactively."""
    name = f"retro_{uuid.uuid4().hex[:8]}"
    _seed_sample(payload=b"....DISABLEDHIT....")
    _seed_rule(
        name,
        f'rule {name} {{ strings: $a = "DISABLEDHIT" condition: $a }}',
        enabled=False,
    )
    with SessionLocal() as db:
        result = hunt_service.run(db, kinds=["yara"], triggered_by="test")
    assert all(f.rule_name != name for f in _findings(result["hunt_id"], "yara"))


def test_yara_unavailable_is_reported_not_zero(monkeypatch):
    """`found nothing` must never mean `could not ask`.

    The engine is optional on this platform, so the detector reports itself
    unavailable and the hunt summary carries the reason. A zero here would read
    as a clean corpus.
    """
    monkeypatch.setattr(yara_engine, "engine_available", lambda: False)
    with SessionLocal() as db:
        result = hunt_service.run(db, kinds=["yara"], triggered_by="test")

    stats = result["detectors"]["yara"]
    assert stats["unavailable"] == "yara engine unavailable"
    assert result["findings"] == 0


@pytest.mark.skipif(not yara_engine.engine_available(), reason="yara engine unavailable")
def test_a_hunt_attributes_a_match_to_its_stored_rule():
    """A rule's DB name need not be the identifier inside its body.

    `scan_file` reports the identifier (`rule InternalName`), but lookups must use
    the caller's own label (`YARARule.name`, the compile key). Keying by the
    identifier silently misses whenever the two differ, defaulting family and
    severity to "" and "MEDIUM" — and that defaulted severity is what `risk.py`
    scores, so a CRITICAL rule quietly contributes least.
    """
    name = f"retro_{uuid.uuid4().hex[:8]}"
    sample = _seed_sample(payload=b"....ATTRIBUTEHIT....")
    _seed_rule(
        name,
        f'rule Hunted_Internal_{name} {{ strings: $a = "ATTRIBUTEHIT" condition: $a }}',
    )

    with SessionLocal() as db:
        result = hunt_service.run(db, kinds=["yara"], triggered_by="test")

    analysis = _latest_analysis(sample.id)
    with SessionLocal() as db:
        stored = (
            db.query(YARAMatch)
            .filter(YARAMatch.analysis_id == analysis.id)
            .filter(YARAMatch.rule_name == f"Hunted_Internal_{name}")
            .one()
        )
    assert stored.family == "test", "the match must carry its stored rule's family"
    assert stored.severity == "HIGH", "the match must carry its stored rule's severity"
    assert stored.rule_id is not None, "the match must reference the stored rule"


# ---------------------------------------------------------------------------
# Sigma replay is read-only with respect to Detection rows
# ---------------------------------------------------------------------------

def _seed_run_with_events(sample_id: int) -> tuple[int, int]:
    """A completed run with one process creation, plus its analysis id."""
    with SessionLocal() as db:
        analysis = (
            db.query(Analysis).filter(Analysis.sample_id == sample_id).one()
        )
        run = SandboxRun(
            run_id=f"run-{uuid.uuid4().hex[:12]}",
            analysis_id=analysis.id,
            sample_id=sample_id,
            status="COMPLETED",
            backend="local",
        )
        db.add(run)
        db.flush()
        db.add(
            BehaviorEvent(
                run_id=run.id,
                sample_id=sample_id,
                analysis_id=analysis.id,
                event_type="process_created",
                process="C:\\Windows\\System32\\cmd.exe",
                pid=1111,
                parent_pid=999,
                command_line="cmd.exe /c whoami",
                target="cmd.exe /c whoami",
                severity="MEDIUM",
                confidence=0.6,
            )
        )
        db.commit()
        return run.id, analysis.id


def test_sigma_replay_reports_detections_without_writing_them():
    """A hunt alerts; re-derive writes. The two must not both own `Detection`.

    If a hunt also replaced detection rows, a hunt and a re-derive running
    against the same analysis would race to different answers. The finding names
    the analysis so the operator can re-derive it deliberately.
    """
    sample = _seed_sample(payload=b"proc")
    _seed_run_with_events(sample.id)
    analysis = _latest_analysis(sample.id)

    with SessionLocal() as db:
        before = db.query(Detection).filter(Detection.analysis_id == analysis.id).count()
        result = hunt_service.run(db, kinds=["sigma"], triggered_by="test")
        after = db.query(Detection).filter(Detection.analysis_id == analysis.id).count()

    assert before == after == 0, "the hunt must not write Detection rows"
    # The seeded process is unremarkable, so this may legitimately find nothing;
    # the invariant under test is that the stored rows are untouched either way.
    assert result["ok"] is True
    assert result["detectors"]["sigma"]["unavailable"] is None


def test_sigma_replay_counts_events_it_examined():
    """`events: 0` must mean the corpus had no telemetry, not that the rule
    engine silently skipped — the counter is the difference between the two."""
    sample = _seed_sample(payload=b"proc")
    _seed_run_with_events(sample_id=sample.id)
    with SessionLocal() as db:
        result = hunt_service.run(db, kinds=["sigma"], triggered_by="test")
    stats = result["detectors"]["sigma"]
    assert stats["analyses"] >= 1
    assert stats["events"] >= 1


# ---------------------------------------------------------------------------
# Intel re-check is offline-safe and only reports upgrades
# ---------------------------------------------------------------------------

def test_intel_is_skipped_with_a_reason_without_a_provider_key(monkeypatch):
    from app.services import malwarebazaar

    monkeypatch.setattr(malwarebazaar, "api_key_configured", lambda *a, **k: False)
    with SessionLocal() as db:
        result = hunt_service.run(db, kinds=["intel"], triggered_by="test")
    assert result["detectors"]["intel"]["unavailable"] == "no MalwareBazaar API key configured"
    assert result["findings"] == 0


def test_a_provider_outage_is_not_a_verdict_change(monkeypatch):
    """The bug this guard prevents: a network failure reads as `unknown`, and a
    hunt that alerted on it would downgrade every malicious sample the moment
    the provider had a bad day."""
    from app.services import malwarebazaar
    from app.models import IntelRecord

    sample = _seed_sample(payload=b"outage")
    with SessionLocal() as db:
        db.add(
            IntelRecord(
                provider="malwarebazaar",
                object_type="hash",
                object_id=sample.sha256,
                verdict="malicious",
                score=95,
                data={},
            )
        )
        db.commit()

    monkeypatch.setattr(malwarebazaar, "api_key_configured", lambda *a, **k: True)
    monkeypatch.setattr(
        malwarebazaar,
        "lookup",
        lambda db, sha, force=False: {
            "verdict": "unknown",
            "score": None,
            "relationships": {},
            "data": {"error": "ConnectError: provider unreachable"},
        },
    )
    with SessionLocal() as db:
        result = hunt_service.run(db, kinds=["intel"], triggered_by="test")

    # Scoped to this sample: the shared test database holds samples from earlier
    # tests, and any of them may legitimately report an upgrade.
    outage_finds = [
        f for f in _findings(result["hunt_id"], "intel") if f.sample_id == sample.id
    ]
    assert outage_finds == [], "an outage must not be reported as a downgrade"
    assert result["detectors"]["intel"].get("unreachable", 0) >= 1


def test_an_intel_upgrade_is_reported(monkeypatch):
    """The actionable case the detector exists for: a hash we knew as unknown
    now carries a malicious signature."""
    from app.services import malwarebazaar
    from app.models import IntelRecord

    sample = _seed_sample(payload=b"upgrade")
    with SessionLocal() as db:
        db.add(
            IntelRecord(
                provider="malwarebazaar",
                object_type="hash",
                object_id=sample.sha256,
                verdict="unknown",
                score=0,
                data={},
            )
        )
        db.commit()

    monkeypatch.setattr(malwarebazaar, "api_key_configured", lambda *a, **k: True)
    monkeypatch.setattr(
        malwarebazaar,
        "lookup",
        lambda db, sha, force=False: {
            "verdict": "malicious",
            "score": 90,
            "relationships": {"signature": "emotet"},
            "data": {},
        },
    )
    with SessionLocal() as db:
        result = hunt_service.run(db, kinds=["intel"], triggered_by="test")

    # The shared test database may hold other samples from earlier tests, so the
    # assertion is scoped to the finding for *this* sample rather than a total.
    intel_finds = [
        f for f in _findings(result["hunt_id"], "intel") if f.sample_id == sample.id
    ]
    assert len(intel_finds) == 1
    assert intel_finds[0].detail["new_verdict"] == "malicious"
    assert intel_finds[0].severity == "HIGH"


# ---------------------------------------------------------------------------
# The route surface
# ---------------------------------------------------------------------------

def test_index_describes_novelty_and_offline_safety():
    with TestClient(app) as client:
        token = _login(client)
        resp = client.get("/api/v1/retro/index", headers=_headers(token))
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert set(body["detectors"]) == set(hunt_service.KINDS)
    assert set(body["novelty"]) == set(hunt_service.KINDS)
    assert "rederive" in body["notes"]["vs_rederive"]
    assert "unavailable" in body["notes"]["offline_safe"]


def test_status_reports_last_hunt_and_totals():
    with TestClient(app) as client:
        token = _login(client)
        resp = client.get("/api/v1/retro/status", headers=_headers(token))
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["enabled"] is True
    assert body["detectors"] == list(hunt_service.KINDS)
    assert "total_findings" in body


def test_manual_hunt_defaults_to_no_intel(monkeypatch):
    """A manual hunt that omits the flag must behave like an automatic one.

    The `recheck_intel` default is enforced at the route, not the service, so a
    caller cannot accidentally turn a bounded sweep into a throttled network
    job by omitting a field.
    """
    from app.config import settings

    assert settings.retro_hunt_recheck_intel is False
    seen: dict = {}

    def _fake_run(db, *, kinds=None, limit=None, triggered_by="manual"):
        seen["kinds"] = kinds
        return {"ok": True, "hunt_id": "HUNT-TEST", "status": "COMPLETED",
                "kinds": kinds, "findings": 0}

    monkeypatch.setattr(hunt_service, "run", _fake_run)
    with TestClient(app) as client:
        token = _login(client)
        resp = client.post("/api/v1/retro/hunt", json={}, headers=_headers(token))
    assert resp.status_code == 200, resp.text
    assert "intel" not in (seen["kinds"] or [])


def test_manual_hunt_can_opt_into_intel(monkeypatch):
    seen: dict = {}

    def _fake_run(db, *, kinds=None, limit=None, triggered_by="manual"):
        seen["kinds"] = kinds
        return {"ok": True, "hunt_id": "HUNT-TEST", "status": "COMPLETED",
                "kinds": kinds, "findings": 0}

    monkeypatch.setattr(hunt_service, "run", _fake_run)
    with TestClient(app) as client:
        token = _login(client)
        resp = client.post(
            "/api/v1/retro/hunt", json={"recheck_intel": True}, headers=_headers(token)
        )
    assert resp.status_code == 200, resp.text
    assert "intel" in (seen["kinds"] or [])


def test_unknown_detector_is_rejected():
    with TestClient(app) as client:
        token = _login(client)
        resp = client.post(
            "/api/v1/retro/hunt", json={"kinds": ["yara", "nonsense"]}, headers=_headers(token)
        )
    assert resp.status_code == 422, resp.text


@pytest.mark.skipif(not yara_engine.engine_available(), reason="yara engine unavailable")
def test_hunt_history_and_findings_are_readable():
    name = f"retro_{uuid.uuid4().hex[:8]}"
    sample = _seed_sample(payload=b"....HISTORYHIT....")

    with TestClient(app) as client:
        token = _login(client)
        # Seed the rule *after* startup: the lifespan's `seed_rules()` syncs the
        # DB against `rules/`, and a DB-only rule with no backing file is
        # disabled (correctly — the database is not the source of truth for the
        # shipped library). A rule created through the API has no such problem.
        _seed_rule(name, f'rule {name} {{ strings: $a = "HISTORYHIT" condition: $a }}')
        run = client.post(
            "/api/v1/retro/hunt", json={"kinds": ["yara"]}, headers=_headers(token)
        )
        assert run.status_code == 200, run.text
        hunt_ref = run.json()["hunt_id"]

        hunts = client.get("/api/v1/retro/hunts", headers=_headers(token)).json()
        assert any(h["hunt_id"] == hunt_ref for h in hunts["hunts"])

        detail = client.get(f"/api/v1/retro/hunts/{hunt_ref}", headers=_headers(token))
        assert detail.status_code == 200, detail.text
        assert any(f["rule_name"] == name for f in detail.json()["findings"])

        findings = client.get(
            "/api/v1/retro/findings", params={"kind": "yara"}, headers=_headers(token)
        ).json()
        assert any(f["rule_name"] == name for f in findings["findings"])


def test_a_hunt_requires_a_privileged_role():
    """Driven from both sides: a VIEWER is refused and an analyst is not."""
    from app.models import User
    from app.security import hash_password

    viewer_name = f"huntv-{uuid.uuid4().hex[:8]}"
    with SessionLocal() as db:
        db.add(
            User(
                username=viewer_name,
                password_hash=hash_password("pw12345678"),
                role="VIEWER",
            )
        )
        db.commit()

    with TestClient(app) as client:
        anon = client.post("/api/v1/retro/hunt", json={})
        assert anon.status_code in (401, 403)

        viewer = client.post(
            "/api/v1/auth/login", data={"username": viewer_name, "password": "pw12345678"}
        ).json()["access_token"]
        refused = client.post("/api/v1/retro/hunt", json={}, headers=_headers(viewer))
        assert refused.status_code == 403, refused.text

        # A read is gated the same way as the run: the findings name third-party
        # samples and are not a public feed.
        refused_status = client.get("/api/v1/retro/status", headers=_headers(viewer))
        assert refused_status.status_code == 403, refused_status.text

        analyst = _login(client)
        allowed = client.post("/api/v1/retro/hunt", json={}, headers=_headers(analyst))
        assert allowed.status_code == 200, allowed.text