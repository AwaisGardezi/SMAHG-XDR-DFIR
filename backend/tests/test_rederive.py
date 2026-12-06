"""Tests for derived-data recovery (`analyzer.rederive_findings` + its routes).

Detections and IOC scores are a function of the rule set and the scorer, not of
the sample — so a rule or scorer change makes every stored analysis stale, and
re-deriving is the only alternative to re-detonating every sample in a VM.

The defect these tests pin is a conflation: the two halves of that operation have
different requirements, and the function treated "no telemetry for detections" as
"nothing can be done at all". On the live corpus that left 50 indicators
permanently unscored across 10 analyses — which is how `filtered` came to be
missing on 168 of 211 rows, and how the STIX export ended up shipping vendor
domains as malicious intel.
"""
from __future__ import annotations

import uuid

import pytest
from fastapi.testclient import TestClient

from app.database import Base, SessionLocal, engine
from app.main import app
from app.models import (
    Analysis,
    AttackObservation,
    Detection,
    IOC,
    IntelRecord,
    SandboxRun,
    Sample,
)
from app.services import analyzer, attack_index


def _login(client: TestClient) -> str:
    resp = client.post(
        "/api/v1/auth/login", data={"username": "admin", "password": "admin123"}
    )
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


def _headers(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def _seed_sample(*, iocs: int, analyses: int = 1, with_run: bool = False) -> Sample:
    """A sample with N analyses, each holding `iocs` unscored indicators."""
    Base.metadata.create_all(engine)
    token = uuid.uuid4().hex
    with SessionLocal() as db:
        sample = Sample(
            sample_id=f"rederive-{token[:12]}",
            filename="dropper.exe",
            sha256=uuid.uuid4().hex + uuid.uuid4().hex,
            status="COMPLETED",
            submitted_by="admin",
        )
        db.add(sample)
        db.flush()
        for i in range(analyses):
            analysis = Analysis(
                analysis_id=f"an-rd-{token[:8]}-{i}",
                sample_id=sample.id,
                status="COMPLETED",
            )
            db.add(analysis)
            db.flush()
            for n in range(iocs):
                db.add(
                    IOC(
                        analysis_id=analysis.id,
                        sample_id=sample.id,
                        type="domain",
                        value=f"c2-{token[:6]}-{i}-{n}.badnet.net",
                        source="behavior",
                    )
                )
            # One known-benign indicator per analysis, so the filtering half of
            # the rescore is observable and not just the scoring half.
            db.add(
                IOC(
                    analysis_id=analysis.id,
                    sample_id=sample.id,
                    type="domain",
                    value=f"update-{token[:6]}-{i}.microsoft.com",
                    source="behavior",
                )
            )
            if with_run:
                db.add(
                    SandboxRun(
                        run_id=f"run-{token[:8]}-{i}",
                        analysis_id=analysis.id,
                        status="COMPLETED",
                        backend="vbox-win10",
                    )
                )
        db.commit()
        db.refresh(sample)
    return sample


def _unscored(analysis_id: int) -> int:
    with SessionLocal() as db:
        return (
            db.query(IOC)
            .filter(IOC.analysis_id == analysis_id, IOC.score.is_(None))
            .count()
        )


def test_indicators_are_rescored_even_with_no_telemetry():
    """Re-ranking an indicator needs the row, not the run.

    The function returned `{"ok": False, "reason": "no sandbox run recorded"}`
    and did nothing at all — leaving the indicators unscored forever, which is
    what the export's noise filter then had to work around.
    """
    sample = _seed_sample(iocs=3, with_run=False)
    with SessionLocal() as db:
        analysis = db.query(Analysis).filter(Analysis.sample_id == sample.id).one()
        assert _unscored(analysis.id) == 4  # 3 indicators + 1 benign

        result = analyzer.rederive_findings(db, analysis)

        assert result["ok"] is True
        assert result["iocs"] == 4
        assert result["iocs_filtered"] == 1
        assert _unscored(analysis.id) == 0


def test_skipped_detections_are_reported_not_silent():
    """`detections: 0` must not be ambiguous between two different facts.

    "The rules found nothing" and "there was no telemetry to evaluate" are
    different answers, and an operator acting on the first when it is the second
    would conclude a sample is clean.
    """
    sample = _seed_sample(iocs=2, with_run=False)
    with SessionLocal() as db:
        analysis = db.query(Analysis).filter(Analysis.sample_id == sample.id).one()
        result = analyzer.rederive_findings(db, analysis)

    assert result["detections"] == 0
    assert result["detections_skipped"] == "no sandbox run recorded"
    assert result["run_id"] is None
    assert result["events"] == 0


def test_a_run_present_clears_the_skipped_marker():
    """The marker means "not evaluated", so it must be absent when we did evaluate."""
    sample = _seed_sample(iocs=2, with_run=True)
    with SessionLocal() as db:
        analysis = db.query(Analysis).filter(Analysis.sample_id == sample.id).one()
        result = analyzer.rederive_findings(db, analysis)

    assert result["detections_skipped"] is None
    assert result["run_id"] is not None


def test_detections_are_not_wiped_when_there_is_no_run():
    """A no-run analysis must not lose detections it already had.

    The delete-then-rewrite of `Detection` rows is only correct when the rule
    engine actually ran; running it against an empty event list would silently
    erase findings.
    """
    sample = _seed_sample(iocs=1, with_run=False)
    with SessionLocal() as db:
        analysis = db.query(Analysis).filter(Analysis.sample_id == sample.id).one()
        db.add(
            Detection(
                analysis_id=analysis.id,
                detection_id="T1059.001",
                name="PowerShell execution",
                description="pre-existing",
                severity="HIGH",
                confidence=0.8,
                count=1,
            )
        )
        db.commit()

        analyzer.rederive_findings(db, analysis)

        remaining = db.query(Detection).filter(Detection.analysis_id == analysis.id).count()
    assert remaining == 1, "an analysis with no run must keep its stored detections"


def test_the_sample_route_covers_every_analysis_not_just_the_latest():
    """Staleness is a property of an analysis, not of a sample.

    The route rederived only the newest analysis and returned a success that
    looked complete — on the live corpus, samples hold up to ten analyses, so
    nine stayed stale behind a green response.
    """
    sample = _seed_sample(iocs=2, analyses=4, with_run=False)
    with SessionLocal() as db:
        ids = [
            a.id
            for a in db.query(Analysis).filter(Analysis.sample_id == sample.id).all()
        ]
        assert len(ids) == 4
        assert all(_unscored(i) == 3 for i in ids)

    with TestClient(app) as client:
        token = _login(client)
        resp = client.post(
            f"/api/v1/samples/{sample.sample_id}/rederive", headers=_headers(token)
        )
        assert resp.status_code == 200, resp.text
        body = resp.json()

    assert body["analyses"] == 4
    assert body["iocs"] == 12  # 4 analyses x (2 indicators + 1 benign)
    assert body["iocs_filtered"] == 4
    assert body["detections_skipped"] == ["no sandbox run recorded"]
    assert all(_unscored(i) == 0 for i in ids), "every analysis must have been rescored"


def test_the_bulk_route_is_bounded_and_reports_what_it_covered():
    """The corpus-wide operation the invariant actually describes.

    A scorer change makes *every* stored analysis stale at once; without this
    there is no API surface for that, and the corpus drifts out of step with the
    code until someone writes a one-off script.
    """
    _seed_sample(iocs=1, analyses=2, with_run=False)
    with TestClient(app) as client:
        token = _login(client)
        resp = client.post(
            "/api/v1/samples/rederive-all?limit=1", headers=_headers(token)
        )
        assert resp.status_code == 200, resp.text
        body = resp.json()

    assert body["analyses"] == 1, "limit must bound the work, not be ignored"
    assert body["ok"] is True


def test_rederive_requires_a_privileged_role():
    """Re-deriving rewrites derived data, so it is not a read.

    Asserted by driving the gate from both sides: a VIEWER is refused, and an
    analyst is not. Asserting only the refusal would pass just as well against a
    typo'd path.
    """
    sample = _seed_sample(iocs=1, with_run=False)
    from app.models import User
    from app.security import hash_password

    viewer_name = f"viewer-{uuid.uuid4().hex[:8]}"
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
        anon = client.post(f"/api/v1/samples/{sample.sample_id}/rederive")
        assert anon.status_code in (401, 403)

        viewer = client.post(
            "/api/v1/auth/login", data={"username": viewer_name, "password": "pw12345678"}
        ).json()["access_token"]
        refused = client.post(
            f"/api/v1/samples/{sample.sample_id}/rederive", headers=_headers(viewer)
        )
        assert refused.status_code == 403, refused.text

        analyst = _login(client)
        allowed = client.post(
            f"/api/v1/samples/{sample.sample_id}/rederive", headers=_headers(analyst)
        )
        assert allowed.status_code == 200, allowed.text

        # The bulk route is gated the same way — it is the more dangerous of the
        # two, so it must not be the easier one to reach.
        bulk = client.post("/api/v1/samples/rederive-all?limit=1", headers=_headers(viewer))
        assert bulk.status_code == 403, bulk.text


# ---------------------------------------------------------------------------
# ATT&CK mapping is derived data too
# ---------------------------------------------------------------------------

def _seed_stale_observation(analysis_id: int, technique_id: str = "T1027") -> int:
    """Store an observation the way the pipeline would have, but under a tactic
    ATT&CK no longer has — the state the corpus was actually in."""
    with SessionLocal() as db:
        row = AttackObservation(
            analysis_id=analysis_id,
            technique_id=technique_id,
            technique_name="Obfuscated Files or Information",
            tactic="Defense Evasion",   # removed in ATT&CK 19
            source="static",
            evidence=["very high file entropy"],
            confidence=0.4,
        )
        db.add(row)
        db.commit()
        return row.id


def _observations(analysis_id: int) -> list[AttackObservation]:
    with SessionLocal() as db:
        return (
            db.query(AttackObservation)
            .filter(AttackObservation.analysis_id == analysis_id)
            .all()
        )


def test_attck_labels_are_repaired_when_there_is_no_telemetry():
    """The stored rows are what the API and the UI show.

    ATT&CK 19 split `Defense Evasion` into `Stealth` and `Defense Impairment`, so
    a row still filed under it names a tactic that does not exist. The Navigator
    export was repairing that on the way out; the stored row — and therefore the
    UI — was not.
    """
    sample = _seed_sample(iocs=1, with_run=False)
    with SessionLocal() as db:
        analysis = db.query(Analysis).filter(Analysis.sample_id == sample.id).one()
        _seed_stale_observation(analysis.id)
        result = analyzer.rederive_findings(db, analysis)

    assert result["attck_mode"] == "labels-only"
    assert result["attck_repaired"] == 1
    rows = _observations(analysis.id)
    assert len(rows) == 1, "the technique set must not change without telemetry"
    assert rows[0].tactic == "Stealth"
    assert rows[0].technique_name == "Obfuscated Files or Information"


def test_attck_observations_are_not_dropped_when_there_is_no_run():
    """The data-loss guard.

    Replaying the mapping without behaviour events would reproduce only the
    static/YARA/IOC-derived techniques and silently erase everything the run
    contributed. The rows are evidence; only their labels are not.
    """
    sample = _seed_sample(iocs=1, with_run=False)
    with SessionLocal() as db:
        analysis = db.query(Analysis).filter(Analysis.sample_id == sample.id).one()
        _seed_stale_observation(analysis.id, "T1071")
        analyzer.rederive_findings(db, analysis)

    assert len(_observations(analysis.id)) == 1


def test_attck_is_replayed_in_full_when_a_run_exists():
    sample = _seed_sample(iocs=1, with_run=True)
    with SessionLocal() as db:
        analysis = db.query(Analysis).filter(Analysis.sample_id == sample.id).one()
        _seed_stale_observation(analysis.id)
        result = analyzer.rederive_findings(db, analysis)

    assert result["attck_mode"] == "replayed"
    assert result["attck_repaired"] == 0
    rows = _observations(analysis.id)
    # The stale row is gone, replaced by whatever the current mapping derives.
    assert all(r.tactic != "Defense Evasion" for r in rows)
    assert all(r.tactic in {t["name"] for t in attack_index.tactics().values()} for r in rows)


def test_every_rederived_observation_names_a_tactic_that_exists():
    """The invariant, stated directly against the ATT&CK release."""
    sample = _seed_sample(iocs=1, with_run=False)
    with SessionLocal() as db:
        analysis = db.query(Analysis).filter(Analysis.sample_id == sample.id).one()
        _seed_stale_observation(analysis.id)
        analyzer.rederive_findings(db, analysis)
        rows = _observations(analysis.id)

    known = set(attack_index.tactics())
    for row in rows:
        assert attack_index.tactic_shortname(row.tactic) in known, row.tactic
        assert attack_index.technique_name(row.technique_id) == row.technique_name


def test_the_rederive_route_reports_the_attck_mode():
    sample = _seed_sample(iocs=1, analyses=1, with_run=False)
    with SessionLocal() as client_db:
        analysis = (
            client_db.query(Analysis).filter(Analysis.sample_id == sample.id).one()
        )
        _seed_stale_observation(analysis.id)

    with TestClient(app) as client:
        token = _login(client)
        resp = client.post(
            f"/api/v1/samples/{sample.sample_id}/rederive", headers=_headers(token)
        )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["attck_modes"] == ["labels-only"]
    assert body["attck_repaired"] == 1


def test_attck_replay_never_reaches_the_network(monkeypatch):
    """Re-derivation is an offline operation, and must stay one.

    Reading the intel record through `malwarebazaar.lookup` would fall through to
    the provider API whenever the cache missed — turning a corpus-wide re-derive
    into one network call per analysis, and making the result depend on the
    network's state *now* rather than on what the analysis actually saw. It also
    made this test file take three minutes instead of thirteen seconds, which is
    how the problem was noticed.
    """
    from app.services import malwarebazaar

    def _explode(*args, **kwargs):
        raise AssertionError("re-derive must not call the provider API")

    monkeypatch.setattr(malwarebazaar, "query_hash", _explode)
    sample = _seed_sample(iocs=1, with_run=True)
    with SessionLocal() as db:
        analysis = db.query(Analysis).filter(Analysis.sample_id == sample.id).one()
        result = analyzer.rederive_findings(db, analysis)

    assert result["attck_mode"] == "replayed"


def test_a_stored_intel_record_still_drives_the_replay():
    """The offline path must not quietly drop intel-derived techniques.

    `cached()` applies `intel_cache_hours`, so going through it would treat an
    expired-but-real record as "no intel" and the family mapping would vanish
    from the replay.
    """
    sample = _seed_sample(iocs=1, with_run=True)
    with SessionLocal() as db:
        analysis = db.query(Analysis).filter(Analysis.sample_id == sample.id).one()
        db.add(
            IntelRecord(
                provider="malwarebazaar",
                object_type="hash",
                object_id=sample.sha256,
                verdict="malicious",
                score=90,
                relationships={"signature": "emotet"},
                data={},
            )
        )
        db.commit()
        result = analyzer.rederive_findings(db, analysis)

    assert result["attck_mode"] == "replayed"
    mapped = {r.technique_id for r in _observations(analysis.id)}
    # _FAMILY_MAP["emotet"] -> T1547, T1071, T1105
    assert {"T1547", "T1071", "T1105"} <= mapped
