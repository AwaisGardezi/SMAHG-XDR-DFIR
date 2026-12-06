"""Static/dynamic modes and the air-gapped (no internet) path.

The platform must give the same trustworthy *structure* of answer whether or not
it has a hypervisor and whether or not it has internet access:

* with no internet, nothing in the pipeline may touch the network, and the
  intelligence stage must say "not queried" rather than report a transport error
  as if the provider had answered;
* with dynamic analysis disabled or unavailable, the sandbox stages must be
  SKIPPED *with a reason*, so an analysis that never ran a VM can never look
  like one that ran a VM and found nothing;
* with static analysis disabled, the static stage is skipped explicitly rather
  than silently producing an empty result.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

import pytest

from app.config import settings
from app.database import Base, SessionLocal, engine
from app.models import Analysis, AnalysisStage, IntelRecord, Sample
from app.services import analyzer, malwarebazaar


# --------------------------------------------------------------------------- #
# fixtures
# --------------------------------------------------------------------------- #
def _seed_analysis() -> tuple[int, str]:
    """Insert a sample + analysis directly; return (analysis_pk, sha256)."""
    Base.metadata.create_all(engine)
    token = uuid.uuid4().hex
    sha = uuid.uuid4().hex + uuid.uuid4().hex
    with SessionLocal() as db:
        sample = Sample(
            sample_id=f"mode-{token[:12]}",
            filename="mode-test.bin",
            sha256=sha,
            sha1=sha[:40],
            md5=sha[:32],
            size=1024,
            status="COMPLETED",
        )
        db.add(sample)
        db.flush()
        analysis = Analysis(
            analysis_id=f"an-mode-{token[:12]}",
            sample_id=sample.id,
            status="COMPLETED",
        )
        db.add(analysis)
        db.commit()
        return analysis.id, sha


def _refuse_network(*_args, **_kwargs):
    raise AssertionError("offline mode must not reach the network")


# --------------------------------------------------------------------------- #
# the offline intelligence path
# --------------------------------------------------------------------------- #
def test_offline_lookup_never_calls_the_provider_and_writes_nothing(monkeypatch):
    """The cache is consulted, the network is not, and no row is persisted.

    Persisting an "offline" unknown would poison the cache: the next run would
    read it back as a genuine cache hit and never ask the provider even once
    connectivity returned. So this asserts both halves — no call, no row.
    """
    analysis_pk, sha = _seed_analysis()
    monkeypatch.setattr(malwarebazaar, "query_hash", _refuse_network)

    with SessionLocal() as db:
        record = malwarebazaar.lookup(db, sha, offline=True)

        assert record["verdict"] == "unknown"
        assert record["data"]["offline"] is True
        assert "offline" in record["data"]["error"].lower()

        rows = (
            db.query(IntelRecord)
            .filter(IntelRecord.object_id == sha)
            .all()
        )
        assert rows == [], "offline lookup must not persist an unknown record"


def test_offline_lookup_still_serves_a_cached_record(monkeypatch):
    """An air-gapped host must still benefit from intel it cached when online."""
    _analysis_pk, sha = _seed_analysis()
    monkeypatch.setattr(malwarebazaar, "query_hash", _refuse_network)

    with SessionLocal() as db:
        db.add(
            IntelRecord(
                provider="malwarebazaar",
                object_type="hash",
                object_id=sha,
                verdict="malicious",
                score=80.0,
                categories=["Trojan"],
                relationships={"signature": "Emotet"},
                data={},
                retrieved_at=datetime.now(timezone.utc),
            )
        )
        db.commit()

        record = malwarebazaar.lookup(db, sha, offline=True)

    assert record["verdict"] == "malicious"
    assert (record["relationships"] or {}).get("signature") == "Emotet"


def test_the_intel_stage_is_skipped_with_a_reason_when_offline(monkeypatch):
    analysis_pk, _sha = _seed_analysis()
    monkeypatch.setattr(settings, "intel_online_enabled", False)
    monkeypatch.setattr(malwarebazaar, "query_hash", _refuse_network)

    with SessionLocal() as db:
        analysis = db.get(Analysis, analysis_pk)
        sample = analysis.sample
        context: dict = {}
        analyzer._run_stage_intel(db, analysis, sample, context)

        stage = (
            db.query(AnalysisStage)
            .filter(
                AnalysisStage.analysis_id == analysis_pk,
                AnalysisStage.name == "INTELLIGENCE_LOOKUP",
            )
            .one()
        )

    assert stage.status == "SKIPPED"
    assert "offline" in str(stage.detail).lower()
    # The stage still hands the pipeline a record, so the report can say *why*.
    assert context["intel"][0]["verdict"] == "unknown"


# --------------------------------------------------------------------------- #
# the static / dynamic switches
# --------------------------------------------------------------------------- #
def test_disabling_static_analysis_skips_the_stage_with_a_reason(monkeypatch):
    analysis_pk, _sha = _seed_analysis()
    monkeypatch.setattr(settings, "analysis_static_enabled", False)

    with SessionLocal() as db:
        analysis = db.get(Analysis, analysis_pk)
        context: dict = {}
        analyzer._run_stage_static(db, analysis, analysis.sample, b"MZ", context)

        stage = (
            db.query(AnalysisStage)
            .filter(
                AnalysisStage.analysis_id == analysis_pk,
                AnalysisStage.name == "STATIC_ANALYSIS",
            )
            .one()
        )

    assert stage.status == "SKIPPED"
    assert context["static"] is None
    assert "disabled" in str(stage.detail).lower()


def test_disabling_dynamic_analysis_skips_every_sandbox_stage(monkeypatch):
    """All three sandbox stages are skipped, each with a reason — never a silent
    zero that would read as a clean detonation."""
    analysis_pk, _sha = _seed_analysis()
    monkeypatch.setattr(settings, "analysis_dynamic_enabled", False)

    with SessionLocal() as db:
        analysis = db.get(Analysis, analysis_pk)
        analyzer._run_stage_sandbox(db, analysis, analysis.sample, b"MZ", {})

        rows = {
            s.name: s
            for s in db.query(AnalysisStage)
            .filter(AnalysisStage.analysis_id == analysis_pk)
            .all()
        }

    for name in ("SANDBOX_QUEUED", "SANDBOX_RUNNING", "BEHAVIOR_PROCESSING"):
        assert rows[name].status == "SKIPPED", name
        assert "disabled" in str(rows[name].detail).lower(), name
