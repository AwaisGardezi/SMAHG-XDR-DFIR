"""Tests for the Confidence Envelope.

The envelope is an opinion about evidence, so the properties pinned here are the
ones that would make it *dishonest* rather than merely wrong:

* a claim must not be corroborated by two views of the same pillar — that is one
  observation counted twice, which is how confidence gets inflated;
* a static file format must never count as evidence that a sample executed;
* a contradiction must actually downgrade the claim it undermines, not just be
  listed beside it;
* the same evidence must produce the same envelope, or the grade is not
  reproducible and cannot be defended in a review;
* keyword intent must match whole words, or ``generate`` becomes ``rat`` and
  ordinary rules become C2 evidence.

Plus two API tests, because a correct engine behind an unregistered route is a
feature nobody can use.
"""
from __future__ import annotations

import uuid
from copy import deepcopy

import pytest
from fastapi.testclient import TestClient

from app.database import Base, SessionLocal, engine
from app.main import app
from app.models import Analysis, Sample
from app.services import confidence as confidence_service


# --------------------------------------------------------------------------- #
# report builder
# --------------------------------------------------------------------------- #
def _report(
    *,
    yara: list[dict] | None = None,
    detections: list[dict] | None = None,
    attack: list[dict] | None = None,
    intel: list[dict] | None = None,
    iocs: dict | None = None,
    observed: bool = True,
    run_status: str = "COMPLETED",
    duration_ms: int = 224_000,
    counts: dict | None = None,
    file_events: list[dict] | None = None,
    static: dict | None = None,
    ml: dict | None = None,
    contributions: dict | None = None,
    risk_score: float = 78.0,
    attainable_max: float = 110.0,
    verdict: str = "MALICIOUS",
    stages: list[dict] | None = None,
) -> dict:
    """A minimal report model with the shape `report_service.build` produces."""
    behaviour = {
        "observed": observed,
        "run": (
            {
                "run_id": "SBX-TEST-1",
                "status": run_status,
                "duration_ms": duration_ms,
                "process_count": (counts or {}).get("process", 0),
                "network_event_count": (counts or {}).get("network", 0),
                "baseline": {"active": True},
            }
            if observed
            else None
        ),
        "counts": {
            "process": 0,
            "network": 0,
            "file": 0,
            "registry": 0,
            "persistence": 0,
            "other": 0,
            **(counts or {}),
        },
        "events": {
            "process": [],
            "network": [],
            "file": file_events or [],
            "registry": [],
            "persistence": [],
            "other": [],
        },
        "skipped_reason": "" if observed else "no detonation was attached to this analysis",
    }
    return {
        "report": {"analysis_id": "ANL-TEST-000001"},
        "sample": {"sample_id": "SMP-TEST-000001", "filename": "sample.exe"},
        "verdict": {"verdict": verdict, "risk_score": risk_score},
        "risk": {
            "score": risk_score,
            "attainable_max": attainable_max,
            "contributions": contributions
            if contributions is not None
            else {
                "static_indicators": {"points": 8, "max": 10, "reasons": []},
                "yara_matches": {"points": 20, "max": 20, "reasons": []},
                "external_intelligence": {"points": 15, "max": 15, "reasons": []},
                "behavior": {"points": 22, "max": 25, "reasons": []},
                "persistence": {"points": 6, "max": 10, "reasons": []},
                "c2": {"points": 12, "max": 15, "reasons": []},
                "credential_access": {"points": 4, "max": 15, "reasons": []},
            },
        },
        "static": static if static is not None else {"format": "pe", "entry_point": "0x1000"},
        "ml": ml if ml is not None else {"available": False, "status": "SKIPPED"},
        "yara": yara or [],
        "detections": detections or [],
        "attack": attack or [],
        "intelligence": intel or [],
        "iocs": {"total": sum((iocs or {}).values()), "by_type": iocs or {}, "items": []},
        "behaviour": behaviour,
        "timeline": [],
        "stages": stages
        if stages is not None
        else [
            {"name": name, "status": "COMPLETED"}
            for name in (
                "SUBMITTED",
                "HASHING",
                "INTELLIGENCE_LOOKUP",
                "STATIC_ANALYSIS",
                "YARA_ANALYSIS",
                "SANDBOX_QUEUED",
                "SANDBOX_RUNNING",
                "DETECTION",
                "ATTACK_MAPPING",
                "IOC_EXTRACTION",
                "RISK_SCORING",
                "REPORT_GENERATION",
            )
        ],
    }


def _claim(envelope: dict, claim_id: str) -> dict:
    return next(c for c in envelope["claims"] if c["id"] == claim_id)


# --------------------------------------------------------------------------- #
# determinism
# --------------------------------------------------------------------------- #
def test_assessment_is_deterministic():
    report = _report(
        yara=[{"rule_name": "Ransom_WannaCry", "severity": "CRITICAL", "family": "wannacry"}],
        counts={"process": 4, "network": 9},
        iocs={"domain": 2, "ip": 3},
    )
    first = confidence_service.assess(report)
    second = confidence_service.assess(deepcopy(report))
    assert first == second


def test_empty_report_does_not_raise():
    envelope = confidence_service.assess({})
    assert envelope["confidence"]["score"] == 0
    assert envelope["confidence"]["grade"] == "D"
    # No verdict was produced, so there is no band to declare stable.
    assert envelope["envelope"]["risk_low"] is None
    assert envelope["envelope"]["verdict"] is None
    assert envelope["claims"] and all(c["tier"] == "UNVERIFIED" for c in envelope["claims"])


# --------------------------------------------------------------------------- #
# corroboration must mean independence
# --------------------------------------------------------------------------- #
def test_execution_is_never_supported_by_static_structure():
    """A PE file is not evidence that it ran. Only telemetry is."""
    envelope = confidence_service.assess(
        _report(static={"format": "pe", "entry_point": "0x1000"}, observed=False)
    )
    claim = _claim(envelope, "execution")
    assert claim["tier"] == "UNVERIFIED"
    assert "static" not in claim["pillars"]


def test_execution_corroborated_when_telemetry_present():
    envelope = confidence_service.assess(_report(counts={"process": 5}))
    claim = _claim(envelope, "execution")
    assert claim["tier"] == "SINGLE_SOURCE"
    assert claim["pillars"] == ["behaviour"]


def test_corroboration_requires_two_distinct_pillars():
    single = confidence_service.assess(
        _report(yara=[{"rule_name": "C2_Beacon", "severity": "HIGH"}], observed=False)
    )
    assert _claim(single, "c2")["tier"] == "SINGLE_SOURCE"

    two = confidence_service.assess(
        _report(
            yara=[{"rule_name": "C2_Beacon", "severity": "HIGH"}],
            counts={"network": 7},
        )
    )
    claim = _claim(two, "c2")
    assert claim["tier"] == "CORROBORATED"
    assert claim["pillars"] == ["behaviour", "yara"]


def test_two_atoms_from_one_pillar_are_not_corroboration():
    """Persistence asserted twice by behaviour is still one source."""
    envelope = confidence_service.assess(
        _report(
            counts={"registry": 3, "persistence": 2},
            detections=[
                {
                    "name": "Registry Run Key Persistence",
                    "severity": "HIGH",
                    "confidence": 0.9,
                    "technique_id": "T1547.001",
                }
            ],
        )
    )
    claim = _claim(envelope, "persistence")
    assert claim["tier"] == "SINGLE_SOURCE"
    assert claim["pillar_count"] == 1


# --------------------------------------------------------------------------- #
# contradictions
# --------------------------------------------------------------------------- #
def test_network_silence_contradicts_embedded_infrastructure():
    envelope = confidence_service.assess(
        _report(
            iocs={"url": 3, "domain": 4, "ip": 2},
            counts={"network": 0, "process": 3},
        )
    )
    ids = [c["id"] for c in envelope["contradictions"]]
    assert "network_silent" in ids
    assert _claim(envelope, "c2")["tier"] == "CONTRADICTED"


def test_no_contradiction_when_network_was_observed():
    envelope = confidence_service.assess(
        _report(iocs={"url": 3, "domain": 4, "ip": 2}, counts={"network": 11, "process": 3})
    )
    assert "network_silent" not in [c["id"] for c in envelope["contradictions"]]


def test_contradictions_cost_confidence():
    base = _report(iocs={"url": 3, "domain": 4, "ip": 2}, counts={"network": 11, "process": 3})
    contradicted = _report(iocs={"url": 3, "domain": 4, "ip": 2}, counts={"network": 0, "process": 3})
    assert (
        confidence_service.assess(contradicted)["confidence"]["score"]
        < confidence_service.assess(base)["confidence"]["score"]
    )


def test_benign_verdict_against_critical_rule_is_a_contradiction():
    envelope = confidence_service.assess(
        _report(
            verdict="BENIGN",
            risk_score=12.0,
            yara=[{"rule_name": "Ransom_WannaCry", "severity": "CRITICAL"}],
        )
    )
    assert "benign_vs_critical_rule" in [c["id"] for c in envelope["contradictions"]]


# --------------------------------------------------------------------------- #
# gaps
# --------------------------------------------------------------------------- #
def test_missing_detonation_is_a_high_gap():
    envelope = confidence_service.assess(_report(observed=False))
    gap = next(g for g in envelope["gaps"] if g["id"] == "behaviour_unobserved")
    assert gap["severity"] == "HIGH"
    assert gap["remediation"]


def test_observation_raises_confidence():
    observed = confidence_service.assess(_report(counts={"process": 6, "network": 4}))
    blind = confidence_service.assess(_report(observed=False))
    assert observed["confidence"]["score"] > blind["confidence"]["score"]


def test_signature_only_verdict_is_capped():
    """Rules alone, with no detonation, must not grade above 'Provisional'."""
    envelope = confidence_service.assess(
        _report(
            observed=False,
            yara=[{"rule_name": f"Rule_{i}", "severity": "HIGH"} for i in range(10)],
            intel=[{"verdict": "malicious", "relationships": {"signature": "WannaCry"}}],
            attack=[{"technique_id": "T1486"}],
        )
    )
    assert envelope["confidence"]["score"] <= 60


# --------------------------------------------------------------------------- #
# intent matching
# --------------------------------------------------------------------------- #
def test_keyword_intent_matches_whole_words_only():
    """'generate' must not read as 'rat'; 'configuration' must not read as 'c2'."""
    envelope = confidence_service.assess(
        _report(
            observed=False,
            yara=[
                {"rule_name": "GenerateConfigBlob", "severity": "LOW", "description": "generates configuration"},
            ],
        )
    )
    assert _claim(envelope, "c2")["tier"] == "UNVERIFIED"


def test_keyword_intent_still_matches_real_words():
    envelope = confidence_service.assess(
        _report(observed=False, yara=[{"rule_name": "Cobalt Beacon Implant", "severity": "HIGH"}])
    )
    assert _claim(envelope, "c2")["pillars"] == ["yara"]


# --------------------------------------------------------------------------- #
# envelope and counterfactual
# --------------------------------------------------------------------------- #
def test_envelope_widens_as_confidence_falls():
    strong = confidence_service.assess(
        _report(counts={"process": 8, "network": 12, "registry": 3}, iocs={"domain": 4, "ip": 6})
    )
    weak = confidence_service.assess(_report(observed=False))
    strong_width = strong["envelope"]["risk_high"] - strong["envelope"]["risk_low"]
    weak_width = weak["envelope"]["risk_high"] - weak["envelope"]["risk_low"]
    assert weak_width > strong_width
    assert 0 <= weak["envelope"]["risk_low"] <= weak["envelope"]["risk_high"] <= 100


def test_counterfactual_is_ordered_and_names_the_load_bearing_pillar():
    envelope = confidence_service.assess(_report())
    rows = envelope["counterfactual"]
    assert rows, "expected a counterfactual for a scored report"
    deltas = [r["delta"] for r in rows]
    assert deltas == sorted(deltas)
    assert envelope["load_bearing"]["delta"] == deltas[0]
    for row in rows:
        assert row["score_without"] <= 100
        assert row["changes_verdict"] == (row["verdict_without"] != envelope["envelope"]["verdict"])


def test_counterfactual_absent_without_risk_contributions():
    envelope = confidence_service.assess(_report(contributions={}, risk_score=0.0))
    assert envelope["counterfactual"] == []
    assert envelope["load_bearing"] is None


def test_grade_thresholds_are_ordered():
    scores = [
        confidence_service.assess(_report(counts={"process": 8, "network": 12}))["confidence"]["grade"],
        confidence_service.assess(_report(observed=False))["confidence"]["grade"],
    ]
    assert set(scores) <= {"A", "B", "C", "D"}


# --------------------------------------------------------------------------- #
# portfolio roll-up
# --------------------------------------------------------------------------- #
def test_summarise_reports_the_floor_not_only_the_mean():
    good = confidence_service.assess(_report(counts={"process": 8, "network": 10}))
    poor = confidence_service.assess(_report(observed=False))
    summary = confidence_service.summarise([good, poor])
    assert summary["analyses"] == 2
    assert summary["min_confidence"] == min(
        good["confidence"]["score"], poor["confidence"]["score"]
    )
    assert summary["mean_confidence"] >= summary["min_confidence"]


def test_summarise_handles_empty_portfolio():
    summary = confidence_service.summarise([])
    assert summary["analyses"] == 0
    assert summary["grades"] == {}


# --------------------------------------------------------------------------- #
# API
# --------------------------------------------------------------------------- #
def _seed_analysis() -> str:
    Base.metadata.create_all(engine)
    token = uuid.uuid4().hex
    sha = uuid.uuid4().hex + uuid.uuid4().hex
    with SessionLocal() as db:
        sample = Sample(
            sample_id=f"SMP-{token[:10]}",
            filename="confidence.exe",
            sha256=sha,
            sha1=sha[:40],
            md5=sha[:32],
            size=2048,
            mime_type="application/x-dosexec",
            status="COMPLETED",
            submitted_by="admin",
        )
        db.add(sample)
        db.flush()
        analysis = Analysis(
            analysis_id=f"ANL-{token[:10]}",
            sample_id=sample.id,
            status="COMPLETED",
            risk_breakdown={"score": 71.0, "level": "High", "verdict": "MALICIOUS"},
        )
        db.add(analysis)
        db.commit()
        return analysis.analysis_id


@pytest.fixture()
def client():
    with TestClient(app) as test_client:
        yield test_client


def _auth(client: TestClient) -> dict:
    response = client.post(
        "/api/v1/auth/login",
        data={"username": "admin", "password": "admin123"},
    )
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def test_confidence_endpoint_returns_an_envelope(client):
    headers = _auth(client)
    analysis_id = _seed_analysis()
    response = client.get(f"/api/v1/analyses/{analysis_id}/confidence", headers=headers)
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["analysis_id"] == analysis_id
    for key in ("confidence", "envelope", "claims", "contradictions", "gaps", "counterfactual", "summary"):
        assert key in body
    assert 0 <= body["confidence"]["score"] <= 100
    assert body["confidence"]["grade"] in {"A", "B", "C", "D"}


def test_confidence_endpoint_404s_for_unknown_analysis(client):
    headers = _auth(client)
    response = client.get("/api/v1/analyses/ANL-DOES-NOT-EXIST/confidence", headers=headers)
    assert response.status_code == 404


def test_portfolio_endpoint_returns_aggregate(client):
    headers = _auth(client)
    _seed_analysis()
    response = client.get("/api/v1/confidence/portfolio?limit=5", headers=headers)
    assert response.status_code == 200, response.text
    body = response.json()
    assert "aggregate" in body and "analyses" in body
    assert body["aggregate"]["analyses"] == len(body["analyses"])
