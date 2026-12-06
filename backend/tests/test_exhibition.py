"""The exhibition surface must describe the platform's own persisted evidence.

A visitor exploring MalwareMind Lab should never see a story invented for the
demo: every signal, verdict and reference must trace back to a real row.
"""
from __future__ import annotations

import uuid

from fastapi.testclient import TestClient

from app.database import Base, SessionLocal, engine
from app.main import app
from app.models import Analysis, BehaviorEvent, Detection, Sample, TimelineEvent


def _login(client: TestClient) -> str:
    resp = client.post(
        "/api/v1/auth/login", data={"username": "admin", "password": "admin123"}
    )
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


def _headers(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def _seed_dossier(*, verdict: str, with_telemetry: bool, risk: float) -> str:
    Base.metadata.create_all(engine)
    tag = uuid.uuid4().hex[:10]
    sample_id = f"SMP-EXH-{tag}"
    analysis_id = f"ANL-EXH-{tag.upper()}"
    db = SessionLocal()
    try:
        sample = Sample(
            sample_id=sample_id,
            filename=f"exhibit-{tag}.exe",
            sha256=uuid.uuid4().hex + uuid.uuid4().hex,
            status="COMPLETED",
            verdict=verdict,
            risk_score=risk,
            risk_level="High" if risk >= 50 else "Informational",
        )
        db.add(sample)
        db.flush()
        analysis = Analysis(
            analysis_id=analysis_id,
            sample_id=sample.id,
            status="COMPLETED",
            risk_breakdown={
                # Authoritative per-analysis values. The sample row below is
                # deliberately SUSPICIOUS/72 to pin that it must not override.
                "score": 6.4,
                "verdict": "BENIGN",
                "level": "Informational",
                "contributions": {
                    "behavior": {"points": 25, "max": 25, "reasons": ["network callbacks"]}
                }
            },
        )
        db.add(analysis)
        db.flush()
        if with_telemetry:
            db.add(
                Detection(
                    analysis_id=analysis.id,
                    detection_id="TEST_DETECTION",
                    name="Test finding",
                    description="A persisted rule result",
                    severity="HIGH",
                    confidence=0.9,
                    technique_id="T1059",
                    tactic="Execution",
                    count=1,
                    evidence=["process_created: cmd.exe → powershell.exe"],
                )
            )
            db.add(
                BehaviorEvent(
                    analysis_id=analysis.id,
                    sample_id=sample.id,
                    event_type="network_connect",
                    source="sandbox",
                    process="powershell.exe",
                    target="203.0.113.10:443",
                    severity="HIGH",
                    confidence=1.0,
                )
            )
            db.add(
                TimelineEvent(
                    analysis_id=analysis.id,
                    sample_id=sample.id,
                    event_type="detection",
                    source="analysis",
                    description="Test finding matched",
                    severity="HIGH",
                    confidence=1.0,
                )
            )
        db.commit()
    finally:
        db.close()
    return analysis_id


def test_dossiers_are_built_from_persisted_analyses():
    analysis_id = _seed_dossier(verdict="SUSPICIOUS", with_telemetry=True, risk=72.0)
    with TestClient(app) as client:
        token = _login(client)
        response = client.get("/api/v1/exhibition/dossiers", headers=_headers(token))
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["source"] == "persisted SMAHG analyses"
    dossier = next(d for d in body["dossiers"] if d["analysis_id"] == analysis_id)
    # The sample row is SUSPICIOUS/72 — a stale denormalised copy from the
    # newest run. The dossier must report THIS analysis's BENIGN/6.4 result.
    assert dossier["verdict"] == "BENIGN"
    assert dossier["risk_score"] == 6.4
    assert dossier["risk_level"] == "Informational"
    assert dossier["telemetry"] == "Recorded"
    assert dossier["observed"] is True
    assert dossier["detection_count"] == 1
    assert dossier["event_count"] == 1
    assert any(
        s["id"].startswith("DET-") and s["certainty"] == "Inferred"
        for s in dossier["signals"]
    )
    assert any(
        s["id"].startswith("EVT-") and s["certainty"] == "Observed"
        for s in dossier["signals"]
    )
    assert any(s["id"].startswith("TL-") for s in dossier["signals"])
    assert dossier["risk_contributions"]["behavior"]["points"] == 25
    assert any("observation window" in u for u in dossier["unknowns"])


def test_dossier_without_telemetry_states_the_gap():
    analysis_id = _seed_dossier(verdict="BENIGN", with_telemetry=False, risk=6.4)
    with TestClient(app) as client:
        token = _login(client)
        response = client.get("/api/v1/exhibition/dossiers", headers=_headers(token))
    dossier = next(
        d for d in response.json()["dossiers"] if d["analysis_id"] == analysis_id
    )
    assert dossier["observed"] is False
    assert dossier["event_count"] == 0
    assert any("No behaviour events were recorded" in u for u in dossier["unknowns"])
    assert any("dynamic behaviour is unverified" in u for u in dossier["unknowns"])
    assert any("live detonation" in n for n in dossier["next"])
