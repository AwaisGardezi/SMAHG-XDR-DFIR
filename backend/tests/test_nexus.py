"""Nexus must graph persisted evidence only, and say what it left out.

The graph is the platform's correlation surface; if it ever invented an edge or
silently dropped evidence, an analyst would reason from a fiction. These tests
pin the two properties that make it safe to use: every edge joins two real nodes
and carries provenance, and the bounded indicator subset is reported rather
than hidden.
"""
from __future__ import annotations

import uuid

from fastapi.testclient import TestClient

from app.database import Base, SessionLocal, engine
from app.main import app
from app.models import (
    Analysis,
    AttackObservation,
    Case,
    Detection,
    IOC,
    Sample,
    SandboxRun,
    YARAMatch,
)


def _login(client: TestClient) -> str:
    resp = client.post(
        "/api/v1/auth/login", data={"username": "admin", "password": "admin123"}
    )
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


def _headers(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def _seed_corpus() -> dict[str, str]:
    """Two samples that share one scored endpoint, plus one case and run."""
    Base.metadata.create_all(engine)
    tag = uuid.uuid4().hex[:10]
    ids = {
        "sample_a": f"SMP-NEX-{tag}",
        "sample_b": f"SMP-NEX-{tag.upper()}",
        "analysis_a": f"ANL-NEX-{tag.upper()}A",
        "analysis_b": f"ANL-NEX-{tag.upper()}B",
        "case": f"CASE-NEX-{tag.upper()}",
        "rule": f"Nexus_Test_Rule_{tag}",
        "run": f"RUN-NEX-{tag.upper()}",
        "shared": "198.51.100.7:443",
        "unique": f"unique-{tag}.example",
        "unscored_a": f"unscored-a-{tag}.example",
        "unscored_b": f"unscored-b-{tag}.example",
        "filtered": f"filtered-{tag}.example",
    }
    db = SessionLocal()
    try:
        samples = []
        for key in ("sample_a", "sample_b"):
            sample = Sample(
                sample_id=ids[key],
                filename=f"{key}-{tag}.exe",
                sha256=uuid.uuid4().hex + uuid.uuid4().hex,
                status="COMPLETED",
                verdict="SUSPICIOUS",
                risk_score=71.0,
                risk_level="High",
                mime_type="application/x-dosexec",
            )
            db.add(sample)
            samples.append(sample)
        db.flush()
        sample_a, sample_b = samples

        case = Case(
            case_number=ids["case"],
            title="Nexus correlation test",
            severity="HIGH",
            status="OPEN",
            assigned_to="analyst",
        )
        case.samples.append(sample_a)
        db.add(case)
        db.flush()

        analyses = []
        for key, sample in (("analysis_a", sample_a), ("analysis_b", sample_b)):
            analysis = Analysis(
                analysis_id=ids[key],
                sample_id=sample.id,
                status="COMPLETED",
                risk_breakdown={
                    "score": 71.0,
                    "verdict": "SUSPICIOUS",
                    "level": "High",
                },
            )
            db.add(analysis)
            analyses.append(analysis)
        db.flush()
        analysis_a, analysis_b = analyses

        # The same scored endpoint appears in both analyses/samples.
        for analysis, sample in ((analysis_a, sample_a), (analysis_b, sample_b)):
            db.add(
                IOC(
                    analysis_id=analysis.id,
                    sample_id=sample.id,
                    type="network_endpoint",
                    value=ids["shared"],
                    source="pcap",
                    score=0.95,
                )
            )

        db.add(
            IOC(
                analysis_id=analysis_a.id,
                sample_id=sample_a.id,
                type="domain",
                value=ids["unique"],
                source="pcap",
                score=0.9,
            )
        )
        db.add(
            IOC(
                analysis_id=analysis_a.id,
                sample_id=sample_a.id,
                type="domain",
                value=ids["unscored_a"],
                source="pcap",
                score=None,
            )
        )
        db.add(
            IOC(
                analysis_id=analysis_b.id,
                sample_id=sample_b.id,
                type="domain",
                value=ids["unscored_b"],
                source="pcap",
                score=None,
            )
        )
        # Filtered indicators are analyst noise and must never enter the graph.
        db.add(
            IOC(
                analysis_id=analysis_a.id,
                sample_id=sample_a.id,
                type="domain",
                value=ids["filtered"],
                source="pcap",
                score=0.99,
                filtered=True,
            )
        )

        db.add(
            Detection(
                analysis_id=analysis_a.id,
                detection_id=f"DET-NEX-{tag}",
                name="Nexus detection",
                description="Persisted rule output",
                severity="HIGH",
                confidence=0.9,
                technique_id="T1059",
                technique_name="Command and Scripting Interpreter",
                tactic="Execution",
                count=2,
                evidence=["process_created: cmd.exe -> powershell.exe"],
            )
        )
        db.add(
            AttackObservation(
                analysis_id=analysis_b.id,
                technique_id="T1105",
                technique_name="Ingress Tool Transfer",
                tactic="Command and Control",
                source="network",
                confidence=0.8,
                evidence=["endpoint reached"],
            )
        )
        db.add(
            YARAMatch(
                analysis_id=analysis_a.id,
                rule_name=ids["rule"],
                family="TestFamily",
                severity="HIGH",
                description="Test rule",
            )
        )
        db.add(
            SandboxRun(
                run_id=ids["run"],
                analysis_id=analysis_a.id,
                sample_id=sample_a.id,
                backend="local",
                status="COMPLETED",
                process_count=3,
                network_event_count=2,
            )
        )
        db.commit()
    finally:
        db.close()
    return ids


def test_graph_nodes_and_edges_are_persisted_and_provenanced():
    ids = _seed_corpus()
    with TestClient(app) as client:
        token = _login(client)
        response = client.get(
            "/api/v1/nexus/graph?iocs_per_analysis=2",
            headers=_headers(token),
        )
    assert response.status_code == 200, response.text
    body = response.json()

    nodes = {node["id"]: node for node in body["nodes"]}
    edges = body["edges"]

    expected = {
        f"sample:{ids['sample_a']}",
        f"sample:{ids['sample_b']}",
        f"analysis:{ids['analysis_a']}",
        f"analysis:{ids['analysis_b']}",
        f"case:{ids['case']}",
        f"technique:T1059",
        f"technique:T1105",
        f"yara:{ids['rule']}",
        f"sandbox:{ids['run']}",
        f"ioc:network_endpoint:{ids['shared']}",
    }
    assert expected <= set(nodes)

    # The filtered indicator is deliberately excluded, and the low-volume
    # analysis B must not invent an indicator it never had.
    assert f"ioc:domain:{ids['filtered']}" not in nodes
    assert f"ioc:domain:{ids['unique']}" in nodes

    for edge in edges:
        assert edge["source"] in nodes, edge
        assert edge["target"] in nodes, edge
        assert edge["provenance"].strip(), edge
        assert edge["relation"].strip(), edge

    # Every node is reachable: no floating "evidence" that nothing connects to.
    endpoints = {edge["source"] for edge in edges} | {
        edge["target"] for edge in edges
    }
    assert set(nodes) <= endpoints

    shared = nodes[f"ioc:network_endpoint:{ids['shared']}"]
    assert shared["meta"]["analysis_count"] == 2
    assert shared["meta"]["sample_count"] == 2
    assert shared["meta"]["score"] == 0.95
    assert shared["degree"] >= 2

    # B has two eligible indicators, one unscored: both are drawn, and the
    # unscored observation is marked weak rather than presented as fact.
    unscored_edges = [
        edge
        for edge in edges
        if edge["target"] == f"ioc:domain:{ids['unscored_b']}"
    ]
    assert unscored_edges and all(edge["weak"] for edge in unscored_edges)

    # A = shared + unique + unscored (3 eligible) but only two are drawn; the
    # omitted low-signal row is reported, never silently dropped.
    truncation = next(
        item for item in body["truncated"] if item["analysis_id"] == ids["analysis_a"]
    )
    assert truncation["shown"] == 2
    assert truncation["total"] == 3
    assert "omitted" in truncation["note"].lower() or "subset" in truncation["note"]
    assert f"ioc:domain:{ids['unscored_a']}" not in nodes

    # Stats must describe the response, not the whole database.
    assert body["stats"]["nodes"] == len(body["nodes"])
    assert body["stats"]["edges"] == len(edges)
    assert body["stats"]["shared_indicators"] >= 1
    assert body["stats"]["indicators_total"] >= 3
    assert body["stats"]["analyses"] >= 2

    titles = [insight["title"] for insight in body["insights"]]
    assert ids["shared"] in titles

    # Determinism: the same bounded query returns the same relationship set.
    with TestClient(app) as client:
        token = _login(client)
        again = client.get(
            "/api/v1/nexus/graph?iocs_per_analysis=2",
            headers=_headers(token),
        ).json()
    assert {edge["id"] for edge in again["edges"]} == {
        edge["id"] for edge in edges
    }


def test_graph_requires_authentication():
    with TestClient(app) as client:
        response = client.get("/api/v1/nexus/graph")
    assert response.status_code in (401, 403)


def test_graph_rejects_unbounded_queries():
    with TestClient(app) as client:
        token = _login(client)
        response = client.get(
            "/api/v1/nexus/graph?iocs_per_analysis=500",
            headers=_headers(token),
        )
    assert response.status_code == 422
