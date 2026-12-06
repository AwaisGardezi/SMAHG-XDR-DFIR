"""VERITAS tests — evidence binding, structural integrity and the API contract."""
from __future__ import annotations

import copy

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.services.autopsy import engine as autopsy
from app.services.veritas import audit_schema, build_report, verify_report
from app.services.veritas.ledger import _path, merkle_root, verify_path


def _report() -> dict:
    return autopsy.analyze(
        b"MZ" + b"\x00" * 128,
        "veritas-demo.exe",
        budget_seconds=5.0,
        include_yara=False,
        include_ml=False,
    )


def _auth(client: TestClient) -> dict[str, str]:
    response = client.post(
        "/api/v1/auth/login",
        data={"username": "admin", "password": "admin123"},
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


# ── ledger mechanics ────────────────────────────────────────────────────────

def test_merkle_root_is_deterministic_and_order_sensitive():
    leaves = ["ab" * 32, "cd" * 32, "ef" * 32]
    root_a, levels_a = merkle_root(leaves)
    assert merkle_root(leaves)[0] == root_a
    assert merkle_root(list(reversed(leaves)))[0] != root_a
    assert len(levels_a[0]) == 3
    assert len(levels_a[1]) == 2  # 3 leaves + 1 duplicated -> 2 parents


def test_merkle_paths_verify_for_every_leaf():
    leaves = [f"{i:02x}" * 32 for i in range(7)]
    root, levels = merkle_root(leaves)
    for position, leaf in enumerate(leaves):
        assert verify_path(leaf, _path(levels, position), root)

    # A proof for the wrong leaf must fail.
    assert not verify_path("ff" * 32, _path(levels, 0), root)

def test_a_false_sentence_is_struck_and_the_true_one_is_bound():
    narrative = (
        "The six-classifier consensus returned a verdict for this artefact. "
        "This is conclusively an APT28 implant from 2024 in Moscow."
    )
    result = build_report(_report(), narrative=narrative)
    submitted = [claim for claim in result["claims"] if claim["kind"] == "submitted"]
    assert len(submitted) == 2
    bound = next(c for c in submitted if c["text"].startswith("The six-classifier"))
    false = next(c for c in submitted if "APT28" in c["text"])
    assert bound["support"] in ("supported", "partial")
    assert bound["evidence"], "a bound sentence must name its evidence"
    assert false["support"] == "unsupported"
    assert false["evidence"] == []
    assert false["id"] in result["coverage"]["struck_ids"]


def test_explicit_evidence_marker_binds_by_id():
    result = build_report(
        _report(),
        narrative="The conclusion follows the observation. [ev:consensus.verdict]",
    )
    submitted = [claim for claim in result["claims"] if claim["kind"] == "submitted"]
    assert any("consensus.verdict" in claim["evidence"] for claim in submitted)


def test_caveats_are_context_not_facts():
    result = build_report(_report())
    caveats = [claim for claim in result["claims"] if claim["kind"] == "caveat"]
    assert caveats
    assert all(claim["support"] == "context" for claim in caveats)
    assert all(not claim["evidence"] for claim in caveats), "a caveat must not fake a binding"


def test_report_is_reproducible_except_for_the_signature_timestamp():
    first = build_report(_report(), narrative="The format was identified from the header bytes.")
    second = build_report(_report(), narrative="The format was identified from the header bytes.")
    assert first["claims"] == second["claims"]
    assert first["merkle"] == second["merkle"]
    assert first["coverage"] == second["coverage"]
    assert first["payload"]["claims_sha256"] == second["payload"]["claims_sha256"]


def test_verify_accepts_an_untouched_ledger():
    result = build_report(_report())
    verdict = verify_report(result)
    assert verdict["valid"]
    assert all(check["ok"] for check in verdict["checks"])


def test_verify_rejects_a_tampered_sentence_even_if_it_was_struck():
    result = build_report(_report(), narrative="An unprovable claim about APT28 and Moscow.")
    struck = [c for c in result["claims"] if c["support"] == "unsupported"][0]
    struck["text"] += " Edited afterwards."
    assert not verify_report(result)["valid"]


def test_verify_rejects_a_swapped_evidence_digest():
    result = build_report(_report())
    referenced = result["claims"][0]["evidence"][0]
    for row in result["evidence"]:
        if row["id"] == referenced:
            row["sha256"] = "0" * 64
            break
    verdict = verify_report(result)
    assert not verdict["valid"]
    assert any(check["name"] == "merkle_paths" and not check["ok"] for check in verdict["checks"])


def test_verify_rejects_a_forged_signature():
    result = build_report(_report())
    result["attestation"]["signature"] = "YmFk"  # valid base64, invalid signature
    verdict = verify_report(result)
    assert not verdict["valid"]


def test_verify_never_raises_on_a_malformed_report():
    assert verify_report({})["valid"] is False
    assert verify_report(None)["valid"] is False
    assert verify_report({"payload": {}, "claims": []})["valid"] is False


def test_no_bytes_or_private_state_leak_into_the_report():
    result = build_report(_report(), narrative="An unsupported narrative claim about Moscow.")
    encoded = repr(result)
    assert "PRIVATE KEY" not in encoded
    assert "signature_b64" not in encoded
    assert "evidence_index" not in encoded


def test_schema_describes_all_support_states():
    schema = audit_schema()
    ids = {row["id"] for row in schema["support_states"]}
    assert ids == {"supported", "partial", "unsupported", "context"}
    assert "two shared distinctive tokens" in schema["binding_rule"]


# ── API ─────────────────────────────────────────────────────────────────────

def test_veritas_api_round_trip():
    with TestClient(app) as client:
        headers = _auth(client)
        schema = client.get("/api/v1/veritas/schema", headers=headers)
        assert schema.status_code == 200
        assert schema.json()["engine"] == "smahg.veritas/v1"

        files = {"file": ("roundtrip.exe", b"MZ" + b"\x00" * 128, "application/octet-stream")}
        built = client.post(
            "/api/v1/veritas/build",
            headers=headers,
            files=files,
            data={"narrative": "The six-classifier consensus returned a verdict. APT28 Moscow 2024."},
        )
        assert built.status_code == 200, built.text
        report = built.json()
        assert report["coverage"]["unsupported"] >= 1
        assert report["merkle"]["root"]

        checked = client.post("/api/v1/veritas/verify", headers=headers, json=report)
        assert checked.status_code == 200, checked.text
        assert checked.json()["valid"] is True


def test_veritas_api_requires_authentication():
    with TestClient(app) as client:
        assert client.get("/api/v1/veritas/schema").status_code in (401, 403)
        assert client.post("/api/v1/veritas/verify", json={}).status_code in (401, 403)


def test_api_rejects_an_oversized_narrative():
    with TestClient(app) as client:
        headers = _auth(client)
        response = client.post(
            "/api/v1/veritas/build",
            headers=headers,
            files={"file": ("big.exe", b"MZ", "application/octet-stream")},
            data={"narrative": "x" * 12_001},
        )
        assert response.status_code == 413
