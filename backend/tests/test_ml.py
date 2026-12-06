"""Sentinel ML must be honest, signed and impossible to silently mislead with.

These tests pin the properties an analyst (or an exhibition judge) is entitled
to rely on:

* a stored verdict cannot be edited without breaking its Ed25519 attestation;
* a model that is unsigned or whose bytes do not match its manifest is refused
  rather than scored with someone else's provenance;
* deterministic evidence is never cleared by a model;
* the risk adjustment can only raise a score, never lower it;
* a model that only saw 0.6% of a file cannot report it as benign.

The last one is a real regression: a MalwareBazaar sample in this repository is
a 40 KB PE stub carrying a 6.7 MB overlay. EMBER features describe the stub, the
booster returned 0.076 ("BENIGN") with high confidence, and the platform would
have printed that as a finding. See ``test_low_coverage_withholds_negative_verdict``.
"""
from __future__ import annotations

import json
import struct

import numpy as np
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from fastapi.testclient import TestClient

from app.config import settings
from app.main import app
from app.services.ml import attestation, conformal, registry, sentinel
from app.services.ml.ember_features import (
    EMBERFeatureExtractor,
    FEATURE_DIM,
    feature_sha256,
)

BANDS = {"uncertain_low": 0.35, "decision": 0.5, "malicious": 0.9}


@pytest.fixture()
def client():
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture()
def auth_headers(client: TestClient) -> dict[str, str]:
    response = client.post(
        "/api/v1/auth/login", data={"username": "admin", "password": "admin123"}
    )
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


# --------------------------------------------------------------------------- #
# fixtures / helpers
# --------------------------------------------------------------------------- #
def _pe(payload: bytes = b"MZ" + b"\x90" * 200, overlay: bytes = b"") -> bytes:
    """Minimal but LIEF-parseable PE32 with an optional overlay."""
    dos = b"MZ" + b"\x00" * 58 + struct.pack("<I", 0x40)
    dos += b"\x00" * (0x40 - len(dos))

    fh = struct.pack("<HHIIIHH", 0x14C, 1, 0x60000000, 0, 0, 0xE0, 0x0102)
    optional = b"".join(
        [
            struct.pack("<HBB", 0x10B, 14, 0),
            struct.pack(
                "<IIIIIIIII", 0x200, 0, 0, 0x1000, 0x1000, 0x2000, 0x400000, 0x1000, 0x200
            ),
            struct.pack("<HHHHHH", 6, 0, 6, 0, 6, 0),
            struct.pack("<IIII", 0, 0x3000, 0x200, 0),
            struct.pack("<HH", 2, 0),
            struct.pack("<IIII", 0x100000, 0x1000, 0x100000, 0x1000),
            struct.pack("<II", 0, 16),
        ]
    )
    optional += b"\x00" * (16 * 8)
    assert len(optional) == 0xE0

    raw_size = ((len(payload) + 0x1FF) // 0x200) * 0x200
    section = struct.pack(
        "<8sIIIIIIHHI",
        b".text\x00\x00\x00",
        len(payload),
        0x1000,
        raw_size,
        0x200,
        0, 0, 0, 0,
        0x60000020,
    )
    blob = dos + b"PE\x00\x00" + fh + optional + section
    blob += b"\x00" * (0x200 - len(blob))
    blob += payload + b"\x00" * (raw_size - len(payload))
    return blob + overlay


class _Booster:
    """Stand-in for a LightGBM booster with a fixed, known output."""

    def __init__(self, probability: float) -> None:
        self.probability = probability

    def num_feature(self) -> int:
        return FEATURE_DIM

    def num_trees(self) -> int:
        return 1

    def predict(self, matrix, pred_contrib: bool = False):
        if pred_contrib:
            contributions = np.zeros((matrix.shape[0], FEATURE_DIM + 1), dtype=np.float64)
            # Put weight on the "general: file size" feature so the explanation
            # path has something to rank.
            contributions[:, 616] = 1.5
            return contributions
        return np.full(matrix.shape[0], self.probability, dtype=np.float64)


def _use_model(monkeypatch, probability: float, *, signature_valid: bool = True) -> None:
    loaded = registry.LoadedModel(
        booster=_Booster(probability),
        manifest={"name": "test-model", "version": "test-1", "feature_count": FEATURE_DIM},
        path="<memory>",
        sha256="0" * 64,
        signature_valid=signature_valid,
        signature_key_id="test-key",
    )
    monkeypatch.setattr(registry, "load", lambda: loaded)


# --------------------------------------------------------------------------- #
# attestation
# --------------------------------------------------------------------------- #
def test_attestation_roundtrip():
    payload = {"schema": "t/v1", "verdict": {"label": "MALICIOUS"}, "probability": 0.97}
    envelope = attestation.sign_document(payload)

    result = attestation.verify_document(payload, envelope)
    assert result["valid"] is True
    assert all(check["ok"] for check in result["checks"])
    assert envelope["algorithm"] == "Ed25519"
    assert envelope["key_id"] == attestation.key_id()


def test_attestation_detects_a_tampered_verdict():
    payload = {"verdict": {"label": "MALICIOUS", "probability": 0.97}}
    envelope = attestation.sign_document(payload)

    tampered = json.loads(json.dumps(payload))
    tampered["verdict"]["label"] = "BENIGN"

    result = attestation.verify_document(tampered, envelope)
    assert result["valid"] is False
    failed = {check["name"] for check in result["checks"] if not check["ok"]}
    assert "payload_sha256" in failed
    assert "signature" in failed


def test_attestation_rejects_a_payload_re_signed_by_another_key():
    """An attacker with their own key must not be able to vouch for a verdict."""
    payload = {"verdict": {"label": "MALICIOUS"}}
    foreign = Ed25519PrivateKey.generate()
    from app.services.ml.attestation import canonical_bytes, sha256_hex  # noqa: PLC0415

    encoded = canonical_bytes(payload)
    public_pem = foreign.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    envelope = {
        "schema": "t/v1",
        "algorithm": "Ed25519",
        "key_id": "deadbeefdeadbeef",
        "public_key": public_pem,
        "payload_sha256": sha256_hex(encoded),
        "signature": __import__("base64").b64encode(foreign.sign(encoded)).decode("ascii"),
    }

    result = attestation.verify_document(payload, envelope)
    assert result["valid"] is False
    assert {check["name"] for check in result["checks"] if not check["ok"]} == {
        "key_id",
        "signature",
    }


def test_attested_verdict_binds_the_sample_and_the_model(monkeypatch):
    _use_model(monkeypatch, 0.02)
    data = _pe()
    result = sentinel.analyze_bytes(data, filename="sample.exe")

    attested = sentinel.attest_result(result)
    payload = attested["payload"]

    assert payload["sample"]["sha256"] == result["sample"]["sha256"]
    assert payload["model"]["sha256"] == result["model"]["sha256"]
    assert payload["evidence"]["feature_sha256"] == result["feature_sha256"]
    assert attestation.verify_document(payload, attested["envelope"])["valid"] is True


# --------------------------------------------------------------------------- #
# bands and fusion
# --------------------------------------------------------------------------- #
def test_label_bands_are_inclusive_at_the_documented_boundaries():
    assert sentinel.label_for(0.0, BANDS) == "BENIGN"
    assert sentinel.label_for(0.3499, BANDS) == "BENIGN"
    assert sentinel.label_for(0.35, BANDS) == "UNCERTAIN"
    assert sentinel.label_for(0.5, BANDS) == "SUSPICIOUS"
    assert sentinel.label_for(0.8999, BANDS) == "SUSPICIOUS"
    assert sentinel.label_for(0.9, BANDS) == "MALICIOUS"


def test_fusion_never_clears_deterministic_evidence(monkeypatch):
    _use_model(monkeypatch, 0.01)
    result = sentinel.analyze_bytes(_pe(), filename="sample.exe")

    fusion = sentinel.fuse(result, yara=[{"rule": "Test_Generic", "family": "generic"}])

    assert fusion["agreement"] == "conflict"
    assert fusion["deterministic_positive"] is True
    assert fusion["model_positive"] is False
    assert fusion["requires_review"] is True
    assert "deterministic" in fusion["summary"].lower()


def test_fusion_marks_a_lone_model_hit_as_a_lead_not_a_proof(monkeypatch):
    _use_model(monkeypatch, 0.99)
    result = sentinel.analyze_bytes(_pe(), filename="sample.exe")

    fusion = sentinel.fuse(result, yara=[], intel=[], static={"entropy": 6.0})

    assert fusion["agreement"] == "model_only"
    assert fusion["requires_review"] is True
    assert "not as attribution or proof" in fusion["summary"]


def test_fusion_corroborates_agreement(monkeypatch):
    _use_model(monkeypatch, 0.99)
    result = sentinel.analyze_bytes(_pe(), filename="sample.exe")

    fusion = sentinel.fuse(result, yara=[{"rule": "Test_Generic"}], static={"entropy": 7.6})

    assert fusion["agreement"] == "corroborated"
    assert fusion["confidence"] > 0.9
    assert fusion["requires_review"] is False


def test_risk_signal_only_ever_adds_points(monkeypatch):
    _use_model(monkeypatch, 0.99)
    result = sentinel.analyze_bytes(_pe(), filename="sample.exe")

    raised = sentinel.risk_signal(result, base_score=10)
    assert raised["applied"] is True
    assert 0 < raised["points"] <= settings.ml_risk_adjustment_max

    already_high = sentinel.risk_signal(result, base_score=80)
    assert already_high["applied"] is False
    assert already_high["points"] == 0

    unavailable = sentinel.risk_signal(None, base_score=10)
    assert unavailable["applied"] is False
    assert unavailable["points"] == 0


# --------------------------------------------------------------------------- #
# extraction coverage — the packed-stub blind spot
# --------------------------------------------------------------------------- #
def test_features_are_a_stable_2381_dimension_vector():
    extractor = EMBERFeatureExtractor()
    data = _pe()
    first = extractor.extract(data)
    second = extractor.extract(data)

    assert first.parsed is True
    assert first.vector.shape == (FEATURE_DIM,)
    assert np.isfinite(first.vector).all()
    assert feature_sha256(first.vector) == feature_sha256(second.vector)
    assert first.coverage["mapped_ratio"] == 1.0
    assert first.coverage["overlay_bytes"] == 0


def test_coverage_reports_an_overlay_as_unscored_bytes():
    extractor = EMBERFeatureExtractor()
    extraction = extractor.extract(_pe(overlay=b"\x00" * 8192 * 8))

    coverage = extraction.coverage
    assert coverage["overlay_bytes"] == 8192 * 8
    assert coverage["mapped_ratio"] < 0.1
    assert coverage["low_coverage"] is True


def test_low_coverage_withholds_negative_verdict(monkeypatch):
    """The regression: 0.6% coverage must never be reported as BENIGN."""
    _use_model(monkeypatch, 0.076)
    data = _pe(overlay=b"\x00" * 65536 * 8)

    result = sentinel.analyze_bytes(data, filename="packed-stub.exe")

    assert result["available"] is True
    assert result["verdict"]["label"] == "UNCERTAIN"
    assert result["verdict"]["coverage_withheld"] is True
    assert "withheld" in result["verdict"]["coverage_reason"]
    assert result["coverage"]["low_coverage"] is True
    assert any("low PE coverage" in warning for warning in result["warnings"])
    # The raw probability is still reported — the platform withholds the
    # *label*, it does not falsify the model's output.
    assert result["probabilities"]["calibrated"] == pytest.approx(0.076)


def test_low_coverage_never_withholds_a_positive_verdict(monkeypatch):
    _use_model(monkeypatch, 0.99)
    result = sentinel.analyze_bytes(_pe(overlay=b"\x00" * 65536 * 8), filename="stub.exe")

    assert result["verdict"]["label"] == "MALICIOUS"
    assert result["verdict"]["is_malicious"] is True
    assert result["verdict"]["coverage_withheld"] is False


def test_full_coverage_keeps_the_band_label(monkeypatch):
    _use_model(monkeypatch, 0.02)
    result = sentinel.analyze_bytes(_pe(), filename="plain.exe")

    assert result["verdict"]["label"] == "BENIGN"
    assert result["verdict"]["coverage_withheld"] is False
    assert result["warnings"] == []


def test_withheld_verdict_makes_fusion_inconclusive(monkeypatch):
    _use_model(monkeypatch, 0.02)
    result = sentinel.analyze_bytes(_pe(overlay=b"\x00" * 65536 * 8), filename="stub.exe")

    fusion = sentinel.fuse(result, yara=[], intel=[], detections=[], behavior_events=[])

    assert fusion["agreement"] == "inconclusive"
    assert fusion["requires_review"] is True
    assert any(signal["name"] == "extraction_coverage" for signal in fusion["signals"])


# --------------------------------------------------------------------------- #
# registry integrity
# --------------------------------------------------------------------------- #
def test_registry_refuses_a_model_that_does_not_match_its_manifest(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "ml_model_dir", tmp_path)
    (tmp_path / "sentinel.txt").write_bytes(b"not the model the manifest describes")
    (tmp_path / "manifest.json").write_text(
        json.dumps({"model_sha256": "f" * 64, "feature_count": FEATURE_DIM}), encoding="utf-8"
    )
    (tmp_path / "manifest.sig").write_text("{}", encoding="utf-8")
    registry.clear_cache()
    try:
        status = registry.status()
        assert status["available"] is False
        assert "digest" in status["reason"]
        with pytest.raises(registry.ModelUnavailable, match="SHA-256"):
            registry.load()
    finally:
        registry.clear_cache()


def test_registry_refuses_an_unsigned_model(tmp_path, monkeypatch):
    payload = b"pretend booster"
    digest = __import__("hashlib").sha256(payload).hexdigest()
    monkeypatch.setattr(settings, "ml_model_dir", tmp_path)
    (tmp_path / "sentinel.txt").write_bytes(payload)
    (tmp_path / "manifest.json").write_text(
        json.dumps({"model_sha256": digest, "feature_count": FEATURE_DIM}), encoding="utf-8"
    )
    (tmp_path / "manifest.sig").write_text("{}", encoding="utf-8")
    registry.clear_cache()
    try:
        with pytest.raises(registry.ModelUnavailable, match="signature"):
            registry.load()
    finally:
        registry.clear_cache()


def test_registry_reports_missing_install_with_an_actionable_reason(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "ml_model_dir", tmp_path)
    registry.clear_cache()
    try:
        status = registry.status()
        assert status["installed"] is False
        assert status["available"] is False
        assert "train_sentinel.py" in status["reason"]
    finally:
        registry.clear_cache()


# --------------------------------------------------------------------------- #
# API surface
# --------------------------------------------------------------------------- #
def test_ml_public_key_is_served_without_authentication(client):
    response = client.get("/api/v1/ml/public-key")
    assert response.status_code == 200
    body = response.json()
    assert body["algorithm"] == "Ed25519"
    assert body["public_key_pem"].startswith("-----BEGIN PUBLIC KEY-----")
    assert len(body["public_key_sha256"]) == 64


def test_ml_status_requires_authentication(client):
    assert client.get("/api/v1/ml/status").status_code == 401


def test_ml_status_explains_a_missing_model(client, auth_headers):
    response = client.get("/api/v1/ml/status", headers=auth_headers)
    assert response.status_code == 200
    body = response.json()
    assert body["available"] is False
    assert body["reason"]
    assert body["settings"]["enabled"] is True


def test_ml_predict_returns_503_instead_of_an_empty_verdict(client, auth_headers):
    response = client.post(
        "/api/v1/ml/predict",
        headers=auth_headers,
        files={"file": ("sample.exe", _pe(), "application/octet-stream")},
    )
    assert response.status_code == 503
    assert response.json()["detail"]


def _install_tiny_model(tmp_path) -> None:
    """A real (tiny) signed LightGBM artefact, so the API path is exercised."""
    lgb = pytest.importorskip("lightgbm")

    rng = np.random.default_rng(7)
    matrix = rng.random((64, FEATURE_DIM), dtype=np.float32)
    labels = (rng.random(64) > 0.5).astype(int)
    booster = lgb.train(
        {
            "objective": "binary",
            "verbosity": -1,
            "num_threads": 1,
            "min_data_in_leaf": 2,
            "num_leaves": 4,
        },
        lgb.Dataset(matrix, label=labels),
        num_boost_round=5,
    )
    model_path = tmp_path / "sentinel.txt"
    booster.save_model(str(model_path))

    manifest = {
        "schema": "smahg.sentinel.model-manifest/v1",
        "name": "test-sentinel",
        "version": "unit-test",
        "algorithm": "LightGBM",
        "feature_version": 2,
        "feature_count": FEATURE_DIM,
        "model_sha256": __import__("hashlib").sha256(model_path.read_bytes()).hexdigest(),
        "thresholds": BANDS,
        "calibration": {},
        "metrics": {},
    }
    (tmp_path / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    envelope = attestation.sign_document(manifest, schema=attestation.MANIFEST_SCHEMA)
    (tmp_path / "manifest.sig").write_text(json.dumps(envelope), encoding="utf-8")
    registry.clear_cache()


def test_ml_predict_then_verify_detects_row_tampering(client, auth_headers, tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "ml_model_dir", tmp_path)
    _install_tiny_model(tmp_path)

    try:
        status = client.get("/api/v1/ml/status", headers=auth_headers).json()
        assert status["available"] is True, status.get("reason")
        assert status["integrity"]["trusted"] is True

        response = client.post(
            "/api/v1/ml/predict",
            headers=auth_headers,
            files={"file": ("sample.exe", _pe(), "application/octet-stream")},
        )
        assert response.status_code == 200, response.text
        body = response.json()
        prediction_id = body["prediction_id"]
        assert body["attestation"]["payload"]["prediction_id"] == prediction_id
        assert body["model"]["signature_valid"] is True

        verified = client.get(
            f"/api/v1/ml/predictions/{prediction_id}/verify", headers=auth_headers
        ).json()
        assert verified["valid"] is True

        # Flip the stored verdict: the signature must stop validating.
        from app.database import SessionLocal
        from app.models_ml import MLPrediction

        db = SessionLocal()
        try:
            row = db.query(MLPrediction).filter_by(prediction_id=prediction_id).one()
            row.label = "BENIGN"
            row.probability = 1.0 - row.probability
            db.commit()
        finally:
            db.close()

        tampered = client.get(
            f"/api/v1/ml/predictions/{prediction_id}/verify", headers=auth_headers
        ).json()
        assert tampered["valid"] is False
        failed = {check["name"] for check in tampered["checks"] if not check["ok"]}
        assert "verdict_probability" in failed
    finally:
        registry.clear_cache()


# --------------------------------------------------------------------------- #
# conformal prediction — a guarantee instead of a threshold
# --------------------------------------------------------------------------- #
def _conformal_block(q: float = 0.2) -> dict:
    """Just the manifest's ``conformal`` section, which is what ``resolve`` takes."""
    return {
        "method": "split-conformal",
        "probability_space": "calibrated",
        "levels": {"0.05": {"alpha": 0.05, "q": q, "calibration_rows": 500,
                            "measured_coverage": 0.96}},
    }


def _manifest_with_conformal(q: float = 0.2) -> dict:
    return {
        "name": "test-model",
        "version": "test-1",
        "feature_count": FEATURE_DIM,
        "conformal": _conformal_block(q),
    }


def test_conformal_quantile_tightens_as_alpha_grows():
    scores = [0.01 * i for i in range(100)]
    assert conformal.quantile(scores, 0.01) >= conformal.quantile(scores, 0.05)
    assert conformal.quantile(scores, 0.05) >= conformal.quantile(scores, 0.10)


def test_conformal_set_shapes():
    assert conformal.prediction_set(0.999, 0.05) == ["MALICIOUS"]
    assert conformal.prediction_set(0.001, 0.05) == ["BENIGN"]
    # Both labels survive only when the quantile is loose enough to admit them.
    assert conformal.prediction_set(0.5, 0.6) == ["BENIGN", "MALICIOUS"]
    # Neither survives in the region where the model's errors concentrate.
    assert conformal.prediction_set(0.5, 0.05) == []


def test_conformal_coverage_meets_the_guarantee_on_a_held_out_split():
    """The whole point: measured coverage on unseen rows must reach 1 - alpha."""
    rng = np.random.default_rng(11)
    n = 6000
    probabilities = rng.beta(0.7, 0.7, n)          # a hard, wide score distribution
    labels = (rng.random(n) < probabilities).astype(int)  # label follows the score
    table = conformal.calibration_table(
        probabilities[:3000],
        labels[:3000],
        held_out_probabilities=probabilities[3000:],
        held_out_labels=labels[3000:],
    )
    for key, level in table["levels"].items():
        measured = level["measured_coverage"]
        assert measured >= 1.0 - level["alpha"] - 0.02, (key, measured, level["alpha"])
        assert level["measured_rows"] == 3000


def test_triage_automates_only_singletons():
    clear = conformal.triage(conformal.resolve(_conformal_block(0.2), 0.01, alpha=0.05))
    assert clear["decision"] == "CLEAR"
    assert clear["automated"] is True

    escalate = conformal.triage(conformal.resolve(_conformal_block(0.2), 0.99, alpha=0.05))
    assert escalate["decision"] == "ESCALATE"
    assert escalate["automated"] is True

    ambiguous = conformal.triage(conformal.resolve(_conformal_block(0.6), 0.5, alpha=0.05))
    assert ambiguous["decision"] == "REVIEW"
    assert ambiguous["automated"] is False


def test_missing_calibration_is_reported_never_guessed():
    resolved = conformal.resolve(None, 0.99, alpha=0.05)
    assert resolved["available"] is False
    assert "no conformal calibration" in resolved["reason"]
    assert conformal.triage(resolved)["decision"] == "REVIEW"

    other_alpha = conformal.resolve(_conformal_block(0.2), 0.99, alpha=0.01)
    assert other_alpha["available"] is False
    assert "0.05" in other_alpha["reason"]


def test_verdict_carries_the_conformal_decision(monkeypatch):
    loaded = registry.LoadedModel(
        booster=_Booster(0.99),
        manifest=_manifest_with_conformal(0.2),
        path="<memory>",
        sha256="0" * 64,
        signature_valid=True,
        signature_key_id="test-key",
    )
    monkeypatch.setattr(registry, "load", lambda: loaded)

    result = sentinel.analyze_bytes(_pe(), filename="sample.exe")

    block = result["conformal"]
    assert block["available"] is True
    assert block["prediction_set"] == ["MALICIOUS"]
    assert block["triage"]["decision"] == "ESCALATE"

    attested = sentinel.attest_result(result)
    signed = attested["payload"]["evidence"]["conformal"]
    assert signed["prediction_set"] == ["MALICIOUS"]
    assert signed["triage"]["decision"] == "ESCALATE"


def test_low_coverage_blocks_an_automated_clear(monkeypatch):
    """A statistical guarantee about a file we could not read is worthless."""
    loaded = registry.LoadedModel(
        booster=_Booster(0.02),
        manifest=_manifest_with_conformal(0.2),
        path="<memory>",
        sha256="0" * 64,
        signature_valid=True,
        signature_key_id="test-key",
    )
    monkeypatch.setattr(registry, "load", lambda: loaded)

    packed = sentinel.analyze_bytes(_pe(overlay=b"\x00" * 65536 * 8), filename="stub.exe")

    assert packed["conformal"]["prediction_set"] == ["BENIGN"]
    assert packed["verdict"]["coverage_withheld"] is True
    assert packed["conformal"]["triage"]["decision"] == "REVIEW"
    assert packed["conformal"]["triage"]["automated"] is False

    clear = sentinel.analyze_bytes(_pe(), filename="plain.exe")
    assert clear["conformal"]["triage"]["decision"] == "CLEAR"


def test_rescoring_the_same_upload_reuses_the_signed_prediction(
    client, auth_headers, tmp_path, monkeypatch
):
    """Scoring one file twice must not manufacture a second finding.

    The signed payload is deterministic in (bytes, features, model, calibrated
    probability), so a duplicate row would be byte-identical evidence under a
    new id — clutter an analyst would have to reconcile by hand.
    """
    monkeypatch.setattr(settings, "ml_model_dir", tmp_path)
    _install_tiny_model(tmp_path)

    try:
        payload = _pe()
        first = client.post(
            "/api/v1/ml/predict",
            headers=auth_headers,
            files={"file": ("sample.exe", payload, "application/octet-stream")},
        )
        assert first.status_code == 200, first.text

        counter = {"n": 0}
        real_prediction_id = sentinel._prediction_id

        def counted(db):  # noqa: ANN001
            counter["n"] += 1
            return real_prediction_id(db)

        monkeypatch.setattr(sentinel, "_prediction_id", counted)

        second = client.post(
            "/api/v1/ml/predict",
            headers=auth_headers,
            files={"file": ("sample.exe", payload, "application/octet-stream")},
        )
        assert second.status_code == 200, second.text

        assert counter["n"] == 0, "a re-score minted a new id instead of reusing the row"
        assert second.json()["prediction_id"] == first.json()["prediction_id"]
        assert second.json().get("reused") is True
        assert (
            second.json()["attestation_sha256"] == first.json()["attestation_sha256"]
        )

        # A *different* file is still a new finding.
        other = client.post(
            "/api/v1/ml/predict",
            headers=auth_headers,
            files={
                "file": (
                    "other.exe",
                    _pe(payload=b"MZ" + b"\x91" * 240),
                    "application/octet-stream",
                )
            },
        )
        assert other.status_code == 200, other.text
        assert other.json()["prediction_id"] != first.json()["prediction_id"]
    finally:
        registry.clear_cache()


def test_a_deterministic_detector_never_lets_the_model_auto_close():
    """A conformal CLEAR must not survive a positive detector.

    Found in a real report: the HTML printed "Triage: CLEAR — auto-close as
    benign" directly above "Fusion: conflict — deterministic evidence is
    positive". The set was correct and the routing was not: `{BENIGN}` is a
    statement about the classifier, and the platform's rule is that a model may
    never clear deterministic evidence.
    """
    result = {
        "available": True,
        "verdict": {"label": "BENIGN", "is_malicious": False, "bands": BANDS},
        "probabilities": {"calibrated": 0.09},
        "coverage": {"mapped_ratio": 1.0, "overlay_bytes": 0},
        "conformal": {
            "available": True,
            "alpha": 0.05,
            "guarantee": 0.95,
            "q": 0.4545,
            "prediction_set": ["BENIGN"],
            "triage": {
                "decision": "CLEAR",
                "action": "auto-close as benign",
                "reason": "the only label surviving at 95% is BENIGN",
                "automated": True,
            },
        },
    }

    fusion = sentinel.fuse(result, yara=[{"rule": "Malware_Generic", "family": "loader"}])

    assert fusion["agreement"] == "conflict"
    assert fusion["requires_review"] is True
    assert result["conformal"]["triage"]["decision"] == "REVIEW"
    assert result["conformal"]["triage"]["automated"] is False
    assert "never auto-closed" in result["conformal"]["triage"]["reason"]

    # With no detector positive, the same set still routes automatically.
    clean = {
        "available": True,
        "verdict": {"label": "BENIGN", "is_malicious": False, "bands": BANDS},
        "probabilities": {"calibrated": 0.09},
        "conformal": {
            "available": True,
            "alpha": 0.05,
            "guarantee": 0.95,
            "q": 0.4545,
            "prediction_set": ["BENIGN"],
            "triage": {
                "decision": "CLEAR",
                "action": "auto-close as benign",
                "reason": "the only label surviving at 95% is BENIGN",
                "automated": True,
            },
        },
    }
    sentinel.fuse(clean, yara=[], intel=[], static={"entropy": 6.0})
    assert clean["conformal"]["triage"]["decision"] == "CLEAR"
