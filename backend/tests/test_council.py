"""CONSILIUM must be measurably honest, not merely impressive.

Four properties decide whether the council is worth shipping, so these tests pin
exactly those:

* **The conformal layer is correct.** ``_prediction_set`` must agree with the
  platform's own :mod:`app.services.ml.conformal` for every score and quantile —
  a swapped inequality here turns "malicious" into "benign" and looks fine.
* **The reported numbers are out-of-fold.** The meta-learner is cross-fitted, so
  a corpus with no signal must not score like a corpus with signal.
* **The shortcut audit actually fires.** A corpus separable by one column is a
  lookup table, and the audit has to say so instead of printing a proud AUC.
* **The artefact is signed and tamper-evident.** A replaced ``council.joblib``
  must be refused, not loaded with someone else's manifest.
"""
from __future__ import annotations

import json

import numpy as np
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.services.ml import conformal, council
from test_arena import _login, _headers


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _signal_corpus(rows: int = 120, features: int = 16, seed: int = 5):
    """A corpus with real structure: labels depend on a weighted sum."""
    rng = np.random.default_rng(seed)
    X = rng.normal(size=(rows, features))
    weights = rng.normal(size=features)
    logits = X @ weights + rng.normal(scale=1.2, size=rows)
    y = (logits > 0).astype(np.int64)
    return X, y


def _noise_corpus(rows: int = 120, features: int = 16, seed: int = 9):
    rng = np.random.default_rng(seed)
    X = rng.normal(size=(rows, features))
    y = rng.integers(0, 2, size=rows).astype(np.int64)
    return X, y


FAST = ("logistic", "hist_gb")


# --------------------------------------------------------------------------- #
# conformal correctness
# --------------------------------------------------------------------------- #
def test_prediction_set_matches_the_platform_conformal_module():
    """The single most dangerous bug here is a swapped inequality."""
    for probability in (0.0, 0.05, 0.2, 0.5, 0.8, 0.95, 1.0):
        for q in (0.0, 0.1, 0.3, 0.5, 0.8, 1.0):
            assert council._prediction_set(probability, q) == conformal.prediction_set(
                probability, q
            ), (probability, q)


def test_a_confident_score_produces_a_singleton_set():
    assert council._prediction_set(0.02, 0.3) == ["BENIGN"]
    assert council._prediction_set(0.98, 0.3) == ["MALICIOUS"]


def test_a_middling_score_produces_an_ambiguous_set():
    assert council._prediction_set(0.5, 0.9) == ["BENIGN", "MALICIOUS"]


# --------------------------------------------------------------------------- #
# roster
# --------------------------------------------------------------------------- #
def test_the_roster_spans_more_than_one_algorithm_family():
    families = {row["family"] for row in council.roster()}
    assert {"boosting", "bagging", "linear"} <= families


def test_roster_reports_unavailable_runtimes_with_a_reason():
    for row in council.roster():
        if not row["available"]:
            assert row["reason"]


# --------------------------------------------------------------------------- #
# shortcut audit
# --------------------------------------------------------------------------- #
def test_shortcut_audit_fires_on_a_giveaway_column():
    rng = np.random.default_rng(3)
    X = rng.normal(size=(200, 8))
    y = rng.integers(0, 2, size=200).astype(np.int64)
    X[:, 3] = y * 5.0 + rng.normal(scale=0.01, size=200)
    audit = council.shortcut_audit(X, y)
    assert audit["max_auc"] >= 0.99
    assert audit["features"][0]["index"] == 3
    assert "single feature" in audit["warn"]


def test_shortcut_audit_stays_quiet_on_a_hard_corpus():
    X, y = _signal_corpus(rows=300, features=24, seed=11)
    audit = council.shortcut_audit(X, y)
    assert audit["max_auc"] < 0.95
    assert audit["warn"] == ""


# --------------------------------------------------------------------------- #
# fitting
# --------------------------------------------------------------------------- #
def test_fit_rejects_a_single_class_corpus():
    X, _ = _signal_corpus(rows=60)
    with pytest.raises(ValueError, match="single class"):
        council.fit(X, np.zeros(60, dtype=np.int64), folds=3, learners=FAST)


def test_fit_rejects_a_corpus_too_small_to_cross_validate():
    X, y = _signal_corpus(rows=20)
    with pytest.raises(ValueError, match="at least 40"):
        council.fit(X, y, folds=3, learners=FAST)


def test_fit_rejects_an_unknown_learner():
    X, y = _signal_corpus(rows=60)
    with pytest.raises(KeyError):
        council.fit(X, y, folds=3, learners=("not_a_learner",))


def test_report_is_complete_and_internally_consistent():
    X, y = _signal_corpus()
    result = council.fit(X, y, folds=3, learners=FAST)
    report = result["report"]

    assert report["engine"] == council.ENGINE
    assert report["corpus"]["rows"] == len(y)
    assert report["corpus"]["folds"] == 3
    assert len(report["learners"]) == len(FAST)
    assert set(report["weights"]) == set(FAST)
    assert abs(sum(report["weights"].values()) - 1.0) < 1e-6

    matrix = report["diversity"]["matrix"]
    assert len(matrix) == len(FAST)
    for index, row in enumerate(matrix):
        assert row[index] == 0.0, "a learner must not be compared with itself"

    assert report["combiner"]["chosen"] in {"weighted", "stack"}
    assert 0.0 <= report["ensemble"]["roc_auc"] <= 1.0
    assert report["digest"]


def test_conformal_quantiles_meet_their_guarantee_on_the_calibration_set():
    """Coverage is measured on the same out-of-fold scores, so it must hold."""
    X, y = _signal_corpus(rows=200)
    result = council.fit(X, y, folds=4, learners=FAST, alphas=(0.05, 0.10, 0.20))
    diagnostics = result["report"]["conformal"]["diagnostics"]
    for alpha, row in diagnostics.items():
        assert row["empirical_coverage"] >= row["guarantee"] - 0.02, alpha
        assert 0.0 <= row["commit_rate"] <= 1.0
        assert row["commit_rate"] + row["abstain_rate"] == pytest.approx(1.0, abs=1e-6)


def test_a_noise_corpus_does_not_score_like_a_signal_corpus():
    """If the numbers were in-sample, pure noise would look learnable."""
    Xs, ys = _signal_corpus(rows=160, seed=2)
    Xn, yn = _noise_corpus(rows=160, seed=2)
    signal = council.fit(Xs, ys, folds=3, learners=FAST)["report"]["ensemble"]["roc_auc"]
    noise = council.fit(Xn, yn, folds=3, learners=FAST)["report"]["ensemble"]["roc_auc"]
    assert signal > noise + 0.10, (signal, noise)


# --------------------------------------------------------------------------- #
# persistence
# --------------------------------------------------------------------------- #
def test_council_round_trips_through_disk_with_a_signature(tmp_path):
    X, y = _signal_corpus(rows=120)
    result = council.fit(X, y, folds=3, learners=FAST)
    installed = council.save(
        {
            "manifest": result["report"],
            "models": result["models"],
            "meta": result["meta"],
            "calibrator": result["calibrator"],
            "combiner": result["combiner"],
        },
        directory=tmp_path,
    )
    assert (tmp_path / "manifest.json").exists()
    assert (tmp_path / "manifest.sig").exists()

    loaded = council.load(directory=tmp_path, require_signature=True)
    assert loaded.manifest["signature_valid"] is True
    assert loaded.combiner == result["combiner"]
    assert loaded.manifest["model_sha256"] == installed["model_sha256"]

    row = X[0].reshape(1, -1)
    assert float(loaded.predict_proba(row)[0]) == pytest.approx(
        float(council.Council(
            learners=result["models"],
            meta=result["meta"],
            calibrator=result["calibrator"],
            combiner=result["combiner"],
            manifest=result["report"],
        ).predict_proba(row)[0]),
        abs=1e-9,
    )


def test_a_swapped_artefact_is_refused(tmp_path):
    X, y = _signal_corpus(rows=120)
    result = council.fit(X, y, folds=3, learners=FAST)
    council.save(
        {
            "manifest": result["report"],
            "models": result["models"],
            "meta": result["meta"],
            "calibrator": result["calibrator"],
            "combiner": result["combiner"],
        },
        directory=tmp_path,
    )
    blob = bytearray((tmp_path / "council.joblib").read_bytes())
    blob[-8:] = b"\x00" * 8
    (tmp_path / "council.joblib").write_bytes(bytes(blob))

    with pytest.raises(council.CouncilUnavailable, match="does not match its manifest"):
        council.load(directory=tmp_path)


def test_loading_nothing_reports_a_reason_not_an_exception(tmp_path):
    with pytest.raises(council.CouncilUnavailable, match="no council artefact"):
        council.load(directory=tmp_path / "absent")
    status = council.status()
    assert status["engine"] == council.ENGINE
    assert "available" in status
    assert status["roster"]


# --------------------------------------------------------------------------- #
# scoring
# --------------------------------------------------------------------------- #
def test_score_one_abstains_when_both_labels_survive():
    X, y = _signal_corpus(rows=120)
    result = council.fit(X, y, folds=3, learners=FAST)
    model = council.Council(
        learners=result["models"],
        meta=result["meta"],
        calibrator=result["calibrator"],
        combiner=result["combiner"],
        manifest={**result["report"], "conformal": {"quantiles": {"0.05": 1.0}}},
    )
    score = model.score_one(X[0], alpha=0.05)
    assert score["conformal"]["set"] == ["BENIGN", "MALICIOUS"]
    assert score["decision"] == "ABSTAIN"
    assert score["label"] == "UNCERTAIN"


def test_score_one_commits_when_the_set_is_a_singleton():
    X, y = _signal_corpus(rows=120)
    result = council.fit(X, y, folds=3, learners=FAST)
    model = council.Council(
        learners=result["models"],
        meta=result["meta"],
        calibrator=result["calibrator"],
        combiner=result["combiner"],
        manifest={**result["report"], "conformal": {"quantiles": {"0.05": 0.0}}},
    )
    score = model.score_one(X[0], alpha=0.05)
    assert len(score["conformal"]["set"]) == 1
    assert score["decision"] in {"BENIGN", "MALICIOUS"}
    assert len(score["votes"]) == len(FAST)
    assert 0.0 <= score["agreement"] <= 1.0


# --------------------------------------------------------------------------- #
# API
# --------------------------------------------------------------------------- #
def test_council_api_requires_authentication():
    with TestClient(app) as client:
        assert client.get("/api/v1/council/status").status_code == 401


def test_council_status_endpoint_answers_with_or_without_an_artefact():
    """The suite has no council installed; the endpoint must still describe itself."""
    with TestClient(app) as client:
        token = _login(client)
        response = client.get("/api/v1/council/status", headers=_headers(token))
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["engine"] == council.ENGINE
        assert isinstance(body["available"], bool)
        if not body["available"]:
            assert body["reason"]
        assert any(row["id"] == "xgboost" for row in body["roster"])


def test_scoring_without_a_council_reports_the_reason():
    with TestClient(app) as client:
        token = _login(client)
        response = client.post(
            "/api/v1/council/score",
            headers=_headers(token),
            files={"file": ("sample.exe", b"MZ" + b"\x00" * 256, "application/octet-stream")},
        )
        assert response.status_code == 200, response.text
        body = response.json()
        if not body["available"]:
            assert body["reason"]
