"""FALSIFIER must produce a receipt someone can re-run, or say it cannot.

The counterfactual is only worth showing if it is literally true: every number
in the trace has to come from a real inference on a modified feature vector. So
these tests use a predictor they can compute by hand and check the arithmetic
against it, rather than trusting the module's own summary.
"""
from __future__ import annotations

import numpy as np
import pytest

from app.services.ml import falsifier


def _linear_predictor(weights: np.ndarray, bias: float):
    """A predictor whose behaviour is fully known: sigmoid(w·x + bias)."""

    def predict(matrix: np.ndarray) -> float:
        logit = float(np.asarray(matrix, dtype=np.float64).reshape(-1) @ weights) + bias
        return 1.0 / (1.0 + np.exp(-logit))

    return predict


def _describe(index: int) -> str:
    return f"feature {index}"


# --------------------------------------------------------------------------- #
# support_set
# --------------------------------------------------------------------------- #
def test_a_confident_verdict_flips_when_its_support_is_neutralised():
    weights = np.array([4.0, 4.0, 0.0, 0.0])
    predict = _linear_predictor(weights, bias=-0.5)
    vector = np.array([1.0, 1.0, 0.0, 0.0])

    base = predict(vector.reshape(1, -1))
    assert base > 0.9

    receipt = falsifier.support_set(
        vector=vector,
        contributions=np.append(weights * vector, 0.0),
        predict=predict,
        threshold=0.5,
        describe=_describe,
    )

    assert receipt["flipped"] is True
    assert receipt["support_size"] >= 1
    # Every reported probability must equal a real re-inference.
    working = vector.copy()
    for step in receipt["support"]:
        working[step["index"]] = 0.0
        assert step["probability_after"] == pytest.approx(
            round(float(predict(working.reshape(1, -1))), 6), abs=1e-6
        )
    assert receipt["support"][-1]["probability_after"] < 0.5
    assert receipt["margin"] == pytest.approx(base - 0.5, abs=1e-6)


def test_a_verdict_with_no_single_point_of_failure_is_reported_as_robust():
    """Ten equally weighted observations: removing a few cannot flip it."""
    weights = np.full(10, 3.0)
    predict = _linear_predictor(weights, bias=-12.0)
    vector = np.ones(10)

    receipt = falsifier.support_set(
        vector=vector,
        contributions=np.append(weights * vector, 0.0),
        predict=predict,
        threshold=0.5,
        describe=_describe,
        max_features=4,
    )
    assert receipt["flipped"] is False
    assert receipt["support_size"] == 0
    assert "robust" in receipt["verdict"]


def test_only_positive_contributions_are_candidates():
    """A feature arguing for benignity cannot be removed to weaken a verdict."""
    weights = np.array([-5.0, 5.0])
    predict = _linear_predictor(weights, bias=0.2)
    vector = np.array([1.0, 1.0])
    assert predict(vector.reshape(1, -1)) > 0.5
    receipt = falsifier.support_set(
        vector=vector,
        contributions=np.append(weights * vector, 0.0),
        predict=predict,
        threshold=0.5,
        describe=_describe,
    )
    assert [step["index"] for step in receipt["support"]] == [1]


def test_an_absent_feature_is_skipped_because_neutralising_it_changes_nothing():
    weights = np.array([5.0, 5.0])
    predict = _linear_predictor(weights, bias=-4.0)
    vector = np.array([0.0, 1.0])  # feature 0 already neutral
    assert predict(vector.reshape(1, -1)) > 0.5
    receipt = falsifier.support_set(
        vector=vector,
        contributions=np.append(weights * vector, 0.0),
        predict=predict,
        threshold=0.5,
        describe=_describe,
    )
    assert all(step["index"] != 0 for step in receipt["support"])
    assert [step["index"] for step in receipt["trace"]] == [1]


def test_a_negative_verdict_is_not_falsified_because_there_is_nothing_to_overturn():
    """Removal cannot add evidence: a benign verdict needs a different analysis."""
    weights = np.array([1.0, 1.0])
    predict = _linear_predictor(weights, bias=-6.0)
    vector = np.array([0.5, 0.5])
    assert predict(vector.reshape(1, -1)) < 0.5

    receipt = falsifier.support_set(
        vector=vector,
        contributions=np.append(weights * vector, 0.0),
        predict=predict,
        threshold=0.5,
        describe=_describe,
    )
    assert receipt["applicable"] is False
    assert receipt["support"] == []
    assert receipt["flipped"] is False
    assert "nothing to falsify" in receipt["verdict"]


def test_a_mismatched_contribution_vector_is_rejected():
    with pytest.raises(ValueError, match="do not describe"):
        falsifier.support_set(
            vector=np.ones(4),
            contributions=np.ones(9),
            predict=lambda m: 0.5,
            threshold=0.5,
            describe=_describe,
        )


def test_the_receipt_always_carries_its_scope():
    """A counterfactual quoted without its scope is a lie of omission."""
    receipt = falsifier.support_set(
        vector=np.array([1.0]),
        contributions=np.array([1.0, 0.0]),
        predict=lambda m: 0.9,
        threshold=0.5,
        describe=_describe,
    )
    assert receipt["caveat"] == falsifier.CAVEAT
    assert "model, not about the file" in receipt["caveat"]
    assert receipt["method"]


def test_an_empty_support_set_is_described_as_a_baseline_verdict():
    receipt = falsifier.support_set(
        vector=np.array([0.0, 0.0]),
        contributions=np.array([0.0, 0.0, 0.0]),
        predict=lambda m: 0.8,
        threshold=0.5,
        describe=_describe,
    )
    assert receipt["support_size"] == 0
    assert receipt["flipped"] is False
    assert "baseline" in receipt["verdict"]


# --------------------------------------------------------------------------- #
# falsify_bytes
# --------------------------------------------------------------------------- #
def test_falsify_bytes_reports_unavailability_instead_of_raising(monkeypatch):
    from app.services.ml import registry

    def boom(*args, **kwargs):
        raise registry.ModelUnavailable("no model installed")

    monkeypatch.setattr(registry, "load", boom)
    receipt = falsifier.falsify_bytes(b"MZ" + b"\x00" * 128)
    assert receipt["available"] is False
    assert "no model installed" in receipt["reason"]
    assert receipt["support"] == []


def test_falsify_bytes_rejects_an_empty_sample():
    receipt = falsifier.falsify_bytes(b"")
    assert receipt["available"] is False
    assert "empty" in receipt["reason"]


# --------------------------------------------------------------------------- #
# explain_council
# --------------------------------------------------------------------------- #
def test_explain_council_says_so_when_no_member_exposes_contributions():
    class SilentLearner:
        def predict_proba(self, matrix):
            return np.column_stack([np.full(len(matrix), 0.5), np.full(len(matrix), 0.5)])

    class SilentCouncil:
        learners = {"silent": SilentLearner()}
        manifest = {"threshold": 0.5}

        def predict_proba(self, matrix):
            return np.full(len(matrix), 0.5)

    receipt = falsifier.explain_council(SilentCouncil(), np.zeros(4))
    assert receipt["available"] is False
    assert "contributions" in receipt["reason"]
