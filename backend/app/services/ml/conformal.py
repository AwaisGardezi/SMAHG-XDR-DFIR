"""Split-conformal prediction sets — a guarantee, not a threshold.

A probability of 0.62 is not a decision. Cutting at 0.5 is a convention with no
error control, and the number an analyst actually needs is: *how often is this
kind of statement wrong?* Conformal prediction answers that without assuming the
model is calibrated or that scores are Gaussian.

The construction (split conformal, binary):

1. Take a labelled calibration set the model did **not** train on.
2. For every row, compute the nonconformity score of its *true* label:
   ``s = 1 - p(true label)``. A confident-and-correct row scores near 0.
3. ``q`` is the ``ceil((n+1)(1-alpha))/n`` empirical quantile of those scores.
4. At prediction time, keep every label whose score is ``<= q``:

   ``C(x) = { y : 1 - p(y|x) <= q }``

The guarantee is distribution-free and finite-sample:

    P( true label ∈ C(x) ) >= 1 - alpha

**What it is not.** The guarantee is *marginal*: it holds on average over files
drawn like the calibration set, not for every individual file. It is only valid
while the calibration and the incoming samples are exchangeable — a model
calibrated on 2018-era PE files is not guaranteed on 2026 packers. That is why
the platform records the calibration corpus in the manifest and why the coverage
number is re-measured by ``scripts/train_sentinel.py`` on a split it never fit.

Three outcomes matter operationally:

* ``{BENIGN}``   — a singleton the analyst can act on with a stated error rate.
* ``{MALICIOUS}``— a singleton to escalate.
* both, or neither — the model cannot separate this file at that confidence.
  "Neither" is not a bug: it marks the score region where errors concentrate,
  and it is exactly the case a triage policy must send to a human.
"""
from __future__ import annotations

from typing import Any, Iterable

import numpy as np

LABELS: tuple[str, str] = ("BENIGN", "MALICIOUS")
DEFAULT_ALPHAS: tuple[float, ...] = (0.01, 0.05, 0.10)


def nonconformity_scores(probabilities: Iterable[float], labels: Iterable[int]) -> np.ndarray:
    """``1 - p(true label)`` for each row; ``probability`` is P(malicious)."""
    probability = np.asarray(list(probabilities), dtype=np.float64)
    truth = np.asarray(list(labels), dtype=np.int64)
    if probability.shape != truth.shape:
        raise ValueError("probabilities and labels must have the same length")
    if probability.size == 0:
        raise ValueError("cannot calibrate on an empty set")
    return 1.0 - np.where(truth == 1, probability, 1.0 - probability)


def quantile(scores: Iterable[float], alpha: float) -> float:
    """Finite-sample conformal quantile for a target error rate ``alpha``."""
    values = np.sort(np.asarray(list(scores), dtype=np.float64))
    n = values.size
    if n == 0:
        raise ValueError("cannot compute a conformal quantile from no scores")
    if not 0.0 < alpha < 1.0:
        raise ValueError(f"alpha must be in (0, 1), got {alpha!r}")
    level = min(1.0, float(np.ceil((n + 1) * (1.0 - alpha))) / n)
    return float(min(1.0, max(0.0, np.quantile(values, level, method="higher"))))


def prediction_set(probability: float, q: float) -> list[str]:
    """Labels that survive the conformal test at this ``q``.

    Ordering is stable (BENIGN first) so the set can be displayed and hashed
    deterministically — it is part of the signed payload.
    """
    probability = float(min(1.0, max(0.0, probability)))
    members: list[str] = []
    if probability <= q:            # 1 - p(BENIGN) = p
        members.append("BENIGN")
    if (1.0 - probability) <= q:    # 1 - p(MALICIOUS) = 1 - p
        members.append("MALICIOUS")
    return members


def empirical_coverage(
    probabilities: Iterable[float], labels: Iterable[int], q: float
) -> float:
    """Fraction of rows whose true label landed in the prediction set."""
    probability = np.asarray(list(probabilities), dtype=np.float64)
    truth = np.asarray(list(labels), dtype=np.int64)
    if probability.size == 0:
        return float("nan")
    hits = 0
    for value, label in zip(probability, truth):
        members = prediction_set(value, q)
        if LABELS[label] in members:
            hits += 1
    return hits / probability.size


def calibration_table(
    probabilities: Iterable[float],
    labels: Iterable[int],
    *,
    alphas: Iterable[float] = DEFAULT_ALPHAS,
    held_out_probabilities: Iterable[float] | None = None,
    held_out_labels: Iterable[int] | None = None,
) -> dict[str, Any]:
    """Quantiles per alpha, plus measured coverage when a separate split exists.

    The quantile must come from the calibration rows. The *coverage* must be
    measured on different rows, or it is not evidence — it is the same numbers
    checking themselves.
    """
    probability = np.asarray(list(probabilities), dtype=np.float64)
    truth = np.asarray(list(labels), dtype=np.int64)
    scores = nonconformity_scores(probability, truth)

    levels: dict[str, dict[str, Any]] = {}
    for alpha in alphas:
        q = quantile(scores, alpha)
        entry: dict[str, Any] = {
            "alpha": float(alpha),
            "q": q,
            "calibration_rows": int(probability.size),
            "empirical_rate": float(np.mean(scores > q)),  # observed miss rate here
        }
        if held_out_probabilities is not None and held_out_labels is not None:
            held_out = np.asarray(list(held_out_probabilities), dtype=np.float64)
            held_truth = np.asarray(list(held_out_labels), dtype=np.int64)
            if held_out.size:
                entry["measured_coverage"] = empirical_coverage(held_out, held_truth, q)
                entry["measured_rows"] = int(held_out.size)
                entry["measured_coverage_ok"] = bool(
                    entry["measured_coverage"] >= 1.0 - alpha
                )
        levels[f"{alpha:.2f}"] = entry

    return {
        "method": "split-conformal",
        "score": "1 - p(true label)",
        "probability_space": "calibrated",
        "guarantee": "P(true label in set) >= 1 - alpha (marginal, exchangeable)",
        "levels": levels,
    }


def resolve(
    conformal: dict | None,
    probability: float,
    *,
    alpha: float,
) -> dict[str, Any]:
    """Apply a manifest's conformal table to one probability.

    Returns ``{"available": False, "reason": ...}`` when the model carries no
    calibration for this alpha. Never guesses a set from a missing quantile.
    """
    if not conformal or not isinstance(conformal, dict):
        return {
            "available": False,
            "reason": "the installed model carries no conformal calibration; "
            "retrain with scripts/train_sentinel.py to attach one",
        }
    levels = conformal.get("levels") or {}
    key = f"{alpha:.2f}"
    entry = levels.get(key) or levels.get(str(alpha))
    if not entry or entry.get("q") is None:
        return {
            "available": False,
            "reason": f"no conformal quantile for alpha={alpha} in the manifest "
            f"(available: {', '.join(sorted(levels)) or 'none'})",
        }
    q = float(entry["q"])
    members = prediction_set(probability, q)
    return {
        "available": True,
        "reason": "",
        "method": conformal.get("method", "split-conformal"),
        "alpha": float(alpha),
        "guarantee": round(1.0 - float(alpha), 4),
        "q": q,
        "prediction_set": members,
        "singleton": len(members) == 1,
        "calibration_rows": entry.get("calibration_rows"),
        "measured_coverage": entry.get("measured_coverage"),
        "probability_space": conformal.get("probability_space", "calibrated"),
        "note": (
            "Marginal guarantee over files drawn like the calibration corpus; "
            "not a per-file proof."
        ),
    }


def triage(prediction: dict[str, Any]) -> dict[str, Any]:
    """Turn a conformal set into a risk-controlled routing decision."""
    if not prediction.get("available"):
        return {
            "decision": "REVIEW",
            "action": "analyst review",
            "reason": "no conformal calibration — a probability alone is not a decision rule",
            "automated": False,
        }
    members = prediction["prediction_set"]
    coverage = prediction["guarantee"]
    if members == ["BENIGN"]:
        return {
            "decision": "CLEAR",
            "action": "auto-close as benign",
            "reason": (
                f"the only label surviving at {coverage:.0%} is BENIGN; the true label "
                f"is in this set in at least {coverage:.0%} of comparable files"
            ),
            "automated": True,
        }
    if members == ["MALICIOUS"]:
        return {
            "decision": "ESCALATE",
            "action": "escalate to malware analyst",
            "reason": (
                f"the only label surviving at {coverage:.0%} is MALICIOUS; "
                f"guaranteed with {coverage:.0%} marginal coverage"
            ),
            "automated": True,
        }
    if not members:
        return {
            "decision": "REVIEW",
            "action": "analyst review — no label survives",
            "reason": (
                "the score sits in the region where the model's errors concentrate, so "
                f"neither label holds at {coverage:.0%}; this is an abstention, not a verdict"
            ),
            "automated": False,
        }
    return {
        "decision": "REVIEW",
        "action": "analyst review — both labels survive",
        "reason": (
            f"the model cannot separate BENIGN from MALICIOUS at {coverage:.0%} on this "
            "file; routing to a human is the only honest action"
        ),
        "automated": False,
    }


__all__ = [
    "DEFAULT_ALPHAS",
    "LABELS",
    "calibration_table",
    "empirical_coverage",
    "nonconformity_scores",
    "prediction_set",
    "quantile",
    "resolve",
    "triage",
]
