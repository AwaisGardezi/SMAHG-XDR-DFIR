"""FALSIFIER — the evidence that would overturn this verdict.

Explainable ML in security usually stops at attribution: a bar chart of the
features that pushed a score up. That answers *what contributed*, which is not
the question a reviewer actually has. The question is:

    **What would have to be different for this verdict to be wrong?**

Attribution cannot answer it. A feature can contribute +0.31 and still not be
load-bearing, because three other features would carry the score without it.
Falsifier answers it by counterfactual: neutralise the strongest supporting
observations one at a time, re-run the model after each step, and report the
smallest set whose removal crosses the decision threshold. The output is a
*support set* — a falsification receipt attached to the verdict.

Why this matters operationally
------------------------------
* A verdict resting on 12 weak observations and a verdict resting on one
  decisive observation print the same probability. They are not the same
  finding, and an analyst's next action differs: the first needs more evidence,
  the second needs that one artefact confirmed.
* A verdict that cannot be falsified by neutralising any single observation is
  a verdict with no single point of failure — which is a *good* sign, and is
  reported as such rather than hidden.
* It is a testable claim. Anyone can re-run the model with those features zeroed
  and check the number, so the receipt is verifiable rather than rhetorical.

Honesty boundary
----------------
Neutralising a feature is a statement about the **model**, not about the file.
"Zeroing ``imports.CreateRemoteThread`` drops the score to 0.28" does not mean
an attacker can remove that import and keep the same behaviour — it means the
model's confidence is carried by that observation. The report says so in a
``caveat`` field that travels with the numbers, because a counterfactual quoted
without its scope is a lie of omission.
"""
from __future__ import annotations

from typing import Any, Callable, Sequence

import numpy as np

ENGINE = "smahg.falsifier/v1"

#: How many supporting observations are considered. Beyond this the receipt
#: stops being readable, and a verdict needing 30 features to flip is not
#: resting on any of them individually.
DEFAULT_MAX_FEATURES = 16

CAVEAT = (
    "A neutralised feature is a statement about the model, not about the file: it "
    "identifies which observations carry the score, not which behaviours an author "
    "could remove while keeping the same effect."
)


def _probability(predict: Callable[[np.ndarray], float], matrix: np.ndarray) -> float:
    """Call the predictor and take its scalar, whether it returns a float or an array.

    A caller-supplied predictor may return either; forcing every caller to wrap a
    one-element array is the kind of friction that produces a wrapper returning
    the wrong column.
    """
    return float(np.asarray(predict(matrix), dtype=np.float64).reshape(-1)[0])


def support_set(
    *,
    vector: Sequence[float],
    contributions: Sequence[float],
    predict: Callable[[np.ndarray], float],
    threshold: float,
    describe: Callable[[int], str],
    probability: float | None = None,
    max_features: int = DEFAULT_MAX_FEATURES,
    neutral: float = 0.0,
) -> dict:
    """Find the smallest prefix of supporting observations that flips the verdict.

    ``contributions`` is the per-feature additive attribution (SHAP-style) plus a
    trailing bias term, as LightGBM's ``pred_contrib`` returns. Only positive
    contributions are candidates: a feature that argued *for* benignity cannot
    be removed to weaken a malicious verdict.
    """
    values = np.asarray(vector, dtype=np.float64).reshape(-1)
    weights = np.asarray(contributions, dtype=np.float64).reshape(-1)
    if weights.size == values.size + 1:
        weights = weights[:-1]  # drop the bias term; it is not a feature
    if weights.size != values.size:
        raise ValueError(
            f"contributions ({weights.size}) do not describe the feature vector ({values.size})"
        )

    base = float(probability) if probability is not None else _probability(predict, values.reshape(1, -1))

    order = [int(i) for i in np.argsort(-weights) if weights[int(i)] > 0][:max_features]

    # Falsification only means something for a positive finding. Asking which
    # observations, if removed, would overturn a *benign* verdict is incoherent:
    # removal cannot add evidence, and reporting a "support set" there would be
    # a receipt for a claim nobody made.
    if base < threshold:
        return {
            "engine": ENGINE,
            "applicable": False,
            "probability": round(base, 6),
            "threshold": float(threshold),
            "margin": round(base - threshold, 6),
            "flipped": False,
            "support_size": 0,
            "support": [],
            "trace": [],
            "single": None,
            "candidates": len(order),
            "verdict": (
                f"nothing to falsify: the score ({base:.3f}) is already below the "
                f"{threshold:.2f} threshold. The useful question for a negative verdict is "
                "what evidence would raise it, which is a different analysis — this receipt "
                "answers only which observations carry a positive finding."
            ),
            "caveat": CAVEAT,
            "method": "",
        }

    trace: list[dict] = []
    working = values.copy()
    flipped = False
    support: list[dict] = []

    for rank, index in enumerate(order, start=1):
        if working[index] == neutral:
            # Already absent: neutralising it changes nothing, so it cannot be
            # part of a support set. Skipping it keeps the receipt honest.
            continue
        previous = float(working[index])
        working[index] = neutral
        current = _probability(predict, working.reshape(1, -1))
        row = {
            "rank": rank,
            "index": index,
            "feature": describe(index),
            "value": round(previous, 6),
            "contribution": round(float(weights[index]), 6),
            "probability_after": round(current, 6),
            "delta": round(current - base, 6),
            "crossed": False,
            "marginal": False,
        }
        trace.append(row)
        if current < threshold:
            # Only the prefix that actually flips the verdict is a support set.
            # Reporting every attempt as "support" would let a robust verdict
            # advertise a support set it does not have.
            row["crossed"] = True
            support = trace[:]
            flipped = True
            break

    # Steps that move the score by less than a percentage point are cumulatively
    # necessary but individually uninteresting; flagging them lets the reader
    # find the observation that actually crossed the line.
    for row in trace:
        row["marginal"] = abs(row["delta"]) < 0.01

    # A single decisive observation is worth naming separately: it is the
    # difference between "one thing to verify" and "a pattern to corroborate".
    single = None
    if order:
        probe = values.copy()
        probe[order[0]] = neutral
        single_probability = _probability(predict, probe.reshape(1, -1))
        single = {
            "index": order[0],
            "feature": describe(order[0]),
            "probability_after": round(single_probability, 6),
            "delta": round(single_probability - base, 6),
            "decisive": single_probability < threshold,
        }

    if flipped:
        marginal = sum(1 for row in support if row["marginal"])
        verdict = (
            f"the verdict is falsifiable: neutralising {len(support)} observation"
            f"{'' if len(support) == 1 else 's'} drops the score from "
            f"{base:.3f} to {support[-1]['probability_after']:.3f}, below the "
            f"{threshold:.2f} threshold"
        )
        if marginal:
            lead = "One" if marginal == 1 else str(marginal)
            verdict += (
                f". {lead} of them "
                f"{'moves' if marginal == 1 else 'move'} the score by less than a point "
                f"{'on its' if marginal == 1 else 'on their'} own — "
                "the verdict is spread across a pattern rather than resting on one artefact"
            )
    elif trace:
        verdict = (
            f"the verdict is robust to neutralisation of its {len(trace)} strongest supporting "
            f"observations: the score falls to {trace[-1]['probability_after']:.3f} but stays "
            f"above {threshold:.2f}. No single observation carries it"
        )
    else:
        verdict = (
            "the verdict has no supporting observations to neutralise — the score is carried "
            "by the model's baseline rather than by evidence in this file"
        )

    return {
        "engine": ENGINE,
        "applicable": True,
        "probability": round(base, 6),
        "threshold": float(threshold),
        "margin": round(base - threshold, 6),
        "flipped": flipped,
        "support_size": len(support),
        "support": support,
        "trace": trace,
        "single": single,
        "candidates": len(order),
        "verdict": verdict,
        "caveat": CAVEAT,
        "method": (
            "Greedy cumulative neutralisation in descending contribution order. After each "
            "step the model is re-run on the modified feature vector, so every number in the "
            "trace is a real inference, not an additive estimate."
        ),
    }


def _extract(data: bytes):
    from .ember_features import EMBERFeatureExtractor  # noqa: PLC0415

    return EMBERFeatureExtractor().extract(data)


def falsify_bytes(data: bytes, *, max_features: int = DEFAULT_MAX_FEATURES) -> dict:
    """Falsify the installed Sentinel booster's verdict on these bytes.

    Returns ``available: False`` with a reason rather than raising: a receipt is
    an enhancement to a verdict, and a missing model must not break an analysis.
    """
    from ...config import settings  # noqa: PLC0415
    from . import registry  # noqa: PLC0415
    from .sentinel import thresholds  # noqa: PLC0415

    if not data:
        return _unavailable("sample is empty")
    limit = max(1, int(settings.ml_max_sample_mb)) * 1024 * 1024
    if len(data) > limit:
        return _unavailable(f"sample exceeds the {settings.ml_max_sample_mb} MB ML limit")
    try:
        loaded = registry.load()
    except registry.ModelUnavailable as exc:
        return _unavailable(str(exc))

    extraction = _extract(data)
    if not extraction.parsed:
        return _unavailable(f"PE parse failed: {extraction.parse_error or 'not a PE file'}")
    vector = np.asarray(extraction.vector, dtype=np.float64)
    row = vector.reshape(1, -1)

    try:
        probability = float(np.asarray(loaded.booster.predict(row)).reshape(-1)[0])
        contributions = np.asarray(loaded.booster.predict(row, pred_contrib=True)).reshape(-1)
    except Exception as exc:  # noqa: BLE001
        return _unavailable(f"model inference failed: {exc}")

    bands = thresholds(loaded.manifest)
    threshold = float(bands["decision"])

    def predict(matrix: np.ndarray) -> float:
        return float(np.asarray(loaded.booster.predict(matrix)).reshape(-1)[0])

    receipt = support_set(
        vector=vector,
        contributions=contributions,
        predict=predict,
        threshold=threshold,
        describe=extraction.describe,
        probability=probability,
        max_features=max_features,
    )
    receipt.update(
        {
            "available": True,
            "reason": "",
            "model": {
                "name": loaded.name,
                "version": loaded.version,
                "signature_valid": bool(loaded.signature_valid),
                "feature_count": loaded.feature_count,
            },
        }
    )
    return receipt


def _unavailable(reason: str) -> dict:
    return {
        "engine": ENGINE,
        "available": False,
        "applicable": False,
        "reason": reason,
        "probability": None,
        "flipped": None,
        "support": [],
        "trace": [],
        "caveat": CAVEAT,
    }


def _learner_contributions(estimator: Any, row: np.ndarray) -> np.ndarray | None:
    """Per-feature additive contributions from whichever learner can give them.

    The sklearn wrappers hide the native API behind ``.predict``, which rejects
    ``pred_contrib``. Reaching for the underlying booster is the only way to get
    exact attributions rather than a permutation approximation — and an
    approximation would make the counterfactual numbers disagree with the model.
    """
    # LightGBM sklearn wrapper
    booster = getattr(estimator, "booster_", None)
    if booster is not None and hasattr(booster, "predict"):
        try:
            return np.asarray(booster.predict(row, pred_contrib=True)).reshape(-1)
        except Exception:  # noqa: BLE001
            pass
    # XGBoost sklearn wrapper
    get_booster = getattr(estimator, "get_booster", None)
    if callable(get_booster):
        try:
            import xgboost as xgb  # noqa: PLC0415

            native = get_booster()
            return np.asarray(
                native.predict(xgb.DMatrix(row), pred_contribs=True)
            ).reshape(-1)
        except Exception:  # noqa: BLE001
            pass
    return None


def explain_council(council: Any, vector: Sequence[float], *, max_features: int = DEFAULT_MAX_FEATURES) -> dict:
    """Falsify a CONSILIUM decision.

    The council has no single additive attribution, so the counterfactual is
    built against the ensemble probability directly. Only features the base
    learners agree are pushing toward malicious are candidates: ranking by an
    averaged gradient would let a feature that half the council ignores look
    decisive.
    """
    values = np.asarray(vector, dtype=np.float64).reshape(-1)
    row = values.reshape(1, -1)
    base = float(council.predict_proba(row)[0])
    threshold = float(council.manifest.get("threshold") or 0.5)

    directions: list[np.ndarray] = []
    for learner, estimator in council.learners.items():
        contrib = _learner_contributions(estimator, row)
        if contrib is None:
            continue
        if contrib.size == values.size + 1:
            contrib = contrib[:-1]
        if contrib.size == values.size:
            directions.append(contrib)
    if not directions:
        return _unavailable("no council member exposes per-feature contributions")

    stacked = np.vstack(directions)
    mean = stacked.mean(axis=0)
    positive_share = (stacked > 0).mean(axis=0)
    # A feature is a candidate only if a majority of the contributing members
    # agree it pushes toward malicious.
    mean = np.where(positive_share >= 0.5, mean, 0.0)

    def describe(index: int) -> str:
        from .ember_features import group_for, group_label  # noqa: PLC0415

        return f"{group_label(group_for(index))} · feature {index}"

    def predict(matrix: np.ndarray) -> float:
        return float(council.predict_proba(matrix)[0])

    return support_set(
        vector=values,
        contributions=np.append(mean, 0.0),
        predict=predict,
        threshold=threshold,
        describe=describe,
        probability=base,
        max_features=max_features,
    )
