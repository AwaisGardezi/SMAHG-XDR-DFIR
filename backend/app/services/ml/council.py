"""CONSILIUM — a council of heterogeneous models that knows when it cannot agree.

One gradient-boosted model is a single opinion wearing the costume of a fact.
It reports a probability, the platform cuts at 0.5, and the number that matters
— *how often is this kind of statement wrong* — is never printed. This module
builds a **council** instead, and it is deliberately built around three things a
single model cannot give you.

1. **Diversity, not redundancy.**
   Five boosted trees trained on the same matrix are one model with five
   names. The roster therefore spans three algorithm families — gradient
   boosting (LightGBM, XGBoost, scikit-learn's histogram booster), bagging
   (ExtraTrees) and a linear model. Each learner is weighted by its skill
   *times* how much it disagrees with the others: a model that is right and
   redundant earns less than a model that is right and different. The pairwise
   disagreement matrix is reported, so the claim is auditable rather than
   asserted.

2. **A measured lift, or an honest refusal to claim one.**
   The stacked ensemble is compared against the best single learner on
   out-of-fold predictions, and the difference is bootstrapped. If the 95%
   interval for the lift contains zero, the manifest says *no measurable lift*
   and the UI prints that sentence. An ensemble that does not beat its best
   member is not an improvement; it is latency.

3. **Error control instead of a threshold.**
   Out-of-fold nonconformity scores give split-conformal quantiles, so every
   prediction carries a prediction *set* at a stated error rate. A set with one
   label is an actionable answer. A set with two, or none, is an abstention —
   and abstaining is the correct behaviour on a file the council was never
   trained to recognise.

Everything here is fold-based: no learner ever sees the row it is scored on, so
the reported metrics are out-of-fold estimates rather than training accuracy.
"""
from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence

import numpy as np

ENGINE = "smahg.consilium/v1"
MANIFEST_VERSION = 1

#: Decision labels, in the order the binary task uses them.
LABELS: tuple[str, str] = ("BENIGN", "MALICIOUS")


class CouncilUnavailable(RuntimeError):
    """No usable council artefact, with a reason fit for an API response."""


# --------------------------------------------------------------------------- #
# roster
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class LearnerSpec:
    """One algorithm in the roster, and what it contributes that the others do not."""

    id: str
    label: str
    family: str
    note: str
    requires: str = ""

    @property
    def available(self) -> bool:
        if not self.requires:
            return True
        try:
            __import__(self.requires)
        except Exception:  # noqa: BLE001 — an optional runtime is allowed to be absent
            return False
        return True


ROSTER: tuple[LearnerSpec, ...] = (
    LearnerSpec(
        id="lightgbm",
        label="LightGBM",
        family="boosting",
        note="leaf-wise boosting; the same runtime the shipped Sentinel booster uses",
        requires="lightgbm",
    ),
    LearnerSpec(
        id="xgboost",
        label="XGBoost",
        family="boosting",
        note="depth-wise boosting with regularised splits — a different bias from LightGBM",
        requires="xgboost",
    ),
    LearnerSpec(
        id="hist_gb",
        label="Histogram GB",
        family="boosting",
        note="scikit-learn's histogram booster; no third-party runtime, so the council degrades gracefully",
    ),
    LearnerSpec(
        id="extra_trees",
        label="ExtraTrees",
        family="bagging",
        note="randomised splits over the full feature space; decorrelated from every booster here",
    ),
    LearnerSpec(
        id="logistic",
        label="Logistic",
        family="linear",
        note="a linear floor: if the council cannot beat this, the trees are memorising",
    ),
)

ROSTER_BY_ID: dict[str, LearnerSpec] = {spec.id: spec for spec in ROSTER}

DEFAULT_LEARNERS: tuple[str, ...] = tuple(spec.id for spec in ROSTER)


def roster() -> list[dict]:
    """The roster with live availability, so a missing runtime is visible."""
    rows = []
    for spec in ROSTER:
        rows.append(
            {
                "id": spec.id,
                "label": spec.label,
                "family": spec.family,
                "note": spec.note,
                "requires": spec.requires,
                "available": spec.available,
                "reason": "" if spec.available else f"{spec.requires} is not installed",
            }
        )
    return rows


# --------------------------------------------------------------------------- #
# learners
# --------------------------------------------------------------------------- #
def _factory(learner_id: str, *, seed: int, positives: float, features: int) -> Any:
    """Build an unfitted estimator. Hyper-parameters are deliberately modest.

    A council is not the place for a tuned champion: every member is fit on the
    same folds, so an over-tuned member would dominate the stack and the
    diversity claim would be fiction. Depth and tree counts are capped to keep
    five learners inside one CPU minute on a few thousand rows.
    """
    if learner_id == "lightgbm":
        import lightgbm as lgb  # noqa: PLC0415

        return lgb.LGBMClassifier(
            n_estimators=300,
            learning_rate=0.08,
            num_leaves=31,
            min_child_samples=10,
            subsample=0.9,
            subsample_freq=1,
            colsample_bytree=0.8,
            reg_lambda=1.0,
            random_state=seed,
            n_jobs=-1,
            verbose=-1,
        )
    if learner_id == "xgboost":
        from xgboost import XGBClassifier  # noqa: PLC0415

        return XGBClassifier(
            n_estimators=300,
            max_depth=6,
            learning_rate=0.1,
            subsample=0.9,
            colsample_bytree=0.8,
            reg_lambda=1.0,
            min_child_weight=1.0,
            tree_method="hist",
            eval_metric="logloss",
            random_state=seed,
            n_jobs=-1,
        )
    if learner_id == "hist_gb":
        from sklearn.ensemble import HistGradientBoostingClassifier  # noqa: PLC0415

        return HistGradientBoostingClassifier(
            max_iter=150,
            learning_rate=0.08,
            max_leaf_nodes=31,
            min_samples_leaf=10,
            l2_regularization=1.0,
            random_state=seed,
        )
    if learner_id == "extra_trees":
        from sklearn.ensemble import ExtraTreesClassifier  # noqa: PLC0415

        return ExtraTreesClassifier(
            n_estimators=200,
            max_features="sqrt",
            min_samples_leaf=2,
            class_weight="balanced",
            random_state=seed,
            n_jobs=-1,
        )
    if learner_id == "logistic":
        from sklearn.linear_model import LogisticRegression  # noqa: PLC0415
        from sklearn.pipeline import make_pipeline  # noqa: PLC0415
        from sklearn.preprocessing import StandardScaler  # noqa: PLC0415

        return make_pipeline(
            StandardScaler(with_mean=True),
            LogisticRegression(
                C=0.5,
                max_iter=2000,
                class_weight="balanced",
                random_state=seed,
            ),
        )
    raise KeyError(f"unknown learner: {learner_id}")


def _positive_probability(estimator: Any, X: np.ndarray) -> np.ndarray:
    """P(malicious) for any estimator, whatever its ``predict_proba`` shape."""
    proba = np.asarray(estimator.predict_proba(X), dtype=np.float64)
    if proba.ndim == 1:
        return proba
    if proba.shape[1] == 1:
        # A fold that happened to contain one class only. Nothing to learn from;
        # returning the constant is honest, and the metric will expose it.
        classes = list(getattr(estimator, "classes_", [0]))
        return proba[:, 0] if classes and int(classes[0]) == 1 else 1.0 - proba[:, 0]
    classes = list(getattr(estimator, "classes_", [0, 1]))
    column = classes.index(1) if 1 in classes else proba.shape[1] - 1
    return proba[:, column]


# --------------------------------------------------------------------------- #
# metrics
# --------------------------------------------------------------------------- #
def _roc_auc(y: np.ndarray, p: np.ndarray) -> float:
    from sklearn.metrics import roc_auc_score  # noqa: PLC0415

    if len(set(y.tolist())) < 2:
        return float("nan")
    return float(roc_auc_score(y, p))


def _brier(y: np.ndarray, p: np.ndarray) -> float:
    """Mean squared error of the probability. Lower is better calibrated."""
    return float(np.mean((p - y) ** 2))


def _ece(y: np.ndarray, p: np.ndarray, bins: int = 10) -> float:
    """Expected calibration error — the gap between confidence and accuracy."""
    edges = np.linspace(0.0, 1.0, bins + 1)
    total = 0.0
    for index in range(bins):
        low, high = edges[index], edges[index + 1]
        mask = (p >= low) & (p < high) if index < bins - 1 else (p >= low) & (p <= high)
        if not np.any(mask):
            continue
        gap = abs(float(np.mean(p[mask])) - float(np.mean(y[mask])))
        total += gap * float(np.sum(mask)) / float(len(y))
    return float(total)


def _metrics(y: np.ndarray, p: np.ndarray, threshold: float = 0.5) -> dict:
    decision = (p >= threshold).astype(np.int64)
    tp = int(np.sum((decision == 1) & (y == 1)))
    tn = int(np.sum((decision == 0) & (y == 0)))
    fp = int(np.sum((decision == 1) & (y == 0)))
    fn = int(np.sum((decision == 0) & (y == 1)))
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    accuracy = (tp + tn) / len(y) if len(y) else 0.0
    return {
        "accuracy": round(accuracy, 4),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "roc_auc": round(_roc_auc(y, p), 4),
        "brier": round(_brier(y, p), 4),
        "ece": round(_ece(y, p), 4),
        "support": {"tp": tp, "tn": tn, "fp": fp, "fn": fn, "n": int(len(y))},
    }


def _disagreement(a: np.ndarray, b: np.ndarray, threshold: float = 0.5) -> float:
    """Fraction of rows where two learners land on opposite sides of the cut."""
    if a.size == 0:
        return 0.0
    return float(np.mean((a >= threshold) != (b >= threshold)))


def shortcut_audit(X: np.ndarray, y: np.ndarray, *, top: int = 5) -> dict:
    """Does one feature already separate the corpus?

    A model reporting 0.99 AUC on a corpus where a single column scores 0.99 has
    learned that column and nothing else. That is the difference between a
    detector and a lookup table, and it is invisible in aggregate metrics — so it
    is measured here and printed next to them.

    AUC is computed from ranks, which is exact for ties and avoids one sort per
    feature.
    """
    from scipy.stats import rankdata  # noqa: PLC0415

    positives = int(np.sum(y == 1))
    negatives = int(np.sum(y == 0))
    if positives == 0 or negatives == 0:
        return {"max_auc": None, "features": [], "warn": ""}

    ranks = rankdata(X, axis=0)
    rank_sum = ranks[y == 1].sum(axis=0)
    auc = (rank_sum - positives * (positives + 1) / 2.0) / (positives * negatives)
    # A feature can be equally separating in the other direction; skill is
    # |auc - 0.5|, so fold the scale.
    skill = np.abs(auc - 0.5) + 0.5
    order = np.argsort(-skill)[:top]
    rows = [
        {"index": int(index), "auc": round(float(skill[index]), 4)}
        for index in order
    ]
    best = float(skill[order[0]]) if rows else 0.5
    warn = ""
    if best >= 0.995:
        warn = (
            f"a single feature scores {best:.3f} AUC on its own — the corpus is separable "
            "without learning anything. Treat the metrics below as a measure of that feature, "
            "not of the council."
        )
    elif best >= 0.98:
        warn = (
            f"the strongest single feature scores {best:.3f} AUC. Some of the council's skill "
            "is that feature; check that it is a real behavioural signal and not an artefact "
            "of how the corpus was built."
        )
    return {"max_auc": round(best, 4), "features": rows, "warn": warn}


# --------------------------------------------------------------------------- #
# conformal
# --------------------------------------------------------------------------- #
def _conformal_quantiles(y: np.ndarray, p: np.ndarray, alphas: Sequence[float]) -> dict:
    """Split-conformal quantiles from out-of-fold scores, plus what they cost.

    ``q`` is the finite-sample quantile of ``1 - p(true label)``. A label
    survives at level ``alpha`` when its nonconformity is ``<= q``, which gives
    the distribution-free guarantee ``P(true label in set) >= 1 - alpha``.

    A guarantee is only half the story: the other half is how often the council
    is then *allowed* to answer. ``diagnostics`` reports the commit rate and the
    realised coverage per alpha, because a 95% guarantee that abstains on 80% of
    files is a different product from one that abstains on 10%.
    """
    scores = 1.0 - np.where(y == 1, p, 1.0 - p)
    ordered = np.sort(scores)
    n = ordered.size
    table: dict[str, float] = {}
    diagnostics: dict[str, dict] = {}
    for alpha in alphas:
        if n == 0:
            table[f"{alpha:.2f}"] = 1.0
            continue
        rank = int(np.ceil((n + 1) * (1.0 - alpha)))
        index = min(max(rank, 1), n) - 1
        q = float(ordered[index])
        table[f"{alpha:.2f}"] = round(q, 6)

        sets = [_prediction_set(float(value), q) for value in p]
        commit = sum(1 for members in sets if len(members) == 1)
        empty = sum(1 for members in sets if not members)
        both = sum(1 for members in sets if len(members) == 2)
        covered = sum(
            1 for members, truth in zip(sets, y) if LABELS[int(truth)] in members
        )
        diagnostics[f"{alpha:.2f}"] = {
            "q": round(q, 6),
            "commit_rate": round(commit / n, 4),
            "abstain_rate": round((empty + both) / n, 4),
            "ambiguous_rate": round(both / n, 4),
            "empty_rate": round(empty / n, 4),
            "empirical_coverage": round(covered / n, 4),
            "guarantee": round(1.0 - alpha, 4),
        }
    return {"scores": [round(float(s), 6) for s in ordered], "quantiles": table, "diagnostics": diagnostics}


def _prediction_set(probability: float, q: float) -> list[str]:
    """Labels that survive the conformal test at this ``q``.

    ``probability`` is P(MALICIOUS), so the nonconformity score of BENIGN is
    ``p`` and of MALICIOUS is ``1 - p``. Ordering is BENIGN-first to match
    :mod:`.conformal` — the set is part of a signed payload and must hash
    deterministically.
    """
    probability = float(min(1.0, max(0.0, probability)))
    keep: list[str] = []
    if probability <= q:
        keep.append("BENIGN")
    if (1.0 - probability) <= q:
        keep.append("MALICIOUS")
    return keep


# --------------------------------------------------------------------------- #
# training
# --------------------------------------------------------------------------- #
def _bootstrap_lift(
    y: np.ndarray,
    ensemble: np.ndarray,
    best: np.ndarray,
    *,
    rounds: int = 400,
    seed: int = 7,
) -> dict:
    """Is the ensemble actually better, or is the difference noise?

    A point estimate of "+0.004 AUC" is indistinguishable from zero on a few
    thousand rows. The interval decides whether the platform is allowed to claim
    a lift at all.
    """
    from sklearn.metrics import roc_auc_score  # noqa: PLC0415

    if len(set(y.tolist())) < 2:
        return {"low": 0.0, "high": 0.0, "mean": 0.0, "claim": "not measurable — single-class corpus"}
    rng = np.random.default_rng(seed)
    deltas = []
    n = len(y)
    for _ in range(rounds):
        idx = rng.integers(0, n, n)
        sample_y = y[idx]
        if len(set(sample_y.tolist())) < 2:
            continue
        deltas.append(
            float(roc_auc_score(sample_y, ensemble[idx]))
            - float(roc_auc_score(sample_y, best[idx]))
        )
    if not deltas:
        return {"low": 0.0, "high": 0.0, "mean": 0.0, "claim": "not measurable"}
    low, high = np.percentile(deltas, [2.5, 97.5])
    mean = float(np.mean(deltas))
    if low > 0:
        claim = f"ensemble lift is positive: {mean:+.4f} ROC AUC (95% CI {low:+.4f} to {high:+.4f})"
    elif high < 0:
        claim = f"ensemble is worse than its best member: {mean:+.4f} ROC AUC (95% CI {low:+.4f} to {high:+.4f})"
    else:
        claim = (
            "no measurable lift — the 95% interval for the difference includes zero "
            f"({low:+.4f} to {high:+.4f}); the ensemble is not claimed to be more accurate "
            "than its best member, only more stable and better calibrated"
        )
    return {
        "low": round(float(low), 5),
        "high": round(float(high), 5),
        "mean": round(mean, 5),
        "rounds": len(deltas),
        "claim": claim,
    }


def fit(
    X: np.ndarray,
    y: np.ndarray,
    *,
    folds: int = 5,
    seed: int = 1337,
    learners: Sequence[str] | None = None,
    alphas: Sequence[float] = (0.01, 0.05, 0.10),
    threshold: float = 0.5,
    on_progress: Callable[[str], None] | None = None,
) -> dict:
    """Fit the council with out-of-fold evaluation and return a full report.

    Nothing is written to disk here — the caller decides whether to install the
    artefact, so a training run can be inspected before it is trusted.
    """
    from sklearn.model_selection import StratifiedKFold  # noqa: PLC0415

    X = np.asarray(X, dtype=np.float64)
    y = np.asarray(y, dtype=np.int64)
    if X.ndim != 2:
        raise ValueError("X must be a 2-D feature matrix")
    if X.shape[0] != y.shape[0]:
        raise ValueError("X and y must have the same number of rows")
    if X.shape[0] < 40:
        raise ValueError("a council needs at least 40 rows to cross-validate honestly")
    if len(set(y.tolist())) < 2:
        raise ValueError("the corpus contains a single class; nothing to learn")

    chosen = list(learners or DEFAULT_LEARNERS)
    unknown = [item for item in chosen if item not in ROSTER_BY_ID]
    if unknown:
        raise KeyError(f"unknown learner(s): {', '.join(unknown)}")
    chosen = [item for item in chosen if ROSTER_BY_ID[item].available]
    if not chosen:
        raise CouncilUnavailable("no learner runtime is installed")

    positives = float(np.mean(y))
    n_splits = max(2, min(folds, int(min(np.sum(y == 0), np.sum(y == 1)))))
    splitter = StratifiedKFold(n_splits=n_splits, shuffle=True, random_state=seed)

    oof = {learner: np.zeros(len(y), dtype=np.float64) for learner in chosen}
    timings = {learner: 0.0 for learner in chosen}

    for fold, (train_index, test_index) in enumerate(splitter.split(X, y), start=1):
        for learner in chosen:
            if on_progress:
                on_progress(f"fold {fold}/{n_splits} · {learner}")
            started = time.perf_counter()
            estimator = _factory(learner, seed=seed + fold, positives=positives, features=X.shape[1])
            estimator.fit(X[train_index], y[train_index])
            oof[learner][test_index] = _positive_probability(estimator, X[test_index])
            timings[learner] += time.perf_counter() - started

    per_learner = []
    for learner in chosen:
        spec = ROSTER_BY_ID[learner]
        per_learner.append(
            {
                "id": learner,
                "label": spec.label,
                "family": spec.family,
                "note": spec.note,
                "metrics": _metrics(y, oof[learner], threshold),
                "fit_seconds": round(timings[learner], 2),
            }
        )

    # ── diversity: who actually disagrees with whom ────────────────────────
    matrix = []
    for row_learner in chosen:
        row = []
        for col_learner in chosen:
            row.append(
                0.0
                if row_learner == col_learner
                else round(_disagreement(oof[row_learner], oof[col_learner], threshold), 4)
            )
        matrix.append(row)
    mean_disagreement = {
        learner: round(
            float(np.mean([_disagreement(oof[learner], oof[other], threshold) for other in chosen if other != learner]))
            if len(chosen) > 1
            else 0.0,
            4,
        )
        for learner in chosen
    }

    # ── weights: skill × decorrelation ─────────────────────────────────────
    raw: dict[str, float] = {}
    for row in per_learner:
        learner = row["id"]
        auc = row["metrics"]["roc_auc"]
        skill = 0.0 if not np.isfinite(auc) else max(0.0, auc - 0.5) * 2.0
        # A learner that never disagrees adds no information beyond the others.
        diversity = 0.5 + mean_disagreement[learner]
        raw[learner] = max(1e-6, skill * diversity)
    total = sum(raw.values())
    weights = {learner: raw[learner] / total for learner in chosen}

    weighted = np.zeros(len(y), dtype=np.float64)
    for learner in chosen:
        weighted += weights[learner] * oof[learner]

    # ── stacking: learn the arbitration instead of hand-tuning it ──────────
    # The meta-learner is cross-fitted. Fitting it on every row and then
    # scoring those same rows would report an in-sample number as if it were a
    # generalisation estimate — the most common way a stacking report lies.
    stack_features = np.column_stack([oof[learner] for learner in chosen])
    from sklearn.linear_model import LogisticRegression  # noqa: PLC0415
    from sklearn.isotonic import IsotonicRegression  # noqa: PLC0415

    meta_oof = np.zeros(len(y), dtype=np.float64)
    for train_index, test_index in splitter.split(X, y):
        fold_meta = LogisticRegression(C=1.0, max_iter=2000, random_state=seed)
        fold_meta.fit(stack_features[train_index], y[train_index])
        meta_oof[test_index] = fold_meta.predict_proba(stack_features[test_index])[:, 1]

    meta = LogisticRegression(C=1.0, max_iter=2000, random_state=seed)
    meta.fit(stack_features, y)
    coefficients = [round(float(c), 4) for c in np.ravel(meta.coef_)]
    stack_weights = {
        learner: round(abs(coef), 4) for learner, coef in zip(chosen, coefficients)
    }

    # ── calibration: a probability an analyst can act on ───────────────────
    # Boosted ensembles are overconfident in the tails, which makes the
    # conformal quantile uselessly large: every set becomes two labels and the
    # council abstains on everything. Isotonic regression, cross-fitted so no
    # row is calibrated by a curve that saw it, fixes the scale without moving
    # the ranking.
    #
    # Which combiner gets calibrated is decided, not assumed. A fitted
    # meta-learner is the textbook choice, but on a few hundred rows its extra
    # parameters can cost more than they buy; the parameter-free weighted
    # average is then the better council. The rule below adopts the stack only
    # when its advantage survives a bootstrap, and reports the comparison
    # either way so the choice is auditable.
    combiner_test = _bootstrap_lift(y, meta_oof, weighted, seed=seed + 1)
    combiner = "stack" if combiner_test["low"] > 0 else "weighted"
    chosen_oof = meta_oof if combiner == "stack" else weighted

    calibrated = np.zeros(len(y), dtype=np.float64)
    for train_index, test_index in splitter.split(X, y):
        iso = IsotonicRegression(out_of_bounds="clip", y_min=0.0, y_max=1.0)
        iso.fit(chosen_oof[train_index], y[train_index])
        calibrated[test_index] = iso.predict(chosen_oof[test_index])
    calibrator = IsotonicRegression(out_of_bounds="clip", y_min=0.0, y_max=1.0)
    calibrator.fit(chosen_oof, y)

    best = max(per_learner, key=lambda row: row["metrics"]["roc_auc"])
    best_oof = oof[best["id"]]
    lift = _bootstrap_lift(y, calibrated, best_oof, seed=seed)
    ensemble_metrics = _metrics(y, calibrated, threshold)
    uncalibrated_metrics = _metrics(y, chosen_oof, threshold)

    conformal_block = _conformal_quantiles(y, calibrated, alphas)
    shortcuts = shortcut_audit(X, y)

    report = {
        "engine": ENGINE,
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "corpus": {
            "rows": int(X.shape[0]),
            "features": int(X.shape[1]),
            "positives": int(np.sum(y == 1)),
            "negatives": int(np.sum(y == 0)),
            "balance": round(positives, 4),
            "folds": n_splits,
            "seed": seed,
            "shortcut": shortcuts,
        },
        "learners": per_learner,
        "diversity": {
            "matrix": matrix,
            "order": chosen,
            "mean_disagreement": mean_disagreement,
            "note": (
                "Pairwise disagreement on out-of-fold decisions. Two learners at 0.00 "
                "are the same opinion twice; the weighting discounts them."
            ),
        },
        "weights": {learner: round(weights[learner], 4) for learner in chosen},
        "combiner": {
            "chosen": combiner,
            "rule": (
                "the fitted stack is adopted only when its out-of-fold advantage over the "
                "parameter-free weighted average survives a bootstrap interval that excludes zero"
            ),
            "comparison": combiner_test,
            "weighted_auc": _metrics(y, weighted, threshold)["roc_auc"],
            "stack_auc": _metrics(y, meta_oof, threshold)["roc_auc"],
        },
        "stack": {
            "coefficients": coefficients,
            "weights": stack_weights,
            "intercept": round(float(np.ravel(meta.intercept_)[0]), 4),
            "note": (
                "A logistic meta-learner fitted on out-of-fold votes. It learns when to "
                "trust which member instead of averaging them blindly."
            ),
        },
        "weighted": _metrics(y, weighted, threshold),
        "ensemble": ensemble_metrics,
        "uncalibrated": uncalibrated_metrics,
        "calibration": {
            "method": "isotonic (cross-fitted)",
            "before": {
                "brier": uncalibrated_metrics["brier"],
                "ece": uncalibrated_metrics["ece"],
            },
            "after": {
                "brier": ensemble_metrics["brier"],
                "ece": ensemble_metrics["ece"],
            },
            "note": (
                "A probability is only useful if it means what it says. Isotonic regression "
                "was fitted per fold so no row is calibrated by a curve that saw it; the "
                "deployed curve is fitted on all out-of-fold scores."
            ),
        },
        "best_member": {
            "id": best["id"],
            "label": best["label"],
            "metrics": best["metrics"],
        },
        "lift": lift,
        "conformal": {
            "alphas": list(alphas),
            "quantiles": conformal_block["quantiles"],
            "diagnostics": conformal_block["diagnostics"],
            "scores": conformal_block["scores"][-500:],
            "note": (
                "Split-conformal quantiles from out-of-fold scores. A label survives when "
                "1 - p(label) <= q, giving P(true label in set) >= 1 - alpha. The commit "
                "rate is how often that set is a single label — the guarantee is only "
                "useful if the council is still allowed to answer."
            ),
        },
        "threshold": threshold,
        "labels": list(LABELS),
    }
    report["digest"] = _digest(report)

    # ── refit on everything, so the saved council is the one that ships ────
    # The out-of-fold pass exists to *measure*; it is not the artefact. A model
    # trained on 80% of the corpus and shipped as if it were trained on all of
    # it would quietly under-perform its own report.
    final: dict[str, Any] = {}
    for learner in chosen:
        if on_progress:
            on_progress(f"refit on all rows · {learner}")
        estimator = _factory(learner, seed=seed, positives=positives, features=X.shape[1])
        estimator.fit(X, y)
        final[learner] = estimator

    return {
        "report": report,
        "models": final,
        "meta": meta,
        "calibrator": calibrator,
        "combiner": combiner,
        "_oof": oof,
        "_stack_features": stack_features,
    }


def _digest(report: dict) -> str:
    """Stable digest of the report, excluding fields that legitimately move."""
    body = {key: value for key, value in report.items() if key not in {"created_at", "digest"}}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


# --------------------------------------------------------------------------- #
# runtime
# --------------------------------------------------------------------------- #
@dataclass
class Council:
    """A fitted council: per-learner estimators plus the arbitration layer."""

    learners: dict[str, Any]
    meta: Any
    manifest: dict = field(default_factory=dict)
    path: str = ""
    calibrator: Any = None
    combiner: str = "weighted"

    @property
    def order(self) -> list[str]:
        return list(self.learners)

    def votes(self, X: np.ndarray) -> dict[str, np.ndarray]:
        return {
            learner: _positive_probability(estimator, X)
            for learner, estimator in self.learners.items()
        }

    def raw_proba(self, X: np.ndarray) -> np.ndarray:
        """The combined score before calibration — kept for the audit trail."""
        votes = self.votes(X)
        if self.combiner == "weighted":
            weights = self.manifest.get("weights") or {}
            total = sum(float(weights.get(learner, 0.0)) for learner in self.order) or 1.0
            combined = np.zeros(len(X), dtype=np.float64)
            for learner in self.order:
                combined += float(weights.get(learner, 0.0)) * votes[learner]
            return combined / total
        stack = np.column_stack([votes[learner] for learner in self.order])
        return np.asarray(self.meta.predict_proba(stack)[:, 1], dtype=np.float64)

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        """Calibrated P(malicious). The conformal quantiles belong to this scale."""
        raw = self.raw_proba(X)
        if self.calibrator is None:
            return raw
        return np.clip(np.asarray(self.calibrator.predict(raw), dtype=np.float64), 0.0, 1.0)

    def score_one(self, vector: np.ndarray, *, alpha: float = 0.05) -> dict:
        """Score one feature vector and return everything an analyst needs.

        Two decisions are reported on purpose. ``point_label`` is the 0.5 cut
        every other tool makes; ``decision`` is the conformal one. When they
        differ, the row says so — that gap is where a threshold-only pipeline
        would have been confidently wrong.
        """
        row = np.asarray(vector, dtype=np.float64).reshape(1, -1)
        votes = {learner: float(values[0]) for learner, values in self.votes(row).items()}
        probability = float(self.predict_proba(row)[0])
        quantiles = (self.manifest.get("conformal") or {}).get("quantiles") or {}
        key = f"{alpha:.2f}"
        q = float(quantiles.get(key, quantiles.get("0.05", 1.0)))
        prediction = _prediction_set(probability, q)
        threshold = float(self.manifest.get("threshold") or 0.5)

        point_label = "MALICIOUS" if probability >= threshold else "BENIGN"
        agreeing = sum(
            1 for value in votes.values() if (value >= threshold) == (probability >= threshold)
        )
        weights = self.manifest.get("weights") or {}

        if len(prediction) == 1:
            decision = prediction[0]
            label = decision
            rationale = (
                f"the conformal set at alpha={alpha} is a singleton, so the council commits"
            )
        elif len(prediction) == 2:
            decision = "ABSTAIN"
            label = "UNCERTAIN"
            rationale = (
                f"both labels survive at alpha={alpha} — the council cannot separate this "
                "file at the stated error rate"
            )
        else:
            decision = "ABSTAIN"
            label = "UNCERTAIN"
            rationale = (
                f"no label survives at alpha={alpha} — the score sits in the region where "
                "this council's errors concentrate"
            )

        return {
            "probability": round(probability, 6),
            "label": label,
            "point_label": point_label,
            "decision": decision,
            "overrode_point_estimate": bool(decision != "ABSTAIN" and decision != point_label),
            "threshold": threshold,
            "rationale": rationale,
            "votes": [
                {
                    "id": learner,
                    "label": (ROSTER_BY_ID[learner].label if learner in ROSTER_BY_ID else learner),
                    "family": (ROSTER_BY_ID[learner].family if learner in ROSTER_BY_ID else "unknown"),
                    "probability": round(value, 6),
                    "weight": round(float(weights.get(learner, 0.0)), 4),
                    "agrees": (value >= threshold) == (probability >= threshold),
                }
                for learner, value in sorted(votes.items(), key=lambda item: -item[1])
            ],
            "agreement": round(agreeing / max(1, len(votes)), 4),
            "conformal": {
                "alpha": alpha,
                "q": round(q, 6),
                "set": prediction,
                "coverage_target": round(1.0 - alpha, 4),
            },
        }


# --------------------------------------------------------------------------- #
# persistence
# --------------------------------------------------------------------------- #
def _artefact_dir() -> Path:
    from ...config import settings  # noqa: PLC0415 — avoids a config import cycle

    return Path(settings.ml_model_dir) / "council"


def save(payload: dict, *, directory: Path | None = None) -> dict:
    """Persist the council and sign its manifest.

    The signature is over the canonical manifest, and the manifest records the
    digest of the model bundle, so a swapped ``council.joblib`` cannot inherit a
    trusted manifest.
    """
    import joblib  # noqa: PLC0415

    from . import attestation  # noqa: PLC0415

    target = Path(directory) if directory else _artefact_dir()
    target.mkdir(parents=True, exist_ok=True)

    models = payload["models"]
    meta = payload["meta"]
    bundle = {
        "models": models,
        "meta": meta,
        "calibrator": payload.get("calibrator"),
        "combiner": payload.get("combiner", "weighted"),
        "engine": ENGINE,
    }
    model_path = target / "council.joblib"
    joblib.dump(bundle, model_path)
    model_sha = hashlib.sha256(model_path.read_bytes()).hexdigest()

    manifest = dict(payload["manifest"])
    manifest["engine"] = ENGINE
    manifest["manifest_version"] = MANIFEST_VERSION
    manifest["model_sha256"] = model_sha
    manifest["model_file"] = model_path.name
    manifest["digest"] = _digest(manifest)

    envelope = attestation.sign_document(manifest)
    (target / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    (target / "manifest.sig").write_text(json.dumps(envelope, indent=2), encoding="utf-8")
    return {"directory": str(target), "model_sha256": model_sha, "manifest": manifest}


def load(*, directory: Path | None = None, require_signature: bool = False) -> Council:
    """Load the installed council, refusing a tampered or missing artefact."""
    import joblib  # noqa: PLC0415

    from . import attestation  # noqa: PLC0415

    target = Path(directory) if directory else _artefact_dir()
    manifest_path = target / "manifest.json"
    model_path = target / "council.joblib"
    if not manifest_path.exists() or not model_path.exists():
        raise CouncilUnavailable(
            "no council artefact installed — run scripts/train_council.py to build one"
        )
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        raise CouncilUnavailable(f"council manifest is unreadable: {exc}") from exc

    signature_path = target / "manifest.sig"
    verified = False
    if signature_path.exists():
        try:
            envelope = json.loads(signature_path.read_text(encoding="utf-8"))
            verified = bool(attestation.verify_document(manifest, envelope))
        except Exception:  # noqa: BLE001
            verified = False
    if require_signature and not verified:
        raise CouncilUnavailable("council manifest signature is missing or invalid")

    actual = hashlib.sha256(model_path.read_bytes()).hexdigest()
    if manifest.get("model_sha256") and manifest["model_sha256"] != actual:
        raise CouncilUnavailable(
            "council.joblib does not match its manifest digest — the artefact was replaced"
        )

    try:
        bundle = joblib.load(model_path)
    except Exception as exc:  # noqa: BLE001
        raise CouncilUnavailable(f"council artefact is unreadable: {exc}") from exc

    manifest["signature_valid"] = verified
    return Council(
        learners=dict(bundle.get("models") or {}),
        meta=bundle.get("meta"),
        calibrator=bundle.get("calibrator"),
        combiner=str(bundle.get("combiner") or "weighted"),
        manifest=manifest,
        path=str(target),
    )


def status() -> dict:
    """What the API and UI need before a single file is scored."""
    try:
        council = load()
    except CouncilUnavailable as exc:
        return {
            "engine": ENGINE,
            "available": False,
            "reason": str(exc),
            "roster": roster(),
        }
    manifest = council.manifest
    return {
        "engine": ENGINE,
        "available": True,
        "reason": "",
        "path": council.path,
        "signature_valid": bool(manifest.get("signature_valid")),
        "corpus": manifest.get("corpus") or {},
        "learners": manifest.get("learners") or [],
        "diversity": manifest.get("diversity") or {},
        "weights": manifest.get("weights") or {},
        "stack": manifest.get("stack") or {},
        "combiner": manifest.get("combiner") or {},
        "ensemble": manifest.get("ensemble") or {},
        "uncalibrated": manifest.get("uncalibrated") or {},
        "calibration": manifest.get("calibration") or {},
        "weighted": manifest.get("weighted") or {},
        "best_member": manifest.get("best_member") or {},
        "lift": manifest.get("lift") or {},
        "conformal": {
            key: value
            for key, value in (manifest.get("conformal") or {}).items()
            if key != "scores"
        },
        "provenance": manifest.get("provenance") or {},
        "roster": roster(),
        "digest": manifest.get("digest"),
    }
