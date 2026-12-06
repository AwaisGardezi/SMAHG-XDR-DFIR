#!/usr/bin/env python3
"""Train a local Sentinel model from the EMBER raw-feature JSONL corpus.

This is the "easy to train" path: CPU only, no GPU, no deep-learning stack.
It streams the published archive, keeps a balanced random reservoir of raw
feature rows, vectorises only those rows, trains LightGBM with a held-out
validation set, measures the model on a test split it never saw, fits an
isotonic calibration curve, and signs the resulting manifest.

What the numbers mean
---------------------
The sample is **balanced** between benign and malicious rows, so the reported
precision and the model's probabilities describe a 50/50 sample, not the malware
prevalence of a real network. The manifest says so. Use the model as one signal
among the deterministic detectors, never as a base rate.

The published EMBER *test* split has no labels, so it cannot be used for an
independent benchmark here. Metrics come from a random hold-out of the same
training corpus; that is a legitimate generalisation estimate for that corpus,
not a claim about the official benchmark.

Usage::

    .venv\\Scripts\\python.exe scripts/train_sentinel.py --dataset "%TEMP%\\ember\\ember_dataset_2018_2.tar.bz2" --install
    .venv\\Scripts\\python.exe scripts/train_sentinel.py --dataset D:\\ember\\ember2018 --max-samples 40000

The optional training dependencies are scikit-learn and LightGBM; inference
needs only NumPy, LightGBM and LIEF.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import sys
import tarfile
import tempfile
import time
from concurrent.futures import ProcessPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Iterator

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import numpy as np  # noqa: E402

from backend.app.services.ml import conformal as conformal_mod  # noqa: E402
from backend.app.services.ml.ember_features import FEATURE_DIM, FEATURE_VERSION, vectorize_raw  # noqa: E402

DATASET_SHA256 = "b6052eb8d350a49a8d5a5396fbe7d16cf42848b86ff969b77464434cf2997812"


def log(message: str) -> None:
    print(message, flush=True)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(4 * 1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _rows_from_tar(archive: Path) -> Iterator[bytes]:
    with tarfile.open(archive, "r|bz2") as tar:
        for member in tar:
            if not member.isfile() or not member.name.endswith(".jsonl"):
                continue
            if "train_features" not in Path(member.name).name:
                continue
            source = tar.extractfile(member)
            if source is None:
                continue
            log(f"scanning {member.name} ({member.size / 1024 ** 2:.0f} MiB uncompressed)")
            for line in source:
                yield line


def _rows_from_dir(directory: Path) -> Iterator[bytes]:
    for path in sorted(directory.glob("*train_features*.jsonl")):
        log(f"scanning {path.name} ({path.stat().st_size / 1024 ** 2:.0f} MiB)")
        with path.open("rb") as handle:
            yield from handle


def _label_of(line: bytes) -> int | None:
    """Read the label without parsing a 7 KB JSON document.

    Every EMBER row starts with ``sha256``, ``md5``, ``appeared`` and ``label``,
    so a bounded prefix check is exact here and avoids ~800 000 ``json.loads``
    calls just to decide whether a row belongs in the reservoir.
    """
    head = line[:400]
    if b'"label": 1' in head:
        return 1
    if b'"label": 0' in head:
        return 0
    return None


def reservoir_sample(
    rows: Iterable[bytes],
    *,
    per_class: int,
    seed: int,
) -> tuple[list[bytes], list[int], dict[str, int]]:
    """Uniform reservoir sample per class, plus exact corpus counts."""
    rng = random.Random(seed)
    reservoirs: dict[int, list[bytes]] = {0: [], 1: []}
    seen = {0: 0, 1: 0}
    for line in rows:
        label = _label_of(line)
        if label is None:
            continue
        seen[label] += 1
        bucket = reservoirs[label]
        if len(bucket) < per_class:
            bucket.append(line)
        else:
            index = rng.randrange(seen[label])
            if index < per_class:
                bucket[index] = line
    sampled = reservoirs[0] + reservoirs[1]
    labels = [0] * len(reservoirs[0]) + [1] * len(reservoirs[1])
    combined = list(zip(sampled, labels))
    rng.shuffle(combined)
    sampled = [row for row, _ in combined]
    labels = [label for _, label in combined]
    counts = {
        "benign_rows": seen[0],
        "malicious_rows": seen[1],
        "sampled_benign": len(reservoirs[0]),
        "sampled_malicious": len(reservoirs[1]),
    }
    return sampled, labels, counts


def _vectorise_line(line: bytes) -> np.ndarray:
    return vectorize_raw(json.loads(line))


def vectorise(lines: list[bytes], workers: int) -> np.ndarray:
    if workers <= 1 or len(lines) < 500:
        out = np.empty((len(lines), FEATURE_DIM), dtype=np.float32)
        for index, line in enumerate(lines):
            out[index] = _vectorise_line(line)
            if (index + 1) % 2000 == 0:
                log(f"  vectorised {index + 1}/{len(lines)}")
        return out

    workers = min(workers, os.cpu_count() or 1)
    log(f"vectorising {len(lines)} rows with {workers} worker processes")
    out = np.empty((len(lines), FEATURE_DIM), dtype=np.float32)
    with ProcessPoolExecutor(max_workers=workers) as pool:
        for index, vector in enumerate(pool.map(_vectorise_line, lines, chunksize=64)):
            out[index] = vector
            if (index + 1) % 2000 == 0:
                log(f"  vectorised {index + 1}/{len(lines)}")
    return out


def split_indices(labels: np.ndarray, *, seed: int) -> dict[str, np.ndarray]:
    """70% fit / 10% early-stop / 10% calibration / 10% test, stratified."""
    from sklearn.model_selection import train_test_split  # noqa: PLC0415

    indices = np.arange(len(labels))
    fit_idx, rest = train_test_split(
        indices, test_size=0.30, random_state=seed, stratify=labels
    )
    valid_idx, rest = train_test_split(
        rest, test_size=2 / 3, random_state=seed, stratify=labels[rest]
    )
    calib_idx, test_idx = train_test_split(
        rest, test_size=0.5, random_state=seed, stratify=labels[rest]
    )
    return {"fit": fit_idx, "valid": valid_idx, "calibration": calib_idx, "test": test_idx}


def _metrics(y_true: np.ndarray, probabilities: np.ndarray, threshold: float) -> dict:
    from sklearn.metrics import (
        average_precision_score,
        brier_score_loss,
        confusion_matrix,
        log_loss,
        precision_recall_fscore_support,
        roc_auc_score,
        roc_curve,
    )

    predictions = (probabilities >= threshold).astype(int)
    precision, recall, f1, _ = precision_recall_fscore_support(
        y_true, predictions, average="binary", zero_division=0
    )
    tn, fp, fn, tp = confusion_matrix(y_true, predictions, labels=[0, 1]).ravel()
    fpr, tpr, _ = roc_curve(y_true, probabilities)
    return {
        "roc_auc": round(float(roc_auc_score(y_true, probabilities)), 6),
        "average_precision": round(float(average_precision_score(y_true, probabilities)), 6),
        "accuracy": round(float((predictions == y_true).mean()), 6),
        "precision": round(float(precision), 6),
        "recall": round(float(recall), 6),
        "f1": round(float(f1), 6),
        "brier": round(float(brier_score_loss(y_true, probabilities)), 6),
        "log_loss": round(
            float(log_loss(y_true, np.clip(probabilities, 1e-9, 1 - 1e-9))), 6
        ),
        "threshold": round(float(threshold), 6),
        "confusion": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "roc_curve": {
            "fpr": [round(float(x), 5) for x in fpr[::max(1, len(fpr) // 50)]],
            "tpr": [round(float(x), 5) for x in tpr[::max(1, len(tpr) // 50)]],
        },
    }


def _best_threshold(y_true: np.ndarray, probabilities: np.ndarray) -> float:
    from sklearn.metrics import roc_curve

    fpr, tpr, thresholds = roc_curve(y_true, probabilities)
    j = tpr - fpr
    return float(thresholds[int(np.argmax(j))])


def train(
    dataset: Path,
    *,
    max_samples: int,
    seed: int,
    workers: int,
    install: bool,
    version: str,
    num_rounds: int,
    num_leaves: int,
    learning_rate: float,
) -> Path:
    import lightgbm as lgb  # noqa: PLC0415

    started = time.time()
    per_class = max(2, max_samples // 2)
    if dataset.is_dir():
        rows = _rows_from_dir(dataset)
        source = str(dataset)
        source_sha = ""
    else:
        rows = _rows_from_tar(dataset)
        source = str(dataset)
        log("hashing the archive (1.6 GB, one pass) ...")
        source_sha = sha256_file(dataset)
        if dataset.name == "ember_dataset_2018_2.tar.bz2" and source_sha != DATASET_SHA256:
            raise SystemExit(
                "archive digest does not match Elastic's published EMBER 2018 value; "
                "refusing to train on an unidentified corpus"
            )

    log(f"sampling up to {per_class} rows per class ...")
    lines, labels_list, counts = reservoir_sample(rows, per_class=per_class, seed=seed)
    labels = np.asarray(labels_list, dtype=np.int8)
    log(
        "corpus: {benign_rows:,} benign / {malicious_rows:,} malicious rows; "
        "sampled {sampled_benign:,} / {sampled_malicious:,}".format(**counts)
    )
    if len(labels) < 2000:
        raise SystemExit("fewer than 2 000 usable rows — is this the EMBER JSONL corpus?")

    vectors = vectorise(lines, workers)
    if not np.isfinite(vectors).all():
        raise SystemExit("feature matrix contains non-finite values")
    del lines

    parts = split_indices(labels, seed=seed)
    log(
        "split: "
        + " ".join(f"{name}={len(index):,}" for name, index in parts.items())
    )

    train_set = lgb.Dataset(
        vectors[parts["fit"]], label=labels[parts["fit"]], free_raw_data=True
    )
    valid_set = lgb.Dataset(
        vectors[parts["valid"]], label=labels[parts["valid"]], reference=train_set
    )
    params = {
        "objective": "binary",
        "metric": ["auc", "binary_logloss"],
        "learning_rate": learning_rate,
        "num_leaves": num_leaves,
        "min_data_in_leaf": 20,
        "feature_fraction": 0.85,
        "bagging_fraction": 0.85,
        "bagging_freq": 1,
        "lambda_l2": 1.0,
        "num_threads": 0,
        "verbosity": -1,
        "seed": seed,
        "deterministic": True,
        "force_col_wise": True,
    }
    log(f"training LightGBM ({num_rounds} rounds max, {num_leaves} leaves) ...")
    booster = lgb.train(
        params,
        train_set,
        num_boost_round=num_rounds,
        valid_sets=[valid_set],
        callbacks=[lgb.early_stopping(50, verbose=False), lgb.log_evaluation(100)],
    )
    log(f"trained {booster.num_trees()} trees in {time.time() - started:.0f}s")

    calibration_raw = booster.predict(vectors[parts["calibration"]])
    test_raw = booster.predict(vectors[parts["test"]])
    y_calib = labels[parts["calibration"]]
    y_test = labels[parts["test"]]

    from sklearn.isotonic import IsotonicRegression  # noqa: PLC0415

    isotonic = IsotonicRegression(out_of_bounds="clip", y_min=0.0, y_max=1.0)
    isotonic.fit(calibration_raw, y_calib)
    grid = np.linspace(0.0, 1.0, 201)
    curve = isotonic.predict(grid)

    calibrated_calib = np.interp(calibration_raw, grid, curve)
    calibrated_test = np.interp(test_raw, grid, curve)
    decision = 0.5
    raw_metrics = _metrics(y_test, test_raw, decision)
    calibrated_metrics = _metrics(y_test, calibrated_test, decision)
    best = _best_threshold(y_calib, calibration_raw)

    # Split conformal: quantiles come from the calibration slice, coverage is
    # measured on the test slice the model never saw. Doing both on one split
    # would be the numbers checking themselves.
    conformal_table = conformal_mod.calibration_table(
        calibrated_calib,
        y_calib,
        held_out_probabilities=calibrated_test,
        held_out_labels=y_test,
    )
    for key, level in conformal_table["levels"].items():
        measured = level.get("measured_coverage")
        log(
            f"conformal alpha={key}: q={level['q']:.4f} "
            f"coverage={measured:.4f} (target {1 - level['alpha']:.2f}, "
            f"n={level.get('measured_rows', 0)})"
        )

    log(
        "held-out test: ROC AUC {roc_auc:.4f} · precision {precision:.4f} · "
        "recall {recall:.4f} · F1 {f1:.4f}".format(**calibrated_metrics)
    )

    model_dir = Path(tempfile.gettempdir()) / "sentinel-candidate"
    model_dir.mkdir(parents=True, exist_ok=True)
    model_path = model_dir / "sentinel.txt"
    best_iteration = booster.best_iteration or booster.current_iteration()
    booster.save_model(str(model_path), num_iteration=best_iteration)
    model_sha = sha256_file(model_path)

    manifest = {
        "schema": "smahg.sentinel.model-manifest/v1",
        "name": "sentinel-ember",
        "version": version,
        "algorithm": "LightGBM",
        "feature_version": FEATURE_VERSION,
        "feature_count": FEATURE_DIM,
        "model_sha256": model_sha,
        "source": source,
        "source_sha256": source_sha,
        "source_member": "ember2018/train_features_*.jsonl",
        "license": "MIT (EMBER dataset)",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "notes": [
            "Trained locally from EMBER 2018 raw features; CPU only.",
            "The sample is class-balanced. Metrics describe a 50/50 sample, not "
            "real-world malware prevalence; probabilities are not prevalence-calibrated.",
            "The manifest signature attests this installation produced these bytes, "
            "not that Elastic reviewed the model.",
        ],
        "thresholds": {
            "uncertain_low": 0.35,
            "decision": decision,
            "malicious": 0.9,
        },
        "calibration": {
            "method": "isotonic",
            "x": [round(float(x), 6) for x in grid],
            "y": [round(float(y), 6) for y in curve],
            "samples": int(len(y_calib)),
        },
        "training": {
            "upstream": False,
            "corpus": "EMBER 2018 train_features_*.jsonl",
            "sample": counts,
            "split": {name: int(len(index)) for name, index in parts.items()},
            "features": int(FEATURE_DIM),
            "trees": int(booster.num_trees()),
            "best_iteration": int(booster.best_iteration or 0),
            "params": {key: params[key] for key in (
                "learning_rate", "num_leaves", "min_data_in_leaf",
                "feature_fraction", "bagging_fraction", "lambda_l2",
            )},
            "seed": seed,
            "duration_seconds": round(time.time() - started, 1),
            "lightgbm_version": lgb.__version__,
        },
        "conformal": conformal_table,
        "metrics": {
            **calibrated_metrics,
            "evaluation": "local hold-out",
            "held_out": True,
            "calibrated": True,
            "raw": raw_metrics,
            "recommended_threshold": round(best, 6),
            "note": (
                "Measured on a random 10% hold-out of the sampled EMBER training "
                "corpus after isotonic calibration. The published EMBER test split "
                "is unlabeled and is not used."
            ),
        },
    }

    (model_dir / "manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    log(f"candidate model: {model_path} ({model_path.stat().st_size / 1024 ** 2:.1f} MiB)")
    log(f"manifest: {model_dir / 'manifest.json'}")

    if install:
        import fetch_ember  # noqa: PLC0415

        log("signing and installing the candidate as the active model ...")
        fetch_ember.install(model_path, manifest)
        fetch_ember.register(model_path, manifest)
        log("installed. Restart the backend or POST /api/v1/ml/reload.")
    return model_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--dataset",
        type=Path,
        default=Path(tempfile.gettempdir()) / "ember" / "ember_dataset_2018_2.tar.bz2",
        help="EMBER archive or a directory of train_features*.jsonl",
    )
    parser.add_argument(
        "--max-samples",
        type=int,
        default=20000,
        help="total rows to sample (balanced); 20k trains in minutes on a laptop",
    )
    parser.add_argument("--seed", type=int, default=1337)
    parser.add_argument(
        "--workers",
        type=int,
        default=max(1, min(8, (os.cpu_count() or 2) - 1)),
        help="vectorisation processes",
    )
    parser.add_argument("--install", action="store_true", help="sign and activate the model")
    parser.add_argument("--version", default="")
    parser.add_argument("--rounds", type=int, default=600)
    parser.add_argument("--leaves", type=int, default=127)
    parser.add_argument("--learning-rate", type=float, default=0.08)
    args = parser.parse_args(argv)

    if not args.dataset.exists():
        raise SystemExit(
            f"dataset not found: {args.dataset}\n"
            "run scripts/fetch_ember.py first (it downloads and verifies the archive)"
        )
    version = args.version or "local-" + datetime.now(timezone.utc).strftime("%Y%m%d-%H%M")
    train(
        args.dataset,
        max_samples=args.max_samples,
        seed=args.seed,
        workers=args.workers,
        install=args.install,
        version=version,
        num_rounds=args.rounds,
        num_leaves=args.leaves,
        learning_rate=args.learning_rate,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
