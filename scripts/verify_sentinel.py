#!/usr/bin/env python3
"""Verify the Sentinel model and, optionally, measure it on labelled samples.

This is the tool an analyst runs before trusting a verdict — and the artefact
behind the numbers in ``docs/ML_VERIFICATION.md``. It answers four questions in
one pass:

1. **Are these bytes the model the manifest describes?**
   SHA-256 of ``sentinel.txt`` vs ``manifest.json``, and the Ed25519 signature
   over the canonical manifest checked against this installation's key.
2. **Does a verdict survive verification?**
   A file is scored, the payload is signed, then re-hashed and re-verified, and
   finally tampered with on purpose to prove the check actually fails.
3. **What does it cost?**
   Cold-load time, resident memory and per-file latency, measured rather than
   quoted.
4. **Is it any good?**
   Optional labelled benchmark on a balanced sample of EMBER raw-feature rows
   (``--benchmark``). Any second model can be scored on the *same rows*
   (``--compare``) so "smaller model" is a measured trade-off, not a claim.

Usage::

    # integrity, attestation and cost of the installed model
    .venv/Scripts/python.exe scripts/verify_sentinel.py

    # + a labelled benchmark against the installed model
    .venv/Scripts/python.exe scripts/verify_sentinel.py --benchmark

    # compare a candidate model on exactly the same rows
    .venv/Scripts/python.exe scripts/verify_sentinel.py --benchmark \
        --compare "$TEMP/sentinel-candidate/sentinel.txt" \
        --report docs/ML_VERIFICATION.md

The benchmark sample is drawn from the EMBER *training* shard, from which both
models learn. It is therefore **in-distribution and optimistic for both** — it
is a comparison, not an independent generalisation estimate. The published
EMBER test split ships without labels, so no local tool can honestly compute
that number; this script says so instead of inventing one.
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
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

import numpy as np  # noqa: E402

from backend.app.config import settings  # noqa: E402
from backend.app.services.ml import attestation, registry, sentinel  # noqa: E402
from backend.app.services.ml.ember_features import (  # noqa: E402
    EMBERFeatureExtractor,
    FEATURE_DIM,
    vectorize_raw,
)

def synthetic_pe(payload: bytes = b"MZ" + b"\x90" * 200, overlay: bytes = b"") -> bytes:
    """A tiny but genuinely parseable PE32, so the attestation probe is real.

    LIEF rejects a bare ``MZ`` header, and a probe that silently degrades to
    "model unavailable" would report an attestation failure that never happened.
    """
    import struct  # noqa: PLC0415

    dos = b"MZ" + b"\x00" * 58 + struct.pack("<I", 0x40)
    dos += b"\x00" * (0x40 - len(dos))
    file_header = struct.pack("<HHIIIHH", 0x14C, 1, 0x60000000, 0, 0, 0xE0, 0x0102)
    optional = b"".join([
        struct.pack("<HBB", 0x10B, 14, 0),
        struct.pack("<IIIIIIIII", 0x200, 0, 0, 0x1000, 0x1000, 0x2000, 0x400000, 0x1000, 0x200),
        struct.pack("<HHHHHH", 6, 0, 6, 0, 6, 0),
        struct.pack("<IIII", 0, 0x3000, 0x200, 0),
        struct.pack("<HH", 2, 0),
        struct.pack("<IIII", 0x100000, 0x1000, 0x100000, 0x1000),
        struct.pack("<II", 0, 16),
    ]) + b"\x00" * (16 * 8)
    raw_size = ((len(payload) + 0x1FF) // 0x200) * 0x200
    section = struct.pack(
        "<8sIIIIIIHHI", b".text\x00\x00\x00", len(payload), 0x1000, raw_size, 0x200,
        0, 0, 0, 0, 0x60000020,
    )
    blob = dos + b"PE\x00\x00" + file_header + optional + section
    blob += b"\x00" * (0x200 - len(blob))
    blob += payload + b"\x00" * (raw_size - len(payload))
    return blob + overlay


def log(message: str) -> None:
    print(message, flush=True)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


# --------------------------------------------------------------------------- #
# 1-3. integrity, attestation, cost
# --------------------------------------------------------------------------- #
def check_integrity() -> dict[str, Any]:
    paths = registry.paths()
    report: dict[str, Any] = {
        "model_dir": str(settings.ml_model_dir),
        "files": {key: str(value) for key, value in paths.items()},
        "checks": [],
    }
    checks = report["checks"]

    installed = all(path.exists() for path in paths.values())
    checks.append({
        "name": "installed",
        "ok": installed,
        "detail": "sentinel.txt + manifest.json + manifest.sig present"
        if installed else "artefact set is incomplete",
    })
    if not installed:
        report["ok"] = False
        return report

    status = registry.status()
    integrity = status.get("integrity") or {}
    checks.append({
        "name": "digest_matches_manifest",
        "ok": bool(integrity.get("digest_matches")),
        "detail": (
            f"model {integrity.get('model_sha256')}, "
            f"manifest {integrity.get('declared_sha256')}"
        ),
    })
    checks.append({
        "name": "manifest_signature",
        "ok": bool(integrity.get("signature_valid")),
        "detail": f"Ed25519 key {integrity.get('signature_key_id') or 'unknown'}",
    })
    checks.append({
        "name": "trusted",
        "ok": bool(integrity.get("trusted")),
        "detail": "signature and digest agree" if integrity.get("trusted")
        else status.get("reason", "not trusted"),
    })
    checks.append({
        "name": "runtime_available",
        "ok": bool(status.get("available")),
        "detail": status.get("reason") or "LightGBM present and model loadable",
    })
    report.update(
        ok=all(check["ok"] for check in checks),
        model=status.get("model") or {},
        metrics=status.get("metrics") or {},
        thresholds=status.get("thresholds") or {},
        integrity=integrity,
        warnings=status.get("warnings") or [],
    )
    return report


def check_attestation() -> dict[str, Any]:
    """Score a synthetic file, sign it, verify it, then tamper with it."""
    registry.load()
    sample_path = Path(tempfile.gettempdir()) / "sentinel-verify-sample.exe"
    sample_path.write_bytes(synthetic_pe())

    result = sentinel.analyze_path(sample_path, filename="verify-sample.bin")
    if not result.get("available"):
        return {"ok": False, "reason": result.get("reason", "model unavailable")}

    attested = sentinel.attest_result(result)
    payload = attested["payload"]
    verified = attestation.verify_document(payload, attested["envelope"])

    tampered = json.loads(json.dumps(payload))
    tampered["verdict"]["label"] = (
        "BENIGN" if payload["verdict"]["label"] != "BENIGN" else "MALICIOUS"
    )
    tampered_result = attestation.verify_document(tampered, attested["envelope"])

    checks = [
        {"name": "payload_sha256", "ok": verified["payload_sha256"] == attested["payload_sha256"],
         "detail": attested["payload_sha256"]},
        {"name": "signature_verifies", "ok": verified["valid"], "detail": f"key {verified['key_id']}"},
        {"name": "tamper_detected", "ok": not tampered_result["valid"],
         "detail": "flipping the verdict label invalidates the attestation"},
        {"name": "binds_sample", "ok": payload["sample"]["sha256"] == result["sample"]["sha256"],
         "detail": payload["sample"]["sha256"]},
        {"name": "binds_model", "ok": payload["model"]["sha256"] == result["model"]["sha256"],
         "detail": payload["model"]["sha256"]},
        {"name": "binds_features", "ok": payload["evidence"]["feature_sha256"] == result["feature_sha256"],
         "detail": payload["evidence"]["feature_sha256"]},
    ]
    return {
        "ok": all(check["ok"] for check in checks),
        "checks": checks,
        "public_key_sha256": attestation.sha256_hex(
            attestation.public_key_pem().encode("ascii")
        ),
    }


def _rss_mb() -> float:
    try:
        import psutil  # noqa: PLC0415

        return psutil.Process().memory_info().rss / 1024 / 1024
    except Exception:  # noqa: BLE001
        return 0.0


def _probe(samples: list[Path]) -> dict[str, Any]:
    """Body of the memory/latency probe; runs in its own process."""
    registry.clear_cache()
    try:
        # Import the runtime before taking the baseline so ``model_rss_mb`` is
        # the model's own cost, not the cost of importing LightGBM. A running
        # service has already paid that once.
        import lightgbm  # noqa: F401, PLC0415
    except Exception:  # noqa: BLE001
        pass
    before = _rss_mb()
    started = time.perf_counter()
    loaded = registry.load()
    load_seconds = time.perf_counter() - started
    after = _rss_mb()

    rows = []
    for path in samples[:6]:
        if not path.exists():
            continue
        data = path.read_bytes()
        started = time.perf_counter()
        result = sentinel.analyze_bytes(data, filename=path.name)
        elapsed = time.perf_counter() - started
        rows.append({
            "file": path.name,
            "bytes": len(data),
            "seconds": round(elapsed, 3),
            "label": (result.get("verdict") or {}).get("label", "unavailable"),
            "probability": (result.get("probabilities") or {}).get("calibrated"),
            "coverage": (result.get("coverage") or {}).get("mapped_ratio"),
            "reason": result.get("reason") if not result.get("available") else "",
        })

    return {
        "trees": int(loaded.booster.num_trees()),
        "features": int(loaded.booster.num_feature()),
        "model_mb": round(Path(loaded.path).stat().st_size / 1024 / 1024, 1),
        "load_seconds": round(load_seconds, 2),
        "rss_before_mb": round(before, 0),
        "rss_after_mb": round(after, 0),
        "model_rss_mb": round(max(0.0, after - before), 0),
        "samples": rows,
    }


def measure_cost(samples: list[Path]) -> dict[str, Any]:
    """Measure in a fresh interpreter.

    In-process measurement is a lie: an earlier integrity check already made
    LightGBM grow the heap, so the "model cost" would be whatever the allocator
    happened to have spare. A child process gives the number a service restart
    would actually pay.
    """
    import subprocess  # noqa: PLC0415

    handle, out_path = tempfile.mkstemp(suffix=".json", prefix="sentinel-cost-")
    os.close(handle)
    command = [sys.executable, str(Path(__file__).resolve()), "--probe", out_path]
    command += ["--samples", *[str(path) for path in samples]]
    try:
        completed = subprocess.run(
            command, capture_output=True, text=True, timeout=600, check=False
        )
        payload = json.loads(Path(out_path).read_text(encoding="utf-8") or "{}")
        if completed.returncode != 0:
            payload["error"] = (completed.stderr or completed.stdout or "")[-1500:]
        return payload
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        return {"error": f"cost probe failed: {exc}"}
    finally:
        try:
            os.unlink(out_path)
        except OSError:
            pass


# --------------------------------------------------------------------------- #
# 4. labelled benchmark
# --------------------------------------------------------------------------- #
def _rows_from_dataset(dataset: Path) -> Iterator[bytes]:
    if dataset.is_dir():
        for path in sorted(dataset.glob("*train_features*.jsonl")):
            with path.open("rb") as handle:
                yield from handle
        return
    with tarfile.open(dataset, "r|bz2") as tar:
        for member in tar:
            if not member.isfile() or not member.name.endswith(".jsonl"):
                continue
            if "train_features" not in Path(member.name).name:
                continue
            source = tar.extractfile(member)
            if source is None:
                continue
            log(f"  scanning {member.name}")
            yield from source
            # One shard is a large, well-mixed sample of the corpus. Reading the
            # whole 1.7 GB archive again just to draw a benchmark set would cost
            # many minutes for no statistical gain.
            return


def _label_of(line: bytes) -> int | None:
    head = line[:400]
    if b'"label": 1' in head:
        return 1
    if b'"label": 0' in head:
        return 0
    return None


def sample_labelled(dataset: Path, *, rows: int, seed: int) -> tuple[list[bytes], dict]:
    """Balanced reservoir sample, drawn from one training shard."""
    per_class = max(50, rows // 2)
    rng = random.Random(seed)
    reservoirs: dict[int, list[bytes]] = {0: [], 1: []}
    seen = {0: 0, 1: 0}
    # Stop after seeing a healthy multiple of the target so the reservoir is a
    # genuine random draw rather than "the first N rows of the file".
    stop_at = per_class * 6
    for line in _rows_from_dataset(dataset):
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
        if seen[0] >= stop_at and seen[1] >= stop_at:
            break
    labels = [0] * len(reservoirs[0]) + [1] * len(reservoirs[1])
    rows_out = reservoirs[0] + reservoirs[1]
    combined = list(zip(rows_out, labels))
    rng.shuffle(combined)
    rows_out = [row for row, _ in combined]
    labels = [label for _, label in combined]
    return rows_out, {
        "sampled": len(rows_out),
        "benign": labels.count(0),
        "malicious": labels.count(1),
        "seen_benign": seen[0],
        "seen_malicious": seen[1],
        "seed": seed,
        "source": str(dataset),
    }


def vectorise(lines: Iterable[bytes]) -> np.ndarray:
    lines = list(lines)
    out = np.empty((len(lines), FEATURE_DIM), dtype=np.float32)
    for index, line in enumerate(lines):
        out[index] = vectorize_raw(json.loads(line))
    return out


def _rankdata(values: np.ndarray) -> np.ndarray:
    order = np.argsort(values, kind="mergesort")
    ranks = np.empty(len(values), dtype=np.float64)
    ordered = values[order]
    index = 0
    while index < len(values):
        end = index
        while end + 1 < len(values) and ordered[end + 1] == ordered[index]:
            end += 1
        ranks[order[index:end + 1]] = 0.5 * (index + end) + 1.0
        index = end + 1
    return ranks


def roc_auc(labels: np.ndarray, scores: np.ndarray) -> float:
    positives = int(labels.sum())
    negatives = len(labels) - positives
    if not positives or not negatives:
        return float("nan")
    ranks = _rankdata(scores)
    return float(
        (ranks[labels == 1].sum() - positives * (positives + 1) / 2) / (positives * negatives)
    )


def average_precision(labels: np.ndarray, scores: np.ndarray) -> float:
    order = np.argsort(-scores, kind="mergesort")
    ordered_labels = labels[order]
    true_positive = np.cumsum(ordered_labels)
    false_positive = np.cumsum(1 - ordered_labels)
    precision = true_positive / np.maximum(true_positive + false_positive, 1)
    recall = true_positive / max(int(ordered_labels.sum()), 1)
    return float(np.sum(np.diff(np.concatenate([[0.0], recall])) * precision))


def expected_calibration_error(labels: np.ndarray, scores: np.ndarray, bins: int = 10) -> float:
    edges = np.linspace(0.0, 1.0, bins + 1)
    total = 0.0
    for low, high in zip(edges[:-1], edges[1:]):
        mask = (scores >= low) & (scores < high if high < 1.0 else scores <= high)
        if not mask.any():
            continue
        total += mask.sum() / len(scores) * abs(labels[mask].mean() - scores[mask].mean())
    return float(total)


def evaluate(
    name: str,
    model_path: Path,
    matrix: np.ndarray,
    labels: np.ndarray | None,
    *,
    threshold: float,
) -> dict[str, Any]:
    import lightgbm as lgb  # noqa: PLC0415

    started = time.perf_counter()
    booster = lgb.Booster(model_file=str(model_path))
    load_seconds = time.perf_counter() - started
    if booster.num_feature() != matrix.shape[1]:
        return {
            "name": name,
            "path": str(model_path),
            "ok": False,
            "reason": f"expects {booster.num_feature()} features, matrix has {matrix.shape[1]}",
        }

    started = time.perf_counter()
    scores = np.asarray(booster.predict(matrix), dtype=np.float64).reshape(-1)
    elapsed = time.perf_counter() - started

    report: dict[str, Any] = {
        "name": name,
        "path": str(model_path),
        "ok": True,
        "model_mb": round(model_path.stat().st_size / 1024 / 1024, 2),
        "trees": int(booster.num_trees()),
        "load_seconds": round(load_seconds, 2),
        "score_seconds": round(elapsed, 3),
        "per_file_ms": round(elapsed / max(1, len(scores)) * 1000, 2),
        "sha256": sha256_file(model_path),
    }
    if labels is None:
        return report

    predictions = (scores >= threshold).astype(int)
    true_positive = int(((predictions == 1) & (labels == 1)).sum())
    false_positive = int(((predictions == 1) & (labels == 0)).sum())
    true_negative = int(((predictions == 0) & (labels == 0)).sum())
    false_negative = int(((predictions == 0) & (labels == 1)).sum())
    precision = true_positive / max(1, true_positive + false_positive)
    recall = true_positive / max(1, true_positive + false_negative)
    f1 = 2 * precision * recall / max(1e-12, precision + recall)

    report.update(
        roc_auc=round(roc_auc(labels, scores), 6),
        average_precision=round(average_precision(labels, scores), 6),
        accuracy=round(float((predictions == labels).mean()), 6),
        precision=round(precision, 6),
        recall=round(recall, 6),
        f1=round(f1, 6),
        false_positive_rate=round(false_positive / max(1, false_positive + true_negative), 6),
        false_negative_rate=round(false_negative / max(1, false_negative + true_positive), 6),
        ece=round(expected_calibration_error(labels, scores), 6),
        confusion={"tn": true_negative, "fp": false_positive, "fn": false_negative, "tp": true_positive},
        threshold=threshold,
    )
    return report


def run_benchmark(args: argparse.Namespace) -> dict[str, Any]:
    dataset = Path(args.dataset)
    if not dataset.exists():
        return {"ok": False, "reason": f"dataset not found: {dataset}"}

    cache = Path(args.holdout_cache) if args.holdout_cache else None
    if cache and cache.exists():
        log(f"using cached benchmark rows: {cache}")
        raw = [line for line in cache.read_bytes().splitlines() if line.strip()]
        labels = np.asarray(
            [1 if _label_of(line) == 1 else 0 for line in raw], dtype=np.int8
        )
        sample_info = {"sampled": len(raw), "benign": int((labels == 0).sum()),
                       "malicious": int((labels == 1).sum()), "cached": str(cache)}
    else:
        log(f"sampling {args.benchmark_rows} labelled rows from {dataset.name}")
        raw, sample_info = sample_labelled(
            dataset, rows=args.benchmark_rows, seed=args.seed
        )
        labels = np.asarray([_label_of(line) for line in raw], dtype=np.int8)
        if cache:
            cache.parent.mkdir(parents=True, exist_ok=True)
            cache.write_bytes(b"\n".join(raw) + b"\n")
            log(f"cached benchmark rows: {cache}")

    log(f"vectorising {len(raw)} rows")
    matrix = vectorise(raw)
    if not np.isfinite(matrix).all():
        return {"ok": False, "reason": "benchmark matrix contains non-finite values"}

    manifest = registry.read_manifest()
    bands = sentinel.thresholds(manifest)
    installed_path = registry.paths()["model"]

    models = [
        evaluate("installed", installed_path, matrix, labels, threshold=bands["decision"]),
    ]
    for candidate in args.compare or []:
        path = Path(candidate)
        if not path.exists():
            models.append({"name": path.stem, "path": str(path), "ok": False,
                           "reason": "file not found"})
            continue
        models.append(
            evaluate(path.name, path, matrix, labels, threshold=bands["decision"])
        )

    log("conformal           : applying the installed quantiles to these rows")
    conformal_report = check_conformal(matrix, labels)

    return {
        "ok": all(model.get("ok") for model in models),
        "sample": sample_info,
        "features": int(matrix.shape[1]),
        "threshold": bands["decision"],
        "models": models,
        "conformal": conformal_report,
        "caveat": (
            "Rows are drawn from the EMBER 2018 *training* shard, which both models "
            "learn from. Treat every number here as an in-distribution comparison, "
            "not an independent generalisation estimate. The published EMBER test "
            "split is unlabelled."
        ),
    }


def check_conformal(
    matrix: np.ndarray | None = None,
    labels: np.ndarray | None = None,
) -> dict[str, Any]:
    """Re-derive the conformal guarantee from the *installed* artefact.

    Two different things are checked, and conflating them is how this kind of
    claim usually turns into a lie:

    * **Manifest coverage** — the quantiles in the signed manifest were built on
      a calibration split and measured on a test split the training never fit
      or calibrated on. Those numbers are evidence; they are copied here and
      compared against their target, and the configured level is enforced.
    * **Live application** — the installed model actually produces those sets.
      ``matrix``/``labels`` let the check score real rows through the same code
      path the API uses and report the triage mix (CLEAR / ESCALATE / REVIEW),
      which is the operational number an analyst cares about (how many files a
      human has to look at). Rows from the EMBER *training* shard are
      in-distribution for this model, so the coverage they produce is a
      diagnostic, never a generalisation estimate.
    """
    from backend.app.services.ml import conformal, registry, sentinel  # noqa: PLC0415

    manifest = registry.read_manifest()
    table = manifest.get("conformal") or {}
    alpha = float(settings_alpha())
    checks: list[dict[str, Any]] = []

    if not table.get("levels"):
        return {
            "ok": False,
            "alpha": alpha,
            "checks": [{
                "name": "calibration present",
                "ok": False,
                "detail": "the installed manifest carries no conformal table; "
                          "retrain with scripts/train_sentinel.py --install",
            }],
            "levels": {},
            "config_enforced": False,
        }

    checks.append({
        "name": "calibration present",
        "ok": True,
        "detail": f"{table.get('method')} · score {table.get('score')} · "
                  f"{len(table.get('levels') or {})} level(s)",
    })

    levels: dict[str, Any] = {}
    for key, entry in sorted((table.get("levels") or {}).items()):
        target = 1.0 - float(entry["alpha"])
        measured = entry.get("measured_coverage")
        rows = entry.get("measured_rows") or 0
        met = measured is not None and float(measured) >= target
        levels[key] = {
            "alpha": float(entry["alpha"]),
            "q": float(entry["q"]),
            "target": target,
            "measured_coverage": measured,
            "measured_rows": rows,
            "met": met,
            "enforced": abs(float(entry["alpha"]) - alpha) < 1e-9,
            "shortfall": None if measured is None else round(target - float(measured), 6),
        }

    enforced = levels.get(f"{alpha:.2f}")
    if enforced is None:
        checks.append({
            "name": "configured level",
            "ok": False,
            "detail": f"no quantile for the configured alpha={alpha:.2f} "
                      f"(available: {', '.join(sorted(levels)) or 'none'})",
        })
        enforced_ok = False
    else:
        enforced_ok = bool(enforced["met"])
        checks.append({
            "name": "configured level",
            "ok": enforced_ok,
            "detail": (
                f"alpha={alpha:.2f}: measured coverage "
                f"{enforced['measured_coverage']:.4f} on {enforced['measured_rows']:,} "
                f"held-out rows against a {enforced['target']:.2f} target"
                if enforced["measured_coverage"] is not None
                else f"alpha={alpha:.2f}: no measured coverage recorded"
            ),
        })

    # Applying a quantile is not the same as computing one. Score the installed
    # model and let the production code build the sets.
    live: dict[str, Any] = {}
    if matrix is not None and labels is not None and len(matrix):
        import lightgbm as lgb  # noqa: PLC0415

        booster = lgb.Booster(model_file=str(registry.paths()["model"]))
        raw = np.asarray(booster.predict(matrix), dtype=np.float64).reshape(-1)
        calibrated = np.asarray(
            [
                sentinel._calibrate(float(value), manifest.get("calibration") or {})[0]
                for value in raw
            ],
            dtype=np.float64,
        )

        for key, level in levels.items():
            coverage = conformal.empirical_coverage(calibrated, labels, level["q"])
            sized: dict[str, int] = {"0": 0, "1": 0, "2": 0}
            decisions = {"CLEAR": 0, "ESCALATE": 0, "REVIEW": 0}
            for probability, truth in zip(calibrated, labels):
                members = conformal.prediction_set(float(probability), level["q"])
                sized[str(len(members))] += 1
                if conformal.LABELS[int(truth)] not in members:
                    pass  # a miss is already counted by `coverage`
                decision = conformal.triage({
                    "available": True,
                    "prediction_set": members,
                    "guarantee": 1.0 - level["alpha"],
                })["decision"]
                decisions[decision] += 1
            total = max(1, len(calibrated))
            level["live"] = {
                "coverage": round(float(coverage), 6),
                "rows": int(len(calibrated)),
                "set_sizes": sized,
                "triage": decisions,
                "triage_rate": {k: round(v / total, 4) for k, v in decisions.items()},
            }
            level["live_met"] = bool(coverage >= level["target"])
        live = {
            "rows": int(len(calibrated)),
            "in_distribution": True,
            "caveat": (
                "Rows are EMBER 2018 training-shard files this model fits on, so this "
                "coverage is optimistic by construction. It proves the installed "
                "artefact applies its quantiles and the triage policy routes as "
                "documented; the held-out numbers above are the evidence for the "
                "guarantee."
            ),
        }

    return {
        "ok": enforced_ok,
        "alpha": alpha,
        "checks": checks,
        "levels": levels,
        "config_enforced": enforced_ok,
        "live": live,
        "guarantee": table.get("guarantee"),
        "probability_space": table.get("probability_space"),
    }


def settings_alpha() -> float:
    from backend.app.config import settings  # noqa: PLC0415

    return float(settings.ml_conformal_alpha)


# --------------------------------------------------------------------------- #
# rendering
# --------------------------------------------------------------------------- #
def _mark(ok: bool) -> str:
    return "PASS" if ok else "FAIL"


def render_markdown(payload: dict[str, Any]) -> str:
    integrity = payload["integrity"]
    attest = payload["attestation"]
    cost = payload["cost"]
    lines = [
        "# Sentinel ML verification",
        "",
        f"Generated {payload['generated_at']} by `scripts/verify_sentinel.py`.",
        "",
        "## 1. Model integrity",
        "",
        f"**Result: {_mark(integrity['ok'])}**",
        "",
        "| Check | Result | Detail |",
        "| --- | --- | --- |",
    ]
    for check in integrity["checks"]:
        lines.append(f"| {check['name']} | {_mark(check['ok'])} | {check['detail']} |")

    model = integrity.get("model") or {}
    if model:
        lines += [
            "",
            "| Property | Value |",
            "| --- | --- |",
            f"| Name | {model.get('name')} |",
            f"| Version | {model.get('version')} |",
            f"| Algorithm | {model.get('algorithm')} |",
            f"| Features | v{model.get('feature_version')} · {model.get('feature_count')} dimensions |",
            f"| Source | {model.get('source')} |",
            f"| License | {model.get('license')} |",
            f"| Model SHA-256 | `{model.get('sha256') or (integrity.get('integrity') or {}).get('model_sha256')}` |",
            f"| Signing key | `{(integrity.get('integrity') or {}).get('signature_key_id')}` |",
        ]

    metrics = integrity.get("metrics") or {}
    if metrics.get("held_out"):
        lines += [
            "",
            "**Locally measured (held-out split):** "
            f"ROC AUC {metrics.get('roc_auc')} · average precision {metrics.get('average_precision')} · "
            f"precision {metrics.get('precision')} · recall {metrics.get('recall')} · F1 {metrics.get('f1')}",
            "",
            f"_{metrics.get('note', '')}_",
        ]
    elif metrics:
        lines += ["", f"_{metrics.get('note', 'No locally measured metrics in the manifest.')}_"]

    lines += [
        "",
        "## 2. Verdict attestation",
        "",
        f"**Result: {_mark(attest.get('ok', False))}**",
        "",
        "| Check | Result | Detail |",
        "| --- | --- | --- |",
    ]
    for check in attest.get("checks", []):
        lines.append(f"| {check['name']} | {_mark(check['ok'])} | `{check['detail']}` |")

    lines += [
        "",
        "## 3. Runtime cost",
        "",
        "| Property | Value |",
        "| --- | --- |",
        f"| Trees | {cost.get('trees')} |",
        f"| Model file | {cost.get('model_mb')} MB |",
        f"| Cold load | {cost.get('load_seconds')} s |",
        f"| Resident memory after load | {cost.get('rss_after_mb')} MB (+{cost.get('model_rss_mb')} MB) |",
        "",
    ]
    if cost.get("samples"):
        lines += [
            "| File | Size | Latency | Verdict | Probability | PE coverage |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
        for row in cost["samples"]:
            probability = row["probability"]
            coverage = row["coverage"]
            lines.append(
                f"| {row['file']} | {row['bytes']:,} B | {row['seconds']} s | {row['label']} | "
                f"{'—' if probability is None else f'{probability:.4f}'} | "
                f"{'—' if coverage is None else f'{coverage * 100:.1f}%'} |"
            )

    benchmark = payload.get("benchmark")
    if benchmark:
        lines += ["", "## 4. Labelled benchmark", ""]
        if not benchmark.get("ok"):
            lines.append(f"**Not produced:** {benchmark.get('reason')}")
        else:
            sample = benchmark["sample"]
            lines += [
                f"Balanced sample: {sample['sampled']:,} rows "
                f"({sample['benign']:,} benign / {sample['malicious']:,} malicious), "
                f"threshold {benchmark['threshold']}. {benchmark['caveat']}",
                "",
                "| Model | Size | Trees | ROC AUC | Avg precision | Precision | Recall | F1 | FPR | FNR | ECE | ms/file |",
                "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
            ]
            for entry in benchmark["models"]:
                if not entry.get("ok"):
                    lines.append(f"| {entry['name']} | — | — | — | — | — | — | — | — | — | — | — |")
                    continue
                lines.append(
                    f"| {entry['name']} | {entry['model_mb']} MB | {entry['trees']} | "
                    f"{entry['roc_auc']} | {entry['average_precision']} | {entry['precision']} | "
                    f"{entry['recall']} | {entry['f1']} | {entry['false_positive_rate']} | "
                    f"{entry['false_negative_rate']} | {entry['ece']} | {entry['per_file_ms']} |"
                )
            failing = [e for e in benchmark["models"] if not e.get("ok")]
            for entry in failing:
                lines.append(f"\n`{entry['name']}` was not scored: {entry.get('reason')}")

    conformal_report = payload.get("conformal")
    if conformal_report:
        lines += [
            "",
            "## 5. Conformal triage guarantee",
            "",
            f"**Result: {_mark(conformal_report.get('ok', False))}**",
            "",
            "| Check | Result | Detail |",
            "| --- | --- | --- |",
        ]
        for check in conformal_report.get("checks", []):
            lines.append(f"| {check['name']} | {_mark(check['ok'])} | {check['detail']} |")

        if conformal_report.get("guarantee"):
            lines += [
                "",
                f"Claim: `{conformal_report['guarantee']}` in "
                f"`{conformal_report.get('probability_space', 'raw')}` probability space.",
            ]

        levels = conformal_report.get("levels") or {}
        if levels:
            lines += [
                "",
                "| alpha | q | target | measured (held out) | rows | met | enforced |",
                "| --- | --- | --- | --- | --- | --- | --- |",
            ]
            for key, level in sorted(levels.items()):
                measured = level.get("measured_coverage")
                lines.append(
                    f"| {key} | {level['q']:.4f} | {level['target']:.2f} | "
                    f"{'—' if measured is None else f'{measured:.4f}'} | "
                    f"{level['measured_rows']:,} | {_mark(level['met'])} | "
                    f"{_mark(level['enforced'])} |"
                )

            misses = [k for k, level in levels.items() if not level["met"]]
            if misses:
                lines += [
                    "",
                    "Levels that did **not** reach their target on this split: "
                    + ", ".join(f"alpha={k}" for k in misses)
                    + ". Split conformal is a finite-sample statement: with 4,000 "
                    "calibration rows a level can land a few tenths of a point "
                    "short and still be a valid exchangeable procedure. Only the "
                    "level the platform actually enforces must hold, and a "
                    "shortfall at another level is reported here rather than "
                    "hidden.",
                ]

            if conformal_report.get("live"):
                live = conformal_report["live"]
                lines += [
                    "",
                    f"**Applied to {live['rows']:,} scored rows.** {live['caveat']}",
                    "",
                    "| alpha | live coverage | empty set | singleton | both labels | CLEAR | ESCALATE | REVIEW |",
                    "| --- | --- | --- | --- | --- | --- | --- | --- |",
                ]
                for key, level in sorted(levels.items()):
                    entry = level.get("live")
                    if not entry:
                        continue
                    rate = entry["triage_rate"]
                    sizes = entry["set_sizes"]
                    rows = max(1, entry["rows"])
                    lines.append(
                        f"| {key} | {entry['coverage']:.4f} | "
                        f"{sizes['0'] / rows:.1%} | {sizes['1'] / rows:.1%} | "
                        f"{sizes['2'] / rows:.1%} | "
                        f"{rate['CLEAR']:.1%} | {rate['ESCALATE']:.1%} | {rate['REVIEW']:.1%} |"
                    )
                lines += [
                    "",
                    "The REVIEW rate is not monotone in alpha, and it should not be. A "
                    "stricter level raises `q`, so both labels survive more often ("
                    "ambiguous); a looser level lowers it, so neither survives more "
                    "often (the model abstains). Both outcomes route to a human; only "
                    "a singleton is automated.",
                ]

    lines += [
        "",
        "## What this does and does not prove",
        "",
        "- The Ed25519 signature proves **this installation produced this model and "
        "these verdicts from these bytes**. It says nothing about whether the model "
        "is right.",
        "- A probability is one signal among deterministic ones (YARA, static "
        "indicators, sandbox behaviour, external intel). The platform never lets a "
        "negative model result clear positive deterministic evidence.",
        "- EMBER features describe PE structures. Bytes in an overlay are not "
        "visible to the model, so the platform withholds a negative verdict when "
        "coverage is below the configured floor instead of calling the file benign.",
        "- The risk numbers are **marginal**: the conformal guarantee is `P(true label "
        "in set) >= 1 - alpha` on average over files drawn like the calibration "
        "corpus, not a per-file proof, and it is void for a distribution the "
        "calibration set did not represent (2018-era PE files do not cover 2026 "
        "packers). Dragging a bad file out of the calibration distribution erodes it "
        "without any error being raised.",
        "",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples", nargs="*", default=[
        "tools/7z/7z.exe",
        "tools/Sysmon64.exe",
        "data/sandbox/PsExec64.exe",
    ], help="PE files used to measure latency and honesty of the verdict")
    parser.add_argument("--benchmark", action="store_true",
                        help="score a labelled EMBER sample (needs --dataset or cache)")
    parser.add_argument("--dataset", default=str(Path(tempfile.gettempdir()) / "ember" / "ember_dataset_2018_2.tar.bz2"),
                        help="EMBER archive or a directory of train_features*.jsonl")
    parser.add_argument("--benchmark-rows", type=int, default=2000)
    parser.add_argument("--seed", type=int, default=424242)
    parser.add_argument("--holdout-cache", default=str(Path(tempfile.gettempdir()) / "sentinel-benchmark.jsonl"),
                        help="cache the sampled rows so later runs are instant")
    parser.add_argument("--compare", action="append", default=[],
                        help="additional model file to score on the same rows (repeatable)")
    parser.add_argument("--json", default="", help="write the full result as JSON here")
    parser.add_argument("--report", default="", help="write a Markdown report here")
    parser.add_argument("--probe", default="", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)

    if args.probe:
        # Internal: the parent re-invokes this script so memory is measured in a
        # fresh interpreter rather than against an already-grown heap.
        payload = _probe([Path(path) for path in args.samples])
        Path(args.probe).write_text(json.dumps(payload, default=str), encoding="utf-8")
        return 0

    log("Sentinel verification")
    log("=" * 60)

    integrity = check_integrity()
    log(f"integrity            : {_mark(integrity['ok'])}")
    for check in integrity["checks"]:
        log(f"  {check['name']:24s} {_mark(check['ok'])}  {check['detail']}")

    if not integrity["ok"]:
        payload = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "integrity": integrity,
            "attestation": {"ok": False, "checks": []},
            "cost": {},
            "benchmark": None,
            "conformal": {"ok": False, "checks": [], "levels": {}},
        }
        _emit(payload, args)
        return 1

    attestation_report = check_attestation()
    log(f"attestation          : {_mark(attestation_report.get('ok', False))}")
    for check in attestation_report.get("checks", []):
        log(f"  {check['name']:24s} {_mark(check['ok'])}")

    samples = [REPO_ROOT / path for path in args.samples]
    cost = measure_cost(samples)
    log(f"model                : {cost['trees']} trees, {cost['model_mb']} MB file")
    log(f"cold load            : {cost['load_seconds']} s")
    log(f"resident memory      : {cost['rss_after_mb']} MB (+{cost['model_rss_mb']} MB)")
    for row in cost["samples"]:
        log(
            f"  {row['file']:20s} {row['seconds']:6.2f}s  {row['label']:10s} "
            f"p={row['probability']}  coverage={(row['coverage'] or 0) * 100:.1f}%"
        )

    benchmark = None
    conformal_report = check_conformal()
    log(f"conformal (manifest) : {_mark(conformal_report['ok'])}")
    for check in conformal_report["checks"]:
        log(f"  {check['name']:24s} {_mark(check['ok'])}  {check['detail']}")

    if args.benchmark:
        log("benchmark            : sampling labelled rows")
        benchmark = run_benchmark(args)
        if benchmark.get("conformal"):
            conformal_report = benchmark["conformal"]
            for key, level in conformal_report["levels"].items():
                live = level.get("live") or {}
                if live:
                    log(
                        f"  alpha={key} q={level['q']:.4f} live coverage "
                        f"{live['coverage']:.4f} · triage CLEAR {live['triage_rate']['CLEAR']:.1%} "
                        f"ESCALATE {live['triage_rate']['ESCALATE']:.1%} "
                        f"REVIEW {live['triage_rate']['REVIEW']:.1%}"
                    )
        if benchmark.get("ok"):
            for entry in benchmark["models"]:
                if entry.get("ok"):
                    log(
                        f"  {entry['name'][:18]:18s} {entry['model_mb']:6.1f} MB "
                        f"AUC {entry['roc_auc']:.4f}  P {entry['precision']:.3f}  "
                        f"R {entry['recall']:.3f}  F1 {entry['f1']:.3f}"
                    )
                else:
                    log(f"  {entry['name']}: {entry.get('reason')}")
        else:
            log(f"  not produced: {benchmark.get('reason')}")

    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "integrity": integrity,
        "attestation": attestation_report,
        "cost": cost,
        "benchmark": benchmark,
        "conformal": conformal_report,
    }
    _emit(payload, args)

    ok = integrity["ok"] and attestation_report.get("ok", False)
    if benchmark is not None:
        ok = ok and bool(benchmark.get("ok"))
    ok = ok and bool(conformal_report.get("ok"))
    log("=" * 60)
    log(f"overall              : {_mark(ok)}")
    return 0 if ok else 1


def _emit(payload: dict[str, Any], args: argparse.Namespace) -> None:
    if args.json:
        path = Path(args.json)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload, indent=2, default=str) + "\n", encoding="utf-8")
        log(f"json report          : {path}")
    if args.report:
        path = Path(args.report)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(render_markdown(payload), encoding="utf-8")
        log(f"markdown report      : {path}")


if __name__ == "__main__":
    raise SystemExit(main())
