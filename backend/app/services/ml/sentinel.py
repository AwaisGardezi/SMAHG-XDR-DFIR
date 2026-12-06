"""Prediction, explanation, fusion and attestation persistence.

The classifier is deliberately *one signal among several*. A probability is
useful only when an analyst can see which feature groups drove it, which
deterministic evidence agrees or conflicts, and which exact model produced it.
Every result therefore carries:

* raw and (when available) calibrated probability;
* per-group and per-feature contributions in LightGBM's log-odds space;
* a fusion block comparing the model with YARA, external intel, behaviour and
  static indicators — including an explicit ``conflict`` outcome;
* a signed payload binding sample SHA-256, model SHA-256, feature digest and
  verdict.

``risk_signal`` may raise a low deterministic score when a confident model
disagrees, but it **never lowers** one: absence of evidence in a model is not
evidence of benign behaviour, and letting a false negative clear a YARA hit
would be the worst possible failure mode for this platform.
"""
from __future__ import annotations

import hashlib
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np

from ...config import settings
from ...models import Analysis, Sample
from ...models_ml import MLModel, MLPrediction
from . import attestation, conformal, registry
from .ember_features import (
    EMBERFeatureExtractor,
    FEATURE_GROUPS,
    feature_sha256,
    finite,
    group_for,
    group_label,
    vectorize_raw,
)

_EXTRACTOR = EMBERFeatureExtractor()
_TOP_FEATURES = 12


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def thresholds(manifest: dict | None = None) -> dict[str, float]:
    manifest = manifest or {}
    values = manifest.get("thresholds") or {}
    return {
        "uncertain_low": float(values.get("uncertain_low", settings.ml_uncertain_low)),
        "decision": float(values.get("decision", settings.ml_threshold)),
        "malicious": float(values.get("malicious", settings.ml_malicious_threshold)),
    }


def label_for(probability: float, bands: dict[str, float]) -> str:
    if probability >= bands["malicious"]:
        return "MALICIOUS"
    if probability >= bands["decision"]:
        return "SUSPICIOUS"
    if probability >= bands["uncertain_low"]:
        return "UNCERTAIN"
    return "BENIGN"


def _calibrate(probability: float, calibration: dict | None) -> tuple[float, bool]:
    if not calibration:
        return probability, False
    xs = calibration.get("x")
    ys = calibration.get("y")
    if not xs or not ys or len(xs) != len(ys):
        return probability, False
    try:
        value = float(np.interp([probability], np.asarray(xs, float), np.asarray(ys, float))[0])
    except (TypeError, ValueError):
        return probability, False
    return max(0.0, min(1.0, value)), True


def _model_payload(loaded: registry.LoadedModel) -> dict:
    manifest = loaded.manifest or {}
    return {
        "name": loaded.name,
        "version": loaded.version,
        "algorithm": str(manifest.get("algorithm") or "LightGBM"),
        "sha256": loaded.sha256,
        "manifest_sha256": attestation.sha256_hex(attestation.canonical_bytes(manifest)),
        "feature_version": loaded.feature_version,
        "feature_count": loaded.feature_count,
        "signature_valid": loaded.signature_valid,
        "signature_key_id": loaded.signature_key_id,
        "source": str(manifest.get("source") or ""),
        "license": str(manifest.get("license") or ""),
    }


def _unavailable(reason: str) -> dict:
    return {"available": False, "reason": reason}


# --------------------------------------------------------------------------- #
# inference
# --------------------------------------------------------------------------- #
def analyze_bytes(data: bytes, *, filename: str = "", sha256: str = "") -> dict:
    """Score PE bytes. Returns ``available: False`` with a reason, never raises."""
    if not settings.ml_enabled:
        return _unavailable("machine-learning stage disabled by configuration")
    limit = max(1, int(settings.ml_max_sample_mb)) * 1024 * 1024
    if len(data) > limit:
        return _unavailable(
            f"sample is larger than the {settings.ml_max_sample_mb} MB ML feature limit"
        )
    if not data:
        return _unavailable("sample is empty")

    try:
        loaded = registry.load()
    except registry.ModelUnavailable as exc:
        return _unavailable(str(exc))

    digest = sha256 or hashlib.sha256(data).hexdigest()
    extraction = _EXTRACTOR.extract(data)
    if not extraction.parsed:
        return _unavailable(f"PE parse failed: {extraction.parse_error or 'not a PE file'}")
    if not finite(extraction.vector):
        return _unavailable("feature vector contains non-finite values")

    vector = extraction.vector.reshape(1, -1)
    try:
        raw_probability = float(np.asarray(loaded.booster.predict(vector)).reshape(-1)[0])
        contributions = np.asarray(
            loaded.booster.predict(vector, pred_contrib=True)
        ).reshape(-1)
    except Exception as exc:  # noqa: BLE001 — a broken model must not fail an analysis
        return _unavailable(f"model inference failed: {exc}")

    if contributions.shape[0] != loaded.feature_count + 1:
        return _unavailable(
            f"model returned {contributions.shape[0] - 1} contributions for "
            f"{loaded.feature_count} features"
        )

    probability = max(0.0, min(1.0, raw_probability))
    calibrated, calibrated_applied = _calibrate(
        probability, loaded.manifest.get("calibration") or {}
    )
    bands = thresholds(loaded.manifest)
    label = label_for(calibrated, bands)
    separation = abs(calibrated - 0.5) * 2
    confidence = round(0.5 + 0.5 * separation, 3)
    if not loaded.signature_valid:
        confidence = round(confidence * 0.6, 3)

    coverage = dict(extraction.coverage or {})
    mapped_ratio = float(coverage.get("mapped_ratio") or 0.0)
    low_coverage = bool(coverage.get("mapped_bytes")) and mapped_ratio < float(
        settings.ml_min_coverage
    )

    feature_contributions = contributions[:-1]
    bias = float(contributions[-1])
    groups = []
    for name, start, end in FEATURE_GROUPS:
        value = float(np.sum(feature_contributions[start:end]))
        groups.append({
            "name": name,
            "label": group_label(name),
            "contribution": round(value, 6),
            "direction": "malicious" if value > 0 else ("benign" if value < 0 else "neutral"),
        })
    groups.sort(key=lambda item: abs(item["contribution"]), reverse=True)

    top_features = []
    for index in np.argsort(-np.abs(feature_contributions))[:_TOP_FEATURES]:
        value = float(feature_contributions[index])
        if abs(value) < 1e-9:
            continue
        index = int(index)
        top_features.append({
            "index": index,
            "group": _group_for(index),
            "description": extraction.describe(index),
            "value": round(float(extraction.vector[index]), 6),
            "contribution": round(value, 6),
            "direction": "malicious" if value > 0 else "benign",
        })

    is_malicious = calibrated >= bands["decision"]

    # A probability is not a decision rule. The conformal set states which
    # labels survive at the configured error rate, and the triage block turns
    # that into an action an operator can automate safely.
    conformal_block = conformal.resolve(
        loaded.manifest.get("conformal"),
        calibrated,
        alpha=float(settings.ml_conformal_alpha),
    )
    conformal_block["triage"] = conformal.triage(conformal_block)

    warnings = list(loaded.warnings)
    coverage_withheld = False
    coverage_reason = ""
    if low_coverage and not is_malicious:
        # The vector describes the stub, not the payload. Refusing to *clear* a
        # file we could not see is the whole point; refusing to flag one would
        # throw away evidence, so only negatives are withheld.
        label = "UNCERTAIN"
        confidence = min(confidence, 0.3)
        coverage_withheld = True
        coverage_reason = (
            f"the model scored only {mapped_ratio * 100:.1f}% of the file "
            f"({coverage.get('overlay_bytes', 0):,} bytes lie in an overlay it cannot read); "
            "a negative verdict is withheld"
        )
        warnings.append(
            "low PE coverage: only {:.1f}% of the sample is described by its PE "
            "structures (overlay {} bytes, entropy {}). The model cannot see the "
            "rest; treat this score as unknown, not benign.".format(
                mapped_ratio * 100,
                coverage.get("overlay_bytes", 0),
                coverage.get("overlay_entropy", 0.0),
            )
        )

    if coverage_withheld and conformal_block["triage"]["decision"] == "CLEAR":
        # The one invariant that must survive any future change here: a
        # statistical guarantee about a file we could not read is worthless.
        conformal_block["triage"] = {
            "decision": "REVIEW",
            "action": "analyst review — the negative verdict was withheld",
            "reason": (
                "a conformal BENIGN set cannot be trusted when the model only saw "
                f"{mapped_ratio * 100:.1f}% of the file"
            ),
            "automated": False,
        }

    return {
        "available": True,
        "reason": "",
        "sample": {"sha256": digest, "filename": filename, "size": len(data)},
        "model": _model_payload(loaded),
        "coverage": coverage,
        "conformal": conformal_block,
        "probabilities": {
            "raw": round(probability, 6),
            "calibrated": round(calibrated, 6),
            "calibration_applied": calibrated_applied,
        },
        "verdict": {
            "label": label,
            "is_malicious": is_malicious,
            "threshold": bands["decision"],
            "bands": bands,
            "confidence": confidence,
            "coverage_withheld": coverage_withheld,
            "coverage_reason": coverage_reason,
            "confidence_basis": (
                "model separation from 0.5"
                + (", calibrated" if calibrated_applied else "")
                + ("" if loaded.signature_valid else ", unsigned model")
            ),
        },
        "score_space": "log-odds",
        "bias": round(bias, 6),
        "feature_sha256": feature_sha256(extraction.vector),
        "feature_groups": groups,
        "top_features": top_features,
        "warnings": warnings,
    }


def _group_for(index: int) -> str:
    for name, start, end in FEATURE_GROUPS:
        if start <= index < end:
            return name
    return "unknown"


def analyze_path(path: str | Path, *, filename: str = "") -> dict:
    path = Path(path)
    try:
        data = path.read_bytes()
    except OSError as exc:
        return _unavailable(f"could not read sample: {exc}")
    return analyze_bytes(data, filename=filename or path.name)


def analyze_sample(sample: Sample) -> dict:
    from .. import s3_storage as storage  # noqa: PLC0415 — avoid an import cycle

    try:
        path = storage.path_of(sample.storage_path)
    except Exception as exc:  # noqa: BLE001
        return _unavailable(f"storage path unavailable: {exc}")
    return analyze_path(path, filename=sample.filename)


# --------------------------------------------------------------------------- #
# fusion with deterministic evidence
# --------------------------------------------------------------------------- #
def fuse(
    result: dict,
    *,
    yara: list[dict] | None = None,
    intel: list[dict] | None = None,
    detections: list[dict] | None = None,
    behavior_events: list[dict] | None = None,
    static: dict | None = None,
) -> dict:
    """Compare the model with every deterministic signal the pipeline has."""
    signals: list[dict] = []

    if yara is not None:
        families = sorted({str(m.get("family")) for m in yara if m.get("family")})
        signals.append({
            "name": "yara",
            "evaluated": True,
            "positive": bool(yara),
            "detail": f"{len(yara)} rule(s) matched" + (f": {', '.join(families)}" if families else ""),
        })

    if intel is not None:
        malicious = [
            record for record in intel
            if str(record.get("verdict") or "").lower() in {"malicious", "known"}
        ]
        signatures = sorted({
            str((record.get("relationships") or {}).get("signature") or "")
            for record in malicious
        } - {""})
        signals.append({
            "name": "external_intelligence",
            "evaluated": True,
            "positive": bool(malicious),
            "detail": (
                f"{len(malicious)} provider record(s) identify the sample"
                + (f": {', '.join(signatures)}" if signatures else "")
            ) if malicious else "no provider identified the sample",
        })

    if detections is not None or behavior_events is not None:
        detections = detections or []
        high_events = [
            event for event in (behavior_events or [])
            if str(event.get("severity") or "").upper() == "HIGH"
        ]
        signals.append({
            "name": "behaviour",
            "evaluated": True,
            "positive": bool(detections) or bool(high_events),
            "detail": (
                f"{len(detections)} behavioural detection(s), {len(high_events)} high-severity event(s)"
                if (detections or high_events) else "no behavioural detection fired"
            ),
        })

    coverage = result.get("coverage") or {}
    if coverage:
        ratio = float(coverage.get("mapped_ratio") or 0.0)
        signals.append({
            "name": "extraction_coverage",
            "evaluated": True,
            "positive": False,
            "detail": (
                f"{ratio * 100:.1f}% of the file is described by PE structures"
                + (
                    f"; {int(coverage.get('overlay_bytes') or 0):,} bytes of overlay "
                    f"(entropy {coverage.get('overlay_entropy')}) were not scored"
                    if coverage.get("overlay_bytes")
                    else ""
                )
            ),
        })

    if static:
        suspicious = bool(static.get("suspicious_imports")) or bool(
            (static.get("packer") or {}).get("possible")
        ) or float(static.get("entropy") or 0) > 7.3
        signals.append({
            "name": "static_indicators",
            "evaluated": True,
            "positive": suspicious,
            "detail": "static indicators are suspicious" if suspicious else "static indicators are unremarkable",
        })

    deterministic_positive = any(
        signal["positive"] for signal in signals if signal["name"] != "ml"
    )
    model_positive = bool(result.get("verdict", {}).get("is_malicious"))
    probability = float(result.get("probabilities", {}).get("calibrated") or 0.0)
    uncertain_low = float(result.get("verdict", {}).get("bands", {}).get("uncertain_low", 0.35))

    withheld = bool(result.get("verdict", {}).get("coverage_withheld"))

    if model_positive and deterministic_positive:
        agreement = "corroborated"
        summary = "The model and at least one deterministic detector agree that the sample is malicious."
        confidence = 0.97
    elif model_positive and not deterministic_positive:
        agreement = "model_only"
        summary = (
            "The model flags the sample but no deterministic detector does. Treat this as a "
            "lead to investigate — not as attribution or proof."
        )
        confidence = 0.6
    elif not model_positive and deterministic_positive:
        agreement = "conflict"
        summary = (
            "Deterministic evidence is positive while the model is not. The deterministic "
            "finding stands; the model may have missed this family."
        )
        confidence = 0.4
    elif withheld:
        agreement = "inconclusive"
        summary = (
            "The model's negative result was withheld: it only scored the PE structures "
            "of this file, and the remaining bytes were never analysed. Deterministic "
            "detectors are negative too, so this is genuinely unknown, not benign."
        )
        confidence = 0.25
    elif probability < uncertain_low:
        agreement = "consistent_negative"
        summary = "The model and deterministic detectors are both negative. This is not proof of benign behaviour."
        confidence = 0.85
    else:
        agreement = "inconclusive"
        summary = "The model is in its uncertain band and deterministic evidence is negative."
        confidence = 0.35

    # A conformal CLEAR is a statement about the *model* — "the only label this
    # classifier can justify is BENIGN" — not about the file. When a detector is
    # positive, auto-closing on that set would be the platform's worst failure
    # mode: it would let a statistical miss overrule YARA, static indicators or
    # behaviour, which is exactly what the risk model refuses to do. Found in a
    # real report: the document printed "Triage: CLEAR — auto-close as benign"
    # two lines above "Fusion: conflict — deterministic evidence is positive".
    conformal_block = result.get("conformal") or {}
    triage = conformal_block.get("triage") or {}
    if agreement == "conflict" and triage.get("decision") == "CLEAR":
        conformal_block["triage"] = {
            "decision": "REVIEW",
            "action": "analyst review — a deterministic detector is positive",
            "reason": (
                "the model's prediction set is { BENIGN }, but YARA, static indicators "
                "or behaviour are positive. The set describes the model, not the file; "
                "a sample with positive deterministic evidence is never auto-closed."
            ),
            "automated": False,
        }
        result["conformal"] = conformal_block

    return {
        "agreement": agreement,
        "confidence": confidence,
        "summary": summary,
        "requires_review": agreement in {"model_only", "conflict", "inconclusive"},
        "deterministic_positive": deterministic_positive,
        "model_positive": model_positive,
        "signals": signals,
        "note": "A model probability is a statistical signal, not a malware-family attribution or ground truth.",
        "evaluated_at": _now_iso(),
    }


def risk_signal(
    result: dict | None,
    *,
    base_score: float,
    fusion: dict | None = None,
    enabled: bool | None = None,
) -> dict:
    """Bounded, transparent upward adjustment; never subtracts points."""
    if enabled is None:
        enabled = bool(settings.ml_risk_adjustment_enabled)
    if not enabled or not result or not result.get("available"):
        return {"applied": False, "points": 0.0, "reason": "model assessment unavailable"}

    probability = float(result.get("probabilities", {}).get("calibrated") or 0.0)
    bands = result.get("verdict", {}).get("bands") or thresholds()
    maximum = max(0.0, float(settings.ml_risk_adjustment_max))
    agreement = (fusion or {}).get("agreement", "")

    points = 0.0
    reason = ""
    if probability >= float(bands.get("malicious", 0.9)) and base_score < 50:
        points = maximum
        reason = f"model probability {probability:.2f} ≥ {bands.get('malicious'):.2f} on a low deterministic score"
    elif probability >= 0.75 and base_score < 35:
        points = round(maximum * 0.67, 1)
        reason = f"model probability {probability:.2f} corroborates weak deterministic evidence"
    elif probability >= 0.6 and base_score < 25:
        points = round(maximum * 0.33, 1)
        reason = f"model probability {probability:.2f} raises a very low deterministic score"

    if agreement == "conflict" and points:
        # Cannot happen (conflict means the model is negative), but keep the
        # invariant explicit if the fusion thresholds are ever reconfigured.
        points, reason = 0.0, "fusion reported a conflict; deterministic evidence retained"

    return {
        "applied": points > 0,
        "points": round(points, 1),
        "probability": round(probability, 6),
        "agreement": agreement,
        "reason": reason or "no adjustment: model did not add confident support",
    }


# --------------------------------------------------------------------------- #
# persistence + attestation
# --------------------------------------------------------------------------- #
def _ensure_model_row(db, model: dict) -> MLModel:
    row = (
        db.query(MLModel)
        .filter(MLModel.model_sha256 == model.get("sha256", ""))
        .first()
    )
    if row is not None:
        return row
    manifest = registry.read_manifest()
    row = MLModel(
        name=str(model.get("name") or "sentinel-ember"),
        version=str(model.get("version") or "unknown"),
        algorithm=str(model.get("algorithm") or "LightGBM"),
        feature_version=int(model.get("feature_version") or 2),
        feature_count=int(model.get("feature_count") or 2381),
        model_sha256=str(model.get("sha256") or ""),
        model_path=str(registry.paths()["model"]),
        source=str(model.get("source") or ""),
        license=str(model.get("license") or ""),
        manifest=manifest,
        metrics=manifest.get("metrics") or {},
        signature_valid=bool(model.get("signature_valid")),
        signature_key_id=str(model.get("signature_key_id") or ""),
        active=True,
    )
    db.add(row)
    db.commit()
    return row


def _prediction_id(db) -> str:
    for _ in range(5):
        candidate = "MLP-" + secrets.token_hex(6).upper()
        if not db.query(MLPrediction.id).filter(MLPrediction.prediction_id == candidate).first():
            return candidate
    return "MLP-" + secrets.token_hex(10).upper()


def _payload(result: dict, *, prediction_id: str, analysis: Analysis | None, sample: Sample | None) -> dict:
    verdict = result.get("verdict") or {}
    probabilities = result.get("probabilities") or {}
    return {
        "schema": "smahg.sentinel.verdict/v1",
        "prediction_id": prediction_id,
        "created_at": _now_iso(),
        "analysis_id": analysis.analysis_id if analysis is not None else None,
        "sample": {
            "sha256": (result.get("sample") or {}).get("sha256") or (sample.sha256 if sample else ""),
            "filename": (result.get("sample") or {}).get("filename") or (sample.filename if sample else ""),
            "size": (result.get("sample") or {}).get("size") or (sample.size if sample else 0),
        },
        "model": result.get("model") or {},
        "verdict": {
            "label": verdict.get("label"),
            "probability": probabilities.get("raw"),
            "calibrated_probability": probabilities.get("calibrated"),
            "threshold": verdict.get("threshold"),
            "confidence": verdict.get("confidence"),
            "bands": verdict.get("bands"),
            # Bound into the signature on purpose: "we withheld the negative
            # verdict because 99% of the file was an overlay" is evidence, and
            # an attestation that omitted it could be replayed as a clean BENIGN.
            "coverage_withheld": bool(verdict.get("coverage_withheld")),
            "coverage_reason": verdict.get("coverage_reason") or "",
        },
        "evidence": {
            "feature_sha256": result.get("feature_sha256"),
            "feature_groups": result.get("feature_groups") or [],
            "top_features": result.get("top_features") or [],
            "fusion": result.get("fusion") or {},
            "coverage": result.get("coverage") or {},
            # The conformal set and the triage decision are part of the signed
            # evidence: "we auto-cleared this" must be verifiable after the fact.
            "conformal": result.get("conformal") or {},
            "warnings": result.get("warnings") or [],
            "score_space": result.get("score_space"),
        },
    }


def attest_result(
    result: dict,
    *,
    analysis: Analysis | None = None,
    sample: Sample | None = None,
    prediction_id: str | None = None,
) -> dict:
    """Sign a verdict payload without requiring a stored row.

    Used by the interactive endpoint, which scores an uploaded file that is not
    retained as evidence. The payload deliberately carries the file's SHA-256,
    so the attestation remains checkable even though the bytes were ephemeral.
    """
    prediction_id = prediction_id or ("MLX-" + secrets.token_hex(6).upper())
    payload = _payload(result, prediction_id=prediction_id, analysis=analysis, sample=sample)
    envelope = attestation.sign_document(payload)
    return {
        "prediction_id": prediction_id,
        "payload": payload,
        "envelope": envelope,
        "payload_sha256": attestation.sha256_hex(attestation.canonical_bytes(payload)),
    }


def persist_prediction(
    db,
    result: dict,
    *,
    analysis: Analysis | None = None,
    sample: Sample | None = None,
) -> MLPrediction | None:
    """Store a signed prediction. Returns ``None`` for an unavailable model."""
    if not result or not result.get("available"):
        return None
    model = result.get("model") or {}
    verdict = result.get("verdict") or {}
    probabilities = result.get("probabilities") or {}

    # An analyst who clicks "score" twice on the same file has not produced a
    # second finding. Ephemeral uploads (no analysis, no corpus sample) are
    # therefore idempotent on the tuple that fully determines the signed payload:
    # same bytes, same feature vector, same model, same calibrated probability.
    # Signing is deterministic, so re-deriving the row would store byte-identical
    # evidence under a new id and fill the console with duplicates.
    if analysis is None and sample is None:
        duplicate = (
            db.query(MLPrediction)
            .filter(
                MLPrediction.analysis_id.is_(None),
                MLPrediction.sample_id.is_(None),
                MLPrediction.sample_sha256
                == str((result.get("sample") or {}).get("sha256") or ""),
                MLPrediction.feature_sha256 == str(result.get("feature_sha256") or ""),
                MLPrediction.model_version == str(model.get("version") or ""),
                MLPrediction.calibrated_probability
                == float(probabilities.get("calibrated") or 0.0),
            )
            .order_by(MLPrediction.id.desc())
            .first()
        )
        if duplicate is not None:
            result["prediction_id"] = duplicate.prediction_id
            result["attestation"] = duplicate.attestation
            result["attestation_sha256"] = duplicate.attestation_sha256
            result["reused"] = True
            return duplicate

    model_row = _ensure_model_row(db, model)
    prediction_id = _prediction_id(db)
    attested = attest_result(
        result, analysis=analysis, sample=sample, prediction_id=prediction_id
    )
    payload = attested["payload"]
    envelope = attested["envelope"]
    payload_sha = attested["payload_sha256"]

    row = MLPrediction(
        prediction_id=prediction_id,
        analysis_id=analysis.id if analysis is not None else None,
        sample_id=sample.id if sample is not None else None,
        model_id=model_row.id,
        sample_sha256=payload["sample"]["sha256"],
        model_name=str(model.get("name") or ""),
        model_version=str(model.get("version") or ""),
        feature_version=int(model.get("feature_version") or 2),
        probability=float(probabilities.get("raw") or 0.0),
        calibrated_probability=float(probabilities.get("calibrated") or 0.0),
        label=str(verdict.get("label") or "UNCERTAIN"),
        confidence=float(verdict.get("confidence") or 0.0),
        threshold=float(verdict.get("threshold") or 0.5),
        feature_sha256=str(result.get("feature_sha256") or ""),
        top_features=result.get("top_features") or [],
        feature_groups=result.get("feature_groups") or [],
        fusion=result.get("fusion") or {},
        attestation={**envelope, "payload": payload},
        attestation_sha256=payload_sha,
        signature_key_id=envelope.get("key_id", ""),
    )
    db.add(row)
    db.commit()
    db.refresh(row)

    result["prediction_id"] = prediction_id
    result["attestation"] = row.attestation
    result["attestation_sha256"] = payload_sha
    return row


def latest_for_analysis(db, analysis_id: int) -> MLPrediction | None:
    return (
        db.query(MLPrediction)
        .filter(MLPrediction.analysis_id == analysis_id)
        .order_by(MLPrediction.id.desc())
        .first()
    )


def latest_for_sample(db, sample_id: int) -> MLPrediction | None:
    return (
        db.query(MLPrediction)
        .filter(MLPrediction.sample_id == sample_id)
        .order_by(MLPrediction.id.desc())
        .first()
    )


def serialize(record: MLPrediction | None) -> dict | None:
    if record is None:
        return None
    envelope = {
        key: value for key, value in (record.attestation or {}).items() if key != "payload"
    }
    payload = (record.attestation or {}).get("payload")
    evidence = (payload or {}).get("evidence") or {}
    attested_verdict = (payload or {}).get("verdict") or {}
    return {
        "prediction_id": record.prediction_id,
        "analysis_id": record.analysis_id,
        "sample": {
            "sha256": record.sample_sha256,
            "filename": (payload or {}).get("sample", {}).get("filename", ""),
            "size": (payload or {}).get("sample", {}).get("size", 0),
        },
        "sample_sha256": record.sample_sha256,
        "model": {
            "name": record.model_name,
            "version": record.model_version,
            "feature_version": record.feature_version,
            "feature_count": (payload or {}).get("model", {}).get("feature_count"),
            "algorithm": (payload or {}).get("model", {}).get("algorithm", "LightGBM"),
            "sha256": (payload or {}).get("model", {}).get("sha256", ""),
            "signature_valid": bool((payload or {}).get("model", {}).get("signature_valid")),
        },
        "verdict": {
            "label": record.label,
            "probability": record.probability,
            "calibrated_probability": record.calibrated_probability,
            "threshold": record.threshold,
            "confidence": record.confidence,
            "bands": attested_verdict.get("bands") or {},
            "coverage_withheld": bool(attested_verdict.get("coverage_withheld")),
            "coverage_reason": attested_verdict.get("coverage_reason") or "",
        },
        "coverage": evidence.get("coverage") or {},
        "conformal": evidence.get("conformal") or {},
        "warnings": evidence.get("warnings") or [],
        "feature_sha256": record.feature_sha256,
        "feature_groups": record.feature_groups or [],
        "top_features": record.top_features or [],
        "fusion": record.fusion or {},
        "attestation": {
            "envelope": envelope,
            "payload": payload,
            "payload_sha256": record.attestation_sha256,
        },
        "created_at": record.created_at.isoformat() if record.created_at else None,
    }


def verify_prediction(record: MLPrediction) -> dict:
    """Re-verify a stored attestation and its binding to the stored row."""
    attestation_blob = record.attestation or {}
    payload = attestation_blob.get("payload")
    envelope = {key: value for key, value in attestation_blob.items() if key != "payload"}
    checks: list[dict] = []

    if not isinstance(payload, dict) or not payload:
        return {
            "valid": False,
            "prediction_id": record.prediction_id,
            "checks": [{"name": "payload", "ok": False, "detail": "no payload stored"}],
            "reason": "attestation payload missing",
        }

    document = attestation.verify_document(payload, envelope)
    checks.extend(document["checks"])
    checks.append({
        "name": "stored_payload_sha256",
        "ok": document["payload_sha256"] == record.attestation_sha256,
        "detail": f"stored {record.attestation_sha256}, computed {document['payload_sha256']}",
    })

    sample_sha = str((payload.get("sample") or {}).get("sha256") or "")
    checks.append({
        "name": "sample_sha256",
        "ok": sample_sha == record.sample_sha256,
        "detail": f"payload {sample_sha}, row {record.sample_sha256}",
    })

    payload_verdict = payload.get("verdict") or {}
    probability_ok = abs(float(payload_verdict.get("probability") or -1) - float(record.probability)) < 1e-9
    calibrated_ok = abs(
        float(payload_verdict.get("calibrated_probability") or -1) - float(record.calibrated_probability)
    ) < 1e-9
    checks.append({
        "name": "verdict_probability",
        "ok": probability_ok and calibrated_ok,
        "detail": (
            f"payload {payload_verdict.get('probability')}/{payload_verdict.get('calibrated_probability')}, "
            f"row {record.probability}/{record.calibrated_probability}"
        ),
    })

    payload_model = payload.get("model") or {}
    checks.append({
        "name": "model_version",
        "ok": str(payload_model.get("version") or "") == record.model_version
        and str(payload_model.get("name") or "") == record.model_name,
        "detail": f"payload {payload_model.get('name')} {payload_model.get('version')}",
    })

    current = registry.status()
    current_sha = str((current.get("integrity") or {}).get("model_sha256") or "")
    deployed_sha = str(payload_model.get("sha256") or "")
    checks.append({
        "name": "model_current",
        "ok": bool(current_sha) and current_sha == deployed_sha,
        "detail": (
            f"attested {deployed_sha or 'unknown'}, installed {current_sha or 'none'}"
        ),
    })

    return {
        "valid": all(check["ok"] for check in checks),
        "prediction_id": record.prediction_id,
        "checks": checks,
        "payload_sha256": document["payload_sha256"],
        "signed_by": envelope.get("key_id"),
        "reason": "" if all(check["ok"] for check in checks) else "one or more checks failed",
    }


def verification_bundle(record: MLPrediction) -> dict:
    """Portable JSON an analyst can verify without this database."""
    blob = record.attestation or {}
    return {
        "schema": "smahg.sentinel.verification-bundle/v1",
        "prediction_id": record.prediction_id,
        "payload": blob.get("payload"),
        "attestation": {key: value for key, value in blob.items() if key != "payload"},
        "platform_public_key": attestation.public_key_pem(),
        "instructions": [
            "Canonicalise the payload as JSON with sorted keys, no spaces, UTF-8.",
            "SHA-256 the canonical bytes and compare with attestation.payload_sha256.",
            "Verify the Ed25519 signature over the same bytes with platform_public_key.",
            "The payload binds the sample SHA-256, model digest, feature digest and verdict.",
        ],
    }


__all__ = [
    "analyze_bytes",
    "analyze_path",
    "analyze_sample",
    "fuse",
    "label_for",
    "latest_for_analysis",
    "latest_for_sample",
    "persist_prediction",
    "risk_signal",
    "serialize",
    "thresholds",
    "verification_bundle",
    "verify_prediction",
]
