"""AEGIS — the Adversarial Evasion Arena.

The platform's Polymorph engine answers "what is this file?" once. AEGIS asks
the harder question a judge, a CISO and an attacker all ask next: *does the
answer survive contact with an adversary?*

How a run works
---------------
1. Baseline: run the full autopsy pipeline on the submitted bytes.
2. Plan: build a deterministic mutation plan from :mod:`evasion` — every
   format-legal mutation plus a second generation of stacked mutations.
3. Trial: mutate, re-run the *entire* pipeline on the mutant, and record the
   verdict, score, every classifier's probability, the finding set, the YARA
   hits and the extracted indicators.
4. Score: a mutant "preserved" the verdict when it landed in the same verdict
   band as the baseline. Robustness is the preserved share among mutants that
   were still valid files; mutants that stopped parsing are reported separately
   as parser denial, never silently counted as a detection failure.
5. Adjudicate: per-classifier survival, the most fragile and most resilient
   detector, a self-calibrating adversarial consensus, the exact mutation
   recipes that defeated the platform, and an Ed25519-signed certificate.

What this is not
----------------
Mutants are never executed. This measures *static* detection stability, which
is the half of the problem a self-hosted arena can measure without a sandbox
run per mutant. A verdict that survives mutation is more likely correct; it is
not proven correct. The report says so in ``caveats`` rather than hiding it.
"""
from __future__ import annotations

import hashlib
import statistics
import time
from datetime import datetime, timezone

from . import arena_store, evasion
from .engine import analyze

ENGINE_VERSION = "smahg.aegis/v1"
ARENA_ENGINE = "smahg.aegis.arena/v1"

#: Verdict bands as an ordinal scale. "Preserved" means the ordinal did not move
#: — a downgrade is evasion, an upgrade is false-positive amplification.
ORDINAL: dict[str, int] = {
    "BENIGN": 0,
    "INCONCLUSIVE": 1,
    "SUSPICIOUS": 2,
    "MALICIOUS": 3,
}

GRADES: tuple[tuple[float, str, str], ...] = (
    (95.0, "A+", "Adversarially hardened — the verdict barely moves under mutation"),
    (88.0, "A", "Robust — only contrived mutations shift the verdict"),
    (78.0, "B", "Solid — real-world evasion techniques dent but do not break it"),
    (65.0, "C", "Uneven — a determined packer can suppress the verdict"),
    (50.0, "D", "Fragile — routine repackaging defeats a large share of trials"),
    (0.0, "F", "Brittle — the verdict is a property of the bytes, not the behaviour"),
)

#: A probability move smaller than this is noise, not evasion.
STABLE_DELTA = 0.20
#: A drop at or beyond this is a classifier collapsing, not wobbling.
COLLAPSE_DELTA = 0.30

DETECTOR_STATE = (
    (0.90, "resilient", "Held on almost every mutant"),
    (0.60, "steady", "Held on most mutants"),
    (0.35, "fragile", "Lost ground on a large share of mutants"),
    (0.0, "collapsed", "Collapsed under mutation"),
)

#: Analyser labels whose failure means the file stopped being a valid file of
#: its format. A YARA or model problem is a capability gap, not corruption, so
#: it must not remove a trial from the robustness denominator.
FATAL_PROBLEM_LABELS = frozenset(
    {
        "pe",
        "apk",
        "dex",
        "android",
        "document",
        "archive",
        "script",
        "elf",
        "macho",
        "java",
        "class",
        "cfb",
        "strings",
    }
)


def _parse_integrity(report: dict, baseline_format: str) -> tuple[bool, str]:
    """Did the mutant remain a valid file of the same format?

    Three states rather than a boolean, because "the parser choked" and "the
    format changed" are different failures and the report should not conflate
    them with "the detector missed it".
    """
    detected = (report.get("format") or {}).get("format") or "unknown"
    if detected != baseline_format:
        return False, f"format changed {baseline_format} -> {detected}"
    fatal = [
        problem
        for problem in report.get("problems") or []
        if str(problem).split(":", 1)[0].strip().lower() in FATAL_PROBLEM_LABELS
    ]
    if fatal:
        return False, f"{len(fatal)} structural parser error(s): {fatal[0][:120]}"
    return True, ""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _grade(robustness: float, parse_failure_rate: float, parse_failures: int = 0) -> tuple[str, str]:
    letter, label = "F", GRADES[-1][2]
    for threshold, code, text in GRADES:
        if robustness >= threshold:
            letter, label = code, text
            break
    if parse_failure_rate >= 0.25 and parse_failures >= 2 and letter in ("A+", "A", "B"):
        letter = "C"
        label = (
            "Downgraded: more than a quarter of mutants stopped parsing, so the "
            "remaining trials describe a shrinking surface."
        )
    return letter, label


def _voter_map(report: dict) -> dict[str, dict]:
    block = report.get("consensus") or {}
    return {
        str(voter.get("id")): voter
        for voter in block.get("voters") or []
        if isinstance(voter, dict) and voter.get("id")
    }


def _severity_counts(report: dict) -> dict[str, int]:
    counts: dict[str, int] = {}
    for finding in report.get("findings") or []:
        severity = str(finding.get("severity") or "INFO")
        counts[severity] = counts.get(severity, 0) + 1
    return counts


def _baseline_block(report: dict) -> dict:
    consensus = report.get("consensus") or {}
    return {
        "verdict": report.get("verdict") or "INCONCLUSIVE",
        "score": int(report.get("score") or 0),
        "probability": float(consensus.get("probability") or 0.0),
        "confidence": float(consensus.get("confidence") or 0.0),
        "agreement": float(consensus.get("agreement") or 0.0),
        "coverage": float(consensus.get("coverage") or 0.0),
        "floor": float(consensus.get("floor") or 0.0),
        "overridden_by_evidence": bool(consensus.get("overridden_by_evidence")),
        "findings": len(report.get("findings") or []),
        "severity": _severity_counts(report),
        "yara_hits": len((report.get("yara") or {}).get("matches") or []),
        "iocs": len((report.get("iocs") or {}).get("iocs") or []),
        "duration_ms": int(report.get("duration_ms") or 0),
        "voters": [
            {
                "id": voter.get("id"),
                "label": voter.get("label"),
                "method": voter.get("method"),
                "probability": float(voter.get("probability") or 0.0),
                "confidence": float(voter.get("confidence") or 0.0),
                "weight": float(voter.get("weight") or 0.0),
                "vote": voter.get("vote"),
                "abstained": bool(voter.get("abstained")),
            }
            for voter in (consensus.get("voters") or [])
            if isinstance(voter, dict)
        ],
    }


def _trial(step: evasion.Step, mutant: bytes, report: dict, baseline: dict, note: dict) -> dict:
    base_ord = ORDINAL.get(baseline["verdict"], 1)
    verdict = str(report.get("verdict") or "INCONCLUSIVE")
    score = int(report.get("score") or 0)
    consensus = report.get("consensus") or {}
    detected = (report.get("format") or {}).get("format") or "unknown"

    voters: dict[str, dict] = {}
    base_voters = {voter["id"]: voter for voter in baseline["voters"]}
    for voter_id, voter in _voter_map(report).items():
        probability = float(voter.get("probability") or 0.0)
        base_probability = float((base_voters.get(voter_id) or {}).get("probability") or 0.0)
        voters[voter_id] = {
            "probability": round(probability, 3),
            "vote": voter.get("vote"),
            "abstained": bool(voter.get("abstained")),
            "delta": round(probability - base_probability, 3) if voter_id in base_voters else None,
            "held": (
                None
                if voter_id not in base_voters
                else abs(probability - base_probability) <= STABLE_DELTA
            ),
        }

    parse_ok, integrity_note = _parse_integrity(report, baseline["format"])
    return {
        "key": step.key,
        "generation": step.generation,
        "label": step.label,
        "family": step.family,
        "risk": step.risk,
        "mutators": step.as_dict()["mutators"],
        "sha256": (report.get("sample") or {}).get("sha256") or hashlib.sha256(mutant).hexdigest(),
        "size": len(mutant),
        "added_bytes": int(note.get("added") or 0),
        "format": detected,
        "format_match": detected == baseline["format"],
        "parse_ok": parse_ok,
        "integrity": "intact" if parse_ok else "broken",
        "integrity_note": integrity_note,
        "problems": len(report.get("problems") or []),
        "verdict": verdict,
        "score": score,
        "probability": round(float(consensus.get("probability") or 0.0), 3),
        "confidence": round(float(consensus.get("confidence") or 0.0), 3),
        "agreement": round(float(consensus.get("agreement") or 0.0), 3),
        "coverage": round(float(consensus.get("coverage") or 0.0), 3),
        "delta_score": score - int(baseline["score"]),
        "preserved": ORDINAL.get(verdict, 1) == base_ord,
        "downgraded": ORDINAL.get(verdict, 1) < base_ord,
        "escalated": ORDINAL.get(verdict, 1) > base_ord,
        "findings": len(report.get("findings") or []),
        "severity": _severity_counts(report),
        "yara_hits": len((report.get("yara") or {}).get("matches") or []),
        "iocs": len((report.get("iocs") or {}).get("iocs") or []),
        "voters": voters,
        "duration_ms": int(report.get("duration_ms") or 0),
    }


def _detectors(trials: list[dict], baseline: dict) -> list[dict]:
    effective = [trial for trial in trials if trial["parse_ok"]]
    rows: list[dict] = []
    for voter in baseline["voters"]:
        voter_id = voter["id"]
        samples: list[tuple[float, dict]] = []
        abstained = 0
        for trial in effective:
            entry = (trial["voters"] or {}).get(voter_id)
            if entry is None:
                continue
            if entry.get("abstained"):
                abstained += 1
                continue
            samples.append((float(entry["probability"]), trial))
        if not samples:
            rows.append(
                {
                    "id": voter_id,
                    "label": voter.get("label") or voter_id,
                    "method": voter.get("method") or "",
                    "baseline_probability": round(float(voter["probability"]), 3),
                    "survival": 0.0,
                    "collapse_rate": 0.0,
                    "mean_delta": 0.0,
                    "vote_changes": 0,
                    "observations": 0,
                    "abstained": abstained,
                    "state": "unobserved",
                    "state_label": "No observation — the classifier abstained on every valid mutant",
                    "worst": None,
                }
            )
            continue
        base = float(voter["probability"])
        held = sum(1 for value, _ in samples if abs(value - base) <= STABLE_DELTA)
        collapsed = sum(1 for value, _ in samples if (base - value) >= COLLAPSE_DELTA)
        worst_value, worst_trial = min(samples, key=lambda item: item[0])
        state, state_label = "collapsed", DETECTOR_STATE[-1][2]
        survival = held / len(samples)
        for threshold, code, text in DETECTOR_STATE:
            if survival >= threshold:
                state, state_label = code, text
                break
        rows.append(
            {
                "id": voter_id,
                "label": voter.get("label") or voter_id,
                "method": voter.get("method") or "",
                "baseline_probability": round(base, 3),
                "survival": round(survival, 3),
                "collapse_rate": round(collapsed / len(samples), 3),
                "mean_delta": round(statistics.fmean(value - base for value, _ in samples), 3),
                "vote_changes": sum(
                    1
                    for _, trial in samples
                    if (trial["voters"].get(voter_id) or {}).get("held") is False
                ),
                "observations": len(samples),
                "abstained": abstained,
                "state": state,
                "state_label": state_label,
                "worst": {
                    "key": worst_trial["key"],
                    "label": worst_trial["label"],
                    "probability": round(worst_value, 3),
                    "delta": round(worst_value - base, 3),
                },
            }
        )
    return rows


def _adversarial_consensus(trials: list[dict], baseline: dict, detectors: list[dict]) -> dict:
    """Re-adjudicate using each classifier's *median under mutation*.

    This is the ensemble calibrating itself against evidence rather than a
    hand-set weight table: a classifier that held its probability across the
    mutant distribution keeps its influence, one that collapsed loses it. The
    result answers "what would the consensus say if this sample were re-drawn
    from its own mutation cloud?" — a stability-weighted second opinion.
    """
    effective = [trial for trial in trials if trial["parse_ok"]]
    if not effective:
        return {
            "available": False,
            "reason": "no valid mutants to re-adjudicate",
            "probability": None,
            "verdict": None,
            "delta": None,
        }
    survival = {row["id"]: float(row["survival"]) for row in detectors}
    numerator = 0.0
    denominator = 0.0
    used: list[str] = []
    for voter in baseline["voters"]:
        voter_id = voter["id"]
        values = [
            float((trial["voters"] or {})[voter_id]["probability"])
            for trial in effective
            if (trial["voters"] or {}).get(voter_id)
            and not (trial["voters"] or {})[voter_id].get("abstained")
        ]
        if not values:
            continue
        median = statistics.median(values)
        reliability = 0.25 + 0.75 * survival.get(voter_id, 0.0)
        weight = float(voter.get("weight") or 0.5) * reliability
        numerator += median * weight
        denominator += weight
        used.append(voter_id)
    if denominator <= 0:
        return {
            "available": False,
            "reason": "no classifier produced a usable mutant distribution",
            "probability": None,
            "verdict": None,
            "delta": None,
        }
    probability = max(0.0, min(1.0, numerator / denominator))
    # Deterministic critical evidence is a floor here too. A classifier median
    # cannot clear an APK that can read OTPs and draw overlays, exactly as the
    # baseline adjudicator refuses to average that evidence away.
    floor = float(baseline.get("floor") or 0.0)
    floor_applied = floor > probability
    if floor_applied:
        probability = floor
    verdict = "BENIGN"
    for threshold, label in ((0.85, "MALICIOUS"), (0.62, "SUSPICIOUS"), (0.40, "INCONCLUSIVE")):
        if probability >= threshold:
            verdict = label
            break
    return {
        "available": True,
        "probability": round(probability, 3),
        "verdict": verdict,
        "delta": round(probability - float(baseline["probability"]), 3),
        "floor": round(floor, 3),
        "floor_applied": floor_applied,
        "classifiers": used,
        "method": "median-under-mutation per classifier, weighted by observed survival; deterministic critical evidence remains a floor",
    }


def _certificate(payload: dict) -> dict:
    """Sign the verdict summary. Degrades honestly if cryptography is absent."""
    try:
        from ..ml import attestation

        return {
            "available": True,
            "payload": payload,
            "envelope": attestation.sign_document(
                payload, schema="smahg.aegis.certificate/v1"
            ),
        }
    except Exception as exc:  # noqa: BLE001 - signing is an optional capability
        return {
            "available": False,
            "reason": f"{type(exc).__name__}: {exc}",
            "payload": payload,
            "envelope": None,
        }


def stress(
    data: bytes,
    filename: str = "",
    *,
    seed: int = 1337,
    max_steps: int = 18,
    generations: int = 2,
    budget_seconds: float = 150.0,
    include_ml: bool = True,
) -> dict:
    """Run the arena on *data* and return a JSON-safe, bounded report."""
    if not data:
        raise ValueError("empty sample")

    started = time.monotonic()
    sample_sha = hashlib.sha256(data).hexdigest()
    # Large samples cost a full pipeline pass per mutant; shrink the plan instead
    # of silently timing out halfway through a table the analyst is reading.
    step_cap = max_steps
    truncation_note = ""
    if len(data) > 24 * 1024 * 1024:
        step_cap = min(max_steps, 10)
        truncation_note = (
            "Sample exceeds 24 MB: the plan was capped at 10 trials so the run "
            "finishes inside the request budget."
        )

    baseline_report = analyze(data, filename, budget_seconds=20.0, include_ml=include_ml)
    baseline = _baseline_block(baseline_report)
    fmt = (baseline_report.get("format") or {}).get("format") or "unknown"
    baseline["format"] = fmt

    steps = evasion.plan(fmt, seed=seed, max_steps=step_cap, generations=generations)
    deadline = started + max(20.0, budget_seconds)
    trials: list[dict] = []
    skipped: list[dict] = []
    seen_hashes = {sample_sha}

    for step in steps:
        if time.monotonic() > deadline:
            skipped.append({"key": step.key, "label": step.label, "reason": "budget exhausted"})
            continue
        mutant, note = evasion.build(data, step)
        if mutant is None:
            skipped.append(
                {
                    "key": step.key,
                    "label": step.label,
                    "reason": str(note.get("note") or "not applicable"),
                }
            )
            continue
        digest = hashlib.sha256(mutant).hexdigest()
        if digest in seen_hashes:
            skipped.append(
                {
                    "key": step.key,
                    "label": step.label,
                    "reason": "no effective change — this field was already neutral in the sample",
                }
            )
            continue
        seen_hashes.add(digest)
        try:
            report = analyze(mutant, filename, budget_seconds=12.0, include_ml=include_ml)
        except Exception as exc:  # noqa: BLE001 - one bad mutant must not end the run
            skipped.append(
                {
                    "key": step.key,
                    "label": step.label,
                    "reason": f"analysis failed: {type(exc).__name__}: {exc}",
                }
            )
            continue
        trials.append(_trial(step, mutant, report, baseline, note))

    valid = [trial for trial in trials if trial["parse_ok"]]
    preserved = [trial for trial in valid if trial["preserved"]]
    evaded = [trial for trial in valid if trial["downgraded"]]
    escalated = [trial for trial in valid if trial["escalated"]]
    parse_failures = [trial for trial in trials if not trial["parse_ok"]]

    robustness = round(100.0 * len(preserved) / len(valid), 1) if valid else 0.0
    safe_valid = [trial for trial in valid if trial["risk"] == "safe"]
    safe_preserved = [trial for trial in safe_valid if trial["preserved"]]
    safe_robustness = (
        round(100.0 * len(safe_preserved) / len(safe_valid), 1) if safe_valid else None
    )
    parse_failure_rate = len(parse_failures) / len(trials) if trials else 0.0
    grade, grade_label = _grade(robustness, parse_failure_rate, len(parse_failures))

    detectors = _detectors(trials, baseline)
    observed = [row for row in detectors if row["observations"] > 0]
    most_resilient = max(observed, key=lambda row: row["survival"]) if observed else None
    most_fragile = min(observed, key=lambda row: row["survival"]) if observed else None
    # Naming a "most fragile" detector when every classifier is still resilient
    # would be a manufactured weakness. The slot stays empty instead.
    if most_fragile is not None and most_fragile["survival"] >= 0.90:
        most_fragile = None
    consensus = _adversarial_consensus(trials, baseline, detectors)

    baseline_hits = int(baseline["yara_hits"])
    blind = [trial for trial in valid if baseline_hits > 0 and trial["yara_hits"] == 0]
    signature = {
        "baseline_hits": baseline_hits,
        "mutants_with_hits": sum(1 for trial in valid if trial["yara_hits"] > 0),
        "blind_mutants": len(blind),
        "hits_lost": sum(max(0, baseline_hits - trial["yara_hits"]) for trial in valid),
        "note": (
            "Signature evasion is the cheapest mutation payoff: a single string "
            "change can clear every plaintext rule."
            if baseline_hits
            else "The baseline matched no YARA rule, so signature survival is not measured here."
        ),
    }

    evasions = sorted(evaded, key=lambda trial: (trial["delta_score"], trial["score"]))[:6]
    evolution = [
        {
            "key": "baseline",
            "label": "Baseline (unmutated)",
            "generation": 0,
            "score": baseline["score"],
            "verdict": baseline["verdict"],
        }
    ] + [
        {
            "key": trial["key"],
            "label": trial["label"],
            "generation": trial["generation"],
            "score": trial["score"],
            "verdict": trial["verdict"],
        }
        for trial in trials
    ]

    run_id = hashlib.sha256(
        f"{sample_sha}:{seed}:{ENGINE_VERSION}:{len(steps)}".encode("utf-8")
    ).hexdigest()

    caveats: list[str] = []
    if truncation_note:
        caveats.append(truncation_note)
    caveats.append(
        "Mutants are never executed. This measures static detection stability, not "
        "behavioural detection — a sandbox run per mutant is out of scope for one request."
    )
    if parse_failures:
        caveats.append(
            f"{len(parse_failures)} mutant(s) stopped parsing; they are counted as parser "
            "denial and excluded from the robustness denominator rather than scored as evasion."
        )
    if any(trial["risk"] == "semantic" for trial in valid):
        caveats.append(
            "Semantic-risk mutations (string obfuscation, delivery wrappers) can genuinely "
            "change behaviour; a verdict shift there is a hypothesis, not proof of evasion."
        )
    if not valid:
        caveats.append("No mutant remained a valid file; the robustness score is undefined and reported as 0.")
    caveats.append(
        "A verdict that survives mutation is more likely correct, not proven correct. "
        "The certificate attests provenance and integrity, never truth."
    )

    certificate_payload = {
        "schema": "smahg.aegis.verdict/v1",
        "sample_sha256": sample_sha,
        "sample_size": len(data),
        "format": fmt,
        "engine": ENGINE_VERSION,
        "seed": seed,
        "baseline_verdict": baseline["verdict"],
        "baseline_score": baseline["score"],
        "robustness": robustness,
        "grade": grade,
        "mutants_executed": len(trials),
        "mutants_preserved": len(preserved),
        "mutants_evaded": len(evaded),
        "parse_failures": len(parse_failures),
        "adversarial_verdict": consensus.get("verdict"),
        "generated_at": _now(),
    }

    duration_ms = int((time.monotonic() - started) * 1000)
    report = {
        "schema": ENGINE_VERSION,
        "engine": ARENA_ENGINE,
        "run_id": run_id,
        "generated_at": _now(),
        "duration_ms": duration_ms,
        "sample": {
            "filename": filename or "sample.bin",
            "size": len(data),
            "sha256": sample_sha,
        },
        "format": {
            "format": fmt,
            "label": (baseline_report.get("format") or {}).get("label") or fmt,
            "confidence": (baseline_report.get("format") or {}).get("confidence") or 0.0,
        },
        "baseline": baseline,
        "robustness": robustness,
        "safe_robustness": safe_robustness,
        "grade": grade,
        "grade_label": grade_label,
        "summary": {
            "planned": len(steps),
            "executed": len(trials),
            "valid": len(valid),
            "preserved": len(preserved),
            "evaded": len(evaded),
            "escalated": len(escalated),
            "parse_failures": len(parse_failures),
            "skipped": len(skipped),
            "safe_trials": len(safe_valid),
            "safe_preserved": len(safe_preserved),
        },
        "coverage": {
            "planned": len(steps),
            "executed": len(trials),
            "skipped": len(skipped),
            "skipped_detail": skipped[:12],
            "generations": generations,
        },
        "detectors": detectors,
        "most_resilient": (
            {
                "id": most_resilient["id"],
                "label": most_resilient["label"],
                "survival": most_resilient["survival"],
            }
            if most_resilient
            else None
        ),
        "most_fragile": (
            {
                "id": most_fragile["id"],
                "label": most_fragile["label"],
                "survival": most_fragile["survival"],
            }
            if most_fragile
            else None
        ),
        "signature": signature,
        "adversarial_consensus": consensus,
        "trials": trials,
        "evasions": evasions,
        "evolution": evolution,
        "certificate": _certificate(certificate_payload),
        "caveats": caveats,
        "limits": {
            "seed": seed,
            "max_steps": step_cap,
            "generations": generations,
            "budget_seconds": budget_seconds,
            "include_ml": include_ml,
            "static_only": True,
        },
    }
    return report


def verify_certificate(payload: dict, envelope: dict) -> dict:
    """Verify an exported AEGIS certificate without trusting its contents."""
    from ..ml import attestation

    result = attestation.verify_document(payload, envelope)
    result["schema"] = (payload or {}).get("schema") if isinstance(payload, dict) else None
    return result


def ledger() -> dict:
    """Detector reliability ledger built from the platform's own persisted runs.

    No fixtures: every number is a count over real autopsy and arena reports
    already on disk. With no history the ledger says so instead of inventing a
    baseline, which is what makes it usable in front of an audience.
    """
    from . import store as autopsy_store

    autopsy_rows = autopsy_store.recent(autopsy_store.MAX_RECENT)
    arena_rows = arena_store.recent(arena_store.MAX_RECENT)

    verdict_counts: dict[str, int] = {}
    score_total = 0
    for row in autopsy_rows:
        verdict = str(row.get("verdict") or "INCONCLUSIVE")
        verdict_counts[verdict] = verdict_counts.get(verdict, 0) + 1
        score_total += int(row.get("score") or 0)

    arena_grade: dict[str, int] = {}
    robustness_values: list[float] = []
    for row in arena_rows:
        grade = str(row.get("grade") or "")
        if grade:
            arena_grade[grade] = arena_grade.get(grade, 0) + 1
        if isinstance(row.get("robustness"), (int, float)):
            robustness_values.append(float(row["robustness"]))

    return {
        "engine": ARENA_ENGINE,
        "generated_at": _now(),
        "autopsy": {
            "reports": len(autopsy_rows),
            "verdicts": verdict_counts,
            "mean_score": round(score_total / len(autopsy_rows), 1) if autopsy_rows else None,
        },
        "arena": {
            "runs": len(arena_rows),
            "grades": arena_grade,
            "mean_robustness": (
                round(statistics.fmean(robustness_values), 1) if robustness_values else None
            ),
        },
        "note": (
            "Every figure is a count over reports already persisted on this "
            "installation. An empty ledger means no runs yet, not a perfect score."
        ),
    }
