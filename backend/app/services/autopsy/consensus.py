"""Consensus engine: independent classifiers vote, one adjudicator decides.

The platform already ships a LightGBM model. Adding five deterministic
classifiers around it is not decoration - each answers a *different* question,
and the report shows where they agree and where they do not:

======================  ======================================================
structural              Does the container/provenance look tampered or packed?
capability              Does the code expose high-risk behaviour?
indicator               Do the extracted indicators look like hostile infra?
statistical             Are entropy/shape/obfuscation anomalous for this format?
signature               Do curated YARA rules or named tool markers match?
ml                      What does the existing PE model say (PE only)?
======================  ======================================================

The adjudicator is deliberately conservative:

* probabilities are weighted by both voter weight and voter confidence, so a
  low-confidence vote cannot drag the result around;
* agreement is measured as weighted spread, and reported separately from the
  verdict - a unanimous 0.05 is not the same as a split 0.05/0.95;
* **a critical deterministic finding sets a hard floor**. A model that says
  "benign" cannot clear an APK that can send SMS, read OTPs and draw overlays;
  the conflict is shown instead of being averaged away;
* every voter that abstains says so, and abstention lowers coverage rather than
  pretending to be a benign vote.

This is agreement-gated triage, not a claim of ground-truth accuracy.
"""
from __future__ import annotations

import math

from .common import SEVERITY_ORDER

VERDICT_BANDS = (
    (0.85, "MALICIOUS"),
    (0.62, "SUSPICIOUS"),
    (0.40, "INCONCLUSIVE"),
    (0.0, "BENIGN"),
)

VOTER_LABELS = {
    "structural": "Structural forensics",
    "capability": "Capability analysis",
    "indicator": "Indicator intelligence",
    "statistical": "Statistical anomaly",
    "signature": "Signature / YARA",
    "ml": "Sentinel model",
}

#: Named tooling/family markers visible as plain strings. A marker is a lead for
#: the signature voter, never an attribution: "mimikatz" appears in defensive
#: tools too, and a family name in a string is not proof of that family.
FAMILY_MARKERS: tuple[tuple[str, str], ...] = (
    ("meterpreter", "Meterpreter"),
    ("cobaltstrike", "Cobalt Strike"),
    ("cobalt strike", "Cobalt Strike"),
    ("beacon.dll", "Cobalt Strike beacon"),
    ("mimikatz", "Mimikatz"),
    ("sliver", "Sliver"),
    ("asyncrat", "AsyncRAT"),
    ("quasarrat", "QuasarRAT"),
    ("njrat", "njRAT"),
    ("remcos", "Remcos"),
    ("nanocore", ".NET NanoCore"),
    ("xmrig", "XMRig miner"),
    ("stratum+tcp", "Mining pool protocol"),
    ("metasploit", "Metasploit"),
    ("msfvenom", "Metasploit payload"),
    ("frida", "Frida instrumentation"),
    ("xposed", "Xposed framework"),
    ("magisk", "Magisk"),
    ("cerberus", "Cerberus Android banker"),
    ("anubis", "Anubis Android banker"),
    ("ermac", "Ermac Android banker"),
    ("sedkit", "SEDKit Android banker"),
    ("octo", "Octo Android banker"),
    ("hydra", "Hydra Android banker"),
    ("spynote", "SpyNote RAT"),
    ("ahmyth", "AhMyth RAT"),
    ("androrat", "AndroRAT"),
    ("sova", "SOVA Android banker"),
    ("sharkbot", "SharkBot Android banker"),
    ("xenomorph", "Xenomorph Android banker"),
    ("godfather", "GodFather Android banker"),
    ("revive", "Revive Android banker"),
)


def _clamp(value: float, low: float = 0.0, high: float = 1.0) -> float:
    return max(low, min(high, value))


def _vote_label(probability: float) -> str:
    if probability >= 0.75:
        return "MALICIOUS"
    if probability >= 0.5:
        return "SUSPICIOUS"
    if probability >= 0.25:
        return "LEAN BENIGN"
    return "BENIGN"


def _finding_weights(findings: list[dict], categories: set[str], scale: dict[str, float]) -> tuple[float, list[dict]]:
    total = 0.0
    used: list[dict] = []
    for finding in findings:
        if finding.get("category") not in categories:
            continue
        severity = finding.get("severity") or "INFO"
        if severity == "INFO":
            continue
        weight = scale.get(severity, 0.0) * float(finding.get("confidence") or 0.0)
        if weight <= 0:
            continue
        total += weight
        used.append(finding)
    used.sort(key=lambda row: (SEVERITY_ORDER.get(row.get("severity"), 4), -float(row.get("confidence") or 0)))
    return total, used


def _evidence(findings: list[dict], limit: int = 6) -> list[str]:
    out = []
    for finding in findings[:limit]:
        text = f"[{finding.get('severity')}] {finding.get('title')}"
        if finding.get("evidence"):
            text += f": {finding['evidence'][0]}"
        out.append(text)
    return out


# --------------------------------------------------------------------------- #
# voters
# --------------------------------------------------------------------------- #
def vote_structural(ctx: dict) -> dict:
    findings = ctx.get("findings") or []
    total, used = _finding_weights(
        findings,
        {"structure", "packing", "provenance", "certificate"},
        {"CRITICAL": 0.34, "HIGH": 0.18, "MEDIUM": 0.06, "LOW": 0.015},
    )
    probability = _clamp(0.03 + total)
    strong = sum(1 for f in used if (f.get("severity") in ("CRITICAL", "HIGH") and float(f.get("confidence") or 0) >= 0.8))
    coverage = 0.55 + 0.3 * min(1.0, strong / 2) + (0.1 if ctx.get("format_confidence", 0) >= 0.9 else 0.0)
    confidence = _clamp(coverage)
    notes = ""
    if ctx.get("format") == "unknown":
        notes = "Format was not recognised, so structural coverage is limited."
    return {
        "id": "structural",
        "label": VOTER_LABELS["structural"],
        "method": "Severity-weighted container, packing and provenance findings",
        "probability": round(probability, 3),
        "confidence": round(confidence, 3),
        "weight": 1.0,
        "vote": _vote_label(probability),
        "abstained": False,
        "evidence": _evidence(used),
        "notes": notes,
    }


def vote_capability(ctx: dict) -> dict:
    findings = ctx.get("findings") or []
    total, used = _finding_weights(
        findings,
        {"capability", "permission", "code", "document"},
        {"CRITICAL": 0.3, "HIGH": 0.155, "MEDIUM": 0.05, "LOW": 0.015},
    )
    probability = _clamp(0.02 + total)
    observed = sum(
        1
        for f in used
        if float(f.get("confidence") or 0) >= 0.8
        and f.get("category") in ("capability", "code", "document")
    )
    confidence = _clamp(0.42 + 0.13 * min(4, observed) + 0.1 * (1.0 if used else 0.0))
    return {
        "id": "capability",
        "label": VOTER_LABELS["capability"],
        "method": "Weighted high-risk API, permission and document behaviour",
        "probability": round(probability, 3),
        "confidence": round(confidence, 3),
        "weight": 1.0,
        "vote": _vote_label(probability),
        "abstained": False,
        "evidence": _evidence(used),
        "notes": "" if used else "No high-risk capability was observed; this is absence of evidence, not proof of safety.",
    }


_SUSPICIOUS_HOSTS = (
    "ngrok.",
    "trycloudflare.",
    "duckdns.org",
    "no-ip.",
    "hopto.org",
    "serveo.net",
    "pastebin.com",
    "discord.com/api/webhooks",
    "api.telegram.org",
    "t.me/",
    ".onion",
    "transfer.sh",
    "anonfiles.",
    "gofile.io",
)
_EXECUTABLE_URL_SUFFIXES = (
    ".exe",
    ".dll",
    ".scr",
    ".msi",
    ".apk",
    ".dex",
    ".jar",
    ".ps1",
    ".vbs",
    ".js",
    ".bat",
    ".cmd",
    ".sh",
    ".elf",
)


def vote_indicator(ctx: dict) -> dict:
    ioc_block = ctx.get("iocs") or {}
    deployable = ioc_block.get("iocs") or []
    secrets = ctx.get("secrets") or []
    strings = ctx.get("strings") or {}
    urls = list(dict.fromkeys((strings.get("urls") or []) + [
        row.get("value") for row in deployable if row.get("type") == "url"
    ]))
    score = 0.02
    evidence: list[str] = []

    secret_weights = {
        "private_key": 0.35,
        "aws_access_key": 0.28,
        "aws_secret_key": 0.3,
        "stripe_live_key": 0.35,
        "slack_token": 0.2,
        "basic_auth_url": 0.2,
        "jwt": 0.08,
        "google_api_key": 0.1,
        "firebase_url": 0.08,
    }
    for secret in secrets[:20]:
        weight = secret_weights.get(secret.get("type"), 0.05)
        score += weight
        evidence.append(f"secret: {secret.get('label') or secret.get('type')}")

    hostile_hosts = 0
    for url in urls[:200]:
        low = url.lower()
        if any(host in low for host in _SUSPICIOUS_HOSTS):
            hostile_hosts += 1
            score += 0.1
            evidence.append(f"hosting/relay infrastructure: {url[:120]}")
        host = low.split("://", 1)[-1].split("/", 1)[0]
        if host.replace(".", "").isdigit():
            score += 0.1
            evidence.append(f"raw IP URL: {url[:120]}")
        if any(low.split("?", 1)[0].endswith(suffix) for suffix in _EXECUTABLE_URL_SUFFIXES):
            score += 0.15
            evidence.append(f"executable download URL: {url[:120]}")

    deployable_count = len(deployable)
    if deployable_count >= 20:
        score += 0.12
        evidence.append(f"{deployable_count} deployable indicators")
    elif deployable_count >= 5:
        score += 0.05
        evidence.append(f"{deployable_count} deployable indicators")

    # DGA-ish domain shape: long consonant-heavy labels, many distinct domains.
    domains = [row.get("value", "") for row in deployable if row.get("type") == "domain"]
    random_like = 0
    for domain in domains[:100]:
        label = domain.split(".")[0]
        if len(label) < 10:
            continue
        vowels = sum(1 for char in label.lower() if char in "aeiou")
        digits = sum(1 for char in label if char.isdigit())
        if vowels / len(label) < 0.25 or digits >= 4:
            random_like += 1
    if random_like >= 3:
        score += min(0.2, 0.05 * random_like)
        evidence.append(f"{random_like} algorithmically-shaped domains")

    probability = _clamp(score)
    confidence = _clamp(0.4 + 0.045 * min(8, len(evidence)))
    if not evidence:
        confidence = 0.32
    return {
        "id": "indicator",
        "label": VOTER_LABELS["indicator"],
        "method": "Credential, URL/host and indicator-plausibility signals",
        "probability": round(probability, 3),
        "confidence": round(confidence, 3),
        "weight": 0.85,
        "vote": _vote_label(probability),
        "abstained": False,
        "evidence": evidence[:8],
        "notes": "A credential-shaped string can be a test fixture; an indicator is a lead, not attribution.",
    }


def _section(report: dict, key: str) -> dict:
    value = report.get(key)
    return value if isinstance(value, dict) else {}


def vote_statistical(ctx: dict) -> dict:
    fmt = ctx.get("format") or "unknown"
    report = ctx.get("report") or {}
    data = ctx.get("data") or b""
    score = 0.03
    evidence: list[str] = []
    coverage = 0.6

    def add(value: float, text: str) -> None:
        nonlocal score
        score += value
        evidence.append(text)

    if fmt in ("pe", "dotnet"):
        pe = _section(report, "pe")
        sections = pe.get("sections") or []
        max_section = max((s.get("entropy") or 0 for s in sections), default=0.0)
        if max_section > 7.5:
            add(0.18, f"maximum section entropy {max_section:.2f}")
        elif max_section > 7.2:
            add(0.08, f"high section entropy {max_section:.2f}")
        overlay = pe.get("overlay") or {}
        if overlay.get("present") and data and overlay.get("size", 0) / max(1, len(data)) > 0.2:
            add(0.12, f"overlay is {overlay.get('size', 0)} bytes")
        imports = sum(len(row.get("functions") or []) for row in pe.get("imports") or [])
        if imports < 10 and sections:
            add(0.08, f"only {imports} imports across {len(sections)} sections")
        coverage = 0.85
    if fmt == "dex":
        dex = _section(report, "dex")
        if (dex.get("entropy") or 0) > 6.9:
            add(0.14, f"DEX entropy {dex.get('entropy')}")
        if not dex.get("checksum_ok", True) or not dex.get("signature_ok", True):
            add(0.12, "DEX integrity header does not match its contents")
        coverage = 0.8
    elif fmt in ("apk", "aab"):
        apk = _section(report, "apk")
        dexes = apk.get("dex") or []
        if dexes:
            avg = sum(row.get("entropy") or 0 for row in dexes) / len(dexes)
            if avg > 6.9:
                add(0.12, f"average DEX entropy {avg:.2f}")
            elif avg > 6.4:
                add(0.05, f"elevated DEX entropy {avg:.2f}")
        assets = apk.get("assets") or {}
        high_entropy = assets.get("high_entropy") or []
        if high_entropy:
            add(min(0.18, 0.04 * len(high_entropy)), f"{len(high_entropy)} high-entropy asset(s)")
        arsc = apk.get("resources_arsc") or {}
        if (arsc.get("entropy") or 0) > 7.6:
            add(0.1, f"resources.arsc entropy {arsc['entropy']}")
        stats = apk.get("statistics") or {}
        if (stats.get("compression_ratio") or 1) < 0.08 and (stats.get("uncompressed_bytes") or 0) > 20_000_000:
            add(0.05, "extreme compression ratio")
        coverage = 0.85
    elif fmt in ("elf", "macho"):
        binary = _section(report, "binary")
        sections = binary.get("sections") or []
        max_section = max((s.get("entropy") or 0 for s in sections), default=0.0)
        if max_section > 7.4:
            add(0.15, f"maximum section entropy {max_section:.2f}")
        if (binary.get("packing") or {}).get("possible"):
            add(0.12, "format-specific packing indicators present")
        coverage = 0.8
    elif fmt == "script":
        script = _section(report, "script")
        obfuscation = script.get("obfuscation") or {}
        score_value = float(obfuscation.get("score") or 0)
        if score_value:
            add(min(0.32, score_value / 100 * 0.35), f"obfuscation score {score_value}/100")
        if len(script.get("decoded") or []) >= 2:
            add(0.1, f"{len(script.get('decoded'))} encoded blobs")
        coverage = 0.75
    elif fmt in ("pdf", "ole", "ooxml", "rtf"):
        document = _section(report, "document")
        if fmt == "pdf":
            streams = document.get("streams") or 0
            if streams > 200:
                add(0.06, f"{streams} PDF streams")
            if (document.get("features") or {}).get("objstm"):
                add(0.04, "object streams compress the object graph")
        if fmt == "ooxml":
            macro = document.get("macro") or {}
            if macro.get("present"):
                add(0.12, "macro project part present")
        coverage = 0.7
    else:
        if len(data) > 4096:
            from .common import entropy as _entropy, printable_ratio

            value = _entropy(data[: 8 * 1024 * 1024])
            printable = printable_ratio(data)
            if value > 7.6:
                add(0.15, f"file entropy {value:.2f}")
            if printable < 0.1:
                add(0.05, f"printable ratio {printable:.2f}")
        coverage = 0.4

    probability = _clamp(score)
    return {
        "id": "statistical",
        "label": VOTER_LABELS["statistical"],
        "method": f"Entropy, shape and obfuscation features for {fmt}",
        "probability": round(probability, 3),
        "confidence": round(_clamp(coverage), 3),
        "weight": 0.7,
        "vote": _vote_label(probability),
        "abstained": False,
        "evidence": evidence[:8],
        "notes": "Entropy detects packing and encryption; it does not distinguish a game asset from a payload.",
    }


def vote_signature(ctx: dict) -> dict:
    yara_matches = ctx.get("yara")
    yara_state = ctx.get("yara_state") or ""
    corpus = (ctx.get("string_corpus") or "")[:8 * 1024 * 1024]
    score = 0.02
    evidence: list[str] = []
    if yara_matches is None:
        # The engine could not run YARA. Absence is not evidence of benignity.
        return {
            "id": "signature",
            "label": VOTER_LABELS["signature"],
            "method": "Curated YARA rules and named tool markers",
            "probability": 0.0,
            "confidence": 0.0,
            "weight": 0.9,
            "vote": "ABSTAIN",
            "abstained": True,
            "evidence": [],
            "notes": yara_state or "YARA engine unavailable; signature evidence was not evaluated.",
        }

    if yara_matches:
        score += min(0.5, 0.22 + 0.08 * len(yara_matches))
        for match in yara_matches[:6]:
            meta = match.get("meta") or {}
            family = meta.get("family") or meta.get("description") or ""
            evidence.append(
                f"YARA {match.get('rule_name') or match.get('source_rule')}"
                + (f" ({family})" if family else "")
            )
    matched_markers: list[str] = []
    low = corpus.lower()
    for marker, label in FAMILY_MARKERS:
        if marker in low:
            matched_markers.append(label)
            if label not in matched_markers:
                pass
    matched_markers = list(dict.fromkeys(matched_markers))[:8]
    if matched_markers:
        score += min(0.3, 0.08 * len(matched_markers))
        evidence.extend(f"tool/family marker: {name}" for name in matched_markers[:5])
    if yara_matches:
        confidence = 0.82
    elif matched_markers:
        confidence = 0.58
    else:
        confidence = 0.5 if yara_state else 0.35
    return {
        "id": "signature",
        "label": VOTER_LABELS["signature"],
        "method": "Curated YARA rules plus named tooling/family markers",
        "probability": round(_clamp(score), 3),
        "confidence": round(confidence, 3),
        "weight": 0.9,
        "vote": _vote_label(score),
        "abstained": False,
        "evidence": evidence[:8],
        "notes": (
            "A string marker is a lead, not attribution - defensive tools contain these names too."
            if matched_markers and not yara_matches
            else ""
        ),
    }


def vote_ml(ctx: dict) -> dict:
    ml = ctx.get("ml")
    fmt = ctx.get("format") or ""
    if not ml:
        return {
            "id": "ml",
            "label": VOTER_LABELS["ml"],
            "method": "LightGBM EMBER-style PE model",
            "probability": 0.0,
            "confidence": 0.0,
            "weight": 0.9,
            "vote": "ABSTAIN",
            "abstained": True,
            "evidence": [],
            "notes": (
                "Model is PE-only; it abstains on non-PE formats rather than guessing."
                if fmt not in ("pe", "dotnet")
                else "No model result was supplied."
            ),
        }
    if not ml.get("available"):
        return {
            "id": "ml",
            "label": VOTER_LABELS["ml"],
            "method": "LightGBM EMBER-style PE model",
            "probability": 0.0,
            "confidence": 0.0,
            "weight": 0.9,
            "vote": "ABSTAIN",
            "abstained": True,
            "evidence": [],
            "notes": ml.get("reason") or "model unavailable",
        }
    verdict = ml.get("verdict") or {}
    if verdict.get("coverage_withheld"):
        return {
            "id": "ml",
            "label": VOTER_LABELS["ml"],
            "method": "LightGBM EMBER-style PE model",
            "probability": 0.0,
            "confidence": 0.0,
            "weight": 0.9,
            "vote": "ABSTAIN",
            "abstained": True,
            "evidence": [],
            "notes": verdict.get("coverage_reason")
            or "model withheld a verdict because it did not see enough of the file",
        }
    probability = ml.get("calibrated_probability")
    if probability is None:
        probability = ml.get("probability")
    if probability is None:
        probability = 0.5
    probability = _clamp(float(probability))
    confidence = _clamp(float(verdict.get("confidence") or 0.5))
    top = (ml.get("top_features") or [])[:3]
    evidence = [
        f"{row.get('description') or row.get('group')}: {row.get('direction')} ({row.get('contribution')})"
        for row in top
    ]
    return {
        "id": "ml",
        "label": VOTER_LABELS["ml"],
        "method": "LightGBM EMBER-style PE model",
        "probability": round(probability, 3),
        "confidence": round(confidence, 3),
        "weight": 0.9,
        "vote": _vote_label(probability),
        "abstained": False,
        "evidence": evidence,
        "notes": f"Model label: {verdict.get('label') or 'unknown'}; model sees PE features only.",
    }


# --------------------------------------------------------------------------- #
# adjudication
# --------------------------------------------------------------------------- #
def _weighted_mean(voters: list[dict]) -> float:
    total_weight = sum(v["weight"] * max(0.05, v["confidence"]) for v in voters)
    if total_weight <= 0:
        return 0.0
    return sum(
        v["probability"] * v["weight"] * max(0.05, v["confidence"]) for v in voters
    ) / total_weight


def _agreement(voters: list[dict], mean: float) -> float:
    total_weight = sum(v["weight"] for v in voters)
    if total_weight <= 0:
        return 0.0
    variance = sum(v["weight"] * (v["probability"] - mean) ** 2 for v in voters) / total_weight
    # 2*sqrt(variance) maps a 0/1 split to 0 agreement and unanimity to 1.
    return _clamp(1.0 - 2.0 * math.sqrt(max(0.0, variance)))


def _critical_floor(findings: list[dict]) -> tuple[float, list[dict]]:
    critical = [
        f
        for f in findings
        if f.get("severity") == "CRITICAL"
        and float(f.get("confidence") or 0) >= 0.8
        and f.get("category") in ("capability", "permission", "provenance", "document", "code")
    ]
    high = [
        f
        for f in findings
        if f.get("severity") == "HIGH"
        and float(f.get("confidence") or 0) >= 0.85
        and f.get("category") in ("capability", "permission", "provenance", "document", "code")
    ]
    if len(critical) >= 2:
        return 0.95, critical[:4]
    if critical:
        return 0.86, critical[:3]
    if len(high) >= 5:
        return 0.86, high[:4]
    if len(high) >= 3:
        return 0.74, high[:4]
    if len(high) >= 2:
        # Two independent high-confidence behaviours (JavaScript plus an
        # automatic action, a download plus an execution) are a chain, not two
        # unrelated observations. The floor is SUSPICIOUS, not MALICIOUS:
        # there is still a legitimate explanation available.
        return 0.64, high[:3]
    return 0.0, []


def adjudicate(ctx: dict) -> dict:
    """Run every voter and return the consensus block for the report."""
    voters = [
        vote_structural(ctx),
        vote_capability(ctx),
        vote_indicator(ctx),
        vote_statistical(ctx),
        vote_signature(ctx),
        vote_ml(ctx),
    ]
    active = [v for v in voters if not v.get("abstained")]
    coverage = round(len(active) / len(voters), 3)
    mean = _weighted_mean(active)
    agreement = _agreement(active, mean)

    floor, floor_findings = _critical_floor(ctx.get("findings") or [])
    overridden = False
    if floor > mean:
        mean = floor
        overridden = True

    verdict = next(label for threshold, label in VERDICT_BANDS if mean >= threshold)
    confidence = _clamp(agreement * (0.55 + 0.45 * coverage))
    if overridden:
        # The verdict is driven by deterministic evidence; agreement still
        # describes the classifiers, but it must not be presented as the reason
        # the verdict is high.
        confidence = max(confidence, 0.8)

    disagreements: list[dict] = []
    for index, first in enumerate(active):
        for second in active[index + 1 :]:
            if (
                abs(first["probability"] - second["probability"]) >= 0.4
                and first["confidence"] >= 0.5
                and second["confidence"] >= 0.5
            ):
                disagreements.append(
                    {
                        "left": first["id"],
                        "right": second["id"],
                        "delta": round(abs(first["probability"] - second["probability"]), 3),
                        "detail": f"{first['label']} {first['probability']:.2f} vs {second['label']} {second['probability']:.2f}",
                    }
                )

    reasons: list[str] = []
    if overridden:
        reasons.append(
            "Deterministic critical evidence sets a floor of "
            f"{floor:.2f}: "
            + "; ".join(f.get("title", "") for f in floor_findings[:3])
        )
    reasons.append(
        f"Weighted consensus of {len(active)} active classifiers is {mean:.2f}"
        + (f"; agreement {agreement:.2f}, coverage {coverage:.0%}" if active else "")
    )
    if disagreements:
        reasons.append(
            f"{len(disagreements)} classifier pair(s) disagree by at least 0.40; see disagreements."
        )
    abstained = [v["id"] for v in voters if v.get("abstained")]
    if abstained:
        reasons.append(f"Abstained: {', '.join(abstained)}. Coverage is reduced accordingly.")

    caveats: list[str] = []
    if any(v["id"] == "ml" and v.get("abstained") for v in voters):
        caveats.append("The PE model did not vote for this format; no model opinion is implied.")
    if ctx.get("budget_hit"):
        caveats.append("The analysis budget expired; some sections were not examined in full.")
    if ctx.get("format") in ("unknown", "archive", "text"):
        caveats.append("This format has no dedicated behavioural analyser; verdict rests on generic evidence.")
    if any("encrypted" in str(f.get("title", "")).lower() for f in ctx.get("findings") or []):
        caveats.append("Encrypted content limits inspection; a clean result is partial.")
    caveats.append("Consensus is triage, not a guarantee. Absence of evidence is not proof of safety.")

    return {
        "engine": "smahg.autopsy.consensus/v1",
        "verdict": verdict,
        "probability": round(_clamp(mean), 3),
        "score": int(round(_clamp(mean) * 100)),
        "confidence": round(confidence, 3),
        "agreement": round(agreement, 3),
        "coverage": coverage,
        "dissent": bool(disagreements),
        "overridden_by_evidence": overridden,
        "floor": round(floor, 3),
        "floor_findings": [f.get("id") for f in floor_findings],
        "reasons": reasons,
        "disagreements": disagreements[:8],
        "caveats": caveats,
        "voters": voters,
        "method": "weighted confidence x agreement; critical deterministic evidence is a floor, never averaged away",
    }
