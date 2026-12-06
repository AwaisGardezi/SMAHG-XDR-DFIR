"""Cross-source evidence adjudication — the Confidence Envelope.

Every mainstream verdict is a *point estimate*. VirusTotal prints "62/70",
any.run prints a threat level, a SIEM prints a risk score — one number,
presented as though the evidence behind it were equally strong in every case.
It is not. A sample with forty YARA hits and a completed detonation is not the
same claim as a sample with one generic rule and a sandbox that never booted,
yet both can print "85 / Critical".

This module computes the missing half: how far the score can be trusted, where
independent pillars agree, where they contradict each other, and which single
piece of evidence is holding the verdict up.

It is deterministic. No model, no sampling, no randomness: the same evidence
always produces the same envelope, and a reviewer can recompute any number here
by hand from the report they were given.

Three products
--------------
``claims``
    Each material hypothesis (execution, persistence, C2, impact, credential
    access, evasion) graded by how many *independent* pillars support it and
    flagged when a pillar contradicts it.

``gaps`` / ``contradictions``
    Named missing evidence and cross-source conflicts. Every entry carries the
    reason it matters and the concrete action that would close it, so the
    envelope is a work queue rather than a criticism.

``counterfactual``
    Leave-one-pillar-out recomputation of the risk score. This is what makes
    the envelope actionable: it names the load-bearing pillar and shows whether
    the verdict survives losing it.

Why this matters for a DFIR platform
------------------------------------
Attribution and containment decisions are made on *confidence*, not on score.
"Critical, but 41 % of the evidence is inferred and the sandbox never observed
a network connection even though the binary embeds nine C2 URLs" is a
different operational instruction from "Critical, corroborated by four
independent pillars." The platform already separates observed / inferred /
unknown per datum; this module does the same for the verdict as a whole.
"""

from __future__ import annotations

import re
from typing import Any, Iterable

from .risk import level_for, verdict_for

# --------------------------------------------------------------------------- #
# vocabulary
# --------------------------------------------------------------------------- #

#: The independent evidence pillars. "Independent" is the point: two signals
#: from the same pillar are one observation, not corroboration.
PILLARS: tuple[str, ...] = (
    "static",
    "yara",
    "intel",
    "behaviour",
    "network",
    "persistence",
    "ml",
)

PILLAR_LABELS: dict[str, str] = {
    "static": "Static structure",
    "yara": "YARA signature",
    "intel": "External intelligence",
    "behaviour": "Detonation telemetry",
    "network": "Network indicators",
    "persistence": "Persistence artifacts",
    "ml": "ML sentinel",
}

TIER_CORROBORATED = "CORROBORATED"
TIER_SINGLE = "SINGLE_SOURCE"
TIER_CONTRADICTED = "CONTRADICTED"
TIER_UNVERIFIED = "UNVERIFIED"

#: Severity → points deducted from the confidence score for a contradiction.
#: A contradiction is worse than an absence: absence lowers confidence, a
#: contradiction says one of two pieces of evidence is *wrong*.
_CONTRADICTION_COST = {"HIGH": 12, "MEDIUM": 8, "LOW": 4}

#: Severity → points deducted for a gap.
_GAP_COST = {"HIGH": 10, "MEDIUM": 6, "LOW": 3}

_GRADES = (
    (85, "A", "Corroborated"),
    (70, "B", "Supported"),
    (55, "C", "Provisional"),
    (0, "D", "Weak"),
)

# Keyword families used to read intent out of rule names, families and
# descriptions. Deterministic string matching — no inference, no model.
_KEYWORDS: dict[str, tuple[str, ...]] = {
    "persistence": (
        "persist", "autorun", "run key", "runkey", "startup", "startup folder",
        "service", "scheduled task", "schtask", "registry run", "boot",
    ),
    "c2": (
        "c2", "beacon", "botnet", "backdoor", "implant", "rat", "remote access",
        "tor", "irc", "callback", "command and control", "cobalt", "meterpreter",
    ),
    "impact": (
        "ransom", "wcry", "wannacry", "crypt", "wipe", "destruct", "locker",
        "encrypt", "shadow cop", "mbr",
    ),
    "credential": (
        "stealer", "credential", "keylog", "password", "browser", "wallet",
        "mimikatz", "lsass", "cookie", "token grab",
    ),
    "evasion": (
        "packer", "packed", "upx", "obfusc", "anti-vm", "antivm", "anti-debug",
        "sandbox", "evasion", "guard", "sleep", "stall", "delay",
    ),
    "injection": (
        "inject", "hollow", "process replacement", "apc", "thread execution",
        "t1055", "reflective",
    ),
}

#: Detection names that assert process injection (used for the injection
#: contradiction: a claim of injection with no process telemetry is a claim
#: about a guest that was never observed).
_INJECTION_HINTS = ("inject", "hollow", "t1055", "apc", "process replacement")


# --------------------------------------------------------------------------- #
# small readers
# --------------------------------------------------------------------------- #


def _as_dict(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def _as_list(value: Any) -> list:
    return value if isinstance(value, list) else []


def _text(value: Any) -> str:
    return value if isinstance(value, str) else ""


def _blob(*parts: Any) -> str:
    """Join rule names / descriptions into one lowercase haystack."""
    out: list[str] = []
    for part in parts:
        if isinstance(part, str):
            out.append(part)
        elif isinstance(part, (list, tuple)):
            out.extend(str(p) for p in part if p)
    return " ".join(out).lower()


def _hits(haystack: str, family: str) -> list[str]:
    """Keyword hits for one family, in declaration order (deterministic).

    Matched on word boundaries, not as substrings. Substring matching made
    ``rat`` fire on ``generate`` and ``c2`` fire on hex fragments, which turned
    ordinary rule descriptions into C2 evidence — the exact false-corroboration
    this module exists to prevent.
    """
    found: list[str] = []
    for kw in _KEYWORDS.get(family, ()):
        pattern = r"(?<![a-z0-9])" + re.escape(kw) + r"(?![a-z0-9])"
        if re.search(pattern, haystack):
            found.append(kw)
    return found


def _counts(report: dict) -> dict[str, int]:
    behaviour = _as_dict(report.get("behaviour"))
    raw = _as_dict(behaviour.get("counts"))
    return {
        key: int(raw.get(key) or 0)
        for key in ("process", "network", "file", "registry", "persistence", "other")
    }


def _ioc_counts(report: dict) -> dict[str, int]:
    raw = _as_dict(_as_dict(report.get("iocs")).get("by_type"))
    return {str(k): int(v or 0) for k, v in raw.items()}


def _severity_rank(value: Any) -> int:
    return {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}.get(
        str(value or "").upper(), 0
    )


def _run_state(report: dict) -> tuple[bool, str, int]:
    """(observed, status, duration_ms) for the detonation attached to a report."""
    behaviour = _as_dict(report.get("behaviour"))
    run = _as_dict(behaviour.get("run"))
    observed = bool(behaviour.get("observed")) and bool(run)
    status = str(run.get("status") or ("NOT_RUN" if not observed else "UNKNOWN")).upper()
    try:
        duration = int(run.get("duration_ms") or 0)
    except (TypeError, ValueError):
        duration = 0
    return observed, status, duration


# --------------------------------------------------------------------------- #
# claim adjudication
# --------------------------------------------------------------------------- #


def _supports(report: dict) -> dict[str, list[dict]]:
    """Evidence atoms per claim, each tagged with the pillar it came from.

    An atom is ``{"pillar": ..., "detail": ...}``. The pillar tag is what makes
    corroboration measurable: three atoms from ``behaviour`` are one
    observation, while one atom from ``behaviour`` plus one from ``intel`` are
    two independent sources agreeing.
    """
    static = _as_dict(report.get("static"))
    yara = _as_list(report.get("yara"))
    detections = _as_list(report.get("detections"))
    attack = _as_list(report.get("attack"))
    intel = _as_list(report.get("intelligence"))
    ml = _as_dict(report.get("ml"))
    iocs = _ioc_counts(report)
    counts = _counts(report)
    observed, run_status, duration_ms = _run_state(report)

    yara_blob = _blob(
        [m.get("rule_name") for m in yara if isinstance(m, dict)],
        [m.get("family") for m in yara if isinstance(m, dict)],
        [m.get("description") for m in yara if isinstance(m, dict)],
    )
    det_blob = _blob(
        [d.get("name") for d in detections if isinstance(d, dict)],
        [d.get("technique_id") for d in detections if isinstance(d, dict)],
        [d.get("description") for d in detections if isinstance(d, dict)],
    )
    intel_blob = _blob(
        [str(_as_dict(i.get("relationships")).get("signature")) for i in intel if isinstance(i, dict)],
        [str(c) for i in intel if isinstance(i, dict) for c in _as_list(i.get("categories"))],
    )
    imports = _blob(_as_list(static.get("suspicious_imports")))
    packer = _as_dict(static.get("packer"))

    atoms: dict[str, list[dict]] = {
        "malicious_intent": [],
        "execution": [],
        "persistence": [],
        "c2": [],
        "impact": [],
        "credential": [],
        "evasion": [],
    }

    # --- malicious intent ----------------------------------------------------
    # Deliberately NOT satisfied by "this is a PE file". Every executable is one;
    # counting that as evidence would let any binary corroborate itself. Only a
    # source that asserts *malice* contributes here.
    strong_rules = [m for m in yara if isinstance(m, dict) and _severity_rank(m.get("severity")) >= 3]
    if strong_rules:
        atoms["malicious_intent"].append(
            {"pillar": "yara", "detail": f"{len(strong_rules)} rule(s) at HIGH or above matched"}
        )
    elif yara:
        atoms["malicious_intent"].append(
            {"pillar": "yara", "detail": f"{len(yara)} low-severity rule(s) matched"}
        )
    if any(
        str(_as_dict(i).get("verdict") or "").lower() == "malicious"
        for i in intel
        if isinstance(i, dict)
    ):
        atoms["malicious_intent"].append(
            {"pillar": "intel", "detail": "external provider labels the sample malicious"}
        )
    if _as_dict(ml.get("verdict")).get("label", "").lower() == "malicious":
        atoms["malicious_intent"].append(
            {"pillar": "ml", "detail": "sentinel classified the image malicious"}
        )
    if any(_severity_rank(_as_dict(d).get("severity")) >= 3 for d in detections if isinstance(d, dict)):
        atoms["malicious_intent"].append(
            {"pillar": "behaviour", "detail": "a HIGH-severity detection fired"}
        )

    # --- execution -----------------------------------------------------------
    # Only telemetry can support this. Static structure says the file *can* run;
    # only the guest can say that it *did*. That is why this claim is normally
    # single-source, and why the tier is worth showing rather than hiding.
    if counts["process"]:
        atoms["execution"].append(
            {"pillar": "behaviour", "detail": f"{counts['process']} process event(s) observed"}
        )
    elif observed and run_status == "COMPLETED":
        atoms["execution"].append(
            {"pillar": "behaviour", "detail": "detonation completed but observed no process"}
        )

    # --- persistence ---------------------------------------------------------
    if counts["registry"] or counts["persistence"]:
        atoms["persistence"].append(
            {
                "pillar": "behaviour",
                "detail": (
                    f"{counts['registry']} registry write(s), "
                    f"{counts['persistence']} persistence-class event(s)"
                ),
            }
        )
    persist_kw = _hits(yara_blob, "persistence")
    if persist_kw:
        atoms["persistence"].append(
            {"pillar": "yara", "detail": "rule intent: " + ", ".join(persist_kw[:3])}
        )
    if "persist" in det_blob or "run key" in det_blob or "startup" in det_blob:
        atoms["persistence"].append(
            {"pillar": "behaviour", "detail": "detection asserts an autostart mechanism"}
        )
    if iocs.get("registry_path"):
        atoms["persistence"].append(
            {"pillar": "static", "detail": f"{iocs['registry_path']} registry path indicator(s)"}
        )
    if any(k in imports for k in ("regsetvalue", "createservice", "regcreatekey")):
        atoms["persistence"].append(
            {"pillar": "static", "detail": "imports capable of writing autostart state"}
        )

    # --- C2 ------------------------------------------------------------------
    if counts["network"]:
        atoms["c2"].append(
            {"pillar": "behaviour", "detail": f"{counts['network']} network event(s) observed"}
        )
    network_iocs = iocs.get("url", 0) + iocs.get("domain", 0) + iocs.get("ip", 0) + iocs.get("network_endpoint", 0)
    if network_iocs >= 3:
        # Deliberately weak: these were carved out of the image, not observed on
        # the wire. A benign downloader embeds URLs too, so this atom alone can
        # never make the C2 claim corroborated — it needs a second pillar.
        atoms["c2"].append(
            {
                "pillar": "network",
                "detail": f"{network_iocs} indicator(s) carved from the image (not observed on the wire)",
            }
        )
    c2_kw = _hits(yara_blob, "c2")
    if c2_kw:
        atoms["c2"].append(
            {"pillar": "yara", "detail": "rule intent: " + ", ".join(c2_kw[:3])}
        )
    if _hits(intel_blob, "c2"):
        atoms["c2"].append(
            {"pillar": "intel", "detail": "external intelligence names C2 capability"}
        )
    if "t1071" in det_blob or "t1571" in det_blob or "beacon" in det_blob:
        atoms["c2"].append(
            {"pillar": "behaviour", "detail": "detection asserts application-layer C2"}
        )

    # --- impact --------------------------------------------------------------
    high_file = 0
    for bucket in ("file",):
        for event in _as_list(_as_dict(_as_dict(report.get("behaviour")).get("events")).get(bucket)):
            if _severity_rank(_as_dict(event).get("severity")) >= 3:
                high_file += 1
    if high_file >= 3:
        atoms["impact"].append(
            {"pillar": "behaviour", "detail": f"{high_file} high-severity file operation(s)"}
        )
    impact_kw = _hits(yara_blob, "impact")
    if impact_kw:
        atoms["impact"].append(
            {"pillar": "yara", "detail": "rule intent: " + ", ".join(impact_kw[:3])}
        )
    if "t1486" in det_blob or "t1490" in det_blob or "ransom" in det_blob:
        atoms["impact"].append(
            {"pillar": "behaviour", "detail": "detection asserts destructive impact"}
        )

    # --- credential access ---------------------------------------------------
    cred_events = 0
    for bucket in ("file", "other"):
        for event in _as_list(_as_dict(_as_dict(report.get("behaviour")).get("events")).get(bucket)):
            target = _text(_as_dict(event).get("target")).lower()
            if any(k in target for k in ("login", "credential", "password", "token", "cookies", "wallet")):
                cred_events += 1
    if cred_events:
        atoms["credential"].append(
            {"pillar": "behaviour", "detail": f"{cred_events} credential-bearing file access(es)"}
        )
    cred_kw = _hits(yara_blob, "credential")
    if cred_kw:
        atoms["credential"].append(
            {"pillar": "yara", "detail": "rule intent: " + ", ".join(cred_kw[:3])}
        )
    if any(k in imports for k in ("getasynckeystate", "keybd_event", "getclipboarddata", "minidumpwritedump")):
        atoms["credential"].append(
            {"pillar": "static", "detail": "imports capable of keylogging or memory dumping"}
        )
    if "t1056" in det_blob or "t1555" in det_blob or "credential" in det_blob:
        atoms["credential"].append(
            {"pillar": "behaviour", "detail": "detection asserts credential collection"}
        )

    # --- evasion -------------------------------------------------------------
    if packer.get("upx") or packer.get("possible"):
        atoms["evasion"].append(
            {"pillar": "static", "detail": "packer or high-entropy packing indicators"}
        )
    evasion_kw = _hits(yara_blob, "evasion")
    if evasion_kw:
        atoms["evasion"].append(
            {"pillar": "yara", "detail": "rule intent: " + ", ".join(evasion_kw[:3])}
        )
    if observed and run_status == "COMPLETED" and counts["process"] == 0:
        atoms["evasion"].append(
            {"pillar": "behaviour", "detail": "detonation completed without observing a process"}
        )
    if any(_hits(_text(a.get("tactic")), "evasion") for a in attack if isinstance(a, dict)):
        atoms["evasion"].append(
            {"pillar": "behaviour", "detail": "ATT&CK defence-evasion tactic mapped"}
        )

    return atoms


_CLAIMS: tuple[dict[str, str], ...] = (
    {
        "id": "malicious_intent",
        "claim": "The sample is malicious",
        "weight": "high",
    },
    {
        "id": "execution",
        "claim": "The sample executed on the guest",
        "weight": "high",
    },
    {
        "id": "persistence",
        "claim": "The sample establishes persistence",
        "weight": "high",
    },
    {
        "id": "c2",
        "claim": "The sample communicates with attacker-controlled infrastructure",
        "weight": "high",
    },
    {
        "id": "impact",
        "claim": "The sample causes destructive or disruptive impact",
        "weight": "high",
    },
    {
        "id": "credential",
        "claim": "The sample collects credentials or session material",
        "weight": "medium",
    },
    {
        "id": "evasion",
        "claim": "The sample evades analysis or detection",
        "weight": "medium",
    },
)


def _claim_entries(atoms: dict[str, list[dict]], contradicted: set[str]) -> list[dict]:
    entries: list[dict] = []
    for spec in _CLAIMS:
        key = spec["id"]
        supports = atoms.get(key) or []
        pillars = sorted({s["pillar"] for s in supports})
        if not supports:
            tier = TIER_UNVERIFIED
        elif key in contradicted:
            tier = TIER_CONTRADICTED
        elif len(pillars) >= 2:
            tier = TIER_CORROBORATED
        else:
            tier = TIER_SINGLE
        entries.append(
            {
                "id": key,
                "claim": spec["claim"],
                "weight": spec["weight"],
                "tier": tier,
                "pillar_count": len(pillars),
                "pillars": pillars,
                "supports": supports,
                "rationale": _rationale(tier, pillars),
            }
        )
    return entries


def _rationale(tier: str, pillars: list[str]) -> str:
    if tier == TIER_CORROBORATED:
        return f"{len(pillars)} independent pillars agree: {', '.join(PILLAR_LABELS.get(p, p) for p in pillars)}."
    if tier == TIER_SINGLE:
        label = PILLAR_LABELS.get(pillars[0], pillars[0]) if pillars else "one source"
        return f"Only {label} supports this claim — one source is not corroboration."
    if tier == TIER_CONTRADICTED:
        return "Evidence for this claim conflicts with another pillar; see contradictions."
    return "No pillar supports this claim, so it is not asserted."


# --------------------------------------------------------------------------- #
# contradictions and gaps
# --------------------------------------------------------------------------- #


def _contradictions(report: dict) -> list[dict]:
    """Cross-source conflicts. Each returns the claim it undermines."""
    out: list[dict] = []
    counts = _counts(report)
    iocs = _ioc_counts(report)
    observed, run_status, duration_ms = _run_state(report)
    verdict = _as_dict(report.get("verdict"))
    yara = _as_list(report.get("yara"))
    detections = _as_list(report.get("detections"))
    intel = _as_list(report.get("intelligence"))
    ml = _as_dict(report.get("ml"))

    network_iocs = iocs.get("url", 0) + iocs.get("domain", 0) + iocs.get("ip", 0) + iocs.get("network_endpoint", 0)

    # 1. Embedded network infrastructure, silent detonation.
    if observed and run_status == "COMPLETED" and counts["network"] == 0 and network_iocs >= 3:
        out.append(
            {
                "id": "network_silent",
                "claim": "c2",
                "severity": "HIGH",
                "title": "Network silence despite embedded infrastructure",
                "detail": (
                    f"The image embeds {network_iocs} network indicator(s) but the "
                    "completed detonation recorded no network activity."
                ),
                "means": (
                    "Either the sample gated execution on an environment check and "
                    "never reached its network stage, or the guest had no egress. "
                    "The C2 claim is unproven either way."
                ),
                "resolve": (
                    "Re-run with the capture interface verified and DNS pointed at the "
                    "platform sinkhole; confirm the guest resolved a canary host."
                ),
            }
        )

    # 2. Injection asserted without process telemetry.
    det_blob = _blob([d.get("name") for d in detections if isinstance(d, dict)])
    if any(h in det_blob for h in _INJECTION_HINTS) and counts["process"] == 0:
        out.append(
            {
                "id": "injection_without_processes",
                "claim": "execution",
                "severity": "HIGH",
                "title": "Injection asserted with no process telemetry",
                "detail": (
                    "A detection asserts process injection, but the detonation recorded "
                    "zero process events."
                ),
                "means": (
                    "The claim is inferred from static structure or rule text, not "
                    "observed. Reporting it as observed would overstate the evidence."
                ),
                "resolve": "Attach a detonation with Sysmon process creation enabled.",
            }
        )

    # 3. Persistence asserted without artifacts.
    if (
        ("run key" in det_blob or "startup" in det_blob or "persist" in det_blob)
        and counts["registry"] == 0
        and counts["persistence"] == 0
        and not iocs.get("registry_path")
    ):
        out.append(
            {
                "id": "persistence_without_artifacts",
                "claim": "persistence",
                "severity": "HIGH",
                "title": "Persistence asserted without an artifact",
                "detail": "A persistence detection exists, but no registry write or autostart artifact was captured.",
                "means": "The mechanism is claimed, not evidenced. Containment should not assume an autostart entry exists.",
                "resolve": "Capture registry telemetry during detonation, or accept the claim as inferred.",
            }
        )

    # 4. External label with no local corroboration.
    intel_malicious = any(
        str(_as_dict(i).get("verdict") or "").lower() in ("malicious", "known")
        for i in intel
        if isinstance(i, dict)
    )
    if intel_malicious and not yara and not detections and counts["process"] == 0:
        out.append(
            {
                "id": "intel_only",
                "claim": "execution",
                "severity": "MEDIUM",
                "title": "External label without local corroboration",
                "detail": "An external source labels the sample, but no local pillar reproduced a finding.",
                "means": "The verdict rests entirely on someone else's analysis of the same bytes.",
                "resolve": "Re-derive locally with the full rule set, or detonate to obtain independent evidence.",
            }
        )

    # 5. Verdict says benign while a critical rule fired.
    risk_verdict = str(verdict.get("verdict") or "").upper()
    critical_rules = [m for m in yara if isinstance(m, dict) and _severity_rank(m.get("severity")) >= 4]
    if risk_verdict == "BENIGN" and critical_rules:
        out.append(
            {
                "id": "benign_vs_critical_rule",
                "claim": "execution",
                "severity": "HIGH",
                "title": "Benign verdict against a critical rule match",
                "detail": f"{len(critical_rules)} CRITICAL rule(s) matched while the aggregate verdict is BENIGN.",
                "means": "The scoring model and the rule set disagree. One of them is wrong about this sample.",
                "resolve": "Review the matched rules and the scoring contributions; re-derive after correction.",
            }
        )

    # 6. ML and rules disagree.
    ml_label = str(_as_dict(ml.get("verdict")).get("label") or "").lower()
    ml_probability = _as_dict(ml.get("verdict")).get("calibrated_probability")
    if ml_label == "benign" and critical_rules:
        out.append(
            {
                "id": "ml_vs_rules",
                "claim": "execution",
                "severity": "MEDIUM",
                "title": "Model and rules disagree",
                "detail": (
                    "The ML sentinel classified the image benign"
                    + (f" ({float(ml_probability):.2f})" if isinstance(ml_probability, (int, float)) else "")
                    + " while a CRITICAL rule matched."
                ),
                "means": "The model's feature space does not cover what the rule detects. Treat the rule as the stronger signal.",
                "resolve": "Retrain or recalibrate the model against this family, or widen the feature set.",
            }
        )

    # 7. Dwell too short for the claimed behaviour.
    if observed and run_status == "COMPLETED" and 0 < duration_ms < 20_000 and counts["network"]:
        out.append(
            {
                "id": "short_dwell",
                "claim": "c2",
                "severity": "MEDIUM",
                "title": "Dwell shorter than the claimed behaviour",
                "detail": f"The run completed in {duration_ms / 1000:.1f}s yet reports network activity.",
                "means": "Beaconing and multi-stage chains need time. A short window under-samples them.",
                "resolve": "Re-run with a longer execution budget to observe the full chain.",
            }
        )

    return out


def _gaps(report: dict) -> list[dict]:
    """Missing evidence, ordered by how much it would change the verdict."""
    out: list[dict] = []
    counts = _counts(report)
    observed, run_status, duration_ms = _run_state(report)
    static = _as_dict(report.get("static"))
    yara = _as_list(report.get("yara"))
    detections = _as_list(report.get("detections"))
    attack = _as_list(report.get("attack"))
    intel = _as_list(report.get("intelligence"))
    ml = _as_dict(report.get("ml"))
    packer = _as_dict(static.get("packer"))

    if not observed:
        behaviour = _as_dict(report.get("behaviour"))
        reason = _text(behaviour.get("skipped_reason")) or "no detonation was attached to this analysis"
        out.append(
            {
                "id": "behaviour_unobserved",
                "severity": "HIGH",
                "title": "No detonation evidence",
                "detail": reason,
                "impact": "Behavioural scoring falls back to string inference, which describes what the bytes *could* do, not what the sample *did*.",
                "remediation": "Queue a detonation on a host with at least 2 GB free RAM.",
            }
        )
    elif run_status not in ("COMPLETED",):
        out.append(
            {
                "id": "behaviour_incomplete",
                "severity": "HIGH",
                "title": f"Detonation ended {run_status.lower()}",
                "detail": "The run did not reach a completed state, so its telemetry is partial.",
                "impact": "Any behaviour-derived points are lower bounds, not measurements.",
                "remediation": "Re-run the sample and confirm the guest agent reported back.",
            }
        )

    if observed and counts["network"] == 0:
        out.append(
            {
                "id": "network_uncaptured",
                "severity": "MEDIUM",
                "title": "No network telemetry",
                "detail": "The detonation recorded zero network events.",
                "impact": "C2, exfiltration and download behaviour cannot be distinguished from a sample that simply stayed quiet.",
                "remediation": "Verify the capture interface and guest DNS before the next run.",
            }
        )

    if not intel:
        out.append(
            {
                "id": "intel_missing",
                "severity": "MEDIUM",
                "title": "No external intelligence",
                "detail": "No provider returned a record for this hash.",
                "impact": "Attribution and family naming rest on local rules alone.",
                "remediation": "Add a VirusTotal or MISP provider key, or submit the hash upstream.",
            }
        )

    if packer.get("upx") or packer.get("possible"):
        out.append(
            {
                "id": "static_obfuscated",
                "severity": "MEDIUM",
                "title": "Static evidence is obfuscated",
                "detail": "Packing or high entropy hides imports and strings.",
                "impact": "Static and string-derived findings understate the sample; absence of a string proves nothing here.",
                "remediation": "Unpack in the sandbox and re-analyse the dumped image.",
            }
        )

    if not attack:
        out.append(
            {
                "id": "no_attack_mapping",
                "severity": "MEDIUM",
                "title": "No ATT&CK mapping",
                "detail": "No technique was mapped for this analysis.",
                "impact": "Coverage gaps against the technique set cannot be assessed.",
                "remediation": "Confirm the detection rules that feed the mapper fired, or map the behaviour manually.",
            }
        )

    if not detections:
        out.append(
            {
                "id": "no_detections",
                "severity": "MEDIUM",
                "title": "No behavioural detections",
                "detail": "The rule engine produced no detection for this sample.",
                "impact": "Findings are signature-only, which is brittle against repacking.",
                "remediation": "Review Sigma coverage for the mapped techniques.",
            }
        )

    if len(yara) <= 2 and all(_severity_rank(m.get("severity")) <= 2 for m in yara if isinstance(m, dict)):
        out.append(
            {
                "id": "generic_rules_only",
                "severity": "LOW",
                "title": "Only generic or low-severity rules matched",
                "detail": f"{len(yara)} rule(s) matched, none above MEDIUM.",
                "impact": "Generic rules are shared by legitimate software; they cannot carry a verdict alone.",
                "remediation": "Add family-specific rules for the observed behaviour.",
            }
        )

    if not _as_dict(ml.get("verdict")).get("label"):
        out.append(
            {
                "id": "ml_unavailable",
                "severity": "LOW",
                "title": "ML sentinel did not score this sample",
                "detail": _text(ml.get("reason")) or "no model prediction was recorded",
                "impact": "One independent pillar is missing from the agreement count.",
                "remediation": "Confirm a model bundle is installed and the sample is a supported format.",
            }
        )

    if observed and run_status == "COMPLETED" and 0 < duration_ms < 20_000:
        out.append(
            {
                "id": "short_dwell",
                "severity": "MEDIUM",
                "title": "Short observation window",
                "detail": f"The run completed in {duration_ms / 1000:.1f}s.",
                "impact": "Delayed and time-gated behaviour is under-sampled.",
                "remediation": "Raise the execution budget for this family and re-run.",
            }
        )

    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    out.sort(key=lambda g: (order.get(g["severity"], 3), g["id"]))
    return out


# --------------------------------------------------------------------------- #
# counterfactual
# --------------------------------------------------------------------------- #

#: Risk-breakdown key → pillar it belongs to. The counterfactual removes one
#: *pillar*, so pillars with two keys (static + yara) are removed together only
#: when the caller asks for that pillar.
_CONTRIBUTION_PILLAR = {
    "static_indicators": "static",
    "yara_matches": "yara",
    "external_intelligence": "intel",
    "behavior": "behaviour",
    "extracted_artifacts": "behaviour",
    "persistence": "persistence",
    "c2": "network",
    "credential_access": "persistence",
}


def _counterfactual(report: dict) -> list[dict]:
    risk = _as_dict(report.get("risk"))
    contributions = _as_dict(risk.get("contributions"))
    if not contributions:
        return []

    base_score = risk.get("score")
    try:
        base = float(base_score if base_score is not None else 0.0)
    except (TypeError, ValueError):
        base = 0.0
    try:
        attainable = float(risk.get("attainable_max") or 0.0)
    except (TypeError, ValueError):
        attainable = 0.0
    if attainable <= 0:
        return []

    rows: list[dict] = []
    for key, contribution in contributions.items():
        contribution = _as_dict(contribution)
        try:
            points = float(contribution.get("points") or 0.0)
        except (TypeError, ValueError):
            points = 0.0
        if points <= 0:
            continue
        without = round(
            max(
                0.0,
                min(
                    100.0,
                    (
                        sum(float(_as_dict(c).get("points") or 0.0) for c in contributions.values())
                        - points
                    )
                    / attainable
                    * 100,
                ),
            ),
            1,
        )
        rows.append(
            {
                "contribution": key,
                "pillar": _CONTRIBUTION_PILLAR.get(key, key),
                "label": PILLAR_LABELS.get(_CONTRIBUTION_PILLAR.get(key, key), key),
                "points": round(points, 1),
                "score_without": without,
                "delta": round(without - base, 1),
                "level_without": level_for(without),
                "verdict_without": verdict_for(without),
                "changes_verdict": verdict_for(without) != verdict_for(base),
            }
        )

    rows.sort(key=lambda r: r["delta"])
    return rows


# --------------------------------------------------------------------------- #
# confidence score
# --------------------------------------------------------------------------- #


def _confidence_components(
    report: dict,
    claims: list[dict],
    contradictions: list[dict],
    gaps: list[dict],
) -> tuple[dict[str, dict], int]:
    observed, run_status, _ = _run_state(report)
    counts = _counts(report)
    attack = _as_list(report.get("attack"))
    intel = _as_list(report.get("intelligence"))
    yara = _as_list(report.get("yara"))

    components: dict[str, dict] = {}

    # 1. Behavioural observation (max 30) — was the sample actually run?
    if observed and run_status == "COMPLETED" and counts["process"] > 0:
        behaviour_points, behaviour_reason = 30, "Detonation completed and produced process telemetry."
    elif observed and run_status == "COMPLETED":
        behaviour_points, behaviour_reason = 18, "Detonation completed but observed no process."
    elif observed:
        behaviour_points, behaviour_reason = 8, f"Detonation ended {run_status.lower()}."
    else:
        behaviour_points, behaviour_reason = 0, "No detonation was attached."
    components["behavioural_observation"] = {
        "points": behaviour_points,
        "max": 30,
        "reason": behaviour_reason,
    }

    # 2. Independent corroboration (max 25) — distinct pillars per corroborated claim.
    corroborated = [c for c in claims if c["tier"] == TIER_CORROBORATED]
    distinct = {p for c in corroborated for p in c["pillars"]}
    corroboration_points = min(25, len(distinct) * 5)
    components["independent_corroboration"] = {
        "points": corroboration_points,
        "max": 25,
        "reason": (
            f"{len(corroborated)} claim(s) corroborated across {len(distinct)} pillar(s)."
            if corroborated
            else "No claim is supported by more than one pillar."
        ),
    }

    # 3. External intelligence (max 15)
    if intel:
        intel_points = 15 if any(
            str(_as_dict(i).get("verdict") or "").lower() == "malicious" for i in intel if isinstance(i, dict)
        ) else 8
        intel_reason = f"{len(intel)} external record(s) returned."
    else:
        intel_points, intel_reason = 0, "No external record."
    components["external_intelligence"] = {
        "points": intel_points,
        "max": 15,
        "reason": intel_reason,
    }

    # 4. Technique mapping (max 10) — a mapped technique is an explained finding.
    mapped = min(10, len(attack) * 2)
    components["technique_mapping"] = {
        "points": mapped,
        "max": 10,
        "reason": f"{len(attack)} ATT&CK technique(s) mapped." if attack else "No technique mapped.",
    }

    # 5. Evidence completeness (max 20) — how much of the pipeline actually ran.
    ran = 0
    total = 0
    for stage in _as_list(report.get("stages")):
        if not isinstance(stage, dict):
            continue
        total += 1
        if str(stage.get("status") or "").upper() == "COMPLETED":
            ran += 1
    completeness = round(20 * (ran / total), 1) if total else 0.0
    components["evidence_completeness"] = {
        "points": completeness,
        "max": 20,
        "reason": f"{ran} of {total} pipeline stage(s) completed." if total else "No stage records.",
    }

    base = sum(c["points"] for c in components.values())

    # Penalties: contradictions are worse than absences.
    contradiction_cost = sum(_CONTRADICTION_COST.get(c["severity"], 4) for c in contradictions)
    gap_cost = sum(_GAP_COST.get(g["severity"], 3) for g in gaps)
    score = base - contradiction_cost - gap_cost
    if yara and not observed:
        # A signature-only verdict is reproducible but not verified; cap it.
        score = min(score, 60)

    return components, int(round(max(0.0, min(100.0, score))))


def _grade(score: int) -> tuple[str, str]:
    for threshold, letter, label in _GRADES:
        if score >= threshold:
            return letter, label
    return "D", "Weak"


# --------------------------------------------------------------------------- #
# public entry point
# --------------------------------------------------------------------------- #


def assess(report: dict) -> dict:
    """Grade the evidence behind a verdict.

    ``report`` is the model produced by :func:`services.report.build`, so the
    envelope is always computed from exactly the evidence the report shows —
    there is no second, private view of the data.
    """
    report = _as_dict(report)
    atoms = _supports(report)
    contradictions = _contradictions(report)
    contradicted_claims = {c["claim"] for c in contradictions}
    claims = _claim_entries(atoms, contradicted_claims)
    gaps = _gaps(report)
    counterfactual = _counterfactual(report)
    components, score = _confidence_components(report, claims, contradictions, gaps)
    letter, label = _grade(score)

    risk = _as_dict(report.get("risk"))
    raw_score = risk.get("score")
    try:
        risk_score = float(raw_score) if raw_score is not None else None
    except (TypeError, ValueError):
        risk_score = None

    if risk_score is None:
        # No verdict was produced, so there is no band to widen around one.
        # Reporting "0 ± 35" here would invent a verdict the platform never
        # made — the same mistake as rendering an unrun stage as a clean zero.
        envelope = {
            "risk_score": None,
            "risk_low": None,
            "risk_high": None,
            "verdict": None,
            "verdict_low": None,
            "verdict_high": None,
            "stable": True,
            "note": "No verdict was produced, so there is no evidence band to test.",
        }
    else:
        # The envelope widens as confidence falls: the same point estimate covers
        # a wider band when less of it is evidenced.
        uncertainty = round((100 - score) * 0.35, 1)
        low = round(max(0.0, risk_score - uncertainty), 1)
        high = round(min(100.0, risk_score + uncertainty), 1)
        stable = verdict_for(low) == verdict_for(high)
        envelope = {
            "risk_score": risk_score,
            "risk_low": low,
            "risk_high": high,
            "verdict": verdict_for(risk_score),
            "verdict_low": verdict_for(low),
            "verdict_high": verdict_for(high),
            "stable": stable,
            "note": (
                "The verdict holds across the whole evidence band."
                if stable
                else (
                    f"The verdict is not stable: the same evidence supports "
                    f"{verdict_for(low)} at the low end and {verdict_for(high)} at the high end."
                )
            ),
        }

    load_bearing = counterfactual[0] if counterfactual else None

    return {
        "analysis_id": _text(_as_dict(report.get("report")).get("analysis_id")),
        "sample_id": _text(_as_dict(report.get("sample")).get("sample_id")),
        "confidence": {
            "score": score,
            "grade": letter,
            "label": label,
            "components": components,
            "penalties": {
                "contradictions": sum(_CONTRADICTION_COST.get(c["severity"], 4) for c in contradictions),
                "gaps": sum(_GAP_COST.get(g["severity"], 3) for g in gaps),
            },
        },
        "envelope": envelope,
        "claims": claims,
        "contradictions": contradictions,
        "gaps": gaps,
        "counterfactual": counterfactual,
        "load_bearing": load_bearing,
        "summary": _summary(score, letter, claims, contradictions, gaps, load_bearing),
        "methodology": (
            "Deterministic adjudication over the report's own evidence. Claims are "
            "graded by the number of independent pillars that support them; "
            "contradictions are cross-source conflicts resolved by named rules; gaps "
            "are absent evidence. The confidence score is the sum of five capped "
            "components minus fixed per-item penalties, so it can be recomputed by "
            "hand from the numbers shown. The counterfactual re-runs the published "
            "risk formula with one contribution removed."
        ),
    }


def _summary(
    score: int,
    letter: str,
    claims: list[dict],
    contradictions: list[dict],
    gaps: list[dict],
    load_bearing: dict | None,
) -> str:
    corroborated = sum(1 for c in claims if c["tier"] == TIER_CORROBORATED)
    single = sum(1 for c in claims if c["tier"] == TIER_SINGLE)
    parts = [
        f"Evidence grade {letter} ({score}/100): {corroborated} claim(s) corroborated, "
        f"{single} single-source, {len(contradictions)} contradiction(s), {len(gaps)} gap(s)."
    ]
    if load_bearing:
        parts.append(
            f"Most load-bearing evidence: {load_bearing['label']} "
            f"({load_bearing['points']} points; without it the score falls "
            f"to {load_bearing['score_without']})."
        )
    if contradictions:
        parts.append("Resolve the contradictions before relying on the verdict.")
    return " ".join(parts)


# --------------------------------------------------------------------------- #
# aggregate view
# --------------------------------------------------------------------------- #


def summarise(envelopes: Iterable[dict]) -> dict:
    """Roll several envelopes up into one fleet-level view.

    Used by the Confidence Lab landing panel: a portfolio of analyses is only
    as trustworthy as its weakest verdict, so the aggregate reports the floor as
    well as the mean.
    """
    rows = [e for e in envelopes if isinstance(e, dict)]
    if not rows:
        return {
            "analyses": 0,
            "mean_confidence": 0.0,
            "min_confidence": 0,
            "grades": {},
            "unstable": 0,
            "contradictions": 0,
            "gaps": 0,
        }
    scores = [int(_as_dict(r.get("confidence")).get("score") or 0) for r in rows]
    grades: dict[str, int] = {}
    for row in rows:
        grade = _text(_as_dict(row.get("confidence")).get("grade")) or "D"
        grades[grade] = grades.get(grade, 0) + 1
    return {
        "analyses": len(rows),
        "mean_confidence": round(sum(scores) / len(scores), 1),
        "min_confidence": min(scores),
        "grades": dict(sorted(grades.items())),
        "unstable": sum(1 for r in rows if not _as_dict(r.get("envelope")).get("stable", True)),
        "contradictions": sum(len(_as_list(r.get("contradictions"))) for r in rows),
        "gaps": sum(len(_as_list(r.get("gaps"))) for r in rows),
    }
