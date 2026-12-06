"""Transparent risk scoring — comparable to VirusTotal / any.run.

Every contribution to the score is computed deterministically and exposed in
the breakdown so an analyst can see WHY a sample scored what it did.

Weighting (total 100, mirrors VT / any.run breakdown):
  Static indicators............ 10 points
  YARA matches.................. 20 points
  External intelligence......... 15 points
  Behavior telemetry............ 25 points
  Persistence................... 10 points
  C2 infrastructure.............. 15 points
  Credential access............. 15 points

Score tiers:  0-29 Informational | 30-49 Low | 50-69 Medium |
                70-84 High | 85-100 Critical
"""

from __future__ import annotations

import re

_SEVERITY_WEIGHTS = {"LOW": 3, "MEDIUM": 5, "HIGH": 9, "CRITICAL": 12}

# Confidence multipliers for behavioral events — high-confidence
# sandbox observations contribute more than inferred/heuristic signals.
_CONFIDENCE_WEIGHTS = {"HIGH": 1.0, "MEDIUM": 0.7, "LOW": 0.4, "INFO": 0.2}

# Confidence assumed when an event does not declare one. Must match the
# pipeline's own default — `telemetry.normalize_event()` stamps 0.8 and the
# `BehaviorEvent` model defaults to 0.8 — otherwise identical behavior scores
# differently depending on whether the events went through the normalizer.
_DEFAULT_EVENT_CONFIDENCE = 0.8

# Suspicious parent-child process pairs (injection / hollowing lineage).
_SUSPICIOUS_PARENTS = re.compile(
    r"(cmd|powershell|sh|bash|python|perl|wscript|cscript|rundll32|mshta|regsvr32|wmic|mmee|lsass)\b",
    re.IGNORECASE,
)

# Behavioral pattern signatures derived from event sequences.
# Each entry maps a name to a (matcher, points, reason_template) tuple."""
def _match_behavior_patterns(events: list[dict]) -> tuple[float, list[str]]:
    """Detect common behavioral patterns from the event stream.

    Returns (points, reasons) for the patterns matched. Each pattern
    is a deterministic function of the event stream (no ML), so the
    score is reproducible and auditable.
    """
    patterns: list[tuple[str, bool, float, str]] = []
    points = 0.0
    reasons: list[str] = []

    # --- Pattern: Rapid process spawning (burst) ---
    proc_times = sorted(
        ev.get("ts_epoch") or 0 for ev in events if ev.get("event_type") == "process_created" and ev.get("ts_epoch")
    )
    if len(proc_times) >= 4:
        # Count processes in a 2-second window — burst spawning is suspicious
        max_burst = 0
        for i in range(len(proc_times)):
            window_end = proc_times[i] + 2.0
            burst = sum(1 for t in proc_times if t <= window_end)
            max_burst = max(max_burst, burst)
        if max_burst >= 4:
            points += 6
            reasons.append(f"rapid process burst: {max_burst} processes in 2s")

    # --- Pattern: Process injection / hollowing lineage ---
    procs = [ev for ev in events if ev.get("event_type") in ("process_created",) and ev.get("process")]
    children = {ev.get("pid"): ev for ev in procs if ev.get("pid")}
    injection_found = False
    for ev in procs:
        parent_pid = ev.get("parent_pid")
        if parent_pid and parent_pid in children:
            parent_name = (children[parent_pid].get("process") or "").lower()
            child_name = (ev.get("process") or "").lower()
            target = (ev.get("target") or "").lower()
            # A script interpreter spawning a non-script process OR a process
            # creating a child that doesn't match the parent's name is a classic
            # injection/hollowing signal.
            if _SUSPICIOUS_PARENTS.search(parent_name) and child_name not in parent_name:
                if not injection_found:
                    inspection = target or child_name or parent_name
                    reasons.append(f"possible injection: {parent_name} → {child_name} ({inspection})")
                    injection_found = True
    if injection_found:
        points += 9
    # Only keep 1 injection reason to avoid noise
    if len(reasons) > 1 and injection_found:
        injection_idx = next(i for i, r in enumerate(reasons) if "injection" in r)
        reasons = [reasons[injection_idx]] + [r for i, r in enumerate(reasons) if i != injection_idx]

    # --- Pattern: C2 beaconing (periodic network connections) ---
    connect_times = sorted(
        ev.get("ts_epoch") or 0
        for ev in events
        if ev.get("event_type") in ("network_connect", "network_send")
        and ev.get("ts_epoch")
    )
    if len(connect_times) >= 3:
        # Look for regular intervals (beaconing) — stddev of intervals is small
        intervals = [connect_times[i + 1] - connect_times[i] for i in range(len(connect_times) - 1)]
        if intervals:
            avg_interval = sum(intervals) / len(intervals)
            variance = sum((x - avg_interval) ** 2 for x in intervals) / len(intervals)
            stddev = variance ** 0.5
            if avg_interval > 0 and stddev / avg_interval < 0.3 and avg_interval < 60:
                points += 8
                reasons.append(f"C2 beaconing: {len(connect_times)} connections at ~{avg_interval:.0f}s intervals")

    # --- Pattern: Defense evasion (process deletion / cleanup) ---
    deletes = [ev for ev in events if ev.get("event_type") == "file_deleted"]
    if len(deletes) >= 2:
        points += 5
        reasons.append(f"file deletion/cleanup: {len(deletes)} file(s) deleted")

    # --- Pattern: Lateral tool loading (script spawns + network) ---
    scripts_spawned = any(
        ev.get("event_type") == "process_created"
        and (ev.get("process") or "") in ("sh", "bash", "python3", "python", "perl")
        for ev in events
    )
    has_network = any(ev.get("event_type") in ("network_connect", "network_send") for ev in events)
    if scripts_spawned and has_network:
        points += 4
        reasons.append("script interpreter spawned + network activity (lateral tool loading)")

    return min(points, 18), reasons[:4]


def _confidence_multiplier(events: list[dict]) -> float:
    """Weight events by their confidence — high-confidence (sandbox) events
    count more than inferred/heuristic signals. Returns a multiplier
    in [0.0, 1.0] representing the average confidence of behavioral evidence."""
    if not events:
        return 0.5  # neutral when no evidence
    total = 0.0
    count = 0
    for ev in events:
        sev = ev.get("severity", "INFO")
        conf = ev.get("confidence", _DEFAULT_EVENT_CONFIDENCE)
        weight = _CONFIDENCE_WEIGHTS.get(sev, 0.3)
        total += conf * weight
        count += 1
    return round(total / max(count, 1), 2) if count else 0.5

LEVELS = [
    (85, "Critical"),
    (70, "High"),
    (50, "Medium"),
    (30, "Low"),
    (0, "Informational"),
]


def level_for(score: float) -> str:
    for threshold, name in LEVELS:
        if score >= threshold:
            return name
    return "Informational"


def verdict_for(score: float) -> str:
    if score >= 70:
        return "MALICIOUS"
    if score >= 30:
        return "SUSPICIOUS"
    return "BENIGN"


# --- Behavior scoring -----------------------------------------------------------

def _behavior_score_from_telemetry(events: list[dict]) -> dict:
    """Score actual detonation telemetry (process/file/network events).

    This replaces the strings-based inference when a sandbox run is attached —
    it is evidence of what the sample DID, not what its bytes suggest.

    Scoring is confidence-weighted: high-confidence sandbox observations
    contribute more than inferred/heuristic signals, and behavioral pattern
    detection (process injection, C2 beaconing, rapid bursts) adds a bonus
    layer on top of the per-event-type scoring.
    """
    if not events:
        return {"points": 0, "max": 25, "reasons": []}

    reasons: list[str] = []
    points = 0.0
    max_points = 25
    by_type: dict[str, int] = {}
    for ev in events:
        by_type[ev.get("event_type", "other")] = by_type.get(ev.get("event_type", "other"), 0) + 1

    # Process execution (including scripts/interpreters) — execution signal
    created = by_type.get("process_created", 0)
    attempted = by_type.get("process_attempt", 0)
    if created >= 3:
        points += 8
        reasons.append(f"Process tree: {created} processes spawned")
    elif created >= 1:
        points += 4
        reasons.append(f"Process spawned: {created}")
    if attempted:
        points += 2
        reasons.append(f"{attempted} execution attempt(s) (non-runnable binary)")

    # File writes outside scratch — persistence / impact signal
    high_writes = 0
    for ev in events:
        if ev.get("event_type") in ("file_written", "file_renamed", "file_deleted") and ev.get("severity") == "HIGH":
            high_writes += 1
    if high_writes >= 3:
        points += 7
        reasons.append(f"{high_writes} high-privilege file writes")
    elif high_writes:
        points += 4
        reasons.append(f"{high_writes} sensitive file write(s)")

    # Network callbacks — C2 signal
    connects = by_type.get("network_connect", 0) + by_type.get("network_send", 0)
    dns = by_type.get("network_dns", 0)
    if connects >= 2:
        points += 8
        reasons.append(f"{connects} network callback attempt(s)")
    elif connects:
        points += 5
        reasons.append("network callback attempted")
    if dns:
        points += 2
        reasons.append(f"{dns} DNS lookup(s)")

    # Registry writes (Windows-guest events via the agent schema)
    registry = by_type.get("registry_write", 0)
    if registry:
        points += 5
        reasons.append(f"{registry} registry write(s)")

    # --- Behavioral pattern detection (injection, beaconing, bursts) ---
    pattern_points, pattern_reasons = _match_behavior_patterns(events)
    if pattern_points:
        points += pattern_points
        reasons.extend(pattern_reasons)

    # --- Confidence-weight the final score ---
    # High-confidence events (real sandbox telemetry) scale up; low-confidence
    # inferred signals scale down. This makes the score more accurate.
    conf_mult = _confidence_multiplier(events)
    points *= conf_mult
    if conf_mult < 0.8:
        reasons.append(f"behavior confidence adjusted (×{conf_mult})")

    points = min(points, max_points)
    return {"points": round(points, 1), "max": max_points, "reasons": reasons[:8]}


# --- Behavior inference from static strings (no sandbox required) ----------------

def _behavior_score_from_strings(strings_dict: dict | None) -> dict:
    """Infer behavior score from extracted strings — mirrors any.run behavioral signals.

    Looks for: PowerShell, encoded commands, credential harvesting, network
    callbacks, persistence markers, anti-analysis, and common malware tactics.
    """
    if not strings_dict:
        return {"points": 0, "max": 25, "reasons": []}

    counts = strings_dict.get("counts") or {}
    powershell = strings_dict.get("powershell") or []
    all_strings = strings_dict.get("all") or []
    urls = strings_dict.get("urls") or []
    ips = strings_dict.get("ips") or []
    domains = strings_dict.get("domains") or []
    registry = strings_dict.get("registry") or []
    base64 = strings_dict.get("base64_candidates") or []

    reasons: list[str] = []
    points = 0.0
    max_points = 25
    haystack = " ".join(powershell + all_strings).lower()

    # PowerShell / encoded commands (common in malware)
    if powershell:
        points += 6
        reasons.append(f"PowerShell fragments: {len(powershell)} found")

    # Encoded / obfuscated command markers ("-enc", FromBase64String, Invoke-Expression)
    if any(tok in haystack for tok in ("-enc", "frombase64string", "invoke-expression", "iex")):
        points += 4
        reasons.append("Encoded PowerShell command markers")

    # High ratio of base64 (often obfuscated payloads)
    total_strings = counts.get("ascii", 0) + counts.get("utf16", 0)
    if total_strings > 0 and len(base64) / total_strings > 0.15:
        points += 4
        reasons.append("High base64 ratio (obfuscation)")

    # Network callbacks (URLs + domains)
    net_indicators = len(urls) + len(domains)
    if net_indicators >= 5:
        points += 6
        reasons.append(f"Network callbacks: {net_indicators} indicators")
    elif net_indicators >= 2:
        points += 3
        reasons.append(f"Network indicators: {net_indicators} found")

    # Registry modifications (persistence / credential theft)
    if registry:
        points += 4
        reasons.append(f"Registry keys: {len(registry)} found")

    # Credential/harvesting markers (keylogging APIs, credential keywords)
    credential_keys = {
        "keylogger", "credential", "password", "logon",
        "getasynckeystate", "keybd_event", "clipboard", "gethookstate",
    }
    if any(tok in haystack for tok in credential_keys):
        points += 5
        reasons.append("Credential harvesting / keylogging markers")

    # Anti-analysis / evasion
    anti_keys = {"sandbox", "vmware", "virtualbox", "debug", "analysis"}
    if any(tok in haystack for tok in anti_keys):
        points += 3
        reasons.append("Anti-analysis markers detected")

    # Import resolver hints (suspicious API patterns)
    # Already counted in static, but add mild boost here
    if counts.get("urls", 0) > 10:
        points += 2
        reasons.append("Many URL indicators")

    points = min(points, max_points)

    return {
        "points": round(points, 1),
        "max": max_points,
        "reasons": reasons[:6],
    }


# ---------------------------------------------------------------------------
# Risk scoring
# ---------------------------------------------------------------------------


def compute(
    static: dict | None,
    yara_matches: list[dict],
    intel: list[dict],
    iocs: list[dict],
    strings: dict | None = None,
    behavior_events: list[dict] | None = None,
    artifacts: list | None = None,
) -> dict:
    """Compute risk score and breakdown (0-100), comparable to VirusTotal / any.run.

    Parameters:
        static:           PE static analysis result dict
        yara_matches:     list of YARA match dicts from the analysis pipeline
        intel:            list of IntelRecord dicts (external intelligence)
        iocs:             list of IOC dicts extracted from the sample
        strings:          string classification dict from strings_service.classify()
        behavior_events:  normalized sandbox telemetry events (unified schema)
    """

    contributions: dict[str, dict] = {}

    # -------------------------------------------------------------
    # 1. Static indicators (max 10)
    # -------------------------------------------------------------
    static_points = 0.0
    static_reasons: list[str] = []
    if static:
        if static.get("format") == "pe":
            packer = static.get("packer") or {}
            if packer.get("upx"):
                static_points += 4
                static_reasons.append("UPX packing")
            elif packer.get("possible"):
                static_points += 3
                static_reasons.append("packing indicators: " + "; ".join(packer.get("reasons", [])[:2]))
            if (static.get("overlay") or {}).get("present"):
                static_points += 2
                static_reasons.append("overlay present")
            if (static.get("entropy") or 0) > 7.3:
                static_points += 2
                static_reasons.append("high file entropy")
            if static.get("suspicious_imports"):
                static_points += 3
                static_reasons.append(f"suspicious imports: {', '.join(static['suspicious_imports'][:3])}")
            # YARA-relevant PE features
            if static.get("imphash"):
                static_points += 1
                static_reasons.append("imphash available")
            if static.get("engine_available") is False:
                static_points += 1
                static_reasons.append("PE parsing degraded")
        elif static.get("parse_error"):
            static_points += 1
            static_reasons.append("malformed/truncated PE")
        else:
            # Non-PE files get modest points for being unusual
            static_points += 1
            static_reasons.append("non-PE file format")
    contributions["static_indicators"] = {
        "points": round(min(static_points, 10), 1),
        "max": 10,
        "reasons": static_reasons[:5],
    }

    # -------------------------------------------------------------
    # 2. YARA matches (max 20)
    # -------------------------------------------------------------
    yara_points = min(20, sum(_SEVERITY_WEIGHTS.get(m.get("severity", "MEDIUM"), 5) for m in yara_matches))
    yara_reasons = [f"{m.get('rule_name')} ({m.get('severity')})" for m in yara_matches[:8]]
    contributions["yara_matches"] = {
        "points": yara_points,
        "max": 20,
        "reasons": yara_reasons,
    }

    # -------------------------------------------------------------
    # 3. External intelligence (max 15) — MalwareBazaar + VirusTotal
    # -------------------------------------------------------------
    intel_points = 0.0
    intel_reasons: list[str] = []
    for rec in intel:
        rel = rec.get("relationships") or {}
        signature = rel.get("signature") or ""
        verdict = rec.get("verdict") or "unknown"
        categories = rec.get("categories") or []

        if verdict == "malicious" and signature:
            intel_points += 10
            intel_reasons.append(f"External intel: {signature}")
        elif verdict == "known":
            intel_points += 5
            intel_reasons.append("known sample in external database")

        # Threat category boost (aligned with VT/Any.run naming)
        if categories:
            intel_points += min(3, len(categories))
            intel_reasons.append(f"{len(categories)} threat categories")

    # VirusTotal-style secondary check (if available)
    # (In a full deployment this would call the VT API; here we mark the slot)
    # if vt_intel:
    #     intel_points += min(5, vt_intel.get("pos", 0) / max(vt_intel.get("total", 1), 1) * 5)

    intel_points = min(intel_points, 15)
    contributions["external_intelligence"] = {
        "points": round(intel_points, 1),
        "max": 15,
        "reasons": intel_reasons[:5],
    }

    # -------------------------------------------------------------
    # 4. Behavior telemetry (max 25) — real detonation evidence when the
    #    sandbox ran, strings-based inference otherwise.
    # -------------------------------------------------------------
    if behavior_events:
        behavior = _behavior_score_from_telemetry(behavior_events)
    else:
        behavior = _behavior_score_from_strings(strings) if strings else {"points": 0, "max": 25, "reasons": []}
    contributions["behavior"] = behavior

    # -------------------------------------------------------------
    # 4b. Extracted artifacts (archive packages) — max 25
    #     A zip/tar that unpacked to flagged files inherits their signal:
    #     the package's risk reflects what its contents did in the sandbox.
    # -------------------------------------------------------------
    if artifacts:
        flagged = [a for a in artifacts if a.get("verdict") in ("MALICIOUS", "SUSPICIOUS")]
        if flagged:
            top = max((a.get("score") or 0) for a in flagged)
            artifact_points = round(min(top * 0.35, 25), 1)
            artifact_reasons = [
                f"{a.get('name')}: {a.get('verdict')} ({a.get('score')})" for a in flagged[:3]
            ]
        else:
            artifact_points = 0.0
            artifact_reasons = ["unpacked artifacts showed no flagged behavior"]
        contributions["extracted_artifacts"] = {
            "points": artifact_points,
            "max": 25,
            "reasons": artifact_reasons[:3],
        }

    # -------------------------------------------------------------
    # 5. Persistence (max 10)
    # -------------------------------------------------------------
    persistence_points = 0.0
    persistence_reasons: list[str] = []
    tags = {t.lower() for m in yara_matches for t in (m.get("tags") or [])}
    # Behavioral registry / sensitive-path writes observed during detonation
    if behavior_events:
        reg_writes = [ev for ev in behavior_events if ev.get("event_type") == "registry_write"]
        if reg_writes:
            persistence_points += min(8, 3 + len(reg_writes))
            persistence_reasons.append(f"behavioral registry write(s): {len(reg_writes)}")
        high_files = [
            ev for ev in behavior_events
            if ev.get("event_type") in ("file_written", "file_renamed") and ev.get("severity") == "HIGH"
        ]
        if high_files:
            persistence_points += min(6, 2 + len(high_files))
            persistence_reasons.append("behavioral writes to sensitive paths")
    if "persistence" in tags or "autorun" in tags or "registry_run" in tags:
        persistence_points += 8
        persistence_reasons.append("persistence-related YARA tags")
    if any(i.get("type") == "registry_path" for i in iocs):
        persistence_points += 5
        persistence_reasons.append("registry persistence paths found in strings")
    # Strings-based persistence markers
    if strings:
        reg_keys = strings.get("registry") or []
        if any("run" in k.lower() or "startup" in k.lower() for k in reg_keys):
            persistence_points += 3
            persistence_reasons.append("startup registry keys in strings")
    persistence_points = min(persistence_points, 10)
    contributions["persistence"] = {
        "points": round(min(persistence_points, 10), 1),
        "max": 10,
        "reasons": persistence_reasons[:3],
    }

    # -------------------------------------------------------------
    # 6. C2 (max 15)
    # -------------------------------------------------------------
    c2_points = 0.0
    c2_reasons: list[str] = []
    # Behavioral network callbacks observed during detonation
    if behavior_events:
        callbacks = [
            ev for ev in behavior_events
            if ev.get("event_type") in ("network_connect", "network_send")
        ]
        if callbacks:
            c2_points += min(12, 4 + 2 * len(callbacks))
            endpoints = {ev.get("target") for ev in callbacks if ev.get("target")}
            c2_reasons.append(f"behavioral network callback(s): {', '.join(sorted(endpoints)[:3]) or 'observed'}")
    if "c2" in tags or "botnet" in tags:
        c2_points += 10
        c2_reasons.append("C2-related YARA tags")
    urls = [i for i in iocs if i.get("type") == "url"]
    # Domain flux / fast-flux indicators
    domain_values = [i.get("value") for i in iocs if i.get("type") == "domain"]
    # Short-lived or random-looking domains
    if domain_values:
        suspicious_domains = [d for d in domain_values if len(str(d).split(".")) >= 3]
        if len(suspicious_domains) >= 2:
            c2_points += 7
            c2_reasons.append(f"{len(suspicious_domains)} suspicious domains (potential C2 flux)")
        elif len(domain_values) >= 3:
            c2_points += 5
            c2_reasons.append(f"{len(domain_values)} domains extracted")
        else:
            c2_points += 3
            c2_reasons.append("domain indicators present")
    # URL-based C2
    if len(urls) >= 5:
        c2_points += 8
        c2_reasons.append(f"{len(urls)} URLs (C2 indicators)")
    elif len(urls) >= 3:
        c2_points += 5
        c2_reasons.append(f"{len(urls)} URLs extracted")
    elif urls:
        c2_points += 3
        c2_reasons.append("URL indicators present")
    # DNS resolution hints from intel
    for rec in intel:
        rel = rec.get("relationships") or {}
        if rel.get("signature", "").lower() in {"c2", "botnet"}:
            c2_points += 4
            c2_reasons.append("C2 signature in external intel")
            break
    c2_points = min(c2_points, 15)
    contributions["c2"] = {
        "points": round(min(c2_points, 15), 1),
        "max": 15,
        "reasons": c2_reasons[:3],
    }

    # -------------------------------------------------------------
    # 7. Credential access (max 15)
    # -------------------------------------------------------------
    credential_points = 0.0
    credential_reasons: list[str] = []
    # Behavioral credential-access signals (browser/profile files, keylog-ish tools)
    if behavior_events:
        cred_files = [
            ev for ev in behavior_events
            if ev.get("event_type") in ("file_written", "file_opened")
            and any(k in (ev.get("target") or "").lower() for k in ("login", "credential", "password", "token", "cookies", "profile", "wallet", "keylog"))
        ]
        if cred_files:
            credential_points += min(10, 3 + len(cred_files))
            credential_reasons.append(f"behavioral access to credential-bearing files: {len(cred_files)}")
    if any(t in tags for t in ("stealer", "credential", "keylogger")):
        credential_points += 12
        credential_reasons.append("credential-theft YARA tags")
    if any(m.get("family", "").lower() in {"agenttesla", "formbook", "lokibot", "redline", "netwire"} for m in yara_matches):
        credential_points += 3
        credential_reasons.append("known stealer family")
    # Strings-based credential markers
    if strings:
        emails = strings.get("emails") or []
        if emails:
            credential_points += 3
            credential_reasons.append(f"{len(emails)} email addresses extracted")
        haystack = " ".join((strings.get("powershell") or []) + (strings.get("all") or [])).lower()
        # PowerShell credential harvesting
        if any(tok in haystack for tok in ("get-credential", "invoke-expression", "-enc", "frombase64string")):
            credential_points += 3
            credential_reasons.append("encoded/obfuscated command execution")
        # Keylogging API usage
        if any(tok in haystack for tok in ("getasynckeystate", "keybd_event", "gethookstate", "getclipboarddata")):
            credential_points += 5
            credential_reasons.append("keylogging API references")
    credential_points = min(credential_points, 15)
    contributions["credential_access"] = {
        "points": round(min(credential_points, 15), 1),
        "max": 15,
        "reasons": credential_reasons[:3],
    }

    # -------------------------------------------------------------
    # Normalization (mirrors VT/Any.run attainable-max approach)
    # -------------------------------------------------------------
    raw_total = sum(c["points"] for c in contributions.values())
    max_total = sum(c["max"] for c in contributions.values())  # 110

    # Behavior telemetry needs string data. When no strings were extracted we
    # normalize against the maximum the platform could actually observe, so an
    # empty sample scores near 0 instead of a misleading fixed fraction.
    attainable_max = max_total
    if not strings and not behavior_events:
        attainable_max -= contributions["behavior"]["max"]

    normalized = round(raw_total / attainable_max * 100, 1) if attainable_max else 0.0

    return {
        "score": normalized,
        "level": level_for(normalized),
        "verdict": verdict_for(normalized),
        "raw_total": round(raw_total, 1),
        "max_total": max_total,
        "attainable_max": attainable_max,
        "contributions": contributions,
    }