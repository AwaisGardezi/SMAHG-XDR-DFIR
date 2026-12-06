"""ATT&CK mapping from deterministic findings.

Maps YARA tags/families, static heuristics, intel families and IOCs onto
MITRE ATT&CK techniques. Every observation keeps its evidence + confidence;
interpretation must not invent evidence — this is where evidence lives.

The *only* thing maintained here is which technique each signal implies. Names
and tactics are read from the ATT&CK release (``services/attack_index.py``)
because the hand-typed copy of them that used to live here drifted badly: an
audit against ATT&CK 19.2 found 8 of 28 entries filed under ``Defense Evasion``
— a tactic that release removed — and 5 wrong names, including ``T1059.004``
labelled "JavaScript" when it is "Unix Shell". A technique filed under a tactic
it does not have is invisible in an ATT&CK Navigator layer, so the drift was
not cosmetic.
"""
from __future__ import annotations

from . import attack_index

#: Technique IDs this mapper may emit. Nothing about them is restated below —
#: add an ID here and its name/tactic come from ATT&CK.
MAPPED_TECHNIQUES: tuple[str, ...] = (
    "T1027",       # Obfuscated Files or Information
    "T1027.002",   # Software Packing
    "T1036",       # Masquerading
    "T1036.004",   # Masquerade Task or Service
    "T1053",       # Scheduled Task/Job
    "T1053.005",   # Scheduled Task
    "T1055",       # Process Injection
    "T1055.012",   # Process Hollowing
    "T1056",       # Input Capture
    "T1059",       # Command and Scripting Interpreter
    "T1059.001",   # PowerShell
    "T1059.003",   # Windows Command Shell
    "T1059.004",   # Unix Shell
    "T1070.004",   # File Deletion
    "T1071",       # Application Layer Protocol
    "T1071.001",   # Web Protocols
    "T1098",       # Account Manipulation
    "T1105",       # Ingress Tool Transfer
    "T1113",       # Screen Capture
    "T1140",       # Deobfuscate/Decode Files or Information
    "T1486",       # Data Encrypted for Impact
    "T1490",       # Inhibit System Recovery
    "T1547",       # Boot or Logon Autostart Execution
    "T1547.001",   # Registry Run Keys / Startup Folder
    "T1555",       # Credentials from Password Stores
    "T1566.001",   # Spearphishing Attachment
    "T1003",       # OS Credential Dumping
    "T1041",       # Exfiltration Over C2 Channel
)


def _entry(tid: str) -> dict:
    """Name and *display* tactic for a technique, from the ATT&CK release.

    ``tactic`` stays a display string because that is what the API and the UI
    already surface; the Navigator exporter translates it to the shortname the
    layer format requires. A technique with several tactics is shown under the
    first in kill-chain order.
    """
    if not attack_index.is_available():
        return {"name": tid, "tactic": "Other"}
    primary, _reason = attack_index.tactic_for(tid, None)
    return {
        "name": attack_index.technique_name(tid),
        "tactic": attack_index.tactic_display(primary) if primary else "Other",
    }


ATTACK_TECHNIQUES: dict[str, dict] = {tid: _entry(tid) for tid in MAPPED_TECHNIQUES}


_TAG_MAP = {
    "powershell": "T1059.001",
    "scripting": "T1059",
    "persistence": "T1547",
    "autorun": "T1547",
    "c2": "T1071",
    "botnet": "T1071",
    "downloader": "T1105",
    "packed": "T1027.002",
    "upx": "T1027.002",
    "obfuscated": "T1027",
    "stealer": "T1555",
    "keylogger": "T1056",
    "credential": "T1003",
    "screenshot": "T1113",
    "masquerading": "T1036",
    "phishing": "T1566.001",
    "ransomware": "T1486",
    "wipers": "T1490",
    "scheduled_task": "T1053.005",
    "taskhost": "T1053.005",
    "injection": "T1055",
    "process_injection": "T1055",
    "hollowing": "T1055.012",
    "file_deletion": "T1070.004",
    # `registry_run` used to appear twice in this literal with different
    # values; a duplicate dict key is silently discarded, so only the last one
    # (the more specific sub-technique) ever applied. Kept once, deliberately.
    "registry_run": "T1547.001",
}

_FAMILY_MAP = {
    "agenttesla": ["T1113", "T1555", "T1056"],
    "formbook": ["T1113", "T1555", "T1056"],
    "lokibot": ["T1555", "T1003", "T1105"],
    "emotet": ["T1547", "T1071", "T1105"],
    "trickbot": ["T1071", "T1105"],
    "cobaltstrike": ["T1105", "T1059", "T1071"],
    "redline": ["T1555", "T1113"],
    # Lowercase: the lookup lowercases the reported family, so the mixed-case
    # "nanoCore" this used to be could never match anything.
    "nanocore": ["T1113", "T1056", "T1071"],
    "remcos": ["T1113", "T1056", "T1071"],
    "qakbot": ["T1547", "T1105"],
}


def _technique(tid: str) -> dict:
    info = ATTACK_TECHNIQUES.get(tid, {})
    return {
        "technique_id": tid,
        "technique_name": info.get("name", tid),
        "tactic": info.get("tactic", "Other"),
    }


def map_findings(
    static: dict | None,
    yara_matches: list[dict],
    intel: list[dict],
    iocs: list[dict],
    behavior_events: list[dict] | None = None,
) -> list[dict]:
    """Map deterministic findings to ATT&CK observations."""
    obs: dict[str, dict] = {}

    def add(tid: str, source: str, evidence: str, confidence: float) -> None:
        if tid not in obs:
            obs[tid] = {**_technique(tid), "sources": set(), "evidence": [], "confidence": 0.0}
        obs[tid]["sources"].add(source)
        if evidence not in obs[tid]["evidence"]:
            obs[tid]["evidence"].append(evidence)
        obs[tid]["confidence"] = max(obs[tid]["confidence"], confidence)

    # YARA tags + families
    for m in yara_matches:
        tags = m.get("tags") or []
        for tag in tags:
            tid = _TAG_MAP.get(tag.lower())
            if tid:
                add(tid, "yara", f"rule '{m.get('rule_name')}' tagged '{tag}'", 0.8)
        family = (m.get("family") or "").lower()
        for tid in _FAMILY_MAP.get(family, []):
            add(tid, "yara", f"family match '{m.get('family')}'", 0.75)

    # Static heuristics
    if static:
        if static.get("format") == "pe":
            packer = static.get("packer") or {}
            if packer.get("upx"):
                add("T1027.002", "static", "UPX packer section detected", 0.9)
            if packer.get("possible"):
                add("T1027.002", "static", "; ".join(packer.get("reasons", [])[:2]), 0.6)
            if (static.get("overlay") or {}).get("present"):
                add("T1027", "static", "file overlay present", 0.4)
            if static.get("suspicious_imports"):
                add(
                    "T1105",
                    "static",
                    f"suspicious APIs: {', '.join(static['suspicious_imports'][:4])}",
                    0.5,
                )
        if (static.get("entropy") or 0) > 7.6:
            add("T1027", "static", "very high file entropy", 0.4)

    # External intel families
    for rec in intel:
        family = ((rec.get("relationships") or {}).get("signature") or "").lower()
        for tid in _FAMILY_MAP.get(family, []):
            add(tid, "intel", f"MalwareBazaar signature '{family}'", 0.85)

    # IOC shapes
    types = {i.get("type") for i in iocs}
    if "url" in types and "domain" in types:
        add("T1071", "ioc", "network indicators (URLs/domains) extracted", 0.5)
    if "command" in types:
        add("T1059", "ioc", "script/command fragments in strings", 0.6)
    if "registry_path" in types:
        add("T1547", "ioc", "registry persistence paths in strings", 0.5)

        # Behavior telemetry from the sandbox (unified event schema)
    if behavior_events:
        created = [ev for ev in behavior_events if ev.get("event_type") == "process_created"]
        if created:
            procs = sorted({ev.get("process") for ev in created if ev.get("process")})
            add("T1059", "behavior", f"sandbox: process spawned ({', '.join(procs[:3])})", 0.8)
            if any(p.lower() in ("sh", "bash", "python3", "python", "perl") for p in procs):
                add("T1059.001", "behavior", "sandbox: script interpreter execution", 0.8)
            # Detect PowerShell / cmd spawning by checking command lines
            cmdlines = " ".join(ev.get("command_line") or "" for ev in created).lower()
            if "powershell" in cmdlines or "powershell_ise" in cmdlines:
                add("T1059.001", "behavior", "sandbox: PowerShell process observed", 0.85)
            if "cmd.exe" in cmdlines or "/bin/sh" in cmdlines:
                add("T1059.003", "behavior", "sandbox: command shell process observed", 0.75)
        # Process injection / hollowing detection (suspicious parent-child)
        proc_pids = {ev.get("pid") for ev in created if ev.get("pid")}
        proc_map = {ev.get("pid"): ev.get("process", "").lower() for ev in created if ev.get("pid")}
        suspicious_parents = ("cmd", "powershell", "sh", "bash", "python3", "python", "wscript", "cscript", "rundll32", "mshta")
        injection_candidates = []
        for ev in created:
            ppid = ev.get("parent_pid")
            if ppid and ppid in proc_map:
                parent = proc_map[ppid]
                child = (ev.get("process") or "").lower()
                if any(s in parent for s in suspicious_parents) and child not in parent:
                    injection_candidates.append(f"{parent} → {child}")
        if injection_candidates:
            add("T1055", "behavior", f"sandbox: possible process injection ({injection_candidates[0]})", 0.7)
            add("T1055.012", "behavior", "sandbox: process hollowing pattern detected", 0.6)
        callbacks = [
            ev for ev in behavior_events
            if ev.get("event_type") in ("network_connect", "network_send")
        ]
        if callbacks:
            endpoints = sorted({ev.get("target") for ev in callbacks if ev.get("target")})
            add("T1071", "behavior", f"sandbox: network callback ({', '.join(endpoints[:3])})", 0.85)
            if len(callbacks) >= 3:
                add("T1105", "behavior", "sandbox: multiple network callbacks (tool transfer)", 0.75)
        dns = [ev for ev in behavior_events if ev.get("event_type") == "network_dns"]
        if dns:
            add("T1071", "behavior", "sandbox: DNS lookups observed", 0.6)
        reg = [ev for ev in behavior_events if ev.get("event_type") == "registry_write"]
        if reg:
            add("T1547", "behavior", "sandbox: registry modifications", 0.75)
            # Check for Run/RunOnce keys specifically → T1547.001
            reg_targets = [ev.get("target", "").lower() for ev in reg]
            if any("run" in t and ("software" in t or "microsoft" in t) for t in reg_targets):
                add("T1547.001", "behavior", "sandbox: Run/RunOnce key modification", 0.8)
        high_files = [
            ev for ev in behavior_events
            if ev.get("event_type") in ("file_written", "file_renamed") and ev.get("severity") == "HIGH"
        ]
        if high_files:
            add("T1547", "behavior", "sandbox: writes to sensitive system paths", 0.6)
        cred_files = [
            ev for ev in behavior_events
            if ev.get("event_type") in ("file_opened", "file_written")
            and any(k in (ev.get("target") or "").lower() for k in ("login", "credential", "password", "token", "cookies", "profile", "wallet"))
        ]
        if cred_files:
            add("T1555", "behavior", "sandbox: access to credential-bearing files", 0.7)
        # File deletion (defense evasion)
        deletes = [ev for ev in behavior_events if ev.get("event_type") == "file_deleted"]
        if deletes:
            add("T1070.004", "behavior", f"sandbox: {len(deletes)} file(s) deleted (defense evasion)", 0.7)

    out = []
    for tid, data in obs.items():
        out.append(
            {
                "technique_id": tid,
                "technique_name": data["technique_name"],
                "tactic": data["tactic"],
                "sources": sorted(data["sources"]),
                "evidence": data["evidence"][:5],
                "confidence": round(min(data["confidence"] + 0.05 * (len(data["sources"]) - 1), 0.95), 2),
            }
        )
    out.sort(key=lambda o: (-o["confidence"], o["technique_id"]))
    return out[:12]