"""Behavioural detection engine — named detections over normalized telemetry.

Raw sandbox telemetry is a firehose. Analysts do not want 44 event lines; they
want *"T1055 Process Injection (high confidence)"*. This module converts the
unified event model into named, severity-rated, ATT&CK-mapped detections using
a small declarative rule DSL, then can emit deployable detections (Sigma, YARA,
Suricata) from what was observed.

Design principles:

  * **Deterministic** — every detection is a pure function of the event list, so
    a verdict is reproducible and auditable. No ML, no guessing.
  * **Evidence-backed** — each detection carries the ids/targets of the events
    that triggered it. The platform never asserts a behaviour without evidence.
  * **Extensible** — rules are data. A Sigma-inspired condition DSL supports
    field predicates plus simple aggregations (count, distinct, window).

Rule shape (see ``BUILTIN_RULES``)::

    DetectionRule(
        id="PERSISTENCE_RUN_KEY",
        name="Registry Run Key Persistence",
        severity="HIGH",
        technique="T1547.001",
        when=Any(
            Field("event_type", "eq", "registry_write"),
            Field("target", "iregex", r"\\\\currentversion\\\\run"),
        ),
    )

Public surface::

    evaluate(events) -> list[dict]
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable

from . import ioc_scoring

logger = logging.getLogger("smahg.behavior")

# ---------------------------------------------------------------------------
# Condition DSL
# ---------------------------------------------------------------------------


@dataclass
class Field:
    """A predicate over one event field."""

    name: str
    op: str  # eq | ne | contains | icontains | startswith | endswith | regex | iregex | in | exists
    value: object = None

    def test(self, event: dict) -> bool:
        raw = event.get(self.name)
        value = self.value
        if self.op == "exists":
            return raw is not None and raw != ""
        if raw is None:
            return False
        text = str(raw)
        if self.op == "eq":
            return text.lower() == str(value).lower()
        if self.op == "ne":
            return text.lower() != str(value).lower()
        if self.op == "icontains":
            return str(value).lower() in text.lower()
        if self.op == "contains":
            return str(value) in text
        if self.op == "startswith":
            return text.lower().startswith(str(value).lower())
        if self.op == "endswith":
            return text.lower().endswith(str(value).lower())
        if self.op == "regex":
            return re.search(str(value), text) is not None
        if self.op == "iregex":
            return re.search(str(value), text, re.IGNORECASE) is not None
        if self.op == "in":
            return text.lower() in {str(v).lower() for v in (value or [])}
        return False

    def __call__(self, event: dict) -> bool:
        """Alias for :meth:`test`.

        ``EventSpec.where`` is typed ``Callable[[dict], bool]`` and every
        built-in rule passes one of these DSL objects directly, so the objects
        must be callable — a ``.test()``-only object raises
        ``TypeError: 'Field' object is not callable`` on the first rule.
        """
        return self.test(event)


@dataclass
class Any:
    """True when any child condition matches the same event."""

    children: list = field(default_factory=list)

    def test(self, event: dict) -> bool:
        return any(c.test(event) for c in self.children)

    def __call__(self, event: dict) -> bool:
        return self.test(event)


@dataclass
class All:
    """True when every child condition matches the same event."""

    children: list = field(default_factory=list)

    def test(self, event: dict) -> bool:
        return all(c.test(event) for c in self.children)

    def __call__(self, event: dict) -> bool:
        return self.test(event)


@dataclass
class EventSpec:
    """A rule's event selector: match events, then apply an aggregate."""

    where: Callable[[dict], bool]
    min_count: int = 1
    # Optional field whose distinct values are counted instead of raw events.
    distinct: str | None = None
    # Optional window (seconds) within which min_count events must occur.
    window_seconds: float | None = None
    # Optional field that must be identical across aggregated events.
    group_by: str | None = None

    def select(self, events: list[dict]) -> list[dict]:
        matched = [e for e in events if self.where(e)]
        if not matched:
            return []
        if self.group_by:
            groups: dict[str, list[dict]] = {}
            for e in matched:
                groups.setdefault(str(e.get(self.group_by, "")), []).append(e)
            clusters = list(groups.values())
        else:
            clusters = [matched]

        hits: list[dict] = []
        for cluster in clusters:
            if self.window_seconds is not None:
                windowed = _sliding_window(cluster, self.window_seconds)
                if windowed:
                    hits.extend(windowed)
                continue
            if self.distinct:
                if len({str(e.get(self.distinct, "")) for e in cluster}) >= self.min_count:
                    hits.extend(cluster)
            elif len(cluster) >= self.min_count:
                hits.extend(cluster)
        return hits


def _sliding_window(events: list[dict], seconds: float, min_count: int = 2) -> list[dict]:
    """Return events in a window of `seconds` that satisfies the rule count.

    Used for beaconing / burst detection. Multiplies nothing; returns the
    matched cluster so evidence points at real events.
    """
    need = max(2, int(min_count))
    ordered = sorted(events, key=_epoch)
    for i in range(len(ordered)):
        end = _epoch(ordered[i]) + seconds
        cluster = [e for e in ordered[i:] if _epoch(e) <= end]
        if len(cluster) >= need:
            return cluster
    return []


def _epoch(event: dict) -> float:
    """Event time as a POSIX timestamp, or 0.0 when the clock is unusable.

    Accepts a numeric ``ts_epoch`` (in-memory drivers) *or* the ISO
    ``timestamp`` string that ``sandbox.normalize()`` persists. Reading only
    ``ts_epoch`` — as this once did — silently returned 0.0 for every event the
    real pipeline produces, which collapsed every sliding window to "all events
    in the group" and made the time dimension decorative.
    """
    ts = event.get("ts_epoch")
    if isinstance(ts, (int, float)):
        return float(ts)
    raw = event.get("timestamp")
    if raw is None:
        raw = (event.get("detail") or {}).get("timestamp")
    if isinstance(raw, (int, float)):
        return float(raw)
    if isinstance(raw, str) and raw.strip():
        text = raw.strip().replace("Z", "+00:00")
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            return 0.0
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.timestamp()
    return 0.0


@dataclass
class DetectionRule:
    id: str
    name: str
    severity: str
    technique: str
    spec: EventSpec
    description: str = ""
    confidence: float = 0.7
    tactics: tuple[str, ...] = ()
    # Extra human-readable evidence formatter (event -> str).
    evidence_fn: Callable[[dict], str] | None = None


# ---------------------------------------------------------------------------
# ATT&CK metadata for detection techniques
# ---------------------------------------------------------------------------
_TECHNIQUE_META: dict[str, tuple[str, str]] = {
    "T1055": ("Process Injection", "Defense Evasion"),
    "T1055.012": ("Process Hollowing", "Defense Evasion"),
    "T1059.001": ("PowerShell", "Execution"),
    "T1059.003": ("Windows Command Shell", "Execution"),
    "T1059": ("Command and Scripting Interpreter", "Execution"),
    "T1547.001": ("Registry Run Keys / Startup Items", "Persistence"),
    "T1546.003": ("WMI Event Subscription", "Persistence"),
    "T1053.005": ("Scheduled Task", "Persistence"),
    "T1543.003": ("Windows Service", "Persistence"),
    "T1056": ("Input Capture", "Credential Access"),
    "T1003.001": ("LSASS Memory", "Credential Access"),
    "T1003.002": ("Security Account Manager", "Credential Access"),
    "T1555": ("Credentials from Password Stores", "Credential Access"),
    "T1071": ("Application Layer Protocol", "Command and Control"),
    "T1105": ("Ingress Tool Transfer", "Command and Control"),
    "T1041": ("Exfiltration Over C2 Channel", "Exfiltration"),
    "T1486": ("Data Encrypted for Impact", "Impact"),
    "T1490": ("Inhibit System Recovery", "Impact"),
    "T1562.001": ("Disable or Modify Tools", "Defense Evasion"),
    "T1027": ("Obfuscated Files or Information", "Defense Evasion"),
    "T1082": ("System Information Discovery", "Discovery"),
    "T1083": ("File and Directory Discovery", "Discovery"),
    "T1047": ("Windows Management Instrumentation", "Execution"),
    "T1218.011": ("Rundll32", "Defense Evasion"),
    "T1218.010": ("Regsvr32", "Defense Evasion"),
    "T1218.005": ("Mshta", "Defense Evasion"),
    "T1140": ("Deobfuscate/Decode Files or Information", "Defense Evasion"),
    "T1070.004": ("File Deletion", "Defense Evasion"),
    "T1113": ("Screen Capture", "Collection"),
}

_LOLBINS = {
    "rundll32.exe": "T1218.011",
    "regsvr32.exe": "T1218.010",
    "mshta.exe": "T1218.005",
    "installutil.exe": "T1218.004",
    "certutil.exe": "T1140",
    "bitsadmin.exe": "T1197",
    "wmic.exe": "T1047",
}

_SCRIPT_ENGINES = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe",
                   "mshta.exe", "bash", "sh", "python.exe", "python3", "perl"}

_RANSOM_EXT = (".encrypted", ".locked", ".crypt", ".enc", ".locky", ".wcry", ".wncry")


def _proc(event: dict) -> str:
    return (event.get("process") or "").rsplit("\\", 1)[-1].rsplit("/", 1)[-1].lower()


def _target(event: dict) -> str:
    return (event.get("target") or "")


def _cmdline(event: dict) -> str:
    return (event.get("command_line") or "")


# ---------------------------------------------------------------------------
# Built-in rules — high-precision, evidence-backed
# ---------------------------------------------------------------------------
def _proc_created_where(*names: str, cmd_any: tuple[str, ...] = ()) -> Callable[[dict], bool]:
    wanted = {n.lower() for n in names}

    def _where(event: dict) -> bool:
        if event.get("event_type") not in ("process_created", "process_attempt"):
            return False
        if _proc(event) not in wanted:
            return False
        if cmd_any and not any(tok.lower() in _cmdline(event).lower() for tok in cmd_any):
            return False
        return True

    return _where


BUILTIN_RULES: list[DetectionRule] = [
    DetectionRule(
        id="EXEC_POWERSHELL_ENCODED",
        name="Encoded / Obfuscated PowerShell Execution",
        severity="HIGH",
        technique="T1059.001",
        description="PowerShell launched with an encoded or obfuscated command.",
        confidence=0.9,
        spec=EventSpec(
            where=All(
                [
                    Field("event_type", "in", ["process_created", "process_attempt"]),
                    Field("process", "iregex", r"powershell|pwsh"),
                    Field("command_line", "iregex", r"(-enc(odedcommand)?\b|-e\b|frombase64string|invoke-expression|\biex\b|downloadstring|downloadfile|invoke-webrequest|webclient)"),
                ]
            )
        ),
    ),
    DetectionRule(
        id="EXEC_POWERSHELL_DOWNLOAD",
        name="PowerShell Download Cradle",
        severity="HIGH",
        technique="T1105",
        description="PowerShell observed fetching a remote payload.",
        confidence=0.85,
        spec=EventSpec(
            where=All(
                [
                    Field("event_type", "in", ["process_created", "process_attempt"]),
                    Field("process", "iregex", r"powershell|pwsh"),
                    Field("command_line", "iregex", r"(downloadstring|downloadfile|invoke-webrequest|start-bitstransfer|\.download|net\.webclient)"),
                ]
            )
        ),
    ),
    DetectionRule(
        id="EXEC_LOLBIN",
        name="LOLBin Proxy Execution",
        severity="MEDIUM",
        technique="T1218.011",
        description="Known living-off-the-land binary executed the payload.",
        confidence=0.75,
        spec=EventSpec(
            where=All(
                [
                    Field("event_type", "in", ["process_created", "process_attempt"]),
                    Field("process", "in", list(_LOLBINS.keys())),
                ]
            ),
            min_count=1,
        ),
    ),
    DetectionRule(
        id="PERSISTENCE_RUN_KEY",
        name="Registry Run Key Persistence",
        severity="HIGH",
        technique="T1547.001",
        description="Write to a Run/RunOnce autostart registry key.",
        confidence=0.85,
        spec=EventSpec(
            where=All(
                [
                    Field("event_type", "eq", "registry_write"),
                    Field("target", "iregex", r"(currentversion\\+run|currentversion\\+runonce|\\+startup)"),
                ]
            )
        ),
    ),
    DetectionRule(
        id="PERSISTENCE_SCHEDULED_TASK",
        name="Scheduled Task Persistence",
        severity="HIGH",
        technique="T1053.005",
        description="Task scheduler used to establish persistence.",
        confidence=0.8,
        spec=EventSpec(
            where=All(
                [
                    Field("event_type", "in", ["process_created", "process_attempt"]),
                    Field("process", "iregex", r"schtasks\.exe"),
                    Field("command_line", "iregex", r"/create"),
                ]
            )
        ),
    ),
    DetectionRule(
        id="PERSISTENCE_SERVICE",
        name="Service Persistence",
        severity="HIGH",
        technique="T1543.003",
        description="A new Windows service was created or configured.",
        confidence=0.8,
        spec=EventSpec(
            where=Any(
                [
                    All([Field("event_type", "in", ["process_created", "process_attempt"]),
                         Field("process", "iregex", r"sc\.exe"),
                         Field("command_line", "iregex", r"\bcreate\b")]),
                    All([Field("event_type", "eq", "registry_write"),
                         Field("target", "iregex", r"services\\+[^\\]+\\+(imagepath|start)")]),
                ]
            )
        ),
    ),
    DetectionRule(
        id="DEFENSE_EVASION_SECURITY_TOOL",
        name="Security Tool Tampering",
        severity="HIGH",
        technique="T1562.001",
        description="Attempt to disable defenders, AMSI or event logging.",
        confidence=0.8,
        spec=EventSpec(
            where=All(
                [
                    Field("event_type", "in", ["process_created", "process_attempt", "file_written"]),
                    Field("command_line", "iregex", r"(amsi|set-mppreference|disablerealtimemonitoring|netsh\s+advfirewall|wevtutil\s+cl|vssadmin\s+delete)"),
                ]
            )
        ),
    ),
    DetectionRule(
        id="CREDENTIAL_LSASS_ACCESS",
        name="LSASS Credential Access",
        severity="CRITICAL",
        technique="T1003.001",
        description="Process opened a handle to LSASS (credential dumping).",
        confidence=0.85,
        spec=EventSpec(
            where=All(
                [
                    Field("event_type", "in", ["file_opened", "process_created"]),
                    Field("target", "iregex", r"lsass\.exe|\\+lsass\b"),
                ]
            )
        ),
    ),
    DetectionRule(
        id="CREDENTIAL_STORE_ACCESS",
        name="Browser / Credential Store Access",
        severity="HIGH",
        technique="T1555",
        description="Access to browser credential stores or wallet files.",
        confidence=0.75,
        spec=EventSpec(
            where=All(
                [
                    Field("event_type", "in", ["file_opened", "file_written"]),
                    Field("target", "iregex", r"(login data|logins\.json|cookies|key[34]\.db|signons|wallet\.dat|credential|passwords?\.txt)"),
                ]
            )
        ),
    ),
    DetectionRule(
        id="RANSOMWARE_MASS_RENAME",
        name="Ransomware Mass File Rename",
        severity="CRITICAL",
        technique="T1486",
        description="Many files renamed with a ransomware-style extension.",
        confidence=0.8,
        spec=EventSpec(
            where=Any(
                [
                    All([Field("event_type", "eq", "file_renamed"),
                         Field("target", "iregex", "|".join(re.escape(e) for e in _RANSOM_EXT))]),
                ]
            ),
            min_count=5,
        ),
    ),
    DetectionRule(
        id="INHIBIT_RECOVERY",
        name="Inhibit System Recovery",
        severity="HIGH",
        technique="T1490",
        description="Shadow copies or recovery mechanisms were deleted.",
        confidence=0.85,
        spec=EventSpec(
            where=All(
                [
                    Field("event_type", "in", ["process_created", "process_attempt"]),
                    Field("command_line", "iregex", r"(vssadmin.*delete|wbadmin.*delete|bcdedit.*recoveryenabled\s+no|wmic.*shadowcopy.*delete)"),
                ]
            )
        ),
    ),
    DetectionRule(
        id="DISCOVERY_RECON",
        name="Host / Network Discovery",
        severity="LOW",
        technique="T1082",
        description="System or network reconnaissance commands observed.",
        confidence=0.6,
        spec=EventSpec(
            where=All(
                [
                    Field("event_type", "in", ["process_created", "process_attempt"]),
                    Field("process", "iregex", r"^(whoami|systeminfo|hostname|ipconfig|net|nltest|nslookup|tasklist|wmic)\.exe$"),
                ]
            ),
            min_count=2,
        ),
    ),
    DetectionRule(
        id="DEFENSE_EVASION_FILE_DELETE",
        name="Self-Deletion / Evidence Removal",
        severity="MEDIUM",
        technique="T1070.004",
        description="File deletion consistent with anti-forensics.",
        confidence=0.55,
        spec=EventSpec(
            where=All(
                [
                    Field("event_type", "eq", "file_deleted"),
                    Field("target", "iregex", r"\.(exe|dll|bat|ps1|tmp)$"),
                ]
            ),
            min_count=3,
        ),
    ),
    DetectionRule(
        id="NETWORK_BEACONING",
        name="Periodic C2 Beaconing",
        severity="HIGH",
        technique="T1071",
        description="Regular, repeated network callbacks to the same endpoint.",
        confidence=0.7,
        spec=EventSpec(
            where=Field("event_type", "in", ["network_connect", "network_send"]),
            min_count=4,
            group_by="target",
            # Deliberately no `window_seconds`: a 60s window can hold at most
            # three events of a realistic 30s beacon cadence, so it made the
            # rule unable to fire on exactly the pattern it exists to catch.
            # The `_is_beacon` refinement below does the real work — it measures
            # the interval and jitter across the whole run instead.
        ),
    ),
    DetectionRule(
        id="EXFIL_LARGE_UPLOAD",
        name="Exfiltration-Scale Network Activity",
        severity="HIGH",
        technique="T1041",
        description="Sustained outbound data transfer observed.",
        confidence=0.6,
        spec=EventSpec(
            where=Field("event_type", "eq", "network_send"),
            min_count=8,
        ),
    ),
    DetectionRule(
        id="EXEC_SCRIPT_INTERPRETER_CHAIN",
        name="Suspicious Interpreter Chain",
        severity="HIGH",
        technique="T1055",
        description="Script interpreter spawned a non-script process (injection / loader chain).",
        confidence=0.65,
        spec=EventSpec(
            where=All(
                [
                    Field("event_type", "eq", "process_created"),
                    Field("process", "in", list(_SCRIPT_ENGINES)),
                    Field("parent_pid", "exists"),
                ]
            )
        ),
    ),
]


# ---------------------------------------------------------------------------
# Evaluation
# ---------------------------------------------------------------------------
def _evidence(event: dict, default: bool = False) -> str:
    et = event.get("event_type", "event")
    proc = event.get("process") or "?"
    target = event.get("target") or event.get("command_line") or ""
    if target:
        return f"{et}: {proc} → {target[:180]}"
    return f"{et}: {proc}"


# ---------------------------------------------------------------------------
# Beaconing refinement
# ---------------------------------------------------------------------------
# A C2 beacon is *regular* and *spaced*: its inter-arrival gaps cluster tightly
# around a cadence the operator chose. Ordinary traffic is the opposite — bursty.
# Measured on this host, benign Windows/Edge traffic opens 4-27 connections to a
# single Microsoft/Azure endpoint with a mean gap of 0.0-1.6s and jitter
# (stdev/mean) of 0.11-1.70. Requiring both a real cadence and low jitter
# separates the two without maintaining an IP-reputation database.
_BEACON_MIN_EVENTS = 4
_BEACON_MIN_INTERVAL_SECONDS = 5.0
_BEACON_MAX_JITTER = 0.35


def _beacon_stats(events: list[dict]) -> tuple[int, float, float]:
    """``(n, mean_gap_seconds, jitter)`` for one target's callbacks."""
    times = sorted(_epoch(e) for e in events)
    gaps = [b - a for a, b in zip(times, times[1:]) if b - a > 0]
    if not gaps:
        return len(times), 0.0, float("inf")
    mean = sum(gaps) / len(gaps)
    if mean <= 0:
        return len(times), 0.0, float("inf")
    var = sum((g - mean) ** 2 for g in gaps) / len(gaps)
    return len(times), mean, (var ** 0.5) / mean


def _is_beacon(events: list[dict]) -> bool:
    """True when a target's callbacks look scheduled rather than bursty."""
    n, mean_gap, jitter = _beacon_stats(events)
    return (
        n >= _BEACON_MIN_EVENTS
        and mean_gap >= _BEACON_MIN_INTERVAL_SECONDS
        and jitter <= _BEACON_MAX_JITTER
    )


def _target_host(target: str) -> str:
    """Host part of a ``host``, ``host:port``, ``[v6]:port`` or URL target."""
    host = (target or "").strip().lower()
    if not host:
        return ""
    if "://" in host:
        host = host.split("://", 1)[1]
    host = host.split("/", 1)[0]
    if host.startswith("[") and "]" in host:
        return host[1 : host.index("]")]
    if host.count(":") == 1:
        host = host.split(":", 1)[0]
    return host


def _is_benign_beacon_target(target: str) -> bool:
    """Vendor/update infrastructure is never C2, however regular it looks."""
    host = _target_host(target)
    return bool(host) and ioc_scoring.is_benign_host(host)


def _default_rules() -> list[DetectionRule]:
    """Built-in rules plus every translated Sigma rule.

    Sigma is imported lazily because it imports this module for the DSL. A
    failure there must not take the built-in detections down with it — but it
    is logged at ERROR rather than swallowed, since a silently thinner ruleset
    is exactly the failure mode this project keeps running into.
    """
    try:
        from . import sigma_rules

        return [*BUILTIN_RULES, *sigma_rules.load()]
    except Exception:  # noqa: BLE001 - degrade, but loudly
        logger.exception("sigma rules unavailable; evaluating built-in rules only")
        return list(BUILTIN_RULES)


def rules_by_id() -> dict[str, DetectionRule]:
    """Every loaded rule, keyed by id.

    Lets a consumer that only has a *detection* (which carries `detection_id`)
    get back to the rule that produced it — detection-as-code uses this to
    re-emit a rule's own predicate rather than guessing one from the evidence.
    """
    return {rule.id: rule for rule in _default_rules()}


def evaluate(events: list[dict], rules: list[DetectionRule] | None = None) -> list[dict]:
    """Run every rule over the events, returning named detections.

    Post-processing removes weak interpreter-chain noise (a normal shell
    spawning a child is common) and collapses duplicate findings so the report
    reads cleanly. Duplicates are real now that built-in and Sigma rules run
    over the same events and legitimately describe the same behaviour — see
    :func:`_collapse_duplicates`.
    """
    if not events:
        return []
    selected = rules if rules is not None else _default_rules()
    proc_by_pid = {
        e.get("pid"): _proc(e)
        for e in events
        if e.get("event_type") == "process_created" and e.get("pid") is not None
    }
    detections: list[dict] = []
    for rule in selected:
        hits = rule.spec.select(events)
        if not hits:
            continue
        # Refine the interpreter-chain rule: only interesting when the parent
        # is a script engine AND the child is not itself a script engine.
        if rule.id == "EXEC_SCRIPT_INTERPRETER_CHAIN":
            refined = []
            for e in hits:
                parent = proc_by_pid.get(e.get("parent_pid"))
                if parent and re.search(r"cmd|powershell|wsh|mshta|bash|sh|python|perl", parent):
                    if not re.search(r"cmd|powershell|wsh|mshta|bash|sh|python|perl", _proc(e)):
                        refined.append(e)
            hits = refined
            if not hits:
                continue
        # Refine the beaconing rule: repetition alone is not beaconing. Vendor
        # infrastructure is dropped outright, and what remains must show a real
        # cadence with low jitter — otherwise a burst of normal HTTPS to one
        # endpoint would be reported as HIGH-severity C2 activity.
        if rule.id == "NETWORK_BEACONING":
            groups: dict[str, list[dict]] = {}
            for e in hits:
                groups.setdefault(str(e.get("target") or ""), []).append(e)
            refined = []
            for target, group in groups.items():
                if _is_benign_beacon_target(target):
                    continue
                if _is_beacon(group):
                    refined.extend(group)
            hits = refined
            if not hits:
                continue
        sample = hits[:5]
        technique_id = rule.technique
        technique_name, tactic = _TECHNIQUE_META.get(
            technique_id, (technique_id, "Other")
        )
        detections.append(
            {
                "detection_id": rule.id,
                "name": rule.name,
                "description": rule.description,
                "severity": rule.severity,
                "confidence": rule.confidence,
                "technique_id": technique_id,
                "technique_name": technique_name,
                "tactic": tactic,
                "count": len(hits),
                "evidence": [_evidence(e) for e in sample],
                "events": [
                    {
                        "event_type": e.get("event_type"),
                        "process": e.get("process"),
                        "pid": e.get("pid"),
                        "target": e.get("target"),
                        "command_line": e.get("command_line"),
                    }
                    for e in sample
                ],
                # Identity for duplicate collapsing: the technique plus the
                # exact set of events this rule flagged. Two rules that flag
                # *different* events stay separate even on a shared technique.
                "_key": (technique_id, frozenset(id(e) for e in hits)),
            }
        )
    detections.sort(key=lambda d: (-_severity_rank(d["severity"]), -d["confidence"]))
    return _collapse_duplicates(detections)


def _collapse_duplicates(detections: list[dict]) -> list[dict]:
    """Keep one detection per (technique, exact event set).

    Built-in and Sigma rules overlap by design — a rule corpus that re-states
    known behaviour is normal, and both engines now see the same events. But
    reporting ``T1059.001`` twice under two names is noise, not extra signal.
    The surviving detection (already first, since the list is sorted by severity
    then confidence) records the collapsed ids in ``merged_detections`` so the
    merge stays auditable rather than looking like the rule never ran.
    """
    kept: list[dict] = []
    by_key: dict[tuple, dict] = {}
    for detection in detections:
        key = detection.pop("_key", None)
        if key is None:
            kept.append(detection)
            continue
        winner = by_key.get(key)
        if winner is None:
            by_key[key] = detection
            kept.append(detection)
            continue
        winner.setdefault("merged_detections", []).append(detection["detection_id"])
    return kept


_SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}


def _severity_rank(value: str) -> int:
    return _SEV_RANK.get((value or "").upper(), 0)


def summarize(detections: list[dict]) -> dict:
    by_severity: dict[str, int] = {}
    techniques: set[str] = set()
    worst = "INFO"
    for d in detections:
        by_severity[d["severity"]] = by_severity.get(d["severity"], 0) + 1
        techniques.add(d["technique_id"])
        # Derive the worst severity from the data rather than trusting the
        # caller's ordering: detections reloaded from the database arrive in
        # whatever order the query used, and a mis-ordered list would silently
        # report a MEDIUM finding as the headline of a CRITICAL run.
        if _severity_rank(d["severity"]) > _severity_rank(worst):
            worst = d["severity"]
    return {
        "total": len(detections),
        "by_severity": by_severity,
        "techniques": sorted(techniques),
        "highest": worst if detections else "INFO",
    }
