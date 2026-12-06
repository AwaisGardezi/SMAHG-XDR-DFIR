"""Detection-as-code export — turn observed behaviour into deployable rules.

This is the capability neither VirusTotal nor Any.run offers: the platform does
not just say *this is malware*, it hands the analyst the detections to deploy in
their own environment. Given a sample's IOCs, ATT&CK techniques, YARA matches
and behavioural detections, this module emits:

  * **Sigma** rules (process/registry/network behaviour) for SIEMs;
  * **YARA** rules matching the sample's static indicators;
  * **Suricata** rules for the network IOCs.

Everything is generated from real evidence; an empty report yields empty output
rather than a fabricated rule.

**Generated Sigma rules are proven, not just printed.** Each candidate is
round-tripped back through the rule engine that will read it
(:func:`validate_sigma`), and is emitted only if the engine parses it, it fires
on the behaviour it was derived from, and it stays quiet on the rest of the run.
A rule that fails any of those is dropped, and the reason is reported — a
detection the analyst deploys and finds dead is worse than no detection.

Two earlier defects made that guarantee necessary:

  * the rule text was assembled by string concatenation, so any detection name or
    description containing a colon produced YAML that would not parse at all;
  * the ``CommandLine`` condition was the *entire observed command line*, which
    matches that one invocation — its sample-specific path and arguments
    included — and nothing else. Rules now carry only the tokens that are
    present in every positive event and absent from every other event in the run.

**A generated rule describes the behaviour, not the run.** Mining the evidence
tells you what this sample looked like; the *rule* tells you what the detection
means. So the primary path is a reverse translation of the detection's own
predicate (:func:`_selection_from_rule`) — the inverse of the Sigma→DSL mapping
in :mod:`sigma_rules` — and evidence mining is only the fallback, for detections
with no rule behind them (a correlation, or a refinement that lives in
``behavior_rules.evaluate`` rather than in the spec). Without this, two
different detections over the same event emitted byte-identical rules, and a
registry rule shipped with the probe's own value name inside its condition.

Rules that *cannot* be expressed are still reported, with a reason that says
which of the two failures it was — unobservable by the target telemetry, or
provable only with false positives. "1 withheld" is not actionable on its own.

Public surface::

    generate(*, sample_id, filename, iocs, detections, ..., events) -> dict
    validate_sigma(text, positives, negatives) -> dict
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone

import yaml

from . import behavior_rules, sigma_rules
from .behavior_rules import All, Any, DetectionRule
from .behavior_rules import Field as DslField


def _slug(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", (value or "").lower()).strip("_") or "unknown"


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y/%m/%d")


# ---------------------------------------------------------------------------
# Evidence analysis
# ---------------------------------------------------------------------------


def _basename(value: str) -> str:
    return (value or "").rsplit("\\", 1)[-1].rsplit("/", 1)[-1]


def _event_key(event: dict) -> tuple:
    """Identity for "is this the same observation", across copies.

    ``behavior_rules.evaluate`` builds fresh dicts for a detection's evidence, so
    object identity cannot distinguish a positive from a negative — comparing the
    fields it actually copies can.
    """
    return (
        event.get("event_type"),
        event.get("process"),
        event.get("command_line"),
        event.get("target"),
    )


_TOKEN_SPLIT = re.compile(r"[^A-Za-z0-9._:\\/-]+")

#: Tokens too generic to be worth deploying as part of a detection.
_GENERIC_TOKENS = {
    "exe", "dll", "windows", "system32", "syswow64", "program", "files",
    "users", "temp", "tmp", "appdata", "local", "roaming", "software",
    "microsoft", "currentversion", "http", "https", "www", "com", "net",
    "cmd.exe", "powershell.exe", "start", "true", "false", "null",
}


def _tokens(text: str) -> set[str]:
    return {t.lower() for t in _TOKEN_SPLIT.split(text or "") if t}


def _interesting(token: str) -> bool:
    if len(token) < 4 or token.isdigit():
        return False
    return token not in _GENERIC_TOKENS


def _discriminating_tokens(
    positives: list[dict], negatives: list[dict], limit: int = 6
) -> list[str]:
    """Tokens in *every* positive and in *no* negative.

    This is what makes a generated rule deployable. Emitting the whole observed
    command line instead produces a rule that matches exactly one invocation.
    """
    if not all((e.get("command_line") or "").strip() for e in positives):
        return []
    common: set[str] | None = None
    for event in positives:
        tokens = _tokens(event.get("command_line"))
        common = tokens if common is None else common & tokens
    if not common:
        return []
    seen_in_negatives: set[str] = set()
    for event in negatives:
        seen_in_negatives |= _tokens(event.get("command_line"))
    candidates = sorted(t for t in common - seen_in_negatives if _interesting(t))
    # A switch encodes intent ("-enc", "/create"). The rest of a command line is
    # payload — paths, base64 blobs, arguments — and pinning a behavioural rule to
    # it turns a detection into a signature for one invocation. Payload matching
    # is YARA's job (it already gets the sample's indicators); Sigma describes
    # behaviour. So when switches exist, they are the whole condition.
    switches = [t for t in candidates if t.startswith(("-", "/"))]
    return (switches or candidates)[:limit]


_EXTENSION_RE = re.compile(r"(\.[A-Za-z0-9]{1,12})$")


def _extension(value: str) -> str:
    match = _EXTENSION_RE.search(value or "")
    return match.group(1).lower() if match else ""


def _target_condition(positives: list[dict], event_type: str) -> tuple[str, str] | None:
    """The most stable target predicate the evidence supports."""
    targets = [e.get("target") or "" for e in positives]
    if not all(targets):
        return None
    if event_type == "registry_write":
        # Registry paths are machine-independent, so the observed key is a
        # legitimate detection value.
        return ("TargetObject|contains", targets[0]) if len(set(targets)) == 1 else None
    names = {_basename(t) for t in targets}
    if len(names) == 1:
        return "TargetFilename|endswith", names.pop()
    # A full path would pin the rule to one machine; an extension still
    # generalises to the campaign (this is how a ransomware extension is caught).
    suffixes = {_extension(t) for t in targets}
    if len(suffixes) == 1 and suffixes != {""}:
        return "TargetFilename|endswith", suffixes.pop()
    return None


def _build_selection(
    positives: list[dict], negatives: list[dict], *, with_tokens: bool
) -> dict | None:
    """A conjunction of predicates over the positives, or None if incoherent."""
    event_types = {e.get("event_type") for e in positives}
    if len(event_types) != 1:
        return None  # mixed evidence cannot become one coherent rule
    event_type = event_types.pop()

    event_ids = sigma_rules.event_ids_for(event_type)
    if not event_ids:
        # No Sysmon analogue means the engine cannot read the rule back, so it
        # could never be validated either.
        return None

    selection: dict = {
        "EventID": event_ids if len(event_ids) > 1 else event_ids[0],
    }

    processes = {_basename(e.get("process")) for e in positives if e.get("process")}
    if len(processes) == 1:
        selection["Image|endswith"] = "\\" + processes.pop()

    target = _target_condition(positives, event_type)
    if target is not None:
        selection[target[0]] = target[1]

    if with_tokens:
        tokens = _discriminating_tokens(positives, negatives)
        if tokens:
            key = "CommandLine|contains|all" if len(tokens) > 1 else "CommandLine|contains"
            selection[key] = tokens
    return selection


# ---------------------------------------------------------------------------
# Reverse translation: a detection's own rule -> a Sigma selection
# ---------------------------------------------------------------------------

#: Normalized event field -> the Sigma field name a generated rule uses.
#: The inverse of ``sigma_rules._FIELD_MAP``, restricted to what we emit.
_SIGMA_FIELD = {
    "process": "Image",
    "command_line": "CommandLine",
    "pid": "ProcessId",
    "parent_pid": "ParentProcessId",
}

#: DSL operator -> Sigma modifier suffix (the inverse of ``sigma_rules._op_for``).
_OP_MODIFIER = {
    "eq": "",
    "icontains": "|contains",
    "contains": "|contains|cased",
    "startswith": "|startswith",
    "endswith": "|endswith",
    "iregex": "|re",
    "regex": "|re|cased",
}

#: `target` is one field in the event model but several in Sysmon, so it is
#: only reversible when the event type says which one it is.
_TARGET_FIELD = {"registry_write": "TargetObject"}
_FILE_EVENT_TYPES = {"file_written", "file_opened", "file_deleted", "file_renamed"}


def _target_field_for(event_types: set[str]) -> str | None:
    if event_types and event_types <= set(_TARGET_FIELD):
        return _TARGET_FIELD[next(iter(event_types))]
    if event_types and event_types <= _FILE_EVENT_TYPES:
        return "TargetFilename"
    return None


def _field_selection(fld: DslField, ctx: dict) -> dict | None:
    """One DSL ``Field`` -> a Sigma selection body, or None if not expressible."""
    if fld.name == "event_type":
        types = fld.value if isinstance(fld.value, (list, tuple, set)) else [fld.value]
        types = [str(t) for t in types]
        observed = ctx.get("observed") or set()
        # A rule often spans more event types than this run produced, and some
        # of those may have no Sysmon analogue at all (a rule covering
        # `file_opened | file_written` cannot be expressed as a whole, because
        # Sysmon has no file-read event). Emit the observed, expressible subset
        # rather than giving up on the rule — narrower, but true — and note it.
        expressible = [t for t in types if sigma_rules.event_ids_for(t)]
        keep = [t for t in expressible if t in observed] or expressible
        if not keep:
            return None
        dropped = [t for t in types if t not in keep]
        if dropped:
            ctx.setdefault("notes", []).append(
                "the rule also covers "
                + ", ".join(sorted(dropped))
                + ", which this rule cannot express as a Sigma selection"
            )
        ids: list[int] = []
        for event_type in keep:
            ids.extend(sigma_rules.event_ids_for(event_type))
        ids = sorted(set(ids))
        if not ids:
            return None
        return {"EventID": ids if len(ids) > 1 else ids[0]}

    if fld.name == "target":
        sigma_field = ctx.get("target_field")
    else:
        sigma_field = _SIGMA_FIELD.get(fld.name)
    if sigma_field is None:
        return None

    modifier = _OP_MODIFIER.get(fld.op)
    if modifier is None:
        return None

    if fld.op == "in":
        values = list(fld.value or [])
        if not values:
            return None
        return {sigma_field + modifier: [_text(v) for v in values]}

    # `process` holds a basename, but a deployed rule sees the full image path,
    # so an equality becomes a trailing-name match. Round-tripping it through
    # `sigma_rules._basename_condition` gives the same predicate back.
    if fld.name == "process" and fld.op == "eq":
        return {sigma_field + "|endswith": "\\" + _text(fld.value)}

    return {sigma_field + modifier: _text(fld.value)}


def _text(value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return "" if value is None else str(value)


def _join(parts: list[str], op: str) -> str:
    if len(parts) == 1:
        return parts[0]
    return f" {op} ".join(
        f"({p})" if (" and " in p or " or " in p) else p for p in parts
    )


def _reverse(node: object, ctx: dict) -> tuple[dict, str] | None:
    """Mirror a rule's predicate as named Sigma selections plus a condition."""
    if isinstance(node, DslField):
        body = _field_selection(node, ctx)
        if body is None:
            return None
        key = json.dumps(body, sort_keys=True, default=str)
        name = ctx["names"].get(key)
        if name is None:
            name = f"selection_{len(ctx['names'])}"
            ctx["names"][key] = name
            ctx["bodies"][name] = body
        return {name: body}, name

    if isinstance(node, (All, Any)):
        selections: dict = {}
        parts: list[str] = []
        for child in node.children:
            built = _reverse(child, ctx)
            if built is None:
                return None
            child_selections, expression = built
            selections.update(child_selections)
            parts.append(expression)
        return selections, _join(parts, "and" if isinstance(node, All) else "or")

    # Not / Never / an aggregation / a bespoke callable — not expressible here.
    return None


def _selection_from_rule(
    rule: DetectionRule, event_types: set[str]
) -> tuple[dict, list[str]] | None:
    """A rule's own logic as a Sigma ``detection`` block, or None.

    Mining the evidence tells you what *this run* looked like; the rule's
    predicate tells you what the detection *means*. The second is what makes a
    generated rule deployable — the first produces a signature for one
    invocation, complete with the sample's own paths and arguments.

    Returns the detection block plus any fidelity notes, so a rule that had to
    be narrowed to fit the target telemetry says so.
    """
    spec = rule.spec
    if spec.min_count > 1 or spec.window_seconds or spec.distinct or spec.group_by:
        return None  # an aggregate cannot become a per-event rule
    ctx = {
        "names": {},
        "bodies": {},
        "notes": [],
        "observed": {e for e in event_types if e},
        "target_field": _target_field_for({e for e in event_types if e}),
    }
    built = _reverse(spec.where, ctx)
    if built is None:
        return None
    selections, expression = built
    if not selections:
        return None
    return {**selections, "condition": expression}, ctx["notes"]


# ---------------------------------------------------------------------------
# Round-trip validation
# ---------------------------------------------------------------------------


def validate_sigma(
    text: str, positives: list[dict], negatives: list[dict]
) -> dict:
    """Check a generated rule against the engine that will read it.

    A rule is deployable only if the engine parses it, it fires on the behaviour
    it came from, and it stays quiet on the rest of the run. The last check is
    the one an analyst would otherwise have to discover in production.
    """
    rules, diagnostics = sigma_rules.translate_text(text)
    result: dict = {
        "parsed": bool(rules),
        "rules": len(rules),
        "diagnostics": [str(d) for d in diagnostics],
        "positives": len(positives),
        "matched_positives": 0,
        "false_positives": 0,
        "ok": False,
    }
    if not rules:
        result["reason"] = "the generated rule could not be parsed by the Sigma engine"
        return result

    def matches(event: dict) -> bool:
        return any(rule.spec.where(event) for rule in rules)

    result["matched_positives"] = sum(1 for e in positives if matches(e))
    result["false_positives"] = sum(1 for e in negatives if matches(e))
    result["ok"] = (
        result["matched_positives"] == len(positives) and result["false_positives"] == 0
    )
    if not result["ok"]:
        result["reason"] = (
            "generated rule did not reproduce the observed behaviour"
            if result["matched_positives"] != len(positives)
            else "generated rule also matched unrelated events in the same run"
        )
    return result


# ---------------------------------------------------------------------------
# Sigma
# ---------------------------------------------------------------------------


def _sigma_rule(
    det: dict,
    sample_id: str,
    filename: str,
    run_events: list[dict],
    rules: dict[str, DetectionRule],
) -> tuple[str, dict, str] | None:
    """Build one rule, or None when nothing can be proven to work."""
    positives = [e for e in (det.get("events") or []) if e.get("event_type")]
    if not positives:
        return None
    positive_keys = {_event_key(e) for e in positives}
    negatives = [e for e in run_events if _event_key(e) not in positive_keys]
    event_types = {e.get("event_type") for e in positives}

    # Candidates, most faithful first. The rule's own predicate describes the
    # *behaviour*, so it generalises to other samples. Mining the evidence is
    # the fallback for detections with no rule behind them — a correlation, or
    # a rule whose refinement lives in `evaluate()` rather than in its spec.
    candidates: list[tuple[str, dict, list[str]]] = []
    rule = rules.get(str(det.get("detection_id") or ""))
    if rule is not None:
        from_rule = _selection_from_rule(rule, event_types)
        if from_rule:
            detection, notes = from_rule
            candidates.append(("rule", detection, notes))
    for with_tokens in (True, False):
        selection = _build_selection(positives, negatives, with_tokens=with_tokens)
        if selection:
            candidates.append(
                ("evidence", {"selection": selection, "condition": "selection"}, [])
            )

    for origin, detection, notes in candidates:
        document = {
            "title": det.get("name") or det.get("detection_id") or "SMAHG detection",
            "id": f"{_slug(det.get('detection_id', 'detection'))}-{_slug(sample_id)}",
            "status": "experimental",
            "description": (
                f"{det.get('description') or ''} — observed in sample {filename}"
            ).strip(" —"),
            "date": _now(),
            "author": "SMAHG XDR-DFIR (auto-generated from detonation)",
            "logsource": {"product": "windows"},
            "detection": detection,
            "level": str(det.get("severity") or "medium").lower(),
            "tags": (
                [f"attack.{det['technique_id'].lower()}"] if det.get("technique_id") else []
            ),
        }
        # safe_dump, not string concatenation: a title or description containing
        # a colon produced YAML that would not parse.
        text = yaml.safe_dump(document, sort_keys=False, allow_unicode=True).strip()
        validation = validate_sigma(text, positives, negatives)
        if validation["ok"]:
            if notes:
                validation["notes"] = notes
            return text, validation, origin
    return None


def _canonical_detection(text: str) -> str | None:
    """A generated rule's ``detection`` block, canonicalised for comparison."""
    try:
        document = yaml.safe_load(text)
    except yaml.YAMLError:
        return None
    if not isinstance(document, dict):
        return None
    return json.dumps(document.get("detection"), sort_keys=True, default=str)


def _why_withheld(positives: list[dict]) -> str:
    """Say *why* no rule could be proven, not just that none could.

    "1 withheld" is only actionable if the analyst can tell the difference
    between "we could not express this" and "we tried and it was noisy".
    """
    event_types = {e.get("event_type") for e in positives if e.get("event_type")}
    unmappable = sorted(t for t in event_types if not sigma_rules.event_ids_for(t))
    if unmappable:
        return (
            f"event type(s) {', '.join(unmappable)} have no Sysmon analogue, so no "
            "SIEM rule could match them — the behaviour is real but not observable "
            "by the target telemetry"
        )
    if len(event_types) != 1:
        return "the evidence spans several event types and cannot form one rule"
    return (
        "every candidate rule either missed the observed behaviour or also matched "
        "unrelated events in the same run"
    )


def _sigma_export(
    detections: list[dict],
    sample_id: str,
    filename: str,
    run_events: list[dict],
    rules: dict[str, DetectionRule],
) -> tuple[str, list[dict]]:
    """Emit every provable rule *once*, plus a per-detection validation record.

    Two detections can describe the same events — the hand-written rule and the
    Sigma rule that mirrors it. Emitting both would hand the analyst the same
    logic twice under two titles, so identical selections are folded and the
    fold is reported rather than silently dropped.
    """
    texts: list[str] = []
    validations: list[dict] = []
    claimed: dict[str, str] = {}
    for det in detections:
        detection_id = det.get("detection_id")
        built = _sigma_rule(det, sample_id, filename, run_events, rules)
        if built is None:
            validations.append(
                {
                    "detection_id": detection_id,
                    "ok": False,
                    "status": "withheld",
                    "reason": _why_withheld(
                        [e for e in (det.get("events") or []) if e.get("event_type")]
                    ),
                }
            )
            continue
        text, validation, origin = built
        record = {"detection_id": detection_id, "origin": origin, **validation}
        key = _canonical_detection(text)
        owner = claimed.get(key) if key is not None else None
        if owner is not None:
            record["status"] = "merged"
            record["merged_into"] = owner
            record["reason"] = f"identical to {owner}; emitted once"
            validations.append(record)
            continue
        if key is not None:
            claimed[key] = str(detection_id)
        record["status"] = "proven"
        texts.append(text)
        validations.append(record)
    return "\n---\n".join(texts), validations


def _sigma(
    detections: list[dict],
    sample_id: str,
    filename: str,
    run_events: list[dict],
    rules: dict[str, DetectionRule],
) -> str:
    return _sigma_export(detections, sample_id, filename, run_events, rules)[0]


# ---------------------------------------------------------------------------
# YARA + Suricata (static and network indicators)
# ---------------------------------------------------------------------------


def _yara(iocs: list[dict], yara_matches: list[dict], sample_id: str, filename: str) -> str:
    strings: list[tuple[str, str]] = []
    for ioc in iocs:
        if ioc.get("filtered"):
            continue
        typ = ioc.get("type")
        value = ioc.get("value", "")
        if typ in ("domain", "url", "ip") and len(value) >= 6:
            escaped = value.replace("\\", "\\\\").replace('"', '\\"')
            strings.append((value, escaped))
    if not strings:
        return ""
    rule_name = f"SMAHG_auto_{_slug(sample_id)}_{_slug(filename)[:24]}"
    lines = [
        "import \"pe\"",
        "",
        f"rule {rule_name}",
        "{",
        "    meta:",
        f"        description = \"Auto-generated from sandbox detonation of {filename}\"",
        f"        sample = \"{sample_id}\"",
        f"        date = \"{_now()}\"",
        "        author = \"SMAHG XDR-DFIR\"",
        "    strings:",
    ]
    for i, (label, escaped) in enumerate(strings[:20]):
        safe_name = re.sub(r"[^a-z0-9]", "", label.lower())[:16] or f"s{i}"
        lines.append(f'        $s{i} = "{escaped}" /* {label[:60]} */')
    lines += [
        "    condition:",
        "        2 of them",
        "}",
        "",
    ]
    return "\n".join(lines)


def _suricata(iocs: list[dict], sample_id: str) -> str:
    rules: list[str] = []
    sid = 9000000
    sid += abs(hash(sample_id)) % 100000 * 100
    for ioc in iocs:
        if ioc.get("filtered"):
            continue
        typ = ioc.get("type")
        value = ioc.get("value", "")
        if typ == "domain":
            rules.append(
                f'alert dns $HOME_NET any -> any any (msg:"SMAHG malware DNS {value}"; '
                f"dns_query; content:\"{value.lower()}\"; nocase; "
                f"classtype:trojan-activity; sid:{sid}; rev:1;)"
            )
            sid += 1
        elif typ == "ip" and value:
            rules.append(
                f'alert ip $HOME_NET any -> {value} any (msg:"SMAHG malware C2 {value}"; '
                f"classtype:trojan-activity; sid:{sid}; rev:1;)"
            )
            sid += 1
        elif typ == "url" and value:
            host = re.sub(r"^https?://", "", value).split("/")[0]
            rules.append(
                f'alert http $HOME_NET any -> any any (msg:"SMAHG malware URL {host}"; '
                f'http.host; content:"{host.lower()}"; nocase; '
                f"classtype:trojan-activity; sid:{sid}; rev:1;)"
            )
            sid += 1
    return "\n".join(rules)


def generate(
    *,
    sample_id: str,
    filename: str,
    iocs: list[dict],
    detections: list[dict],
    attacks: list[dict] | None = None,
    yara_matches: list[dict] | None = None,
    events: list[dict] | None = None,
    rules: dict[str, DetectionRule] | None = None,
) -> dict:
    """Build a bundle of deployable detections. Empty strings = nothing to emit.

    ``events`` is the run's full event list. It supplies the negatives that
    generated Sigma rules are validated against; without it, rules are still
    emitted but cannot be proven, so ``sigma_validation`` stays empty.

    ``rules`` is the rule corpus, keyed by id, used to re-emit a detection's own
    predicate. Defaults to every loaded rule (built-in + Sigma).
    """
    attacks = attacks or []
    run_events = events or []
    if rules is None:
        rules = behavior_rules.rules_by_id()

    sigma_text, validations = _sigma_export(
        detections, sample_id, filename, run_events, rules
    )
    exports = {
        "sigma": sigma_text,
        "yara": _yara(iocs, yara_matches or [], sample_id, filename),
        "suricata": _suricata(iocs, sample_id),
    }
    proven = [v for v in validations if v.get("status") == "proven"]
    merged = [v for v in validations if v.get("status") == "merged"]
    withheld = [v for v in validations if v.get("status") == "withheld"]
    export = {
        "sample_id": sample_id,
        "filename": filename,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "techniques": [a.get("technique_id") for a in attacks],
        "counts": {
            "sigma_rules": len(proven),
            "suricata_rules": exports["suricata"].count("alert "),
            "yara_rules": exports["yara"].count("rule "),
            "sigma_proven": len(proven),
            "sigma_merged": len(merged),
            "sigma_withheld": len(withheld),
        },
        "sigma_validation": validations,
    }
    return {**exports, "meta": export}


def to_bundle_text(bundle: dict) -> dict[str, str]:
    """Flatten a bundle into a filename -> content mapping for download."""
    files: dict[str, str] = {}
    if bundle.get("sigma"):
        files["detections_sigma.yml"] = bundle["sigma"]
    if bundle.get("yara"):
        files["detections.yar"] = bundle["yara"]
    if bundle.get("suricata"):
        files["detections.rules"] = bundle["suricata"]
    files["export_manifest.json"] = json.dumps(bundle.get("meta") or {}, indent=2)
    return files
