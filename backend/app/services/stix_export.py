"""STIX 2.1 export — intel that survives the trip to someone else's SIEM.

Everything here exists to make one guarantee: **what leaves this platform is
valid STIX and true**. An indicator bundle is not a report a human reads and
mentions in a meeting; it is ingested by a SOAR playbook and acted on. A bundle
that a strict consumer rejects takes the whole export with it, and an indicator
that is wrong generates false positives in someone else's environment.

That guarantee is enforced, not asserted. Every object is round-tripped through
a real STIX parser before it is emitted, and anything that fails is dropped and
reported rather than shipped (see :func:`build_bundle`). This is the same gate
the Sigma generator applies in :mod:`detections`, for the same reason.

Eight defects made that gate necessary. They were found by validating a live
bundle with `stix2`, not by reading the code:

  * **A Bundle carries no `spec_version`.** The old code declared `"2.1"`, which
    the spec rejects; the "obvious" fix of `"2.0"` is also rejected, because a
    2.0 bundle may not contain the 2.1 objects it exists to carry. Both
    alternatives make the *entire* bundle invalid, so a strict consumer discards
    every object in it, not just the offending field.
  * **A bundle id must be a UUIDv4.** The library rejects v5 ids outright, so
    the deterministic-id helper used everywhere else cannot be used here.
  * **Pattern string literals were not escaped.** `\\` and `'` are the two
    characters the pattern grammar gives meaning to, and Windows paths and
    registry keys are full of the first — so 18 of 275 objects were unparseable,
    and they were precisely the DFIR-relevant ones.
  * **63 `attack-pattern` objects shared 6 ids** (one id appeared 19 times).
    Duplicate ids in one bundle are invalid; consumers either error or silently
    collapse them.
  * **Filtered IOCs were exported as malicious intel** — every vendor/noise
    indicator, including `login.live.com`. Same bug class as the YARA/Suricata
    generator: an indicator you have already decided is benign is not intel.
    The verdict is also applied per *indicator*, not per row: `login.live.com`
    is filtered in one analysis and not in another, so excluding only the
    filtered row still shipped it.
  * **The stored verdict is not the whole story.** `filtered` is only set once
    an analysis has been *scored*, and the corpus still holds 168 of 211 rows
    from before that column existed. Those rows shipped
    `slscr.update.microsoft.com` and `v10.events.data.microsoft.com` as
    `malicious-activity` — benign by our own definition, never judged. The
    export now asks the scorer itself (:func:`_scorer_refuses`), and reports
    those exclusions separately so the gap stays visible instead of being
    papered over.
  * **Values that are not what their type claims.** Once the noise was gone the
    bundle was *valid* but still not *true*: `payload.exe`, `stage1.sh`,
    `socket.socket`, `s.connect`, `calc.pdb` and `readme.txtpk` were all stored
    as `domain` IOCs (the extraction regex accepts anything shaped like
    `\\w+\\.\\w{2,}`) and shipped as `domain-name:value` indicators for names that
    do not exist. The exporter now asks whether the value is a domain at all —
    see :func:`_value_matches_type`.
  * **Non-addressable IOC types were emitted as `[indicator:pattern = '...']`** —
    a self-referential pattern naming no observable. It matches nothing and
    means nothing, and it only parsed at all because the validator was lenient.
  * **`hash_md5` was labelled `SHA-256`** in the pattern.
  * **YARA matches shipped `[file:hashes.'SHA-256' = 'UNKNOWN']` at confidence
    85** — a literal placeholder presented as a high-confidence indicator. The
    rule source is in the database, and STIX 2.1 supports YARA patterns, so the
    real rule is emitted instead.

Known gap, deliberately not guessed at: the strings extractor also reads PE
version resources as `ip` values, so `6.0.0.0` and `5.1.0.0` still ship as
`ipv4-addr` indicators. They are globally-scoped addresses as far as
:mod:`ioc_scoring` can tell, and separating them from a real address needs
evidence of the value's origin, not a new heuristic on its shape.

Public surface::

    build_bundle(iocs=..., yara_matches=..., observations=...) -> (bundle, report)
"""
from __future__ import annotations

import ipaddress
import json
import logging
import uuid
from datetime import datetime, timezone

from . import ioc_scoring

logger = logging.getLogger("smahg.stix")

#: Fixed namespace so the same indicator always gets the same id across exports.
#: Deterministic ids let a consumer treat a re-export as an update rather than
#: as a flood of new indicators.
_NAMESPACE = uuid.UUID("a3f1b2c4-d5e6-7890-abcd-ef1234567890")

#: A STIX 2.1 Bundle carries **no** ``spec_version``.
#:
#: This is counter-intuitive enough to be worth pinning down, because both
#: obvious alternatives are wrong. The Bundle is the one object the 2.1 spec
#: pins backwards, so supplying ``"2.1"`` is rejected outright; supplying the
#: "correct" ``"2.0"`` is *also* rejected, because a 2.0 bundle may not contain
#: the 2.1 objects it is meant to carry. The canonical form — what
#: ``stix2.Bundle(...).serialize()`` produces — simply omits the property.
BUNDLE_OMITS_SPEC_VERSION = True

_parse = None
_parse_loaded = False


def _get_parse():
    """The real STIX parser, or None when stix2 is not installed."""
    global _parse, _parse_loaded
    if not _parse_loaded:
        _parse_loaded = True
        try:
            from stix2 import parse  # noqa: PLC0415 - optional dependency

            _parse = parse
        except ImportError:  # pragma: no cover - depends on the deployment
            logger.warning(
                "stix2 is not installed: the STIX export cannot validate its own "
                "output, so unvalidated objects may be emitted"
            )
    return _parse


def _id(stix_type: str, *parts: str) -> str:
    return f"{stix_type}--{uuid.uuid5(_NAMESPACE, '|'.join(parts))}"


def _now_iso() -> str:
    return _iso(datetime.now(timezone.utc))


def _iso(value: object) -> str:
    """A STIX timestamp (millisecond precision, UTC, `Z`-suffixed)."""
    if not isinstance(value, datetime):
        return ""
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _literal(value: str) -> str:
    """A STIX pattern string literal.

    Backslash and single quote are the two characters the pattern grammar gives
    meaning to, so both must be escaped. Interpolating a raw Windows path used
    to produce `[file:name = 'C:\\Users\\Public\\payload.exe']`, which is not a
    parseable pattern at all.
    """
    escaped = value.replace("\\", "\\\\").replace("'", "\\'")
    return f"'{escaped}'"


def _basename(value: str) -> str:
    return (value or "").rsplit("\\", 1)[-1].rsplit("/", 1)[-1]


def _address_kind(value: str) -> str | None:
    try:
        parsed = ipaddress.ip_address(value)
    except ValueError:
        return None
    return "ipv6-addr" if parsed.version == 6 else "ipv4-addr"


def _is_hex(value: str) -> bool:
    return bool(value) and all(c in "0123456789abcdefABCDEF" for c in value)


def _is_valid_hash(ioc_type: str, value: str) -> bool:
    """Hex of the right length for the algorithm the type names."""
    size = 64 if ioc_type == "hash_sha256" else 32
    return len(value) == size and _is_hex(value)


def _value_matches_type(ioc_type: str, value: str) -> bool:
    """Whether the value is the kind of thing its type claims it to be.

    Distinct from every other check here. `is_benign_domain` asks "is it
    hostile", :func:`_scorer_refuses` asks "has the scorer judged it noise", and
    this asks "is it a domain at all". A filename typed as a `domain` is neither
    benign infrastructure nor a domain, and only the last answer decides whether
    a `domain-name` observable is truthful.

    Only the types where the corpus demonstrably lies are checked. The rest are
    validated by their own branch in :func:`ioc_pattern` and reported as skipped.
    """
    if ioc_type == "domain":
        return ioc_scoring.is_plausible_domain(value)
    if ioc_type == "ip":
        return _address_kind(value) is not None
    if ioc_type in ("hash_sha256", "hash_md5"):
        return _is_valid_hash(ioc_type, value)
    return True


def ioc_pattern(ioc_type: str, value: str) -> tuple[str, str] | None:
    """``(stix_object_type, pattern)`` for an IOC, or None if not addressable.

    Only types that map onto a real STIX Cyber Observable get an entry. A type
    with no observable behind it is *not* an indicator, and dressing it up as
    `[indicator:pattern = '...']` produces something that can never match.
    """
    value = (value or "").strip()
    if not value or not _value_matches_type(ioc_type, value):
        return None

    if ioc_type == "ip":
        kind = _address_kind(value)
        return (kind, f"[{kind}:value = {_literal(value)}]") if kind else None

    if ioc_type == "domain":
        return "domain-name", f"[domain-name:value = {_literal(value)}]"

    if ioc_type == "url":
        return "url", f"[url:value = {_literal(value)}]"

    if ioc_type in ("hash_sha256", "hash_md5"):
        # A malformed hash is not a valid STIX hash value, and labelling an MD5
        # as SHA-256 (which this used to do) is worse than dropping it.
        key = "SHA-256" if ioc_type == "hash_sha256" else "MD5"
        return "file", f"[file:hashes.'{key}' = {_literal(value.lower())}]"

    if ioc_type == "registry_path":
        return "windows-registry-key", f"[windows-registry-key:key = {_literal(value)}]"

    if ioc_type == "file_path":
        # The event model records full paths; `file:name` is the observable that
        # generalises. The full path is preserved in the description.
        name = _basename(value)
        return ("file", f"[file:name = {_literal(name)}]") if name else None

    if ioc_type == "command":
        return "process", f"[process:command_line = {_literal(value)}]"

    if ioc_type == "network_endpoint":
        host, _, port = value.rpartition(":")
        host = host.strip("[]")
        if not host or not port.isdigit():
            return None
        # The address alone would over-match (any port on that host), so the
        # port stays part of the pattern rather than being dropped.
        return "network-traffic", (
            f"[network-traffic:dst_ref.value = {_literal(host)} AND "
            f"network-traffic:dst_port = {int(port)}]"
        )

    # encoded_blob, api_usage, or a type added later. Reported as skipped.
    return None


def _confidence(ioc) -> int:
    """STIX confidence is an integer 0-100."""
    raw = getattr(ioc, "confidence", None)
    if isinstance(raw, (int, float)):
        value = raw * 100 if raw <= 1 else raw
    else:
        value = 50
    return max(0, min(100, int(value)))


def ioc_to_indicator(ioc, *, now: str) -> dict | None:
    """One IOC row as a STIX indicator, or None when it cannot be one."""
    if getattr(ioc, "filtered", False):
        # Already judged benign (vendor infrastructure, OS noise). Shipping it
        # as malicious intel is how a bundle earns its recipient a false positive.
        return None
    if _scorer_refuses(str(ioc.type), str(ioc.value)):
        # Same verdict, reached the other way: the row carries no stored
        # judgement, but the scorer's own rules refuse this value. Refusing it
        # here as well as in `build_bundle` means a caller using this converter
        # on a single row gets the same answer as a bulk export.
        return None
    mapped = ioc_pattern(ioc.type, ioc.value)
    if mapped is None:
        return None

    created = _iso(getattr(ioc, "first_seen", None)) or now
    description = f"Source: {ioc.source}"
    score = getattr(ioc, "score", None)
    if score is not None:
        description += f" · confidence score {score:.2f}"

    return {
        "type": "indicator",
        "spec_version": "2.1",
        # Keyed on (type, value), not on the row id: the same indicator seen in
        # two analyses is one indicator, not two.
        "id": _id("indicator", str(ioc.type), str(ioc.value).lower()),
        "created": created,
        "modified": now,
        "name": f"{ioc.type}: {str(ioc.value)[:120]}",
        "description": description,
        "indicator_types": ["malicious-activity"],
        "pattern": mapped[1],
        "pattern_type": "stix",
        "valid_from": created,
        "confidence": _confidence(ioc),
        "labels": [ioc.source] if getattr(ioc, "source", "") else [],
    }


def match_to_indicator(match, rule_content: str | None, *, now: str) -> dict | None:
    """A YARA match as a STIX indicator carrying the real rule.

    STIX 2.1 supports ``pattern_type: "yara"``, so the rule source itself is the
    pattern. The first version emitted a placeholder SHA-256 of ``'UNKNOWN'`` at
    confidence 85 instead — an indicator that matches nothing, presented as
    high-confidence intel. When the rule source is missing there is nothing
    truthful to emit, so the caller reports it as skipped.
    """
    if not rule_content:
        return None
    created = _iso(getattr(match, "created_at", None)) or now
    return {
        "type": "indicator",
        "spec_version": "2.1",
        "id": _id("indicator", "yara", str(match.rule_name)),
        "created": created,
        "modified": now,
        "name": f"YARA: {match.rule_name}",
        "description": match.description
        or f"Matched rule {match.rule_name}"
        + (f" (family: {match.family})" if match.family else ""),
        "indicator_types": ["malicious-activity"],
        "pattern": rule_content,
        "pattern_type": "yara",
        "valid_from": created,
        "confidence": 85,
        "labels": [t for t in ([match.family, match.severity] + list(match.tags or [])) if t],
    }


def observation_to_attack_pattern(obs, *, now: str) -> dict:
    """An ATT&CK observation as a STIX attack-pattern."""
    technique_id = obs.technique_id
    # Sub-techniques live one level deeper: T1059.001 -> .../T1059/001/.
    url = f"https://attack.mitre.org/techniques/{technique_id.replace('.', '/')}/"
    return {
        "type": "attack-pattern",
        "spec_version": "2.1",
        "id": _id("attack-pattern", technique_id),
        "created": _iso(getattr(obs, "timestamp", None)) or now,
        "modified": now,
        "name": obs.technique_name or technique_id,
        "external_references": [
            {
                "source_name": "mitre-attack",
                "external_id": technique_id,
                "url": url,
            }
        ],
    }


def _validate(obj: dict) -> str | None:
    """Return the validator's complaint, or None when the object is valid."""
    parse = _get_parse()
    if parse is None:
        return None
    try:
        parse(json.dumps(obj), allow_custom=False)
    except Exception as exc:  # noqa: BLE001 - the message is the report
        return str(exc).splitlines()[0][:240]
    return None


def _scorer_refuses(ioc_type: str, value: str) -> bool:
    """Ask the IOC scorer whether this value is noise — by running the scorer.

    The decision itself now lives in :func:`ioc_scoring.refuses`, because the
    MISP exporter needs the same verdict and two copies of it would drift. What
    stays here is *why* it is asked at all.

    `ioc_scoring.score_iocs` already decides that `bad.example.com` is a
    placeholder, that `6.0.0.0` is not a public address, and that
    `slscr.update.microsoft.com` is vendor infrastructure. The problem is that
    its verdict is only *stored* once an analysis has been scored, and the corpus
    still holds 168 of 211 rows from before that column existed — so those rows
    shipped as `malicious-activity` while the scorer that would have refused them
    sat one module away.

    (An earlier version of this function re-derived the vendor-domain test from
    `is_benign_domain`, which covered vendor hosts and missed placeholders and
    reserved addresses entirely.)
    """
    return ioc_scoring.refuses(ioc_type, value)


def build_bundle(
    *,
    iocs: list | None = None,
    yara_matches: list | None = None,
    observations: list | None = None,
    rule_content: dict[str, str] | None = None,
    filtered_values: set | None = None,
    limit: int | None = None,
) -> tuple[dict, dict]:
    """Build a STIX 2.1 bundle plus a report of what was left out and why.

    Every object is validated before it is emitted. Objects that fail are
    dropped and named in the report — a bundle that is quietly wrong is worse
    than a smaller bundle that is right.

    ``filtered_values`` is the set of ``(type, value)`` pairs judged benign
    anywhere on the platform. The router passes the complete set, because the
    judgement belongs to the *indicator* and not to the row: `login.live.com`
    appears twice in the corpus, filtered in one analysis and not in another,
    and exporting it because of the second row would contradict our own verdict.
    When omitted it is derived from ``iocs``, which is only correct when the
    caller passed every row.

    Rows the scorer refuses are excluded too, and counted in
    ``excluded_noise`` rather than folded into ``excluded_filtered`` — see
    :func:`_scorer_refuses` for why the two counts are kept apart. Rows whose
    value is not what their type claims are counted in ``rejected_values``.
    """
    iocs = list(iocs or [])
    yara_matches = list(yara_matches or [])
    observations = list(observations or [])
    rule_content = rule_content or {}
    now = _now_iso()

    if filtered_values is None:
        filtered_values = {
            (str(i.type), str(i.value).lower())
            for i in iocs
            if getattr(i, "filtered", False)
        }
    else:
        filtered_values = {(str(t), str(v).lower()) for t, v in filtered_values}

    candidates: list[tuple[str, dict]] = []
    excluded_filtered = 0
    excluded_noise = 0
    rejected_values: dict[str, int] = {}
    skipped_types: dict[str, int] = {}
    skipped_yara: list[str] = []

    for ioc in iocs:
        key = (str(ioc.type), str(ioc.value).lower())
        if key in filtered_values:
            excluded_filtered += 1
            continue
        if _scorer_refuses(str(ioc.type), str(ioc.value)):
            # Counted separately from `excluded_filtered` on purpose: the two
            # numbers mean different things. One says "we judged this benign";
            # the other says "we never judged it, and the scorer's own rules
            # catch it anyway". Collapsing them would hide that rows are going
            # unscored, which is the condition that produced the leak.
            excluded_noise += 1
            continue
        if not _value_matches_type(str(ioc.type), str(ioc.value)):
            # The value is not what its type claims — a filename stored as a
            # `domain`, say. Distinct from `skipped_types` below, which is a
            # type with no STIX observable behind it at all.
            rejected_values[str(ioc.type)] = rejected_values.get(str(ioc.type), 0) + 1
            continue
        indicator = ioc_to_indicator(ioc, now=now)
        if indicator is None:
            skipped_types[str(ioc.type)] = skipped_types.get(str(ioc.type), 0) + 1
            continue
        candidates.append(("indicator", indicator))

    for match in yara_matches:
        indicator = match_to_indicator(
            match, rule_content.get(str(match.rule_name)), now=now
        )
        if indicator is None:
            skipped_yara.append(str(match.rule_name))
            continue
        candidates.append(("indicator", indicator))

    # One attack-pattern per technique. Without this the bundle carried 63
    # objects across 6 ids, because every analysis of the same technique emitted
    # another copy of it.
    seen_techniques: set[str] = set()
    for obs in observations:
        if obs.technique_id in seen_techniques:
            continue
        seen_techniques.add(obs.technique_id)
        candidates.append(("attack-pattern", observation_to_attack_pattern(obs, now=now)))

    # Collapse identical indicators too — the same domain observed in five runs
    # is one indicator.
    emitted: dict[str, dict] = {}
    dropped: list[dict] = []
    counts: dict[str, int] = {}
    for kind, obj in candidates:
        if obj["id"] in emitted:
            continue
        problem = _validate(obj)
        if problem is not None:
            dropped.append({"id": obj["id"], "name": obj.get("name", ""), "reason": problem})
            continue
        emitted[obj["id"]] = obj
        counts[kind] = counts.get(kind, 0) + 1

    if dropped:
        logger.error(
            "stix export dropped %d invalid object(s); first: %s",
            len(dropped),
            dropped[0]["reason"],
        )

    objects = list(emitted.values())
    if limit is not None:
        objects = objects[:limit]

    # `objects` is kept even when empty: a caller reads `.objects` and gets an
    # empty list, which is the honest answer for a platform with no intel yet.
    bundle = {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "objects": objects,
    }
    report = {
        "objects": len(objects),
        "counts": counts,
        "excluded_filtered": excluded_filtered,
        "excluded_noise": excluded_noise,
        "rejected_values": rejected_values,
        "skipped_types": skipped_types,
        "skipped_yara": skipped_yara,
        "dropped_invalid": dropped,
        "validated": _get_parse() is not None,
    }
    return bundle, report
