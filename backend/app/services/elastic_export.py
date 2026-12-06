"""Elastic Common Schema export — findings as documents a SIEM can search.

This is the fifth export format. STIX, MISP and the Navigator layer hand
*indicators* to a correlator; CEF hands *events* to a SIEM as escaped text. ECS
hands the same events to the same kind of consumer as **structured documents**,
which changes what the gate can be: CEF had no parser and no dictionary, so its
grammar had to be written from the published spec. ECS has a published,
machine-readable schema, so this exporter can validate against an authority
instead of against an opinion.

Probing the consumer first
--------------------------
Same discipline as ``_nav_gate_probe.py`` / ``_misp_gate_probe.py`` /
``_cef_gate_probe.py``: find out what actually gates the output before designing
around it.

**There is no offline validator for an ECS document.** ``elasticsearch`` is a
client, not a schema checker; the only thing that really answers "is this valid
ECS?" is a running cluster, and a document that fails is rejected or silently
mangled rather than reported. So the authority had to be the *schema*, and the
probe's real finding is that the schema is good enough to gate on: ``elastic/ecs``
publishes ``generated/ecs/ecs_flat.yml`` — one entry per field, with its type, its
level, its allowed values and its ``ignore_above`` — and
:mod:`infrastructure.build_ecs_index` distils it into ``data/ecs_9.5.0.json``.
Nothing here is hand-typed, for the same reason nothing in ``attck.py`` is.

**Four ECS rules lose data silently, and none of them is visible in the JSON that
was sent.** They are the reason this module has a gate at all rather than just
emitting a plausible-looking document:

``required``
    ECS marks exactly two fields required — ``@timestamp`` and ``ecs.version``.
    Read from the schema, not restated.
``ignore_above``
    A ``keyword`` field declares the longest value it will index, and a longer
    value is **not indexed at all**: the document is stored, ``_source`` holds
    the field, and the field is invisible to search, aggregation and detection.
    There is no error anywhere. The exporter therefore measures every value
    against its field's declared limit and **reports** the overflows. It does not
    truncate: shortening a forensic path so it fits an index would put a value on
    the wire that was never observed. It does not refuse to export either — a
    document with one unindexable field is still worth having, and refusing would
    be a worse trade. The count travels in ``X-SMAHG-Unindexed-Values``.
``allowed`` / ``expected``
    ``event.category``, ``event.kind``, ``event.type`` and ``event.outcome`` are
    closed vocabularies; a value outside one is a mapping violation, and the
    dashboards keyed on it stop matching.
``expected_event_types``
    The schema states which ``event.type`` values belong with which
    ``event.category``, and the pairing is **not uniform**: ``malware`` sanctions
    only ``info``, ``threat`` only ``indicator``, and ``registry`` sanctions no
    ``info`` at all. Every category/type pair this exporter emits is taken from
    that table and re-checked by the gate, so the pairing is derived rather than
    guessed.

Two more things the schema says outright and this module obeys
--------------------------------------------------------------
* **``event.kind: signal`` is reserved.** The schema's own words: *"Usage of this
  value is reserved, and data ingestion pipelines must not populate ``event.kind``
  with the value signal."* It is refused by the gate rather than merely avoided,
  because it is the one value that is not ours to use.
* **``data_stream.*`` are ``constant_keyword``.** They must hold the same value in
  every document of an index, so a second value is an ingest failure rather than
  a bad document. They are pinned here and the gate checks they are uniform.

How a finding becomes a document
--------------------------------
The schema's own definitions decided each mapping, rather than taste:

* A behavioural detection is ``event.kind: alert`` — *"triggered by a detection
  rule executing externally to the Elastic Stack"* — under
  ``event.category: intrusion_detection``, which the schema scopes to *"intrusion
  detections from IDS/IPS systems and functions, both network and host-based"*.
* A YARA match is ``event.kind: alert`` under ``event.category: malware``, which
  the schema scopes to *"malware detections from EDR/EPP systems"*.
* An indicator is ``event.kind: enrichment`` — *"collecting indicators of
  compromise (IOCs) from a threat intelligence provider with the intent to use
  those values to enrich other events"*, which is exactly what it is — under
  ``event.category: threat`` + ``event.type: indicator``, the schema's own worked
  example.
* An ATT&CK observation no detection covers is ``event.kind: event`` under
  ``intrusion_detection`` + ``info``: informational, and distinguished from a
  detection by its kind rather than by a category the schema does not offer.

Indicators go in the ``threat.indicator.*`` fieldset, which ECS provides for
precisely this and which mirrors the STIX observable types in its own
``expected_values`` — so ``threat.indicator.type`` is filled from that list and
the gate checks it.

Public surface::

    build_documents(iocs=..., detections=..., ...) -> (docs, report)
    validate_documents(docs) -> report
    to_ndjson(docs) -> str
    field_audit() -> dict
"""
from __future__ import annotations

import ipaddress
import json
import logging
import re
from datetime import datetime, timezone

from ..config import settings
from . import attack_index, ecs_index, ioc_scoring

logger = logging.getLogger("smahg.elastic")

# ---------------------------------------------------------------------------
# Identity
# ---------------------------------------------------------------------------

#: The ECS release the documents conform to. Taken from the index so the
#: ``ecs.version`` on the wire cannot disagree with the schema the gate used.
ECS_VERSION = ecs_index.ECS_VERSION

#: ``event.module`` is the source of the event within its integration; ``event.dataset``
#: names the dataset. Both are ours, and both are keywords.
MODULE = "smahg"
DATASET = "smahg.xdr"
NAMESPACE = "default"

#: ``data_stream.type`` is a ``constant_keyword`` whose only permitted values are
#: ``logs`` and ``metrics`` — these are events, so it is ``logs``.
DATA_STREAM_TYPE = "logs"

#: ECS's framework vocabulary. ``threat.framework`` is a keyword, so the value is
#: free-form, but naming the framework is what makes the technique id meaningful.
THREAT_FRAMEWORK = "MITRE ATT&CK"

# ---------------------------------------------------------------------------
# event.kind
# ---------------------------------------------------------------------------

KIND_ALERT = "alert"
KIND_ENRICHMENT = "enrichment"
KIND_EVENT = "event"

#: Reserved by ECS. Not a style rule: the schema says ingestion pipelines must not
#: emit it, and Kibana owns it for its own rule-generated alerts.
RESERVED_KINDS = ("signal",)

# ---------------------------------------------------------------------------
# event.category / event.type
# ---------------------------------------------------------------------------

CATEGORY_DETECTION = "intrusion_detection"
CATEGORY_YARA = "malware"
CATEGORY_INDICATOR = "threat"
CATEGORY_OBSERVATION = "intrusion_detection"

#: ``event.type`` is not chosen freely — it has to be one the schema sanctions
#: for the category. Rather than restating the table, each builder names its
#: category and asks the index for a permitted type, so a future ECS release
#: that drops a pairing breaks the export loudly instead of quietly.
PREFERRED_TYPE = "info"
INDICATOR_TYPE = "indicator"


def event_type_for(category: str, preferred: str) -> str | None:
    """A permitted ``event.type`` for ``category``, or ``None`` if there is none.

    ``preferred`` is used when the schema sanctions it. Otherwise the first
    sanctioned type is used, because the alternative — emitting the preferred
    one anyway — is a mapping violation the schema warned about.
    """
    allowed = ecs_index.expected_types(category)
    if not allowed:
        # An empty table means "unconstrained", not "nothing allowed".
        return preferred
    if preferred in allowed:
        return preferred
    return allowed[0]


# ---------------------------------------------------------------------------
# Severity
# ---------------------------------------------------------------------------

#: Our severity vocabulary -> ``event.severity``.
#:
#: ECS defines the field as a ``long`` and explicitly leaves the meaning to the
#: source: *"What the different severity values mean can be different between
#: sources and use cases. It's up to the implementer to make sure severities are
#: consistent across events from the same source."*
#:
#: So this is a *chosen* convention, recorded rather than implied, and it is
#: Kibana's own detection-rule bands (low 0-21, medium 22-47, high 48-73,
#: critical 74-100) with each band's **top** as the value. The top is used rather
#: than the midpoint so that the number maps back to exactly one band with no
#: rounding, and so the order is monotonic.
#:
#: ``INFO`` sits at 10 because ECS has no informational level. It is inside the
#: low band, which is a real loss of expressiveness and is why the report counts
#: how many documents carry it.
SEVERITY_MAP = {
    "CRITICAL": 100,
    "HIGH": 73,
    "MEDIUM": 47,
    "LOW": 21,
    "INFO": 10,
    "INFORMATIONAL": 10,
}

SEVERITY_BANDS = {"CRITICAL": (74, 100), "HIGH": (48, 73), "MEDIUM": (22, 47), "LOW": (0, 21)}

# ---------------------------------------------------------------------------
# Indicator mapping
# ---------------------------------------------------------------------------

#: Our IOC type -> ``(ECS field, STIX observable type)``.
#:
#: The STIX type is the value ``threat.indicator.type`` takes, and the schema
#: fixes that vocabulary itself (``expected_values``, taken from STIX 2.0), so
#: the two travel together here rather than being looked up separately and
#: drifting apart.
#:
#: Everything lands in ``threat.indicator.*`` because that is the fieldset ECS
#: provides for a threat-intelligence observable, and because the *event's*
#: ``file.*``/``destination.*`` fields describe the thing being analysed rather
#: than the indicator. Filing an extracted IOC under ``destination.ip`` would
#: assert a direction the platform never observed — the same reason
#: ``cef_export`` refuses to emit ``deviceDirection``.
INDICATOR_FIELDS = {
    "hash_sha256": ("threat.indicator.file.hash.sha256", "file"),
    "hash_sha1": ("threat.indicator.file.hash.sha1", "file"),
    "hash_md5": ("threat.indicator.file.hash.md5", "file"),
    "ip": ("threat.indicator.ip", "ipv4-addr"),
    "domain": ("threat.indicator.url.domain", "domain-name"),
    "url": ("threat.indicator.url.full", "url"),
    "registry_path": ("threat.indicator.registry.path", "windows-registry-key"),
    "file_path": ("threat.indicator.file.path", "file"),
    "network_endpoint": ("threat.indicator.ip", "ipv4-addr"),
    "email": ("threat.indicator.email.address", "email-addr"),
}

#: Types the corpus holds that have no ``threat.indicator`` field meaning what
#: they are. They are not dropped: ECS sanctions ``labels`` for custom
#: key-value data, so they go there under a namespaced key and the report counts
#: them separately from the mapped ones. A caller reading only
#: ``X-SMAHG-Indicators`` cannot otherwise tell that some of those values are not
#: in a schema field and will not be found by a query against ``threat.*``.
CUSTOM_LABEL_PREFIX = "smahg.indicator."
CUSTOM_FILED_TYPES = ("command", "api_usage", "encoded_blob")


def is_mapped_type(ioc_type: str) -> bool:
    """Whether a stored indicator type has somewhere to go.

    One predicate, so the exporter and the ``/index`` endpoint cannot disagree
    about what "unmapped" means — the same reason
    :func:`ecs_index.unknown_fields` exists.
    """
    return ioc_type in INDICATOR_FIELDS or ioc_type in CUSTOM_FILED_TYPES

# ---------------------------------------------------------------------------
# Base fields
# ---------------------------------------------------------------------------

#: Every document carries these. ``@timestamp`` and ``ecs.version`` are the
#: schema's two required fields; the rest identify the producer and pin the
#: data stream.
BASE_FIELDS = (
    "@timestamp",
    "ecs.version",
    "event.kind",
    "event.category",
    "event.type",
    "event.module",
    "event.dataset",
    "event.provider",
    "data_stream.type",
    "data_stream.dataset",
    "data_stream.namespace",
    "observer.vendor",
    "observer.product",
    "observer.version",
)

_MS_PER_S = 1000


def _iso(value) -> str | None:
    """An ECS ``date`` as an ISO-8601 UTC string with millisecond precision.

    Elasticsearch accepts several date formats, and this is the one ECS's own
    examples use. A naive datetime is *assumed* UTC rather than treated as local
    time: every timestamp in this platform is written in UTC, and silently
    reinterpreting one as local time would shift a forensic timeline by hours.
    """
    if not isinstance(value, datetime):
        return None
    stamp = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    return stamp.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _clean(value) -> str:
    """Collapse whitespace. Used for values that are keywords, not free text."""
    return re.sub(r"\s+", " ", str(value or "")).strip()


def severity_for(severity: str | None) -> int | None:
    """Map our severity vocabulary onto ``event.severity``.

    ``None`` for anything unrecognised, including ``None`` itself. The caller
    counts those instead of defaulting to a number, because a severity this
    platform never computed should not appear on the wire as one it did — the
    same rule ``cef_export.severity_for`` follows when it returns ``Unknown``.
    """
    key = (severity or "").strip().upper()
    return SEVERITY_MAP.get(key)


def _base_document(
    *,
    kind: str,
    category: str,
    event_type: str,
    timestamp,
    analysis_id,
    provider: str,
) -> dict:
    doc = {
        "ecs.version": ECS_VERSION,
        "event.kind": kind,
        "event.category": [category],
        "event.type": [event_type],
        "event.module": MODULE,
        "event.dataset": DATASET,
        "event.provider": provider,
        "data_stream.type": DATA_STREAM_TYPE,
        "data_stream.dataset": DATASET,
        "data_stream.namespace": NAMESPACE,
        "observer.vendor": "SMAHG",
        "observer.product": "SMAHG XDR-DFIR",
        "observer.version": settings.version,
    }
    stamp = _iso(timestamp)
    if stamp:
        doc["@timestamp"] = stamp
    if analysis_id is not None:
        doc["labels"] = {"smahg.analysis_id": str(analysis_id)}
    return doc


def _add_sample(doc: dict, sample_hashes: dict | None) -> None:
    """Identify the sample on every document, whatever the document is about.

    The sample is not identified by ``file.hash.*``, because that fieldset
    describes *the file the document is about* — an indicator carries its own
    hash there. Putting the sample's hash beside a different file's name would be
    a false association, which is worse than a missing field; the same rule
    ``cef_export._base_fields`` states for ``cs5``.

    ``related.hash`` is the direction- and subject-neutral home for it, and ECS
    describes it as hashes *related to* the event, which is exactly the claim
    being made.
    """
    if not sample_hashes:
        return
    digest = _clean(sample_hashes.get("sha256")).lower()
    if digest:
        related = list(doc.get("related.hash") or [])
        if digest not in related:
            related.append(digest)
        doc["related.hash"] = related
    labels = doc.setdefault("labels", {})
    name = _clean(sample_hashes.get("filename"))
    if name:
        labels["smahg.sample.filename"] = name
    for key in ("md5", "sha1"):
        value = _clean(sample_hashes.get(key)).lower()
        if value:
            labels[f"smahg.sample.{key}"] = value


def _add_attack(doc: dict, technique: str | None, tactic: str | None) -> None:
    """ATT&CK fields, resolved through the release rather than the stored row.

    The stored tactic is a *display name* and the stored technique name can be
    stale after a rename, so both are re-read from the index. A technique ATT&CK
    does not have is not emitted at all — a SIEM grouping on an id that no
    release contains is worse than a document without it.
    """
    tid = _clean(technique).upper()
    if tid and attack_index.is_known(tid):
        doc["threat.framework"] = THREAT_FRAMEWORK
        doc["threat.technique.id"] = [tid]
        name = attack_index.technique_name(tid)
        if name:
            doc["threat.technique.name"] = name
        short = attack_index.tactic_shortname(tactic)
        if short:
            display = attack_index.tactic_display(short)
            if display:
                doc["threat.tactic.name"] = [display]
            tactic_id = attack_index.tactic_id(short)
            if tactic_id:
                doc["threat.tactic.id"] = [tactic_id]


# ---------------------------------------------------------------------------
# Document builders
# ---------------------------------------------------------------------------


def _detection_document(det, *, timestamp, sample_hashes) -> dict:
    doc = _base_document(
        kind=KIND_ALERT,
        category=CATEGORY_DETECTION,
        event_type=event_type_for(CATEGORY_DETECTION, PREFERRED_TYPE),
        timestamp=getattr(det, "created_at", None) or timestamp,
        analysis_id=getattr(det, "analysis_id", None),
        provider="SMAHG behaviour rule",
    )
    _add_sample(doc, sample_hashes)

    name = _clean(getattr(det, "name", ""))
    detection_id = _clean(getattr(det, "detection_id", ""))
    if detection_id:
        doc["event.id"] = detection_id
        doc["rule.id"] = detection_id
    if name:
        doc["rule.name"] = name
        doc["rule.description"] = name
    doc["rule.ruleset"] = "SMAHG behavioural detection"
    doc["rule.category"] = _clean(getattr(det, "tactic", "")) or None
    if doc.get("rule.category") is None:
        doc.pop("rule.category", None)

    severity = severity_for(getattr(det, "severity", None))
    if severity is not None:
        doc["event.severity"] = severity
    confidence = getattr(det, "confidence", None)
    if confidence is not None:
        # `rule.*` has no confidence field and `event.*` has none either, so it
        # is a platform value and belongs in `labels` rather than in a field that
        # means something else.
        doc.setdefault("labels", {})["smahg.confidence"] = f"{float(confidence):.2f}"

    evidence = [str(e) for e in (getattr(det, "evidence", None) or [])]
    message = name
    if evidence:
        joined = " | ".join(evidence)
        message = f"{name} | {joined}" if name else joined
    if message:
        # `message` is `match_only_text`: full text, and unlike the keyword
        # fields it declares no index length, so long evidence is safe here.
        doc["message"] = message
    _add_attack(doc, getattr(det, "technique_id", None), getattr(det, "tactic", None))
    return doc


def _yara_document(match, *, timestamp, sample_hashes) -> dict:
    doc = _base_document(
        kind=KIND_ALERT,
        category=CATEGORY_YARA,
        event_type=event_type_for(CATEGORY_YARA, PREFERRED_TYPE),
        timestamp=getattr(match, "created_at", None) or timestamp,
        analysis_id=getattr(match, "analysis_id", None),
        provider="SMAHG YARA engine",
    )
    _add_sample(doc, sample_hashes)

    rule = _clean(getattr(match, "rule_name", "")) or "YARA"
    doc["event.id"] = f"yara:{getattr(match, 'analysis_id', '')}:{rule}"
    doc["rule.id"] = rule
    doc["rule.name"] = rule
    doc["rule.ruleset"] = "YARA"
    severity = severity_for(getattr(match, "severity", None))
    if severity is not None:
        doc["event.severity"] = severity

    family = _clean(getattr(match, "family", ""))
    if family:
        # `threat.software.*` describes a known piece of software, which is the
        # closest ECS fieldset to a rule-attributed family.
        doc["threat.software.name"] = family
    description = _clean(getattr(match, "description", ""))
    if description:
        doc["rule.description"] = description
    strings = [str(s) for s in (getattr(match, "matched_strings", None) or [])]
    parts = [p for p in (description or rule, f"family: {family}" if family else "") if p]
    if strings:
        parts.append("matched: " + ", ".join(strings[:10]))
    if parts:
        doc["message"] = " | ".join(parts)
    return doc


def _indicator_document(ioc, *, timestamp, sample_hashes) -> tuple[dict | None, str | None, bool]:
    """``(document, error, filed_as_custom)``."""
    ioc_type = _clean(getattr(ioc, "type", ""))
    value = str(getattr(ioc, "value", "") or "")
    mapping = INDICATOR_FIELDS.get(ioc_type)
    custom = False

    doc = _base_document(
        kind=KIND_ENRICHMENT,
        category=CATEGORY_INDICATOR,
        event_type=event_type_for(CATEGORY_INDICATOR, INDICATOR_TYPE),
        timestamp=getattr(ioc, "first_seen", None) or timestamp,
        analysis_id=getattr(ioc, "analysis_id", None),
        provider="SMAHG IOC extraction",
    )
    _add_sample(doc, sample_hashes)

    if mapping is None:
        if ioc_type not in CUSTOM_FILED_TYPES:
            return None, f"no ECS field for indicator type {ioc_type!r}", False
        # `labels` is ECS's own escape hatch for custom key-value data. The key
        # is namespaced so it cannot collide with a schema field, and the caller
        # is told the value is not in `threat.*` and will not be found there.
        doc.setdefault("labels", {})[f"{CUSTOM_LABEL_PREFIX}{ioc_type}"] = value
        doc["threat.indicator.type"] = "artifact"
        custom = True
    else:
        field, stix_type = mapping
        if ioc_type == "network_endpoint":
            # Handled before the generic address check, because the value is a
            # `host:port` pair and parsing it as an address rejects every
            # endpoint in the corpus — which is what the first probe measured:
            # 27 of them dropped as "not an IP address".
            host = ioc_scoring.host_of(value)
            if not host:
                return None, f"{value!r} has no host part", False
            try:
                version = ipaddress.ip_address(host.strip()).version
            except ValueError:
                # A named endpoint. `threat.indicator` has no hostname field, so
                # the host is filed where a bare `domain` indicator already goes
                # and the port travels beside it. Dropping it would be losing a
                # real observable to a schema gap — the same call the `domain`
                # mapping makes, and the two must agree or `evil.example.com` and
                # `evil.example.com:443` would be treated differently.
                doc["threat.indicator.url.domain"] = host
                stix_type = "domain-name"
            else:
                doc["threat.indicator.ip"] = host
                stix_type = "ipv4-addr" if version == 4 else "ipv6-addr"
            port = _port_of(value)
            if port is not None:
                if not 0 <= port <= 65535:
                    return None, f"port {port} is out of range", False
                doc["threat.indicator.port"] = port
        elif field == "threat.indicator.ip":
            # The STIX observable type is version-specific, and the schema's own
            # vocabulary lists both, so it is derived from the value rather than
            # assumed to be IPv4.
            try:
                version = ipaddress.ip_address(value.strip()).version
            except ValueError:
                return None, f"{value!r} is not an IP address", False
            stix_type = "ipv4-addr" if version == 4 else "ipv6-addr"
            doc[field] = value
        else:
            doc[field] = value
        doc["threat.indicator.type"] = stix_type
        if ioc_type == "file_path":
            base = re.split(r"[\\/]", value.strip())[-1]
            if base:
                doc["threat.indicator.file.name"] = base

    provider = _clean(getattr(ioc, "provider", ""))
    if provider:
        doc["threat.indicator.provider"] = provider
    score = getattr(ioc, "score", None)
    if score is not None:
        # Our own computed indicator score. It is a platform value, so it goes in
        # `labels`; `threat.indicator.confidence` is ECS's own field but it means
        # the *provider's* confidence, and claiming it for ours would attribute
        # someone else's judgement to us.
        doc.setdefault("labels", {})["smahg.indicator.score"] = f"{float(score):.2f}"
    doc["event.id"] = f"ioc:{getattr(ioc, 'analysis_id', '')}:{ioc_type}:{value.lower()}"
    source = _clean(getattr(ioc, "source", ""))
    label = ioc_type.replace("_", " ").title()
    doc["message"] = f"Observed {label} indicator" + (f" (source: {source})" if source else "")
    return doc, None, custom


def _port_of(value: str) -> int | None:
    """The port of a ``host:port`` or ``[v6]:port`` value, mirroring ``host_of``.

    Deliberately structured the same way as :func:`ioc_scoring.host_of` so the
    two cannot disagree about where the host ends — the same note
    ``cef_export._port_of`` carries.
    """
    v = (value or "").strip()
    if v.startswith("[") and "]" in v:
        rest = v[v.index("]") + 1 :]
        if rest.startswith(":") and rest[1:].isdigit():
            return int(rest[1:])
        return None
    if v.count(":") == 1:
        tail = v.split(":", 1)[1]
        if tail.isdigit():
            return int(tail)
    return None


def _observation_document(obs, *, timestamp, sample_hashes, name) -> dict:
    doc = _base_document(
        kind=KIND_EVENT,
        category=CATEGORY_OBSERVATION,
        event_type=event_type_for(CATEGORY_OBSERVATION, PREFERRED_TYPE),
        timestamp=getattr(obs, "timestamp", None) or timestamp,
        analysis_id=getattr(obs, "analysis_id", None),
        provider="SMAHG ATT&CK mapping",
    )
    _add_sample(doc, sample_hashes)
    technique = _clean(getattr(obs, "technique_id", "")).upper()
    doc["event.id"] = f"obs:{getattr(obs, 'analysis_id', '')}:{technique or 'ATTACK'}"
    _add_attack(doc, technique, getattr(obs, "tactic", None))
    confidence = getattr(obs, "confidence", None)
    if confidence is not None:
        doc.setdefault("labels", {})["smahg.confidence"] = f"{float(confidence):.2f}"
    evidence = [str(e) for e in (getattr(obs, "evidence", None) or [])]
    source = _clean(getattr(obs, "source", ""))
    parts = list(evidence)
    if source:
        parts.append(f"source: {source}")
    if parts:
        doc["message"] = " | ".join(parts)
    if name:
        doc["event.action"] = _clean(name)
    return doc


# ---------------------------------------------------------------------------
# Assembly
# ---------------------------------------------------------------------------


def _sort_key(doc: dict) -> tuple:
    return (
        str(doc.get("@timestamp") or ""),
        str(doc.get("event.kind") or ""),
        str(doc.get("event.id") or ""),
    )


def build_documents(
    *,
    iocs: list,
    detections: list | None = None,
    yara_matches: list | None = None,
    observations: list | None = None,
    filtered_values=None,
    sample_hashes: dict | None = None,
    scope: str = "the whole corpus",
    timestamp=None,
    kinds: set[str] | None = None,
) -> tuple[list[dict], dict]:
    """Build ECS documents from stored findings. ``(documents, report)``.

    Noise is filtered by :func:`ioc_scoring.refuses`, the same predicate the
    STIX, MISP and CEF exporters call, so the four cannot disagree about what
    noise is.
    """
    detections = list(detections or [])
    yara_matches = list(yara_matches or [])
    observations = list(observations or [])
    wanted = set(kinds) if kinds else {CATEGORY_DETECTION, CATEGORY_INDICATOR, CATEGORY_YARA, CATEGORY_OBSERVATION}

    if filtered_values is not None:
        filtered = {(str(t), str(v).lower()) for t, v in filtered_values}
    else:
        filtered = {
            (str(i.type), str(i.value).lower())
            for i in iocs
            if getattr(i, "filtered", False)
        }

    documents: list[dict] = []
    report = {
        "scope": scope,
        "by_category": {
            CATEGORY_DETECTION: 0,
            CATEGORY_INDICATOR: 0,
            CATEGORY_YARA: 0,
            CATEGORY_OBSERVATION: 0,
        },
        "by_kind": {},
        "excluded_filtered": 0,
        "excluded_noise": 0,
        "skipped_types": {},
        "invalid_values": {},
        "invalid_examples": [],
        "merged": 0,
        "unscored": 0,
        "custom_filed": 0,
        "severity_absent": 0,
        "timestamp_defaulted": 0,
        "folded_observations": 0,
        "unmapped_techniques": [],
        "revoked_deprecated": [],
        "unindexed_values": {},
        "skipped_kinds": [],
    }

    covered: set[tuple] = set()

    if CATEGORY_DETECTION in wanted:
        for det in detections:
            doc = _detection_document(det, timestamp=timestamp, sample_hashes=sample_hashes)
            if "event.severity" not in doc:
                report["severity_absent"] += 1
            documents.append(doc)
            technique = _clean(getattr(det, "technique_id", "")).upper()
            analysis_id = getattr(det, "analysis_id", None)
            if analysis_id and technique:
                covered.add((analysis_id, technique))
    else:
        report["skipped_kinds"].append(CATEGORY_DETECTION)

    if CATEGORY_INDICATOR in wanted:
        seen: set[tuple[str, str]] = set()
        for ioc in iocs:
            ioc_type = _clean(getattr(ioc, "type", ""))
            value = str(getattr(ioc, "value", "") or "")
            key = (ioc_type, value.lower())
            if key in filtered:
                report["excluded_filtered"] += 1
                continue
            if ioc_scoring.refuses(ioc_type, value):
                report["excluded_noise"] += 1
                continue
            if ioc_type not in INDICATOR_FIELDS and ioc_type not in CUSTOM_FILED_TYPES:
                # No ECS field means what this type is. Kept apart from
                # `invalid_values`, which means the value is not what its type
                # claims: one needs a mapping, the other needs the extractor to
                # stop producing it. Collapsing them would make a single number
                # mean two different things — the defect class this codebase
                # keeps closing.
                report["skipped_types"][ioc_type] = report["skipped_types"].get(ioc_type, 0) + 1
                continue
            if key in seen:
                report["merged"] += 1
                continue
            if getattr(ioc, "score", None) is None:
                report["unscored"] += 1
            doc, err, custom = _indicator_document(
                ioc, timestamp=timestamp, sample_hashes=sample_hashes
            )
            if doc is None:
                report["invalid_values"][ioc_type] = report["invalid_values"].get(ioc_type, 0) + 1
                if len(report["invalid_examples"]) < 5:
                    report["invalid_examples"].append(f"{ioc_type}={value[:60]} :: {err}")
                continue
            seen.add(key)
            if custom:
                report["custom_filed"] += 1
            documents.append(doc)
    else:
        report["skipped_kinds"].append(CATEGORY_INDICATOR)

    if CATEGORY_YARA in wanted:
        for match in yara_matches:
            documents.append(
                _yara_document(match, timestamp=timestamp, sample_hashes=sample_hashes)
            )
    else:
        report["skipped_kinds"].append(CATEGORY_YARA)

    if CATEGORY_OBSERVATION in wanted:
        for obs in observations:
            technique = _clean(getattr(obs, "technique_id", "")).upper()
            if not technique:
                continue
            analysis_id = getattr(obs, "analysis_id", None)
            if (analysis_id, technique) in covered:
                # A detection document already carries this technique, so
                # emitting it again would put two events on the timeline for one
                # finding. The same fold `cef_export.build_lines` performs.
                report["folded_observations"] += 1
                continue
            known = attack_index.technique(technique)
            if known is None:
                report["unmapped_techniques"].append(technique)
            elif not attack_index.is_usable(technique):
                report["revoked_deprecated"].append(technique)
            name = attack_index.technique_name(technique) or _clean(
                getattr(obs, "technique_name", "")
            )
            documents.append(
                _observation_document(
                    obs, timestamp=timestamp, sample_hashes=sample_hashes, name=name
                )
            )
    else:
        report["skipped_kinds"].append(CATEGORY_OBSERVATION)

    for doc in documents:
        if "@timestamp" not in doc:
            # Required by the schema, so a document cannot simply omit it. The
            # fallback is counted: a timestamp this platform did not observe
            # should never be mistaken for one it did.
            doc["@timestamp"] = _iso(datetime.now(timezone.utc))
            report["timestamp_defaulted"] += 1
        category = (doc.get("event.category") or [""])[0]
        report["by_category"][category] = report["by_category"].get(category, 0) + 1
        kind = str(doc.get("event.kind") or "")
        report["by_kind"][kind] = report["by_kind"].get(kind, 0) + 1

    # Deterministic order: a re-export of unchanged data is a byte-identical
    # file, so a diff between two exports means something changed.
    documents.sort(key=_sort_key)

    report["unmapped_techniques"] = sorted(set(report["unmapped_techniques"]))
    report["revoked_deprecated"] = sorted(set(report["revoked_deprecated"]))
    # Measured here rather than in the gate so the gate can stay a pure function
    # of the documents — and so the number is available to the caller even when
    # validation is skipped.
    report["unindexed_values"] = unindexed_values(documents)
    report["documents"] = len(documents)
    return documents, report


def to_ndjson(documents: list[dict]) -> str:
    """One compact JSON object per line, newline-terminated.

    The ``_bulk`` action/metadata line is *not* included: the router serves
    documents, and a caller composing a bulk request adds its own action line for
    whatever index it is writing to. Emitting one here would pin the index name
    into the payload.
    """
    return "".join(json.dumps(doc, ensure_ascii=False, sort_keys=False) + "\n" for doc in documents)


def unindexed_values(documents: list[dict]) -> dict:
    """Values longer than their field's declared ``ignore_above``.

    Returns ``{field: count}``. These are the values that will be **stored but
    not indexed** — present in ``_source``, invisible to search, aggregation and
    detection rules, with no error reported anywhere by Elasticsearch.
    """
    counts: dict[str, int] = {}
    for doc in documents:
        for key, value in doc.items():
            if not ecs_index.is_length_limited(key):
                continue
            limit = ecs_index.ignore_above(key)
            values = value if isinstance(value, list) else [value]
            for item in values:
                if isinstance(item, str) and limit is not None and len(item) > limit:
                    counts[key] = counts.get(key, 0) + 1
    return dict(sorted(counts.items()))


# ---------------------------------------------------------------------------
# The gate
# ---------------------------------------------------------------------------


def _required_errors(documents: list[dict]) -> list[str]:
    """Layer A: the schema's ``required`` fields, read from the index."""
    errors: list[str] = []
    required = ecs_index.required_fields()
    for idx, doc in enumerate(documents):
        for name in required:
            if name not in doc:
                errors.append(f"document {idx + 1}: required field {name!r} is absent")
    return errors


def _field_errors(documents: list[dict]) -> list[str]:
    """Layer B: every dotted key is a field ECS defines.

    A field ECS does not define is not merely unusual — Elasticsearch would
    accept it into a dynamic mapping, where it becomes a keyword nobody can
    interpret and no dashboard can use. Reported rather than tolerated.
    """
    errors: list[str] = []
    for idx, doc in enumerate(documents):
        for name in ecs_index.unknown_fields(doc.keys()):
            errors.append(f"document {idx + 1}: {name!r} is not an ECS field")
    return errors


def _vocabulary_errors(documents: list[dict]) -> list[str]:
    """Layer C: closed vocabularies, the category/type pairing, and reserved kinds."""
    errors: list[str] = []
    for idx, doc in enumerate(documents):
        where = f"document {idx + 1}"
        kind = doc.get("event.kind")
        if isinstance(kind, str) and kind in RESERVED_KINDS:
            errors.append(
                f"{where}: event.kind {kind!r} is reserved by ECS and must not be emitted"
            )
        for name in ("event.kind", "event.outcome", "threat.indicator.type"):
            value = doc.get(name)
            if value is None:
                continue
            allowed = ecs_index.vocabulary(name)
            if allowed and value not in allowed:
                errors.append(f"{where}: {name} {value!r} is not one of {allowed}")

        categories = doc.get("event.category") or []
        types = doc.get("event.type") or []
        if not isinstance(categories, list) or not isinstance(types, list):
            errors.append(f"{where}: event.category and event.type must be arrays")
            continue
        for category in categories:
            if ecs_index.vocabulary("event.category") and category not in ecs_index.vocabulary(
                "event.category"
            ):
                errors.append(f"{where}: event.category {category!r} is not a valid category")
                continue
            sanctioned = ecs_index.expected_types(str(category))
            if not sanctioned:
                continue
            for event_type in types:
                if event_type not in sanctioned:
                    # Naming the categories that *would* accept the type is what
                    # makes this actionable rather than just a rejection.
                    alternatives = ecs_index.categories_for(str(event_type))
                    errors.append(
                        f"{where}: event.type {event_type!r} is not sanctioned for "
                        f"event.category {category!r} (expected one of {sanctioned}; "
                        f"{event_type!r} belongs to {alternatives or 'no category'})"
                    )
    return errors


#: ECS scalar types, grouped by the Python value that satisfies them. A list is
#: accepted wherever a scalar is, because every ECS field is multi-valued.
_STRINGY = ("keyword", "constant_keyword", "wildcard", "match_only_text", "text", "date", "ip", "geo_point")
_NUMERIC = ("long", "integer", "short", "byte", "float", "double", "scaled_float", "unsigned_long")
_STRUCTURAL = ("object", "flattened", "nested")


def _value_matches(ecs_type: str, value) -> bool:
    if isinstance(value, list):
        return all(_value_matches(ecs_type, item) for item in value)
    if ecs_type == "boolean":
        return isinstance(value, bool)
    if ecs_type in _NUMERIC:
        # `bool` is a subclass of `int`, and `True` in a `long` field is a type
        # error Elasticsearch rejects — so it is excluded explicitly.
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if ecs_type in _STRUCTURAL:
        return isinstance(value, dict)
    if ecs_type in _STRINGY:
        return isinstance(value, str)
    return True


def _type_errors(documents: list[dict]) -> list[str]:
    """Layer D: value types, and the fields ECS declares constant."""
    errors: list[str] = []
    for idx, doc in enumerate(documents):
        where = f"document {idx + 1}"
        for name, value in doc.items():
            declared = ecs_index.type_of(name)
            if declared is None:
                continue  # already reported by layer B
            if not _value_matches(declared, value):
                errors.append(
                    f"{where}: {name!r} is {declared}, got {type(value).__name__}"
                )
    # `data_stream.*` are `constant_keyword`: every document in an index must
    # agree, so a second value is an ingest failure rather than a bad document.
    for name in ("data_stream.type", "data_stream.dataset", "data_stream.namespace"):
        seen = {str(doc.get(name)) for doc in documents if name in doc}
        if len(seen) > 1:
            errors.append(
                f"{name} holds {sorted(seen)} across the export, but ECS declares it "
                "a constant_keyword — every document in one index must agree"
            )
    return errors


def validate_documents(documents: list[dict]) -> dict:
    """Validate emitted ECS documents. ``report['ok']`` is the gate.

    The layers are reported **separately** and never collapsed into one boolean,
    for the same reason ``cef_export.validate_lines`` keeps its four apart: a
    document with an unknown field is a different defect from one with an
    out-of-vocabulary category, and a caller that can only see ``ok: false``
    cannot tell which exporter decision to revisit.

    ``unindexed_values`` is reported but does **not** fail the gate. A value that
    exceeds its field's ``ignore_above`` is stored and visible in ``_source``; it
    is simply not searchable. Refusing the whole export over it would be a worse
    trade than shipping it and saying so — and truncating it to fit would put a
    value on the wire that was never observed, which a forensic platform must not
    do.
    """
    documents = list(documents or [])
    required_errors = _required_errors(documents)
    field_errors = _field_errors(documents)
    vocabulary_errors = _vocabulary_errors(documents)
    type_errors = _type_errors(documents)
    unindexed = unindexed_values(documents)

    report = {
        "documents": len(documents),
        "schema": "available" if ecs_index.is_available() else "unavailable",
        "ecs_version": ECS_VERSION,
        "required": "clean" if not required_errors else "failed",
        "fields": "clean" if not field_errors else "failed",
        "vocabulary": "clean" if not vocabulary_errors else "failed",
        "types": "clean" if not type_errors else "failed",
        "required_errors": required_errors,
        "field_errors": field_errors,
        "vocabulary_errors": vocabulary_errors,
        "type_errors": type_errors,
        "unindexed_values": unindexed,
        "unindexed_count": sum(unindexed.values()),
    }
    report["errors"] = required_errors + field_errors + vocabulary_errors + type_errors
    report["ok"] = not report["errors"]
    return report


# ---------------------------------------------------------------------------
# Field audit
# ---------------------------------------------------------------------------


def emitted_fields() -> list[str]:
    """Every field this exporter can emit, derived from the mapping tables.

    Derived rather than hand-listed: a list like this drifts the moment someone
    adds a mapping, and the audit that exists to catch drift would then be
    auditing a stale list.
    """
    names = set(BASE_FIELDS)
    names.update(INDICATOR_FIELDS[type_][0] for type_ in INDICATOR_FIELDS)
    names.update(
        {
            "event.id",
            "event.action",
            "event.severity",
            "event.url",
            "message",
            "labels",
            "rule.id",
            "rule.name",
            "rule.description",
            "rule.ruleset",
            "rule.category",
            "related.hash",
            "threat.framework",
            "threat.technique.id",
            "threat.technique.name",
            "threat.tactic.id",
            "threat.tactic.name",
            "threat.software.name",
            "threat.indicator.type",
            "threat.indicator.port",
            "threat.indicator.provider",
            "threat.indicator.file.name",
        }
    )
    return sorted(names)


def field_audit() -> dict:
    """Audit every field this exporter emits against the ECS schema.

    A test asserts this is clean, which is what keeps :data:`BASE_FIELDS` and the
    builder functions honest — the same discipline ``cef_export.field_audit``
    follows against the shipped CEF dictionary.
    """
    if not ecs_index.is_available():
        return {
            "available": False,
            "note": "the ECS index is not built; run infrastructure/build_ecs_index.py",
        }
    emitted = emitted_fields()
    unknown = ecs_index.unknown_fields(emitted)
    return {
        "available": True,
        "ecs_version": ECS_VERSION,
        "field_count": len(ecs_index.fields()),
        "emitted_count": len(emitted),
        "unlisted": unknown,
        "length_limited": {
            f: ecs_index.ignore_above(f) for f in emitted if ecs_index.is_length_limited(f)
        },
        "required": ecs_index.required_fields(),
        "indicator_map": {k: v[0] for k, v in INDICATOR_FIELDS.items()},
        "custom_filed_types": list(CUSTOM_FILED_TYPES),
        # Derived, not a second list: a type is unmapped when neither table has
        # somewhere for it. Two lists would drift, and the drift would show up as
        # a type silently counted in the wrong bucket.
        "unmapped_note": (
            "a stored type is unmapped when it is in neither indicator_map nor "
            "custom_filed_types; unmapped types are counted in X-SMAHG-Skipped, "
            "never in X-SMAHG-Invalid-Values"
        ),
        "categories": {
            "detection": [CATEGORY_DETECTION, event_type_for(CATEGORY_DETECTION, PREFERRED_TYPE)],
            "yara": [CATEGORY_YARA, event_type_for(CATEGORY_YARA, PREFERRED_TYPE)],
            "indicator": [CATEGORY_INDICATOR, event_type_for(CATEGORY_INDICATOR, INDICATOR_TYPE)],
            "observation": [CATEGORY_OBSERVATION, event_type_for(CATEGORY_OBSERVATION, PREFERRED_TYPE)],
        },
        "kinds": {
            "detection": KIND_ALERT,
            "yara": KIND_ALERT,
            "indicator": KIND_ENRICHMENT,
            "observation": KIND_EVENT,
            "reserved": list(RESERVED_KINDS),
        },
        "severity_map": dict(SEVERITY_MAP),
    }
