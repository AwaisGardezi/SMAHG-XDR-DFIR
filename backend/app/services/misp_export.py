"""MISP event export — intel that survives the trip into a MISP instance.

Everything here exists to make one guarantee: **what leaves this platform is a
valid MISP event and it says something true**. A MISP event is not a report a
human reads; it is pushed to a sharing instance where it correlates against
every other event, and every attribute flagged ``to_ids`` is handed to an IDS.
An event that a consumer rejects takes the whole export with it, and an
attribute that is wrong generates alerts in someone else's environment.

Three gates, and what each one actually does
-------------------------------------------
The discipline is the same as :mod:`app.services.navigator_export`: probe the
consumer before designing around it (``_misp_gate_probe.py``,
``_misp_construct_probe.py``, ``_misp_roundtrip_probe.py``). MISP looked like it
had a schema-backed gate — ``pymisp`` ships ``data/schema.json`` — so it was
worth finding out whether the library ever uses it.

* **Gate A — construction** (``pymisp.MISPEvent`` / ``MISPAttribute``). A real
  gate, but only at full strength with ``strict=True``. ``MISPAttribute``
  refuses a type outside ``describeTypes.json`` and a category outside the
  vocabulary, and ``from_dict`` requires a value. The trap is the default:
  ``strict=False`` **silently replaces** a category the type is not legal in
  with the type's sane default, so ``sha256`` filed under ``Network activity``
  is quietly re-filed as ``Payload delivery`` and the caller never learns. This
  module always constructs with ``strict=True``.

  Two further findings. ``MISPEvent(strict_validation=True)`` is a **dead
  parameter**: it assigns ``self.__schema_file`` and that attribute is never
  read anywhere in the package — and the event-level parse is lenient regardless,
  because ``MISPEvent.add_attribute`` builds its ``MISPAttribute`` with the
  default ``strict=False``. And ``MISPEvent.to_dict()`` is **not
  JSON-serialisable**: it returns live ``MISPAttribute`` / ``MISPTag`` /
  ``MISPOrganisation`` objects, so serialising it needs ``default=str`` and
  yields object reprs. The event document is therefore built here, and pymisp is
  used as a gate rather than as a serialiser.

* **Gate B — value** (``pymisp.tools.AttributeValidationTool``). A real gate for
  hashes, addresses, domains, ports and e-mail, with one sharp edge: ``validate``
  returns ``True`` **or an error string**, both truthy, and its default branch is
  ``return value`` — so an *unknown* type returns the value itself and reads as
  valid. ``bool(validate(...))`` is a no-op gate; the only correct predicate is
  ``validate(...) is True`` (:func:`_value_error`). It also does not format-check
  ``url``/``filename``/``regkey`` beyond rejecting newlines.

* **Gate C — schema** (``data/schema.json``, draft-04, strict variant). A real
  gate for *shape* — ``additionalProperties: false`` on the event and the
  attribute, ``Attribute`` must be an array, ``to_ids`` must be a boolean,
  ``Orgc`` must carry a ``uuid`` — and one that nothing in ``pymisp`` invokes,
  so this module runs it itself. It is not a semantic gate: there is no
  ``required`` on the event or the attribute, no ``pattern`` on any ``uuid`` (so
  ``"not-a-uuid"`` passes), no ``enum`` on ``type``/``category``, no range on
  ``distribution``. Every one of those is checked in :func:`validate_event`.

  ``schema-lax.json`` is *not* used as the gate. Diffing the two shows the lax
  variant exists only to drop ``additionalProperties`` and ``required``, so it
  accepts every shape violation above.

One known gap, deliberately not guessed at: the shipped schema is for format
2.4, which **predates MISP objects** — ``Object`` is not in ``defs.event`` and
``additionalProperties: false`` rejects it. Emitting a ``file`` object would
therefore fail the strict gate, and validating one properly needs a second gate
(``data/misp-objects/objects/<name>/definition.json``, also shipped). Until that
is wired up this exporter emits attributes only, which is the representation the
strict schema actually describes.

Public surface::

    build_event(iocs=..., yara_matches=..., observations=..., ...) -> (event, report)
    validate_event(event) -> report
    mapping_audit() -> dict
"""
from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import uuid
from datetime import date as _date, datetime, timezone

from . import attack_index, ioc_scoring

logger = logging.getLogger("smahg.misp")

#: The MISP event format the shipped schema describes. Pinned because the
#: schema we validate against is the 2.4 one, and a document validated against
#: one format must not claim another.
MISP_FORMAT = "2.4"

#: Identity of the exporting organisation. ``Orgc`` is the org that *created*
#: the event, and the strict schema requires it to carry a ``uuid``. Fixed
#: rather than random so a re-export is recognisably the same producer.
MISP_ORG_NAME = "SMAHG"
MISP_ORG_UUID = "5a1b0e2c-3d4f-4a5b-8c9d-0e1f2a3b4c5d"

#: Fixed namespace so re-exporting the same scope produces the same event and
#: attribute UUIDs. A consumer then treats a re-export as an update instead of
#: as a second event describing the same thing.
_NAMESPACE = uuid.UUID("b7d4c1a2-8e3f-4d5a-9c6b-1f2e3d4c5b6a")

#: Minimum IOC score for ``to_ids``.
#:
#: ``to_ids`` is not a description, it is an instruction: "generate an IDS alert
#: for this". ``ioc_scoring`` already produces a 0..1 confidence from provenance,
#: prevalence and corroboration, so it — not this module — decides which
#: indicators are worth alerting on. The threshold is deliberately above
#: ``ioc_scoring.deployable``'s 0.5, because an alert is a stronger claim than a
#: blocklist entry.
TO_IDS_MIN = 0.6

#: TLP markings a caller may ask for. Validated rather than passed through: a
#: misspelled TLP tag is worse than none, because it reads as a handling
#: instruction that no consumer will honour.
TLP_LEVELS = ("tlp:clear", "tlp:green", "tlp:amber", "tlp:amber+strict", "tlp:red")
DEFAULT_TLP = "tlp:amber"

#: Our IOC type -> ``(MISP attribute type, MISP category)``.
#:
#: Nothing here is typed from memory: :func:`mapping_audit` checks every entry
#: against ``describeTypes.json`` — the category must exist, the type must exist,
#: and the type must be legal in that category — and a test asserts the audit is
#: clean. That is the same discipline :mod:`app.services.attck` follows against
#: the ATT&CK release, for the same reason: a mapping table that can drift
#: silently is a mapping table that will.
#:
#: Two entries deliberately differ from the type's own sane default category,
#: which is why gate A must run with ``strict=True`` — with the default it would
#: drop the category and silently substitute the sane one. A file path dropped on
#: disk is an *Artifact*, not *Payload delivery*; a registry key is a
#: *Persistence mechanism*. Both are legal for their type.
TYPE_MAP: dict[str, tuple[str, str]] = {
    "hash_sha256": ("sha256", "Payload delivery"),
    "hash_md5": ("md5", "Payload delivery"),
    # `ip-dst` rather than `ip-src`: an address extracted from strings or from
    # sandbox behaviour is where the sample *reached*, which is the destination.
    "ip": ("ip-dst", "Network activity"),
    "domain": ("domain", "Network activity"),
    "url": ("url", "Network activity"),
    "registry_path": ("regkey", "Persistence mechanism"),
    "file_path": ("filename", "Artifacts dropped"),
    # MISP has no command-line type (`describeTypes.json` lists none), so a
    # command becomes `text`/`Other` with the type's own `to_ids` default of 0.
    # Dressing it up as `pattern-in-memory` would claim it is something it is not.
    "command": ("text", "Other"),
    # Rewritten per value: an IP host becomes `ip-dst|port`, a named one
    # `hostname|port`. See :func:`_prepare`.
    "network_endpoint": ("ip-dst|port", "Network activity"),
}

#: YARA rules are exported as MISP's own ``yara`` type.
YARA_TYPE = ("yara", "Payload installation")

#: Sample hashes are attributes of the sample itself, not scored IOCs.
_SAMPLE_HASH_TYPES = {"sha256": "sha256", "md5": "md5", "sha1": "sha1"}

#: Attribute comments are capped: the full file path or command is context, not
#: the indicator, and an uncapped comment bloats every sync.
_COMMENT_MAX = 500

_WHITESPACE = re.compile(r"\s+")
_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$",
    re.IGNORECASE,
)
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

#: Enumerations the strict schema does not constrain but MISP does.
_DISTRIBUTIONS = {"0", "1", "2", "3", "4"}
_THREAT_LEVELS = {"1", "2", "3", "4"}
_ANALYSIS_STATES = {"0", "1", "2"}

_LIB = None
_LIB_LOADED = False
_DESCRIBE = None
_DESCRIBE_LOADED = False
_SCHEMA = None
_SCHEMA_LOADED = False


# --------------------------------------------------------------------------- #
# Lazy optional dependencies
# --------------------------------------------------------------------------- #
def _lib() -> dict | None:
    """``pymisp``'s construction and value-validation API, or None.

    Optional for the same reason ``stix2`` is: the exporter still runs without
    it, but it cannot prove its own output is valid and says so in the report
    rather than quietly emitting unvalidated attributes.
    """
    global _LIB, _LIB_LOADED
    if not _LIB_LOADED:
        _LIB_LOADED = True
        try:
            from pymisp import MISPAttribute, MISPEvent  # noqa: PLC0415
            from pymisp.tools import AttributeValidationTool  # noqa: PLC0415

            _LIB = {
                "MISPEvent": MISPEvent,
                "MISPAttribute": MISPAttribute,
                "AttributeValidationTool": AttributeValidationTool,
            }
        except ImportError:  # pragma: no cover - depends on the deployment
            logger.warning(
                "pymisp is not installed: the MISP export cannot validate its own "
                "output, so unvalidated attributes may be emitted"
            )
    return _LIB


def describe_types() -> dict | None:
    """pymisp's shipped ``describeTypes.json`` (``result`` subtree), or None.

    This is the type vocabulary, the category vocabulary, which types are legal
    in which category, and each type's sane default category and ``to_ids``.
    It is the authority for all four, so none of them is restated in this file.
    """
    global _DESCRIBE, _DESCRIBE_LOADED
    if not _DESCRIBE_LOADED:
        _DESCRIBE_LOADED = True
        try:
            import pymisp  # noqa: PLC0415

            path = os.path.join(
                os.path.dirname(pymisp.__file__), "data", "describeTypes.json"
            )
            with open(path, encoding="utf-8") as fh:
                _DESCRIBE = json.load(fh)["result"]
        except Exception:  # noqa: BLE001 - optional dependency or moved file
            logger.warning("could not load pymisp describeTypes.json; type mapping "
                           "cannot be audited")
    return _DESCRIBE


def _schema() -> dict | None:
    """The shipped **strict** MISP JSON Schema, or None.

    Strict, not ``schema-lax.json``: the lax variant differs only by dropping
    ``additionalProperties`` and ``required``, which is precisely the shape
    checking this export needs.
    """
    global _SCHEMA, _SCHEMA_LOADED
    if not _SCHEMA_LOADED:
        _SCHEMA_LOADED = True
        try:
            import pymisp  # noqa: PLC0415

            path = os.path.join(
                os.path.dirname(pymisp.__file__), "data", "schema.json"
            )
            with open(path, encoding="utf-8") as fh:
                _SCHEMA = json.load(fh)
        except Exception:  # noqa: BLE001
            logger.warning("could not load the MISP JSON schema; event shape "
                           "cannot be validated")
    return _SCHEMA


def _validator():
    """A draft-04 validator over the shipped strict schema, or None.

    Draft-04 explicitly: the schema declares ``http://json-schema.org/draft-04/
    schema#``, and letting ``jsonschema`` auto-detect it from an ``http`` (not
    ``https``) ``$schema`` URI is how a validator ends up applying 2020-12
    keywords to a draft-04 document.
    """
    schema = _schema()
    if schema is None:
        return None
    try:
        from jsonschema import Draft4Validator  # noqa: PLC0415
    except ImportError:  # pragma: no cover - optional dependency
        logger.warning("jsonschema is not installed; the MISP event shape cannot "
                       "be validated against the shipped schema")
        return None
    return Draft4Validator(schema)


# --------------------------------------------------------------------------- #
# Reference-data audit
# --------------------------------------------------------------------------- #
def mapping_audit() -> dict:
    """Audit :data:`TYPE_MAP` against the vocabulary ``pymisp`` ships.

    Reports rather than raises, so drift is visible on an endpoint instead of
    waiting for an export to fail — the same shape as
    :func:`app.services.attack_index.audit_mapping`.
    """
    describe = describe_types()
    if describe is None:
        return {"available": False, "total": len(TYPE_MAP), "correct": 0,
                "unknown_type": [], "unknown_category": [], "wrong_category": []}

    types = set(describe["types"])
    categories = set(describe["categories"])
    mappings = describe["category_type_mappings"]

    unknown_type: list[str] = []
    unknown_category: list[str] = []
    wrong_category: list[str] = []
    for ours, (misp_type, category) in TYPE_MAP.items():
        if misp_type not in types:
            unknown_type.append(f"{ours} -> {misp_type}")
        if category not in categories:
            unknown_category.append(f"{ours} -> {category}")
        elif misp_type not in mappings.get(category, []):
            wrong_category.append(f"{ours} -> {misp_type} in {category}")
    return {
        "available": True,
        "misp_format": MISP_FORMAT,
        "type_count": len(types),
        "category_count": len(categories),
        "total": len(TYPE_MAP),
        "correct": len(TYPE_MAP) - len(unknown_type) - len(unknown_category) - len(wrong_category),
        "unknown_type": unknown_type,
        "unknown_category": unknown_category,
        "wrong_category": wrong_category,
    }


def _sane_default(misp_type: str) -> bool:
    """Whether the release marks this type as IDS-actionable by default."""
    describe = describe_types()
    if describe is None:
        return False
    entry = (describe.get("sane_defaults") or {}).get(misp_type) or {}
    try:
        return bool(int(entry.get("to_ids", 0)))
    except (TypeError, ValueError):
        return False


def _legal(misp_type: str, category: str) -> bool:
    """Whether the release allows this type in this category."""
    describe = describe_types()
    if describe is None:
        return True  # nothing to check against; construction still gates it
    return misp_type in (describe.get("category_type_mappings") or {}).get(category, [])


# --------------------------------------------------------------------------- #
# Value preparation
# --------------------------------------------------------------------------- #
def _clean(value: str) -> str:
    """Collapse whitespace.

    MISP's validator rejects a newline in ``filename``, ``regkey``, ``text`` and
    the rest of the free-text types, and a command line lifted out of sandbox
    telemetry routinely carries one. Collapsing is a faithful normalisation —
    the value is still the same string with the same tokens — where dropping the
    attribute would lose a real observation.
    """
    return _WHITESPACE.sub(" ", str(value or "")).strip()


def _basename(value: str) -> str:
    return value.rsplit("\\", 1)[-1].rsplit("/", 1)[-1]


def _host_kind(host: str) -> str | None:
    try:
        parsed = ipaddress.ip_address(host)
    except ValueError:
        return None
    return "ipv6" if parsed.version == 6 else "ipv4"


def _prepare(ioc_type: str, value: str) -> dict | None:
    """Our ``(type, value)`` as a MISP attribute body, or None if unmappable.

    Only the shapes MISP can express truthfully are produced. A type with no
    MISP equivalent is *not* dressed up as ``text``: it is reported as skipped,
    because an attribute that means nothing still correlates against nothing and
    still costs a consumer a row.
    """
    mapped = TYPE_MAP.get(ioc_type)
    if mapped is None:
        return None
    misp_type, category = mapped
    value = _clean(value)
    if not value:
        return None
    comment = ""

    if ioc_type == "file_path":
        # `filename` is a *name*; the event model records full paths. Emitting
        # the path as the value would make an attribute that matches nothing
        # (MISP correlates on exact value), so the name is the value and the
        # path is preserved as context.
        name = _basename(value)
        if not name:
            return None
        if name != value:
            comment = f"full path: {value}"
        value = name

    elif ioc_type == "network_endpoint":
        host, _, port = value.rpartition(":")
        host = host.strip("[]")
        if not host or not port.isdigit():
            return None
        # The address alone would over-match (any port on that host), so the
        # port stays part of the value rather than being dropped.
        misp_type = "ip-dst|port" if _host_kind(host) else "hostname|port"
        value = f"{host}|{port}"

    elif ioc_type in ("hash_sha256", "hash_md5"):
        value = value.lower()

    if not _legal(misp_type, category):
        # Should be unreachable — mapping_audit checks the table — but a mapping
        # that stopped being legal must fail loudly rather than be silently
        # re-categorised by gate A.
        logger.error("MISP mapping %s -> %s/%s is no longer legal", ioc_type, misp_type, category)
        return None

    return {"type": misp_type, "category": category, "value": value, "comment": comment}


# --------------------------------------------------------------------------- #
# Attribute construction
# --------------------------------------------------------------------------- #
def _uuid_for(*parts: str) -> str:
    return str(uuid.uuid5(_NAMESPACE, "|".join(str(p) for p in parts)))


def _to_ids(misp_type: str, score: float | None) -> bool:
    """Whether an attribute should generate IDS alerts.

    Three rules, in order:

    * the release says this type is not IDS-actionable (``to_ids: 0``) -> never
      override the authority;
    * the row was never scored -> ``False``. Unjudged is not the same as benign,
      but ``to_ids`` is an instruction to alert, and an unjudged value has not
      earned it. Counted in the report so the gap stays visible instead of being
      papered over with a reassuring default — the same reasoning that split
      ``excluded_filtered`` from ``excluded_noise`` in :mod:`app.services.stix_export`;
    * otherwise the scorer's own confidence decides.
    """
    if not _sane_default(misp_type):
        return False
    if score is None:
        return False
    return float(score) >= TO_IDS_MIN


def _attribute(scope: str, *, misp_type: str, category: str, value: str,
               score: float | None, comment: str = "") -> dict:
    comment = _clean(comment)[:_COMMENT_MAX]
    body = {
        "uuid": _uuid_for("attribute", scope, misp_type, value.lower()),
        "type": misp_type,
        "category": category,
        "value": value,
        "to_ids": _to_ids(misp_type, score),
    }
    if comment:
        body["comment"] = comment
    return body


# --------------------------------------------------------------------------- #
# Event construction
# --------------------------------------------------------------------------- #
def threat_level_for(score: float | None) -> str:
    """MISP threat level (1 High .. 4 Undefined) from a risk score.

    Mirrors :func:`app.services.risk.verdict_for`, so a MALICIOUS verdict and a
    High threat level cannot disagree.
    """
    if score is None:
        return "4"
    if score >= 70:
        return "1"
    if score >= 30:
        return "2"
    if score > 0:
        return "3"
    return "4"


def _attack_tags(observations: list) -> tuple[list[str], list[str], list[str]]:
    """``(tags, unknown, revoked)`` — ATT&CK techniques as MISP galaxy tags.

    Tags in the ``misp-galaxy:`` namespace rather than ``Galaxy`` objects on
    purpose. A galaxy object carries cluster UUIDs, and those UUIDs identify
    clusters in the official ``misp-galaxy`` repository; inventing our own would
    produce a galaxy that loads, looks right, and correlates with nothing. A tag
    in the cluster's own ``tag_name`` format is what MISP's galaxy produces
    anyway, and the instance resolves it against its own galaxy data.
    """
    tags: list[str] = []
    unknown: list[str] = []
    revoked: list[str] = []
    seen: set[str] = set()
    for obs in observations:
        tid = str(getattr(obs, "technique_id", "") or "").strip()
        if not tid or tid in seen:
            continue
        if not attack_index.is_known(tid):
            unknown.append(tid)
            continue
        if not attack_index.is_usable(tid):
            revoked.append(tid)
            continue
        seen.add(tid)
        # The name comes from the release, never from the stored row: a stored
        # name is whatever the mapping table said the day it was written.
        name = attack_index.technique_name(tid) or tid
        tags.append(f'misp-galaxy:mitre-attack-pattern="{tid} - {name}"')
    return tags, unknown, revoked


def build_event(
    *,
    iocs: list | None = None,
    yara_matches: list | None = None,
    observations: list | None = None,
    rule_content: dict[str, str] | None = None,
    filtered_values: set | None = None,
    sample_hashes: dict | None = None,
    scope: str = "the whole corpus",
    info: str | None = None,
    event_date: str | None = None,
    timestamp: datetime | None = None,
    risk_score: float | None = None,
    threat_level_id: str | None = None,
    tlp: str = DEFAULT_TLP,
    distribution: str = "0",
    analysis: str = "2",
    event_uuid: str | None = None,
    extra_tags: tuple[str, ...] | list[str] = (),
) -> tuple[dict, dict]:
    """Build a MISP event plus a report of what was left out and why.

    The event document is assembled here rather than serialised from
    ``MISPEvent.to_dict()``, which returns live pymisp objects and is not
    JSON-serialisable. pymisp is used as a gate (see :func:`validate_event`),
    not as the serialiser.

    ``filtered_values`` is the set of ``(type, value)`` pairs judged benign
    anywhere on the platform, and it is the *complete* set for the same reason
    :mod:`app.services.stix_export` needs it: the judgement belongs to the
    indicator, not to the row, and the same domain can be filtered in one
    analysis and not in another. Rows the scorer refuses but that carry no
    stored verdict are counted separately in ``excluded_noise``.
    """
    iocs = list(iocs or [])
    yara_matches = list(yara_matches or [])
    observations = list(observations or [])
    rule_content = rule_content or {}
    scope = _clean(scope) or "the whole corpus"

    if tlp not in TLP_LEVELS:
        raise ValueError(f"unknown TLP marking {tlp!r}; expected one of {list(TLP_LEVELS)}")

    if filtered_values is None:
        filtered_values = {
            (str(i.type), str(i.value).lower())
            for i in iocs
            if getattr(i, "filtered", False)
        }
    else:
        filtered_values = {(str(t), str(v).lower()) for t, v in filtered_values}

    # --- indicators -------------------------------------------------------
    prepared: list[dict] = []
    excluded_filtered = 0
    excluded_noise = 0
    skipped_types: dict[str, int] = {}
    invalid_values: dict[str, int] = {}
    unscored = 0
    unscored_to_ids = 0

    for ioc in iocs:
        ioc_type = str(ioc.type)
        key = (ioc_type, str(ioc.value).lower())
        if key in filtered_values:
            excluded_filtered += 1
            continue
        if ioc_scoring.refuses(ioc_type, str(ioc.value)):
            excluded_noise += 1
            continue
        body = _prepare(ioc_type, str(ioc.value))
        if body is None:
            skipped_types[ioc_type] = skipped_types.get(ioc_type, 0) + 1
            continue
        # A type we can map is not yet a value we can state truthfully. `this is
        # not a domain` has a `domain` mapping, so `_prepare` hands back a body
        # and the value reaches pymisp — which then rejects the **whole event**
        # at validation, turning a 200 into a 500 because of one bad row.
        #
        # MISP's own validator is the gate, and it is the same call
        # `validate_event` makes later, so what is excluded here is exactly what
        # would have failed there — no value that survives validation is lost.
        # Guarded by `type_known` for the reason `validate_event` gives: the
        # validator's default branch returns the value itself for an unknown
        # type, which is truthy and would read as a complaint.
        #
        # Counted apart from `skipped_types`, because the two call for different
        # fixes: one needs a mapping, the other needs the extractor to stop
        # producing it.
        describe = describe_types()
        if describe is None or body["type"] in set(describe["types"]):
            if _value_error(body["type"], body["value"]) is not None:
                invalid_values[ioc_type] = invalid_values.get(ioc_type, 0) + 1
                continue
        score = getattr(ioc, "score", None)
        if score is None:
            unscored += 1
            if _sane_default(body["type"]):
                unscored_to_ids += 1
        comment = body["comment"]
        if getattr(ioc, "source", ""):
            comment = f"{comment}; " if comment else ""
            comment += f"source: {ioc.source}"
        prepared.append(_attribute(
            scope,
            misp_type=body["type"], category=body["category"], value=body["value"],
            score=score, comment=comment,
        ))

    # --- YARA rules -------------------------------------------------------
    skipped_yara: list[str] = []
    yara_type, yara_category = YARA_TYPE
    for match in yara_matches:
        content = rule_content.get(str(match.rule_name))
        if not content:
            # Nothing truthful to emit. The first STIX exporter shipped a
            # placeholder hash at confidence 85 in this situation; an empty
            # attribute is the same lie in a different shape.
            skipped_yara.append(str(match.rule_name))
            continue
        comment = f"YARA rule {match.rule_name}"
        if getattr(match, "family", ""):
            comment += f" (family: {match.family})"
        prepared.append({
            "uuid": _uuid_for("attribute", scope, yara_type, str(match.rule_name)),
            "type": yara_type,
            "category": yara_category,
            "value": str(content),
            # A detection rule is not an IOC and carries no scorer confidence;
            # the release's own default is the honest answer.
            "to_ids": _sane_default(yara_type),
            "comment": _clean(comment)[:_COMMENT_MAX],
        })

    # --- the sample itself ------------------------------------------------
    for algo, misp_type in _SAMPLE_HASH_TYPES.items():
        value = _clean((sample_hashes or {}).get(algo) or "")
        if not value:
            continue
        prepared.append(_attribute(
            scope, misp_type=misp_type, category="Payload delivery", value=value.lower(),
            score=100.0, comment=f"sample {algo}",
        ))
    sample_name = _clean((sample_hashes or {}).get("filename") or "")
    if sample_name:
        prepared.append(_attribute(
            scope, misp_type="filename", category="Payload delivery",
            value=_basename(sample_name), score=100.0, comment="sample filename",
        ))

    # --- merge duplicates -------------------------------------------------
    # Keyed on (type, value): the same domain seen in five runs is one
    # attribute, and the strict schema declares `Attribute` with
    # `uniqueItems: true` — which, because every attribute carries its own uuid,
    # would never catch this on its own.
    merged: dict[tuple[str, str], dict] = {}
    merge_count = 0
    for body in prepared:
        key = (body["type"], body["value"].lower())
        existing = merged.get(key)
        if existing is None:
            merged[key] = body
            continue
        merge_count += 1
        existing["to_ids"] = existing["to_ids"] or body["to_ids"]
        for field in ("comment",):
            old, new = existing.get(field, ""), body.get(field, "")
            if new and new not in old.split("; "):
                existing[field] = (f"{old}; {new}" if old else new)[:_COMMENT_MAX]

    attributes = sorted(
        merged.values(),
        key=lambda a: (not a["to_ids"], a["type"], a["value"].lower()),
    )

    # --- event tags -------------------------------------------------------
    tags = [tlp]
    attack_tags, unknown_techniques, revoked_techniques = _attack_tags(observations)
    tags += attack_tags
    tags.append(f"smahg:scope={scope.replace(chr(34), chr(39))}")
    if attack_index.is_available():
        tags.append(f"smahg:attack-version={attack_index.ATTACK_VERSION}")
    tags += [_clean(t) for t in extra_tags if _clean(t)]
    # De-duplicated while keeping order: MISP tolerates a repeated tag, but a
    # repeated tag is a repeated correlation job for no gain.
    tag_names: list[str] = []
    for tag in tags:
        if tag not in tag_names:
            tag_names.append(tag)

    if event_date is None:
        stamp = timestamp or datetime.now(timezone.utc)
        event_date = stamp.strftime("%Y-%m-%d")
    if timestamp is None:
        timestamp = datetime.now(timezone.utc)
    epoch = str(int(timestamp.timestamp()))

    event = {
        "info": _clean(info) if info else f"SMAHG - {scope}",
        "date": event_date,
        "uuid": event_uuid or _uuid_for("event", scope),
        "distribution": str(distribution),
        "threat_level_id": str(threat_level_id or threat_level_for(risk_score)),
        "analysis": str(analysis),
        "published": False,
        "timestamp": epoch,
        "Orgc": {"name": MISP_ORG_NAME, "uuid": MISP_ORG_UUID},
        "attribute_count": str(len(attributes)),
        "Tag": [{"name": name} for name in tag_names],
        "Attribute": attributes,
    }

    by_type: dict[str, int] = {}
    for body in attributes:
        by_type[body["type"]] = by_type.get(body["type"], 0) + 1

    report = {
        "attributes": len(attributes),
        "by_type": by_type,
        "to_ids": sum(1 for a in attributes if a["to_ids"]),
        "excluded_filtered": excluded_filtered,
        "excluded_noise": excluded_noise,
        "skipped_types": skipped_types,
        "invalid_values": invalid_values,
        "skipped_yara": skipped_yara,
        "merged": merge_count,
        "unscored": unscored,
        # Rows that would have carried to_ids on their type's default but were
        # never scored. Reported so an operator can see the corpus still holds
        # unscored rows rather than reading a single reassuring number.
        "unscored_to_ids": unscored_to_ids,
        "attack_tags": len(attack_tags),
        "unknown_techniques": unknown_techniques,
        "revoked_deprecated": revoked_techniques,
    }
    return event, report


# --------------------------------------------------------------------------- #
# Validation
# --------------------------------------------------------------------------- #
def _value_error(misp_type: str, value: str) -> str | None:
    """MISP's own complaint about a value, or None when it accepts it.

    ``AttributeValidationTool.validate`` returns ``True`` **or an error string**
    — both truthy — and its default branch is ``return value``, so an unknown
    type returns the value itself and reads as valid. ``is True`` is the only
    correct predicate; ``if validate(...)`` is a gate that never closes.
    """
    lib = _lib()
    if lib is None:
        return None
    verdict = lib["AttributeValidationTool"].validate(misp_type, value)
    if verdict is True:
        return None
    return str(verdict)[:240]


def _construction_problems(event: dict) -> list[str]:
    """Re-parse the event through pymisp, strictly. Gate A.

    Two separate parses on purpose. ``MISPEvent.from_dict`` builds its
    attributes with ``strict=False``, so a category the type is not legal in is
    silently replaced rather than reported — and ``strict_validation=True`` does
    not change that, because the parameter only assigns a ``__schema_file``
    attribute that nothing in the package ever reads. The per-attribute
    ``strict=True`` pass is what actually closes that hole.
    """
    lib = _lib()
    if lib is None:
        return []
    problems: list[str] = []
    try:
        parsed = lib["MISPEvent"]()
        parsed.from_dict(**json.loads(json.dumps(event)))
    except Exception as exc:  # noqa: BLE001 - the message is the report
        problems.append(f"{type(exc).__name__}: {str(exc)[:240]}")
        return problems

    for idx, attr in enumerate(event.get("Attribute") or []):
        try:
            lib["MISPAttribute"](strict=True).from_dict(**dict(attr))
        except Exception as exc:  # noqa: BLE001
            problems.append(
                f"Attribute[{idx}] {attr.get('type')!r}: {type(exc).__name__}: "
                f"{str(exc)[:200]}"
            )
    return problems


def validate_event(event: dict, *, require_attributes: bool = False) -> dict:
    """Validate a MISP event. Returns a report, never raises.

    ``ok`` is True only when nothing of severity ``error`` was found. The three
    consumer gates are each reported separately — ``schema``, ``construction``
    and ``value`` — because they cover different failure modes and a caller that
    only sees a single boolean cannot tell which one was unavailable.
    """
    problems: list[dict] = []

    def err(code: str, detail: str) -> None:
        problems.append({"code": code, "severity": "error", "detail": detail})

    def warn(code: str, detail: str) -> None:
        problems.append({"code": code, "severity": "warning", "detail": detail})

    if not isinstance(event, dict):
        return {
            "ok": False,
            "problems": [{"code": "event-not-object", "severity": "error",
                          "detail": "event must be an object"}],
            "errors": [{"code": "event-not-object", "severity": "error",
                        "detail": "event must be an object"}],
            "warnings": [], "schema": None, "construction": None, "value": None,
            "attributes": 0,
        }

    # --- Gate C: the shipped schema (shape) -------------------------------
    validator = _validator()
    schema_errors: list[str] = []
    if validator is not None:
        # Wrapped in {"Event": ...} because the schema's root requires the
        # `Event` key and references `#/defs/event` from there.
        for problem in sorted(
            validator.iter_errors({"Event": event}), key=lambda e: list(e.path)
        ):
            where = "/".join(str(p) for p in problem.path) or "(root)"
            schema_errors.append(f"{where}: {problem.message[:200]}")
        for problem in schema_errors:
            err("schema-rejected", problem)

    # --- Gate A: pymisp construction (type + category legality) -----------
    construction_errors = _construction_problems(event)
    for problem in construction_errors:
        err("construction-rejected", problem)

    # --- Gate B: value validation, per attribute -------------------------
    attributes = event.get("Attribute")
    if not isinstance(attributes, list):
        err("attributes-invalid", "Attribute must be an array")
        attributes = []
    elif not attributes:
        msg = "event carries no attributes"
        if require_attributes:
            err("attributes-empty", msg)
        else:
            warn("attributes-empty", msg)

    value_errors: list[str] = []
    seen: dict[tuple, int] = {}
    for idx, attr in enumerate(attributes):
        if not isinstance(attr, dict):
            err("attribute-not-object", f"Attribute[{idx}] is not an object")
            continue
        misp_type = attr.get("type")
        category = attr.get("category")
        value = attr.get("value")
        where = f"Attribute[{idx}] ({misp_type!r})"

        if not isinstance(misp_type, str) or not misp_type.strip():
            err("attribute-type-missing", f"{where}: type must be a non-empty string")
            continue
        describe = describe_types()
        type_known = True
        if describe is not None and misp_type not in set(describe["types"]):
            err("attribute-type-unknown",
                f"{where}: {misp_type!r} is not in describeTypes.json")
            type_known = False
        if not isinstance(category, str) or not category.strip():
            err("attribute-category-missing", f"{where}: category must be a non-empty string")
        elif describe is not None:
            if category not in set(describe["categories"]):
                err("attribute-category-unknown",
                    f"{where}: {category!r} is not a MISP category")
            elif not _legal(misp_type, category):
                err("attribute-type-category-mismatch",
                    f"{where}: {misp_type!r} is not legal in {category!r}")

        if not isinstance(value, str) or not value:
            err("attribute-value-empty", f"{where}: value must be a non-empty string")
        elif type_known:
            # Skipped for an unknown type on purpose: `validate`'s default
            # branch returns the value itself, which would be reported as the
            # validator's complaint and read as a second, contradictory error.
            problem = _value_error(misp_type, value)
            if problem is not None:
                value_errors.append(f"{where}: {problem}")
                err("attribute-value-invalid", f"{where}: {problem}")

        uid = attr.get("uuid")
        if not isinstance(uid, str) or not _UUID_RE.match(uid):
            # The shipped schema types `uuid` as a bare string with no pattern,
            # so "not-a-uuid" passes it. MISP itself will not accept one.
            err("attribute-uuid-format", f"{where}: uuid must be a UUID, got {uid!r}")
        elif uid in {a.get("uuid") for a in attributes[:idx] if isinstance(a, dict)}:
            err("attribute-uuid-duplicate", f"{where}: uuid {uid!r} appears twice")

        if not isinstance(attr.get("to_ids"), bool):
            err("attribute-to-ids-type", f"{where}: to_ids must be a boolean")

        key = (misp_type, str(value).lower())
        if key in seen:
            err("attribute-duplicate",
                f"{where}: duplicate of Attribute[{seen[key]}] — the same "
                "(type, value) appears twice")
        else:
            seen[key] = idx

    # --- semantics the schema does not constrain -------------------------
    info = event.get("info")
    if not isinstance(info, str) or not info.strip():
        err("info-missing", "info must be a non-empty string (MISP uses it as the title)")

    event_date = event.get("date")
    if not isinstance(event_date, str) or not _DATE_RE.match(event_date):
        err("date-format", f"date must be YYYY-MM-DD, got {event_date!r}")

    uid = event.get("uuid")
    if not isinstance(uid, str) or not _UUID_RE.match(uid):
        err("uuid-format", f"event uuid must be a UUID, got {uid!r}")

    # Codes are written out rather than derived from the field names: a caller
    # matches on them, and `threat_level_id`.replace("_", "-") quietly produces
    # `threat-level-id-invalid`, which is not the code anyone would guess.
    for field, code, allowed in (("distribution", "distribution-invalid", _DISTRIBUTIONS),
                                 ("threat_level_id", "threat-level-invalid", _THREAT_LEVELS),
                                 ("analysis", "analysis-invalid", _ANALYSIS_STATES)):
        raw = event.get(field)
        if not isinstance(raw, str) or raw not in allowed:
            err(code, f"{field} must be one of {sorted(allowed)}, got {raw!r}")

    orgc = event.get("Orgc")
    if not isinstance(orgc, dict):
        err("orgc-missing", "Orgc must be an object (the creating organisation)")
    else:
        org_uuid = orgc.get("uuid")
        if not isinstance(org_uuid, str) or not _UUID_RE.match(org_uuid):
            # The strict schema *does* require Orgc.uuid to be present; this
            # additionally requires it to be a UUID.
            err("orgc-uuid-format", f"Orgc.uuid must be a UUID, got {org_uuid!r}")
        if not isinstance(orgc.get("name"), str) or not orgc.get("name", "").strip():
            err("orgc-name-missing", "Orgc.name must be a non-empty string")

    declared = event.get("attribute_count")
    if declared is not None and str(declared) != str(len(attributes)):
        err("attribute-count-mismatch",
            f"attribute_count is {declared!r} but Attribute holds {len(attributes)}")

    tags = event.get("Tag")
    if tags is not None:
        if not isinstance(tags, list):
            err("tags-invalid", "Tag must be an array")
        else:
            for idx, tag in enumerate(tags):
                if not isinstance(tag, dict) or not isinstance(tag.get("name"), str) \
                        or not tag.get("name", "").strip():
                    err("tag-name-missing", f"Tag[{idx}] must be an object with a non-empty name")

    errors = [p for p in problems if p["severity"] == "error"]
    return {
        "ok": not errors,
        "problems": problems,
        "errors": errors,
        "warnings": [p for p in problems if p["severity"] == "warning"],
        # None when the optional dependency is missing — the checks that did run
        # are reported, and callers that care should say which layer is absent
        # rather than report a bare "validated".
        "schema": None if validator is None else f"MISP format {MISP_FORMAT} schema.json",
        "construction": None if _lib() is None else "pymisp.MISPEvent/MISPAttribute(strict)",
        "value": None if _lib() is None else "pymisp.tools.AttributeValidationTool",
        "schema_errors": schema_errors,
        "construction_errors": construction_errors,
        "value_errors": value_errors,
        "attributes": len(attributes),
    }
