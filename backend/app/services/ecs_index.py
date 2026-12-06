"""Authoritative ECS reference data.

ECS is a schema, not a file format: there is no parser that answers "is this
valid ECS?", so the answer has to be read off the schema. Elastic publishes it,
:mod:`infrastructure.build_ecs_index` distils it into
``data/ecs_<version>.json``, and this module is the only reader. Nothing in the
Elastic exporter hand-types a field name, for the same reason nothing in
:mod:`app.services.attck` hand-types a technique name.

What the index answers, and why each answer matters
---------------------------------------------------
The schema's *stylistic* rules are not enforced here — an unusual field is not a
defect. Four rules are, because breaking them loses data and none of the four is
visible in the JSON that was sent:

``required``
    ECS marks exactly two fields required. A document missing one is not ECS,
    and a consumer's index template can reject it outright.
``ignore_above``
    A ``keyword`` field declares the longest value it will index. A longer value
    is **not indexed at all** — the document is stored, ``_source`` holds the
    field, and the field cannot be searched, aggregated or alerted on. There is
    no error to observe. ``ignore_above`` is therefore a hard limit on what this
    platform can honestly claim to have exported, not a formatting preference.
``allowed`` / ``expected``
    ``event.category``, ``event.kind``, ``event.type``, ``event.outcome`` and
    ``threat.indicator.type`` are closed vocabularies. A value outside one is a
    mapping violation, and dashboards keyed on the vocabulary stop matching.
``constant_keyword``
    ``data_stream.*`` must hold the *same* value in every document of an index,
    so a second value is an ingest failure rather than a bad document.

The index is *optional*: if the data file is missing every lookup returns
"unknown" and :func:`is_available` is ``False``, so a partial checkout degrades
instead of taking the API down. A caller that must not guess checks
:func:`is_available` first.
"""
from __future__ import annotations

import json
import pathlib
from functools import lru_cache

#: Must match the ``ecs.version`` written into every exported document, and the
#: ``ecs_version`` recorded in the index's provenance block.
ECS_VERSION = "9.5.0"

_INDEX_PATH = (
    pathlib.Path(__file__).resolve().parent.parent / "data" / f"ecs_{ECS_VERSION}.json"
)

#: Field types whose value is not indexed beyond ``ignore_above`` characters.
#: ``wildcard`` and ``match_only_text`` are exempt: ECS gives them no limit.
_LENGTH_LIMITED = ("keyword", "constant_keyword")


@lru_cache(maxsize=1)
def load() -> dict:
    """Load the index. Returns an empty structure if it is unavailable."""
    try:
        with _INDEX_PATH.open(encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {"provenance": {}, "required": [], "fieldsets": [], "fields": {}}


def is_available() -> bool:
    return bool(load().get("fields"))


def provenance() -> dict:
    return dict(load().get("provenance") or {})


def fields() -> dict:
    return load().get("fields") or {}


def fieldsets() -> list[str]:
    return list(load().get("fieldsets") or [])


def required_fields() -> list[str]:
    return list(load().get("required") or [])


def field(name: str) -> dict | None:
    """The schema entry for a dotted field name, or ``None`` if ECS has no such field."""
    return fields().get((name or "").strip())


def is_known(name: str) -> bool:
    return field(name) is not None


def type_of(name: str) -> str | None:
    entry = field(name) or {}
    return entry.get("type")


def ignore_above(name: str) -> int | None:
    """The field's declared index length, or ``None`` when it declares none.

    ``None`` means "no limit", which is not the same as ``0`` — a field that
    declares no limit accepts any length, so the two must not be conflated.
    """
    entry = field(name) or {}
    limit = entry.get("ignore_above")
    return int(limit) if limit is not None else None


def is_length_limited(name: str) -> bool:
    """Whether a too-long value on this field would be silently unindexed."""
    return type_of(name) in _LENGTH_LIMITED and ignore_above(name) is not None


def allowed_values(name: str) -> list[str]:
    """The field's closed vocabulary, empty when it is open."""
    return list((field(name) or {}).get("allowed") or [])


def expected_values(name: str) -> list[str]:
    """``expected_values`` — the other spelling ECS uses for a closed vocabulary.

    ``threat.indicator.type`` uses this one and carries the STIX observable
    types. Checking only ``allowed_values`` reports it as an open field, which
    is wrong in the direction that matters: the value still has to come from the
    list.
    """
    return list((field(name) or {}).get("expected") or [])


def vocabulary(name: str) -> list[str]:
    """Every closed value for a field, whichever spelling the schema used."""
    return allowed_values(name) or expected_values(name)


def expected_types(category: str) -> list[str]:
    """The ``event.type`` values the schema sanctions for an ``event.category``.

    Empty when the category declares none, which means "unconstrained" rather
    than "nothing allowed" — the caller must not read an empty list as a
    prohibition, because that would reject documents ECS accepts.
    """
    entry = (field("event.category") or {}).get("expected_types") or {}
    return list(entry.get(category) or [])


def categories_for(event_type: str) -> list[str]:
    """Every ``event.category`` that sanctions ``event_type``, sorted.

    The inverse of :func:`expected_types`, used to report *why* a pair was
    rejected: naming the categories that would have accepted the type is what
    turns "invalid" into something the caller can act on.
    """
    entry = (field("event.category") or {}).get("expected_types") or {}
    return sorted(c for c, types in entry.items() if event_type in types)


def multi_fields(name: str) -> list[str]:
    return list((field(name) or {}).get("multi_fields") or [])


def unknown_fields(names) -> list[str]:
    """Which of ``names`` ECS does not define, sorted.

    One place answers this so the exporter and its tests cannot disagree about
    what "known" means.
    """
    return sorted({str(n) for n in names if not is_known(str(n))})


def fieldset_of(name: str) -> str | None:
    entry = field(name) or {}
    return entry.get("fieldset") or ((name or "").split(".")[0] or None)
