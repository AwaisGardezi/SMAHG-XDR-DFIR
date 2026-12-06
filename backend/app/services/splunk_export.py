"""Splunk HTTP Event Collector export — findings as searchable Splunk events.

This is the sixth export format, and it is deliberately the thinnest: Splunk's
HEC is a *transport*, not a document model. The document is ECS, produced by
:mod:`app.services.elastic_export`, and this module wraps it in the HEC envelope.
Sharing the document is the point rather than a shortcut — two SIEMs that
disagree about what a finding *is* is a defect, and the same reasoning already
puts ``ioc_scoring.refuses`` behind all four indicator exporters.

Probing the consumer first
--------------------------
Same discipline as ``_nav_gate_probe.py`` / ``_misp_gate_probe.py`` /
``_cef_gate_probe.py``: find out what actually gates the output before designing
around it.

**There is no HEC schema anywhere.** Probing the obvious candidates found none:
``splunk-sdk-python`` is a *client* — it can post to a collector but validates
nothing offline — and Splunk publishes the endpoint contract as prose, not as a
machine-readable artifact. So this is the CEF situation again, and the gate is
written here rather than imported. Unlike CEF, though, the contract is short
enough to state completely, which is what the four layers below do.

**What HEC does with an unknown top-level key is version-dependent**, and that
uncertainty does not change the design. One behaviour is to reject the whole
batch with ``{"text":"Invalid data format","code":6}``; the other is to ignore
the key. The first loses every event in the payload, the second loses the field
silently — and both are unacceptable, so the exporter emits only documented keys
and the gate refuses anything else. Knowing *which* version does which would not
make either one acceptable.

The traps this module exists to prevent
---------------------------------------
* **``time`` is epoch *seconds*, not milliseconds.** This is the HEC equivalent
  of CEF's ``rt``: a millisecond value is a perfectly valid number, so nothing
  rejects it — Splunk simply indexes the event at a date roughly 56,000 years
  from now, where it is invisible to every time-bounded search. The gate refuses
  a ``time`` at or above ``10**12``, which is the threshold between the two.
* **An envelope with no ``event`` is not an event.** HEC answers ``No data``
  (code 5) and the whole payload fails, so the gate requires ``event`` on every
  line.
* **One event per line.** A newline inside a serialised event splits it across
  two lines and a collector reads a truncated object plus a garbage line.
* **``fields`` needs ``sourcetype``.** The documented constraint is that the
  ``fields`` property is only usable alongside ``sourcetype``. This exporter
  emits no ``fields`` at all, which sidesteps it: everything is already inside
  the event object, where ``sourcetype: _json`` extracts it. A second copy in
  ``fields`` would create two namespaces for the same value.

Two things deliberately not sent
--------------------------------
* **No ``index``.** Which index data lands in is the token owner's decision, and
  a hardcoded one would either fail or file a customer's data somewhere they did
  not choose. Omitting it lets the token's default apply; it can be set
  explicitly by the caller.
* **No ``host``.** Splunk's ``host`` is the hostname of the host that generated
  the event. Nothing in this platform records which sandbox ran a sample — the
  ``Analysis`` model has no such column — so a host would have to be invented.
  Omitting it lets the token's default host apply, which is at least a real
  value. This is the same refusal as CEF's omitted ``deviceDirection``.

Public surface::

    build_events(iocs=..., detections=..., ...) -> (envelopes, report)
    validate_events(envelopes, ...) -> report
    to_ndjson(envelopes) -> str
    envelope_audit() -> dict
"""
from __future__ import annotations

import json
import logging
from datetime import datetime, timezone

from ..config import settings
from . import elastic_export as ecs

logger = logging.getLogger("smahg.splunk")

# ---------------------------------------------------------------------------
# The endpoint contract
# ---------------------------------------------------------------------------

#: Every top-level key HEC documents for a JSON event. Anything else is refused
#: by the gate, because an unknown key is either a rejected batch or a silently
#: dropped field depending on the version — see the module docstring.
ALLOWED_KEYS = ("event", "time", "host", "source", "sourcetype", "index", "fields")

#: The fields HEC requires the *event payload* to carry. ``event`` is the only
#: one that is mandatory; the rest are optional and defaulted by the token.
REQUIRED_KEYS = ("event",)

#: Splunk's built-in sourcetype for JSON. Using it is what makes the fields in
#: the event object searchable without the customer writing a ``KV_MODE=json``
#: stanza for a sourcetype they have never seen before.
SOURCETYPE = "_json"

#: Identifies the feed in Splunk's ``source`` field.
SOURCE = "smahg:xdr"

#: HEC's documented default maximum size for a single event, in bytes. A longer
#: event is rejected with ``Event field is too large`` (code 13). Reported rather
#: than silently truncated — a truncated JSON object is not valid JSON, so
#: cutting one to fit would produce a line HEC rejects anyway.
MAX_EVENT_BYTES = 1_048_576

#: Below this, an epoch value is seconds; at or above it, the value is
#: milliseconds. 10**12 seconds is the year 33658, and 10**12 milliseconds is
#: 2001 — so the boundary is unambiguous and worth naming.
MILLISECOND_THRESHOLD = 10**12

#: Sanity floor: 2001-09-09, the same order of magnitude CEF's ``_MS_MIN`` uses.
#: An event claiming to be from before this platform existed is a bug, not data.
EPOCH_FLOOR = 10**9


def epoch_seconds(stamp: datetime) -> int | float:
    """A UTC datetime as HEC's ``time``: epoch seconds, fractional if needed.

    A naive datetime is *assumed* UTC rather than read as local time. Every
    timestamp in this platform is written in UTC, and ``datetime.timestamp()``
    reads a naive value as local — which would shift a forensic timeline by the
    host's offset. ``elastic_export._iso`` makes the same assumption for the same
    reason, and the two must agree or an event's ``time`` and its own
    ``@timestamp`` would describe different moments.

    An integer is emitted when the timestamp has no sub-second part so the common
    case reads as ``1758297346`` rather than ``1758297346.0``; the fractional form
    is used only when there is precision worth keeping.
    """
    aware = stamp if stamp.tzinfo else stamp.replace(tzinfo=timezone.utc)
    value = round(aware.astimezone(timezone.utc).timestamp(), 3)
    return int(value) if float(value).is_integer() else value


def _parse_iso(value: str) -> datetime | None:
    """Parse the ``@timestamp`` an ECS document already carries."""
    text = str(value or "").strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def build_envelope(
    document: dict,
    *,
    index: str | None = None,
    host: str | None = None,
) -> dict:
    """Wrap an ECS document in the HEC envelope.

    ``time`` is derived from the document's own ``@timestamp`` rather than passed
    in separately, so the envelope's time and the event's time cannot disagree —
    an event indexed at one time whose body claims another is a defect a search
    cannot reveal.
    """
    envelope: dict = {"event": document}
    stamp = _parse_iso(document.get("@timestamp"))
    if stamp is not None:
        envelope["time"] = epoch_seconds(stamp)
    envelope["source"] = SOURCE
    envelope["sourcetype"] = SOURCETYPE
    # Only sent when the caller supplies one. See the module docstring for why
    # neither `index` nor `host` is defaulted to a value of our choosing.
    if index:
        envelope["index"] = str(index)
    if host:
        envelope["host"] = str(host)
    return envelope


def build_events(
    *,
    index: str | None = None,
    host: str | None = None,
    **kwargs,
) -> tuple[list[dict], dict]:
    """Build HEC envelopes from stored findings. ``(envelopes, report)``.

    The documents come from :func:`elastic_export.build_documents`, so the
    filtering, merging, folding and ATT&CK resolution are shared with the Elastic
    export rather than reimplemented — and so the two cannot drift.
    """
    documents, report = ecs.build_documents(**kwargs)
    envelopes = [build_envelope(doc, index=index, host=host) for doc in documents]
    report["envelopes"] = len(envelopes)
    report["sourcetype"] = SOURCETYPE
    report["source"] = SOURCE
    report["index"] = index or ""
    report["host"] = host or ""
    return envelopes, report


def to_ndjson(envelopes: list[dict]) -> str:
    """One compact JSON envelope per line, newline-terminated.

    This *is* the HEC payload for ``POST /services/collector/event``: the
    endpoint reads newline-delimited JSON, so the terminator is part of the
    format rather than a file nicety.
    """
    return "".join(
        json.dumps(env, ensure_ascii=False, sort_keys=False) + "\n" for env in envelopes
    )


# ---------------------------------------------------------------------------
# The gate
# ---------------------------------------------------------------------------


def _envelope_errors(envelopes: list[dict]) -> list[str]:
    """Layer A: the envelope is the shape HEC documents, and nothing else."""
    errors: list[str] = []
    for idx, env in enumerate(envelopes):
        where = f"event {idx + 1}"
        if not isinstance(env, dict):
            errors.append(f"{where}: envelope is {type(env).__name__}, not an object")
            continue
        for key in REQUIRED_KEYS:
            if key not in env:
                # HEC answers `No data` (code 5) and fails the whole payload.
                errors.append(f"{where}: required key {key!r} is absent")
        for key in env:
            if key not in ALLOWED_KEYS:
                errors.append(
                    f"{where}: {key!r} is not a documented HEC key "
                    f"(allowed: {list(ALLOWED_KEYS)})"
                )
        payload = env.get("event")
        if payload is not None and not isinstance(payload, (dict, str, list, int, float)):
            errors.append(f"{where}: event payload is {type(payload).__name__}")
    return errors


def _time_errors(envelopes: list[dict]) -> list[str]:
    """Layer B: ``time`` is epoch seconds, and the millisecond trap is refused."""
    errors: list[str] = []
    for idx, env in enumerate(envelopes):
        if not isinstance(env, dict):
            # Already reported by layer A; reading a key off it would raise, and a
            # gate that crashes on bad input is not a gate.
            continue
        where = f"event {idx + 1}"
        value = env.get("time")
        if value is None:
            continue
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            errors.append(f"{where}: time is {type(value).__name__}, expected a number")
            continue
        if value >= MILLISECOND_THRESHOLD:
            errors.append(
                f"{where}: time {value} looks like milliseconds — HEC takes epoch "
                "seconds, and Splunk would index this event tens of thousands of "
                "years in the future with no error reported"
            )
        elif value < EPOCH_FLOOR:
            errors.append(f"{where}: time {value} is before this platform existed")
    return errors


def _size_errors(envelopes: list[dict], max_bytes: int) -> tuple[list[str], dict]:
    """Layer C: per-event size. Reported with the offending event's size."""
    errors: list[str] = []
    oversize: dict[str, int] = {}
    for idx, env in enumerate(envelopes):
        if not isinstance(env, dict):
            continue  # already reported by layer A
        length = len(json.dumps(env, ensure_ascii=False).encode("utf-8"))
        if length > max_bytes:
            key = str(env.get("sourcetype") or "unknown")
            oversize[key] = max(oversize.get(key, 0), length)
            errors.append(
                f"event {idx + 1}: {length} bytes exceeds the {max_bytes}-byte "
                "HEC limit and would be rejected as 'Event field is too large'"
            )
    return errors, oversize


def _payload_errors(envelopes: list[dict]) -> list[str]:
    """Layer D: the payload as a whole — non-empty, and one event per line.

    The per-line check is defence in depth rather than a live defect: the events
    are serialised by :func:`to_ndjson`, and ``json.dumps`` escapes a CR or LF
    inside a value, so this cannot currently fire. It is kept because the
    invariant is what the whole format rests on, and the place that *can* break it
    is a future serializer rather than a future caller.
    """
    errors: list[str] = []
    if not envelopes:
        # HEC answers `No data` (code 5) for an empty payload, so an empty
        # export is a failed request rather than an empty result.
        errors.append("the payload holds no events; HEC answers 'No data' for an empty body")
    for idx, env in enumerate(envelopes):
        if not isinstance(env, dict):
            continue  # already reported by layer A
        line = json.dumps(env, ensure_ascii=False)
        if "\n" in line or "\r" in line:
            errors.append(
                f"event {idx + 1}: the serialised event contains a raw CR or LF, "
                "which splits it across two lines"
            )
    return errors


def validate_events(
    envelopes: list[dict],
    *,
    max_bytes: int = MAX_EVENT_BYTES,
    check_content: bool = True,
) -> dict:
    """Validate emitted HEC envelopes. ``report['ok']`` is the gate.

    The layers are reported separately for the same reason
    ``cef_export.validate_lines`` keeps its four apart: an envelope with an
    undocumented key is a different defect from one carrying milliseconds, and a
    caller that can only see ``ok: false`` cannot tell which decision to revisit.

    ``check_content`` additionally runs the ECS gate over the events' payloads,
    because the payload *is* an ECS document — an HEC envelope around an invalid
    document is still an invalid document, and validating only the wrapper would
    be validating the part that does not matter.
    """
    envelopes = list(envelopes or [])
    envelope_errors = _envelope_errors(envelopes)
    time_errors = _time_errors(envelopes)
    size_errors, oversize = _size_errors(envelopes, max_bytes)
    payload_errors = _payload_errors(envelopes)

    report = {
        "events": len(envelopes),
        "max_event_bytes": max_bytes,
        "envelope": "clean" if not envelope_errors else "failed",
        "time": "clean" if not time_errors else "failed",
        "size": "clean" if not size_errors else "failed",
        "payload": "clean" if not payload_errors else "failed",
        "envelope_errors": envelope_errors,
        "time_errors": time_errors,
        "size_errors": size_errors,
        "payload_errors": payload_errors,
        "oversize": oversize,
    }
    report["errors"] = envelope_errors + time_errors + size_errors + payload_errors

    if check_content:
        documents = [env.get("event") for env in envelopes if isinstance(env.get("event"), dict)]
        content = ecs.validate_documents(documents)
        report["content"] = content
        report["content_errors"] = content["errors"]
        report["errors"] = report["errors"] + content["errors"]
        report["ecs_version"] = content["ecs_version"]
    else:
        report["content"] = None
        report["content_errors"] = []

    report["ok"] = not report["errors"]
    return report


# ---------------------------------------------------------------------------
# Audit
# ---------------------------------------------------------------------------


def envelope_audit() -> dict:
    """What this exporter emits, against what HEC documents.

    Mirrors ``cef_export.field_audit``: the point is to be able to *see* that the
    key set is the documented one, and to see the two omissions explained rather
    than merely absent.
    """
    return {
        "allowed_keys": list(ALLOWED_KEYS),
        "required_keys": list(REQUIRED_KEYS),
        "emitted_keys": ["event", "time", "source", "sourcetype"],
        "optional_keys": ["index", "host"],
        "unlisted": [k for k in ("event", "time", "source", "sourcetype", "index", "host") if k not in ALLOWED_KEYS],
        "sourcetype": SOURCETYPE,
        "source": SOURCE,
        "max_event_bytes": MAX_EVENT_BYTES,
        "millisecond_threshold": MILLISECOND_THRESHOLD,
        "epoch_floor": EPOCH_FLOOR,
        "time_unit": "epoch seconds (fractional when sub-second precision exists)",
        "omitted": {
            "index": (
                "which index data lands in is the token owner's decision; omitting it "
                "lets the token's default apply"
            ),
            "host": (
                "Splunk's host is the host that generated the event, and no Analysis "
                "records which sandbox ran a sample — a value would have to be invented"
            ),
            "fields": (
                "the documented constraint is that `fields` is only usable alongside "
                "`sourcetype`; emitting none sidesteps it, and every value is already "
                "in the event object where sourcetype _json extracts it"
            ),
        },
        "no_schema_published": (
            "no machine-readable HEC schema exists — splunk-sdk-python is a client, "
            "not a validator — so this gate is written from the endpoint contract"
        ),
        "version": settings.version,
    }
