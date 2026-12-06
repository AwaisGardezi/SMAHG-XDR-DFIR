"""CEF / syslog export — findings that survive a SIEM's parser.

This is the fourth export format, and it is the first one whose consumer is not
a threat-intel platform. STIX, MISP and the Navigator layer all hand *indicators*
to something that correlates them; CEF hands **events** to a SIEM that puts them
on a timeline next to its own logs. That changes what a record is, and it is why
this module does not reuse ``stix_export``'s or ``misp_export``'s record shape:

* **Detections are the alerts.** A named behavioural finding ("Registry Run Key
  Persistence", T1547.001, HIGH) is exactly the thing a SOC triages, so it
  carries the severity and the technique.
* **Indicators are context, not alerts.** An indicator has a *score*, not a
  severity, and inventing one would put a number on the wire that nobody
  computed. Indicator records therefore carry the spec's own ``Unknown``
  severity string and the score in a labelled custom field.

Probing the consumer first
--------------------------
Same discipline as ``_nav_gate_probe.py`` / ``_misp_gate_probe.py`` /
``_cef_gate_probe.py``: find out what actually gates the output before
designing around it. CEF looked like the worst case — no parser library and no
schema — and it is, but not for the reason expected.

**There is no CEF parser in any library.** ``cefevent``'s public API is
``build_cef`` / ``load`` / ``set_field`` / ``set_prefix`` — it is a *writer*.
Nothing in the Python ecosystem reads a CEF line. So the authority is the
published grammar, and the gate had to be written rather than imported.

**Neither reference implementation is correct.** Mozilla's ``cef`` 0.5 escapes
``[|\\\r\n]`` in the header and ``[\\=]`` in the extension — so its extension
rule misses CR/LF entirely. ``cefevent`` 0.5.6 escapes only ``\\`` and ``|`` in
the header, so a newline in the event name is emitted **raw**: the record splits
across two lines and a collector reads a truncated header plus a garbage line.
Demonstrated, not assumed. The union of what each gets right is what is
implemented here.

**The dictionary is keyed by short name.** ``cefevent.extensions
.extension_dictionary`` has 121 entries under names like ``cat``, ``cn1``,
``c6a1`` — and ``cat``'s ``full_name`` is ``deviceEventCategory``. An earlier
probe looked those up by long name, found nothing, and concluded four spec
fields were absent. Two of them were present all along. That is the same class
of defect as a validator whose explanation is wrong while its verdict is right,
and it is why :func:`field_audit` checks both spellings.

**Spaces in an extension value are legal and are not escaped.** The CEF
Implementation Standard: *"Spaces used in the header are valid. Do not encode a
space character"* and *"If a field contains a space, such as a file name, this
is valid and can be logged in exactly that manner."* The obvious instinct — to
escape a space because pairs are space-separated — is wrong, and it is worth
knowing that the format is genuinely ambiguous here: a consumer resolves it by
knowing the key set. Escaping ``=`` is what removes the ambiguity for us, since
every ``=`` inside a value becomes ``\\=`` and any *unescaped* ``=`` is
therefore a real pair boundary. :func:`parse_extension` relies on exactly that.

The four gates
--------------
* **A — grammar** (:func:`parse_line`). Split the header on *unescaped* ``|``
  and stop after seven, because a ``|`` in the extension is **not** escaped and
  ``line.split("|")`` therefore corrupts any record whose message contains one.
  Decode escapes one character at a time and reject an undefined escape.
* **B — round trip** (:func:`validate_lines`'s ``roundtrip`` layer). The only
  test that actually catches an escaping bug: re-emitting a parsed record must
  reproduce the input byte for byte. A reader that shares the writer's key list
  would pass by construction, so :func:`parse_extension` deliberately does not
  use one — it finds pair boundaries from the escaping rules alone.
* **C — field dictionary**. Real for the names, types and lengths it lists, and
  partial by design: it lacks ``sproc``, ``outcome``, ``deviceEventOutcome`` and
  ``deviceCustomDate3``, and it ships a ``deviceCustomDate3Label`` with no value
  field to label. "Not in the dictionary" is not "invalid CEF", so this layer
  reports and does not reject on an unknown-but-well-formed key.
* **D — semantics** (this module). Severity is an integer 0-10 or one of the
  spec's five strings; every ``csN``/``cnN``/``cfpN``/``c6aN`` is paired with its
  label; ``dst``/``src``/``dvc`` hold IPv4 and nothing else, so IPv6 goes to
  ``c6a1``; ports are 0-65535; a record is one line.

Two things this module deliberately does **not** do
--------------------------------------------------
* **No ``deviceDirection``.** The field exists and the spec defines only
  ``0``=inbound and ``1``=outbound. The platform does not observe a direction,
  so it is omitted rather than guessed. The address still goes out — ``dst`` for
  IPv4, ``c6a1`` for IPv6, ``dhost`` for a name — and the choice is recorded in
  the field audit rather than hidden.
* **No ``encoded_blob`` or ``api_usage``.** Neither has a CEF field that means
  what it is, and filing a base64 blob under a custom string would make it look
  like an observable a SIEM can match on. Both are counted in ``skipped_types``
  so a smaller export is never mistaken for a complete one.

Public surface::

    build_lines(iocs=..., detections=..., observations=..., ...) -> (lines, report)
    validate_lines(lines) -> report
    parse_line(line) -> (record, errors)      # the grammar gate
    field_audit() -> dict
"""
from __future__ import annotations

import ipaddress
import logging
import re
from datetime import datetime, timezone

from ..config import settings
from . import attack_index, ioc_scoring

logger = logging.getLogger("smahg.cef")

# ---------------------------------------------------------------------------
# Identity
# ---------------------------------------------------------------------------

#: The CEF *format* version, which is not the product version. ``0`` describes
#: specification 0.1 and ``1`` describes 1.x; the header fields are identical in
#: both, so this is pinned to the older of the two and validated against the set
#: rather than left free.
CEF_VERSION = "0"
CEF_VERSIONS = ("0", "1")

DEVICE_VENDOR = "SMAHG"
DEVICE_PRODUCT = "SMAHG XDR-DFIR"

#: Taken from the running application rather than typed, so the field cannot
#: disagree with the version the API reports.
DEVICE_VERSION = settings.version

#: The severity string the spec defines for "the source does not say". Used
#: instead of ``0`` because the integer bands start at ``0`` = *Low*, so a zero
#: would be a claim of low severity rather than an absence of one.
SEVERITY_UNKNOWN = "Unknown"

#: The spec's string severities, accepted alongside the integers on input.
SEVERITY_STRINGS = ("Unknown", "Low", "Medium", "High", "Very-High")

#: Our severity vocabulary -> the spec's integer bands (0-3 Low, 4-6 Medium,
#: 7-8 High, 9-10 Very-High).
#:
#: ``INFO`` collapses to ``1``: CEF has no informational level, and ``Unknown``
#: would claim we do not know when we do. ``1`` keeps the value inside the Low
#: band at its bottom, and ``0`` is left unused so that a zero on the wire is
#: never something this exporter produced by accident.
SEVERITY_MAP = {
    "CRITICAL": 10,
    "HIGH": 8,
    "MEDIUM": 5,
    "LOW": 3,
    "INFO": 1,
    "INFORMATIONAL": 1,
}

#: The originating device's own categorisation, carried in the standard ``cat``
#: field (``deviceEventCategory``) rather than in a custom string.
CATEGORY_DETECTION = "Detection"
CATEGORY_INDICATOR = "Indicator"
CATEGORY_YARA = "YARA Match"
CATEGORY_TECHNIQUE = "Technique Observation"
CATEGORIES = (CATEGORY_DETECTION, CATEGORY_INDICATOR, CATEGORY_YARA, CATEGORY_TECHNIQUE)

#: Custom-field allocation. **One meaning per key for the entire export** — a
#: SIEM builds its field mapping once, so ``cs2`` meaning "Indicator Type" on one
#: record and something else on the next would break it silently. The label
#: travels with the value, which is what makes a custom field readable at all.
CUSTOM_FIELDS = {
    "cs1": "ATT&CK Tactic",
    "cs2": "Indicator Type",
    "cs3": "Registry Path",
    "cs4": "Command Line",
    "cs5": "Sample SHA256",
    "cfp1": "Confidence",
    "cfp2": "Indicator Score",
}

#: Our IOC type -> the CEF field that carries it. ``address``, ``endpoint`` and
#: ``request`` are composite and expand in :func:`subject_fields`; every other
#: value is a field name used as-is.
#:
#: :func:`field_audit` checks each of these against the dictionary, and a test
#: asserts the audit is clean — the same discipline ``misp_export.TYPE_MAP``
#: follows against ``describeTypes.json``.
TYPE_MAP = {
    "hash_sha256": "fileHash",
    "hash_sha1": "fileHash",
    "hash_md5": "fileHash",
    "ip": "address",
    "domain": "dhost",
    "url": "request",
    "registry_path": "cs3",
    "file_path": "filePath",
    "command": "cs4",
    "network_endpoint": "endpoint",
}

#: Types the corpus holds that have no CEF field meaning what they are. Reported
#: rather than filed somewhere plausible-looking.
UNMAPPED_TYPES = ("encoded_blob", "api_usage")

#: Dictionary keys this module can emit. Declared so :func:`field_audit` can
#: check them, and asserted by a test against what a build actually produces —
#: a list like this drifts the moment someone adds a field.
EMITTED_FIELDS = (
    "rt",
    "cat",
    "deviceExternalId",
    "externalId",
    "cnt",
    "msg",
    "fileHash",
    "fname",
    "filePath",
    "dst",
    "dpt",
    "dhost",
    "request",
    "c6a1",
    "c6a1Label",
)

#: CEF spec fields the shipped dictionary does not have, verified by both short
#: and long name. Reported by :func:`field_audit` because their absence is a
#: reason to reach for a custom field, not a reason to think the value is
#: invalid CEF.
SPEC_FIELDS_ABSENT = {
    "sproc": "sourceProcessName",
    "outcome": "eventOutcome",
    "deviceEventOutcome": "deviceEventOutcome",
    "deviceCustomDate3": "deviceCustomDate3",
}

#: A custom field's label is what makes it interpretable, so the pairing is a
#: semantic requirement rather than a nicety.
_LABELLED_RE = re.compile(
    r"^(?:c6a[1-4]|cfp[1-4]|cn[1-3]|cs[1-6]|flexDate[12]|flexString[12]|deviceCustomDate[12])$"
)

#: An extension pair begins with a bare key followed by an unescaped ``=``.
_EXT_KEY_HEAD_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]*$")

_MS_MIN = 10**12  # ~2001 in milliseconds; anything below is not an epoch stamp

# ---------------------------------------------------------------------------
# Lazy optional dependency
# ---------------------------------------------------------------------------

_DICT: dict | None = None
_DICT_LOADED = False


def _dictionary() -> dict | None:
    """The shipped CEF field dictionary, or ``None`` when it is not installed.

    Read, never restated: a field name this module types from memory is a field
    name that can be wrong, and the dictionary is the only thing here that is an
    authority for names, data types and lengths.
    """
    global _DICT, _DICT_LOADED
    if not _DICT_LOADED:
        _DICT_LOADED = True
        try:
            from cefevent.extensions import extension_dictionary

            _DICT = dict(extension_dictionary)
        except Exception as exc:  # pragma: no cover - depends on the environment
            logger.warning("cefevent field dictionary unavailable: %s", exc)
            _DICT = None
    return _DICT


def _declared_length(field: str) -> int:
    d = _dictionary()
    if not d or field not in d:
        return 0
    return int(d[field].get("length") or 0)


def _declared_type(field: str) -> list[str]:
    d = _dictionary()
    if not d or field not in d:
        return []
    return list(d[field].get("data_type") or [])


def field_audit() -> dict:
    """Audit every field this exporter emits against the shipped dictionary.

    Reports three things that would otherwise only show up as a rejected record
    in someone else's collector: fields we emit that the dictionary does not
    list, spec fields the dictionary does not have, and labels the dictionary
    ships without a value field to label.
    """
    d = _dictionary()
    if d is None:
        return {
            "available": False,
            "note": "cefevent is not installed; names and lengths are unchecked",
            "custom_fields": dict(CUSTOM_FIELDS),
        }

    full_names = {v.get("full_name") for v in d.values()}
    absent = {
        short: long
        for short, long in SPEC_FIELDS_ABSENT.items()
        if short not in d and long not in full_names
    }
    # Derived, not hand-listed: a label whose base field is missing cannot
    # describe anything. `deviceCustomDate3Label` is the one the dictionary
    # actually ships this way.
    orphan_labels = sorted(
        k
        for k in d
        if k.endswith("Label") and k[: -len("Label")] not in d
    )

    return {
        "available": True,
        "field_count": len(d),
        # The finding that cost an earlier probe two false negatives.
        "keys_are": "short names (e.g. 'cat' is deviceEventCategory)",
        "emitted": {f: (f in d) for f in sorted(EMITTED_FIELDS)},
        "unlisted": sorted(f for f in EMITTED_FIELDS if f not in d),
        "custom_fields": dict(CUSTOM_FIELDS),
        "ipv4_only": sorted(k for k, v in d.items() if v.get("data_type") == ["IPv4 Address"]),
        "ipv6_only": sorted(k for k, v in d.items() if v.get("data_type") == ["IPv6 Address"]),
        "absent_from_dictionary": absent,
        "orphan_labels": orphan_labels,
        # Worth stating plainly: the library ships a dictionary and a writer and
        # no reader, which is why gate A had to be written here.
        "is_reader": False,
        "type_map": dict(TYPE_MAP),
        "unmapped_types": list(UNMAPPED_TYPES),
    }


# ---------------------------------------------------------------------------
# Gate A (writer side): escaping
# ---------------------------------------------------------------------------


def escape_header(value: str) -> str:
    """Escape a header field.

    ``\\`` first, then ``|`` — in that order, because escaping the delimiter
    before the backslash would double-escape the backslash just inserted.

    CR and LF are **flattened to a space**, not encoded. The spec allows
    multi-line only "in the value part of the extensions", so a newline in a
    header field has no representation at all. ``cefevent`` emits it raw and
    splits the record in two; a space keeps the record on one line and keeps the
    two halves of the name adjacent.

    Spaces are *not* escaped: the spec says so explicitly.
    """
    out = (value or "").replace("\\", "\\\\").replace("|", "\\|")
    return re.sub(r"[\r\n]+", " ", out)


def escape_extension(value: str) -> str:
    """Escape an extension value.

    ``\\`` first, then ``=``. ``|`` is deliberately left alone — the spec says
    pipes in the extension need no escaping, and escaping them would change the
    value for every consumer that reads the grammar correctly.

    CR and LF become the literal two-character sequences ``\\r`` and ``\\n``,
    which is the spec's own encoding for a multi-line value. Because the
    backslash is escaped first, a *literal* ``\\n`` in the source survives as
    ``\\\\n`` and decodes back to ``\\n`` rather than to a newline.

    Spaces are not escaped, per the spec.
    """
    out = (value or "").replace("\\", "\\\\").replace("=", "\\=")
    return out.replace("\r", "\\r").replace("\n", "\\n")


def _decode(text: str, delimiters: str, where: str) -> tuple[str | None, str | None]:
    """Decode backslash escapes left to right.

    One pass rather than a chain of ``replace`` calls: ``\\\\`` collapsing to
    ``\\`` and then the next character being read as an escape is the classic
    way to turn ``\\\\n`` into a newline that was never there.
    """
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch != "\\":
            out.append(ch)
            i += 1
            continue
        if i + 1 >= n:
            return None, f"{where}: trailing backslash"
        nxt = text[i + 1]
        if nxt == "\\" or nxt in delimiters:
            out.append(nxt)
        elif nxt == "n":
            out.append("\n")
        elif nxt == "r":
            out.append("\r")
        else:
            return None, f"{where}: undefined escape \\{nxt}"
        i += 2
    return "".join(out), None


# ---------------------------------------------------------------------------
# Gate A (reader side): the grammar
# ---------------------------------------------------------------------------


#: Delimiters in a header: seven ``|`` separate the version, the six header
#: fields and the extension. Counting them is what keeps a ``|`` inside the
#: extension from being read as a field separator.
_HEADER_DELIMITERS = 7


def _split_header(line: str, limit: int = _HEADER_DELIMITERS) -> list[str]:
    """Split on unescaped ``|``, stopping after ``limit`` splits.

    The limit is the whole point, and it is seven rather than six because the
    ``CEF:`` version prefix is itself followed by a delimiter: seven pipes yield
    the version, the six header fields and — if present — the extension as one
    unsplit remainder. A CEF extension may contain a ``|`` that is *not*
    escaped, so splitting the whole line produces one part per pipe and silently
    mangles any message containing one, a command line with a pipe in it for
    instance. Only those seven pipes are delimiters.
    """
    parts: list[str] = []
    buf: list[str] = []
    i = 0
    n = len(line)
    splits = 0
    while i < n:
        ch = line[i]
        if ch == "\\" and i + 1 < n:
            buf.append(ch)
            buf.append(line[i + 1])
            i += 2
            continue
        if ch == "|" and splits < limit:
            parts.append("".join(buf))
            buf = []
            splits += 1
            i += 1
            continue
        buf.append(ch)
        i += 1
    parts.append("".join(buf))
    return parts


def parse_extension(text: str) -> tuple[dict[str, str] | None, list[str]]:
    """Parse ``key=value`` pairs from an extension.

    Boundaries come from the escaping rules alone — every ``=`` inside a value
    is escaped, so an *unescaped* ``=`` can only be a pair separator. That is
    deliberate: a reader that consulted the writer's key list would pass the
    round-trip check by construction and catch nothing.
    """
    errors: list[str] = []
    if not text:
        return {}, errors

    marks: list[int] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "\\":
            i += 2
            continue
        if ch == "=":
            marks.append(i)
        i += 1

    if not marks:
        # Content with no unescaped `=` cannot be a pair. This is also what
        # catches a header carrying more than six fields: the extra ones land
        # here as the "extension" and are rejected rather than silently kept.
        return None, [f"extension has no key=value pair: {text[:60]!r}"]

    pairs: dict[str, str] = {}
    for idx, pos in enumerate(marks):
        start = pos
        while start > 0 and re.match(r"[A-Za-z0-9_]", text[start - 1]):
            start -= 1
        key = text[start:pos]
        if not key:
            errors.append(f"extension: empty key at offset {pos}")
            continue
        if not _EXT_KEY_HEAD_RE.match(key):
            errors.append(f"extension: malformed key {key!r}")
            continue
        # A key must begin a token: either the start of the extension or right
        # after the single space separating two pairs.
        if start > 0 and text[start - 1] != " ":
            errors.append(f"extension: key {key!r} is not at a pair boundary")
            continue
        if idx == 0 and start != len(text) - len(text.lstrip(" ")):
            errors.append("extension: content before the first key")
            continue
        end = n
        if idx + 1 < len(marks):
            nxt_start = marks[idx + 1]
            while nxt_start > 0 and re.match(r"[A-Za-z0-9_]", text[nxt_start - 1]):
                nxt_start -= 1
            end = nxt_start
        raw = text[pos + 1 : end]
        if idx + 1 < len(marks):
            # Exactly one space separates two pairs; the writer strips a value's
            # trailing whitespace because the grammar cannot represent it.
            if raw.endswith(" "):
                raw = raw[:-1]
            if raw.endswith(" "):
                errors.append(f"extension: {key!r} has an unescaped separator run")
                raw = raw.rstrip(" ")
        value, err = _decode(raw, "=", f"extension {key}")
        if err:
            errors.append(err)
            continue
        if key in pairs:
            errors.append(f"extension: duplicate key {key!r}")
        pairs[key] = value
    return pairs, errors


def parse_line(line: str) -> tuple[dict | None, list[str]]:
    """Parse one CEF line into a record. The grammar gate.

    Returns ``(record, errors)`` with ``record`` in the same shape
    :func:`build_line` consumes, so a round trip is a plain equality test.
    """
    errors: list[str] = []
    if line is None:
        return None, ["line is None"]
    if "\r" in line or "\n" in line:
        # The one structural invariant the whole format rests on.
        return None, ["line contains a raw CR or LF: a CEF record is one line"]
    if not line.startswith("CEF:"):
        return None, ["line does not begin with 'CEF:'"]

    parts = _split_header(line)
    if len(parts) < 7:
        return None, [
            f"header has {len(parts) - 1} field(s) after the version, expected 6"
        ]
    # `_split_header` stops after seven delimiters, so there is no "too many
    # fields" case to check here: extra pipes land in the extension, and
    # `parse_extension` rejects them because they carry no key=value pair.

    version = parts[0][len("CEF:") :]
    if version not in CEF_VERSIONS:
        errors.append(f"unsupported CEF version {version!r}")

    record = {
        "version": version,
        "vendor": "",
        "product": "",
        "device_version": "",
        "signature_id": "",
        "name": "",
        "severity": "",
        "fields": {},
    }
    for slot, key, where in (
        (1, "vendor", "deviceVendor"),
        (2, "product", "deviceProduct"),
        (3, "device_version", "deviceVersion"),
        (4, "signature_id", "deviceEventClassId"),
        (5, "name", "name"),
        (6, "severity", "agentSeverity"),
    ):
        value, err = _decode(parts[slot], "|", f"header {where}")
        if err:
            errors.append(err)
            continue
        record[key] = value

    if len(parts) == 8:
        pairs, errs = parse_extension(parts[7])
        errors.extend(errs)
        record["fields"] = pairs or {}
    return record, errors


# ---------------------------------------------------------------------------
# Gate A (writer side): emission
# ---------------------------------------------------------------------------


def make_record(
    *,
    signature_id: str,
    name: str,
    severity: str | int,
    fields: dict[str, str],
    truncated: dict[str, int] | None = None,
) -> dict:
    """Assemble a record. ``fields`` order is preserved in the output.

    Field lengths are enforced here rather than in each builder, because a
    builder that forgets is a record a collector silently rejects — and one did:
    ``msg`` was built straight from a description and shipped at 4000 characters
    against a declared maximum of 1023.
    """
    counts = truncated if truncated is not None else {}
    limited = {
        str(key): _limit(str(key), str(value), counts) for key, value in fields.items()
    }
    return {
        "version": CEF_VERSION,
        "vendor": DEVICE_VENDOR,
        "product": DEVICE_PRODUCT,
        "device_version": DEVICE_VERSION,
        "signature_id": str(signature_id),
        "name": str(name),
        "severity": str(severity),
        "fields": limited,
    }


def build_line(record: dict) -> str:
    """Render a record as one CEF line.

    The trailing ``|`` is omitted when there is no extension: the spec calls the
    extension optional, and a dangling delimiter is a field with no value.
    """
    header = "|".join(
        (
            escape_header(str(record["signature_id"])),
            escape_header(str(record["name"])),
            escape_header(str(record["severity"])),
        )
    )
    prefix = (
        f"CEF:{record['version']}"
        f"|{escape_header(str(record['vendor']))}"
        f"|{escape_header(str(record['product']))}"
        f"|{escape_header(str(record['device_version']))}"
        f"|{header}"
    )
    fields = record.get("fields") or {}
    if not fields:
        return prefix
    extension = " ".join(f"{k}={escape_extension(v)}" for k, v in fields.items())
    return f"{prefix}|{extension}"


# ---------------------------------------------------------------------------
# Value helpers
# ---------------------------------------------------------------------------


def severity_for(severity: str | None) -> str:
    """Map our severity vocabulary onto the spec's integer bands.

    Returns ``"Unknown"`` — the spec's own string — for anything unrecognised,
    including ``None``. The caller counts those, so an unmapped severity shows up
    in the report instead of quietly becoming a low-severity event.
    """
    key = (severity or "").strip().upper()
    if key in SEVERITY_MAP:
        return str(SEVERITY_MAP[key])
    return SEVERITY_UNKNOWN


def _to_ms(value) -> str | None:
    """Milliseconds since epoch — the dictionary's own second accepted format."""
    if isinstance(value, datetime):
        stamp = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        return str(int(stamp.timestamp() * 1000))
    return None


def _clean(value: str) -> str:
    """Trim, and flatten a newline in a *header-bound* string.

    Only used for values that end up in a header field; extension values keep
    their newlines and get them encoded instead.
    """
    return re.sub(r"\s+", " ", (value or "").strip())


def _basename(value: str) -> str:
    return re.split(r"[\\/]", (value or "").strip())[-1]


def _port_of(value: str) -> int | None:
    """The port of a ``host:port`` or ``[v6]:port`` value, mirroring ``host_of``.

    Deliberately structured the same way as :func:`ioc_scoring.host_of` so the
    two cannot disagree about where the host ends: a bracketed literal, else a
    single colon, else no port. A bare IPv6 address has several colons and no
    port, which is why the single-colon test is the one that decides.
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


def _address_fields(value: str) -> dict[str, str] | None:
    """``dst`` for IPv4, ``c6a1`` + label for IPv6, ``None`` for a name.

    ``src``/``dst``/``dvc`` and the two ``*TranslatedAddress`` fields are the
    only IPv4 fields in the dictionary; an IPv6 address in ``dst`` is a type
    error a consumer will reject, and there is no direction-neutral address
    field, so the v6 slots are the honest destination.
    """
    try:
        addr = ipaddress.ip_address((value or "").strip())
    except ValueError:
        return None
    if addr.version == 4:
        return {"dst": str(addr)}
    return {"c6a1": str(addr), "c6a1Label": "Observed IPv6 Address"}


def _hostname_field(host: str) -> dict[str, str] | None:
    """``dhost``, or ``None`` when the value is not a hostname at all.

    ``dhost`` is documented as "a fully qualified domain name associated with
    the destination node", and the corpus holds ``domain`` rows whose value is a
    filename or a code token — the extractor's own false positives. The live
    corpus contains ``payload.exe`` filed as a ``domain``, and
    :func:`ioc_scoring.refuses` does *not* reject it, so it reached ``dhost``:
    a SIEM would have been told to index a file as a host.

    :func:`ioc_scoring.is_plausible_domain` is the platform's existing answer to
    "is this the kind of thing the type claims to be", so it is reused here
    rather than reimplemented.
    """
    if not host or not ioc_scoring.is_plausible_domain(host):
        return None
    return {"dhost": host}


def subject_fields(ioc_type: str, value: str) -> tuple[dict[str, str] | None, str | None]:
    """The fields describing a record's subject. ``(fields, error)``.

    One rule keeps a record unambiguous: ``fileHash``/``fname``/``filePath``
    describe **the file the record is about**, and
    ``dst``/``c6a1``/``dpt``/``dhost``/``request`` describe **its network
    subject**. A record is about exactly one file, so ``fname`` cannot mean the
    sample on one record and an extracted path on the next.

    The sample is therefore not identified by ``fileHash`` — it is identified by
    ``cs5`` ("Sample SHA256"), which is on every record and which no indicator
    can overwrite. A ``file_path`` indicator sets ``filePath`` and ``fname`` to
    its own path; a hash indicator sets ``fileHash`` to its own digest.

    An error means the value cannot be represented truthfully — a ``domain``
    whose value is a filename, an ``ip`` that is not an address, an endpoint
    whose port is out of range. Those are counted rather than emitted, because a
    record that says something false is worse than a shorter export.
    """
    field = TYPE_MAP.get(ioc_type)
    if field is None:
        return None, f"no CEF mapping for IOC type {ioc_type!r}"

    if field == "address":
        fields = _address_fields(value)
        if fields is None:
            return None, f"{value!r} is not an IP address"
        return fields, None

    if field == "endpoint":
        host = ioc_scoring.host_of(value)
        if not host:
            return None, f"{value!r} has no host part"
        fields = _address_fields(host)
        if fields is None:
            # Not an address, so it must be a name — and `dhost` demands one.
            fields = _hostname_field(host)
            if fields is None:
                return None, f"{host!r} is neither an address nor a hostname"
        port = _port_of(value)
        if port is not None:
            if not 0 <= port <= 65535:
                return None, f"port {port} is out of range"
            fields["dpt"] = str(port)
        return fields, None

    if field == "request":
        # The URL itself is a valid observable whatever its host looks like, so
        # `request` is set unconditionally and only the derived host is gated.
        fields = {"request": value}
        host = _hostname_field(ioc_scoring.domain_of(value))
        if host:
            fields.update(host)
        return fields, None

    if field == "dhost":
        fields = _hostname_field(value)
        if fields is None:
            return None, f"{value!r} is not a domain name"
        return fields, None

    if field == "filePath":
        fields = {"filePath": value}
        base = _basename(value)
        if base:
            fields["fname"] = base
        return fields, None

    if field in CUSTOM_FIELDS:
        # A custom field is uninterpretable without its label, and this path
        # bypasses `_pair`, so the label is attached here. Gate D caught the
        # omission: `cs3` and `cs4` were being emitted bare.
        return {field: value, f"{field}Label": CUSTOM_FIELDS[field]}, None

    return {field: value}, None


def _limit(field: str, value: str, truncated: dict[str, int]) -> str:
    """Trim a value to the length the dictionary declares for its field.

    The declared length describes the field's *content*, so it is applied before
    escaping — a value that escapes to something longer is still the right
    content. Truncation is counted rather than silent: a shortened message that
    nobody notices is worse than a message that says it was shortened.
    """
    declared = _declared_length(field)
    if declared and len(value) > declared:
        truncated[field] = truncated.get(field, 0) + 1
        if declared <= 3:
            return value[:declared]
        return value[: declared - 3] + "..."
    return value


def _pair(fields: dict[str, str], key: str, value: str | None) -> None:
    """Set a custom field together with its label."""
    if value is None or value == "":
        return
    fields[key] = value
    fields[f"{key}Label"] = CUSTOM_FIELDS[key]


# ---------------------------------------------------------------------------
# Record builders
# ---------------------------------------------------------------------------


def _base_fields(category: str, *, analysis_id, timestamp, sample_hashes) -> dict[str, str]:
    """Fields every record carries: when, what kind, from which analysis."""
    fields: dict[str, str] = {}
    stamp = _to_ms(timestamp)
    if stamp:
        fields["rt"] = stamp
    fields["cat"] = category
    if analysis_id:
        # "A name that uniquely identifies the device generating this event" —
        # here the analysis run is what generates the record.
        fields["deviceExternalId"] = str(analysis_id)
    if sample_hashes:
        digest = (sample_hashes.get("sha256") or "").strip().lower()
        if digest:
            # The sample is identified on *every* record, whatever the record's
            # subject file turns out to be. Without this, a `file_path` or
            # `hash_sha256` indicator would take over `fileHash`/`fname` and the
            # record could no longer say which sample it came from — and putting
            # the sample's hash beside a different file's name would be a false
            # association, which is worse than a missing field.
            _pair(fields, "cs5", digest)
            fields["fileHash"] = digest
        name = (sample_hashes.get("filename") or "").strip()
        if name:
            fields["fname"] = _basename(name)
    return fields


def _detection_record(det, *, analysis_id, timestamp, sample_hashes, truncated) -> dict:
    fields = _base_fields(
        CATEGORY_DETECTION,
        analysis_id=analysis_id,
        timestamp=getattr(det, "created_at", None) or timestamp,
        sample_hashes=sample_hashes,
    )
    technique = str(getattr(det, "technique_id", "") or "").strip()
    if technique:
        fields["externalId"] = technique
    count = getattr(det, "count", None)
    if count:
        fields["cnt"] = str(int(count))
    _pair(fields, "cs1", str(getattr(det, "tactic", "") or "").strip() or None)
    confidence = getattr(det, "confidence", None)
    if confidence is not None:
        _pair(fields, "cfp1", f"{float(confidence):.2f}")
    message = _clean(str(getattr(det, "description", "") or ""))
    evidence = getattr(det, "evidence", None) or []
    if evidence:
        joined = " | ".join(str(e) for e in evidence)
        message = f"{message} | {joined}" if message else joined
    if message:
        fields["msg"] = message
    return make_record(
        signature_id=str(getattr(det, "detection_id", "") or "DETECTION"),
        name=str(getattr(det, "name", "") or "Detection"),
        severity=severity_for(getattr(det, "severity", None)),
        fields=fields,
        truncated=truncated,
    )


def _indicator_record(ioc, *, analysis_id, timestamp, sample_hashes, truncated) -> tuple[dict | None, str | None]:
    ioc_type = str(getattr(ioc, "type", "") or "")
    value = str(getattr(ioc, "value", "") or "")
    subject, err = subject_fields(ioc_type, value)
    if subject is None:
        return None, err

    fields = _base_fields(
        CATEGORY_INDICATOR,
        analysis_id=analysis_id,
        timestamp=getattr(ioc, "first_seen", None) or timestamp,
        sample_hashes=sample_hashes,
    )
    for key, raw in subject.items():
        fields[key] = raw
    _pair(fields, "cs2", ioc_type)
    score = getattr(ioc, "score", None)
    if score is not None:
        _pair(fields, "cfp2", f"{float(score):.2f}")
    source = str(getattr(ioc, "source", "") or "").strip()
    if source:
        fields["msg"] = f"source: {source}"
    label = ioc_type.replace("_", " ").title()
    return (
        make_record(
            signature_id=f"IOC-{ioc_type.upper()}",
            name=f"Observed {label} indicator",
            # An indicator has a score, not a severity. `Unknown` is the spec's
            # own word for "the source does not say" and is the truthful value.
            severity=SEVERITY_UNKNOWN,
            fields=fields,
            truncated=truncated,
        ),
        None,
    )


def _yara_record(match, *, analysis_id, timestamp, sample_hashes, truncated) -> dict:
    fields = _base_fields(
        CATEGORY_YARA,
        analysis_id=analysis_id,
        timestamp=getattr(match, "created_at", None) or timestamp,
        sample_hashes=sample_hashes,
    )
    message = _clean(str(getattr(match, "description", "") or ""))
    family = str(getattr(match, "family", "") or "").strip()
    if family:
        message = f"{message} | family: {family}" if message else f"family: {family}"
    strings = getattr(match, "matched_strings", None) or []
    if strings:
        joined = ", ".join(str(s) for s in strings[:10])
        message = f"{message} | matched: {joined}" if message else f"matched: {joined}"
    if message:
        fields["msg"] = message
    rule = str(getattr(match, "rule_name", "") or "YARA")
    return make_record(
        signature_id=f"YARA-{rule}",
        name=f"YARA rule matched: {rule}",
        severity=severity_for(getattr(match, "severity", None)),
        fields=fields,
        truncated=truncated,
    )


def _technique_record(obs, *, analysis_id, timestamp, sample_hashes, name, truncated) -> dict:
    fields = _base_fields(
        CATEGORY_TECHNIQUE,
        analysis_id=analysis_id,
        timestamp=getattr(obs, "timestamp", None) or timestamp,
        sample_hashes=sample_hashes,
    )
    technique = str(getattr(obs, "technique_id", "") or "").strip()
    if technique:
        fields["externalId"] = technique
    _pair(fields, "cs1", str(getattr(obs, "tactic", "") or "").strip() or None)
    confidence = getattr(obs, "confidence", None)
    if confidence is not None:
        _pair(fields, "cfp1", f"{float(confidence):.2f}")
    evidence = getattr(obs, "evidence", None) or []
    message = " | ".join(str(e) for e in evidence)
    source = str(getattr(obs, "source", "") or "").strip()
    if source:
        message = f"{message} | source: {source}" if message else f"source: {source}"
    if message:
        fields["msg"] = message
    return make_record(
        signature_id=technique or "ATTACK",
        name=f"{technique} - {name}" if technique else name,
        # An observation carries a confidence, not a severity; the confidence
        # goes in cfp1 and the severity stays Unknown rather than becoming a
        # number this platform never computed.
        severity=SEVERITY_UNKNOWN,
        fields=fields,
        truncated=truncated,
    )


# ---------------------------------------------------------------------------
# Assembly
# ---------------------------------------------------------------------------


def _timestamp_key(record: dict) -> tuple:
    stamp = record["fields"].get("rt") or ""
    return (int(stamp) if stamp.isdigit() else 0, record["fields"].get("cat", ""), record["signature_id"])


def build_lines(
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
) -> tuple[list[str], dict]:
    """Build CEF lines from stored findings. ``(lines, report)``.

    Noise is filtered by :func:`ioc_scoring.refuses`, the same predicate the STIX
    and MISP exporters call, so the three cannot disagree about what noise is.
    """
    detections = list(detections or [])
    yara_matches = list(yara_matches or [])
    observations = list(observations or [])
    wanted = set(kinds) if kinds else set(CATEGORIES)

    if filtered_values is not None:
        filtered = {(str(t), str(v).lower()) for t, v in filtered_values}
    else:
        filtered = {
            (str(i.type), str(i.value).lower())
            for i in iocs
            if getattr(i, "filtered", False)
        }

    records: list[dict] = []
    report = {
        "scope": scope,
        "by_category": {c: 0 for c in CATEGORIES},
        "excluded_filtered": 0,
        "excluded_noise": 0,
        "skipped_types": {},
        "invalid_values": {},
        "invalid_examples": [],
        "merged": 0,
        "unscored": 0,
        "severity_unknown": 0,
        "folded_observations": 0,
        "unmapped_techniques": [],
        "revoked_deprecated": [],
        "truncated": {},
        "skipped_kinds": [],
    }
    truncated: dict[str, int] = report["truncated"]

    # --- detections --------------------------------------------------------
    covered: set[tuple] = set()
    if CATEGORY_DETECTION in wanted:
        for det in detections:
            record = _detection_record(
                det,
                analysis_id=getattr(det, "analysis_id", None),
                timestamp=timestamp,
                sample_hashes=sample_hashes,
                truncated=truncated,
            )
            records.append(record)
            analysis_id = getattr(det, "analysis_id", None)
            technique = str(getattr(det, "technique_id", "") or "").strip()
            if analysis_id and technique:
                covered.add((analysis_id, technique))
    else:
        report["skipped_kinds"].append(CATEGORY_DETECTION)

    # --- indicators --------------------------------------------------------
    if CATEGORY_INDICATOR in wanted:
        seen: set[tuple[str, str]] = set()
        for ioc in iocs:
            ioc_type = str(getattr(ioc, "type", "") or "")
            value = str(getattr(ioc, "value", "") or "")
            key = (ioc_type, value.lower())
            if key in filtered:
                report["excluded_filtered"] += 1
                continue
            if ioc_scoring.refuses(ioc_type, value):
                report["excluded_noise"] += 1
                continue
            if ioc_type not in TYPE_MAP:
                report["skipped_types"][ioc_type] = report["skipped_types"].get(ioc_type, 0) + 1
                continue
            if key in seen:
                # The same indicator across five runs is one observable, which is
                # also how MISP's exporter merges attributes.
                report["merged"] += 1
                continue
            if getattr(ioc, "score", None) is None:
                report["unscored"] += 1
            record, err = _indicator_record(
                ioc,
                analysis_id=getattr(ioc, "analysis_id", None),
                timestamp=timestamp,
                sample_hashes=sample_hashes,
                truncated=truncated,
            )
            if record is None:
                # A type with no mapping was already skipped above, so a `None`
                # here is a value that cannot be represented truthfully — a
                # `domain` holding a filename, an `ip` that is not an address.
                # Counted separately from `skipped_types` because the two call
                # for different fixes: one needs a mapping, the other needs the
                # extractor to stop producing it.
                report["invalid_values"][ioc_type] = (
                    report["invalid_values"].get(ioc_type, 0) + 1
                )
                if len(report["invalid_examples"]) < 5:
                    report["invalid_examples"].append(f"{ioc_type}={value[:60]} :: {err}")
                continue
            seen.add(key)
            records.append(record)
    else:
        report["skipped_kinds"].append(CATEGORY_INDICATOR)

    # --- YARA --------------------------------------------------------------
    if CATEGORY_YARA in wanted:
        for match in yara_matches:
            records.append(
                _yara_record(
                    match,
                    analysis_id=getattr(match, "analysis_id", None),
                    timestamp=timestamp,
                    sample_hashes=sample_hashes,
                    truncated=truncated,
                )
            )
    else:
        report["skipped_kinds"].append(CATEGORY_YARA)

    # --- ATT&CK observations ----------------------------------------------
    if CATEGORY_TECHNIQUE in wanted:
        for obs in observations:
            technique = str(getattr(obs, "technique_id", "") or "").strip()
            if not technique:
                continue
            analysis_id = getattr(obs, "analysis_id", None)
            if (analysis_id, technique) in covered:
                # A detection record for the same analysis already carries this
                # technique in `externalId`. Emitting it again would put two
                # events on the timeline for one finding.
                report["folded_observations"] += 1
                continue
            known = attack_index.technique(technique)
            if known is None:
                report["unmapped_techniques"].append(technique)
            elif not attack_index.is_usable(technique):
                report["revoked_deprecated"].append(technique)
            # The name comes from the release, never from the stored row: the
            # ATT&CK 19 rename means a stored string can be stale.
            name = attack_index.technique_name(technique) or str(
                getattr(obs, "technique_name", "") or ""
            )
            records.append(
                _technique_record(
                    obs,
                    analysis_id=analysis_id,
                    timestamp=timestamp,
                    sample_hashes=sample_hashes,
                    name=_clean(name),
                    truncated=truncated,
                )
            )
    else:
        report["skipped_kinds"].append(CATEGORY_TECHNIQUE)

    # Deterministic order: a re-export of unchanged data is a byte-identical
    # file, so a diff between two exports means something changed.
    records.sort(key=_timestamp_key)

    for record in records:
        report["by_category"][record["fields"].get("cat", "")] += 1
        if record["severity"] == SEVERITY_UNKNOWN:
            report["severity_unknown"] += 1

    report["records"] = len(records)
    report["unmapped_techniques"] = sorted(set(report["unmapped_techniques"]))
    report["revoked_deprecated"] = sorted(set(report["revoked_deprecated"]))
    return [build_line(r) for r in records], report


# ---------------------------------------------------------------------------
# Gates B, C and D
# ---------------------------------------------------------------------------


def _grammar_errors(lines: list[str]) -> tuple[list[str], list[dict]]:
    errors: list[str] = []
    parsed: list[dict] = []
    for idx, line in enumerate(lines):
        record, errs = parse_line(line)
        if errs:
            errors.extend(f"line {idx + 1}: {e}" for e in errs)
        if record is not None:
            parsed.append(record)
    return errors, parsed


def _roundtrip_errors(lines: list[str], parsed: list[dict]) -> list[str]:
    """Re-emit every parsed record and compare it to the input.

    Gate B, and the only layer that catches an escaping bug: a reader and writer
    that agree on a *wrong* rule both pass gates A and C, and the record still
    breaks in someone else's collector.
    """
    errors: list[str] = []
    for idx, line in enumerate(lines):
        if idx >= len(parsed):
            break
        rebuilt = build_line(parsed[idx])
        if rebuilt != line:
            errors.append(f"line {idx + 1}: does not round-trip")
    return errors


def _field_errors(parsed: list[dict]) -> list[str]:
    """Gate C: names, declared lengths, and the types the dictionary fixes."""
    errors: list[str] = []
    d = _dictionary()
    for idx, record in enumerate(parsed):
        where = f"line {idx + 1}"
        for key, value in record["fields"].items():
            if d is not None and key not in d and key not in CUSTOM_FIELDS:
                errors.append(f"{where}: {key!r} is not a dictionary field")
                continue
            declared = _declared_length(key)
            if declared and len(value) > declared:
                errors.append(f"{where}: {key!r} is {len(value)} chars, max {declared}")
            types = _declared_type(key)
            if "IPv4 Address" in types:
                try:
                    if ipaddress.ip_address(value).version != 4:
                        errors.append(f"{where}: {key!r} must hold IPv4")
                except ValueError:
                    errors.append(f"{where}: {key!r} is not an address")
            if "IPv6 Address" in types:
                try:
                    if ipaddress.ip_address(value).version != 6:
                        errors.append(f"{where}: {key!r} must hold IPv6")
                except ValueError:
                    errors.append(f"{where}: {key!r} is not an address")
            if key in ("dpt", "spt") and value.isdigit() and not 0 <= int(value) <= 65535:
                errors.append(f"{where}: {key!r} is out of range")
            if _LABELLED_RE.match(key) and f"{key}Label" not in record["fields"]:
                errors.append(f"{where}: {key!r} has no {key}Label")
            if key.endswith("Label") and key[: -len("Label")] not in record["fields"]:
                errors.append(f"{where}: {key!r} labels a field that is absent")
    return errors


def _semantic_errors(parsed: list[dict]) -> list[str]:
    """Gate D: the checks the grammar and the dictionary both leave open."""
    errors: list[str] = []
    for idx, record in enumerate(parsed):
        where = f"line {idx + 1}"
        if record["version"] not in CEF_VERSIONS:
            errors.append(f"{where}: version {record['version']!r}")
        for key in ("vendor", "product", "device_version", "signature_id", "name"):
            if not record[key]:
                errors.append(f"{where}: {key} is empty")
        severity = record["severity"]
        if severity.isdigit():
            if not 0 <= int(severity) <= 10:
                errors.append(f"{where}: severity {severity} outside 0-10")
        elif severity not in SEVERITY_STRINGS:
            errors.append(f"{where}: severity {severity!r} is not a valid CEF severity")
        category = record["fields"].get("cat")
        if category is not None and category not in CATEGORIES:
            errors.append(f"{where}: cat {category!r} is not one of ours")
        stamp = record["fields"].get("rt")
        if stamp is not None and (not stamp.isdigit() or int(stamp) < _MS_MIN):
            errors.append(f"{where}: rt {stamp!r} is not milliseconds since epoch")
        technique = record["fields"].get("externalId")
        if technique and not attack_index.is_known(technique):
            errors.append(f"{where}: externalId {technique!r} is not an ATT&CK technique")
    return errors


def validate_lines(lines: list[str]) -> dict:
    """Validate emitted CEF lines. ``report['ok']`` is the gate.

    The four layers are reported **separately** and never collapsed into one
    boolean. A line that parses but does not round-trip is a different defect
    from a line whose field name is not in the dictionary, and a caller that can
    only see ``ok: false`` cannot tell which exporter decision to revisit.
    """
    lines = list(lines or [])
    grammar_errors, parsed = _grammar_errors(lines)
    roundtrip_errors = _roundtrip_errors(lines, parsed)
    field_errors = _field_errors(parsed)
    semantic_errors = _semantic_errors(parsed)
    dictionary = _dictionary() is not None

    report = {
        "lines": len(lines),
        "records": len(parsed),
        "grammar": "clean" if not grammar_errors else "failed",
        "roundtrip": "clean" if not roundtrip_errors else "failed",
        "fields": "clean" if not field_errors else "failed",
        "semantics": "clean" if not semantic_errors else "failed",
        "dictionary": "available" if dictionary else "unavailable",
        "grammar_errors": grammar_errors,
        "roundtrip_errors": roundtrip_errors,
        "field_errors": field_errors,
        "semantic_errors": semantic_errors,
    }
    report["errors"] = grammar_errors + roundtrip_errors + field_errors + semantic_errors
    report["ok"] = not report["errors"]
    return report
