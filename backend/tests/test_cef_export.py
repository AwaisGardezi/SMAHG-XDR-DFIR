"""Tests for the CEF / syslog export.

The interesting assertions are not "does it produce lines" but "does each line
survive a parser, and does it say something true". CEF looked like the worst case
of the four export formats — no parser library and no schema — and probing it
(``_cef_gate_probe.py``, ``_cef_roundtrip_probe.py``) established three things
that several tests below pin deliberately:

* ``cefevent`` is a **writer with no reader**, so it cannot gate our output; it
  is used as a field dictionary only.
* It escapes only ``\\`` and ``|`` in a header field, so a newline in the event
  name is emitted **raw** and splits the record across two lines.
* The dictionary is keyed by **short** name, which cost an earlier probe two
  false negatives when it looked up long names.

The escaping rules themselves come from the published grammar, not from either
reference implementation, because the two disagree and neither is right. The
round-trip test is the one that matters: a reader and a writer that agree on a
wrong rule pass every other check and still break in someone else's collector.
"""
from __future__ import annotations

import uuid

import pytest
from fastapi.testclient import TestClient

from app.database import Base, SessionLocal, engine
from app.main import app
from app.models import Analysis, AttackObservation, Detection, IOC, Sample, YARAMatch
from app.services import attack_index, cef_export as cef

cefevent_available = cef._dictionary() is not None
requires_cefevent = pytest.mark.skipif(
    not cefevent_available, reason="cefevent is not installed"
)

POWERSHELL = "T1059.001"  # real, tactic Execution
RUN_KEY = "T1547.001"     # real, tactic Persistence
REVOKED = "T1002"         # Data Compressed — revoked in ATT&CK 19
INVENTED = "T9999"

BS = chr(92)
LF = chr(10)
CR = chr(13)


class Row:
    """Stand-in for a SQLAlchemy IOC row."""

    def __init__(self, type, value, *, source="static", score=0.8, filtered=False,
                 analysis_id=1):
        self.type = type
        self.value = value
        self.source = source
        self.score = score
        self.filtered = filtered
        self.analysis_id = analysis_id


class Obs:
    """Stand-in for a SQLAlchemy AttackObservation row."""

    def __init__(self, technique_id, *, name="", tactic="", source="behavior",
                 confidence=0.7, evidence=None, analysis_id=1, timestamp=None):
        self.technique_id = technique_id
        self.technique_name = name
        self.tactic = tactic
        self.source = source
        self.confidence = confidence
        self.evidence = evidence or []
        self.analysis_id = analysis_id
        self.timestamp = timestamp


class Det:
    """Stand-in for a SQLAlchemy Detection row."""

    def __init__(self, detection_id, name, *, severity="HIGH", confidence=0.85,
                 technique_id="", tactic="", count=1, evidence=None,
                 description="", analysis_id=1, created_at=None):
        self.detection_id = detection_id
        self.name = name
        self.severity = severity
        self.confidence = confidence
        self.technique_id = technique_id
        self.tactic = tactic
        self.count = count
        self.evidence = evidence or []
        self.description = description
        self.analysis_id = analysis_id
        self.created_at = created_at


class Match:
    """Stand-in for a SQLAlchemy YARAMatch row."""

    def __init__(self, rule_name, *, family="", severity="HIGH", description="",
                 matched_strings=None, analysis_id=1, created_at=None):
        self.rule_name = rule_name
        self.family = family
        self.severity = severity
        self.description = description
        self.matched_strings = matched_strings or []
        self.analysis_id = analysis_id
        self.created_at = created_at


def build(**kwargs):
    kwargs.setdefault("scope", "test scope")
    kwargs.setdefault("iocs", [])
    return cef.build_lines(**kwargs)


def one(**kwargs):
    """Build a single record and return ``(line, report)``."""
    lines, report = build(**kwargs)
    assert len(lines) == 1, report
    return lines[0], report


def fields_of(line: str) -> dict:
    record, errors = cef.parse_line(line)
    assert not errors, errors
    return record["fields"]


# ---------------------------------------------------------------------------
# The reference implementation, and what it cannot do
# ---------------------------------------------------------------------------

@requires_cefevent
def test_cefevent_is_a_writer_with_no_reader():
    """It cannot gate our output, which is why the grammar gate is implemented here."""
    from cefevent import CEFEvent

    public = {n for n in dir(CEFEvent) if not n.startswith("_")}
    for name in ("parse", "from_cef", "parse_cef", "load_cef", "read"):
        assert name not in public, f"cefevent grew a reader ({name}); revisit the gate"
    assert "build_cef" in public
    assert "load" in public, "load() assigns from two parallel lists; it reads nothing"


@requires_cefevent
def test_cefevent_emits_a_raw_newline_in_a_header_field():
    """A real defect: the record is split across two lines and a collector mis-reads it.

    Pinned because it is the reason this module flattens a newline in a header
    field instead of encoding it, and because a future cefevent that fixes it
    should fail this test rather than silently change what we assume.
    """
    from cefevent import CEFEvent

    event = CEFEvent()
    event.set_prefix("name", "two" + LF + "lines")
    event.set_field("act", "deny")
    line = event.build_cef()
    assert LF in line, "cefevent now escapes newlines; our header rule can be revisited"
    assert len(line.splitlines()) > 1, "the record no longer survives as one line"


@requires_cefevent
def test_cefevent_leaves_a_space_in_an_extension_value_unescaped():
    """Correct, and the reason this module does not escape spaces either.

    The CEF Implementation Standard says a space in a value is valid and is
    logged "in exactly that manner". The instinct to escape it because pairs are
    space-separated is wrong.
    """
    from cefevent import CEFEvent

    event = CEFEvent()
    event.set_field("msg", "hello world")
    event.set_field("act", "deny")
    assert "msg=hello world" in event.build_cef()


@requires_cefevent
def test_the_dictionary_is_keyed_by_short_name_so_a_long_name_lookup_misses():
    """The false negative an earlier probe hit: two "absent" fields were present."""
    from cefevent.extensions import extension_dictionary as D

    assert "deviceEventCategory" not in D
    assert D["cat"]["full_name"] == "deviceEventCategory"
    assert "deviceCustomNumber1" not in D
    assert D["cn1"]["full_name"] == "deviceCustomNumber1"


@requires_cefevent
def test_the_dictionary_ships_a_label_with_no_value_field_to_label():
    """Derived, not hand-listed: `deviceCustomDate3Label` has no `deviceCustomDate3`."""
    from cefevent.extensions import extension_dictionary as D

    assert "deviceCustomDate3Label" in D
    assert "deviceCustomDate3" not in D
    assert "deviceCustomDate3Label" in cef.field_audit()["orphan_labels"]


@requires_cefevent
def test_the_dictionary_fixes_ipv4_fields_and_leaves_no_direction_neutral_slot():
    """Why an IPv6 address cannot go in `dst` and has to go in `c6a1`."""
    from cefevent.extensions import extension_dictionary as D

    assert D["dst"]["data_type"] == ["IPv4 Address"]
    assert D["src"]["data_type"] == ["IPv4 Address"]
    assert D["dvc"]["data_type"] == ["IPv4 Address"]
    assert D["c6a1"]["data_type"] == ["IPv6 Address"]
    assert cef._address_fields("203.0.113.9") == {"dst": "203.0.113.9"}
    assert cef._address_fields("2001:db8::1") == {
        "c6a1": "2001:db8::1",
        "c6a1Label": "Observed IPv6 Address",
    }


@requires_cefevent
def test_the_dictionary_refuses_rather_than_truncates_an_over_long_value():
    """cefevent returns False; this module truncates *and counts*, which is different."""
    from cefevent import CEFEvent

    event = CEFEvent()
    assert event.set_field("fileHash", "A" * 300) is False
    truncated: dict[str, int] = {}
    assert cef._limit("fileHash", "A" * 300, truncated) == "A" * 252 + "..."
    assert truncated == {"fileHash": 1}


# ---------------------------------------------------------------------------
# The field audit
# ---------------------------------------------------------------------------

@requires_cefevent
def test_every_field_this_exporter_emits_is_in_the_dictionary():
    audit = cef.field_audit()
    assert audit["available"] is True
    assert audit["unlisted"] == [], f"not in the dictionary: {audit['unlisted']}"


@requires_cefevent
def test_the_audit_reports_the_spec_fields_the_dictionary_does_not_have():
    absent = cef.field_audit()["absent_from_dictionary"]
    assert set(absent) == set(cef.SPEC_FIELDS_ABSENT)
    assert "sproc" in absent and "deviceCustomDate3" in absent


@requires_cefevent
def test_the_audit_declares_that_the_dictionary_has_no_reader():
    audit = cef.field_audit()
    assert audit["is_reader"] is False
    assert "short names" in audit["keys_are"]


def test_the_audit_still_reports_when_the_dictionary_is_missing(monkeypatch):
    monkeypatch.setattr(cef, "_DICT", None)
    monkeypatch.setattr(cef, "_DICT_LOADED", True)
    audit = cef.field_audit()
    assert audit["available"] is False
    assert "unchecked" in audit["note"]
    assert audit["custom_fields"] == cef.CUSTOM_FIELDS


@requires_cefevent
def test_emitted_fields_constant_does_not_drift_from_what_a_build_produces():
    """A declared list like this drifts the moment someone adds a field."""
    lines, _ = build(
        detections=[Det("D", "n", technique_id=RUN_KEY, tactic="Persistence",
                        evidence=["registry_write: x"])],
        observations=[Obs(POWERSHELL, evidence=["spawned"])],
        iocs=[Row("domain", "c2.evil-c2-domain.test")],
        yara_matches=[Match("SMAHG_Rule")],
        sample_hashes={"sha256": "a" * 64, "filename": "dropper.exe"},
    )
    assert len(lines) == 4, "one of each category"
    produced = set()
    for line in lines:
        produced |= set(fields_of(line))
    assert produced, "the build produced no fields at all"
    for key in produced:
        if key.endswith("Label"):
            base = key[: -len("Label")]
            assert base in produced, f"{key} labels a field that is absent"
            continue
        assert key in cef.EMITTED_FIELDS or key in cef.CUSTOM_FIELDS, key
        if key in cef.CUSTOM_FIELDS:
            assert f"{key}Label" in produced, f"{key} is emitted without its label"
    # The three custom fields reachable from the subject path, not via `_pair`.
    for key in ("cs2", "cs3", "cs4", "cs5"):
        if key in produced:
            assert f"{key}Label" in produced


@requires_cefevent
def test_the_type_map_points_at_real_fields():
    for our_type, field in cef.TYPE_MAP.items():
        if field in ("address", "endpoint", "request"):
            continue
        assert field in cef._dictionary(), f"{our_type} -> {field} is not a CEF field"


# ---------------------------------------------------------------------------
# Escaping — the writer
# ---------------------------------------------------------------------------

def test_a_pipe_in_a_header_field_is_escaped_and_a_pipe_in_a_value_is_not():
    assert cef.escape_header("a|b") == "a" + BS + "|b"
    assert cef.escape_extension("a|b") == "a|b"


def test_an_equals_sign_is_escaped_in_a_value_and_not_in_a_header():
    assert cef.escape_extension("a=b") == "a" + BS + "=b"
    assert cef.escape_header("a=b") == "a=b"


def test_a_backslash_is_escaped_before_the_delimiter_not_after():
    """Wrong order double-escapes the backslash it just inserted."""
    assert cef.escape_header(BS + "|") == BS * 2 + BS + "|"
    assert cef.escape_extension(BS + "=") == BS * 2 + BS + "="


def test_a_space_is_never_escaped():
    """The spec says a space in a value is valid and is logged as-is."""
    assert cef.escape_header("two words") == "two words"
    assert cef.escape_extension("two words") == "two words"


def test_a_newline_in_a_header_field_is_flattened_to_a_space():
    """The spec allows multi-line only in extension values, so it has no encoding."""
    assert cef.escape_header("a" + LF + "b") == "a b"
    assert cef.escape_header("a" + CR + LF + "b") == "a b"
    assert cef.escape_header("a" + CR + "b") == "a b"


def test_a_newline_in_an_extension_value_is_encoded_as_the_spec_says():
    assert cef.escape_extension("a" + LF + "b") == "a" + BS + "nb"
    assert cef.escape_extension("a" + CR + "b") == "a" + BS + "rb"


def test_a_literal_backslash_n_stays_distinguishable_from_a_newline():
    """Escaping the backslash first is what makes the two decodable apart."""
    assert cef.escape_extension(BS + "n") == BS * 2 + "n"
    assert cef.escape_extension(LF) == BS + "n"
    assert cef.escape_extension(BS + "n") != cef.escape_extension(LF)


# ---------------------------------------------------------------------------
# The grammar gate — the reader
# ---------------------------------------------------------------------------

def test_the_reader_stops_at_seven_delimiters_so_a_pipe_in_a_message_survives():
    """`line.split("|")` tears a record apart; the header has exactly seven pipes."""
    line = cef.build_line(
        cef.make_record(signature_id="S", name="n", severity="5",
                        fields={"msg": "left | right"})
    )
    assert len(line.split("|")) > 8, "the naive split must actually be wrong here"
    parts = cef._split_header(line)
    assert len(parts) == 8
    assert parts[7] == "msg=left | right"


def test_the_reader_decodes_an_escaped_delimiter():
    record, errors = cef.parse_line(
        "CEF:0|V|P|1.0|sig|a " + BS + "| b|5|msg=x " + BS + "= y"
    )
    assert errors == []
    assert record["name"] == "a | b"
    assert record["fields"]["msg"] == "x = y"


def test_the_reader_rejects_an_undefined_escape():
    """Only the delimiters, the backslash and \\n/\\r are defined."""
    record, errors = cef.parse_line("CEF:0|V|P|1.0|sig|n|5|msg=a " + BS + "q b")
    assert any("undefined escape" in e for e in errors)


def test_the_reader_rejects_a_trailing_backslash():
    record, errors = cef.parse_line("CEF:0|V|P|1.0|sig|n|5|msg=x" + BS)
    assert any("trailing backslash" in e for e in errors)


def test_the_reader_rejects_a_record_split_across_two_lines():
    record, errors = cef.parse_line("CEF:0|V|P|1.0|sig|a" + LF + "b|5|msg=x")
    assert record is None
    assert any("one line" in e for e in errors)


def test_the_reader_requires_the_cef_prefix():
    record, errors = cef.parse_line("CEF0|V|P|1.0|sig|n|5|msg=x")
    assert record is None
    assert any("CEF:" in e for e in errors)


def test_the_reader_rejects_a_truncated_header():
    record, errors = cef.parse_line("CEF:0|V|P|1.0|sig|n")
    assert record is None
    assert any("expected 6" in e for e in errors)


def test_the_reader_rejects_a_header_with_too_many_fields():
    """The extra fields land in the extension and carry no key=value pair."""
    record, errors = cef.parse_line("CEF:0|V|P|1.0|sig|n|5|extra|another")
    assert any("no key=value pair" in e for e in errors)


def test_the_reader_rejects_an_unsupported_cef_version():
    record, errors = cef.parse_line("CEF:9|V|P|1.0|sig|n|5|msg=x")
    assert any("unsupported CEF version" in e for e in errors)


def test_the_reader_rejects_a_duplicate_extension_key():
    record, errors = cef.parse_line("CEF:0|V|P|1.0|sig|n|5|msg=a msg=b")
    assert any("duplicate key" in e for e in errors)


def test_an_extension_less_record_parses_and_has_no_trailing_delimiter():
    line = cef.build_line(cef.make_record(signature_id="S", name="n", severity="5", fields={}))
    # Derive the device version from the source of truth. A literal here has to
    # be edited on every product-version bump, and the failure reads as a CEF
    # regression rather than a stale expectation.
    assert line == f"CEF:0|SMAHG|SMAHG XDR-DFIR|{cef.DEVICE_VERSION}|S|n|5"
    assert not line.endswith("|")


def test_a_key_is_only_a_boundary_at_the_start_or_after_one_space():
    """A value may contain a space; only `key=` after a separator starts a pair."""
    record, errors = cef.parse_line("CEF:0|V|P|1.0|sig|n|5|msg=two  words act=deny")
    assert errors == []
    assert record["fields"]["msg"] == "two  words"
    assert record["fields"]["act"] == "deny"


# ---------------------------------------------------------------------------
# Gate B — the round trip, over adversarial values
# ---------------------------------------------------------------------------

ROUND_TRIP_CASES = {
    "pipe in extension": {"msg": "a | b = c d"},
    "windows path": {"msg": BS + "Users" + BS + "x" + BS + "y.exe"},
    "lf in extension": {"msg": "line1" + LF + "line2"},
    "crlf in extension": {"msg": "a" + CR + LF + "b"},
    "cr in extension": {"msg": "a" + CR + "b"},
    "literal backslash-n": {"msg": BS + "n"},
    "equals and pipe": {"cs4": "interpreter /c echo a=b | filter c"},
    "double spaces": {"msg": "a  b   c"},
    "only delimiters": {"msg": "|=|=|"},
    "empty value": {"msg": ""},
    "tab": {"msg": "a\tb"},
    "non-ascii": {"msg": "caf\u00e9 \u2192 done"},
    "no fields": {},
    "registry path": {"cs3": BS + "Registry" + BS + "Machine" + BS + "Run" + BS + "x"},
    "long value": {"msg": "x" * 500},
}


@pytest.mark.parametrize("label", sorted(ROUND_TRIP_CASES))
def test_every_adversarial_value_round_trips_byte_for_byte(label):
    """Gate B: the only layer that catches an escaping bug."""
    fields = ROUND_TRIP_CASES[label]
    line = cef.build_line(
        cef.make_record(signature_id="SIG", name="a | b = c", severity="8", fields=fields)
    )
    parsed, errors = cef.parse_line(line)
    assert errors == []
    assert cef.build_line(parsed) == line


@pytest.mark.parametrize("hostile", ["a|b", "a" + BS + "b", "a=b", "a" + LF + "b",
                                     "a" + CR + "b", "a|" + BS + "=b" + LF + "c"])
def test_a_hostile_header_field_never_splits_the_record(hostile):
    line = cef.build_line(
        cef.make_record(signature_id="S", name=hostile, severity="5", fields={"msg": "x"})
    )
    assert len(line.splitlines()) == 1
    parsed, errors = cef.parse_line(line)
    assert errors == []
    assert cef.build_line(parsed) == line


def test_the_round_trip_check_can_fail():
    """A validator that cannot fail proves nothing."""
    report = cef.validate_lines(["CEF:0|SMAHG|SMAHG XDR-DFIR|0.2.0|S|n|5|msg=a " + BS + "q"])
    assert report["ok"] is False
    assert report["roundtrip"] == "failed" or report["grammar"] == "failed"


# ---------------------------------------------------------------------------
# Gate D — semantics
# ---------------------------------------------------------------------------

def test_severity_maps_onto_the_spec_integer_bands():
    assert cef.severity_for("CRITICAL") == "10"
    assert cef.severity_for("HIGH") == "8"
    assert cef.severity_for("MEDIUM") == "5"
    assert cef.severity_for("LOW") == "3"
    assert cef.severity_for("INFO") == "1"


def test_severity_is_case_insensitive_and_accepts_the_title_case_vocabulary():
    assert cef.severity_for("high") == "8"
    assert cef.severity_for(" High ") == "8"
    assert cef.severity_for("Informational") == "1"


def test_an_unrecognised_severity_becomes_the_spec_word_unknown_not_a_zero():
    """`0` means *Low* in the integer bands, so it would be a claim, not an absence."""
    assert cef.severity_for("weird") == cef.SEVERITY_UNKNOWN
    assert cef.severity_for(None) == cef.SEVERITY_UNKNOWN
    assert cef.severity_for("") == cef.SEVERITY_UNKNOWN


def test_zero_is_never_emitted_as_a_severity_by_this_exporter():
    assert 0 not in cef.SEVERITY_MAP.values()


def test_a_label_without_its_value_field_is_caught():
    report = cef.validate_lines(["CEF:0|SMAHG|SMAHG XDR-DFIR|0.2.0|S|n|5|cs1=Persistence"])
    assert report["fields"] == "failed"
    assert any("cs1Label" in e for e in report["field_errors"])


def test_a_label_for_an_absent_field_is_caught():
    report = cef.validate_lines(
        ["CEF:0|SMAHG|SMAHG XDR-DFIR|0.2.0|S|n|5|cs1Label=ATT&CK Tactic"]
    )
    assert report["fields"] == "failed"
    assert any("labels a field that is absent" in e for e in report["field_errors"])


def test_an_ipv6_address_in_an_ipv4_only_field_is_caught():
    report = cef.validate_lines(
        ["CEF:0|SMAHG|SMAHG XDR-DFIR|0.2.0|S|n|5|dst=2001:db8::1"]
    )
    assert report["fields"] == "failed"
    assert any("must hold IPv4" in e for e in report["field_errors"])


def test_a_port_outside_the_range_is_caught():
    report = cef.validate_lines(
        ["CEF:0|SMAHG|SMAHG XDR-DFIR|0.2.0|S|n|5|dst=203.0.113.9 dpt=99999"]
    )
    assert report["fields"] == "failed"


def test_an_out_of_range_severity_is_caught():
    report = cef.validate_lines(["CEF:0|SMAHG|SMAHG XDR-DFIR|0.2.0|S|n|11|msg=x"])
    assert report["semantics"] == "failed"


def test_the_spec_string_severities_are_accepted():
    report = cef.validate_lines(["CEF:0|SMAHG|SMAHG XDR-DFIR|0.2.0|S|n|Very-High|msg=x"])
    assert report["semantics"] == "clean"


def test_an_empty_mandatory_header_field_is_caught():
    report = cef.validate_lines(["CEF:0|SMAHG|SMAHG XDR-DFIR|0.2.0||n|5|msg=x"])
    assert report["semantics"] == "failed"
    assert any("signature_id is empty" in e for e in report["semantic_errors"])


def test_a_timestamp_that_is_not_milliseconds_is_caught():
    report = cef.validate_lines(
        ["CEF:0|SMAHG|SMAHG XDR-DFIR|0.2.0|S|n|5|rt=12 msg=x"]
    )
    assert report["semantics"] == "failed"
    assert any("milliseconds" in e for e in report["semantic_errors"])


def test_a_technique_id_that_is_not_in_the_release_is_caught():
    report = cef.validate_lines(
        [f"CEF:0|SMAHG|SMAHG XDR-DFIR|0.2.0|S|n|5|externalId={INVENTED}"]
    )
    assert report["semantics"] == "failed"
    assert any(INVENTED in e for e in report["semantic_errors"])


def test_a_category_outside_our_own_schema_is_caught():
    report = cef.validate_lines(
        ["CEF:0|SMAHG|SMAHG XDR-DFIR|0.2.0|S|n|5|cat=Whatever"]
    )
    assert report["semantics"] == "failed"


def test_the_validation_layers_are_reported_separately():
    report = cef.validate_lines(["not a cef line"])
    assert set(report) >= {
        "grammar", "roundtrip", "fields", "semantics", "ok", "errors", "records"
    }
    assert report["grammar"] == "failed"
    assert report["ok"] is False


# ---------------------------------------------------------------------------
# subject_fields — one subject file and one network subject per record
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "ioc_type,value,expected",
    [
        ("domain", "c2.evil-c2-domain.test", {"dhost": "c2.evil-c2-domain.test"}),
        ("url", "http://c2.evil-c2-domain.test/a", {
            "request": "http://c2.evil-c2-domain.test/a",
            "dhost": "c2.evil-c2-domain.test",
        }),
        ("ip", "203.0.113.9", {"dst": "203.0.113.9"}),
        ("ip", "2001:db8::1", {"c6a1": "2001:db8::1", "c6a1Label": "Observed IPv6 Address"}),
        ("registry_path", BS + "Registry" + BS + "Run",
         {"cs3": BS + "Registry" + BS + "Run", "cs3Label": "Registry Path"}),
        ("command", "whoami /all",
         {"cs4": "whoami /all", "cs4Label": "Command Line"}),
        ("hash_sha256", "a" * 64, {"fileHash": "a" * 64}),
        ("file_path", "C:" + BS + "Temp" + BS + "p.exe", {
            "filePath": "C:" + BS + "Temp" + BS + "p.exe", "fname": "p.exe",
        }),
    ],
)
def test_each_mapped_type_lands_in_the_field_that_names_it(ioc_type, value, expected):
    fields, error = cef.subject_fields(ioc_type, value)
    assert error is None
    assert fields == expected


def test_an_endpoint_with_a_port_splits_into_address_and_port():
    fields, error = cef.subject_fields("network_endpoint", "203.0.113.9:8443")
    assert error is None
    assert fields == {"dst": "203.0.113.9", "dpt": "8443"}


def test_an_endpoint_with_a_hostname_uses_dhost_not_dst():
    fields, error = cef.subject_fields("network_endpoint", "c2.evil-c2-domain.test:443")
    assert error is None
    assert fields == {"dhost": "c2.evil-c2-domain.test", "dpt": "443"}


def test_a_bracketed_ipv6_endpoint_keeps_its_address_and_port():
    fields, error = cef.subject_fields("network_endpoint", "[2001:db8::1]:443")
    assert error is None
    assert fields["c6a1"] == "2001:db8::1"
    assert fields["dpt"] == "443"


def test_a_bare_ipv6_address_is_not_read_as_host_and_port():
    """Several colons means an address, not a port; the single-colon test decides."""
    assert cef._port_of("2001:db8::1") is None
    assert cef._port_of("[2001:db8::1]:443") == 443
    assert cef._port_of("203.0.113.9:8443") == 8443
    assert cef._port_of("203.0.113.9") is None


def test_an_unmapped_type_is_reported_rather_than_filed_somewhere_plausible():
    fields, error = cef.subject_fields("encoded_blob", "TVqQAAMAAAAE")
    assert fields is None
    assert "no CEF mapping" in error


def test_a_broken_ip_is_reported_not_written_as_a_string():
    fields, error = cef.subject_fields("ip", "not-an-address")
    assert fields is None
    assert "not an IP address" in error


def test_a_domain_that_is_really_a_filename_is_not_filed_as_a_hostname():
    """`dhost` demands a domain, and the corpus holds `payload.exe` as a `domain`.

    Found on the first live run: the record read `dhost=payload.exe`, which tells
    a SIEM to index a file as a host. `ioc_scoring.refuses` does not reject it,
    so the check has to be `is_plausible_domain` — the platform's existing answer
    to "is this the kind of thing the type claims to be".
    """
    for value in ("payload.exe", "update.exe", "calc.pdb", "socket.socket"):
        fields, error = cef.subject_fields("domain", value)
        assert fields is None, f"{value} must not become a dhost"
        assert "not a domain name" in error


def test_a_real_domain_still_passes_that_gate():
    fields, error = cef.subject_fields("domain", "c2.evil-c2-domain.test")
    assert error is None and fields == {"dhost": "c2.evil-c2-domain.test"}


def test_an_endpoint_whose_host_is_a_filename_is_rejected():
    fields, error = cef.subject_fields("network_endpoint", "payload.exe:443")
    assert fields is None
    assert "neither an address nor a hostname" in error


def test_a_url_keeps_its_request_even_when_its_host_is_not_a_domain():
    """The URL is a valid observable; only the derived host is gated."""
    fields, error = cef.subject_fields("url", "http://payload.exe/stage2")
    assert error is None
    assert fields["request"] == "http://payload.exe/stage2"
    assert "dhost" not in fields


def test_the_invalid_value_count_is_separate_from_the_skipped_count():
    """Different causes need different fixes: a mapping, versus the extractor."""
    lines, report = build(iocs=[
        Row("domain", "payload.exe"),
        Row("encoded_blob", "TVqQAAMAAAAE"),
    ])
    assert lines == []
    assert report["invalid_values"] == {"domain": 1}
    assert report["skipped_types"] == {"encoded_blob": 1}
    assert report["invalid_examples"], "the reason must be visible, not just a count"


def test_an_implausible_domain_does_not_consume_the_merge_slot():
    """A rejected row must not mark its value as already exported."""
    lines, report = build(iocs=[
        Row("domain", "payload.exe"),
        Row("domain", "payload.exe"),
    ])
    assert lines == []
    assert report["invalid_values"] == {"domain": 2}
    assert report["merged"] == 0


# ---------------------------------------------------------------------------
# build_lines — records
# ---------------------------------------------------------------------------

def test_a_detection_carries_the_severity_and_the_technique():
    line, report = one(detections=[Det(
        "PERSISTENCE_RUN_KEY", "Registry Run Key Persistence",
        severity="HIGH", confidence=0.85, technique_id=RUN_KEY, tactic="Persistence",
        count=3, description="Run key written", evidence=["registry_write: HKCU"],
    )])
    fields = fields_of(line)
    assert line.split("|")[4] == "PERSISTENCE_RUN_KEY"
    assert line.split("|")[6] == "8", "HIGH must map to the spec's 7-8 band"
    assert fields["cat"] == cef.CATEGORY_DETECTION
    assert fields["externalId"] == RUN_KEY
    assert fields["cnt"] == "3"
    assert fields["cs1"] == "Persistence"
    assert fields["cs1Label"] == "ATT&CK Tactic"
    assert fields["cfp1"] == "0.85"
    assert "Run key written" in fields["msg"]
    assert report["by_category"][cef.CATEGORY_DETECTION] == 1


def test_an_indicator_is_context_not_an_alert():
    """It has a score, not a severity, so the severity is the spec's own Unknown."""
    line, report = one(iocs=[Row("domain", "c2.evil-c2-domain.test", score=0.91)])
    fields = fields_of(line)
    assert line.split("|")[6] == cef.SEVERITY_UNKNOWN
    assert fields["cfp2"] == "0.91"
    assert fields["cs2"] == "domain"
    assert report["severity_unknown"] == 1


def test_the_sample_is_identified_on_every_record_and_an_indicator_cannot_take_it_over():
    """`cs5` is the sample; `fileHash`/`fname` are the record's own subject file."""
    line, _ = one(
        iocs=[Row("file_path", "C:" + BS + "Temp" + BS + "other.exe")],
        sample_hashes={"sha256": "b" * 64, "filename": "dropper.exe"},
    )
    fields = fields_of(line)
    assert fields["cs5"] == "b" * 64
    assert fields["cs5Label"] == "Sample SHA256"
    assert fields["fname"] == "other.exe", "the record is about the extracted path"
    assert fields["filePath"] == "C:" + BS + "Temp" + BS + "other.exe"


def test_a_yara_match_exports_without_the_rule_body():
    """Unlike MISP, which emits the rule as an attribute and must skip a match it cannot read."""
    line, report = one(yara_matches=[Match(
        "SMAHG_Loader", family="loader", severity="CRITICAL",
        description="packed loader", matched_strings=["$a", "$b"],
    )])
    fields = fields_of(line)
    assert line.split("|")[4] == "YARA-SMAHG_Loader"
    assert line.split("|")[6] == "10"
    assert fields["cat"] == cef.CATEGORY_YARA
    assert "loader" in fields["msg"]
    assert report["by_category"][cef.CATEGORY_YARA] == 1


def test_an_observation_covered_by_a_detection_is_folded_not_duplicated():
    """Two events on the timeline for one finding would double-count it."""
    lines, report = build(
        detections=[Det("D", "n", technique_id=RUN_KEY, analysis_id=7)],
        observations=[Obs(RUN_KEY, name="Boot or Logon Autostart Execution",
                          tactic="Persistence", analysis_id=7)],
    )
    assert len(lines) == 1
    assert report["folded_observations"] == 1
    assert report["by_category"][cef.CATEGORY_TECHNIQUE] == 0


def test_an_observation_with_no_covering_detection_is_emitted():
    lines, report = build(observations=[Obs(
        POWERSHELL, name="Command and Scripting Interpreter", tactic="Execution",
        analysis_id=7,
    )])
    assert len(lines) == 1
    fields = fields_of(lines[0])
    assert fields["cat"] == cef.CATEGORY_TECHNIQUE
    assert fields["externalId"] == POWERSHELL
    assert report["folded_observations"] == 0


def test_a_folded_observation_is_only_folded_within_its_own_analysis():
    """Staleness is per analysis, and so is coverage."""
    lines, report = build(
        detections=[Det("D", "n", technique_id=RUN_KEY, analysis_id=1)],
        observations=[Obs(RUN_KEY, analysis_id=2)],
    )
    assert len(lines) == 2
    assert report["folded_observations"] == 0


def test_the_technique_name_comes_from_the_release_not_the_stored_row():
    line, _ = one(observations=[Obs(POWERSHELL, name="A Stale Stored Name")])
    record, _ = cef.parse_line(line)
    expected = attack_index.technique_name(POWERSHELL)
    assert expected in record["name"]
    assert "A Stale Stored Name" not in record["name"]


def test_a_revoked_technique_is_emitted_and_reported():
    lines, report = build(observations=[Obs(REVOKED, name="Data Compressed")])
    assert report["revoked_deprecated"] == [REVOKED]


def test_an_invented_technique_is_emitted_and_reported():
    lines, report = build(observations=[Obs(INVENTED, name="Nope")])
    assert report["unmapped_techniques"] == [INVENTED]


def test_an_observation_without_a_technique_id_is_dropped():
    lines, report = build(observations=[Obs("", name="nothing")])
    assert lines == []


# ---------------------------------------------------------------------------
# Noise, duplication and the gaps
# ---------------------------------------------------------------------------

def test_a_row_the_scorer_already_judged_benign_is_excluded():
    lines, report = build(iocs=[Row("domain", "login.live.com", filtered=True)])
    assert lines == []
    assert report["excluded_filtered"] == 1


def test_a_row_never_judged_but_that_the_rules_refuse_is_counted_separately():
    """The same split stix_export and misp_export make, for the same reason."""
    lines, report = build(iocs=[Row("domain", "bad.example.com", filtered=False)])
    assert report["excluded_filtered"] == 0
    assert report["excluded_noise"] >= 1


def test_the_noise_verdict_is_the_shared_predicate_not_a_second_copy():
    from app.services import ioc_scoring

    assert cef.ioc_scoring.refuses is ioc_scoring.refuses


def test_a_type_with_no_cef_field_is_skipped_and_counted():
    lines, report = build(iocs=[Row("encoded_blob", "TVqQAAMAAAAE")])
    assert lines == []
    assert report["skipped_types"] == {"encoded_blob": 1}


def test_a_filtered_row_is_counted_as_filtered_not_as_skipped():
    """A type with no mapping that is also benign must not be reported twice."""
    lines, report = build(iocs=[Row("api_usage", "VirtualAlloc", filtered=True)])
    assert report["excluded_filtered"] == 1
    assert report["skipped_types"] == {}


def test_the_same_indicator_across_analyses_becomes_one_record():
    lines, report = build(iocs=[
        Row("domain", "c2.evil-c2-domain.test", analysis_id=1),
        Row("domain", "C2.Evil-C2-Domain.test", analysis_id=2),
    ])
    assert len(lines) == 1
    assert report["merged"] == 1


def test_an_unscored_row_is_counted():
    lines, report = build(iocs=[Row("domain", "c2.evil-c2-domain.test", score=None)])
    assert len(lines) == 1
    assert report["unscored"] == 1


def test_an_over_long_message_is_truncated_and_counted():
    line, report = one(detections=[Det("D", "n", description="x" * 4000)])
    assert len(fields_of(line)["msg"]) <= 1023
    assert report["truncated"].get("msg") == 1


def test_restricting_the_kinds_drops_the_others_and_says_so():
    lines, report = build(
        detections=[Det("D", "n", technique_id=RUN_KEY)],
        iocs=[Row("domain", "c2.evil-c2-domain.test")],
        kinds={cef.CATEGORY_DETECTION},
    )
    assert len(lines) == 1
    assert set(report["skipped_kinds"]) == {
        cef.CATEGORY_INDICATOR, cef.CATEGORY_YARA, cef.CATEGORY_TECHNIQUE
    }


def test_the_output_is_deterministically_ordered():
    kwargs = dict(
        detections=[Det("A", "a"), Det("B", "b")],
        iocs=[Row("domain", "a.evil-c2-domain.test"), Row("domain", "b.evil-c2-domain.test")],
    )
    first, _ = build(**kwargs)
    second, _ = build(**kwargs)
    assert first == second


def test_every_built_line_passes_every_gate():
    # Globally routable addresses only: `ioc_scoring` refuses the documentation
    # ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32)
    # because `ipaddress.is_global` is False for them, so a test that used them
    # would be asserting about the noise filter rather than about CEF.
    lines, _ = build(
        detections=[Det("PERSISTENCE_RUN_KEY", "Registry Run Key Persistence",
                        technique_id=RUN_KEY, tactic="Persistence", count=2,
                        description="Run key written", evidence=["registry_write: HKCU"])],
        observations=[Obs(POWERSHELL, name="x", tactic="Execution")],
        iocs=[
            Row("domain", "c2.evil-c2-domain.test"),
            Row("ip", "91.219.236.10"),
            Row("ip", "2606:4700::1111"),
            Row("url", "http://c2.evil-c2-domain.test/a=b"),
            Row("network_endpoint", "91.219.236.10:8443"),
            Row("network_endpoint", "c2.evil-c2-domain.test:443"),
            Row("file_path", "C:" + BS + "Temp" + BS + "p.exe"),
            Row("command", "whoami /all | findstr user"),
            Row("registry_path", BS + "Registry" + BS + "Run"),
            Row("hash_sha256", "a" * 64),
        ],
        yara_matches=[Match("SMAHG_Loader", family="loader")],
        sample_hashes={"sha256": "c" * 64, "filename": "dropper.exe"},
    )
    assert len(lines) == 13
    report = cef.validate_lines(lines)
    assert report["ok"] is True, report["errors"]
    layers = {report[k] for k in ("grammar", "roundtrip", "fields", "semantics")}
    assert layers == {"clean"}, report


def test_a_documentation_range_address_is_refused_by_the_shared_scorer():
    """Pinned because it surprises people: these are not treated as real indicators."""
    lines, report = build(iocs=[Row("ip", "203.0.113.9")])
    assert lines == []
    assert report["excluded_noise"] == 1


# ---------------------------------------------------------------------------
# The API
# ---------------------------------------------------------------------------

def _login(client: TestClient) -> str:
    resp = client.post(
        "/api/v1/auth/login", data={"username": "admin", "password": "admin123"}
    )
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


def _headers(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def _seed() -> int:
    """A sample with one analysis carrying a detection, real and noisy indicators."""
    Base.metadata.create_all(engine)
    token = uuid.uuid4().hex
    with SessionLocal() as db:
        sample = Sample(
            sample_id=f"cef-{token[:12]}",
            filename="dropper.exe",
            sha256=uuid.uuid4().hex + uuid.uuid4().hex,
            md5=uuid.uuid4().hex,
            status="COMPLETED",
            risk_score=82.0,
            risk_level="High",
            submitted_by="admin",
        )
        db.add(sample)
        db.flush()
        analysis = Analysis(
            analysis_id=f"an-cef-{token[:12]}", sample_id=sample.id, status="COMPLETED"
        )
        db.add(analysis)
        db.flush()

        db.add(Detection(
            analysis_id=analysis.id,
            detection_id="PERSISTENCE_RUN_KEY",
            name="Registry Run Key Persistence",
            description="Run key written",
            severity="HIGH",
            confidence=0.85,
            technique_id=RUN_KEY,
            technique_name="Boot or Logon Autostart Execution",
            tactic="Persistence",
            count=2,
            evidence=["registry_write: HKCU"],
        ))
        db.add(AttackObservation(
            analysis_id=analysis.id,
            technique_id=POWERSHELL,
            technique_name="Command and Scripting Interpreter",
            tactic="Execution",
            source="behavior",
            confidence=0.7,
            evidence=["spawned interpreter"],
        ))

        for ioc_type, value, source, score, filtered in [
            ("domain", "c2.evil-c2-domain.test", "behavior", 0.9, False),
            ("ip", "91.219.236.10", "behavior", 0.8, False),
            ("file_path", "C:" + BS + "Users" + BS + "Public" + BS + "payload.exe",
             "behavior", 0.7, False),
            ("command", "whoami /all | findstr user", "behavior", 0.6, False),
            # No CEF field means what it is, so it is skipped rather than filed
            # under a custom string.
            ("encoded_blob", "TVqQAAMAAAAE", "strings", 0.5, False),
            # Already judged benign elsewhere.
            ("domain", "login.live.com", "strings", 0.4, True),
            # Never judged, but the scorer's own rules refuse a documentation
            # range, so it must be counted separately from the filtered row.
            ("ip", "203.0.113.9", "strings", 0.4, False),
            # A `domain` row whose value is a filename, exactly as the live
            # corpus holds it: it cannot become a `dhost`.
            ("domain", "payload.exe", "strings", 0.3, False),
        ]:
            db.add(IOC(
                analysis_id=analysis.id, sample_id=sample.id, type=ioc_type,
                value=value, source=source, confidence=0.5, score=score,
                filtered=filtered, reasons=[],
            ))
        db.commit()
        return sample.id


def test_the_export_serves_one_line_per_record():
    with TestClient(app) as client:
        _seed()  # creates the tables the login needs
        token = _login(client)
        resp = client.get("/api/v1/cef/export", headers=_headers(token))
        assert resp.status_code == 200, resp.text
        assert resp.headers["content-type"].startswith("text/plain")
        body = resp.text
        assert body.endswith(LF)
        lines = [ln for ln in body.split(LF) if ln]
        assert len(lines) == int(resp.headers["X-SMAHG-Records"])
        assert all(ln.startswith("CEF:0|SMAHG|") for ln in lines)
        assert cef.validate_lines(lines)["ok"] is True


def test_the_export_reports_what_it_left_out_in_headers():
    with TestClient(app) as client:
        _seed()
        token = _login(client)
        resp = client.get("/api/v1/cef/export", headers=_headers(token))
        assert resp.headers["X-SMAHG-Validated"] == "true"
        assert int(resp.headers["X-SMAHG-Excluded-Filtered"]) >= 1
        assert int(resp.headers["X-SMAHG-Excluded-Noise"]) >= 1
        assert int(resp.headers["X-SMAHG-Skipped"]) >= 1
        assert int(resp.headers["X-SMAHG-Invalid-Values"]) >= 1
        assert resp.headers["X-SMAHG-Grammar"] == "clean"
        assert resp.headers["X-SMAHG-Roundtrip"] == "clean"
        assert resp.headers["X-SMAHG-Dictionary"] in ("available", "unavailable")
        assert "smahg_cef.log" in resp.headers["content-disposition"]


def test_the_export_can_be_restricted_to_one_kind():
    with TestClient(app) as client:
        _seed()
        token = _login(client)
        resp = client.get(
            "/api/v1/cef/export", params=[("kind", "Detection")], headers=_headers(token)
        )
        assert resp.status_code == 200, resp.text
        lines = [ln for ln in resp.text.split(LF) if ln]
        assert lines
        for line in lines:
            assert fields_of(line)["cat"] == cef.CATEGORY_DETECTION


def test_an_unknown_kind_is_a_bad_request():
    with TestClient(app) as client:
        _seed()
        token = _login(client)
        resp = client.get(
            "/api/v1/cef/export", params=[("kind", "Nonsense")], headers=_headers(token)
        )
        assert resp.status_code == 400
        assert "unknown kind" in resp.text


def test_an_unknown_analysis_is_a_404():
    with TestClient(app) as client:
        _seed()
        token = _login(client)
        resp = client.get(
            "/api/v1/cef/export", params={"analysis_id": 99999999}, headers=_headers(token)
        )
        assert resp.status_code == 404


def test_the_export_requires_auth():
    with TestClient(app) as client:
        assert client.get("/api/v1/cef/export").status_code in (401, 403)


def test_the_index_reports_the_audit_and_the_gaps():
    with TestClient(app) as client:
        _seed()
        token = _login(client)
        resp = client.get("/api/v1/cef/index", headers=_headers(token))
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["cef_version"] == cef.CEF_VERSION
        assert body["field_audit"]["available"] is True
        assert body["field_audit"]["is_reader"] is False
        assert body["type_map"]["domain"] == "dhost"
        assert "encoded_blob" in body["corpus_coverage"]["unmapped"]
        assert "encoded_blob" in body["corpus_coverage"]["stored_types"]
        assert body["gates"]["roundtrip"].startswith("build_line(parse_line")


def test_the_index_requires_auth():
    with TestClient(app) as client:
        assert client.get("/api/v1/cef/index").status_code in (401, 403)
