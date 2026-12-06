"""Tests for the MISP event export.

The interesting assertions are not "does it produce JSON" but "does the JSON say
something true, and does it survive the consumer". MISP looked like it had a
schema-backed gate because ``pymisp`` ships ``data/schema.json``; probing it
(``_misp_gate_probe.py``) showed the library **never invokes that schema** — its
``strict_validation`` flag assigns a private attribute nothing reads — and that
``AttributeValidationTool.validate`` returns an error *string* for a bad value
and the value itself for an unknown type, both truthy, so ``if validate(...)``
never closes. Several tests below pin those findings deliberately: they are the
reason this module does its own checking, and a future pymisp that fixes them
should fail these tests rather than silently remove our gate.
"""
from __future__ import annotations

import json
import os
import uuid

import pytest
from fastapi.testclient import TestClient

from app.database import Base, SessionLocal, engine
from app.main import app
from app.models import Analysis, AttackObservation, IOC, Sample, User, YARAMatch, YARARule
from app.services import attack_index, misp_export as misp

pymisp_available = misp.describe_types() is not None
requires_pymisp = pytest.mark.skipif(
    not pymisp_available, reason="pymisp is not installed"
)

POWERSHELL = "T1059.001"    # real, tactic execution
WEB_PROTOCOLS = "T1071.001"  # real, tactic command-and-control
REVOKED = "T1002"           # Data Compressed — revoked in ATT&CK 19
INVENTED = "T9999"


class Row:
    """Stand-in for a SQLAlchemy IOC row."""

    def __init__(self, type, value, *, source="static", score=0.8, filtered=False):
        self.type = type
        self.value = value
        self.source = source
        self.score = score
        self.filtered = filtered


class Obs:
    """Stand-in for a SQLAlchemy AttackObservation row."""

    def __init__(self, technique_id, *, name="", tactic=""):
        self.technique_id = technique_id
        self.technique_name = name
        self.tactic = tactic


def build(**kwargs):
    kwargs.setdefault("scope", "test scope")
    return misp.build_event(**kwargs)


# ---------------------------------------------------------------------------
# The reference data and the mapping table
# ---------------------------------------------------------------------------

@requires_pymisp
def test_the_mapping_table_agrees_with_the_vocabulary_pymisp_ships():
    """Every entry: type exists, category exists, type is legal in that category."""
    audit = misp.mapping_audit()
    assert audit["available"] is True
    assert audit["unknown_type"] == []
    assert audit["unknown_category"] == []
    assert audit["wrong_category"] == []
    assert audit["correct"] == audit["total"]


@requires_pymisp
def test_the_audit_reports_the_format_and_the_vocabulary_size():
    audit = misp.mapping_audit()
    assert audit["misp_format"] == misp.MISP_FORMAT
    assert audit["type_count"] > 150
    assert audit["category_count"] >= 16


@requires_pymisp
def test_a_mapping_that_stopped_being_legal_is_reported_not_silently_used():
    """The audit must be able to fail — otherwise it proves nothing."""
    describe = misp.describe_types()
    saved = dict(misp.TYPE_MAP)
    try:
        misp.TYPE_MAP["hash_sha256"] = ("sha256", "Financial fraud")
        audit = misp.mapping_audit()
        assert audit["wrong_category"], "an illegal type/category pair must be reported"
        assert audit["correct"] < audit["total"]
    finally:
        misp.TYPE_MAP.clear()
        misp.TYPE_MAP.update(saved)


@requires_pymisp
def test_the_sane_defaults_are_read_from_the_release_not_restated():
    """`text` is not IDS-actionable in describeTypes; we must not decide otherwise."""
    assert misp._sane_default("text") is False
    assert misp._sane_default("sha256") is True
    assert misp._sane_default("not-a-real-type") is False


# ---------------------------------------------------------------------------
# What the consumer gates actually do (the probe findings, pinned)
# ---------------------------------------------------------------------------

@requires_pymisp
def test_the_value_validator_returns_an_error_string_not_false():
    """`bool(validate(...))` is a gate that never closes: both branches are truthy."""
    from pymisp.tools import AttributeValidationTool

    verdict = AttributeValidationTool.validate("sha256", "z" * 10)
    assert isinstance(verdict, str) and verdict
    assert bool(verdict) is True, "an error string is truthy — `if validate(...)` is a no-op"


@requires_pymisp
def test_the_value_validator_returns_the_value_itself_for_an_unknown_type():
    """Its default branch is `return value`, so an unknown type reads as valid."""
    from pymisp.tools import AttributeValidationTool

    verdict = AttributeValidationTool.validate("definitely-not-a-type", "whatever")
    assert verdict == "whatever"
    assert bool(verdict) is True
    assert (verdict is True) is False, "only `is True` distinguishes valid from a complaint"


@requires_pymisp
def test_our_value_check_uses_is_true():
    assert misp._value_error("sha256", "a" * 64) is None
    assert misp._value_error("sha256", "a" * 63) is not None
    assert misp._value_error("domain", "not a domain") is not None
    assert misp._value_error("ip-dst", "999.1.1.1") is not None


@requires_pymisp
def test_pymisp_never_invokes_the_schema_it_ships():
    """`strict_validation` only assigns a private attribute that nothing reads.

    If this ever starts failing, pymisp has gained a real schema gate — which
    would be good news, but it would mean the schema check in validate_event is
    no longer the only thing enforcing document shape.
    """
    import inspect

    import pymisp.mispevent as mispevent

    source = inspect.getsource(mispevent)
    assert "schema.json" in source
    assert source.count("__schema_file") == 1, (
        "`__schema_file` is now read somewhere; pymisp has grown a real gate"
    )
    assert "jsonschema" not in source


@requires_pymisp
def test_the_strict_schema_gates_shape_and_the_lax_one_does_not():
    """Proves which of the two shipped schemas is the gate."""
    from jsonschema import Draft4Validator

    import pymisp

    data = os.path.join(os.path.dirname(pymisp.__file__), "data")
    strict = Draft4Validator(json.load(open(os.path.join(data, "schema.json"), encoding="utf-8")))
    lax = Draft4Validator(json.load(open(os.path.join(data, "schema-lax.json"), encoding="utf-8")))

    event, _ = build(iocs=[Row("domain", "evil.example")])
    good = {"Event": event}
    assert not list(strict.iter_errors(good))

    extra = json.loads(json.dumps(good))
    extra["Event"]["smahg_extra"] = 1
    assert list(strict.iter_errors(extra)), "strict must reject an unknown event key"
    assert not list(lax.iter_errors(extra)), "lax drops additionalProperties — not the gate"


@requires_pymisp
def test_the_shipped_schema_predates_misp_objects():
    """Documented gap: `Object` is not in the format 2.4 schema, so strict rejects it.

    Emitting a `file` object would need a second gate (the per-object
    `definition.json` pymisp also ships). Until that exists the exporter emits
    attributes only — this test exists so the gap stays visible.
    """
    from jsonschema import Draft4Validator

    import pymisp

    schema = json.load(
        open(os.path.join(os.path.dirname(pymisp.__file__), "data", "schema.json"),
             encoding="utf-8")
    )
    assert "Object" not in schema["defs"]["event"]["properties"]
    event, _ = build(iocs=[Row("domain", "evil.example")])
    event["Object"] = [{"name": "file"}]
    assert list(Draft4Validator(schema).iter_errors({"Event": event}))


@requires_pymisp
def test_the_schema_does_not_check_uuids_or_enumerations():
    """So validate_event has to — none of these are the schema's job."""
    from jsonschema import Draft4Validator

    import pymisp

    schema = json.load(
        open(os.path.join(os.path.dirname(pymisp.__file__), "data", "schema.json"),
             encoding="utf-8")
    )
    validator = Draft4Validator(schema)
    event, _ = build(iocs=[Row("domain", "evil.example")])
    event["uuid"] = "not-a-uuid"
    event["distribution"] = "99"
    event["Attribute"][0]["uuid"] = "also-not-a-uuid"
    assert not list(validator.iter_errors({"Event": event}))
    result = misp.validate_event(event)
    assert not result["ok"]
    codes = {p["code"] for p in result["errors"]}
    assert "uuid-format" in codes
    assert "distribution-invalid" in codes
    assert "attribute-uuid-format" in codes


@requires_pymisp
def test_construction_with_strict_false_silently_replaces_a_wrong_category():
    """The reason this module always constructs with strict=True."""
    from pymisp import MISPAttribute

    body = {"type": "sha256", "category": "Network activity", "value": "b" * 64}

    lenient = MISPAttribute(strict=False)
    lenient.from_dict(**dict(body))
    assert lenient.category == "Payload delivery", "the wrong category was quietly replaced"

    with pytest.raises(Exception):
        MISPAttribute(strict=True).from_dict(**dict(body))


# ---------------------------------------------------------------------------
# Type mapping
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "our_type,value,misp_type,category",
    [
        ("hash_sha256", "A" * 64, "sha256", "Payload delivery"),
        ("hash_md5", "B" * 32, "md5", "Payload delivery"),
        ("ip", "91.219.236.10", "ip-dst", "Network activity"),
        ("domain", "c2.evil.example", "domain", "Network activity"),
        ("url", "http://c2.evil.example/gate.php", "url", "Network activity"),
        ("registry_path", r"HKCU\Software\Run\x", "regkey", "Persistence mechanism"),
        ("command", "whoami /all", "text", "Other"),
    ],
)
def test_each_ioc_type_maps_to_a_truthful_attribute(our_type, value, misp_type, category):
    body = misp._prepare(our_type, value)
    assert body is not None
    assert body["type"] == misp_type
    assert body["category"] == category


def test_hashes_are_lowercased():
    body = misp._prepare("hash_sha256", "AB" * 32)
    assert body["value"] == "ab" * 32


def test_a_file_path_becomes_a_filename_with_the_path_kept_as_context():
    """`filename` is a name; emitting the full path would match nothing."""
    body = misp._prepare("file_path", r"C:\Users\Public\payload.exe")
    assert body["type"] == "filename"
    assert body["value"] == "payload.exe"
    assert "C:\\Users\\Public\\payload.exe" in body["comment"]


def test_an_endpoint_becomes_an_ip_port_pair():
    body = misp._prepare("network_endpoint", "91.219.236.10:8443")
    assert body["type"] == "ip-dst|port"
    assert body["value"] == "91.219.236.10|8443"


def test_an_endpoint_with_a_named_host_becomes_a_hostname_port_pair():
    body = misp._prepare("network_endpoint", "beacon.evil.example:443")
    assert body["type"] == "hostname|port"
    assert body["value"] == "beacon.evil.example|443"


def test_an_endpoint_without_a_port_is_dropped_rather_than_guessed():
    assert misp._prepare("network_endpoint", "beacon.evil.example") is None
    assert misp._prepare("network_endpoint", "91.219.236.10:not-a-port") is None


def test_a_type_with_no_misp_equivalent_is_dropped():
    """`encoded_blob` and `api_usage` have no MISP type; text would be a lie."""
    assert misp._prepare("encoded_blob", "TVqQAAMAAAAEAAAA") is None
    assert misp._prepare("api_usage", "VirtualAlloc") is None


def test_newlines_are_collapsed_rather_than_losing_the_observation():
    """MISP's validator rejects a newline in `text`; a command often carries one."""
    body = misp._prepare("command", "cmd.exe /c whoami\r\n")
    assert body["value"] == "cmd.exe /c whoami"
    assert "\n" not in body["value"] and "\r" not in body["value"]


# ---------------------------------------------------------------------------
# Exclusions
# ---------------------------------------------------------------------------

def test_an_already_judged_benign_row_is_excluded_and_counted():
    event, report = build(iocs=[Row("domain", "login.live.com", filtered=True)])
    assert report["excluded_filtered"] == 1
    assert event["Attribute"] == []


def test_a_row_the_scorer_refuses_is_counted_separately_from_filtered():
    """Two different numbers: "we judged this benign" vs "we never judged it"."""
    event, report = build(iocs=[Row("domain", "slscr.update.microsoft.com")])
    assert report["excluded_filtered"] == 0
    assert report["excluded_noise"] == 1
    assert event["Attribute"] == []


def test_a_benign_verdict_holds_across_the_whole_corpus_not_per_row():
    """The judgement belongs to the indicator, so filtered_values overrides the row."""
    event, report = build(
        iocs=[Row("domain", "login.live.com", filtered=False)],
        filtered_values={("domain", "login.live.com")},
    )
    assert report["excluded_filtered"] == 1
    assert event["Attribute"] == []


def test_a_reserved_address_never_reaches_the_event():
    event, report = build(iocs=[Row("ip", "203.0.113.9"), Row("ip", "10.0.2.2")])
    assert report["excluded_noise"] == 2
    assert event["Attribute"] == []


def test_a_yara_match_without_rule_content_is_skipped_not_faked():
    match = type("M", (), {"rule_name": "R", "family": "", "severity": "LOW"})()
    event, report = build(yara_matches=[match], rule_content={})
    assert report["skipped_yara"] == ["R"]
    assert event["Attribute"] == []


def test_a_yara_match_with_rule_content_becomes_a_yara_attribute():
    match = type("M", (), {"rule_name": "R", "family": "loader", "severity": "HIGH"})()
    event, report = build(
        yara_matches=[match], rule_content={"R": "rule R { condition: true }"}
    )
    assert report["skipped_yara"] == []
    attr = event["Attribute"][0]
    assert attr["type"] == "yara"
    assert attr["category"] == "Payload installation"
    assert attr["value"] == "rule R { condition: true }"
    assert "loader" in attr["comment"]


# ---------------------------------------------------------------------------
# to_ids
# ---------------------------------------------------------------------------

def test_a_high_score_earns_to_ids():
    event, _ = build(iocs=[Row("domain", "c2.evil.example", score=0.9)])
    assert event["Attribute"][0]["to_ids"] is True


def test_a_low_score_does_not():
    event, _ = build(iocs=[Row("domain", "c2.evil.example", score=0.3)])
    assert event["Attribute"][0]["to_ids"] is False


def test_the_release_wins_over_the_score_for_a_non_ids_type():
    """`text` has `to_ids: 0` in describeTypes; a high score must not override that."""
    event, _ = build(iocs=[Row("command", "whoami /all", score=1.0)])
    assert event["Attribute"][0]["to_ids"] is False


def test_an_unscored_row_does_not_get_to_ids_and_is_counted():
    """Unjudged is not benign, but it has not earned an alert either."""
    event, report = build(iocs=[Row("hash_sha256", "a" * 64, score=None)])
    assert report["unscored"] == 1
    assert report["unscored_to_ids"] == 1
    assert event["Attribute"][0]["to_ids"] is False


def test_the_sample_hashes_are_exported_and_flagged():
    event, _ = build(sample_hashes={"sha256": "c" * 64, "md5": "d" * 32,
                                    "filename": r"C:\samples\dropper.exe"})
    by_type = {a["type"]: a for a in event["Attribute"]}
    assert by_type["sha256"]["value"] == "c" * 64
    assert by_type["md5"]["value"] == "d" * 32
    assert by_type["filename"]["value"] == "dropper.exe"
    assert all(a["to_ids"] for a in by_type.values())


# ---------------------------------------------------------------------------
# Merging and counting
# ---------------------------------------------------------------------------

def test_duplicate_attributes_are_merged_and_comments_combined():
    event, report = build(iocs=[
        Row("domain", "c2.evil.example", source="behavior", score=0.9),
        Row("domain", "C2.EVIL.EXAMPLE", source="static", score=0.4),
    ])
    assert report["merged"] == 1
    assert len(event["Attribute"]) == 1
    attr = event["Attribute"][0]
    assert attr["to_ids"] is True, "the merge keeps the strongest verdict"
    assert "behavior" in attr["comment"] and "static" in attr["comment"]


def test_attribute_count_always_matches_the_attribute_list():
    event, _ = build(iocs=[Row("domain", "a.evil.example"), Row("domain", "b.evil.example")])
    assert event["attribute_count"] == str(len(event["Attribute"]))


def test_the_same_value_under_two_types_is_two_attributes():
    """Merging is keyed on (type, value) — a host and a URL are different claims."""
    event, _ = build(iocs=[
        Row("domain", "c2.evil.example"),
        Row("url", "http://c2.evil.example/"),
    ])
    assert len(event["Attribute"]) == 2


# ---------------------------------------------------------------------------
# ATT&CK tags
# ---------------------------------------------------------------------------

@pytest.mark.skipif(not attack_index.is_available(), reason="ATT&CK index not built")
def test_observations_become_galaxy_tags_named_from_the_release():
    event, report = build(observations=[Obs(POWERSHELL)])
    names = [t["name"] for t in event["Tag"]]
    assert any(t.startswith("misp-galaxy:mitre-attack-pattern=") for t in names)
    expected = attack_index.technique_name(POWERSHELL)
    assert f'"{POWERSHELL} - {expected}"' in " ".join(names)
    assert report["attack_tags"] == 1


@pytest.mark.skipif(not attack_index.is_available(), reason="ATT&CK index not built")
def test_the_tag_uses_the_release_name_not_a_stale_stored_one():
    """Stored rows can carry names from before an ATT&CK release moved them."""
    event, _ = build(observations=[Obs(POWERSHELL, name="Definitely Not The Real Name")])
    joined = " ".join(t["name"] for t in event["Tag"])
    assert "Definitely Not The Real Name" not in joined


@pytest.mark.skipif(not attack_index.is_available(), reason="ATT&CK index not built")
def test_an_invented_technique_is_not_tagged_and_is_reported():
    event, report = build(observations=[Obs(INVENTED)])
    assert report["unknown_techniques"] == [INVENTED]
    assert not any("misp-galaxy" in t["name"] for t in event["Tag"])


@pytest.mark.skipif(not attack_index.is_available(), reason="ATT&CK index not built")
def test_a_revoked_technique_is_not_tagged_and_is_reported():
    event, report = build(observations=[Obs(REVOKED)])
    assert report["revoked_deprecated"] == [REVOKED]
    assert not any("misp-galaxy" in t["name"] for t in event["Tag"])


@pytest.mark.skipif(not attack_index.is_available(), reason="ATT&CK index not built")
def test_repeated_observations_of_one_technique_produce_one_tag():
    event, report = build(observations=[Obs(POWERSHELL), Obs(POWERSHELL)])
    assert report["attack_tags"] == 1


@pytest.mark.skipif(not attack_index.is_available(), reason="ATT&CK index not built")
def test_a_galaxy_object_is_not_emitted_instead_of_a_tag():
    """A galaxy carries cluster UUIDs that identify clusters in misp-galaxy.

    Inventing them would produce a galaxy that loads, looks right and correlates
    with nothing, so the cluster's own tag_name format is used instead.
    """
    event, _ = build(observations=[Obs(POWERSHELL)])
    assert "Galaxy" not in event


# ---------------------------------------------------------------------------
# Event scalars and tags
# ---------------------------------------------------------------------------

def test_the_event_carries_every_field_misp_requires():
    event, _ = build(iocs=[Row("domain", "c2.evil.example")])
    for field in ("info", "date", "uuid", "distribution", "threat_level_id",
                  "analysis", "published", "timestamp", "Orgc", "attribute_count",
                  "Tag", "Attribute"):
        assert field in event, field
    assert event["Orgc"]["uuid"] == misp.MISP_ORG_UUID
    assert event["published"] is False, "an export is not published on someone else's behalf"


def test_the_tlp_marking_is_present_and_validated():
    event, _ = build(iocs=[], tlp="tlp:green")
    assert {"name": "tlp:green"} in event["Tag"]
    with pytest.raises(ValueError):
        build(iocs=[], tlp="tlp:chartreuse")


def test_the_risk_score_drives_the_threat_level():
    assert misp.threat_level_for(82.0) == "1"
    assert misp.threat_level_for(45.0) == "2"
    assert misp.threat_level_for(10.0) == "3"
    assert misp.threat_level_for(None) == "4"


def test_the_same_scope_produces_the_same_uuids():
    """Deterministic ids let a consumer treat a re-export as an update."""
    first, _ = build(iocs=[Row("domain", "c2.evil.example")])
    second, _ = build(iocs=[Row("domain", "c2.evil.example")])
    assert first["uuid"] == second["uuid"]
    assert first["Attribute"][0]["uuid"] == second["Attribute"][0]["uuid"]


def test_two_different_scopes_get_different_uuids():
    first, _ = build(iocs=[Row("domain", "c2.evil.example")], scope="a")
    second, _ = build(iocs=[Row("domain", "c2.evil.example")], scope="b")
    assert first["uuid"] != second["uuid"]
    assert first["Attribute"][0]["uuid"] != second["Attribute"][0]["uuid"]


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------

def test_a_built_event_validates_cleanly():
    event, _ = build(
        iocs=[Row("domain", "c2.evil.example", score=0.9),
              Row("ip", "91.219.236.10", score=0.8),
              Row("file_path", r"C:\Users\Public\payload.exe")],
        sample_hashes={"sha256": "c" * 64},
    )
    result = misp.validate_event(event)
    assert result["ok"], result["errors"]
    assert result["attributes"] == 4


@requires_pymisp
def test_the_report_names_all_three_gates():
    event, _ = build(iocs=[Row("domain", "c2.evil.example")])
    result = misp.validate_event(event)
    assert result["schema"] and "schema.json" in result["schema"]
    assert result["construction"] and "strict" in result["construction"]
    assert result["value"] and "AttributeValidationTool" in result["value"]


@pytest.mark.parametrize(
    "mutate,code",
    [
        (lambda e: e.update(info=""), "info-missing"),
        (lambda e: e.update(date="19/09/2026"), "date-format"),
        (lambda e: e.update(uuid="not-a-uuid"), "uuid-format"),
        (lambda e: e.update(distribution="99"), "distribution-invalid"),
        (lambda e: e.update(threat_level_id="0"), "threat-level-invalid"),
        (lambda e: e.update(analysis="9"), "analysis-invalid"),
        (lambda e: e.update(Orgc={"name": "x"}), "orgc-uuid-format"),
        (lambda e: e.update(Orgc="SMAHG"), "orgc-missing"),
        (lambda e: e.update(attribute_count="99"), "attribute-count-mismatch"),
    ],
)
def test_validate_event_catches_what_the_schema_does_not(mutate, code):
    event, _ = build(iocs=[Row("domain", "c2.evil.example")])
    mutate(event)
    result = misp.validate_event(event)
    assert not result["ok"]
    assert code in {p["code"] for p in result["errors"]}


def test_a_value_that_is_not_what_its_type_claims_is_rejected():
    event, _ = build(iocs=[Row("domain", "c2.evil.example")])
    event["Attribute"][0]["value"] = "not a domain at all"
    result = misp.validate_event(event)
    assert not result["ok"]
    assert "attribute-value-invalid" in {p["code"] for p in result["errors"]}
    assert result["value_errors"], "the value gate's own complaint must be reported"


def test_an_unknown_attribute_type_is_rejected_by_both_gates():
    event, _ = build(iocs=[Row("domain", "c2.evil.example")])
    event["Attribute"][0]["type"] = "totally-made-up"
    result = misp.validate_event(event)
    assert not result["ok"]
    codes = {p["code"] for p in result["errors"]}
    assert "attribute-type-unknown" in codes
    assert "construction-rejected" in codes, "pymisp refuses an unknown type too"


def test_a_category_the_type_is_not_legal_in_is_rejected():
    event, _ = build(iocs=[Row("domain", "c2.evil.example")])
    event["Attribute"][0]["category"] = "Financial fraud"
    result = misp.validate_event(event)
    assert not result["ok"]
    assert "attribute-type-category-mismatch" in {p["code"] for p in result["errors"]}


def test_a_duplicate_type_and_value_pair_is_rejected():
    event, _ = build(iocs=[Row("domain", "c2.evil.example")])
    twin = json.loads(json.dumps(event["Attribute"][0]))
    twin["uuid"] = str(uuid.uuid4())
    event["Attribute"].append(twin)
    result = misp.validate_event(event)
    assert not result["ok"]
    assert "attribute-duplicate" in {p["code"] for p in result["errors"]}


def test_a_duplicate_attribute_uuid_is_rejected():
    event, _ = build(iocs=[Row("domain", "c2.evil.example")])
    twin = json.loads(json.dumps(event["Attribute"][0]))
    twin["value"] = "other.evil.example"
    event["Attribute"].append(twin)
    result = misp.validate_event(event)
    assert not result["ok"]
    assert "attribute-uuid-duplicate" in {p["code"] for p in result["errors"]}


def test_an_empty_event_is_a_warning_until_the_caller_requires_attributes():
    event, _ = build(iocs=[])
    lenient = misp.validate_event(event)
    assert lenient["ok"]
    assert "attributes-empty" in {p["code"] for p in lenient["warnings"]}
    strict = misp.validate_event(event, require_attributes=True)
    assert not strict["ok"]
    assert "attributes-empty" in {p["code"] for p in strict["errors"]}


def test_validate_event_never_raises_on_junk():
    for junk in ({}, {"Event": None}, [], {"info": None, "Attribute": "nope"}):
        result = misp.validate_event(junk)
        assert isinstance(result, dict) and "ok" in result


# ---------------------------------------------------------------------------
# API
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
    """A sample with one analysis carrying real, noisy and broken rows."""
    Base.metadata.create_all(engine)
    token = uuid.uuid4().hex
    with SessionLocal() as db:
        sample = Sample(
            sample_id=f"misp-{token[:12]}",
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
            analysis_id=f"an-misp-{token[:12]}", sample_id=sample.id, status="COMPLETED"
        )
        db.add(analysis)
        db.flush()

        rule = YARARule(
            name=f"SMAHG_Test_{token[:8]}",
            family="loader",
            severity="HIGH",
            content="rule SMAHG_Test { condition: true }",
        )
        db.add(rule)
        db.flush()
        db.add(YARAMatch(
            analysis_id=analysis.id, rule_id=rule.id, rule_name=rule.name,
            family="loader", severity="HIGH",
        ))

        rows = [
            ("domain", "c2.evil.example", "behavior", 0.9, False),
            ("ip", "91.219.236.10", "behavior", 0.8, False),
            ("file_path", r"C:\Users\Public\payload.exe", "behavior", 0.7, False),
            ("command", "whoami /all", "behavior", 0.6, False),
            # Already judged benign elsewhere.
            ("domain", "login.live.com", "strings", 0.4, True),
            # Never judged, but the scorer's own rules refuse it.
            ("domain", "slscr.update.microsoft.com", "strings", 0.5, False),
            # A type with no MISP mapping.
            ("encoded_blob", "TVqQAAMAAAAEAAAA", "static", 0.4, False),
            # The value is not what its type claims.
            ("domain", "this is not a domain", "strings", 0.3, False),
        ]
        for typ, value, source, score, filtered in rows:
            db.add(IOC(
                analysis_id=analysis.id, sample_id=sample.id, type=typ, value=value,
                source=source, confidence=0.5, score=score, filtered=filtered,
                reasons=[],
            ))
        for tid, name, tactic in ((POWERSHELL, "", "execution"), (INVENTED, "", "execution")):
            db.add(AttackObservation(
                analysis_id=analysis.id, technique_id=tid, technique_name=name,
                tactic=tactic, source="behavior", evidence=["e"], confidence=0.8,
            ))
        db.commit()
        return analysis.id


def test_export_returns_a_validated_misp_event():
    analysis_id = _seed()
    with TestClient(app) as client:
        token = _login(client)
        resp = client.get(f"/api/v1/misp/export?analysis_id={analysis_id}",
                          headers=_headers(token))
    assert resp.status_code == 200, resp.text
    assert resp.headers["X-SMAHG-Validated"] == "true"
    assert resp.headers["X-SMAHG-Misp-Format"] == misp.MISP_FORMAT
    assert resp.headers["X-SMAHG-Schema"].startswith("MISP format")

    document = resp.json()
    assert list(document.keys()) == ["Event"], "the MISP core format wraps the event"
    event = document["Event"]
    assert event["info"] and event["uuid"]
    assert int(event["attribute_count"]) == len(event["Attribute"])
    # And the served bytes validate, not just the in-memory object.
    assert misp.validate_event(event)["ok"]


def test_export_reports_what_it_left_out():
    analysis_id = _seed()
    with TestClient(app) as client:
        token = _login(client)
        resp = client.get(f"/api/v1/misp/export?analysis_id={analysis_id}",
                          headers=_headers(token))
    assert int(resp.headers["X-SMAHG-Excluded-Filtered"]) == 1
    # Exactly one row is noise: `slscr.update.microsoft.com`, refused by the
    # scorer's benign-infrastructure rule without a stored verdict. The seed's
    # other reject — `this is not a domain` — is *not* noise; it is a value that
    # is not of the type it claims, and it is counted below. The assertion used
    # to be `>= 2`, which was only satisfied because the wrong-shaped value was
    # being swept into this bucket: one number meaning two things.
    assert int(resp.headers["X-SMAHG-Excluded-Noise"]) == 1
    assert int(resp.headers["X-SMAHG-Invalid-Values"]) == 1
    assert int(resp.headers["X-SMAHG-Skipped"]) >= 1
    assert int(resp.headers["X-SMAHG-Unknown-Techniques"]) == 1
    assert int(resp.headers["X-SMAHG-To-Ids"]) >= 1
    assert resp.headers["X-SMAHG-Value-Check"] != "unavailable"


def test_a_value_that_is_not_its_type_is_counted_as_invalid_not_skipped():
    """`this is not a domain` has a `domain` mapping — `skipped_types` is wrong.

    The two counts call for different fixes: `skipped_types` means "add a
    mapping for this type", `invalid_values` means "the extractor is producing a
    value that is not of the type it claims". Collapsing them makes one number
    mean two things, which is the defect class this codebase keeps closing.

    This is also the regression guard for an HTTP 500. `domain` maps to a MISP
    type, so `_prepare` hands back a body and the value reached pymisp, whose
    validator rejects the **whole event** — so one unrepresentable row turned
    the export into `500 generated MISP event failed validation`. The builder
    now runs MISP's own validator as a gate, the same call `validate_event`
    makes later.
    """
    analysis_id = _seed()
    with TestClient(app) as client:
        token = _login(client)
        resp = client.get(f"/api/v1/misp/export?analysis_id={analysis_id}",
                          headers=_headers(token))
    assert resp.status_code == 200, resp.text
    assert int(resp.headers["X-SMAHG-Invalid-Values"]) == 1
    values = {a["value"].lower() for a in resp.json()["Event"]["Attribute"]}
    assert "this is not a domain" not in values


def test_no_noise_or_skipped_type_reaches_the_served_event():
    analysis_id = _seed()
    with TestClient(app) as client:
        token = _login(client)
        resp = client.get(f"/api/v1/misp/export?analysis_id={analysis_id}",
                          headers=_headers(token))
    values = {a["value"].lower() for a in resp.json()["Event"]["Attribute"]}
    assert "login.live.com" not in values
    assert "slscr.update.microsoft.com" not in values
    assert "this is not a domain" not in values
    types = {a["type"] for a in resp.json()["Event"]["Attribute"]}
    assert "encoded_blob" not in types


def test_export_can_be_scoped_to_a_sample():
    analysis_id = _seed()
    with TestClient(app) as client:
        token = _login(client)
        with SessionLocal() as db:
            sample = db.get(Sample, db.get(Analysis, analysis_id).sample_id)
            ref = sample.sample_id
        resp = client.get(f"/api/v1/misp/export?sample_ref={ref}", headers=_headers(token))
    assert resp.status_code == 200, resp.text
    event = resp.json()["Event"]
    # The sample's own hashes must be in an event that is *about* the sample.
    assert any(a["comment"] == "sample sha256" for a in event["Attribute"])
    assert "sample" in event["info"]


def test_export_rejects_an_unknown_analysis():
    with TestClient(app) as client:
        token = _login(client)
        resp = client.get("/api/v1/misp/export?analysis_id=99999999",
                          headers=_headers(token))
    assert resp.status_code == 404


def test_export_rejects_an_unknown_tlp_marking():
    with TestClient(app) as client:
        token = _login(client)
        resp = client.get("/api/v1/misp/export?tlp=tlp:chartreuse", headers=_headers(token))
    assert resp.status_code == 400


def test_viewer_cannot_export_an_event():
    with TestClient(app) as client:
        _login(client)  # establishes the schema
        from app.security import hash_password

        name = f"mispviewer{uuid.uuid4().hex[:6]}"
        with SessionLocal() as db:
            db.add(User(username=name, password_hash=hash_password("pw12345678"),
                        role="VIEWER"))
            db.commit()
        vtoken = client.post(
            "/api/v1/auth/login", data={"username": name, "password": "pw12345678"}
        ).json()["access_token"]
        resp = client.get("/api/v1/misp/export", headers=_headers(vtoken))
    assert resp.status_code == 403


def test_the_index_endpoint_reports_the_audit_and_the_corpus_gap():
    _seed()
    with TestClient(app) as client:
        token = _login(client)
        resp = client.get("/api/v1/misp/index", headers=_headers(token))
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["misp_format"] == misp.MISP_FORMAT
    assert body["org"]["uuid"] == misp.MISP_ORG_UUID
    assert body["to_ids_min"] == misp.TO_IDS_MIN
    if pymisp_available:
        audit = body["mapping_audit"]
        assert audit["wrong_category"] == []
        assert audit["unknown_type"] == []
        assert audit["correct"] == audit["total"]
    coverage = body["corpus_coverage"]
    assert "encoded_blob" in coverage["unmapped"], (
        "an IOC type with no MISP mapping must be reported, not silently skipped"
    )
    assert "domain" not in coverage["unmapped"]
