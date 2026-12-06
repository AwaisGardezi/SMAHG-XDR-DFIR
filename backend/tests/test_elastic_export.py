"""The Elastic ECS gate, and the mapping decisions the schema forced.

ECS is a schema, not a file format, so there is no parser to delegate to and no
error to observe: a document that breaks a rule is stored, and the field is
either invisible to search or mapped as something nobody can interpret. Every
test here is one of those silent failures turned into a loud one.

The two that would be easy to get wrong and impossible to notice are
``ignore_above`` — a value longer than its field's declared length is stored but
**not indexed**, with no error anywhere — and the category/type pairing, which
the schema states and which is not uniform.
"""
from __future__ import annotations

from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from app.services import attack_index, ecs_index, elastic_export as ecs

NOW = datetime(2026, 9, 20, 12, 0, 0, tzinfo=timezone.utc)


# ---------------------------------------------------------------------------
# Stubs
# ---------------------------------------------------------------------------


def _ioc(**kw):
    base = dict(
        id=1,
        analysis_id=1,
        type="ip",
        value="93.184.216.34",
        score=55.0,
        filtered=False,
        first_seen=NOW,
        source="strings",
        provider="",
    )
    base.update(kw)
    return SimpleNamespace(**base)


def _detection(**kw):
    base = dict(
        detection_id="DET-1",
        analysis_id=1,
        name="Registry Run Key Persistence",
        severity="HIGH",
        tactic="Persistence",
        technique_id="T1547.001",
        confidence=0.8,
        evidence=["reg_set: Run -> payload.exe"],
        created_at=NOW,
    )
    base.update(kw)
    return SimpleNamespace(**base)


def _yara(**kw):
    base = dict(
        rule_name="MAL_Example",
        analysis_id=1,
        severity="CRITICAL",
        family="emotet",
        description="Example rule",
        matched_strings=["$a"],
        created_at=NOW,
    )
    base.update(kw)
    return SimpleNamespace(**base)


def _observation(**kw):
    base = dict(
        analysis_id=1,
        technique_id="T1055",
        tactic="Defense Evasion",
        technique_name="Process Injection",
        confidence=0.6,
        evidence=["CreateRemoteThread"],
        source="behavior",
        timestamp=NOW,
    )
    base.update(kw)
    return SimpleNamespace(**base)


def _build(**kw):
    kw.setdefault("iocs", [])
    return ecs.build_documents(**kw)


# ---------------------------------------------------------------------------
# The audit: the tables this exporter is built from
# ---------------------------------------------------------------------------


def test_the_field_audit_is_clean():
    """Every field the exporter can emit is a field ECS defines.

    This is what keeps the mapping tables honest: a typo here would otherwise
    only show up as an uninterpretable keyword in someone's index.
    """
    audit = ecs.field_audit()
    assert audit["available"] is True
    assert audit["unlisted"] == []
    assert audit["emitted_count"] > 30
    assert audit["required"] == ["@timestamp", "ecs.version"]


def test_every_indicator_mapping_targets_a_real_field():
    for ioc_type, (field, _stix) in ecs.INDICATOR_FIELDS.items():
        assert ecs_index.is_known(field), f"{ioc_type} -> {field}"


def test_every_indicator_stix_type_is_in_the_schema_vocabulary():
    """``threat.indicator.type`` is a closed vocabulary, taken from STIX."""
    vocabulary = ecs_index.vocabulary("threat.indicator.type")
    assert vocabulary, "the schema stopped publishing threat.indicator.type"
    for ioc_type, (_field, stix) in ecs.INDICATOR_FIELDS.items():
        # `ip` and `network_endpoint` are resolved from the value's version, so
        # both IPv4 and IPv6 have to be sanctioned.
        if stix in ("ipv4-addr", "ipv6-addr"):
            assert "ipv4-addr" in vocabulary and "ipv6-addr" in vocabulary
        else:
            assert stix in vocabulary, f"{ioc_type} -> {stix}"


def test_every_category_type_pair_is_sanctioned_by_the_schema():
    """The pairing is derived, and this proves it — a guess would not survive."""
    pairs = {
        "detection": (ecs.CATEGORY_DETECTION, ecs.event_type_for(ecs.CATEGORY_DETECTION, ecs.PREFERRED_TYPE)),
        "yara": (ecs.CATEGORY_YARA, ecs.event_type_for(ecs.CATEGORY_YARA, ecs.PREFERRED_TYPE)),
        "indicator": (ecs.CATEGORY_INDICATOR, ecs.event_type_for(ecs.CATEGORY_INDICATOR, ecs.INDICATOR_TYPE)),
        "observation": (ecs.CATEGORY_OBSERVATION, ecs.event_type_for(ecs.CATEGORY_OBSERVATION, ecs.PREFERRED_TYPE)),
    }
    for label, (category, event_type) in pairs.items():
        assert category in ecs_index.vocabulary("event.category"), label
        assert event_type in ecs_index.expected_types(category), label


def test_the_kind_of_every_builder_is_a_sanctioned_kind():
    kinds = ecs_index.vocabulary("event.kind")
    for kind in (ecs.KIND_ALERT, ecs.KIND_ENRICHMENT, ecs.KIND_EVENT):
        assert kind in kinds
    # And the one value we must never emit is still in the vocabulary, which is
    # why the gate refuses it rather than relying on it being unlisted.
    assert "signal" in kinds
    assert ecs.RESERVED_KINDS == ("signal",)


def test_severity_mapping_is_monotonic_and_lands_in_its_band():
    ordered = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    values = [ecs.SEVERITY_MAP[name] for name in ordered]
    assert values == sorted(values)
    assert len(set(values)) == len(values)
    for name, value in ecs.SEVERITY_MAP.items():
        if name in ecs.SEVERITY_BANDS:
            low, high = ecs.SEVERITY_BANDS[name]
            assert low <= value <= high, name


def test_an_unrecognised_severity_is_not_guessed():
    assert ecs.severity_for("banana") is None
    assert ecs.severity_for(None) is None
    assert ecs.severity_for("high") == ecs.SEVERITY_MAP["HIGH"]


# ---------------------------------------------------------------------------
# The gate
# ---------------------------------------------------------------------------


def _valid_document() -> dict:
    docs, _ = _build(detections=[_detection()])
    return docs[0]


def test_a_good_document_passes_every_layer():
    result = ecs.validate_documents([_valid_document()])
    assert result["ok"] is True, result["errors"]
    for layer in ("required", "fields", "vocabulary", "types"):
        assert result[layer] == "clean", layer


def test_a_missing_required_field_is_caught():
    doc = _valid_document()
    del doc["ecs.version"]
    result = ecs.validate_documents([doc])
    assert result["ok"] is False
    assert result["required"] == "failed"
    assert any("ecs.version" in e for e in result["required_errors"])


def test_an_unknown_field_is_caught():
    doc = _valid_document()
    doc["event.categories"] = ["intrusion_detection"]  # a plausible typo
    result = ecs.validate_documents([doc])
    assert result["ok"] is False
    assert result["fields"] == "failed"
    assert any("event.categories" in e for e in result["field_errors"])


def test_the_reserved_kind_is_refused():
    """ECS reserves ``event.kind: signal`` for Kibana; a pipeline must not emit it."""
    doc = _valid_document()
    doc["event.kind"] = "signal"
    result = ecs.validate_documents([doc])
    assert result["ok"] is False
    assert any("reserved" in e for e in result["vocabulary_errors"])


def test_an_out_of_vocabulary_category_is_caught():
    doc = _valid_document()
    doc["event.category"] = ["not_a_category"]
    result = ecs.validate_documents([doc])
    assert result["ok"] is False
    assert any("not_a_category" in e for e in result["vocabulary_errors"])


def test_an_out_of_vocabulary_indicator_type_is_caught():
    doc = _valid_document()
    doc["threat.indicator.type"] = "domain"  # the STIX value is `domain-name`
    result = ecs.validate_documents([doc])
    assert result["ok"] is False
    assert any("threat.indicator.type" in e for e in result["vocabulary_errors"])


def test_a_category_type_mismatch_is_caught_and_explained():
    """`registry` sanctions no `info`, so the pair is refused."""
    doc = _valid_document()
    doc["event.category"] = ["registry"]
    doc["event.type"] = ["info"]
    result = ecs.validate_documents([doc])
    assert result["ok"] is False
    message = " ".join(result["vocabulary_errors"])
    assert "registry" in message
    # Naming what would have accepted it is what makes this actionable.
    assert "belongs to" in message


def test_a_wrong_value_type_is_caught():
    doc = _valid_document()
    doc["event.severity"] = "HIGH"  # the schema declares `long`
    result = ecs.validate_documents([doc])
    assert result["ok"] is False
    assert result["types"] == "failed"
    assert any("event.severity" in e for e in result["type_errors"])


def test_a_boolean_is_not_a_number():
    doc = _valid_document()
    doc["event.severity"] = True  # bool is a subclass of int, and is not a long
    result = ecs.validate_documents([doc])
    assert result["ok"] is False
    assert any("event.severity" in e for e in result["type_errors"])


def test_a_list_satisfies_a_scalar_field():
    """Every ECS field is multi-valued, so an array of the right type is valid."""
    doc = _valid_document()
    doc["event.severity"] = [47, 73]
    assert ecs.validate_documents([doc])["ok"] is True


def test_data_stream_must_be_constant():
    """`data_stream.*` are constant_keyword: a second value fails ingest."""
    first = _valid_document()
    second = _valid_document()
    second["data_stream.dataset"] = "something.else"
    result = ecs.validate_documents([first, second])
    assert result["ok"] is False
    assert any("constant_keyword" in e for e in result["type_errors"])


def test_an_over_long_value_is_reported_but_does_not_fail_the_gate():
    """Stored but not indexed — the failure mode with no error anywhere.

    Refusing the export would be a worse trade than shipping it and saying so,
    and truncating to fit would put a value on the wire that was never observed.
    """
    long_name = "A" * 2000
    docs, report = _build(detections=[_detection(name=long_name)])
    result = ecs.validate_documents(docs)
    assert result["ok"] is True
    assert result["unindexed_count"] > 0
    assert result["unindexed_values"]["rule.name"] == 1
    # And the build report carries the same measurement, so the header can be
    # filled even when validation is not run.
    assert report["unindexed_values"]["rule.name"] == 1


def test_a_value_under_the_limit_is_not_reported():
    docs, _ = _build(detections=[_detection(name="short")])
    assert ecs.validate_documents(docs)["unindexed_count"] == 0


def test_an_empty_export_validates():
    """Nothing to validate is not a violation — the router reports it separately."""
    result = ecs.validate_documents([])
    assert result["ok"] is True
    assert result["documents"] == 0


# ---------------------------------------------------------------------------
# The build: mapping decisions
# ---------------------------------------------------------------------------


def test_a_detection_is_an_alert_under_intrusion_detection():
    docs, _ = _build(detections=[_detection()])
    doc = docs[0]
    assert doc["event.kind"] == "alert"
    assert doc["event.category"] == ["intrusion_detection"]
    assert doc["event.type"] == ["info"]
    assert doc["event.severity"] == ecs.SEVERITY_MAP["HIGH"]
    assert doc["rule.id"] == "DET-1"
    assert doc["event.id"] == "DET-1"


def test_a_yara_match_is_an_alert_under_malware():
    docs, _ = _build(yara_matches=[_yara()])
    doc = docs[0]
    assert doc["event.kind"] == "alert"
    assert doc["event.category"] == ["malware"]
    assert doc["event.severity"] == ecs.SEVERITY_MAP["CRITICAL"]
    assert doc["threat.software.name"] == "emotet"


def test_an_indicator_is_enrichment_under_threat():
    docs, _ = _build(iocs=[_ioc()])
    doc = docs[0]
    assert doc["event.kind"] == "enrichment"
    assert doc["event.category"] == ["threat"]
    assert doc["event.type"] == ["indicator"]
    assert doc["threat.indicator.ip"] == "93.184.216.34"
    assert doc["threat.indicator.type"] == "ipv4-addr"


def test_an_observation_is_an_event_not_an_alert():
    docs, _ = _build(observations=[_observation()])
    doc = docs[0]
    assert doc["event.kind"] == "event"
    assert doc["event.category"] == ["intrusion_detection"]


def test_an_ipv6_indicator_gets_the_ipv6_stix_type():
    docs, _ = _build(iocs=[_ioc(type="ip", value="2606:4700:4700::1111")])
    assert docs[0]["threat.indicator.type"] == "ipv6-addr"


def test_network_endpoint_splits_host_and_port():
    """Regression: the generic address check rejected every endpoint.

    ``network_endpoint`` values are ``host:port`` pairs. Parsing one as an
    address fails for all of them, which silently dropped 27 indicators from the
    live corpus before this was fixed.
    """
    docs, report = _build(iocs=[_ioc(type="network_endpoint", value="40.84.97.4:443")])
    assert report["invalid_values"] == {}
    assert docs[0]["threat.indicator.ip"] == "40.84.97.4"
    assert docs[0]["threat.indicator.port"] == 443
    assert docs[0]["threat.indicator.type"] == "ipv4-addr"


def test_a_bracketed_ipv6_endpoint_is_split_correctly():
    docs, _ = _build(iocs=[_ioc(type="network_endpoint", value="[2606:4700::1]:8443")])
    assert docs[0]["threat.indicator.ip"] == "2606:4700::1"
    assert docs[0]["threat.indicator.port"] == 8443


def test_an_out_of_range_port_is_refused():
    docs, report = _build(iocs=[_ioc(type="network_endpoint", value="1.2.3.4:99999")])
    assert docs == []
    assert report["invalid_values"]["network_endpoint"] == 1


def test_a_named_endpoint_is_filed_as_a_domain_with_a_port():
    """A schema gap must not cost a real observable.

    ``threat.indicator`` has no hostname field, so a named endpoint is filed the
    same way a bare ``domain`` indicator already is — and the two must agree, or
    ``c2.badhost.net`` and ``c2.badhost.net:8443`` would be treated differently
    for no reason a caller could predict.
    """
    docs, report = _build(iocs=[_ioc(type="network_endpoint", value="c2.badhost.net:8443")])
    assert report["invalid_values"] == {}
    assert docs[0]["threat.indicator.url.domain"] == "c2.badhost.net"
    assert docs[0]["threat.indicator.port"] == 8443
    assert docs[0]["threat.indicator.type"] == "domain-name"


def test_an_endpoint_with_no_host_is_refused():
    docs, report = _build(iocs=[_ioc(type="network_endpoint", value=":443")])
    assert docs == []
    assert report["invalid_values"]["network_endpoint"] == 1
    assert report["invalid_examples"]


def test_an_unmapped_type_is_skipped_not_called_invalid():
    """Two different problems must not share one number.

    ``skipped_types`` means "no ECS field means what this type is" and needs a
    mapping; ``invalid_values`` means "the value is not what its type claims" and
    needs the extractor to stop producing it. Collapsing them would make a single
    header mean two things.
    """
    docs, report = _build(iocs=[_ioc(type="something_new", value="whatever")])
    assert docs == []
    assert report["skipped_types"] == {"something_new": 1}
    assert report["invalid_values"] == {}
    assert ecs.is_mapped_type("something_new") is False
    assert ecs.is_mapped_type("ip") is True
    assert ecs.is_mapped_type("command") is True


def test_a_type_with_no_threat_indicator_field_is_filed_in_labels():
    """ECS has no field meaning what a command line is, so it goes in `labels`."""
    docs, report = _build(iocs=[_ioc(type="command", value="powershell -enc AAAA")])
    doc = docs[0]
    assert report["custom_filed"] == 1
    assert doc["labels"]["smahg.indicator.command"] == "powershell -enc AAAA"
    # Filed, but not under `threat.*` — and the type says so honestly.
    assert doc["threat.indicator.type"] == "artifact"


def test_noise_is_filtered_by_the_shared_predicate():
    """The same predicate STIX, MISP and CEF call, so they cannot disagree."""
    docs, report = _build(iocs=[_ioc(value="192.168.1.10")])
    assert docs == []
    assert report["excluded_noise"] == 1


def test_an_already_filtered_indicator_is_excluded_by_value():
    docs, report = _build(
        iocs=[_ioc(value="93.184.216.34")],
        filtered_values=[("ip", "93.184.216.34")],
    )
    assert docs == []
    assert report["excluded_filtered"] == 1


def test_duplicate_indicators_are_merged():
    docs, report = _build(iocs=[_ioc(), _ioc(id=2), _ioc(id=3)])
    assert len(docs) == 1
    assert report["merged"] == 2


def test_an_observation_a_detection_covers_is_folded():
    docs, report = _build(
        detections=[_detection(technique_id="T1055")],
        observations=[_observation(technique_id="T1055")],
    )
    assert report["folded_observations"] == 1
    assert [d["event.kind"] for d in docs] == ["alert"]


def test_an_observation_uses_the_release_name_not_the_stored_one():
    docs, _ = _build(observations=[_observation(technique_id="T1055", technique_name="STALE NAME")])
    assert docs[0]["threat.technique.name"] != "STALE NAME"
    assert docs[0]["threat.technique.name"]


def test_an_unknown_technique_is_not_emitted_as_attack():
    docs, report = _build(observations=[_observation(technique_id="T9999")])
    assert "threat.technique.id" not in docs[0]
    assert report["unmapped_techniques"] == ["T9999"]


def test_the_attack_tactic_id_is_derived_from_the_release():
    """ECS wants ``TA0006``, not the shortname or the display name.

    Derived from the release's own ``external_references`` rather than mapped by
    hand, and resolved from a *display* name — which is what the stored column
    holds — so the two forms cannot drift apart.
    """
    assert attack_index.tactic_id("credential-access") == "TA0006"
    assert attack_index.tactic_id("Credential Access") == "TA0006"
    assert attack_index.tactic_id("not-a-tactic") is None

    docs, _ = _build(observations=[_observation(technique_id="T1555", tactic="Credential Access")])
    assert docs[0]["threat.tactic.name"] == ["Credential Access"]
    assert docs[0]["threat.tactic.id"] == ["TA0006"]


def test_a_tactic_the_index_cannot_resolve_is_omitted_rather_than_guessed(monkeypatch):
    """An index built before tactic ids were carried must not produce a fake one."""
    monkeypatch.setattr(attack_index, "tactic_id", lambda _short: None)
    docs, _ = _build(observations=[_observation(technique_id="T1555", tactic="Credential Access")])
    assert "threat.tactic.id" not in docs[0]
    # The name is still there, so the document is useful rather than empty.
    assert docs[0]["threat.tactic.name"] == ["Credential Access"]


def test_the_sample_is_identified_without_claiming_a_file_hash():
    """The sample's hash must not sit in the field that means "the file this is about"."""
    docs, _ = _build(
        iocs=[_ioc(type="hash_sha256", value="a" * 64)],
        sample_hashes={"sha256": "b" * 64, "md5": "c" * 32, "sha1": "d" * 40, "filename": "evil.exe"},
    )
    doc = docs[0]
    assert doc["file.hash.sha256" if "file.hash.sha256" in doc else "threat.indicator.file.hash.sha256"] == "a" * 64
    assert "b" * 64 in doc["related.hash"]
    assert doc["labels"]["smahg.sample.filename"] == "evil.exe"
    assert doc["labels"]["smahg.sample.md5"] == "c" * 32


def test_a_defaulted_timestamp_is_counted():
    """A timestamp this platform did not observe must not look like one it did."""
    docs, report = _build(detections=[_detection(created_at=None)], timestamp=None)
    assert "@timestamp" in docs[0]
    assert report["timestamp_defaulted"] == 1


def test_kinds_restricts_what_is_built():
    docs, report = _build(
        iocs=[_ioc()],
        detections=[_detection()],
        kinds={ecs.CATEGORY_DETECTION},
    )
    assert [d["event.category"] for d in docs] == [["intrusion_detection"]]
    assert ecs.CATEGORY_INDICATOR in report["skipped_kinds"]


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------


def test_documents_are_deterministically_ordered():
    kwargs = dict(
        iocs=[_ioc(), _ioc(id=2, type="domain", value="evil.example.com")],
        detections=[_detection()],
        yara_matches=[_yara()],
    )
    first, _ = ecs.build_documents(**kwargs)
    second, _ = ecs.build_documents(**kwargs)
    assert first == second


def test_to_ndjson_is_one_document_per_line():
    docs, _ = _build(detections=[_detection()], iocs=[_ioc()])
    payload = ecs.to_ndjson(docs)
    lines = payload.splitlines()
    assert len(lines) == len(docs)
    assert payload.endswith("\n")
    import json

    for line in lines:
        assert isinstance(json.loads(line), dict)


def test_to_ndjson_does_not_emit_a_bulk_action_line():
    """The index name is the caller's decision, not the exporter's."""
    docs, _ = _build(detections=[_detection()])
    import json

    parsed = json.loads(ecs.to_ndjson(docs).splitlines()[0])
    assert "index" not in parsed
    assert parsed["event.kind"] == "alert"


@pytest.mark.parametrize("kind", ["alert", "enrichment", "event"])
def test_every_built_kind_survives_the_gate(kind):
    builders = {
        "alert": lambda: dict(detections=[_detection()]),
        "enrichment": lambda: dict(iocs=[_ioc()]),
        "event": lambda: dict(observations=[_observation()]),
    }
    docs, _ = _build(**builders[kind]())
    assert docs[0]["event.kind"] == kind
    assert ecs.validate_documents(docs)["ok"] is True
