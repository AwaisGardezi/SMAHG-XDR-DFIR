"""The ECS reference index, and the four answers the exporter relies on.

ECS is a schema rather than a file format, so there is no parser to delegate
"is this valid ECS?" to. The published schema is the authority, and this module
is what reads it. These tests pin the answers the exporter depends on — the
required set, the two spellings of a closed vocabulary, and the difference
between "no declared index length" and "a declared length of zero".

The last test is the one that matters most in practice: the index is an optional
build artifact, so a checkout without it must degrade rather than take the API
down.
"""
from __future__ import annotations

import json

import pytest

from app.services import ecs_index


def test_the_index_is_present_and_pinned():
    assert ecs_index.is_available(), "run infrastructure/build_ecs_index.py"
    prov = ecs_index.provenance()
    assert prov["ecs_version"] == ecs_index.ECS_VERSION
    assert prov["generator"] == "infrastructure/build_ecs_index.py"
    # A provenance block without the source digest cannot be re-derived, which
    # is the whole point of recording it.
    assert len(prov["source_sha256"]) == 64
    assert prov["field_count"] > 2000


def test_the_schema_marks_exactly_two_fields_required():
    # Read from the schema rather than restated: this is the only hard,
    # machine-readable constraint in ECS.
    assert ecs_index.required_fields() == ["@timestamp", "ecs.version"]


def test_required_fields_are_themselves_known_fields():
    for name in ecs_index.required_fields():
        assert ecs_index.is_known(name), name


def test_every_field_entry_declares_a_type():
    missing = [k for k, v in ecs_index.fields().items() if not v.get("type")]
    assert missing == []


def test_known_and_unknown_fields():
    assert ecs_index.is_known("event.category")
    assert ecs_index.is_known("threat.indicator.file.hash.sha256")
    # A near miss is not a field: this is the check that stops a typo reaching a
    # dynamic mapping nobody can interpret.
    assert not ecs_index.is_known("event.categories")
    assert not ecs_index.is_known("smahg.whatever")


def test_ignore_above_is_the_declared_limit_and_none_when_absent():
    assert ecs_index.ignore_above("file.path") == 1024
    assert ecs_index.ignore_above("event.url") == 2083
    # `None` means "declares no limit", which is not the same as zero.
    assert ecs_index.ignore_above("process.command_line") is None
    assert ecs_index.ignore_above("event.severity") is None


def test_a_wildcard_field_is_not_length_limited():
    assert ecs_index.type_of("process.command_line") == "wildcard"
    assert not ecs_index.is_length_limited("process.command_line")
    assert ecs_index.is_length_limited("file.path")


def test_a_field_with_no_ignore_above_is_not_length_limited():
    # `long` and `float` carry no length; nor does a keyword that declares none.
    assert ecs_index.type_of("event.severity") == "long"
    assert not ecs_index.is_length_limited("event.severity")


def test_vocabulary_reads_expected_values_too():
    """ECS uses two spellings for a closed vocabulary, and both are closed.

    ``event.*`` uses ``allowed_values``; ``threat.indicator.type`` uses
    ``expected_values``. Checking only the first reported the latter as an open
    field — wrong in the direction that matters, because its values still have to
    come from the list.
    """
    assert "ipv4-addr" in ecs_index.vocabulary("threat.indicator.type")
    assert "alert" in ecs_index.vocabulary("event.kind")
    assert ecs_index.expected_values("threat.indicator.type") != []
    assert ecs_index.allowed_values("threat.indicator.type") == []


def test_expected_types_links_the_two_enums():
    assert ecs_index.expected_types("malware") == ["info"]
    assert ecs_index.expected_types("threat") == ["indicator"]
    # The pairing is not uniform, which is the reason it is carried at all.
    assert "info" not in ecs_index.expected_types("registry")
    # An unknown category is unconstrained, not forbidden.
    assert ecs_index.expected_types("not-a-category") == []


def test_categories_for_is_the_inverse():
    assert ecs_index.categories_for("indicator") == ["threat"]
    assert "malware" in ecs_index.categories_for("info")
    assert "registry" not in ecs_index.categories_for("info")
    assert ecs_index.categories_for("not-a-type") == []


def test_unknown_fields_dedupes_and_sorts():
    assert ecs_index.unknown_fields(["b", "a", "b", "event.kind"]) == ["a", "b"]
    assert ecs_index.unknown_fields([]) == []


def test_the_index_artifact_is_internally_consistent():
    """Invariants of the built file, checked without needing the upstream YAML.

    The raw ``ecs_flat.yml`` lives under an ignored ``_``-prefixed directory, so
    it is absent in CI — these assertions are what remains checkable.
    """
    index = ecs_index.load()
    fields = index["fields"]
    # `expected_types` is keyed by category, and every key must be a category the
    # schema itself allows — otherwise the pairing table describes a category
    # that does not exist.
    categories = set(ecs_index.allowed_values("event.category"))
    for key in (fields["event.category"].get("expected_types") or {}):
        assert key in categories, key
    assert set(index["required"]) <= set(fields)
    assert index["provenance"]["field_count"] == len(fields)


def test_the_index_file_is_valid_json_on_disk():
    raw = ecs_index._INDEX_PATH.read_text(encoding="utf-8")
    assert json.loads(raw)["provenance"]["ecs_version"] == ecs_index.ECS_VERSION


def test_a_missing_index_degrades_rather_than_raising(monkeypatch, tmp_path):
    """The index is optional, so a partial checkout must not take the API down."""
    monkeypatch.setattr(ecs_index, "_INDEX_PATH", tmp_path / "absent.json")
    ecs_index.load.cache_clear()
    try:
        assert ecs_index.is_available() is False
        assert ecs_index.provenance() == {}
        assert ecs_index.fields() == {}
        assert ecs_index.required_fields() == []
        assert ecs_index.fieldsets() == []
        assert ecs_index.field("event.kind") is None
        assert ecs_index.type_of("event.kind") is None
        assert ecs_index.ignore_above("event.kind") is None
        assert ecs_index.is_length_limited("event.kind") is False
        assert ecs_index.allowed_values("event.kind") == []
        assert ecs_index.expected_types("malware") == []
        assert ecs_index.categories_for("info") == []
        assert ecs_index.multi_fields("event.kind") == []
        # With no schema, every field is unknown — which is the honest answer
        # rather than "everything is fine".
        assert ecs_index.unknown_fields(["event.kind"]) == ["event.kind"]
    finally:
        ecs_index.load.cache_clear()
    # The cache is empty, so the next caller re-reads the real path — which
    # monkeypatch has not restored yet at this point, so asserting `is_available`
    # here would be testing monkeypatch's teardown order rather than this module.
    assert ecs_index.load.cache_info().currsize == 0


def test_a_corrupt_index_degrades_rather_than_raising(monkeypatch, tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    monkeypatch.setattr(ecs_index, "_INDEX_PATH", bad)
    ecs_index.load.cache_clear()
    try:
        assert ecs_index.is_available() is False
        assert ecs_index.required_fields() == []
    finally:
        ecs_index.load.cache_clear()


def test_fieldset_of_falls_back_to_the_first_segment(monkeypatch):
    assert ecs_index.fieldset_of("event.category") == "event"
    assert ecs_index.fieldset_of("threat.indicator.ip") == "threat"
    monkeypatch.setattr(ecs_index, "_INDEX_PATH", ecs_index._INDEX_PATH.parent / "absent.json")
    ecs_index.load.cache_clear()
    try:
        # With no schema there is no recorded fieldset, so the name decides.
        assert ecs_index.fieldset_of("event.category") == "event"
    finally:
        ecs_index.load.cache_clear()
