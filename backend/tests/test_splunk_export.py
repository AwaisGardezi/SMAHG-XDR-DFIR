"""The Splunk HEC gate, and the two omissions that have to be explained.

HEC is a transport rather than a document model, and no machine-readable schema
for it exists anywhere — ``splunk-sdk-python`` is a client, not a validator — so
the gate is written from the endpoint contract. That makes these tests the only
thing standing between a plausible-looking payload and one Splunk either rejects
outright or indexes somewhere unusable.

The trap worth the most attention is ``time``: a millisecond value is a perfectly
valid JSON number, so nothing rejects it, and Splunk simply files the event tens
of thousands of years in the future where no time-bounded search will find it.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from app.services import ecs_index, elastic_export as ecs, splunk_export as hec

NOW = datetime(2026, 9, 20, 12, 0, 0, tzinfo=timezone.utc)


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


def _envelope(**kw):
    """A minimal envelope that satisfies the HEC contract on its own."""
    base = {"event": {"hello": "world"}, "time": 1789900000, "sourcetype": "_json"}
    base.update(kw)
    return base


def _build(**kw):
    """``build_events`` with the required ``iocs`` argument supplied."""
    kw.setdefault("iocs", [])
    return hec.build_events(**kw)


# ---------------------------------------------------------------------------
# The audit
# ---------------------------------------------------------------------------


def test_the_envelope_audit_lists_no_unlisted_keys():
    audit = hec.envelope_audit()
    assert audit["unlisted"] == []
    for key in audit["emitted_keys"] + audit["optional_keys"]:
        assert key in audit["allowed_keys"], key
    assert set(audit["required_keys"]) <= set(audit["allowed_keys"])


def test_the_audit_explains_every_omission():
    """'We did not send a host' is only defensible if the reason is visible."""
    omitted = hec.envelope_audit()["omitted"]
    assert set(omitted) == {"index", "host", "fields"}
    for reason in omitted.values():
        assert len(reason) > 40


def test_the_audit_records_that_no_schema_is_published():
    audit = hec.envelope_audit()
    assert "no machine-readable HEC schema exists" in audit["no_schema_published"]


# ---------------------------------------------------------------------------
# Layer A — the envelope
# ---------------------------------------------------------------------------


def test_a_good_envelope_passes_every_layer():
    result = hec.validate_events([_envelope()], check_content=False)
    assert result["ok"] is True, result["errors"]
    for layer in ("envelope", "time", "size", "payload"):
        assert result[layer] == "clean", layer


def test_an_undocumented_top_level_key_is_refused():
    """Whether HEC rejects the batch or ignores the key, both outcomes are bad."""
    result = hec.validate_events([_envelope(hostname="x")], check_content=False)
    assert result["ok"] is False
    assert result["envelope"] == "failed"
    assert any("hostname" in e for e in result["envelope_errors"])


def test_a_missing_event_key_is_refused():
    env = _envelope()
    del env["event"]
    result = hec.validate_events([env], check_content=False)
    assert result["ok"] is False
    assert any("'event'" in e for e in result["envelope_errors"])


def test_every_documented_key_is_accepted():
    env = {
        "event": {"a": 1},
        "time": 1789900000,
        "host": "sandbox-01",
        "source": "smahg:xdr",
        "sourcetype": "_json",
        "index": "malware",
        "fields": {"k": "v"},
    }
    assert hec.validate_events([env], check_content=False)["ok"] is True


def test_a_non_object_envelope_is_refused():
    result = hec.validate_events(["not-an-object"], check_content=False)
    assert result["ok"] is False
    assert any("not an object" in e for e in result["envelope_errors"])


# ---------------------------------------------------------------------------
# Layer B — time
# ---------------------------------------------------------------------------


def test_milliseconds_are_refused_as_seconds():
    """The trap: a valid number that puts the event 56,000 years in the future."""
    result = hec.validate_events([_envelope(time=1789900000000)], check_content=False)
    assert result["ok"] is False
    assert result["time"] == "failed"
    message = " ".join(result["time_errors"])
    assert "milliseconds" in message
    assert "no error reported" in message


def test_the_threshold_is_exactly_between_seconds_and_milliseconds():
    assert hec.MILLISECOND_THRESHOLD == 10**12
    assert hec.validate_events([_envelope(time=10**12 - 1)], check_content=False)["ok"] is True
    assert hec.validate_events([_envelope(time=10**12)], check_content=False)["ok"] is False


def test_a_time_before_the_platform_existed_is_refused():
    result = hec.validate_events([_envelope(time=1)], check_content=False)
    assert result["ok"] is False
    assert any("before this platform existed" in e for e in result["time_errors"])


def test_a_non_numeric_time_is_refused():
    result = hec.validate_events([_envelope(time="1789900000")], check_content=False)
    assert result["ok"] is False
    assert any("expected a number" in e for e in result["time_errors"])


def test_a_boolean_time_is_refused():
    result = hec.validate_events([_envelope(time=True)], check_content=False)
    assert result["ok"] is False
    assert any("expected a number" in e for e in result["time_errors"])


def test_a_missing_time_is_allowed():
    """HEC defaults `time` to ingestion time, which is a real value."""
    env = _envelope()
    del env["time"]
    assert hec.validate_events([env], check_content=False)["ok"] is True


def test_epoch_seconds_is_an_int_without_sub_second_precision():
    assert hec.epoch_seconds(datetime(2026, 9, 20, 12, 0, 0, tzinfo=timezone.utc)) == 1789905600
    assert isinstance(hec.epoch_seconds(datetime(2026, 9, 20, 12, 0, 0, tzinfo=timezone.utc)), int)


def test_epoch_seconds_keeps_sub_second_precision():
    value = hec.epoch_seconds(datetime(2026, 9, 20, 12, 0, 0, 250000, tzinfo=timezone.utc))
    assert isinstance(value, float)
    assert round(value % 1, 3) == 0.25


def test_a_naive_datetime_is_read_as_utc():
    """Every timestamp here is UTC; reinterpreting one as local shifts a timeline."""
    naive = datetime(2026, 9, 20, 12, 0, 0)
    aware = datetime(2026, 9, 20, 12, 0, 0, tzinfo=timezone.utc)
    assert hec.epoch_seconds(naive) == hec.epoch_seconds(aware)


# ---------------------------------------------------------------------------
# Layer C — size
# ---------------------------------------------------------------------------


def test_an_oversize_event_is_refused():
    result = hec.validate_events([_envelope(event={"blob": "x" * 500})], max_bytes=100, check_content=False)
    assert result["ok"] is False
    assert result["size"] == "failed"
    assert "Event field is too large" in " ".join(result["size_errors"])
    assert result["oversize"]


def test_an_event_within_the_limit_is_accepted():
    result = hec.validate_events([_envelope(event={"blob": "x" * 10})], max_bytes=1000, check_content=False)
    assert result["ok"] is True
    assert result["oversize"] == {}


# ---------------------------------------------------------------------------
# Layer D — the payload
# ---------------------------------------------------------------------------


def test_an_empty_payload_is_refused():
    """HEC answers 'No data' for an empty body, so it is a failed request."""
    result = hec.validate_events([], check_content=False)
    assert result["ok"] is False
    assert result["payload"] == "failed"
    assert any("No data" in e for e in result["payload_errors"])


def test_a_newline_in_a_value_does_not_split_the_record():
    """A newline inside a value must not become a second line in the payload.

    This is the property that matters, and it is enforced by the serialiser
    rather than by the gate: ``json.dumps`` escapes a CR or LF inside a string, so
    the layer-D check cannot fire for our own output. The test asserts the
    property directly instead of pretending to exercise an unreachable branch.
    """
    envelopes, _ = _build(detections=[_detection(evidence=["first\nsecond", "third\rfourth"])])
    payload = hec.to_ndjson(envelopes)
    lines = payload.splitlines()
    assert len(lines) == len(envelopes)
    for line in lines:
        parsed = json.loads(line)
        assert "\n" not in json.dumps(parsed, ensure_ascii=False)
    assert hec.validate_events(envelopes, check_content=False)["ok"] is True


# ---------------------------------------------------------------------------
# The build
# ---------------------------------------------------------------------------


def test_time_is_derived_from_the_document_timestamp():
    """The envelope's time and the event's own @timestamp cannot disagree."""
    envelopes, _ = hec.build_events(iocs=[_ioc()], detections=[_detection()])
    for env in envelopes:
        stamp = env["event"]["@timestamp"]
        expected = hec.epoch_seconds(
            datetime.fromisoformat(stamp.replace("Z", "+00:00"))
        )
        assert env["time"] == expected


def test_index_and_host_are_omitted_unless_asked_for():
    envelopes, _ = _build(detections=[_detection()])
    assert "index" not in envelopes[0]
    assert "host" not in envelopes[0]


def test_index_and_host_are_sent_when_supplied():
    envelopes, report = _build(detections=[_detection()], index="malware", host="sandbox-01")
    assert envelopes[0]["index"] == "malware"
    assert envelopes[0]["host"] == "sandbox-01"
    assert report["index"] == "malware"
    assert report["host"] == "sandbox-01"


def test_the_payload_is_one_event_per_line():
    envelopes, report = _build(iocs=[_ioc()], detections=[_detection()])
    payload = hec.to_ndjson(envelopes)
    lines = payload.splitlines()
    assert len(lines) == len(envelopes) == report["envelopes"]
    assert payload.endswith("\n")
    for line in lines:
        assert isinstance(json.loads(line), dict)


def test_no_fields_key_is_emitted():
    """The documented constraint is that `fields` needs `sourcetype`; emitting none sidesteps it."""
    envelopes, _ = _build(detections=[_detection()])
    assert "fields" not in envelopes[0]
    assert envelopes[0]["sourcetype"] == hec.SOURCETYPE


def test_build_events_shares_the_ecs_document():
    """Splunk and Elasticsearch must see identical field names for one finding."""
    kwargs = dict(detections=[_detection()], iocs=[_ioc()])
    documents, _ = ecs.build_documents(**kwargs)
    envelopes, _ = _build(**kwargs)
    assert [env["event"] for env in envelopes] == documents


def test_a_real_export_passes_both_gates():
    envelopes, report = hec.build_events(
        iocs=[_ioc()], detections=[_detection()], observations=[]
    )
    result = hec.validate_events(envelopes)
    assert result["ok"] is True, result["errors"]
    assert result["content"]["ok"] is True
    assert report["envelopes"] > 0


def test_the_content_gate_runs_over_the_event_payloads():
    """An HEC envelope around an invalid document is still an invalid document."""
    bad = {"event": {"event.kind": "alert"}, "time": 1789900000}
    result = hec.validate_events([bad], check_content=False)
    assert result["ok"] is True  # the envelope itself is fine
    result = hec.validate_events([bad])
    assert result["ok"] is False
    assert any("@timestamp" in e for e in result["content_errors"])


def test_the_content_gate_can_be_skipped():
    bad = {"event": {"event.kind": "alert"}, "time": 1789900000}
    result = hec.validate_events([bad], check_content=False)
    assert result["content"] is None
    assert result["content_errors"] == []
    assert result["ok"] is True


@pytest.mark.parametrize("kind", ["detection", "indicator"])
def test_every_built_kind_survives_both_gates(kind):
    kwargs = {
        "detection": dict(detections=[_detection()]),
        "indicator": dict(iocs=[_ioc()]),
    }[kind]
    envelopes, _ = _build(**kwargs)
    assert hec.validate_events(envelopes)["ok"] is True


def test_the_sourcetype_is_the_one_that_makes_json_searchable():
    """`_json` is Splunk's built-in; a custom sourcetype would need a KV_MODE stanza."""
    assert hec.SOURCETYPE == "_json"
    assert ecs_index.is_known("ecs.version")  # the shared document is still ECS
