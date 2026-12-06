"""Tests for detection-as-code (`services/detections.py`) and its export endpoint.

The module's whole promise is that an emitted rule is *deployable*: it parses in
the engine that will read it, it fires on the behaviour it was derived from, and
it stays quiet on everything else in the run. These tests pin that promise —
including the two defects that made the validation necessary in the first place:

  * rule text assembled by string concatenation produced YAML that would not
    parse whenever a detection name contained a colon;
  * ``CommandLine|contains`` was set to the *entire* observed command line, so
    the rule matched one invocation and nothing else — a signature wearing a
    behavioural rule's clothes.
"""
from __future__ import annotations

import uuid

import yaml
from fastapi.testclient import TestClient

from app.database import Base, SessionLocal, engine
from app.main import app
from app.models import Analysis, AttackObservation, BehaviorEvent, IOC, Sample, SandboxRun, YARAMatch
from app.services import detections, sigma_rules
from app.services.behavior_rules import All, DetectionRule, EventSpec, Field


# ---------------------------------------------------------------------------
# Fixtures / helpers
# ---------------------------------------------------------------------------

def _event(event_type: str, process: str, command_line: str, target: str = "", **kw) -> dict:
    return {
        "event_type": event_type,
        "source": "sandbox",
        "process": process,
        "command_line": command_line,
        "target": target,
        "detail": {},
        "timestamp": "2026-09-18T12:00:00+00:00",
        **kw,
    }


def _encoded_powershell(command_line: str) -> dict:
    return _event("process_created", "powershell.exe", command_line)


def _detection(events: list[dict], **kw) -> dict:
    base = {
        "detection_id": "EXEC_POWERSHELL_ENCODED",
        "name": "Encoded / Obfuscated PowerShell Execution",
        "description": "PowerShell launched with an encoded command.",
        "severity": "HIGH",
        "technique_id": "T1059.001",
        "events": events,
    }
    base.update(kw)
    return base


def _generate(**kw):
    params = {
        "sample_id": "sample-abc123",
        "filename": "invoice.exe",
        "iocs": [],
        "detections": [],
        "attacks": [],
        "yara_matches": [],
        "events": [],
    }
    params.update(kw)
    return detections.generate(**params)


# ---------------------------------------------------------------------------
# Round-trip validation
# ---------------------------------------------------------------------------

def test_generated_sigma_is_parseable_yaml_even_with_a_colon_in_the_name():
    """The old string-concatenation builder broke on any colon in a title.

    A detection named "Process Injection: T1055" is entirely ordinary, and it
    used to emit YAML that no parser — including our own engine — could read.
    """
    positives = [_encoded_powershell("powershell.exe -nop -enc SQBFAFgA")]
    bundle = _generate(
        detections=[_detection(positives, name="Process Injection: T1055 (CreateRemoteThread)")],
        events=positives,
    )

    text = bundle["sigma"]
    assert text, "a provable rule should have been emitted"
    document = yaml.safe_load(text)  # must not raise
    assert document["title"] == "Process Injection: T1055 (CreateRemoteThread)"
    # The description is also free text and carries the em-dash separator.
    assert "invoice.exe" in document["description"]
    assert document["tags"] == ["attack.t1059.001"]
    assert document["level"] == "high"


def test_generated_sigma_fires_on_its_positives_and_stays_quiet_on_the_run():
    positives = [
        _encoded_powershell("powershell.exe -nop -w hidden -enc SQBFAFgA"),
        _encoded_powershell("powershell.exe -nop -enc SQBFAFgA"),
    ]
    run = positives + [
        # Same process, no encoding switch — the rule must not fire on it.
        _event("process_created", "powershell.exe", "powershell.exe -File C:\\Windows\\Temp\\run.ps1"),
        _event("process_created", "explorer.exe", "explorer.exe"),
    ]
    bundle = _generate(detections=[_detection(positives)], events=run)

    validation = bundle["meta"]["sigma_validation"]
    assert len(validation) == 1
    assert validation[0]["ok"] is True
    assert validation[0]["matched_positives"] == 2
    assert validation[0]["false_positives"] == 0
    assert bundle["meta"]["counts"]["sigma_proven"] == 1
    assert bundle["meta"]["counts"]["sigma_withheld"] == 0


def test_a_rule_that_would_match_unrelated_events_is_withheld():
    """The check an analyst would otherwise only discover in production.

    The evidence carries no command line, so the only rule the generator can
    build is structural — and that rule also matches a benign PowerShell launch
    in the same run. Emitting it would ship a false positive, so it is dropped
    and the reason is reported.
    """
    positives = [_event("process_created", "powershell.exe", "")]
    run = positives + [
        _event("process_created", "powershell.exe", "powershell.exe -File benign.ps1")
    ]
    bundle = _generate(detections=[_detection(positives)], events=run)

    assert bundle["sigma"] == ""
    assert bundle["meta"]["counts"]["sigma_proven"] == 0
    assert bundle["meta"]["counts"]["sigma_withheld"] == 1
    record = bundle["meta"]["sigma_validation"][0]
    assert record["ok"] is False
    assert "reason" in record


def test_rule_is_withheld_when_the_evidence_is_not_coherent():
    """Mixed evidence (process + network) cannot become one coherent rule."""
    positives = [
        _encoded_powershell("powershell.exe -enc SQBFAFgA"),
        _event("network_connect", "powershell.exe", "powershell.exe -enc SQBFAFgA", target="203.0.113.7:4444"),
    ]
    bundle = _generate(detections=[_detection(positives)], events=positives)

    assert bundle["sigma"] == ""
    assert bundle["meta"]["counts"]["sigma_withheld"] == 1


def test_detection_without_evidence_emits_nothing():
    bundle = _generate(detections=[_detection([])])
    assert bundle["sigma"] == ""
    assert bundle["meta"]["counts"]["sigma_withheld"] == 1


def test_validate_sigma_rejects_text_that_does_not_parse():
    result = detections.validate_sigma("this: is: not: a rule", [], [])
    assert result["parsed"] is False
    assert result["ok"] is False
    assert "could not be parsed" in result["reason"]


# ---------------------------------------------------------------------------
# Token selection
# ---------------------------------------------------------------------------

def test_discriminating_tokens_prefer_switches_over_payload():
    """A behavioural rule must not be pinned to the sample's payload.

    The first generated rule for this evidence included the base64 blob
    (`SQBFAFgA`) in its condition, which turns a detection into a signature for
    one invocation. Switches encode intent; payload is YARA's job.
    """
    positives = [_encoded_powershell("powershell.exe -nop -w hidden -enc SQBFAFgA")]
    tokens = detections._discriminating_tokens(positives, [])
    assert tokens, "expected at least one discriminating token"
    assert all(t.startswith(("-", "/")) for t in tokens), tokens
    assert "sqbfafga" not in tokens
    assert "-enc" in tokens


def test_tokens_must_be_absent_from_every_negative():
    positives = [_encoded_powershell("powershell.exe -nop -enc SQBFAFgA")]
    negatives = [_encoded_powershell("powershell.exe -nop -enc AAAA")]
    tokens = detections._discriminating_tokens(positives, negatives)
    # -nop and -enc appear in a negative, so only the payload-ish remainder is
    # left — and it is not a switch, so it is still a usable fallback rather
    # than an empty condition.
    assert "-nop" not in tokens
    assert "-enc" not in tokens


# ---------------------------------------------------------------------------
# YARA / Suricata
# ---------------------------------------------------------------------------

def test_yara_and_suricata_are_built_from_unfiltered_iocs():
    iocs = [
        {"type": "domain", "value": "evil.example.com", "filtered": False},
        {"type": "ip", "value": "203.0.113.7", "filtered": False},
        {"type": "url", "value": "http://evil.example.com/update.exe", "filtered": False},
        {"type": "domain", "value": "microsoft.com", "filtered": True},
    ]
    bundle = _generate(iocs=iocs)

    assert 'rule SMAHG_auto_' in bundle["yara"]
    assert "evil.example.com" in bundle["yara"]
    # A filtered (vendor / noise) indicator must never become a deployed rule.
    assert "microsoft.com" not in bundle["yara"]
    assert "microsoft.com" not in bundle["suricata"]

    assert "dns_query" in bundle["suricata"]
    assert "203.0.113.7" in bundle["suricata"]
    assert bundle["meta"]["counts"]["suricata_rules"] == 3
    assert bundle["meta"]["counts"]["yara_rules"] == 1


def test_empty_evidence_yields_empty_output_not_a_fabricated_rule():
    bundle = _generate()
    assert bundle["sigma"] == ""
    assert bundle["yara"] == ""
    assert bundle["suricata"] == ""
    assert bundle["meta"]["counts"] == {
        "sigma_rules": 0,
        "suricata_rules": 0,
        "yara_rules": 0,
        "sigma_proven": 0,
        "sigma_merged": 0,
        "sigma_withheld": 0,
    }


def test_bundle_text_flattens_only_the_exports_that_have_content():
    bundle = _generate(iocs=[{"type": "domain", "value": "evil.example.com", "filtered": False}])
    files = detections.to_bundle_text(bundle)

    assert "detections.yar" in files
    assert "detections.rules" in files
    assert "detections_sigma.yml" not in files  # nothing provable -> no file
    assert "export_manifest.json" in files


# ---------------------------------------------------------------------------
# Rule-derived selections (the detection's own logic, not the evidence's)
# ---------------------------------------------------------------------------

def test_generated_rule_encodes_the_detections_own_logic():
    """The rule must describe the *behaviour*, not this one invocation.

    Mining the evidence produced a condition pinned to the sample's own
    arguments (`-usebasicparsing`, `-uri`, the payload). Emitting that hands the
    analyst a signature for one run dressed up as a behavioural detection.
    """
    command_line = "powershell.exe -nop -usebasicparsing -enc SQBFAFgA"
    event = _encoded_powershell(command_line)
    bundle = _generate(
        detections=[_detection([event])],  # detection_id = EXEC_POWERSHELL_ENCODED
        events=[event],
    )

    text = bundle["sigma"]
    assert text
    # The detection's own predicate survives into the deployed rule...
    assert "CommandLine|re" in text
    assert "-enc(odedcommand)" in text
    assert "Image|re" in text
    # ...and the sample's incidental arguments do not.
    assert "-usebasicparsing" not in text
    assert "sqbfafga" not in text

    record = bundle["meta"]["sigma_validation"][0]
    assert record["origin"] == "rule"
    assert record["status"] == "proven"


def test_two_detections_over_the_same_events_do_not_emit_the_same_rule_twice():
    """A duplicated rule is noise in a SIEM, not extra coverage."""
    events = [_encoded_powershell("powershell.exe -nop -enc SQBFAFgA")]
    detections = [
        _detection(events, detection_id="NO_RULE_A", name="A"),
        _detection(events, detection_id="NO_RULE_B", name="B"),
    ]
    bundle = _generate(detections=detections, events=events)

    # Both fell back to the evidence, so both built the same selection.
    assert bundle["sigma"].count("title:") == 1
    counts = bundle["meta"]["counts"]
    assert counts["sigma_proven"] == 1
    assert counts["sigma_merged"] == 1

    records = {r["detection_id"]: r for r in bundle["meta"]["sigma_validation"]}
    assert records["NO_RULE_B"]["status"] == "merged"
    assert records["NO_RULE_B"]["merged_into"] == "NO_RULE_A"


def test_an_aggregating_rule_falls_back_to_the_evidence():
    """A count/window rule cannot become a per-event Sigma rule."""
    rule = DetectionRule(
        id="TEST_AGG",
        name="Aggregate",
        severity="HIGH",
        technique="T1071",
        description="repetition",
        spec=EventSpec(
            where=All([Field("event_type", "eq", "process_created")]), min_count=2
        ),
    )
    events = [
        _encoded_powershell("powershell.exe -nop -enc SQBFAFgA"),
        _encoded_powershell("powershell.exe -nop -enc SQBFAFgA"),
    ]
    bundle = _generate(
        detections=[_detection(events, detection_id="TEST_AGG")],
        events=events,
        rules={"TEST_AGG": rule},
    )

    assert bundle["meta"]["sigma_validation"][0]["origin"] == "evidence"
    assert bundle["sigma"]


def test_image_regex_stays_a_regex_through_the_translator():
    """`Image|re` used to be rewritten as an equality test or a literal match.

    `_basename_condition` treats a backslash as a path separator and escapes the
    value, so it must not see a regex at all — otherwise a community rule like
    `Image|re: 'powershell|pwsh'` becomes `process == 'powershell|pwsh'` and can
    never fire, while still reading as coverage.
    """
    text = (
        "title: test\n"
        "logsource:\n"
        "  product: windows\n"
        "detection:\n"
        "  selection:\n"
        "    Image|re: 'powershell|pwsh'\n"
        "  condition: selection\n"
        "level: high\n"
    )
    rules, diagnostics = sigma_rules.translate_text(text)
    assert len(rules) == 1, diagnostics
    where = rules[0].spec.where
    assert where({"event_type": "process_created", "process": "powershell.exe"}) is True
    assert where({"event_type": "process_created", "process": "explorer.exe"}) is False


def test_withheld_rule_says_the_event_type_is_unobservable():
    """`file_opened` has no Sysmon EventID — Sysmon has no file-read event.

    The behaviour is real, but no rule a Sysmon-based SIEM can read would ever
    match it, so withholding is correct. The *reason* has to say that, or the
    analyst cannot tell it apart from "we tried and it was noisy".
    """
    event = _event("file_opened", "chrome.exe", "", target="C:\\Users\\a\\Login Data")
    bundle = _generate(
        detections=[_detection([event], detection_id="CREDENTIAL_STORE_ACCESS")],
        events=[event],
    )

    assert bundle["sigma"] == ""
    record = bundle["meta"]["sigma_validation"][0]
    assert record["status"] == "withheld"
    assert "file_opened" in record["reason"]
    assert "Sysmon" in record["reason"]


def test_the_same_detection_is_expressible_when_the_event_is_observable():
    """Same rule, same target, but reached via `file_written` (Sysmon EventID 11)."""
    event = _event(
        "file_written", "chrome.exe", "", target="C:\\Users\\a\\AppData\\Login Data"
    )
    bundle = _generate(
        detections=[_detection([event], detection_id="CREDENTIAL_STORE_ACCESS")],
        events=[event],
    )

    text = bundle["sigma"]
    assert text
    assert "TargetFilename|re" in text
    assert "login data" in text
    record = bundle["meta"]["sigma_validation"][0]
    assert record["origin"] == "rule"
    # The rule also covers file_opened, which no Sigma selection can express,
    # so the emitted rule is narrower than the detection — and says so.
    assert any("file_opened" in note for note in record["notes"])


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


def _seed_sample(*, with_events: bool) -> str:
    """Insert a sample + analysis + run directly, bypassing the VM.

    The schema is normally created by the app lifespan; creating it here is
    idempotent and lets a test seed rows without depending on client ordering.
    """
    Base.metadata.create_all(engine)
    token = uuid.uuid4().hex
    with SessionLocal() as db:
        sample = Sample(
            sample_id=f"test-{token[:12]}",
            filename="invoice.exe",
            sha256=uuid.uuid4().hex + uuid.uuid4().hex,
            size=1024,
            status="COMPLETED",
            submitted_by="admin",
        )
        db.add(sample)
        db.flush()

        analysis = Analysis(
            analysis_id=f"an-{token[:12]}",
            sample_id=sample.id,
            status="COMPLETED",
        )
        db.add(analysis)
        db.flush()

        run = SandboxRun(
            run_id=f"run-{token[:12]}",
            analysis_id=analysis.id,
            sample_id=sample.id,
            backend="virtualbox",
            status="COMPLETED",
        )
        db.add(run)
        db.flush()

        if with_events:
            db.add(
                BehaviorEvent(
                    run_id=run.id,
                    sample_id=sample.id,
                    analysis_id=analysis.id,
                    event_type="process_created",
                    source="sandbox",
                    process="powershell.exe",
                    command_line="powershell.exe -nop -w hidden -enc SQBFAFgA",
                )
            )
        db.add(
            IOC(
                analysis_id=analysis.id,
                sample_id=sample.id,
                type="domain",
                value=f"c2-{token[:8]}.example.com",
                source="sandbox",
            )
        )
        db.add(
            AttackObservation(
                analysis_id=analysis.id,
                technique_id="T1059.001",
                technique_name="PowerShell",
                tactic="execution",
            )
        )
        db.add(YARAMatch(analysis_id=analysis.id, rule_name="test_rule"))
        db.commit()
        return sample.sample_id


def test_export_detections_endpoint_returns_a_proven_bundle():
    sample_ref = _seed_sample(with_events=True)
    with TestClient(app) as client:
        token = _login(client)
        resp = client.get(
            f"/api/v1/samples/{sample_ref}/detections", headers=_headers(token)
        )
        assert resp.status_code == 200, resp.text
        body = resp.json()

    assert body["meta"]["sample_id"] == sample_ref
    assert body["meta"]["filename"] == "invoice.exe"
    assert body["meta"]["counts"]["sigma_rules"] >= 1
    assert body["meta"]["counts"]["sigma_proven"] >= 1
    assert body["meta"]["techniques"] == ["T1059.001"]
    # Sigma tags are lowercase by convention (attack.t1059.001).
    assert "attack.t1059.001" in body["sigma"]
    # The generated rule round-tripped through the engine that will read it.
    assert all(v["ok"] for v in body["meta"]["sigma_validation"] if v.get("reason") is None)


def test_export_detections_download_flattens_to_files():
    sample_ref = _seed_sample(with_events=True)
    with TestClient(app) as client:
        token = _login(client)
        resp = client.get(
            f"/api/v1/samples/{sample_ref}/detections",
            params={"download": True},
            headers=_headers(token),
        )
        assert resp.status_code == 200, resp.text
        body = resp.json()

    assert "export_manifest.json" in body
    assert "detections.rules" in body


def test_export_detections_without_telemetry_is_a_conflict():
    """No events means nothing to derive from — 409, not an empty 200."""
    sample_ref = _seed_sample(with_events=False)
    with TestClient(app) as client:
        token = _login(client)
        resp = client.get(
            f"/api/v1/samples/{sample_ref}/detections", headers=_headers(token)
        )
        assert resp.status_code == 409
        assert "telemetry" in resp.json()["detail"].lower()
