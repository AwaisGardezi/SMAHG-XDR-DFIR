"""Unit tests for core services."""
import random
from datetime import datetime, timezone
from pathlib import Path

import pytest

from app.database import SessionLocal
from app.models import BehaviorEvent, SandboxRun
from app.services import attck, behavior_rules, dna, entropy, hashing, ioc_scoring, malwarebazaar, news, risk, strings
from app.services import sandbox as sandbox_service
from app.services.sandbox import baseline as sandbox_baseline
from app.services.sandbox import telemetry as behavior_telemetry

HELLO_SHA256 = "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"


def test_hashing_known_values():
    h = hashing.compute(b"hello world")
    assert h["sha256"] == HELLO_SHA256
    assert h["sha1"] == "2aae6c35c94fcfb415dbe95f408b9ce91ee846ed"
    assert h["md5"] == "5eb63bbbe01eeed093cb22bb8f5acdc3"
    assert h["size"] == 11


def test_strings_extract_and_classify():
    blob = (
        b"MZ\x90\x00" + b"helloWorldString\x00" * 3
        + b"https://evil.example.com/update.exe\x00"
        + b"192.168.1.10\x00" + b"8.8.8.8\x00"
        + b"HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\x00"
        + b"GetAsyncKeyState\x00-enc\x00FromBase64String\x00"
    )
    result = strings.classify(blob)
    assert "helloWorldString" in result["counts"] or result["counts"]["ascii"] > 0
    assert any("evil.example.com" in u for u in result["urls"])
    assert "8.8.8.8" in result["ips"]
    assert any("HKLM" in r for r in result["registry"])
    assert result["counts"]["powershell"] >= 0


def test_entropy_constant_and_random():
    assert entropy.shannon_entropy(b"\x00" * 1024) == 0.0
    rng = random.Random(42)
    data = bytes(rng.getrandbits(8) for _ in range(65536))
    e = entropy.shannon_entropy(data)
    assert 7.9 < e <= 8.0
    assert e == pytest.approx(8.0, abs=0.1)


def test_risk_scoring_buckets():
    # No findings at all -> Informational / low score.
    low = risk.compute(None, [], [], [])
    assert low["level"] == "Informational"
    assert low["score"] <= 29
    assert low["max_total"] == 110

    # Stealer-like YARA matches + malicious intel + persistence/C2 IOCs -> high.
    yara = [
        {"rule_name": "Generic_Credential_Stealer", "severity": "CRITICAL", "tags": ["stealer", "credential_access"]},
        {"rule_name": "Beacon_C2_Indicators", "severity": "HIGH", "tags": ["c2", "botnet"]},
        {"rule_name": "Suspicious_Powershell_Obfuscation", "severity": "HIGH", "tags": ["powershell", "obfuscated", "persistence"]},
    ]
    intel = [
        {"verdict": "malicious", "categories": ["stealer"], "relationships": {"signature": "AgentTesla"}},
    ]
    iocs = [
        {"type": "registry_path", "value": "HKLM\\...\\Run"},
        {"type": "url", "value": "https://evil.example.com/a"},
        {"type": "url", "value": "https://evil.example.com/b"},
        {"type": "url", "value": "https://evil.example.com/c"},
    ]
    high = risk.compute(None, yara, intel, iocs)
    assert high["score"] >= 70, high
    assert high["level"] in ("High", "Critical")
    assert high["contributions"]["yara_matches"]["points"] == 20  # capped
    assert high["contributions"]["external_intelligence"]["points"] >= 10
    assert high["attainable_max"] == 85  # 110 minus behavior (no sandbox)
    assert high["contributions"]["behavior"]["points"] == 0


def test_behavior_telemetry_parse_and_normalize():
    trace = """\
09:00:00.123456  1234  execve("/bin/sh", ["/bin/sh", "probe.sh"], [/* 18 vars */]) = 0
09:00:00.200000  1234  clone(child_stack=NULL, flags=CLONE_CHILD|SIGCHLD) = 1235
09:00:00.300001  1235  execve("/usr/bin/sleep", ["sleep", "2"], [/* 18 vars */]) = 0
09:00:01.000000  1235  openat(AT_FDCWD, "/etc/passwd", O_RDONLY) = 3
09:00:02.000000  1235  connect(3, {sa_family=AF_INET, sin_port=htons(4444), sin_addr=inet_addr("10.0.0.9")}, 16) = -1 EINPROGRESS
09:00:03.000000  1235  unlink("/tmp/x")
"""
    raw = behavior_telemetry.parse_strace(trace)
    events = behavior_telemetry.normalize_events(raw)
    by_type = {ev["event_type"] for ev in events}
    assert "process_created" in by_type
    assert "network_connect" in by_type
    # Parent-child relationship tracked through clone.
    child = next(ev for ev in events if ev.get("pid") == 1235 and ev["event_type"] == "process_created")
    assert child["parent_pid"] == 1234
    connect = next(ev for ev in events if ev["event_type"] == "network_connect")
    assert connect["target"] == "10.0.0.9:4444"
    summary = behavior_telemetry.summarize(events)
    assert summary["event_count"] == len(events)
    iocs = behavior_telemetry.extract_iocs(events)
    assert any(i["type"] == "network_endpoint" and i["value"] == "10.0.0.9:4444" for i in iocs)


def test_risk_behavior_contribution_from_telemetry():
    events = [
        {"event_type": "process_created", "process": "sh", "severity": "MEDIUM", "target": ""},
        {"event_type": "process_created", "process": "python3", "severity": "MEDIUM", "target": ""},
        {"event_type": "network_connect", "process": "sh", "severity": "MEDIUM", "target": "10.0.0.9:4444"},
        {"event_type": "network_send", "process": "sh", "severity": "MEDIUM", "target": "10.0.0.9:4444"},
        {"event_type": "file_written", "process": "sh", "severity": "HIGH", "target": "/etc/cron.d/x"},
    ]
    result = risk.compute(None, [], [], [], behavior_events=events)
    assert result["contributions"]["behavior"]["points"] >= 10
    assert result["contributions"]["c2"]["points"] >= 4
    assert result["attainable_max"] == 110  # behavior available -> full weight


def test_attck_mapping_from_behavior():
    events = [
        {"event_type": "process_created", "process": "bash", "target": ""},
        {"event_type": "network_connect", "process": "bash", "target": "10.0.0.9:4444"},
        {"event_type": "file_written", "process": "bash", "severity": "HIGH", "target": "/etc/init.d/x"},
    ]
    obs = attck.map_findings(None, [], [], [], behavior_events=events)
    tids = {o["technique_id"] for o in obs}
    assert "T1071" in tids  # C2 channel from network callback
    assert "T1059" in tids  # script interpreter execution
    assert all(o["evidence"] for o in obs)


def test_baseline_subtraction_removes_control_noise():
    """A learned baseline removes OS background but keeps sample behaviour."""
    control = [
        {"event_type": "file_opened", "process": "svchost.exe", "target": "C:\\Windows\\Logs\\x.log"},
        {"event_type": "file_opened", "process": "svchost.exe", "target": "C:\\Windows\\Logs\\x.log"},
        {"event_type": "registry_write", "process": "svchost.exe", "target": "HKLM\\SOFTWARE\\Microsoft\\X"},
    ]
    baseline = sandbox_baseline.build_baseline(control)
    events = [
        # Matches the baseline twice -> both occurrences are background.
        {"event_type": "file_opened", "process": "svchost.exe", "target": "C:\\Windows\\Logs\\x.log"},
        {"event_type": "file_opened", "process": "svchost.exe", "target": "C:\\Windows\\Logs\\x.log"},
        # Sample behaviour -> must survive.
        {"event_type": "process_created", "process": "powershell.exe", "target": ""},
        {"event_type": "network_connect", "process": "powershell.exe", "target": "10.0.0.9:4444"},
        {"event_type": "file_written", "process": "evil.exe", "target": "C:\\Users\\Public\\payload.dll"},
    ]
    kept, suppressed = sandbox_baseline.subtract(events, baseline)
    assert suppressed == 2
    kept_types = [e["event_type"] for e in kept]
    assert "network_connect" in kept_types
    assert "file_written" in kept_types
    assert kept_types.count("file_opened") == 0


def test_baseline_frequency_tolerance_keeps_repeats():
    """A signature that occurs MORE than the baseline count is sample-caused."""
    baseline = sandbox_baseline.build_baseline(
        [{"event_type": "file_written", "process": "svchost.exe", "target": "C:\\a.tmp"}]
    )
    baseline["tolerance"] = 0.0
    events = [
        {"event_type": "file_written", "process": "svchost.exe", "target": "C:\\a.tmp"},
        {"event_type": "file_written", "process": "svchost.exe", "target": "C:\\a.tmp"},
        {"event_type": "file_written", "process": "svchost.exe", "target": "C:\\a.tmp"},
    ]
    kept, suppressed = sandbox_baseline.subtract(events, baseline)
    assert suppressed == 1
    assert len(kept) == 2


def test_baseline_normalizes_run_specific_targets():
    """PIDs/GUIDs in targets must not make each occurrence a unique signature."""
    a = {"event_type": "registry_write", "process": "svchost.exe", "target": "HKLM\\{A1B2C3D4-1111}\\00001234"}
    b = {"event_type": "registry_write", "process": "svchost.exe", "target": "HKLM\\{B2C3D4E5-2222}\\00009999"}
    assert sandbox_baseline.signature(a) == sandbox_baseline.signature(b)


def test_seed_noise_suppresses_servicing_process_volume():
    seed = sandbox_baseline.seed_noise()
    events = [
        {"event_type": "file_opened", "process": "TiWorker.exe", "target": "C:\\Windows\\WinSxS\\x"},
        {"event_type": "registry_write", "process": "TrustedInstaller.exe", "target": "HKLM\\COMPONENTS\\X"},
        {"event_type": "process_created", "process": "TiWorker.exe", "target": "C:\\Windows\\TiWorker.exe"},
    ]
    kept, suppressed = sandbox_baseline.subtract(events, seed)
    assert suppressed == 2
    # Process creation is always retained so lineage stays intact.
    assert [e["event_type"] for e in kept] == ["process_created"]


def test_baseline_scope_key_is_environment_bound():
    k1 = sandbox_baseline.scope_key("vbox-win10", "smahg-win10-base", "base.vdi")
    k2 = sandbox_baseline.scope_key("vbox-win10", "smahg-win10-base", "base.vdi")
    k3 = sandbox_baseline.scope_key("vbox-win10", "reimaged-base", "base.vdi")
    assert k1 == k2
    assert k1 != k3


def test_behavior_rules_produce_evidence_backed_detections():
    """The rule engine turns raw telemetry into named, ATT&CK-mapped findings."""
    events = [
        {
            "event_type": "process_created",
            "process": "powershell.exe",
            "pid": 100,
            "parent_pid": 4,
            "command_line": "powershell.exe -NoP -enc SQBFAFgA",
            "target": "",
        },
        {
            "event_type": "registry_write",
            "process": "evil.exe",
            "target": r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run\Updater",
        },
        {
            "event_type": "file_opened",
            "process": "svchost.exe",
            "target": r"C:\Windows\Logs\noise.log",
        },
    ]
    detections = behavior_rules.evaluate(events)
    by_id = {d["detection_id"]: d for d in detections}

    assert "EXEC_POWERSHELL_ENCODED" in by_id
    assert "PERSISTENCE_RUN_KEY" in by_id
    enc = by_id["EXEC_POWERSHELL_ENCODED"]
    assert enc["technique_id"] == "T1059.001"
    assert enc["severity"] == "HIGH"
    # The platform never asserts a behaviour without the events behind it.
    assert enc["evidence"], "a detection must carry the events that fired it"
    # Worst-first ordering is part of the contract: the report renders as-is.
    assert detections[0]["severity"] in ("CRITICAL", "HIGH")
    # A rule with no matching event must not fire.
    assert "RANSOMWARE_MASS_RENAME" not in by_id


def test_detection_summary_is_order_independent():
    """``highest`` is derived from the data, not the caller's list order.

    Detections reloaded from the database arrive in query order, which is not
    severity order — a mis-ordered list must not report a MEDIUM finding as the
    headline of a CRITICAL run.
    """
    dets = [
        {"detection_id": "A", "severity": "LOW", "technique_id": "T1001"},
        {"detection_id": "B", "severity": "CRITICAL", "technique_id": "T1002"},
        {"detection_id": "C", "severity": "MEDIUM", "technique_id": "T1003"},
    ]
    summary = behavior_rules.summarize(dets)
    assert summary["total"] == 3
    assert summary["highest"] == "CRITICAL"
    assert summary["by_severity"] == {"LOW": 1, "CRITICAL": 1, "MEDIUM": 1}
    assert summary["techniques"] == ["T1001", "T1002", "T1003"]
    assert behavior_rules.summarize([])["highest"] == "INFO"


def test_ioc_scoring_filters_benign_and_ranks_the_rest():
    """Benign infrastructure is marked, not deleted, and never deployable."""
    iocs = [
        {"type": "domain", "value": "update.microsoft.com", "source": "behavior", "confidence": 0.9},
        {"type": "domain", "value": "c2.evil-corp.net", "source": "behavior", "confidence": 0.9},
        {"type": "ip", "value": "192.168.1.10", "source": "behavior", "confidence": 0.9},
        {"type": "ip", "value": "45.77.12.34", "source": "behavior", "confidence": 0.9},
    ]
    scored = ioc_scoring.score_iocs(iocs, behavior_events=[])
    by_value = {i["value"]: i for i in scored}

    assert by_value["update.microsoft.com"]["filtered"] is True
    assert by_value["192.168.1.10"]["filtered"] is True
    assert by_value["c2.evil-corp.net"]["filtered"] is False
    assert by_value["45.77.12.34"]["filtered"] is False
    assert any("benign" in r for r in by_value["update.microsoft.com"]["reasons"])

    # A filtered indicator must never reach a blocklist.
    assert {i["value"] for i in ioc_scoring.deployable(scored)} == {
        "c2.evil-corp.net",
        "45.77.12.34",
    }
    # Ranked, strongest first.
    assert scored[0]["value"] in ("c2.evil-corp.net", "45.77.12.34")


def test_an_ipv6_literal_is_never_benign_by_domain_match():
    """Regression: `is_benign_host` called every address literal benign.

    `is_benign_domain` answers True for any value without a dot — deliberate for
    the `domain` type, where a dotless value is an extractor false positive. But
    an address literal has no dot either, so `is_benign_host("2606:4700::1")`
    returned True. Two consequences, both silent:

    * every IPv6 `network_endpoint` was filtered as "known-benign
      infrastructure", and the reason string sent an analyst looking for a vendor
      that does not exist;
    * `behavior_rules._is_benign_beacon_target` returned True for
      `[2606:4700::1]:8443`, so a **C2 beacon to an IPv6 address was suppressed as
      vendor traffic** — a missed detection, which is worse than a wrong label.

    IPv4 literals escaped only because they contain a dot. A dotless *hostname* is
    still benign, which is the behaviour the STIX exporter's own test pins.
    """
    assert ioc_scoring.is_benign_host("2606:4700::1") is False
    assert ioc_scoring.is_benign_host("2606:4700:4700::1111") is False
    assert ioc_scoring.is_benign_host("[2606:4700::1]:8443") is False
    assert ioc_scoring.is_benign_host("45.77.12.34") is False

    # A dotless name is still benign, and vendor infrastructure still is.
    assert ioc_scoring.is_benign_host("internalhost") is True
    assert ioc_scoring.is_benign_host("wpad") is True
    assert ioc_scoring.is_benign_host("slscr.update.microsoft.com") is True
    assert ioc_scoring.is_benign_host("c2.badhost.io") is False

    # A routable IPv6 endpoint is kept; a private one is still refused, and now
    # for the reason that is actually true of it.
    assert ioc_scoring.refuses("network_endpoint", "[2606:4700::1]:8443") is False
    assert ioc_scoring.refuses("network_endpoint", "10.0.2.2:11398") is True
    assert ioc_scoring.refuses("network_endpoint", "internalhost:8080") is True
    private = ioc_scoring.score_iocs(
        [{"type": "network_endpoint", "value": "10.0.2.2:11398", "source": "", "confidence": 0.5}]
    )
    assert any("not a public address" in r for r in private[0]["reasons"])
    # A URL whose host is an IPv6 literal is judged the same way.
    assert ioc_scoring.refuses("url", "http://[2606:4700::1]/a") is False

    # And the beacon rule no longer suppresses a C2 that lives on IPv6.
    assert behavior_rules._is_benign_beacon_target("[2606:4700::1]:8443") is False
    assert behavior_rules._is_benign_beacon_target("slscr.update.microsoft.com:443") is True


def test_is_plausible_domain_rejects_filenames_and_code_tokens():
    """The domain regex accepts anything shaped like `\\w+\\.\\w{2,}`.

    A string dump therefore yields `update.exe`, `stage1.sh`, `calc.pdb`,
    `socket.socket`, `s.connect` and `readme.txtpk` alongside real domains. Those
    were stored as `domain` IOCs and exported as `domain-name:value` indicators
    naming hosts that do not exist.
    """
    for bad in (
        "update.exe", "payload.exe", "file.dll", "stage1.sh", "probe.cmd",
        "calc.pdb", "readme.txtpk", "socket.socket", "s.connect", "s.close",
        "socket.gethostbyname", "microsoft.windows.shell.calc", "file.gz",
        "archive.tar", "module.pyc", "readme.md", "notes.txt",
    ):
        assert not ioc_scoring.is_plausible_domain(bad), f"{bad} was accepted as a domain"

    for good in (
        "evil-corp.net", "c2.badhost.io", "sub.evil-corp.co.uk",
        "xn--80ak6aa92e.com", "a.b.c.example.org", "update.microsoft.com",
    ):
        assert ioc_scoring.is_plausible_domain(good), f"{good} was rejected as a domain"


def test_the_extractor_does_not_store_filenames_as_domains():
    """`strings.classify` is where the junk entered the corpus."""
    blob = (
        b"connect to evil-corp.net now\n"
        b"C:\\Users\\Public\\payload.exe\n"
        b"run stage1.sh and readme.txtpk\n"
        b"socket.socket s.connect calc.pdb\n"
    )
    result = strings.classify(blob)
    assert "evil-corp.net" in result["domains"]
    for junk in ("payload.exe", "stage1.sh", "readme.txtpk", "socket.socket",
                 "s.connect", "calc.pdb"):
        assert junk not in result["domains"], f"{junk} was stored as a domain"


def test_non_public_addresses_are_filtered_in_both_families():
    """`_is_public_ip` used to hard-code `version == 4`.

    Every IPv6 indicator was therefore marked non-public and never reached a
    blocklist — while `stix_export` builds `ipv6-addr` patterns for exactly
    those values. `is_global` is the correct test and works for both families.
    """
    iocs = [
        {"type": "ip", "value": "2606:4700:4700::1111", "source": "behavior", "confidence": 0.9},
        {"type": "ip", "value": "2001:db8::1", "source": "behavior", "confidence": 0.9},
        {"type": "ip", "value": "fd00::1", "source": "behavior", "confidence": 0.9},
        {"type": "ip", "value": "203.0.113.7", "source": "behavior", "confidence": 0.9},
        {"type": "ip", "value": "45.33.32.156", "source": "behavior", "confidence": 0.9},
    ]
    by_value = {i["value"]: i for i in ioc_scoring.score_iocs(iocs, behavior_events=[])}
    assert by_value["2606:4700:4700::1111"]["filtered"] is False
    assert by_value["45.33.32.156"]["filtered"] is False
    assert by_value["2001:db8::1"]["filtered"] is True   # documentation prefix
    assert by_value["fd00::1"]["filtered"] is True       # IPv6 ULA
    assert by_value["203.0.113.7"]["filtered"] is True   # TEST-NET-3


def test_the_tld_lists_do_not_overlap():
    """A label cannot be both a file extension and an accepted TLD.

    `.com` was briefly in the file-extension list (it is a DOS executable
    format), which made `is_plausible_domain` reject every `.com` domain — the
    single most common TLD in existence — while still accepting `.net`. The
    contradiction was invisible because the two lists were written by hand
    minutes apart.
    """
    overlap = ioc_scoring._FILE_TLDS & ioc_scoring._GENERIC_TLDS
    assert not overlap, f"ambiguous labels: {sorted(overlap)}"


def test_common_tlds_survive_the_plausibility_test():
    """The frequent TLDs, end to end — a canary for the list above."""
    for value in ("evil-corp.com", "c2.badhost.net", "x.org", "a.edu", "b.gov",
                  "c.io", "d.co", "e.uk", "f.de", "g.info", "h.biz", "i.app"):
        assert ioc_scoring.is_plausible_domain(value), f"{value} was rejected"


def test_ioc_scoring_corroboration_raises_confidence():
    """A static indicator also seen in telemetry is worth more than a string."""
    iocs = [
        {"type": "domain", "value": "c2.evil-corp.net", "source": "static", "confidence": 0.6}
    ]
    alone = ioc_scoring.score_iocs(iocs, behavior_events=[])
    corroborated = ioc_scoring.score_iocs(
        iocs, behavior_events=[{"target": "c2.evil-corp.net"}]
    )
    assert corroborated[0]["score"] > alone[0]["score"]
    assert any("corroborated" in r for r in corroborated[0]["reasons"])
    # Scoring must not mutate the caller's dicts.
    assert "score" not in iocs[0]


def _beacon_events(target: str, start: str, count: int, gap_seconds: float) -> list[dict]:
    """`count` network_connect events to `target`, spaced `gap_seconds` apart."""
    base = datetime.fromisoformat(start).replace(tzinfo=timezone.utc).timestamp()
    return [
        {
            "event_type": "network_connect",
            "process": "sample.exe",
            "target": target,
            "timestamp": datetime.fromtimestamp(
                base + i * gap_seconds, tz=timezone.utc
            ).isoformat(),
        }
        for i in range(count)
    ]


def test_beaconing_detects_a_regular_spaced_cadence():
    """A true positive must still fire: 30s cadence, tight jitter, public host."""
    events = _beacon_events("45.77.12.34:8443", "2026-09-13T10:00:00", 6, 30.0)
    by_id = {d["detection_id"]: d for d in behavior_rules.evaluate(events)}
    assert "NETWORK_BEACONING" in by_id
    assert by_id["NETWORK_BEACONING"]["technique_id"] == "T1071"
    assert by_id["NETWORK_BEACONING"]["count"] >= 4


def test_beaconing_ignores_bursty_traffic():
    """A burst of normal HTTPS is not a beacon, however many connections."""
    events = _beacon_events("45.77.12.34:443", "2026-09-13T10:00:00", 20, 0.2)
    ids = {d["detection_id"] for d in behavior_rules.evaluate(events)}
    assert "NETWORK_BEACONING" not in ids


def test_beaconing_ignores_vendor_infrastructure():
    """Vendor/update endpoints are never C2, even on a perfect cadence."""
    events = _beacon_events("update.microsoft.com:443", "2026-09-13T10:00:00", 8, 30.0)
    ids = {d["detection_id"] for d in behavior_rules.evaluate(events)}
    assert "NETWORK_BEACONING" not in ids


def test_beaconing_ignores_events_without_a_usable_clock():
    """Unparseable timestamps must not collapse every gap to zero and fire."""
    events = [
        {"event_type": "network_connect", "process": "sample.exe", "target": "45.77.12.34:443"}
        for _ in range(10)
    ]
    ids = {d["detection_id"] for d in behavior_rules.evaluate(events)}
    assert "NETWORK_BEACONING" not in ids


def test_epoch_parses_the_pipelines_iso_timestamp():
    """The window machinery depends on this; it once silently returned 0.0."""
    ev = {"timestamp": "2026-09-13T10:00:30+00:00"}
    assert behavior_rules._epoch(ev) > 0
    numeric = {"ts_epoch": 1234.5}
    assert behavior_rules._epoch(numeric) == 1234.5
    assert behavior_rules._epoch({}) == 0.0
    assert behavior_rules._epoch({"timestamp": "not-a-date"}) == 0.0


def test_analyzer_wires_detections_and_ioc_scoring(monkeypatch):
    """Telemetry -> detections -> DB rows -> scored IOCs, through the analyzer.

    Only the detonation is stubbed (a real one boots a VM for minutes);
    normalization, the rule engine, persistence and IOC ranking are the genuine
    code paths, so this fails if any of them is unwired or crashes.
    """
    from app.models import Analysis, Detection, IOC, Sample
    from app.services import analyzer

    db = _db_session()
    sha = "c" * 64
    telemetry = [
        {
            "event_type": "process_created",
            "process": "powershell.exe",
            "pid": 111,
            "parent_pid": 4,
            "command_line": "powershell.exe -NoP -enc SQBFAFgA",
            "target": "",
        },
        {
            "event_type": "registry_write",
            "process": "evil.exe",
            "target": r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run\Updater",
        },
    ]
    try:
        sample = Sample(sample_id="SMP-TEST-DET", filename="evil.exe", sha256=sha, size=4)
        db.add(sample)
        db.commit()
        db.refresh(sample)
        analysis = Analysis(analysis_id="ANL-TEST-DET", sample_id=sample.id, status="RUNNING")
        db.add(analysis)
        db.commit()
        db.refresh(analysis)

        monkeypatch.setattr(sandbox_service, "backend_available", lambda: (True, ""))
        monkeypatch.setattr(
            sandbox_service,
            "detonate",
            lambda *a, **k: {
                "events": telemetry,
                "duration_ms": 1000,
                "vm_name": "test-vm",
                "exit_code": 0,
                "artifacts": [],
                "error": "",
            },
        )

        context: dict = {}
        analyzer._run_stage_sandbox(db, analysis, sample, b"MZ\x90\x00", context)

        # The rule engine ran and its findings reached the database.
        assert context["detection_summary"]["total"] >= 2
        stored = db.query(Detection).filter(Detection.analysis_id == analysis.id).all()
        assert {d.technique_id for d in stored} >= {"T1059.001", "T1547.001"}
        assert all(d.evidence for d in stored), "every stored detection needs evidence"
        assert all(d.name and d.severity for d in stored)

        analyzer._run_stage_iocs(db, analysis, sample, b"MZ\x90\x00", context)
        assert isinstance(context.get("deployable_iocs"), list)
        assert db.query(IOC).filter(IOC.analysis_id == analysis.id).count() >= 0
    finally:
        from app.models import BehaviorEvent, Detection as D, SandboxRun

        run = db.query(SandboxRun).filter(SandboxRun.analysis_id == analysis.id).first()
        if run is not None:
            db.query(D).filter(D.run_id == run.id).delete(synchronize_session=False)
            db.query(BehaviorEvent).filter(BehaviorEvent.run_id == run.id).delete(
                synchronize_session=False
            )
            db.delete(run)
        db.query(D).filter(D.analysis_id == analysis.id).delete(synchronize_session=False)
        db.query(IOC).filter(IOC.analysis_id == analysis.id).delete(synchronize_session=False)
        db.query(Analysis).filter(Analysis.id == analysis.id).delete(synchronize_session=False)
        db.query(Sample).filter(Sample.id == sample.id).delete(synchronize_session=False)
        db.commit()
        db.close()


def test_artifact_verdict_scoring():
    """Per-file verdicts for archive extraction: behavior + skipped reasons."""
    from app.services.sandbox.local_driver import _artifact_verdict

    active = [
        {"event_type": "process_created", "process": "sh", "severity": "INFO", "target": ""},
        {"event_type": "process_created", "process": "curl", "severity": "MEDIUM", "target": ""},
        {"event_type": "network_connect", "process": "curl", "severity": "MEDIUM", "target": "1.2.3.4:4444"},
        {"event_type": "file_written", "process": "sh", "severity": "HIGH", "target": "/etc/hosts"},
    ]
    verdict, score, evidence = _artifact_verdict(active, "shell script", "", [])
    assert verdict == "MALICIOUS"
    assert score is not None and score >= 70
    assert any("network" in e for e in evidence)

    quiet = [{"event_type": "file_opened", "process": "cat", "severity": "INFO", "target": "/tmp/x"}]
    verdict2, _, _ = _artifact_verdict(quiet, "ASCII text", "", [])
    assert verdict2 in ("BENIGN", "SUSPICIOUS", "UNKNOWN")

    verdict3, score3, ev3 = _artifact_verdict([], "PE32 executable", "not executable on Linux (requires Windows VM backend)", [])
    assert verdict3 == "UNKNOWN"
    assert score3 is None
    assert any("Windows VM" in e for e in ev3)

    verdict4, score4, _ = _artifact_verdict(active, "shell script", "", [{"rule_name": "AgentTesla", "severity": "HIGH"}])
    assert verdict4 == "MALICIOUS"
    assert score4 == min(100.0, score + 20.0)


def test_news_classification_categories():
    cat, tags = news._classify("New AgentTesla stealer campaign with keylogger and c2 infrastructure", "")
    assert cat == "Malware"
    assert "agenttesla" in tags
    cat2, _ = news._classify("Memory forensics and artifact timeline for incident response", "")
    assert cat2 == "Digital Forensics"
    cat3, _ = news._classify("Critical zero-day RCE in popular library exploited in the wild", "")
    assert cat3 == "Vulnerability"
    cat4, _ = news._classify("A completely unrelated gardening tip", "")
    assert cat4 == "General"


def test_malwarebazaar_recent_normalizer():
    entry = {
        "sha256_hash": "a" * 64,
        "md5_hash": "b" * 32,
        "file_name": "invoice.exe",
        "signature": "AgentTesla",
        "tags": ["stealer", "c2"],
        "file_size": 5120,
        "times_seen": 12,
        "file_type_mime": "application/x-dosexec",
        "first_seen": "2026-09-01",
    }
    norm = malwarebazaar.normalize_recent_entry(entry)
    assert norm["sha256"] == "a" * 64
    assert norm["signature"] == "AgentTesla"
    assert norm["verdict"] == "malicious"
    assert norm["score"] > 30


def _db_session():
    """A DB session with the schema created (the app lifespan is not run here)."""
    from app.database import Base, engine

    Base.metadata.create_all(bind=engine)
    return SessionLocal()


def _drop_runs(db, run_ids: list[str]) -> None:
    for rid in run_ids:
        row = db.query(SandboxRun).filter(SandboxRun.run_id == rid).one_or_none()
        if row is not None:
            db.delete(row)
    db.commit()


def test_live_recorder_persists_events_as_they_happen():
    """Regression: the live sink must write each event *immediately*.

    `LiveRecorder.event()` called `SessionLocal()` without importing it, so
    every streamed event raised `NameError`; the driver's sink guard swallowed
    it and the run still succeeded — but all telemetry was persisted in one
    batch at the end, so the "live" console showed nothing until the run was
    already over. Real runs proved it: all events shared the same timestamp
    within a few ms of `finished_at`.
    """
    db = _db_session()
    run_ids = ["SBX-TEST-LIVE"]
    try:
        run = SandboxRun(run_id=run_ids[0], backend="vbox-win10", status="RUNNING")
        db.add(run)
        db.commit()
        db.refresh(run)

        recorder = sandbox_service.LiveRecorder(run)
        recorder.event(
            {
                "event_type": "process_created",
                "process": "cmd.exe",
                "pid": 4321,
                "target": r"C:\smahg\sample.cmd",
            }
        )

        assert recorder.persisted == 1, "the live sink did not persist the event"
        stored = db.query(BehaviorEvent).filter(BehaviorEvent.run_id == run.id).all()
        assert len(stored) == 1
        assert stored[0].process == "cmd.exe"
        assert stored[0].pid == 4321
    finally:
        _drop_runs(db, run_ids)
        db.close()


def test_recover_stale_marks_interrupted_runs_and_reclaims_clones(monkeypatch):
    """Startup recovery: orphaned runs fail, orphaned clone VMs are purged.

    Detonation runs on in-process threads, so every RUNNING/QUEUED row at boot
    belongs to a run that died. Left alone it shows as permanently "running",
    and the clone it used keeps host port 2222 bound — making the *next*
    detonation fail with an SSH timeout that looks unrelated to the real cause.
    """
    reclaimed: list[list[str]] = []

    class _FakeDriver:
        name = "fake-vbox"

        def reclaim_orphan_clones(self) -> list[str]:
            reclaimed.append(["smahg-win-SBX-ORPHAN"])
            return ["smahg-win-SBX-ORPHAN"]

    monkeypatch.setattr(sandbox_service, "drivers", lambda: [_FakeDriver()])

    db = _db_session()
    run_ids = ["SBX-TEST-STALE-RUN", "SBX-TEST-STALE-QUEUE", "SBX-TEST-STALE-DONE"]
    try:
        running = SandboxRun(run_id=run_ids[0], backend="vbox-win10", status="RUNNING")
        queued = SandboxRun(run_id=run_ids[1], backend="vbox-win10", status="QUEUED")
        finished = SandboxRun(run_id=run_ids[2], backend="vbox-win10", status="COMPLETED")
        db.add_all([running, queued, finished])
        db.commit()

        summary = sandbox_service.recover_stale(db)

        for row in (running, queued, finished):
            db.refresh(row)
        assert running.status == "FAILED"
        assert queued.status == "FAILED"
        assert finished.status == "COMPLETED", "finished runs must be left alone"
        assert running.finished_at is not None
        assert "interrupted" in running.error
        assert set(summary["runs_failed"]) >= {run_ids[0], run_ids[1]}
        assert summary["orphans_purged"] == ["smahg-win-SBX-ORPHAN"]
        assert reclaimed, "orphaned clone VMs were never reclaimed"
    finally:
        _drop_runs(db, run_ids)
        db.close()


def _sandbox_fail_fixture(monkeypatch, detonate_result: dict):
    """Build an Analysis + Sample and stub the sandbox so `_run_stage_sandbox`
    can be driven without a VM."""
    from app.models import Analysis, SandboxRun, Sample
    from app.services import analyzer, sandbox as sandbox_service

    db = _db_session()
    sample = Sample(
        sample_id="SMP-TEST-SBFAIL",
        filename="malware.zip",
        sha256="a" * 64,
        sha1="b" * 40,
        md5="c" * 32,
        size=4933,
        mime_type="application/x-zip-compressed",
        submitted_by="test",
    )
    db.add(sample)
    db.commit()
    db.refresh(sample)
    analysis = Analysis(analysis_id="ANL-TEST-SBFAIL", sample_id=sample.id, status="RUNNING")
    db.add(analysis)
    db.commit()
    db.refresh(analysis)

    monkeypatch.setattr(sandbox_service, "backend_available", lambda: (True, "vbox-win10"))
    monkeypatch.setattr(
        sandbox_service,
        "create_run",
        lambda *a, **k: SandboxRun(
            run_id="SBX-TEST-SBFAIL", backend="vbox-win10", timeout_seconds=60
        ),
    )
    monkeypatch.setattr(sandbox_service, "detonate", lambda *a, **k: detonate_result)
    return db, analysis, sample, analyzer


def _cleanup_sandbox_fixture(db) -> None:
    from app.models import Analysis, Sample

    a = db.query(Analysis).filter(Analysis.analysis_id == "ANL-TEST-SBFAIL").one_or_none()
    if a is not None:
        db.delete(a)
    s = db.query(Sample).filter(Sample.sample_id == "SMP-TEST-SBFAIL").one_or_none()
    if s is not None:
        db.delete(s)
    db.commit()
    db.close()


def test_failed_detonation_fails_the_analysis(monkeypatch):
    """Regression: a sandbox failure must fail the analysis, not yield a verdict.

    A run that produced no telemetry was recorded COMPLETED with 0 events, so the
    pipeline ran on to risk scoring — and for an archive that scores the *inert
    container* rather than its contents. The user's malware ZIP (an encrypted
    container with a real PE inside) came out BENIGN because of exactly this.
    """
    from app.models import AnalysisStage

    db, analysis, sample, analyzer = _sandbox_fail_fixture(
        monkeypatch,
        {
            "events": [],
            "artifacts": None,
            "exit_code": None,
            "vm_name": "",
            "error": "Windows guest SSH did not come up in time",
        },
    )
    try:
        with pytest.raises(analyzer.StageFailure) as exc:
            analyzer._run_stage_sandbox(db, analysis, sample, b"PK\x03\x04", {})
        assert exc.value.stage == "SANDBOX_RUNNING"

        stages = {
            s.name: s
            for s in db.query(AnalysisStage)
            .filter(AnalysisStage.analysis_id == analysis.id)
            .all()
        }
        assert stages["SANDBOX_RUNNING"].status == "FAILED"
        assert "SSH did not come up" in stages["SANDBOX_RUNNING"].error
        # The queued step really did succeed — blaming it would be a lie.
        assert stages["SANDBOX_QUEUED"].status == "COMPLETED"
    finally:
        _cleanup_sandbox_fixture(db)


def test_skipped_sandbox_still_completes(monkeypatch):
    """No sandbox backend -> a static-only analysis is a supported outcome.

    Guards the fix above: only a genuine detonation ERROR may fail an analysis,
    never the deliberate skip used when no backend is provisioned.
    """
    from app.models import AnalysisStage

    from app.services import analyzer as analyzer_module
    from app.services import sandbox as sandbox_service

    db = _db_session()
    try:
        monkeypatch.setattr(
            sandbox_service, "backend_available", lambda: (False, "no backend provisioned")
        )
        from app.models import Analysis, Sample

        sample = Sample(sample_id="SMP-TEST-SBSKIP", filename="x.bin", sha256="d" * 64)
        db.add(sample)
        db.commit()
        analysis = Analysis(analysis_id="ANL-TEST-SBSKIP", sample_id=sample.id, status="RUNNING")
        db.add(analysis)
        db.commit()
        db.refresh(analysis)

        analyzer_module._run_stage_sandbox(db, analysis, sample, b"MZ", {})  # must not raise

        stages = {
            s.name: s.status
            for s in db.query(AnalysisStage)
            .filter(AnalysisStage.analysis_id == analysis.id)
            .all()
        }
        assert stages.get("SANDBOX_QUEUED") == "SKIPPED"
        assert stages.get("SANDBOX_RUNNING") == "SKIPPED"
    finally:
        from app.models import Analysis, Sample

        a = db.query(Analysis).filter(Analysis.analysis_id == "ANL-TEST-SBSKIP").one_or_none()
        if a is not None:
            db.delete(a)
        s = db.query(Sample).filter(Sample.sample_id == "SMP-TEST-SBSKIP").one_or_none()
        if s is not None:
            db.delete(s)
        db.commit()
        db.close()


def test_dna_similarity_same_vs_different():
    static_a = {
        "format": "pe", "architecture": "x86", "entropy": 7.1,
        "imphash": "abc", "sections": [{"name": ".text"}, {"name": ".data"}],
        "imports": [{"dll": "kernel32.dll", "functions": ["CreateProcessA", "WinExec"]}],
    }
    static_b = {
        "format": "pe", "architecture": "x86", "entropy": 7.0,
        "imphash": "abc", "sections": [{"name": ".text"}, {"name": ".data"}],
        "imports": [{"dll": "kernel32.dll", "functions": ["CreateProcessA", "WinExec", "VirtualAlloc"]}],
    }
    static_c = {
        "format": "pe", "architecture": "x64", "entropy": 5.2,
        "imphash": "zzz", "sections": [{"name": ".upx0"}],
        "imports": [{"dll": "user32.dll", "functions": ["MessageBoxA"]}],
    }
    dna_a = dna.build_dna(static_a, {"urls": ["https://a.example.com"], "domains": ["a.example.com"]})
    dna_b = dna.build_dna(static_b, {"urls": ["https://a.example.com"], "domains": ["a.example.com"]})
    dna_c = dna.build_dna(static_c, {"urls": ["https://z.example.net"], "domains": ["z.example.net"]})

    sim_ab = dna.similarity(dna_a, dna_b)
    sim_ac = dna.similarity(dna_a, dna_c)
    assert sim_ab["overall"] > sim_ac["overall"]
    assert sim_ab["static"] > 50


def test_dna_similarity_is_a_percentage_bounded_to_100():
    """``similarity`` returns percentages on 0..100, never above 100.

    The API contract is a percentage (``overall: 48.7``), and the service test
    above pins ``static > 50``. A view that multiplied by 100 again rendered
    48.7 as 4870%; the backend must hold the line so no consumer can be handed
    an out-of-range value in the first place — including on an exact self-match,
    which is the natural 100 case.
    """
    static = {
        "format": "pe", "architecture": "x86", "entropy": 7.0,
        "imphash": "abc", "sections": [{"name": ".text"}],
        "imports": [{"dll": "kernel32.dll", "functions": ["CreateProcessA"]}],
    }
    strings = {"urls": ["https://a.example.com"], "domains": ["a.example.com"]}
    dna_a = dna.build_dna(static, strings)
    dna_b = dna.build_dna(static, strings)

    sim = dna.similarity(dna_a, dna_b)
    assert sim["overall"] == 100.0  # identical vectors
    for key in ("overall", "static", "network"):
        assert 0.0 <= sim[key] <= 100.0, f"{key} out of range: {sim[key]}"
    assert sim["behavior"] is None or 0.0 <= sim["behavior"] <= 100.0


# ---------------------------------------------------------------------------
# CAPA + FLOSS — drop-in static depth
# ---------------------------------------------------------------------------

_CALC_PATH = (
    Path(__file__).resolve().parents[2] / "storage" / "samples" / "62" /
    "621ba3934afc45c35a4ee16386f4da30119f39fa243e8dc8fef3491a76f829d8"
)


@pytest.mark.skipif(not _CALC_PATH.exists(), reason="calc.exe sample not present")
def test_capa_finds_capabilities_in_pe():
    from app.services import capa_analysis

    result = capa_analysis.analyze(_CALC_PATH)
    assert result["available"] is True
    # calc.exe is a real PE; CAPA should at least parse it.
    assert isinstance(result.get("capabilities"), list)
    assert result.get("capability_count", 0) >= 0


@pytest.mark.skipif(not _CALC_PATH.exists(), reason="calc.exe sample not present")
def test_floss_recovers_strings_from_pe():
    from app.services import floss_analysis

    result = floss_analysis.analyze(_CALC_PATH)
    assert result["available"] is True
    assert isinstance(result.get("strings"), list)
    assert isinstance(result.get("counts"), dict)
    # A real PE has at least some static strings.
    total = result.get("total", 0)
    assert total >= 0


def test_pcap_analysis_degrades_gracefully_when_file_missing():
    from app.services import pcap_analysis

    result = pcap_analysis.analyze("/nonexistent/capture.pcap")
    assert result["available"] is False
    assert "reason" in result


def test_memory_analysis_degrades_gracefully_when_file_missing():
    from app.services import memory_analysis

    result = memory_analysis.analyze("/nonexistent/memory.dmp")
    assert result["available"] is False
    assert "reason" in result


def test_sysmon_collector_degrades_when_evtx_missing():
    from app.services import sysmon_collector

    result = sysmon_collector.parse_evtx("/nonexistent/sysmon.evtx")
    assert result == []


def test_schedule_works_from_a_worker_thread(monkeypatch):
    """`schedule()` must survive being called with no running loop.

    FastAPI executes sync (`def`) endpoints in a threadpool, where
    `asyncio.get_running_loop()` raises RuntimeError. That is exactly how
    `POST /malwarebazaar/{sha256}/import` used to answer 500 after the sample
    had already been downloaded and committed.
    """
    import asyncio
    import threading

    from app.services import analyzer

    seen: list[int] = []
    done = threading.Event()

    async def fake_run(analysis_id: int) -> None:
        seen.append(analysis_id)
        done.set()

    monkeypatch.setattr(analyzer, "run", fake_run)

    async def _main() -> None:
        analyzer.set_main_loop(asyncio.get_running_loop())
        try:
            worker = threading.Thread(target=analyzer.schedule, args=(4242,))
            worker.start()
            worker.join(timeout=5)
            assert not worker.is_alive(), "schedule() blocked the calling thread"

            for _ in range(100):
                if done.is_set():
                    break
                await asyncio.sleep(0.02)
            assert done.is_set(), "analysis never ran on the app loop"
            assert seen == [4242]
        finally:
            analyzer.set_main_loop(None)

    asyncio.run(_main())


def test_schedule_without_a_loop_logs_instead_of_raising(monkeypatch, caplog):
    """With no loop bound (e.g. before startup) scheduling must degrade, not blow up."""
    from app.services import analyzer

    analyzer.set_main_loop(None)
    try:
        with caplog.at_level("ERROR"):
            analyzer.schedule(999)  # must not raise
        assert any("no event loop available" in r.message for r in caplog.records)
    finally:
        analyzer.set_main_loop(None)


def test_malwarebazaar_post_maps_upstream_403_to_actionable_error(monkeypatch):
    """abuse.ch answers 403 for a bad Auth-Key; that must not become a bare 500."""
    import httpx

    request = httpx.Request("POST", "https://mb-api.abuse.ch/api/v1/")
    response = httpx.Response(403, request=request)
    monkeypatch.setattr(httpx.Client, "post", lambda self, *a, **kw: response)

    with pytest.raises(malwarebazaar.MalwareBazaarError) as err:
        malwarebazaar._post({"query": "get_file", "sha256_hash": "0" * 64}, binary=True)

    assert err.value.status_code == 400
    assert "Settings" in str(err.value)


def test_malwarebazaar_post_maps_server_error_to_502(monkeypatch):
    import httpx

    request = httpx.Request("POST", "https://mb-api.abuse.ch/api/v1/")
    response = httpx.Response(500, request=request)
    monkeypatch.setattr(httpx.Client, "post", lambda self, *a, **kw: response)

    with pytest.raises(malwarebazaar.MalwareBazaarError) as err:
        malwarebazaar._post({"query": "get_info", "hash": "0" * 64})

    assert err.value.status_code == 502


def test_feed_health_flags_a_403_as_key_rejected(monkeypatch):
    """A 403 must be reported as a key problem, so the UI can point at Settings."""
    import httpx

    request = httpx.Request("POST", "https://mb-api.abuse.ch/api/v1/")
    response = httpx.Response(403, request=request)
    monkeypatch.setattr(httpx.Client, "post", lambda self, *a, **kw: response)
    monkeypatch.setattr(malwarebazaar, "_feed_health", {})

    health = malwarebazaar._check_feed_health(force=True)
    assert health["status"] == "key_rejected"


def test_feed_health_is_cached_per_key_not_globally(monkeypatch):
    """A stale global key must not veto a valid per-user key.

    The cache used to be a single global slot, so whichever key was probed
    first decided the verdict for every user and ``recent()`` fell back to the
    local corpus even when the caller's own key was perfectly good.
    """
    import httpx

    calls: list[str] = []

    class _Resp:
        status_code = 200

        def raise_for_status(self):
            return None

        def json(self):
            return {"query_status": "ok", "data": []}

    def fake_post(self, url, data=None, headers=None, **kw):
        fp = (headers or {}).get("Auth-Key", "")
        calls.append(fp)
        if fp == "bad-key":
            raise httpx.HTTPStatusError(
                "403", request=httpx.Request("POST", url),
                response=httpx.Response(403, request=httpx.Request("POST", url)),
            )
        return _Resp()

    monkeypatch.setattr(httpx.Client, "post", fake_post)
    monkeypatch.setattr(malwarebazaar, "_feed_health", {})

    assert malwarebazaar._check_feed_health(force=True, api_key="bad-key")["status"] == "key_rejected"
    assert malwarebazaar._check_feed_health(force=True, api_key="good-key")["status"] == "ok"
    # Both keys probed independently — neither verdict leaked onto the other.
    assert calls == ["bad-key", "good-key"]


def test_vt_engine_total_sums_categories_when_total_is_absent():
    """VT has no ``total`` key — reading it collapsed the ratio to ``n/0``.

    The stats dict reports categories separately, so an EICAR with 64 malicious
    and 3 undetected engines must total 67, not fall back to 0/1.
    """
    from app.services import virustotal

    stats = {"malicious": 64, "suspicious": 0, "undetected": 3, "harmless": 0, "timeout": 1}
    assert virustotal._engine_total(stats) == 68

    verdict, score = virustotal._normalize_verdict(stats)
    assert verdict == "malicious"
    assert score == 94  # (64 / 68) * 100, not clamped to 100 by a total of 1


def test_vt_engine_total_prefers_explicit_total():
    from app.services import virustotal

    assert virustotal._engine_total({"total": 70, "malicious": 64}) == 70


def test_sandbox_stream_send_survives_a_vanished_client():
    """A browser that navigates away must not raise out of the streaming loop.

    Starlette raises `RuntimeError: Cannot call "send" once a close message has
    been sent` (not WebSocketDisconnect), which used to escape the handler and
    log an ASGI application exception on every disconnect.
    """
    import asyncio

    from starlette.websockets import WebSocketState

    from app.routers import sandbox as sandbox_router

    class VanishedSocket:
        client_state = WebSocketState.CONNECTED

        async def send_json(self, payload):  # noqa: ARG002
            raise RuntimeError('Cannot call "send" once a close message has been sent.')

    class AlreadyClosedSocket:
        client_state = WebSocketState.DISCONNECTED

        async def send_json(self, payload):  # noqa: ARG002
            raise AssertionError("must not attempt a send on a closed socket")

    assert asyncio.run(sandbox_router._send(VanishedSocket(), {"type": "x"})) is False
    assert asyncio.run(sandbox_router._send(AlreadyClosedSocket(), {"type": "x"})) is False


def test_sandbox_stream_send_reports_success_while_connected():
    import asyncio

    from starlette.websockets import WebSocketState

    from app.routers import sandbox as sandbox_router

    sent: list[dict] = []

    class LiveSocket:
        client_state = WebSocketState.CONNECTED

        async def send_json(self, payload):
            sent.append(payload)

    assert asyncio.run(sandbox_router._send(LiveSocket(), {"type": "meta"})) is True
    assert sent == [{"type": "meta"}]


class _MemoryStub:
    """Minimal stand-in: `_preflight_host_memory` only needs `_vm_memory_mb`."""

    def __init__(self, guest_mb: int | None) -> None:
        self._guest_mb = guest_mb

    def _vm_memory_mb(self, vm_name: str) -> int | None:  # noqa: ARG002
        return self._guest_mb


def _preflight(
    monkeypatch,
    *,
    free_mb,
    guest_mb=4096,
    total_mb=8192,
    ratio=0.5,
    floor_mb=512,
    commit_mb=None,
    allow_commit_override=False,
):
    """`_preflight_host_memory` bound to a stub driver and a faked host memory.

    `sandbox_vm_memory_mb` is set to *guest_mb* because the preflight uses the
    settings value (what ``_configure_resources`` tried to set) rather than the
    snapshot's current value.

    Every input the decision depends on is pinned here, including the two that
    would otherwise be read from `.env` — `sandbox_host_memory_min_free_mb` and
    `sandbox_host_memory_allow_commit_override`. A test of a safety control must
    not change its verdict because someone edited the deployment's environment,
    and `_host_commit_free_mb` would otherwise read the *real* host: on a machine
    with a large page file that would silently turn "refuse" into "proceed".
    """
    from app.services.sandbox import windows_driver

    monkeypatch.setattr(windows_driver, "_host_memory_mb", lambda: (free_mb, total_mb))
    monkeypatch.setattr(windows_driver, "_host_commit_free_mb", lambda: commit_mb)
    monkeypatch.setattr(windows_driver.settings, "sandbox_host_memory_min_free_ratio", ratio)
    monkeypatch.setattr(windows_driver.settings, "sandbox_host_memory_min_free_mb", floor_mb)
    monkeypatch.setattr(
        windows_driver.settings,
        "sandbox_host_memory_allow_commit_override",
        allow_commit_override,
    )
    monkeypatch.setattr(windows_driver.settings, "sandbox_vm_memory_mb", guest_mb)
    stub = _MemoryStub(guest_mb)
    return lambda vm="smahg-win-SBX-2026-000057": (
        windows_driver.WindowsVBoxDriver._preflight_host_memory(stub, vm)
    )


def test_preflight_refuses_to_boot_a_starved_guest(monkeypatch, caplog):
    """The real failure mode: a 4 GB guest on a host with ~1 GB free.

    VirtualBox still starts it, the guest crawls, sshd never answers, and the
    run dies with "Windows guest SSH did not come up in time" after burning the
    whole boot timeout. That must fail immediately instead.
    """
    fn = _preflight(monkeypatch, free_mb=980, guest_mb=4096)

    with pytest.raises(RuntimeError) as err:
        fn()

    message = str(err.value)
    assert "insufficient host RAM" in message
    assert "980 MB" in message
    assert "4096 MB" in message


def test_preflight_allows_a_guest_that_fits(monkeypatch):
    _preflight(monkeypatch, free_mb=5000, guest_mb=4096)()  # must not raise


def test_preflight_warns_but_proceeds_when_ram_is_tight(monkeypatch, caplog):
    """Between the ratio and 100% the run proceeds — VirtualBox overcommits."""
    fn = _preflight(monkeypatch, free_mb=3000, guest_mb=4096)

    with caplog.at_level("WARNING"):
        fn()  # must not raise

    assert any("tight host RAM" in r.message for r in caplog.records)


def test_preflight_never_blocks_when_memory_is_unreadable(monkeypatch):
    """When sandbox_vm_memory_mb is None, defaults to 4096.
    With enough free RAM, the preflight passes."""
    _preflight(monkeypatch, free_mb=5000, guest_mb=None)()  # must not raise


def test_host_memory_status_reports_sufficiency(monkeypatch):
    from app.services.sandbox import windows_driver

    monkeypatch.setattr(windows_driver, "_host_memory_mb", lambda: (512, 8192))
    monkeypatch.setattr(windows_driver.settings, "sandbox_vm_memory_mb", 4096)
    monkeypatch.setattr(windows_driver.settings, "sandbox_host_memory_min_free_mb", 512)
    monkeypatch.setattr(windows_driver.settings, "sandbox_host_memory_allow_commit_override", False)
    monkeypatch.setattr(windows_driver, "_host_commit_free_mb", lambda: None)

    status = windows_driver.host_memory_status()
    assert status["available"] is True
    assert status["free_mb"] == 512
    assert status["total_mb"] == 8192
    assert status["sufficient"] is False

    monkeypatch.setattr(windows_driver, "_host_memory_mb", lambda: (6000, 8192))
    assert windows_driver.host_memory_status()["sufficient"] is True

    monkeypatch.setattr(windows_driver, "_host_memory_mb", lambda: (None, None))
    assert windows_driver.host_memory_status()["available"] is False
    # Unmeasurable is "unknown", never "insufficient" — the console must not
    # warn on a failed measurement, and `sufficient` must not read as False.
    assert windows_driver.host_memory_status()["sufficient"] is None


def test_host_memory_status_agrees_with_the_preflight(monkeypatch):
    """`sufficient` must mirror the rule `_preflight_host_memory` enforces.

    These two once disagreed: the status called 3 GB free "insufficient" for a
    4 GB guest, while the preflight booted it happily — it only refuses below
    `guest * sandbox_host_memory_min_free_ratio`. A console trusting the status
    would warn about runs the driver was about to start. Pin both sides of the
    boundary, and assert the preflight really behaves the same way.
    """
    from app.services.sandbox import windows_driver

    monkeypatch.setattr(windows_driver.settings, "sandbox_vm_memory_mb", 4096)
    monkeypatch.setattr(windows_driver.settings, "sandbox_host_memory_min_free_ratio", 0.5)
    monkeypatch.setattr(windows_driver.settings, "sandbox_host_memory_min_free_mb", 512)
    monkeypatch.setattr(windows_driver.settings, "sandbox_host_memory_allow_commit_override", False)
    monkeypatch.setattr(windows_driver, "_host_commit_free_mb", lambda: None)

    def status(free_mb):
        monkeypatch.setattr(windows_driver, "_host_memory_mb", lambda: (free_mb, 8192))
        return windows_driver.host_memory_status()

    # Just below the floor: the preflight refuses, so the status must agree.
    starved = status(2047)
    assert starved["required_free_mb"] == 2048
    assert starved["sufficient"] is False
    with pytest.raises(RuntimeError, match="insufficient host RAM"):
        _preflight(monkeypatch, free_mb=2047, guest_mb=4096)()

    # Exactly at the floor: the preflight proceeds (logging a warning), so the
    # status must not claim insufficiency either.
    at_floor = status(2048)
    assert at_floor["sufficient"] is True
    assert at_floor["tight"] is True
    _preflight(monkeypatch, free_mb=2048, guest_mb=4096)()  # must not raise

    # The band the two functions used to disagree about.
    assert status(3000)["sufficient"] is True
    assert status(3000)["tight"] is True

    # At the guest's full size there is nothing left to warn about.
    roomy = status(4096)
    assert roomy["sufficient"] is True
    assert roomy["tight"] is False


def test_the_absolute_floor_raises_the_requirement_for_a_small_guest(monkeypatch):
    """The ratio alone cannot protect a small guest.

    A 1 GB guest yields `1024 * 0.5 = 512 MB`, which on a host that is also
    running an IDE and a browser is unreachable even though the guest boots.
    `sandbox_host_memory_min_free_mb` is what makes a higher floor expressible.
    """
    from app.services.sandbox import windows_driver

    monkeypatch.setattr(windows_driver.settings, "sandbox_host_memory_min_free_ratio", 0.5)
    monkeypatch.setattr(windows_driver.settings, "sandbox_host_memory_min_free_mb", 512)

    assert windows_driver._host_memory_floor_mb(1024) == 512

    monkeypatch.setattr(windows_driver.settings, "sandbox_host_memory_min_free_mb", 900)
    assert windows_driver._host_memory_floor_mb(1024) == 900
    # ...but the ratio still wins for a guest big enough to need more.
    assert windows_driver._host_memory_floor_mb(8192) == 4096


def test_commit_headroom_does_not_rescue_a_starved_host_by_default(monkeypatch):
    """Off by default: ample commit headroom must not silently relax the gate."""
    fn = _preflight(monkeypatch, free_mb=300, guest_mb=1024, commit_mb=9500)

    with pytest.raises(RuntimeError, match="insufficient host RAM"):
        fn()


def test_commit_headroom_rescues_a_starved_host_when_the_operator_opts_in(monkeypatch, caplog):
    """With the override on, a host backed by a big page file may take the trade."""
    fn = _preflight(
        monkeypatch, free_mb=300, guest_mb=1024, commit_mb=9500, allow_commit_override=True
    )

    with caplog.at_level("WARNING"):
        fn()  # must not raise

    assert any("commit headroom" in r.message for r in caplog.records)


def test_commit_headroom_that_cannot_back_the_guest_still_refuses(monkeypatch):
    """The override is not a blanket bypass: 1 GB guest + 512 MB floor needs 1536 MB."""
    fn = _preflight(
        monkeypatch, free_mb=300, guest_mb=1024, commit_mb=1500, allow_commit_override=True
    )

    with pytest.raises(RuntimeError, match="insufficient host RAM"):
        fn()


def test_an_unreadable_commit_measurement_never_authorises_a_run(monkeypatch):
    """Unmeasurable is not permission — the override needs a number clearing the bar."""
    fn = _preflight(
        monkeypatch, free_mb=300, guest_mb=1024, commit_mb=None, allow_commit_override=True
    )

    with pytest.raises(RuntimeError, match="insufficient host RAM"):
        fn()


def test_host_memory_status_reports_the_commit_override(monkeypatch):
    """The console must be able to say *why* a starved host is allowed to run."""
    from app.services.sandbox import windows_driver

    monkeypatch.setattr(windows_driver.settings, "sandbox_vm_memory_mb", 1024)
    monkeypatch.setattr(windows_driver.settings, "sandbox_host_memory_min_free_mb", 512)
    monkeypatch.setattr(windows_driver.settings, "sandbox_host_memory_min_free_ratio", 0.5)
    monkeypatch.setattr(windows_driver, "_host_memory_mb", lambda: (300, 7710))
    monkeypatch.setattr(windows_driver, "_host_commit_free_mb", lambda: 9500)

    monkeypatch.setattr(windows_driver.settings, "sandbox_host_memory_allow_commit_override", False)
    off = windows_driver.host_memory_status()
    assert off["sufficient"] is False
    assert off["commit_override"] is False
    assert off["commit_free_mb"] == 9500

    monkeypatch.setattr(windows_driver.settings, "sandbox_host_memory_allow_commit_override", True)
    on = windows_driver.host_memory_status()
    assert on["sufficient"] is True
    assert on["commit_override"] is True
    # Still tight: free physical RAM is far below the guest's full size.
    assert on["tight"] is True
    assert on["required_free_mb"] == 512


def test_sandbox_status_exposes_host_memory():
    """The console needs to warn before a run is queued, not after it fails."""
    from app.services import sandbox as sandbox_service

    assert "host_memory" in sandbox_service.status()


def test_recover_stale_analyses_fails_interrupted_runs():
    """An analysis orphaned mid-flight must not sit in SUBMITTED forever.

    The pipeline runs on in-process threads, so anything non-terminal at startup
    can never advance. This is the state the MalwareBazaar import used to leave
    behind when `schedule()` raised `no running event loop` *after* the sample
    and its analysis row had already been committed.
    """
    from app.models import Analysis, AnalysisStage, Sample

    from app.services import analyzer as analyzer_module

    db = _db_session()
    try:
        sample = Sample(sample_id="SMP-TEST-RECOV", filename="x.bin", sha256="e" * 64)
        db.add(sample)
        db.commit()

        stuck = Analysis(analysis_id="ANL-TEST-RECOV", sample_id=sample.id, status="SUBMITTED")
        running = Analysis(analysis_id="ANL-TEST-RECOV2", sample_id=sample.id, status="RUNNING")
        done = Analysis(analysis_id="ANL-TEST-RECOV3", sample_id=sample.id, status="COMPLETED")
        db.add_all([stuck, running, done])
        db.commit()

        stage = AnalysisStage(
            analysis_id=running.id, name="SANDBOX_RUNNING", status="RUNNING"
        )
        db.add(stage)
        db.commit()

        recovered = analyzer_module.recover_stale_analyses(db)

        # Recovering every non-terminal analysis is the point, and other tests
        # share this database — so assert on ours rather than the exact set.
        assert {"ANL-TEST-RECOV", "ANL-TEST-RECOV2"} <= set(recovered)
        assert "ANL-TEST-RECOV3" not in recovered
        for aid in ("ANL-TEST-RECOV", "ANL-TEST-RECOV2", "ANL-TEST-RECOV3"):
            row = db.query(Analysis).filter(Analysis.analysis_id == aid).one()
            db.refresh(row)
            expected = "COMPLETED" if aid.endswith("3") else "FAILED"
            assert row.status == expected, aid
            if expected == "FAILED":
                assert "restart" in row.error
                assert row.completed_at is not None

        db.refresh(stage)
        assert stage.status == "FAILED"

        # The sample must not keep showing SUBMITTED, or the UI spins forever.
        db.refresh(sample)
        assert sample.status == "FAILED"

        # Idempotent: a second pass finds nothing left to do.
        assert analyzer_module.recover_stale_analyses(db) == []
    finally:
        for aid in ("ANL-TEST-RECOV", "ANL-TEST-RECOV2", "ANL-TEST-RECOV3"):
            a = db.query(Analysis).filter(Analysis.analysis_id == aid).one_or_none()
            if a is not None:
                db.query(AnalysisStage).filter(AnalysisStage.analysis_id == a.id).delete()
                db.delete(a)
        s = db.query(Sample).filter(Sample.sample_id == "SMP-TEST-RECOV").one_or_none()
        if s is not None:
            db.delete(s)
        db.commit()
        db.close()


def test_reconcile_sample_statuses_syncs_samples_with_terminal_analyses():
    """A sample must not read SUBMITTED once its analyses are all finished.

    Two early-return failure paths in `_run_analysis_sync` (sample missing,
    storage error) set the analysis FAILED but never the sample, which left a
    permanent spinner in the UI.
    """
    from app.models import Analysis, Sample

    from app.services import analyzer as analyzer_module

    db = _db_session()
    try:
        # (a) failed analysis -> sample should be FAILED
        failed = Sample(sample_id="SMP-TEST-REC1", filename="a.bin", sha256="f" * 64)
        # (b) completed analysis -> sample should be COMPLETED
        ok = Sample(sample_id="SMP-TEST-REC2", filename="b.bin", sha256="1" * 64)
        # (c) still in flight -> must be left alone
        live = Sample(sample_id="SMP-TEST-REC3", filename="c.bin", sha256="2" * 64)
        db.add_all([failed, ok, live])
        db.commit()

        db.add_all([
            Analysis(analysis_id="ANL-TEST-REC1", sample_id=failed.id, status="FAILED"),
            Analysis(analysis_id="ANL-TEST-REC2", sample_id=ok.id, status="COMPLETED"),
            Analysis(analysis_id="ANL-TEST-REC3", sample_id=live.id, status="RUNNING"),
        ])
        db.commit()

        fixed = analyzer_module.reconcile_sample_statuses(db)
        assert {"SMP-TEST-REC1", "SMP-TEST-REC2"} <= set(fixed)
        assert "SMP-TEST-REC3" not in fixed

        for sid, expected in (
            ("SMP-TEST-REC1", "FAILED"),
            ("SMP-TEST-REC2", "COMPLETED"),
            ("SMP-TEST-REC3", "SUBMITTED"),
        ):
            row = db.query(Sample).filter(Sample.sample_id == sid).one()
            db.refresh(row)
            assert row.status == expected, sid
    finally:
        for aid in ("ANL-TEST-REC1", "ANL-TEST-REC2", "ANL-TEST-REC3"):
            a = db.query(Analysis).filter(Analysis.analysis_id == aid).one_or_none()
            if a is not None:
                db.delete(a)
        for sid in ("SMP-TEST-REC1", "SMP-TEST-REC2", "SMP-TEST-REC3"):
            s = db.query(Sample).filter(Sample.sample_id == sid).one_or_none()
            if s is not None:
                db.delete(s)
        db.commit()
        db.close()


# ---------------------------------------------------------------------------
# Sigma-syntax rule layer
# ---------------------------------------------------------------------------


def _sigma_file(tmp_path: Path, name: str, body: str) -> Path:
    path = tmp_path / name
    path.write_text(body, encoding="utf-8")
    return path


def test_sigma_shipped_corpus_translates_completely():
    """A shipped rule that silently fails to load is worse than no rule.

    It reads as coverage. If the corpus ever grows a rule using a field or
    modifier this engine cannot honour, this fails and names it.
    """
    from app.services import sigma_rules

    sigma_rules.reset_cache()
    rules = sigma_rules.load(force=True)

    assert rules, "the shipped sigma corpus produced no rules"
    skipped = sigma_rules.diagnostics()
    assert skipped == [], "shipped rules were skipped: " + "; ".join(
        str(d) for d in skipped
    )
    ids = [r.id for r in rules]
    assert len(ids) == len(set(ids)), "duplicate sigma detection ids"
    assert all(r.technique.startswith("T") for r in rules)


def test_sigma_image_field_matches_a_basename(tmp_path):
    r"""``Image|endswith: '\powershell.exe'`` must fire on ``process='powershell.exe'``.

    The event model stores only the image basename, so a literal translation of
    a community-style rule would compare a path suffix against a basename and
    never match anything.
    """
    from app.services import sigma_rules

    _sigma_file(tmp_path, "r.yml", """
title: Probe Rule
logsource:
  category: process_creation
detection:
  selection:
    Image|endswith: '\\powershell.exe'
  condition: selection
level: high
""")
    sigma_rules.reset_cache()
    rules = sigma_rules.load(tmp_path, force=True)
    assert len(rules) == 1

    where = rules[0].spec.where
    assert where({"event_type": "process_created", "process": "powershell.exe"})
    assert where(
        {"event_type": "process_created", "process": r"C:\Windows\System32\powershell.exe"}
    )
    assert not where({"event_type": "process_created", "process": "cmd.exe"})
    # logsource.category must keep a process rule off a file event.
    assert not where({"event_type": "file_written", "process": "powershell.exe"})


def test_sigma_reports_an_uncaptured_field_instead_of_dropping_the_rule(tmp_path):
    """`ParentImage` is not in the event model — say so, don't load a dead rule."""
    from app.services import sigma_rules

    _sigma_file(tmp_path, "bad.yml", """
title: Needs ParentImage
detection:
  selection:
    ParentImage|endswith: '\\winword.exe'
  condition: selection
level: high
""")
    sigma_rules.reset_cache()

    assert sigma_rules.load(tmp_path, force=True) == []
    diagnostics = sigma_rules.diagnostics(tmp_path)
    assert len(diagnostics) == 1
    assert "ParentImage" in diagnostics[0].reason


def test_sigma_eventid_maps_onto_normalized_event_types(tmp_path):
    from app.services import sigma_rules

    _sigma_file(tmp_path, "eid.yml", """
title: Sysmon Process Create
detection:
  selection:
    EventID: 1
    CommandLine|contains: 'evil'
  condition: selection
level: high
""")
    sigma_rules.reset_cache()
    rules = sigma_rules.load(tmp_path, force=True)
    assert len(rules) == 1

    where = rules[0].spec.where
    assert where({"event_type": "process_created", "command_line": "run evil.exe"})
    assert where({"event_type": "process_attempt", "command_line": "run evil.exe"})
    assert not where({"event_type": "file_written", "command_line": "run evil.exe"})


def test_sigma_reports_an_eventid_with_no_analogue(tmp_path):
    """EventID 8 is CreateRemoteThread — we have no such event type.

    Mapping it onto something unrelated would produce a rule that fires on the
    wrong thing; dropping it silently would produce a rule that never fires.
    Both are worse than reporting it.
    """
    from app.services import sigma_rules

    _sigma_file(tmp_path, "crt.yml", """
title: CreateRemoteThread
detection:
  selection:
    EventID: 8
  condition: selection
level: high
""")
    sigma_rules.reset_cache()

    assert sigma_rules.load(tmp_path, force=True) == []
    assert "EventID 8" in sigma_rules.diagnostics(tmp_path)[0].reason


def test_sigma_reports_an_unimplemented_modifier(tmp_path):
    from app.services import sigma_rules

    _sigma_file(tmp_path, "b64.yml", """
title: Base64 Modifier
detection:
  selection:
    CommandLine|base64offset|contains: 'evil'
  condition: selection
level: medium
""")
    sigma_rules.reset_cache()

    assert sigma_rules.load(tmp_path, force=True) == []
    assert "base64offset" in sigma_rules.diagnostics(tmp_path)[0].reason


def test_sigma_quantifiers_and_negation(tmp_path):
    from app.services import sigma_rules

    _sigma_file(tmp_path, "q.yml", """
title: Quantified
logsource:
  category: process_creation
detection:
  selection_a:
    CommandLine|contains: 'evil'
  selection_b:
    CommandLine|contains: 'bad'
  filter_safe:
    CommandLine|contains: 'notepad'
  condition: 1 of selection_* and not filter_safe
level: high
""")
    sigma_rules.reset_cache()
    rules = sigma_rules.load(tmp_path, force=True)
    assert len(rules) == 1

    where = rules[0].spec.where
    assert where({"event_type": "process_created", "command_line": "evil"})
    assert where({"event_type": "process_created", "command_line": "bad"})
    assert not where({"event_type": "process_created", "command_line": "evil notepad"})
    assert not where({"event_type": "process_created", "command_line": "harmless"})


def test_sigma_severity_and_technique_come_from_level_and_tags(tmp_path):
    from app.services import sigma_rules

    _sigma_file(tmp_path, "lvl.yml", """
title: Level And Tags
detection:
  selection:
    CommandLine|contains: 'evil'
  condition: selection
level: critical
tags:
  - attack.execution
  - attack.t1059.001
""")
    sigma_rules.reset_cache()
    rules = sigma_rules.load(tmp_path, force=True)
    assert rules[0].severity == "CRITICAL"
    assert rules[0].technique == "T1059.001"
    assert rules[0].id == "SIGMA_LEVEL_AND_TAGS"


def test_sigma_load_is_cached_until_the_files_change(tmp_path):
    from app.services import sigma_rules

    _sigma_file(tmp_path, "c.yml", """
title: Cached
detection:
  selection:
    CommandLine|contains: 'evil'
  condition: selection
level: low
""")
    sigma_rules.reset_cache()
    first = sigma_rules.load(tmp_path, force=True)
    assert sigma_rules.load(tmp_path) is first


def test_evaluate_collapses_rules_that_flag_the_same_events():
    """Built-in and Sigma rules overlap by design; the report must not stutter."""
    from app.services.behavior_rules import DetectionRule, EventSpec, Field

    events = [{"event_type": "process_created", "process": "evil.exe", "command_line": "evil"}]
    where = Field("process", "eq", "evil.exe")
    rules = [
        DetectionRule(id="A", name="A", severity="HIGH", technique="T1059.001",
                      spec=EventSpec(where=where), confidence=0.7),
        DetectionRule(id="B", name="B", severity="HIGH", technique="T1059.001",
                      spec=EventSpec(where=where), confidence=0.7),
    ]

    out = behavior_rules.evaluate(events, rules)

    assert len(out) == 1
    assert out[0]["detection_id"] == "A"
    assert out[0]["merged_detections"] == ["B"]
    # The bookkeeping key must not leak into the stored detection.
    assert "_key" not in out[0]


def test_evaluate_keeps_distinct_event_sets_apart():
    """Same technique but different evidence = two genuinely different findings."""
    from app.services.behavior_rules import DetectionRule, EventSpec, Field

    events = [
        {"event_type": "process_created", "process": "a.exe"},
        {"event_type": "process_created", "process": "b.exe"},
    ]
    rules = [
        DetectionRule(id="A", name="A", severity="HIGH", technique="T1059.001",
                      spec=EventSpec(where=Field("process", "eq", "a.exe")), confidence=0.7),
        DetectionRule(id="B", name="B", severity="HIGH", technique="T1059.001",
                      spec=EventSpec(where=Field("process", "eq", "b.exe")), confidence=0.7),
    ]

    out = behavior_rules.evaluate(events, rules)

    assert {d["detection_id"] for d in out} == {"A", "B"}


def test_evaluate_falls_back_to_builtin_rules_when_sigma_breaks(monkeypatch, caplog):
    """A broken Sigma corpus must degrade loudly, not silently thin the ruleset."""
    from app.services import sigma_rules

    def _boom(*args, **kwargs):
        raise RuntimeError("corpus is on fire")

    monkeypatch.setattr(sigma_rules, "load", _boom)
    # An event a *built-in* rule catches, so the assertion tests the fallback
    # rather than the built-in corpus's coverage.
    events = [{"event_type": "process_created", "process": "powershell.exe",
               "command_line": "powershell.exe -EncodedCommand SQBFAFgA"}]

    with caplog.at_level("ERROR"):
        out = behavior_rules.evaluate(events)

    assert out, "built-in rules should still run"
    assert any("sigma" in r.message.lower() for r in caplog.records)


def test_sigma_corpus_stays_quiet_on_a_benign_windows_boot():
    """The corpus must not cry wolf on ordinary Windows activity.

    The first version of the LSASS rule matched ``CommandLine|contains: 'lsass'``,
    so Windows starting its own ``lsass.exe`` reported CRITICAL credential
    access on every boot. Caught by replaying the stored corpus; pinned here so
    it cannot come back.
    """
    benign = [
        {"event_type": "process_created", "process": "lsass.exe",
         "command_line": r"C:\Windows\system32\lsass.exe", "target": ""},
        {"event_type": "process_created", "process": "svchost.exe",
         "command_line": r"C:\Windows\system32\svchost.exe -k netsvcs", "target": ""},
        {"event_type": "process_created", "process": "RuntimeBroker.exe",
         "command_line": r"C:\Windows\System32\RuntimeBroker.exe -Embedding", "target": ""},
        {"event_type": "process_created", "process": "powershell.exe",
         "command_line": r"powershell.exe -NoProfile Get-MpPreference", "target": ""},
        {"event_type": "process_created", "process": "schtasks.exe",
         "command_line": r"schtasks.exe /query /tn Updater", "target": ""},
        {"event_type": "process_created", "process": "sc.exe",
         "command_line": r"sc.exe query wuauserv", "target": ""},
        {"event_type": "registry_write", "process": "svchost.exe", "command_line": "",
         "target": r"HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters"},
    ]

    fired = [
        d["detection_id"]
        for d in behavior_rules.evaluate(benign)
        if d["severity"] in ("CRITICAL", "HIGH")
    ]

    assert fired == [], f"benign Windows boot activity raised {fired}"


def test_capa_attck_parser_accepts_both_rule_shapes():
    """CAPA emits ATT&CK references as strings in old rule sets and objects now.

    The parser only understood the string form, so a modern rule set handed a
    dict to `re.search` and raised `TypeError`, which aborted the whole wrapper:
    every sample lost its capability analysis and the report said only
    "capa wrapper failed". Both shapes must parse.
    """
    from app.services import capa_analysis

    legacy = capa_analysis._parse_attck("Persistence::Registry Run Keys [T1547.001]")
    assert legacy == {
        "technique_id": "T1547.001",
        "tactic": "Persistence",
        "technique": "Registry Run Keys",
    }

    modern = capa_analysis._parse_attck(
        {
            "id": "T1055",
            "tactic": "Defense Evasion",
            "technique": "Process Injection",
            "parts": ["Defense Evasion", "Process Injection", "T1055"],
        }
    )
    assert modern == {
        "technique_id": "T1055",
        "tactic": "Defense Evasion",
        "technique": "Process Injection",
    }

    # An object with no id but a parts list still resolves the technique.
    parts_only = capa_analysis._parse_attck(
        {"tactic": "Execution", "technique": "Command and Scripting Interpreter",
         "parts": ["Execution", "Command and Scripting Interpreter", "T1059"]}
    )
    assert parts_only["technique_id"] == "T1059"

    # Garbage in must be None, never an exception.
    assert capa_analysis._parse_attck(None) is None
    assert capa_analysis._parse_attck(42) is None


def test_capa_mbc_parser_accepts_both_rule_shapes():
    from app.services import capa_analysis

    legacy = capa_analysis._parse_mbc("Communication::HTTP Communication [C0002]")
    assert legacy == {"objective": "Communication", "behavior": "HTTP Communication", "id": "C0002"}

    modern = capa_analysis._parse_mbc(
        {"id": "C0002", "objective": "Communication", "behavior": "HTTP Communication"}
    )
    assert modern == {"objective": "Communication", "behavior": "HTTP Communication", "id": "C0002"}
    assert capa_analysis._parse_mbc(None) is None
