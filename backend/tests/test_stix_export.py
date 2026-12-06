"""Tests for the STIX 2.1 export (`services/stix_export.py`).

Every validity assertion goes through the **real `stix2` parser**. That matters:
the defects this module was fixed for all looked fine by inspection and only
showed up when a strict parser read the output — a hand-rolled regex assertion
would have restated the bug rather than caught it.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient
from stix2 import parse

from app.database import Base, SessionLocal, engine
from app.main import app
from app.models import (
    Analysis,
    AttackObservation,
    IOC,
    Sample,
    User,
    YARAMatch,
    YARARule,
)
from app.services import stix_export as stix

pytest.importorskip("stix2")

NOW = datetime(2026, 9, 18, 12, 0, 0, tzinfo=timezone.utc)


class Row:
    """Stand-in for a SQLAlchemy row; the converters only read attributes."""

    def __init__(self, **kw):
        self.__dict__.update(kw)


def ioc(ioc_type: str, value: str, *, filtered: bool = False, confidence: float = 0.8, **kw):
    return Row(
        id=abs(hash((ioc_type, value))) % 10_000,
        type=ioc_type,
        value=value,
        source=kw.pop("source", "sandbox"),
        confidence=confidence,
        score=kw.pop("score", 0.75),
        filtered=filtered,
        first_seen=kw.pop("first_seen", NOW),
        **kw,
    )


def observation(technique_id: str, name: str = "", ts: datetime | None = None):
    return Row(
        technique_id=technique_id,
        technique_name=name or technique_id,
        tactic="execution",
        timestamp=ts or NOW,
    )


def match(rule_name: str, family: str = "", **kw):
    return Row(
        id=abs(hash(rule_name)) % 10_000,
        rule_name=rule_name,
        family=family,
        severity="HIGH",
        tags=[],
        description=kw.pop("description", ""),
        created_at=kw.pop("created_at", NOW),
        **kw,
    )


def assert_all_valid(objects: list[dict]) -> None:
    """Every object must survive strict validation (no `allow_custom` escape)."""
    assert objects, "expected at least one object"
    for obj in objects:
        try:
            parse(__import__("json").dumps(obj), allow_custom=False)
        except Exception as exc:  # noqa: BLE001
            pytest.fail(f"{obj.get('type')} {obj.get('name')!r} is invalid: {exc}")


# ---------------------------------------------------------------------------
# The bundle itself
# ---------------------------------------------------------------------------

def test_bundle_omits_spec_version_and_its_objects_are_2_1():
    """The canonical STIX 2.1 Bundle form, and both alternatives are wrong.

    Declaring `"2.1"` is rejected by the spec; declaring the "correct" `"2.0"`
    is also rejected, because a 2.0 bundle may not contain 2.1 objects. Either
    way the *whole* bundle is invalid, so a strict consumer throws away every
    indicator in it. `stix2.Bundle(...).serialize()` simply omits the property.
    """
    bundle, report = stix.build_bundle(
        iocs=[ioc("domain", "evil-c2.badnet.net")],
        observations=[observation("T1059.001", "PowerShell")],
    )
    assert "spec_version" not in bundle
    assert bundle["objects"][0]["spec_version"] == "2.1"
    parse(__import__("json").dumps(bundle), allow_custom=False)  # must not raise
    assert report["validated"] is True


def test_bundle_id_is_a_uuid4():
    """A deterministic uuid5 id is rejected for bundles by the STIX parser."""
    bundle, _ = stix.build_bundle(iocs=[ioc("domain", "a.badnet.net")])
    assert bundle["id"].startswith("bundle--")
    assert uuid.UUID(bundle["id"].split("--", 1)[1]).version == 4


def test_object_ids_are_unique_and_deterministic():
    """Duplicate ids in one bundle are invalid; unstable ids break updates."""
    iocs = [ioc("domain", f"host{i}.badnet.net") for i in range(5)]
    bundle, _ = stix.build_bundle(iocs=iocs)
    ids = [o["id"] for o in bundle["objects"]]
    assert len(ids) == len(set(ids))

    again, _ = stix.build_bundle(iocs=iocs)
    assert [o["id"] for o in again["objects"]] == ids


def test_a_value_filtered_in_one_analysis_is_excluded_in_all_of_them():
    """The benign verdict belongs to the indicator, not to the row.

    `login.live.com` exists twice in the corpus: filtered in one analysis and
    not in another. Excluding only the filtered row still exported it as
    malicious intel, contradicting our own verdict.
    """
    bundle, report = stix.build_bundle(
        iocs=[
            ioc("domain", "login.live.com", filtered=True),
            ioc("domain", "login.live.com"),  # same value, unfiltered row
            ioc("domain", "evil-c2.badnet.net"),
        ],
        # The router passes the platform-wide set, which is what makes this hold
        # even when the filtered row falls outside the query window.
        filtered_values={("domain", "login.live.com")},
    )
    patterns = " ".join(o.get("pattern", "") for o in bundle["objects"])
    assert "login.live.com" not in patterns
    assert "evil-c2.badnet.net" in patterns
    assert report["excluded_filtered"] == 2


def test_filtered_values_are_derived_from_the_rows_when_not_supplied():
    bundle, report = stix.build_bundle(
        iocs=[ioc("domain", "login.live.com", filtered=True), ioc("domain", "evil-c2.badnet.net")]
    )
    patterns = " ".join(o.get("pattern", "") for o in bundle["objects"])
    assert "login.live.com" not in patterns
    assert report["excluded_filtered"] == 1


def test_vendor_infrastructure_is_excluded_even_when_the_row_was_never_scored():
    """The stored verdict is not the whole story.

    168 of 211 IOC rows in the live corpus predate the `score`/`filtered`
    columns, so they were never judged — and they shipped
    `slscr.update.microsoft.com` and `v10.events.data.microsoft.com` as
    `malicious-activity`. The export asks the IOC scorer instead of trusting a
    column that was never written.
    """
    bundle, report = stix.build_bundle(
        iocs=[
            ioc("domain", "slscr.update.microsoft.com", filtered=False, score=None),
            ioc("domain", "v10.events.data.microsoft.com", filtered=False, score=None),
            ioc("url", "http://www.msftconnecttest.com/connecttest.txt", filtered=False, score=None),
            ioc("domain", "evil-c2.badnet.net", filtered=False, score=None),
        ]
    )
    patterns = " ".join(o.get("pattern", "") for o in bundle["objects"])
    assert "microsoft.com" not in patterns
    assert "msftconnecttest" not in patterns
    assert "evil-c2.badnet.net" in patterns  # the safety net must not over-reach
    assert report["excluded_noise"] == 3
    assert report["excluded_filtered"] == 0
    assert len(bundle["objects"]) == 1


def test_the_scorer_is_asked_rather_than_re_implemented():
    """Placeholders and reserved addresses, not just vendor domains.

    An earlier version of the safety net re-derived the vendor-domain test from
    `is_benign_domain`, which caught `slscr.update.microsoft.com` and missed
    everything else the scorer already refuses. `bad.example.com` is a reserved
    documentation domain and `127.0.0.1` is loopback; both were shipping.
    """
    bundle, report = stix.build_bundle(
        iocs=[
            ioc("domain", "bad.example.com", filtered=False, score=None),
            ioc("ip", "127.0.0.1", filtered=False, score=None),
            ioc("ip", "10.0.0.5", filtered=False, score=None),
            ioc("ip", "45.33.32.156", filtered=False, score=None),
        ]
    )
    patterns = " ".join(o.get("pattern", "") for o in bundle["objects"])
    assert "example.com" not in patterns
    assert "127.0.0.1" not in patterns
    assert "10.0.0.5" not in patterns
    assert "45.33.32.156" in patterns
    assert report["excluded_noise"] == 3


def test_a_public_ipv6_indicator_is_exported():
    """The scorer used to discard every IPv6 indicator.

    `_is_public_ip` hard-coded `ip.version == 4`, so `is_public_ip` was False for
    every IPv6 address — while `ioc_pattern` builds `ipv6-addr` patterns for
    exactly those values. The two modules disagreed about whether IPv6
    indicators exist.
    """
    bundle, report = stix.build_bundle(
        iocs=[
            ioc("ip", "2606:4700:4700::1111", filtered=False, score=None),
            ioc("ip", "2001:db8::1", filtered=False, score=None),  # documentation range
        ]
    )
    patterns = " ".join(o.get("pattern", "") for o in bundle["objects"])
    assert "ipv6-addr:value = '2606:4700:4700::1111'" in patterns
    assert "2001:db8::1" not in patterns
    assert report["excluded_noise"] == 1


def test_a_value_that_is_not_its_type_is_rejected_not_skipped():
    """`payload.exe` is stored as a `domain`; it is neither benign nor a domain.

    Reported under `rejected_values`, separately from `skipped_types`, because
    "this type has no STIX observable" and "this value is not of this type" are
    different facts and only one of them is our own limitation.
    """
    bundle, report = stix.build_bundle(
        iocs=[
            ioc("domain", "payload.exe", filtered=False, score=None),
            ioc("domain", "socket.socket", filtered=False, score=None),
            ioc("domain", "s.connect", filtered=False, score=None),
            ioc("domain", "calc.pdb", filtered=False, score=None),
            ioc("domain", "stage1.sh", filtered=False, score=None),
            ioc("domain", "readme.txtpk", filtered=False, score=None),
            ioc("encoded_blob", "SQBFAFgA", filtered=False, score=None),
            ioc("domain", "evil-c2.badnet.net", filtered=False, score=None),
        ]
    )
    patterns = " ".join(o.get("pattern", "") for o in bundle["objects"])
    for bad in ("payload.exe", "socket.socket", "s.connect", "calc.pdb", "stage1.sh", "readme.txtpk"):
        assert bad not in patterns, f"{bad} shipped as a domain-name observable"
    assert "evil-c2.badnet.net" in patterns
    assert report["rejected_values"] == {"domain": 6}
    assert report["skipped_types"] == {"encoded_blob": 1}
    assert len(bundle["objects"]) == 1


def test_the_two_exclusion_counts_are_reported_separately():
    """One says "we judged this benign", the other "we never judged it".

    Folding them together would hide that rows are going unscored, which is the
    condition that produced the leak in the first place.
    """
    _, report = stix.build_bundle(
        iocs=[
            ioc("domain", "login.live.com", filtered=True),
            ioc("domain", "v10.events.data.microsoft.com", filtered=False, score=None),
        ]
    )
    assert report["excluded_filtered"] == 1
    assert report["excluded_noise"] == 1


# ---------------------------------------------------------------------------
# Pattern escaping — the defect that made 18/275 objects unparseable
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "value",
    [
        "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        "C:\\Users\\Public\\payload.exe",
        "C:\\ProgramData\\winmgr\\syswinprdrvc.exe",
        "it's a trap",
        "C:\\Temp\\o'brien\\a.exe",
    ],
)
def test_windows_paths_and_quotes_are_escaped(value):
    """Backslash and quote are the two characters the pattern grammar gives
    meaning to, and Windows paths are made of the first.

    Interpolating them raw produced patterns a strict parser rejects — and the
    objects it rejected were exactly the DFIR-relevant ones (registry keys, file
    paths). This asserts both that the result parses and that nothing was lost.
    """
    mapped = stix.ioc_pattern("registry_path", value)
    assert mapped is not None
    _, pattern = mapped
    assert_all_valid(
        [
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": "indicator--00000000-0000-4000-8000-000000000000",
                "created": "2026-01-01T00:00:00.000Z",
                "modified": "2026-01-01T00:00:00.000Z",
                "valid_from": "2026-01-01T00:00:00.000Z",
                "pattern": pattern,
                "pattern_type": "stix",
            }
        ]
    )

    # Reverse the documented escaping: the value must survive the round trip.
    inner = pattern.split("'", 1)[1].rsplit("'", 1)[0]
    out, i = [], 0
    while i < len(inner):
        if inner[i] == "\\" and i + 1 < len(inner):
            out.append(inner[i + 1])
            i += 2
        else:
            out.append(inner[i])
            i += 1
    assert "".join(out) == value


def test_literal_escapes_both_special_characters():
    assert stix._literal("HKLM\\Software") == "'HKLM\\\\Software'"
    assert stix._literal("it's") == "'it\\'s'"


# ---------------------------------------------------------------------------
# Truthfulness: never emit an indicator that is not one
# ---------------------------------------------------------------------------

def test_filtered_iocs_are_not_exported_as_intel():
    """A vendor/noise indicator you already judged benign is not intel.

    Every filtered IOC used to be exported as malicious-activity, including
    `login.live.com` — a false positive handed to someone else's SIEM.
    """
    bundle, report = stix.build_bundle(
        iocs=[
            ioc("domain", "evil-c2.badnet.net"),
            ioc("domain", "login.live.com", filtered=True),
            ioc("domain", "msedge.api.cdp.microsoft.com", filtered=True),
        ]
    )
    patterns = " ".join(o.get("pattern", "") for o in bundle["objects"])
    assert "login.live.com" not in patterns
    assert "evil-c2.badnet.net" in patterns
    assert report["excluded_filtered"] == 2


def test_md5_is_not_labelled_as_sha256():
    """`hash_md5` used to emit `[file:hashes.'SHA-256' = '<md5>']`."""
    _, pattern = stix.ioc_pattern("hash_md5", "b" * 32)
    assert "MD5" in pattern
    assert "SHA-256" not in pattern

    _, sha = stix.ioc_pattern("hash_sha256", "a" * 64)
    assert "SHA-256" in sha


def test_malformed_hashes_are_rejected():
    """A hash of the wrong length is not a valid STIX hash value."""
    assert stix.ioc_pattern("hash_sha256", "abc123") is None
    assert stix.ioc_pattern("hash_md5", "z" * 32) is None  # not hex


def test_non_addressable_types_are_skipped_and_reported():
    """`[indicator:pattern = '...']` names no observable — it matches nothing.

    It parsed only because the validator was lenient, so it read as coverage.
    These types are now skipped and counted instead.
    """
    bundle, report = stix.build_bundle(
        iocs=[
            ioc("encoded_blob", "PAPADDINGXXPADDING"),
            ioc("api_usage", "urlmon.dll!URLDownloadToFileW"),
            ioc("domain", "evil-c2.badnet.net"),
        ]
    )
    patterns = " ".join(o.get("pattern", "") for o in bundle["objects"])
    assert "[indicator:" not in patterns
    assert report["skipped_types"] == {"encoded_blob": 1, "api_usage": 1}


def test_network_endpoint_keeps_its_port():
    """The address alone would over-match every port on that host."""
    _, pattern = stix.ioc_pattern("network_endpoint", "45.33.32.156:4444")
    assert "dst_ref.value = '45.33.32.156'" in pattern
    assert "dst_port = 4444" in pattern
    assert stix.ioc_pattern("network_endpoint", "45.33.32.156") is None


def test_an_endpoint_host_is_judged_like_any_other_host():
    """A `network_endpoint` is a host plus a port, so both halves must be tested.

    The scorer only looked at `ip`, `domain` and `url` types, so an endpoint was
    never checked for being benign infrastructure *or* for being routable — and
    the sandbox's own NAT gateway (`10.0.2.2:11398`) shipped as a
    `network-traffic` indicator. `url` and `network_endpoint` naming the same
    host now get the same answer.
    """
    bundle, report = stix.build_bundle(
        iocs=[
            ioc("network_endpoint", "10.0.2.2:11398", filtered=False, score=None),
            ioc("network_endpoint", "192.168.1.10:445", filtered=False, score=None),
            ioc("network_endpoint", "ctldl.windowsupdate.com:80", filtered=False, score=None),
            ioc("network_endpoint", "45.33.32.156:4444", filtered=False, score=None),
        ]
    )
    patterns = " ".join(o.get("pattern", "") for o in bundle["objects"])
    assert "10.0.2.2" not in patterns
    assert "192.168.1.10" not in patterns
    assert "windowsupdate.com" not in patterns
    assert "45.33.32.156:4444" in patterns or "45.33.32.156" in patterns
    assert report["excluded_noise"] == 3
    assert len(bundle["objects"]) == 1


def test_a_single_label_endpoint_is_treated_as_the_scorer_treats_it():
    """A dotless host cannot be addressed from outside its own network.

    `is_benign_domain` calls a dotless name benign because it cannot tell
    "wpad" from a truncated value. An earlier version of this module carved out
    an exception for `network_endpoint` on the grounds that dropping intel is
    worse than shipping noise. That was the wrong call: `internalhost:8080`
    names nothing a recipient can act on, and inventing a carve-out meant the
    exporter and the scorer disagreed about the same value.
    """
    assert stix.ioc_pattern("network_endpoint", "internalhost:8080") is not None
    bundle, report = stix.build_bundle(
        iocs=[ioc("network_endpoint", "internalhost:8080", filtered=False, score=None)]
    )
    assert report["excluded_noise"] == 1
    assert bundle["objects"] == []


def test_yara_match_carries_the_real_rule_text():
    """The old output was `[file:hashes.'SHA-256' = 'UNKNOWN']` at confidence 85.

    A placeholder pattern presented as high-confidence intel. STIX 2.1 supports
    YARA patterns and the rule source is in the database, so the rule itself is
    the pattern now.
    """
    rule = 'rule evil_family { strings: $a = "bad" condition: $a }'
    bundle, report = stix.build_bundle(
        yara_matches=[match("evil_family", family="Evil")],
        rule_content={"evil_family": rule},
    )
    indicator = bundle["objects"][0]
    assert indicator["pattern_type"] == "yara"
    assert indicator["pattern"] == rule
    assert "UNKNOWN" not in indicator["pattern"]
    assert report["skipped_yara"] == []
    assert_all_valid(bundle["objects"])


def test_yara_match_without_a_rule_source_is_reported_not_faked():
    bundle, report = stix.build_bundle(
        yara_matches=[match("missing_rule")], rule_content={}
    )
    assert bundle["objects"] == []
    assert report["skipped_yara"] == ["missing_rule"]


# ---------------------------------------------------------------------------
# Collapsing
# ---------------------------------------------------------------------------

def test_attack_patterns_are_deduped_by_technique():
    """63 objects across 6 ids before this — one id appeared 19 times."""
    observations = [observation("T1059.001", "PowerShell") for _ in range(19)] + [
        observation("T1547.001", "Registry Run Keys")
    ]
    bundle, _ = stix.build_bundle(observations=observations)
    assert len(bundle["objects"]) == 2
    ids = [o["id"] for o in bundle["objects"]]
    assert len(ids) == len(set(ids))
    assert_all_valid(bundle["objects"])


def test_the_same_indicator_from_two_analyses_is_one_object():
    bundle, _ = stix.build_bundle(
        iocs=[ioc("domain", "evil-c2.badnet.net"), ioc("domain", "evil-c2.badnet.net")]
    )
    assert len(bundle["objects"]) == 1


def test_sub_technique_url_points_at_the_sub_technique():
    bundle, _ = stix.build_bundle(observations=[observation("T1059.001")])
    url = bundle["objects"][0]["external_references"][0]["url"]
    assert url.endswith("/techniques/T1059/001/")


# ---------------------------------------------------------------------------
# The whole thing, end to end
# ---------------------------------------------------------------------------

def test_a_mixed_bundle_is_entirely_valid():
    bundle, report = stix.build_bundle(
        iocs=[
            ioc("ip", "45.33.32.156"),
            ioc("ip", "2606:4700:4700::1111"),
            ioc("domain", "evil-c2.badnet.net"),
            ioc("url", "http://evil-c2.badnet.net/a.exe"),
            ioc("hash_sha256", "a" * 64),
            ioc("hash_md5", "b" * 32),
            ioc("registry_path", "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\X"),
            ioc("file_path", "C:\\Users\\Public\\payload.exe"),
            ioc("command", "powershell.exe -enc SQBFAFgA"),
            ioc("network_endpoint", "45.33.32.156:4444"),
            ioc("domain", "noise.badnet.net", filtered=True),
        ],
        yara_matches=[match("evil_family", family="Evil")],
        observations=[observation("T1059.001", "PowerShell"), observation("T1547.001")],
        rule_content={"evil_family": "rule evil_family { condition: true }"},
    )
    assert_all_valid(bundle["objects"])
    assert report["dropped_invalid"] == []
    assert report["excluded_filtered"] == 1
    # 10 IOC-derived indicators (11 minus the filtered one) + 1 from the YARA rule.
    assert report["counts"]["indicator"] == 11
    assert report["counts"]["attack-pattern"] == 2


def test_limit_caps_the_bundle():
    bundle, report = stix.build_bundle(
        iocs=[ioc("domain", f"h{i}.badnet.net") for i in range(10)], limit=4
    )
    assert len(bundle["objects"]) == 4
    assert report["objects"] == 4


def test_empty_input_yields_an_empty_but_well_formed_bundle():
    """Nothing to export is a legitimate answer, not an error.

    Note the bundle is deliberately *not* fed back to `stix2.parse()`: the
    library cannot re-read a zero-object bundle (`Bundle(objects=[])` omits the
    `objects` key entirely, and parsing that raises `max() iterable argument is
    empty`). That is a library limitation, not a defect here — a consumer that
    just reads `.objects` gets an empty list and does nothing.
    """
    bundle, report = stix.build_bundle()
    assert bundle["type"] == "bundle"
    assert bundle["objects"] == []
    assert "spec_version" not in bundle
    assert report["objects"] == 0
    assert report["validated"] is True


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


def _seed_noise_then_intel() -> str:
    """Real indicators, then *newer* rows of types with no STIX observable.

    This is the live corpus's shape: the most recent IOC rows are `encoded_blob`
    and `api_usage`, so any endpoint that limits the query by row count before
    filtering sees nothing exportable at the top of the list.
    """
    Base.metadata.create_all(engine)
    token = uuid.uuid4().hex
    with SessionLocal() as db:
        sample = Sample(
            sample_id=f"stixpage-{token[:12]}",
            filename="loader.exe",
            sha256=uuid.uuid4().hex + uuid.uuid4().hex,
            status="COMPLETED",
            submitted_by="admin",
        )
        db.add(sample)
        db.flush()
        analysis = Analysis(
            analysis_id=f"an-page-{token[:12]}", sample_id=sample.id, status="COMPLETED"
        )
        db.add(analysis)
        db.flush()
        # Four exportable indicators...
        for value in (
            f"c2-{token[:6]}.badnet.net",
            f"c3-{token[:6]}.badnet.net",
            f"c4-{token[:6]}.badnet.net",
            f"c5-{token[:6]}.badnet.net",
        ):
            db.add(
                IOC(
                    analysis_id=analysis.id,
                    sample_id=sample.id,
                    type="domain",
                    value=value,
                    source="behavior",
                )
            )
        # ...then newer rows that cannot become objects at all.
        for value in ("PAPADDINGXXPADDING", "UnhandledExceptionFilter"):
            db.add(
                IOC(
                    analysis_id=analysis.id,
                    sample_id=sample.id,
                    type="encoded_blob",
                    value=value,
                    source="strings",
                )
            )
        db.add(
            IOC(
                analysis_id=analysis.id,
                sample_id=sample.id,
                type="api_usage",
                value="urlmon.dll!URLDownloadToFileW",
                source="strings",
            )
        )
        db.commit()
    return token[:6]


def _seed_intel() -> None:
    Base.metadata.create_all(engine)
    token = uuid.uuid4().hex
    with SessionLocal() as db:
        sample = Sample(
            sample_id=f"stix-{token[:12]}",
            filename="invoice.exe",
            sha256=uuid.uuid4().hex + uuid.uuid4().hex,
            status="COMPLETED",
            submitted_by="admin",
        )
        db.add(sample)
        db.flush()
        analysis = Analysis(
            analysis_id=f"an-{token[:12]}", sample_id=sample.id, status="COMPLETED"
        )
        db.add(analysis)
        db.flush()
        db.add(
            IOC(
                analysis_id=analysis.id,
                sample_id=sample.id,
                type="registry_path",
                value="HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\X",
                source="sandbox",
            )
        )
        db.add(
            IOC(
                analysis_id=analysis.id,
                sample_id=sample.id,
                type="domain",
                value=f"c2-{token[:8]}.badnet.net",
                source="sandbox",
            )
        )
        db.add(
            IOC(
                analysis_id=analysis.id,
                sample_id=sample.id,
                type="domain",
                value="login.live.com",
                source="sandbox",
                filtered=True,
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
        db.add(YARARule(name=f"rule_{token[:8]}", content="rule x { condition: true }"))
        db.flush()
        db.add(
            YARAMatch(analysis_id=analysis.id, rule_name=f"rule_{token[:8]}", family="Test")
        )
        db.commit()


def test_export_endpoint_returns_a_valid_bundle_and_reports_what_it_dropped():
    _seed_intel()
    with TestClient(app) as client:
        token = _login(client)
        resp = client.get("/api/v1/stix/export?limit=1000", headers=_headers(token))
        assert resp.status_code == 200, resp.text
        assert resp.headers["content-type"].startswith("application/stix+json")
        # The report has to be reachable without polluting the bundle.
        assert resp.headers["X-SMAHG-Validated"] == "true"
        assert resp.headers["X-SMAHG-Dropped-Invalid"] == "0"
        assert int(resp.headers["X-SMAHG-Excluded-Filtered"]) >= 1
        assert int(resp.headers["X-SMAHG-Objects"]) >= 3

        bundle = resp.json()

    assert "spec_version" not in bundle  # canonical 2.1 bundle form
    parse(__import__("json").dumps(bundle), allow_custom=False)  # must not raise
    patterns = " ".join(o.get("pattern", "") for o in bundle["objects"])
    assert "login.live.com" not in patterns  # the filtered domain stayed out
    assert "windows-registry-key:key" in patterns  # escaped, and still valid
    assert any(o["pattern_type"] == "yara" for o in bundle["objects"])


def test_taxii_envelope_is_not_a_bundle():
    """A TAXII client pages through `{objects, more}`, not a STIX bundle."""
    _seed_intel()
    with TestClient(app) as client:
        token = _login(client)
        resp = client.get("/api/v1/stix/taxii/objects", headers=_headers(token))
        assert resp.status_code == 200, resp.text
        body = resp.json()

    assert set(body) == {"objects", "more"}
    assert isinstance(body["more"], bool)


def test_taxii_limit_applies_to_objects_not_to_rows():
    """A full collection must not look empty.

    The page size was applied to the *rows* read, and most IOC rows are types
    with no STIX observable (`encoded_blob`, `api_usage`) — so asking for 20
    returned `{"objects": [], "more": false}` while 35 indicators existed. The
    newest rows in the live corpus are exactly those types, which is what made a
    populated feed read as empty to any client that trusts `more`.
    """
    token_seed = _seed_noise_then_intel()
    with TestClient(app) as client:
        token = _login(client)
        # A page smaller than the number of exportable objects.
        resp = client.get(
            "/api/v1/stix/taxii/objects?limit=2", headers=_headers(token)
        )
        assert resp.status_code == 200, resp.text
        body = resp.json()

    patterns = " ".join(o.get("pattern", "") for o in body["objects"])
    # The page must be filled from the exportable set. Which two of the four is
    # not asserted: they share a `first_seen`, so the DB is free to order them.
    assert len(body["objects"]) == 2, "the page should be filled from the exportable set"
    assert body["more"] is True, "there are more objects than this page returned"
    assert f"badnet.net" in patterns, "the page skipped past the noise rows"
    assert token_seed in patterns
    assert all(o["type"] == "indicator" for o in body["objects"])


def test_viewer_cannot_bulk_export_intel():
    """Sharing an intel bundle is a privileged action, not a read."""
    with TestClient(app) as client:
        _login(client)  # establishes the admin session, and the schema
        from app.security import hash_password

        with SessionLocal() as db:
            db.add(
                User(
                    username="stixviewer",
                    password_hash=hash_password("pw12345678"),
                    role="VIEWER",
                )
            )
            db.commit()

        vtoken = client.post(
            "/api/v1/auth/login",
            data={"username": "stixviewer", "password": "pw12345678"},
        ).json()["access_token"]

        resp = client.get("/api/v1/stix/export", headers=_headers(vtoken))
        assert resp.status_code == 403
