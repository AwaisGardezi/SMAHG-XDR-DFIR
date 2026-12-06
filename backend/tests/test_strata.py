"""STRATA must teach a method, not sell a button.

A method engine is only trustworthy if three things hold, so these tests pin
exactly those:

* **The doctrine is complete** — every artefact class answers all six phases,
  every phase carries a decision checkpoint, and ``audit_doctrine`` finds no
  stub. A class with a missing phase is a class an analyst will improvise on.
* **Routing is evidence-weighted and deterministic** — the same bytes route to
  the same class with the same reasons, twice, and a marker outranks a format
  guess (an Electron app must not be presented as a plain PE).
* **It is ours** — no text in the doctrine names the catalogue that inspired the
  structure. The method is reimplemented, so a leak check on the shipped strings
  is a real assertion, not a formality.

The last test is the honesty one: ``coverage()`` must report the phases this
platform cannot execute rather than implying a button exists for them.
"""
from __future__ import annotations

import json
import struct

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.services.strata import (
    audit_doctrine,
    catalog,
    coverage,
    doctrine,
    plan,
    playbook,
    route,
)
from test_arena import _mini_pe
from test_autopsy import _apk

# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _login(client: TestClient) -> str:
    response = client.post(
        "/api/v1/auth/login", data={"username": "admin", "password": "admin123"}
    )
    assert response.status_code == 200, response.text
    return response.json()["access_token"]


def _headers(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def _walk_strings(value):
    """Yield every string inside a nested dict/list."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield str(key)
            yield from _walk_strings(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _walk_strings(item)


def _electron_pe() -> bytes:
    """A PE that is really an Electron app: the marker must win the routing."""
    pe = bytearray(_mini_pe())
    blob = (
        b"app.asar\x00"
        b"Electron Framework\x00"
        b"chrome_100_percent.pak\x00"
        b"resources/app.asar\x00"
    )
    return bytes(pe) + blob


def _pdf() -> bytes:
    body = (
        b"%PDF-1.7\n"
        b"1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n"
        b"2 0 obj<</Type/Pages/Count 1/Kids[3 0 R]>>endobj\n"
        b"3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]>>endobj\n"
        b"trailer<</Root 1 0 R>>\n"
        b"%%EOF\n"
    )
    return body


def _powershell_stager() -> bytes:
    return (
        b"$c = 'powershell -nop -w hidden -enc SQBFAFgA'\n"
        b"IEX ([System.Text.Encoding]::Unicode.GetString("
        b"[System.Convert]::FromBase64String($b64)))\n"
        b"Invoke-Expression $payload\n"
        b"New-Object -ComObject WScript.Shell\n"
    )


# --------------------------------------------------------------------------- #
# doctrine completeness
# --------------------------------------------------------------------------- #
def test_doctrine_audit_is_clean():
    """Every class answers all six phases; no phase is a stub."""
    assert audit_doctrine() == []


def test_every_class_carries_the_full_phase_ladder_in_order():
    for target in doctrine.TARGETS:
        phases = target.get("phases") or {}
        assert list(phases) == list(doctrine.PHASE_IDS), target["id"]
        for phase_id in doctrine.PHASE_IDS:
            phase = phases[phase_id]
            assert phase.get("checkpoint"), f"{target['id']}.{phase_id} has no checkpoint"
            # A phase must either run here, need an external tool, or say so.
            assert (
                phase.get("tools")
                or phase.get("module")
                or phase.get("external")
                or phase_id == "prove"
            ), f"{target['id']}.{phase_id} is empty"


def test_playbook_reports_its_own_coverage_honestly():
    """``coverage.ratio`` is derived from the phases, not asserted independently."""
    for target in doctrine.TARGETS:
        book = playbook(target["id"])
        assert len(book["phases"]) == len(doctrine.PHASES)
        executable = sum(1 for phase in book["phases"] if phase["module"])
        assert book["coverage"]["platform_executable"] == executable
        assert book["coverage"]["ratio"] == round(executable / len(book["phases"]), 3)
        assert book["deliverable"]
        assert book["pitfalls"]


def test_unknown_class_is_a_key_error_not_an_empty_playbook():
    with pytest.raises(KeyError):
        playbook("no_such_class")


# --------------------------------------------------------------------------- #
# routing
# --------------------------------------------------------------------------- #
def test_routing_is_deterministic():
    data = _apk()
    first = route(data, "sample.apk")
    second = route(data, "sample.apk")
    assert first == second
    assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)


def test_an_apk_routes_to_the_android_class_with_stated_evidence():
    ranked = route(_apk(), "sample.apk")
    assert ranked[0]["id"] == "android_apk"
    assert ranked[0]["confidence"] == 1.0
    assert any("apk" in reason for reason in ranked[0]["reasons"])


def test_a_marker_outranks_a_bare_format_guess():
    """An Electron build is a PE; the app.asar marker must still win."""
    ranked = route(_electron_pe(), "update.exe")
    assert ranked[0]["id"] == "electron", [row["id"] for row in ranked]
    assert any("markers:" in reason for reason in ranked[0]["reasons"])


def test_documents_and_scripts_route_to_their_own_classes():
    assert route(_pdf(), "invoice.pdf")[0]["id"] == "document"
    assert route(_powershell_stager(), "stage.ps1")[0]["id"] == "script"


def test_a_class_with_no_signal_falls_back_instead_of_guessing():
    ranked = route(b"\x00\x01\x02\x03" * 64, "blob")
    assert ranked, "a fallback track must still be offered"
    assert all("fallback" in reason for row in ranked for reason in row["reasons"])
    assert max(row["confidence"] for row in ranked) < 1.0


def test_a_shared_extension_is_reported_as_a_tie_not_as_certainty():
    """``.bin`` is claimed by three classes; the first row must not read as 1.00."""
    ranked = route(b"\x00\x01\x02\x03" * 64, "blob.bin")
    assert len(ranked) == 3
    assert all(row["tied"] for row in ranked)
    assert all(row["confidence"] <= 0.34 for row in ranked)
    book = plan(b"\x00\x01\x02\x03" * 64, "blob.bin")
    assert book["routing"]["ambiguous"] is True


def test_routing_never_returns_more_than_four_candidates():
    for payload, name in ((_apk(), "a.apk"), (_mini_pe(), "a.exe"), (_pdf(), "a.pdf")):
        assert len(route(payload, name)) <= 4


def test_empty_input_is_rejected():
    with pytest.raises(ValueError):
        route(b"", "empty.bin")


# --------------------------------------------------------------------------- #
# planning
# --------------------------------------------------------------------------- #
def test_plan_pre_fills_the_fingerprint_phase_from_live_evidence():
    book = plan(_apk(), "sample.apk")
    fingerprint = next(p for p in book["phases"] if p["id"] == "fingerprint")
    assert fingerprint.get("observed"), "the plan must not start at phase zero"
    assert fingerprint["satisfied"] is True
    assert any("format:" in line for line in fingerprint["observed"])
    assert book["live"] is not None
    assert book["live"]["format"] == "apk"
    assert book["routing"]["chosen"] == "android_apk"
    assert book["sample"]["size"] > 0


def test_plan_can_be_pinned_to_an_explicit_class():
    book = plan(_mini_pe(), "mystery.bin", target_id="driver")
    assert book["id"] == "driver"
    assert book["routing"]["chosen"] == "driver"


def test_plan_rejects_an_unknown_explicit_class():
    with pytest.raises(KeyError):
        plan(_mini_pe(), "x.exe", target_id="not_a_class")


def test_plan_survives_a_sample_the_autopsy_cannot_parse():
    """A playbook without live evidence is still useful; it must not 500."""
    book = plan(b"\x00" * 4096, "garbage.bin")
    assert len(book["phases"]) == len(doctrine.PHASES)
    assert book["routing"]["candidates"]


# --------------------------------------------------------------------------- #
# catalogue + coverage
# --------------------------------------------------------------------------- #
def test_catalogue_and_coverage_agree():
    cat = catalog()
    cov = coverage()
    assert cat["engine"] == cov["engine"] == "smahg.strata/v1"
    assert len(cat["targets"]) == len(doctrine.TARGETS) == len(cov["matrix"])
    assert len(cat["phases"]) == len(doctrine.PHASES)
    by_id = {row["id"]: row for row in cov["matrix"]}
    for row in cat["targets"]:
        assert row["platform_executable"] == len(by_id[row["id"]]["executable"])
        assert row["external"] == by_id[row["id"]]["external"]


def test_coverage_admits_what_the_platform_cannot_do():
    """Some phases need a device or a debugger. The matrix must say so."""
    cov = coverage()
    assert cov["totals"]["phases"] > 0
    assert 0.0 < cov["platform_ratio"] < 1.0, "claiming 100% would be a lie"
    assert cov["totals"]["external"] > 0
    every_phase = set()
    for row in cov["matrix"]:
        every_phase |= set(row["executable"]) | set(row["external"]) | set(row["manual"])
    assert every_phase == set(doctrine.PHASE_IDS)


# --------------------------------------------------------------------------- #
# provenance
# --------------------------------------------------------------------------- #
def test_the_doctrine_names_no_third_party_catalogue():
    """The method is ours: no borrowed repo, handle or title may ship in it."""
    banned = (
        "morluto",
        "awesome-reverse",
        "awesome_reverse",
        "github.com",
        "gitlab.com",
        "mytechnotalent",
        "how-to-reverse",
        "reverse-engineering-anything",
    )
    blob = " ".join(_walk_strings(catalog())).lower()
    blob += " " + " ".join(_walk_strings(coverage())).lower()
    for target in doctrine.TARGETS:
        blob += " " + " ".join(_walk_strings(playbook(target["id"]))).lower()
    for needle in banned:
        assert needle not in blob, f"doctrine leaks a third-party identifier: {needle}"


# --------------------------------------------------------------------------- #
# API
# --------------------------------------------------------------------------- #
def test_strata_api_round_trip():
    with TestClient(app) as client:
        token = _login(client)
        headers = _headers(token)

        targets = client.get("/api/v1/strata/targets", headers=headers)
        assert targets.status_code == 200, targets.text
        body = targets.json()
        assert body["engine"] == "smahg.strata/v1"
        assert any(row["id"] == "android_apk" for row in body["targets"])

        cov = client.get("/api/v1/strata/coverage", headers=headers)
        assert cov.status_code == 200, cov.text
        assert cov.json()["totals"]["phases"] == body["targets"].__len__() * len(
            doctrine.PHASES
        )

        audit = client.get("/api/v1/strata/audit", headers=headers)
        assert audit.status_code == 200, audit.text
        assert audit.json()["defects"] == []

        book = client.get("/api/v1/strata/playbook/android_apk", headers=headers)
        assert book.status_code == 200, book.text
        assert book.json()["id"] == "android_apk"

        missing = client.get("/api/v1/strata/playbook/nope", headers=headers)
        assert missing.status_code == 404

        planned = client.post(
            "/api/v1/strata/plan",
            headers=headers,
            files={"file": ("sample.apk", _apk(), "application/vnd.android.package-archive")},
        )
        assert planned.status_code == 200, planned.text
        report = planned.json()
        assert report["routing"]["chosen"] == "android_apk"
        assert len(report["phases"]) == len(doctrine.PHASES)


def test_strata_api_requires_authentication():
    with TestClient(app) as client:
        assert client.get("/api/v1/strata/targets").status_code == 401
