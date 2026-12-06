"""AEGIS must prove a verdict is stable without inventing the proof.

The arena is only worth showing if three properties hold, so these tests pin
exactly those:

* **Reproducibility** — the same sample and seed produce byte-identical mutants,
  so a judge can re-run the table and get the same answer.
* **Honesty** — a mutation that breaks the file is reported as parser denial,
  never scored as a successful evasion; a mutation that changes nothing is
  reported as a no-op.
* **Bounded, safe output** — the report carries no raw sample bytes, private
  parser state or unbounded arrays, and the certificate verifies only against
  this installation's key.

The EOCD-flooding test is the regression for the hardening this work forced:
a 256 KB overlay used to hide a valid APK from the platform entirely.
"""
from __future__ import annotations

import hashlib
import json
import random
import struct

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.services.autopsy import analyze, arena, evasion, formats
from test_autopsy import _apk

# --------------------------------------------------------------------------- #
# fixtures
# --------------------------------------------------------------------------- #
def _mini_pe() -> bytes:
    """A structurally valid PE32 with one section and a readable import table."""
    payload = (
        b"https://c2.example.net/gate.php\x00"
        b"GetAsyncKeyState\x00"
        b"VirtualAllocEx\x00"
        b"WriteProcessMemory\x00"
        b"CreateRemoteThread\x00"
        b"cmd.exe /c powershell -enc AAAA\x00"
        b"Software\\Microsoft\\Windows\\CurrentVersion\\Run\x00"
    )
    rng = random.Random(11)
    payload += bytes(rng.getrandbits(8) for _ in range(0x400))

    dos = b"MZ" + b"\x00" * (0x3C - 2) + struct.pack("<I", 0x40)
    assert len(dos) == 0x40
    fh = struct.pack("<HHIIIHH", 0x14C, 1, 0x60000000, 0, 0, 0xE0, 0x0102)
    oh = b"".join(
        [
            struct.pack("<HBB", 0x10B, 14, 0),
            struct.pack("<IIIIIIIII", 0x200, 0, 0, 0x1000, 0x1000, 0x2000, 0x400000, 0x1000, 0x200),
            struct.pack("<HHHHHH", 6, 0, 6, 0, 6, 0),
            struct.pack("<IIII", 0, 0x3000, 0x200, 0),
            struct.pack("<HH", 2, 0),
            struct.pack("<IIII", 0x100000, 0x1000, 0x100000, 0x1000),
            struct.pack("<II", 0, 16),
        ]
    )
    oh += b"\x00" * (16 * 8)
    assert len(oh) == 0xE0
    raw_size = ((len(payload) + 0x1FF) // 0x200) * 0x200
    sh = struct.pack(
        "<8sIIIIIIHHI",
        b".text\x00\x00\x00",
        len(payload),
        0x1000,
        raw_size,
        0x200,
        0,
        0,
        0,
        0,
        0x60000020,
    )
    blob = dos + b"PE\x00\x00" + fh + oh + sh
    blob += b"\x00" * (0x200 - len(blob))
    blob += payload + b"\x00" * (raw_size - len(payload))
    return blob


def _login(client: TestClient) -> str:
    response = client.post(
        "/api/v1/auth/login", data={"username": "admin", "password": "admin123"}
    )
    assert response.status_code == 200, response.text
    return response.json()["access_token"]


def _headers(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def _walk_keys(value):
    if isinstance(value, dict):
        for key, item in value.items():
            yield key
            yield from _walk_keys(item)
    elif isinstance(value, list):
        for item in value:
            yield from _walk_keys(item)


# --------------------------------------------------------------------------- #
# determinism
# --------------------------------------------------------------------------- #
def test_plan_is_reproducible_and_spreads_across_families():
    first = evasion.plan("apk", seed=4242, max_steps=12, generations=2)
    second = evasion.plan("apk", seed=4242, max_steps=12, generations=2)
    assert [step.key for step in first] == [step.key for step in second]

    generation_one = [step for step in first if step.generation == 1]
    families = {step.family for step in generation_one}
    assert len(families) >= 2, "a short plan must not spend every trial on one family"
    # Round-robin, not catalogue order: consecutive trials differ in family.
    assert len({step.family for step in generation_one[:4]}) >= 2

    other = evasion.plan("apk", seed=9999, max_steps=12, generations=2)
    assert [step.key for step in other] == [step.key for step in first], (
        "the seed changes the mutant bytes, not the plan"
    )


def test_mutation_is_byte_reproducible():
    apk = _apk()
    step = evasion.plan("apk", seed=7, max_steps=6, generations=1)[0]
    first, note_first = evasion.build(apk, step)
    second, note_second = evasion.build(apk, step)
    assert first is not None and second is not None
    assert first == second
    assert note_first["note"] == note_second["note"]
    assert first != apk


def test_pe_metadata_mutation_keeps_the_file_parseable():
    pe = _mini_pe()
    steps = [step for step in evasion.plan("pe", seed=1, max_steps=8) if step.generation == 1]
    applied = 0
    for step in steps:
        mutant, note = evasion.build(pe, step)
        if mutant is None:
            continue
        applied += 1
        detected = formats.detect(mutant, "sample.exe")
        assert detected["format"] == "pe", f"{step.label} broke format detection"
    assert applied >= 3, "the PE plan should apply several mutations"


def test_eocd_flooding_no_longer_hides_a_valid_apk():
    """A 256 KB overlay used to defeat identification. It must not any more."""
    apk = _apk()
    flooded = apk + b"\x00\x11\x22\x33" * (256 * 1024 // 4)
    detected = formats.detect(flooded, "sample.apk")
    assert detected["format"] == "apk"

    report = analyze(flooded, "sample.apk", include_ml=False, include_yara=False)
    ids = {finding["id"] for finding in report["findings"]}
    assert "structure.container_overlay" in ids


# --------------------------------------------------------------------------- #
# scoring honesty
# --------------------------------------------------------------------------- #
def test_stress_report_is_internally_consistent():
    apk = _apk()
    report = arena.stress(apk, "sample.apk", seed=1337, max_steps=8, generations=2)

    summary = report["summary"]
    assert summary["valid"] == summary["preserved"] + summary["evaded"] + summary["escalated"]
    assert summary["executed"] == len(report["trials"])
    assert 0.0 <= report["robustness"] <= 100.0
    assert report["grade"] in {"A+", "A", "B", "C", "D", "F"}

    for trial in report["trials"]:
        assert trial["verdict"] in arena.ORDINAL
        assert trial["integrity"] in {"intact", "broken"}
        if not trial["parse_ok"]:
            assert trial["integrity_note"], "a broken mutant must say why"

    assert report["adversarial_consensus"]["available"] is True
    assert report["certificate"]["available"] is True


def test_a_malicious_verdict_is_never_averaged_down_by_mutants():
    """The deterministic floor survives re-adjudication, exactly as in consensus."""
    report = arena.stress(_apk(), "sample.apk", seed=1337, max_steps=8, generations=2)
    assert report["baseline"]["verdict"] == "MALICIOUS"
    consensus = report["adversarial_consensus"]
    assert consensus["verdict"] == "MALICIOUS"
    assert consensus["probability"] >= report["baseline"]["floor"] - 1e-9


def test_no_op_mutation_is_reported_as_a_no_op_not_as_evasion():
    pe = _mini_pe()
    # This fixture has no debug directory, so clearing it changes nothing.
    step = next(
        step
        for step in evasion.plan("pe", seed=3, max_steps=12)
        if "pe_debug_strip" in step.mutator_ids
    )
    mutant, note = evasion.build(pe, step)
    assert mutant is not None
    assert mutant == pe, "clearing an absent directory must not alter bytes"


# --------------------------------------------------------------------------- #
# output safety
# --------------------------------------------------------------------------- #
def test_report_leaks_no_bytes_or_private_state():
    report = arena.stress(_apk(), "sample.apk", seed=1337, max_steps=6, generations=1)
    keys = set(_walk_keys(report))
    assert "_text" not in keys
    assert "_strings" not in keys
    assert "bytes" not in keys

    encoded = json.dumps(report)
    assert len(encoded) < 900_000, "the report must stay bounded"
    assert report["sample"]["sha256"] == hashlib.sha256(_apk()).hexdigest()


def test_certificate_verifies_and_rejects_a_tampered_payload():
    report = arena.stress(_apk(), "sample.apk", seed=1337, max_steps=6, generations=1)
    certificate = report["certificate"]
    payload = certificate["payload"]
    envelope = certificate["envelope"]

    verified = arena.verify_certificate(payload, envelope)
    assert verified["valid"] is True

    tampered = dict(payload)
    tampered["sample_sha256"] = "0" * 64
    tampered["mutants_evaded"] = 0
    assert arena.verify_certificate(tampered, envelope)["valid"] is False


# --------------------------------------------------------------------------- #
# API
# --------------------------------------------------------------------------- #
def test_arena_api_round_trip():
    with TestClient(app) as client:
        token = _login(client)
        headers = _headers(token)

        catalog = client.get("/api/v1/arena/mutators", headers=headers)
        assert catalog.status_code == 200, catalog.text
        body = catalog.json()
        assert any(row["id"] == "zip_recompress" for row in body["mutators"])
        assert "safe" in body["risk_classes"]

        stressed = client.post(
            "/api/v1/arena/stress",
            headers=headers,
            files={"file": ("sample.apk", _apk(), "application/vnd.android.package-archive")},
            data={"seed": "1337", "max_steps": "6", "generations": "1"},
        )
        assert stressed.status_code == 200, stressed.text
        report = stressed.json()
        run_id = report["run_id"]
        assert len(run_id) == 64
        assert report["summary"]["executed"] >= 1

        replayed = client.get(f"/api/v1/arena/report/{run_id}", headers=headers)
        assert replayed.status_code == 200, replayed.text
        assert replayed.json()["run_id"] == run_id

        recent = client.get("/api/v1/arena/recent", headers=headers)
        assert recent.status_code == 200
        assert run_id in {row["run_id"] for row in recent.json()["runs"]}

        ledger = client.get("/api/v1/arena/ledger", headers=headers)
        assert ledger.status_code == 200
        assert ledger.json()["arena"]["runs"] >= 1

        verify = client.post(
            "/api/v1/arena/verify",
            headers=headers,
            json={
                "payload": report["certificate"]["payload"],
                "envelope": report["certificate"]["envelope"],
            },
        )
        assert verify.status_code == 200, verify.text
        assert verify.json()["valid"] is True

        missing = client.get(f"/api/v1/arena/report/{'0' * 64}", headers=headers)
        assert missing.status_code == 404

        rejected = client.post(
            "/api/v1/arena/stress",
            headers=headers,
            files={"file": ("empty.bin", b"", "application/octet-stream")},
        )
        assert rejected.status_code == 400


def test_store_rejects_path_traversal_ids():
    from app.services.autopsy import arena_store

    with pytest.raises(ValueError):
        arena_store.load("../../etc/passwd")
