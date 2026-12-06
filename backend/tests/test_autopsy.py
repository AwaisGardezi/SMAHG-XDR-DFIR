"""Autopsy must identify bytes, explain its evidence, and never invent a verdict.

The surface exists to answer "what is this file, and what can it do?" for a
format nobody wrote the main analyser for. These tests pin the properties that
make that answer trustworthy:

* identification comes from the bytes, not the extension;
* an APK's manifest and DEX are actually read, and Android behaviours resolve to
  release-verified Mobile ATT&CK rows;
* the consensus floor is deterministic evidence, not a model average;
* a benign file stays benign and says why it is empty;
* the API persists the report it returned and can replay it by digest;
* private parser state never leaks into the JSON a browser receives.
"""
from __future__ import annotations

import copy
import hashlib
import io
import json
import struct
import zipfile
import zlib

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.services.autopsy import analyze, axml, formats, store
from app.services.autopsy.common import add_finding
from app.services.autopsy.consensus import adjudicate

# --------------------------------------------------------------------------- #
# fixture builders: real bytes, no third-party toolchain
# --------------------------------------------------------------------------- #
def _uleb(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _dex(strings: list[str], methods: list[tuple[int, int]]) -> bytes:
    """A minimal but structurally valid DEX head with string/type/method tables.

    Only the tables the capability analyser reads are populated. That is the
    point: the fixture is small enough to audit, and a parser that needs more
    than it claims is exposed.
    """
    data = bytearray()
    offsets: list[int] = []
    for value in strings:
        offsets.append(len(data))
        encoded = value.encode("utf-8")
        data += _uleb(len(value)) + encoded + b"\x00"
    header_size = 0x70
    string_ids_off = header_size
    type_ids_off = string_ids_off + len(strings) * 4
    method_ids_off = type_ids_off + len(strings) * 4
    class_defs_off = method_ids_off + len(methods) * 8
    data_off = class_defs_off + 32
    total = data_off + len(data)
    out = bytearray(total)
    out[0:8] = b"dex\n035\x00"
    struct.pack_into("<I", out, 32, total)          # file_size
    struct.pack_into("<I", out, 36, header_size)    # header_size
    struct.pack_into("<I", out, 40, 0x12345678)     # endian_tag
    struct.pack_into("<I", out, 56, len(strings))   # string_ids_size
    struct.pack_into("<I", out, 60, string_ids_off)
    struct.pack_into("<I", out, 64, len(strings))   # type_ids_size
    struct.pack_into("<I", out, 68, type_ids_off)
    struct.pack_into("<I", out, 88, len(methods))   # method_ids_size
    struct.pack_into("<I", out, 92, method_ids_off)
    struct.pack_into("<I", out, 96, 1)              # class_defs_size
    struct.pack_into("<I", out, 100, class_defs_off)
    struct.pack_into("<I", out, 104, len(data))
    struct.pack_into("<I", out, 108, data_off)
    for index, offset in enumerate(offsets):
        struct.pack_into("<I", out, string_ids_off + index * 4, data_off + offset)
        struct.pack_into("<I", out, type_ids_off + index * 4, index)
    for index, (type_index, name_index) in enumerate(methods):
        struct.pack_into("<HHI", out, method_ids_off + index * 8, type_index, 0, name_index)
    struct.pack_into("<IIIIIIII", out, class_defs_off, 0, 1, 1, 0, 0xFFFFFFFF, 0, 0, 0)
    out[data_off : data_off + len(data)] = data
    out[12:32] = hashlib.sha1(bytes(out[32:])).digest()
    struct.pack_into("<I", out, 8, zlib.adler32(bytes(out[12:])) & 0xFFFFFFFF)
    return bytes(out)


def _manifest(package: str, permissions: list[str]) -> bytes:
    elements: list[dict] = [
        {"name": "manifest", "attrs": {"package": package, "versionName": "1.0"}},
    ]
    elements.extend(
        {"name": "uses-permission", "attrs": {"android:name": permission}}
        for permission in permissions
    )
    elements.extend(
        [
            {"name": "uses-sdk", "attrs": {"android:minSdkVersion": 21, "android:targetSdkVersion": 33}},
            {"name": "application", "attrs": {"android:label": "Calibration"}},
            {"name": "activity", "attrs": {"android:name": ".MainActivity", "android:exported": True}},
            {"name": "intent-filter"},
            {"name": "action", "attrs": {"android:name": "android.intent.action.MAIN"}},
            {"name": "category", "attrs": {"android:name": "android.intent.category.LAUNCHER"}},
            {"name": "intent-filter", "end": True},
            {"name": "activity", "end": True},
            {"name": "application", "end": True},
            {"name": "manifest", "end": True},
        ]
    )
    return axml.build(elements)


def _apk() -> bytes:
    dex = _dex(
        [
            "Lcom/example/Payload;",
            "Ljava/lang/Object;",
            "Landroid/telephony/SmsManager;",
            "sendTextMessage",
            "Landroid/app/Activity;",
            "onCreate",
            "getDeviceId",
            "Landroid/telephony/TelephonyManager;",
            "Landroid/accessibilityservice/AccessibilityService;",
            "http://203.0.113.9/gate.php",
            "AKIAABCDEFGHIJKLMNOP",
        ],
        [(2, 3), (7, 6), (4, 5)],
    )
    manifest = _manifest(
        "com.example.calibration",
        [
            "android.permission.SEND_SMS",
            "android.permission.READ_SMS",
            "android.permission.RECEIVE_SMS",
            "android.permission.SYSTEM_ALERT_WINDOW",
            "android.permission.BIND_ACCESSIBILITY_SERVICE",
            "android.permission.READ_PHONE_STATE",
        ],
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("AndroidManifest.xml", manifest)
        archive.writestr("classes.dex", dex)
        archive.writestr("assets/config.json", json.dumps({"c2": "http://203.0.113.9/gate.php"}))
        archive.writestr("lib/arm64-v8a/libnative.so", b"\x7fELF" + b"\x00" * 60)
    return buf.getvalue()


def _class(*, class_name: str, super_name: str, extra: list[str]) -> bytes:
    """Build one Java class with a valid constant pool and empty members."""
    pool = bytearray()
    utf8: dict[str, int] = {}
    class_index: dict[str, int] = {}
    counter = 1

    def add_utf8(value: str) -> int:
        nonlocal counter
        if value in utf8:
            return utf8[value]
        encoded = value.encode()
        pool.extend(b"\x01" + struct.pack(">H", len(encoded)) + encoded)
        utf8[value] = counter
        counter += 1
        return utf8[value]

    def add_class(value: str) -> int:
        nonlocal counter
        if value in class_index:
            return class_index[value]
        name_index = add_utf8(value)
        pool.extend(b"\x07" + struct.pack(">H", name_index))
        class_index[value] = counter
        counter += 1
        return class_index[value]

    for value in (class_name, super_name, *extra):
        add_utf8(value)
    this_index = add_class(class_name)
    super_index = add_class(super_name)
    body = struct.pack(">HHH", 0x0021, this_index, super_index)
    body += struct.pack(">HHHHHH", 0, 0, 0, 0, 0, 0)
    return (
        b"\xca\xfe\xba\xbe"
        + struct.pack(">HHH", 0, 52, counter)
        + bytes(pool)
        + body
    )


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
# identification
# --------------------------------------------------------------------------- #
def test_identification_uses_bytes_not_the_filename():
    apk = _apk()
    detected = formats.detect(apk, "quarterly-report.txt")
    assert detected["format"] == "apk"
    assert detected["family"] == "android"

    pdf = formats.detect(b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n", "invoice.exe")
    assert pdf["format"] == "pdf"

    elf = formats.detect(b"\x7fELF" + b"\x00" * 100, "readme.docx")
    assert elf["format"] == "elf"


def test_format_matrix_names_apk_analysers():
    catalog = {row["format"]: row for row in formats.formats()}
    assert "apk" in catalog
    assert {"manifest", "dex", "certificates", "permissions"} <= set(catalog["apk"]["analysers"])


# --------------------------------------------------------------------------- #
# APK end to end
# --------------------------------------------------------------------------- #
def test_apk_autopsy_reads_manifest_dex_and_android_attack():
    report = analyze(_apk(), "calibration.apk", include_ml=False, include_yara=False)

    assert report["format"]["format"] == "apk"
    manifest = report["apk"]["manifest"]
    assert manifest["package"] == "com.example.calibration"
    permission_names = {row["name"] for row in manifest["permissions"]["permissions"]}
    assert "android.permission.SEND_SMS" in permission_names
    assert "android.permission.BIND_ACCESSIBILITY_SERVICE" in permission_names

    ids = {finding["id"] for finding in report["findings"]}
    assert "api.sms_send" in ids
    assert "api.accessibility" in ids
    assert "indicator.embedded_secret" in ids
    # Absence of a signature is provenance evidence, but one unsigned package
    # must not outrank demonstrated capabilities: it is HIGH, not CRITICAL.
    assert next(f for f in report["findings"] if f["id"] == "cert.unsigned")["severity"] == "HIGH"

    assert report["apk"]["dex"][0]["method_count"] == 3
    assert report["apk"]["dex"][0]["checksum_ok"] is True

    assert report["verdict"] == "MALICIOUS"
    assert report["score"] >= 85
    assert report["consensus"]["overridden_by_evidence"] is True
    assert report["consensus"]["floor"] >= 0.86

    attack_ids = {row["id"] for row in report["attack"]["techniques"]}
    assert {"T1453", "T1417"} & attack_ids
    assert report["attack"]["unresolved"] == []
    for row in report["attack"]["techniques"]:
        assert row["name"] and row["tactic"]
        assert row["domain"] in ("enterprise-attack", "mobile-attack")

    assert any(ioc["value"] == "http://203.0.113.9/gate.php" for ioc in report["iocs"]["iocs"])
    assert report["capabilities"]


def test_report_never_leaks_private_parser_state_and_is_json_safe():
    report = analyze(_apk(), "calibration.apk", include_ml=False, include_yara=False)
    keys = set(_walk_keys(report))
    assert "_text" not in keys
    assert "_strings" not in keys
    assert "_method_refs" not in keys
    encoded = json.dumps(report)
    assert "calibration.apk" in encoded
    # Bounded: an archive inventory cannot grow without limit in the payload.
    assert len(report["strings"]["sample"]) <= 80
    assert len(report["yara"]["matches"]) <= 30


def test_java_class_is_read_from_the_constant_pool():
    from app.services.autopsy.archive import analyze_class

    findings: list[dict] = []
    parsed = analyze_class(
        _class(
            class_name="com/example/Payload",
            super_name="java/lang/Object",
            extra=["java/lang/Runtime", "exec"],
        ),
        findings,
    )
    assert parsed["class_name"] == "com/example/Payload"
    assert parsed["super_class"] == "java/lang/Object"
    # The fixture has no Methodref, so no Java capability is asserted. The
    # parser must not invent a method it did not see.
    assert parsed["methods"] == 0


# --------------------------------------------------------------------------- #
# consensus
# --------------------------------------------------------------------------- #
def test_consensus_floor_is_not_averaged_away_by_a_benign_model():
    findings: list[dict] = []
    add_finding(
        findings,
        fid="api.sms_send",
        title="Sends SMS",
        severity="CRITICAL",
        description="SmsManager.sendTextMessage",
        confidence=0.95,
        category="capability",
        attack=["T1582"],
    )
    add_finding(
        findings,
        fid="api.accessibility",
        title="Accessibility service",
        severity="CRITICAL",
        description="AccessibilityService declared",
        confidence=0.95,
        category="permission",
        attack=["T1453"],
    )
    result = adjudicate(
        {
            "findings": findings,
            "format": "pe",
            "format_confidence": 0.95,
            "report": {"pe": {}},
            "data": b"MZ" + b"\x00" * 256,
            "iocs": {"iocs": []},
            "secrets": [],
            "strings": {},
            "yara": [],
            "yara_state": "test rules evaluated",
            "string_corpus": "",
            "ml": {
                "available": True,
                "calibrated_probability": 0.02,
                "verdict": {"label": "BENIGN", "confidence": 0.99},
                "top_features": [],
            },
        }
    )
    assert result["verdict"] == "MALICIOUS"
    assert result["overridden_by_evidence"] is True
    assert result["floor"] == 0.95
    assert result["dissent"] is True  # the model genuinely disagrees
    ml_vote = next(v for v in result["voters"] if v["id"] == "ml")
    assert ml_vote["probability"] < 0.1
    assert any("Deterministic critical evidence" in reason for reason in result["reasons"])


def test_signature_voter_abstains_when_yara_could_not_run():
    result = adjudicate(
        {
            "findings": [],
            "format": "apk",
            "format_confidence": 0.95,
            "report": {"apk": {}},
            "data": b"PK\x03\x04" + b"\x00" * 64,
            "iocs": {"iocs": []},
            "secrets": [],
            "strings": {},
            "yara": None,
            "yara_state": "yara-x is not installed",
            "string_corpus": "",
        }
    )
    signature = next(v for v in result["voters"] if v["id"] == "signature")
    assert signature["abstained"] is True
    assert signature["probability"] == 0.0
    assert result["coverage"] < 1.0


# --------------------------------------------------------------------------- #
# benign and non-APK formats
# --------------------------------------------------------------------------- #
def test_plain_text_stays_benign_and_reports_absence_of_evidence():
    report = analyze(b"quarterly report\nnothing to see here\n", "notes.txt", include_ml=False, include_yara=False)
    assert report["format"]["format"] == "text"
    assert report["verdict"] == "BENIGN"
    assert report["findings"] == []
    assert report["iocs"]["iocs"] == []
    assert report["consensus"]["score"] <= 5
    assert any("Absence of evidence" in caveat for caveat in report["consensus"]["caveats"])


def test_pdf_automatic_action_and_embedded_executable():
    pdf = (
        b"%PDF-1.7\n1 0 obj\n<< /OpenAction 2 0 R >>\nendobj\n"
        b"2 0 obj\n<< /S /JavaScript /JS (app.alert('x');) >>\nendobj\n"
        b"3 0 obj\n<< /Length 30 >>\nstream\nMZ\x90\x00" + b"A" * 30 + b"\nendstream\nendobj\n"
        b"trailer\n<< /Root 1 0 R >>\n%%EOF\n"
    )
    report = analyze(pdf, "invoice.pdf", include_ml=False, include_yara=False)
    ids = {finding["id"] for finding in report["findings"]}
    assert report["format"]["format"] == "pdf"
    assert {"pdf.javascript", "pdf.automatic_action", "pdf.embedded_executable"} <= ids


# --------------------------------------------------------------------------- #
# persistence
# --------------------------------------------------------------------------- #
def test_store_round_trip_and_digest_validation():
    apk = _apk()
    report = analyze(apk, "calibration.apk", include_ml=False, include_yara=False)
    summary = store.save(report)
    assert summary["report_id"] == report["report_id"]

    loaded = store.load(report["report_id"])
    assert loaded is not None
    assert loaded["verdict"] == report["verdict"]
    assert loaded["sample"]["sha256"] == hashlib.sha256(apk).hexdigest()

    recent_ids = {row["report_id"] for row in store.recent(10)}
    assert report["report_id"] in recent_ids

    with pytest.raises(ValueError):
        store.load("../../etc/passwd")


def test_scan_endpoint_persists_the_report_it_returns():
    with TestClient(app) as client:
        token = _login(client)
        headers = _headers(token)

        catalog = client.get("/api/v1/autopsy/formats", headers=headers)
        assert catalog.status_code == 200, catalog.text
        assert any(row["format"] == "apk" for row in catalog.json()["formats"])

        scanned = client.post(
            "/api/v1/autopsy/scan",
            headers=headers,
            files={"file": ("notes.txt", b"quarterly report\n", "text/plain")},
        )
        assert scanned.status_code == 200, scanned.text
        report = scanned.json()
        assert report["format"]["format"] == "text"
        assert report["verdict"] == "BENIGN"
        report_id = report["report_id"]
        assert len(report_id) == 64

        replayed = client.get(f"/api/v1/autopsy/report/{report_id}", headers=headers)
        assert replayed.status_code == 200, replayed.text
        assert replayed.json()["report_id"] == report_id

        recent = client.get("/api/v1/autopsy/recent", headers=headers)
        assert recent.status_code == 200
        assert report_id in {row["report_id"] for row in recent.json()["reports"]}

        missing = client.get(
            f"/api/v1/autopsy/report/{'0' * 64}", headers=headers
        )
        assert missing.status_code == 404

        unknown_sample = client.post(
            "/api/v1/autopsy/sample/does-not-exist", headers=headers
        )
        assert unknown_sample.status_code == 404


def test_scan_rejects_an_empty_upload():
    with TestClient(app) as client:
        token = _login(client)
        response = client.post(
            "/api/v1/autopsy/scan",
            headers=_headers(token),
            files={"file": ("empty.bin", b"", "application/octet-stream")},
        )
        assert response.status_code == 400


def test_store_rejects_a_report_without_a_valid_digest():
    with pytest.raises(ValueError):
        store.save({"report_id": "not-a-digest", "sample": {}})
