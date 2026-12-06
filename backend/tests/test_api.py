"""End-to-end API tests using an isolated SQLite DB + storage dir.

Builds a tiny but valid PE32 (with stealer-ish strings and a high-entropy
section) and pushes it through the whole pipeline: upload → hashing →
intel lookup (degrading gracefully offline) → static → YARA → IOCs →
correlation → ATT&CK → risk → report → completed.
"""
import os
import random
import struct
import time

from fastapi.testclient import TestClient

from app.main import app
from app.services.analyzer import STAGES

MINI_PE = None

# How long to wait for the whole analysis pipeline.
#
# When a real detonation backend is provisioned (VirtualBox/QEMU/docker) the
# sandbox stage genuinely runs: linked clone -> boot Windows -> wait for guest
# SSH -> deploy agent -> scheduled execution -> collect telemetry -> teardown.
# That legitimately takes minutes, so a fixed few-second budget would fail on
# exactly the hosts where the sandbox works best.
#
# Override either budget with SMAHG_TEST_ANALYSIS_TIMEOUT (no backend) or
# SMAHG_TEST_VM_TIMEOUT (real detonation).
_FAST_BUDGET = float(os.environ.get("SMAHG_TEST_ANALYSIS_TIMEOUT", "180"))
_VM_BUDGET = float(os.environ.get("SMAHG_TEST_VM_TIMEOUT", "900"))


def _analysis_budget() -> float:
    """Pick a wait budget that matches what this host will actually do."""
    try:
        from app.services import sandbox as sandbox_service

        ok, _reason = sandbox_service.backend_available()
    except Exception:  # noqa: BLE001 - never let the probe break the test
        return _FAST_BUDGET
    return _VM_BUDGET if ok else _FAST_BUDGET


def build_mini_pe() -> bytes:
    payload = (
        b"https://evil.example.com/update.exe\x00"
        b"GetAsyncKeyState\x00"
        b"-enc\x00FromBase64String\x00"
        b"HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\x00"
        b"C:\\Users\\Public\\payload.exe\x00"
        b"cmd.exe\x00Invoke-Expression\x00"
    )
    rng = random.Random(7)
    payload += bytes(rng.getrandbits(8) for _ in range(0x200))  # high entropy

    dos = b"MZ" + b"\x00" * (0x3C - 2) + struct.pack("<I", 0x40)
    assert len(dos) == 0x40

    # FILE_HEADER
    fh = struct.pack("<HHIIIHH", 0x14C, 1, 0x60000000, 0, 0, 0xE0, 0x0102)
    assert len(fh) == 20

    # OPTIONAL_HEADER (PE32, 0xE0 bytes)
    data_dir_count = 16
    oh = b"".join(
        [
            struct.pack("<HBB", 0x10B, 14, 0),  # magic PE32, linker version
            struct.pack(
                "<IIIIIIIII",  # sizes, entry point, bases, alignments
                0x200, 0, 0, 0x1000, 0x1000, 0x2000, 0x400000, 0x1000, 0x200,
            ),
            struct.pack("<HHHHHH", 6, 0, 6, 0, 6, 0),  # OS/Image/Subsystem versions
            struct.pack(
                "<IIII", 0, 0x3000, 0x200, 0
            ),  # Win32VersionValue, SizeOfImage, SizeOfHeaders, CheckSum
            struct.pack("<HH", 2, 0),  # Subsystem (GUI), DllCharacteristics
            struct.pack(
                "<IIII", 0x100000, 0x1000, 0x100000, 0x1000
            ),  # stacks/heaps
            struct.pack("<II", 0, data_dir_count),  # LoaderFlags, RVA count
        ]
    )
    oh += b"\x00" * (data_dir_count * 8)  # data directories
    assert len(oh) == 0xE0

    # Section header (.text)
    raw_size = ((len(payload) + 0x1FF) // 0x200) * 0x200
    sh = struct.pack(
        "<8sIIIIIIHHI",
        b".text\x00\x00\x00",
        len(payload),  # VirtualSize
        0x1000,  # VirtualAddress
        raw_size,  # SizeOfRawData
        0x200,  # PointerToRawData
        0, 0, 0, 0,
        0x60000020,  # characteristics: code | execute | read
    )
    assert len(sh) == 40

    blob = dos + b"PE\x00\x00" + fh + oh + sh
    blob += b"\x00" * (0x200 - len(blob))
    blob += payload + b"\x00" * (raw_size - len(payload))
    return blob


def _login(client: TestClient) -> str:
    resp = client.post(
        "/api/v1/auth/login",
        data={"username": "admin", "password": "admin123"},
    )
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


def _headers(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def _wait_analysis(client: TestClient, token: str, sample_ref: str, timeout: float = 45.0) -> dict:
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        detail = client.get(f"/api/v1/samples/{sample_ref}", headers=_headers(token)).json()
        analysis = detail["latest_analysis"]
        last = analysis
        if analysis and analysis["status"] in ("COMPLETED", "FAILED"):
            return analysis
        time.sleep(0.25)
    raise AssertionError(f"analysis did not finish: {last}")


def test_full_analysis_pipeline():
    with TestClient(app) as client:
        token = _login(client)
        pe_bytes = build_mini_pe()

        resp = client.post(
            "/api/v1/samples",
            files={"file": ("invoice.exe", pe_bytes, "application/x-dosexec")},
            headers=_headers(token),
        )
        assert resp.status_code == 201, resp.text
        sample = resp.json()
        assert sample["sample_id"].startswith("SMP-")
        assert sample["sha256"] and sample["md5"] and sample["sha1"]
        assert sample["status"] == "SUBMITTED"

        # Duplicate upload returns the same sample.
        dup = client.post(
            "/api/v1/samples",
            files={"file": ("invoice.exe", pe_bytes, "application/x-dosexec")},
            headers=_headers(token),
        )
        assert dup.status_code == 201
        assert dup.json()["sample_id"] == sample["sample_id"]

        analysis = _wait_analysis(
            client, token, sample["sample_id"], timeout=_analysis_budget()
        )
        assert analysis["status"] == "COMPLETED", analysis["error"]

        detail = client.get(
            f"/api/v1/samples/{sample['sample_id']}", headers=_headers(token)
        ).json()

        assert detail["static"]["format"] == "pe"
        assert detail["static"]["architecture"] in ("x86", "x64")
        assert detail["static"]["sections"], "expected at least one section"
        assert isinstance(detail["static"]["entropy"], float)

        # State machine: everything completes; the sandbox stages genuinely
        # run (when a detonation backend exists on this host) or skip with an
        # accurate reason — never silently stuck.
        stage_names = {s["name"]: s["status"] for s in detail["stages"]}
        assert stage_names["HASHING"] == "COMPLETED"
        assert stage_names["INTELLIGENCE_LOOKUP"] == "COMPLETED"
        assert stage_names["STATIC_ANALYSIS"] == "COMPLETED"
        assert stage_names["YARA_ANALYSIS"] == "COMPLETED"
        sb_status = stage_names["SANDBOX_QUEUED"]
        assert sb_status in ("COMPLETED", "SKIPPED"), sb_status
        assert stage_names["SANDBOX_RUNNING"] == sb_status
        assert stage_names["BEHAVIOR_PROCESSING"] == sb_status
        assert stage_names["RISK_SCORING"] == "COMPLETED"
        assert stage_names["REPORT_GENERATION"] == "COMPLETED"

        # Risk + verdict present.
        risk_bd = detail["latest_analysis"]["risk_breakdown"]
        assert risk_bd["score"] > 0
        assert risk_bd["level"] in ("Informational", "Low", "Medium", "High", "Critical")
        assert detail["sample"]["verdict"] in ("BENIGN", "SUSPICIOUS", "MALICIOUS")

        # IOCs extracted from strings.
        ioc_types = {i["type"] for i in detail["iocs"]}
        assert "url" in ioc_types
        assert any("evil.example.com" in i["value"] for i in detail["iocs"])

        # ATT&CK observations from static + IOCs.
        assert detail["attacks"], "expected ATT&CK mappings"
        assert all("T" in a["technique_id"] for a in detail["attacks"])

        # Intel record (graceful offline -> unknown, online -> malicious/known).
        assert detail["intel"], "expected a normalized MalwareBazaar record"
        assert detail["intel"][0]["provider"] == "malwarebazaar"
        assert detail["intel"][0]["verdict"] in ("malicious", "known", "unknown")

        # DNA + similarity endpoint.
        dna_resp = client.get(
            f"/api/v1/samples/{sample['sample_id']}/dna", headers=_headers(token)
        )
        assert dna_resp.status_code == 200
        assert dna_resp.json()["dna"]["features"]["imphash"] is not None

        sim = client.get(
            f"/api/v1/samples/{sample['sample_id']}/similar", headers=_headers(token)
        )
        assert sim.status_code == 200
        assert isinstance(sim.json(), list)

        # Re-analysis: one row per stage (no RUNNING/COMPLETED duplicates), and
        # the intel cache path (tz-aware comparison) must not crash.
        rerun = client.post(
            f"/api/v1/samples/{sample['sample_id']}/reanalyze", headers=_headers(token)
        )
        assert rerun.status_code == 201, rerun.text
        analysis2 = _wait_analysis(client, token, sample["sample_id"])
        assert analysis2["status"] == "COMPLETED", analysis2["error"]
        detail2 = client.get(
            f"/api/v1/samples/{sample['sample_id']}", headers=_headers(token)
        ).json()
        names = [s["name"] for s in detail2["stages"]]
        assert len(names) == len(set(names)), "duplicate stage rows"
        # Compare against the canonical state machine rather than a magic count:
        # the assertion is "every stage recorded exactly once", and a hard-coded
        # 14 turned adding ML_DETECTION into a false regression.
        assert names == STAGES


def test_cases_evidence_and_timeline():
    with TestClient(app) as client:
        token = _login(client)

        case = client.post(
            "/api/v1/cases",
            json={"title": "Suspected Information Stealer", "severity": "HIGH"},
            headers=_headers(token),
        )
        assert case.status_code == 201, case.text
        case_number = case.json()["case_number"]
        assert case_number.startswith("DFIR-")

        ev = client.post(
            f"/api/v1/cases/{case_number}/evidence",
            files={"file": ("memory.dmp", b"\x00\x01\x02" * 100, "application/octet-stream")},
            headers=_headers(token),
        )
        assert ev.status_code == 201, ev.text
        evidence = ev.json()
        assert evidence["integrity_status"] == "VERIFIED"
        assert evidence["evidence_number"].startswith("EVD-")

        verify = client.post(
            f"/api/v1/evidence/{evidence['evidence_number']}/verify",
            headers=_headers(token),
        )
        assert verify.status_code == 200
        assert verify.json()["verified"] is True

        # Tamper with stored evidence -> integrity mismatch. (storage_path is
        # deliberately not exposed via the API; fetch it from the DB.)
        from app.database import SessionLocal
        from app.models import Evidence as EvidenceModel
        from app.services import storage

        db = SessionLocal()
        row = db.query(EvidenceModel).filter(
            EvidenceModel.evidence_number == evidence["evidence_number"]
        ).first()
        tampered_path = row.storage_path
        db.close()
        tampered = storage.path_of(tampered_path)
        tampered.write_bytes(b"tampered!")
        verify2 = client.post(
            f"/api/v1/evidence/{evidence['evidence_number']}/verify",
            headers=_headers(token),
        )
        assert verify2.json()["verified"] is False
        assert verify2.json()["integrity_status"] == "MISMATCH"

        # Analyst timeline note.
        note = client.post(
            "/api/v1/timeline",
            params={"case_number": case_number},
            json={"event_type": "analyst_note", "description": "Reviewing artifact", "severity": "MEDIUM"},
            headers=_headers(token),
        )
        assert note.status_code == 201, note.text

        detail = client.get(f"/api/v1/cases/{case_number}", headers=_headers(token)).json()
        assert len(detail["evidence"]) == 1
        assert len(detail["timeline"]) == 1
        assert detail["timeline"][0]["description"] == "Reviewing artifact"


def test_rbac_viewer_cannot_upload():
    with TestClient(app) as client:
        token = _login(client)
        # Admin creates a viewer, then tries to upload with it.
        from app.database import SessionLocal
        from app.models import User
        from app.security import hash_password

        db = SessionLocal()
        db.add(User(username="viewer1", password_hash=hash_password("pw12345678"), role="VIEWER"))
        db.commit()
        db.close()

        vresp = client.post(
            "/api/v1/auth/login", data={"username": "viewer1", "password": "pw12345678"}
        )
        vtoken = vresp.json()["access_token"]

        resp = client.post(
            "/api/v1/samples",
            files={"file": ("x.bin", b"hello", "application/octet-stream")},
            headers=_headers(vtoken),
        )
        assert resp.status_code == 403


def test_login_is_rate_limited():
    """Brute force from one IP is bounded.

    The limiter is checked *before* the credential check, so a wrong password
    still consumes budget — otherwise the limit would only count successes and
    protect nothing.
    """
    from app.routers import auth

    with TestClient(app) as client:
        for _ in range(auth._LOGIN_LIMIT):
            resp = client.post(
                "/api/v1/auth/login", data={"username": "admin", "password": "wrong"}
            )
            assert resp.status_code == 401
        # The 11th attempt in the window is refused before it reaches the DB.
        resp = client.post(
            "/api/v1/auth/login", data={"username": "admin", "password": "admin123"}
        )
        assert resp.status_code == 429


def test_rate_limits_are_scoped_per_endpoint():
    """One endpoint's budget must not deny service to another.

    These endpoints used to share a single per-IP bucket, so the lowest limit
    won for all of them: three `forgot-password` requests (limit 3) locked out
    `/login` for a whole minute for every account behind that IP. On a NAT'd
    office network that is one user's password reset denying login to everyone.

    This is a regression test for that, not a style preference: it asserts that
    a legitimate login still succeeds *after* the recovery flow has spent its
    own budget.
    """
    from app.routers import auth

    with TestClient(app) as client:
        for _ in range(3):
            client.post("/api/v1/auth/forgot-password", json={"email": "nobody@example.com"})
        # forgot-password is now exhausted for this IP...
        blocked = client.post(
            "/api/v1/auth/forgot-password", json={"email": "nobody@example.com"}
        )
        assert blocked.status_code == 429
        # ...and login is unaffected, because it has its own scope.
        ok = client.post(
            "/api/v1/auth/login", data={"username": "admin", "password": "admin123"}
        )
        assert ok.status_code == 200, ok.text

        # And the converse: exhausting login does not break recovery.
        for _ in range(auth._LOGIN_LIMIT + 1):
            client.post("/api/v1/auth/login", data={"username": "admin", "password": "wrong"})
        recovery = client.post(
            "/api/v1/auth/forgot-password", json={"email": "nobody@example.com"}
        )
        assert recovery.status_code == 429  # its own budget, not login's
        auth._rate_attempts.clear()
        recovery = client.post(
            "/api/v1/auth/forgot-password", json={"email": "nobody@example.com"}
        )
        assert recovery.status_code == 200


def test_user_api_keys_settings():
    """Per-user API key management: CRUD, masking, encryption at rest, isolation.

    Covers the full loop: status -> save -> masked preview -> ciphertext in DB
    -> no cross-user leakage -> delete -> validation errors.
    """
    from app.database import SessionLocal
    from app.models import UserAPIKey

    with TestClient(app) as client:
        token = _login(client)

        # 1. No keys configured initially.
        r = client.get("/api/v1/settings/api-keys/status", headers=_headers(token))
        assert r.status_code == 200, r.text
        status = r.json()
        assert len(status) == 3
        assert {k["provider"] for k in status} == {"malwarebazaar", "abusech", "virustotal"}
        assert all(not k["configured"] for k in status)
        assert all(k["key_preview"] == "" for k in status)

        # 2. Save a MalwareBazaar key.
        secret = "tb_live_0123456789abcdef"
        upsert = client.put(
            "/api/v1/settings/api-keys",
            json={"provider": "malwarebazaar", "api_key": secret},
            headers=_headers(token),
        )
        assert upsert.status_code == 200, upsert.text
        assert upsert.json()["status"] == "ok"

        # 3. Status now shows configured + masked preview (never the full key).
        r = client.get("/api/v1/settings/api-keys/status", headers=_headers(token))
        mb = next(k for k in r.json() if k["provider"] == "malwarebazaar")
        assert mb["configured"] is True
        assert mb["key_preview"].startswith("*")
        assert mb["key_preview"].endswith(secret[-4:])
        assert secret[:-4] not in mb["key_preview"]

        # 4. Database stores ciphertext, never the plaintext key.
        db = SessionLocal()
        row = db.query(UserAPIKey).filter(UserAPIKey.provider == "malwarebazaar").first()
        assert row is not None
        assert secret not in row.api_key_encrypted
        # 5. Round-trip decryption returns the original key.
        from app.security import decrypt_api_key
        assert decrypt_api_key(row.api_key_encrypted) == secret
        db.close()

        # 6. Per-user isolation: a fresh user (created directly via the DB with a
        #    minted token — the fastest way to get a second identity without
        #    another round trip through the login flow) sees none of admin's keys.
        from app.models import User
        from app.security import create_access_token

        db = SessionLocal()
        viewer = User(
            username="intel_viewer",
            email="intel_viewer@example.com",
            full_name="Intel Viewer",
            password_hash="unused-no-login",
            role="VIEWER",
            is_active=True,
            is_sso=False,
        )
        db.add(viewer)
        db.commit()
        db.refresh(viewer)
        vtoken = create_access_token(viewer)
        db.close()
        r2 = client.get("/api/v1/settings/api-keys/status", headers=_headers(vtoken))
        assert r2.status_code == 200
        assert all(not k["configured"] for k in r2.json())

        # 7. The second user can store their own separate key with no cross-leak.
        secret2 = "vt_1234567890abcdef"
        up2 = client.put(
            "/api/v1/settings/api-keys",
            json={"provider": "virustotal", "api_key": secret2},
            headers=_headers(vtoken),
        )
        assert up2.status_code == 200, up2.text
        r_admin = client.get("/api/v1/settings/api-keys/status", headers=_headers(token))
        vt_admin = next(k for k in r_admin.json() if k["provider"] == "virustotal")
        assert vt_admin["configured"] is False
        r_viewer = client.get("/api/v1/settings/api-keys/status", headers=_headers(vtoken))
        vt_viewer = next(k for k in r_viewer.json() if k["provider"] == "virustotal")
        assert vt_viewer["configured"] is True
        assert vt_viewer["key_preview"].endswith(secret2[-4:])

        # 8. Delete admin's MalwareBazaar key; status flips back to unconfigured.
        dele = client.delete("/api/v1/settings/api-keys/malwarebazaar", headers=_headers(token))
        assert dele.status_code == 200, dele.text
        r = client.get("/api/v1/settings/api-keys/status", headers=_headers(token))
        assert next(k for k in r.json() if k["provider"] == "malwarebazaar")["configured"] is False

        # 9. Validation: unknown provider / missing key rejected; delete-missing -> 404.
        bad = client.put(
            "/api/v1/settings/api-keys",
            json={"provider": "unknown_provider", "api_key": "12345678abcd"},
            headers=_headers(token),
        )
        assert bad.status_code == 422
        short = client.put(
            "/api/v1/settings/api-keys",
            json={"provider": "abusech", "api_key": "short"},
            headers=_headers(token),
        )
        assert short.status_code == 422
        assert client.delete("/api/v1/settings/api-keys/abusech", headers=_headers(token)).status_code == 404


def _save_malwarebazaar_key(client: TestClient, token: str) -> str:
    """Store a MalwareBazaar key for admin so key-gated endpoints are reachable."""
    secret = "tb_live_0123456789abcdef"
    r = client.put(
        "/api/v1/settings/api-keys",
        json={"provider": "malwarebazaar", "api_key": secret},
        headers=_headers(token),
    )
    assert r.status_code == 200, r.text
    return secret


def test_malwarebazaar_import_rejects_a_bad_key_without_a_500(monkeypatch):
    """A rejected per-user key must surface as an actionable 400.

    abuse.ch answers 403 (not 401) for a bad Auth-Key. Before this was handled,
    `POST /malwarebazaar/{sha256}/import` blew up with a 500 and the analyst had
    no way to tell that the key they just saved was the problem.
    """
    import httpx

    request = httpx.Request("POST", "https://mb-api.abuse.ch/api/v1/")
    response = httpx.Response(403, request=request)
    real_post = httpx.Client.post

    def fake_post(self, url, *args, **kwargs):
        # Only intercept abuse.ch — TestClient itself is an httpx.Client, and a
        # blanket patch would break every request the test makes.
        if "mb-api.abuse.ch" in str(url):
            return response
        return real_post(self, url, *args, **kwargs)

    monkeypatch.setattr(httpx.Client, "post", fake_post)

    with TestClient(app) as client:
        token = _login(client)
        _save_malwarebazaar_key(client, token)
        r = client.post(f"/api/v1/malwarebazaar/{'a' * 64}/import", headers=_headers(token))

    assert r.status_code == 400, r.text
    assert "Settings" in r.json()["detail"]


def test_malwarebazaar_import_schedules_analysis_from_a_sync_endpoint(monkeypatch):
    """The import endpoint is sync (`def`), so FastAPI runs it in a threadpool.

    Scheduling the follow-up analysis from there used to raise
    `RuntimeError: no running event loop` — after the sample had already been
    downloaded and committed, so the request failed while the data landed.
    """
    import threading

    from app.services import analyzer, malwarebazaar

    # Unique padding so this hash is never already-present from an earlier test
    # (a duplicate import short-circuits before scheduling).
    sample_bytes = build_mini_pe() + os.urandom(32)
    monkeypatch.setattr(malwarebazaar, "download_sample", lambda sha, **kw: sample_bytes)

    scheduled = threading.Event()
    seen: list[int] = []

    async def fake_run(analysis_id: int) -> None:
        seen.append(analysis_id)
        scheduled.set()

    monkeypatch.setattr(analyzer, "run", fake_run)

    with TestClient(app) as client:
        token = _login(client)
        _save_malwarebazaar_key(client, token)
        r = client.post(f"/api/v1/malwarebazaar/{'b' * 64}/import", headers=_headers(token))
        assert r.status_code == 200, r.text
        assert r.json()["sha256"]

        deadline = time.time() + 5
        while not scheduled.is_set() and time.time() < deadline:
            time.sleep(0.05)

    assert scheduled.is_set(), "analysis was never scheduled from the sync endpoint"
    assert len(seen) == 1