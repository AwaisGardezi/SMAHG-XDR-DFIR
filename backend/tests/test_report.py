"""Tests for the investigation report.

The report is the platform's output artefact, so the properties pinned here are
the ones that would make it *misleading* rather than merely ugly:

* zero must never be ambiguous — "no detections" and "no telemetry" have to read
  differently on the page, or an unrun analysis looks like a clean one;
* a risk component that was never evaluated must not render as a score of zero;
* every component the scorer emits must appear, or a newly added one would be
  silently omitted from the document whose whole job is to explain the score;
* evidence text is attacker-controlled and must be escaped.

Plus one integration test that drives the real pipeline and asserts the
`REPORT_GENERATION` stage actually produced a document — the renderer being
correct is worth nothing if the pipeline never calls it.
"""
from __future__ import annotations

import hashlib
import time
import uuid
from copy import deepcopy
from html import escape as html_escape

import pytest
from fastapi.testclient import TestClient

from app.database import Base, SessionLocal, engine
from app.main import app
from app.models import (
    Analysis,
    AnalysisStage,
    AttackObservation,
    BehaviorEvent,
    Detection,
    IOC,
    Sample,
    SandboxRun,
    StaticResult,
    TimelineEvent,
    YARAMatch,
)
from app.services import report as report_service
from app.services import risk as risk_service

SECTION_TITLES = [
    "Sample identification",
    "Risk assessment",
    "Static analysis",
    "Signature detection",
    "External intelligence",
    "Dynamic analysis",
    "Behavioural detections",
    "MITRE ATT&CK mapping",
    "Indicators of compromise",
    "Case timeline",
    "Analysis provenance",
    "Integrity",
    "Methodology and limitations",
]


# --------------------------------------------------------------------------- #
# fixtures
# --------------------------------------------------------------------------- #
def _seed(*, with_run: bool = False, with_evidence: bool = False, **sample_kw) -> str:
    """Insert a sample + analysis (+ run) directly and return the analysis_id.

    `create_all` is idempotent and normally done by the app lifespan; calling it
    here keeps a test independent of whether a `TestClient` ran first.
    """
    Base.metadata.create_all(engine)
    token = uuid.uuid4().hex
    sha = uuid.uuid4().hex + uuid.uuid4().hex
    with SessionLocal() as db:
        sample = Sample(
            sample_id=f"test-{token[:12]}",
            filename=sample_kw.pop("filename", "invoice.exe"),
            sha256=sha,
            sha1=sha[:40],
            md5=sha[:32],
            size=sample_kw.pop("size", 4096),
            mime_type="application/x-dosexec",
            status="COMPLETED",
            submitted_by="admin",
            **sample_kw,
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

        if with_run:
            run = SandboxRun(
                run_id=f"run-{token[:12]}",
                analysis_id=analysis.id,
                sample_id=sample.id,
                backend="vbox-win10",
                vm_name="smahg-win-test",
                status="COMPLETED",
                duration_ms=224457,
                timeout_seconds=60,
                process_count=5,
                file_event_count=1,
                network_event_count=3,
                baseline={"active": True, "source": "learned", "signatures": 12, "scope": "vbox-win10"},
            )
            db.add(run)
            db.flush()
            db.add(
                BehaviorEvent(
                    run_id=run.id,
                    analysis_id=analysis.id,
                    sample_id=sample.id,
                    event_type="process_created",
                    process="invoice.exe",
                    pid=1234,
                    parent_pid=900,
                    command_line="invoice.exe /silent",
                    target="cmd.exe",
                    severity="MEDIUM",
                )
            )
            db.add(
                BehaviorEvent(
                    run_id=run.id,
                    analysis_id=analysis.id,
                    sample_id=sample.id,
                    event_type="network_connect",
                    process="invoice.exe",
                    pid=1234,
                    target="185.220.101.5:443",
                    severity="HIGH",
                )
            )

        if with_evidence:
            db.add(StaticResult(analysis_id=analysis.id, data={
                "format": "pe",
                "entropy": 6.91,
                "size": 4096,
                "imphash": "deadbeefdeadbeefdeadbeefdeadbeef",
                "pe_header": {"machine_name": "IMAGE_FILE_MACHINE_I386",
                              "subsystem_name": "WINDOWS_GUI",
                              "number_of_sections": 4,
                              "compile_time": "2024-01-01 00:00:00"},
                "sections": [{"name": ".text", "virtual_size": 1024, "raw_size": 1024,
                              "entropy": 6.5, "flags": ["EXECUTE", "READ"]}],
                "imports": [{"dll": "kernel32.dll", "functions": ["CreateProcessW", "WriteFile"]}],
                "suspicious_imports": ["CreateProcessW"],
                "packer": {"possible": False, "reasons": []},
                "security": {"certificates_present": False},
                "overlay": {"present": True, "offset": 3584, "size": 512},
            }))
            db.add(YARAMatch(
                analysis_id=analysis.id,
                rule_name="Malware_Generic_Loader",
                family="loader",
                severity="HIGH",
                description="Generic loader markers.",
                matched_strings=["$a: MZ"],
            ))
            db.add(Detection(
                analysis_id=analysis.id,
                detection_id="NETWORK_BEACONING",
                name="Beaconing network pattern",
                description="Regular outbound connections.",
                severity="HIGH",
                confidence=0.8,
                technique_id="T1071",
                technique_name="Application Layer Protocol",
                tactic="Command and Control",
                count=3,
                evidence=["mean gap 8.0 s", "185.220.101.5:443"],
            ))
            db.add(AttackObservation(
                analysis_id=analysis.id,
                technique_id="T1071",
                technique_name="Application Layer Protocol",
                tactic="Command and Control",
                source="behavior_rules",
                confidence=0.8,
                evidence=["185.220.101.5:443"],
            ))
            db.add(IOC(
                analysis_id=analysis.id,
                type="ipv4",
                value="185.220.101.5",
                source="behavior",
                confidence=0.9,
                score=82.0,
                filtered=False,
            ))
            db.add(TimelineEvent(
                analysis_id=analysis.id,
                event_type="detection",
                source="behavior_rules",
                description="Beaconing detected",
                severity="HIGH",
            ))
            db.add(AnalysisStage(
                analysis_id=analysis.id,
                name="REPORT_GENERATION",
                status="COMPLETED",
                detail={"findings": 3},
            ))
        db.commit()
        return analysis.analysis_id


def _build(analysis_id: str) -> dict:
    with SessionLocal() as db:
        analysis = db.query(Analysis).filter(Analysis.analysis_id == analysis_id).one()
        return report_service.build(db, analysis)


# --------------------------------------------------------------------------- #
# rendering
# --------------------------------------------------------------------------- #
def test_a_report_renders_for_an_analysis_with_no_evidence_at_all():
    """The empty case must render, not raise — an analyst opens it precisely
    when something went wrong."""
    model = _build(_seed())

    assert model["report"]["analysis_id"].startswith("an-")
    assert model["behaviour"]["observed"] is False
    assert model["behaviour"]["skipped_reason"], "a missing run must carry a reason"

    for renderer in (report_service.render_html, report_service.render_markdown):
        document = renderer(model)
        assert isinstance(document, str) and len(document) > 500


def test_html_is_a_standalone_document_with_every_section():
    html = report_service.render_html(_build(_seed(with_evidence=True, with_run=True)))

    assert html.startswith("<!DOCTYPE html>")
    assert "<style>" in html and "</html>" in html
    # No external resource: a report must open on an air-gapped workstation.
    assert "<link" not in html and "<script" not in html
    # Titles are compared in their *escaped* form because that is what an HTML
    # document must contain: "MITRE ATT&CK" has to appear as `ATT&amp;CK`, or a
    # strict parser reads the bare `&` as the start of an entity. Markdown takes
    # the literal text instead — see the test below, which is why
    # `SECTION_TITLES` holds the unescaped titles.
    for title in SECTION_TITLES:
        assert html_escape(title) in html, f"missing section: {title}"


def test_markdown_has_every_section():
    md = report_service.render_markdown(_build(_seed(with_evidence=True, with_run=True)))

    for title in SECTION_TITLES:
        assert title in md, f"missing section: {title}"
    # Markdown is not HTML: escaping here would render `&amp;` literally on
    # GitHub and in every Markdown reader.
    assert "&amp;" not in md, "Markdown must not carry HTML entities"
    assert md.startswith("# Investigation Report")
    # Headings are numbered in the prescribed order.
    assert md.index("## 1.") < md.index("## 2.") < md.index("## 13.")


def test_evidence_reaches_the_document():
    """A renderer that drops the evidence is worse than no report at all."""
    model = _build(_seed(with_evidence=True, with_run=True))
    html = report_service.render_html(model)

    assert "Malware_Generic_Loader" in html
    assert "NETWORK_BEACONING" in html
    assert "185.220.101.5" in html
    assert "T1071" in html
    assert "deadbeefdeadbeefdeadbeefdeadbeef" in html
    assert "invoice.exe" in html


def test_the_artefact_records_the_final_status_not_the_live_one():
    """The pipeline's artefact must not call itself "RUNNING".

    `REPORT_GENERATION` is the last stage, so when it renders the document the
    analysis row still reads RUNNING — the row is only marked COMPLETED after
    the stage returns. The artefact therefore announced itself as a running
    report, which is wrong for the one document nobody sees until the run is
    over. `final_status` is what the pipeline passes to fix that; an on-demand
    render passes nothing and reports the live row.
    """
    analysis_id = _seed(with_run=True)
    with SessionLocal() as db:
        analysis = db.query(Analysis).filter(Analysis.analysis_id == analysis_id).one()
        analysis.status = "RUNNING"
        db.commit()

        live = report_service.render_html(report_service.build(db, analysis))
        as_artefact = report_service.render_html(
            report_service.build(db, analysis, final_status="COMPLETED")
        )

    assert "RUNNING" in live, "an on-demand render reports the live row"
    assert "COMPLETED" in as_artefact
    assert "· RUNNING" not in as_artefact
    # The override must not disturb the rest of the document.
    assert "Sample identification" in as_artefact


def test_a_failed_analysis_is_reported_as_failed_on_demand():
    """The other half: a reader must be able to tell a dead run from a good one."""
    analysis_id = _seed(with_run=True)
    with SessionLocal() as db:
        analysis = db.query(Analysis).filter(Analysis.analysis_id == analysis_id).one()
        analysis.status = "FAILED"
        analysis.error = "SANDBOX_RUNNING: ssh did not come up"
        db.commit()

        html = report_service.render_html(report_service.build(db, analysis))

    assert "FAILED" in html


def test_a_garbage_indicator_never_puts_control_bytes_in_the_document():
    """Found on a real report: 1 962 NUL bytes in the HTML.

    The pcap IOC extractor emits raw bytes where a domain name belongs, and the
    renderer escaped HTML entities but passed C0 control characters straight
    through. The result is a document `grep` calls binary and a browser may
    truncate — and it happens in *both* formats, because the Markdown table
    writes values unescaped by design. Cleaning the model covers both.
    """
    analysis_id = _seed(with_run=True)
    with SessionLocal() as db:
        analysis = db.query(Analysis).filter(Analysis.analysis_id == analysis_id).one()
        db.add(
            IOC(
                analysis_id=analysis.id,
                sample_id=analysis.sample_id,
                type="domain",
                value="\x00\x01C9B'\x10\x7f;2?nY\x1em4",
                source="pcap_tls_sni",
                confidence=0.64,
                score=30.0,
                filtered=False,
            )
        )
        db.commit()

        model = report_service.build(db, analysis)
        html = report_service.render_html(model)
        md = report_service.render_markdown(model)

    for name, doc in (("html", html), ("markdown", md)):
        offenders = [c for c in doc if ord(c) < 0x20 and c not in "\t\n\r"]
        assert not offenders, f"{name} carries control characters: {offenders[:8]}"
        assert "\x00" not in doc
    # The indicator is still visible, marked as the garbage it is — as an escape,
    # not as U+FFFD. 283 rejected byte-blobs once rendered 5 974 replacement
    # characters, which reads as a broken document rather than as evidence.
    assert "\\x00" in html and "\\x00" in md
    assert "\ufffd" not in html and "\ufffd" not in md


# --------------------------------------------------------------------------- #
# the properties that would make a report misleading
# --------------------------------------------------------------------------- #
def test_every_risk_component_the_scorer_emits_is_in_the_report():
    """Guard: `risk.compute` and the report must not drift apart.

    A component added to the scorer but not to `RISK_COMPONENTS` would be
    silently absent from the document that exists to explain the score — the
    same class of defect as a model module missing from the registry.

    Equality is *not* the invariant, and asserting it would be wrong: the scorer
    emits `extracted_artifacts` only when it was handed artifacts, so an
    artifact-free call legitimately returns a subset. What must hold is that
    every key the scorer can emit is documented, and that nothing is documented
    which the scorer cannot emit. Both directions are checked by exercising the
    scorer across the inputs that gate a component.
    """
    bare = risk_service.compute(None, [], [], [])
    with_artifacts = risk_service.compute(
        None, [], [], [], artifacts=[{"name": "payload.exe", "verdict": "BENIGN", "score": 0}]
    )

    always = set((bare.get("contributions") or {}).keys())
    documented = {key for key, _ in report_service.RISK_COMPONENTS}

    assert always, "the scorer returned no components at all"
    assert always <= documented, (
        f"the scorer emits {sorted(always - documented)} that the report omits"
    )
    # `extracted_artifacts` is the one conditional component; the call above
    # proves it is reachable, so the report is right to document it.
    vocabulary = always | set((with_artifacts.get("contributions") or {}).keys())
    assert vocabulary == documented, (
        f"documented but unreachable: {sorted(documented - vocabulary)}"
    )


def test_an_unevaluated_component_does_not_render_as_a_score_of_zero():
    """0 points and "never evaluated" are different claims about a sample."""
    analysis_id = _seed()
    with SessionLocal() as db:
        analysis = db.query(Analysis).filter(Analysis.analysis_id == analysis_id).one()
        # A breakdown from before a component existed, or a partial one.
        analysis.risk_breakdown = {
            "score": 12.0, "level": "Informational", "verdict": "BENIGN",
            "raw_total": 12.0, "max_total": 110, "attainable_max": 110,
            "contributions": {"static_indicators": {"points": 4, "max": 10, "reasons": ["x"]}},
        }
        db.commit()

    html = report_service.render_html(_build(analysis_id))
    md = report_service.render_markdown(_build(analysis_id))

    assert "not evaluated" in html
    assert "not evaluated" in md
    # The component that *was* evaluated is still scored normally.
    assert "Static indicators" in html


def test_no_run_is_reported_as_no_telemetry_not_as_a_negative_finding():
    """The distinction the whole report hinges on.

    An analysis whose detonation never happened has `detections: 0` for a reason
    that has nothing to do with the sample being benign. If the page said only
    "no detections", an unrun analysis would read as a clean one.
    """
    html = report_service.render_html(_build(_seed()))

    assert "No detonation was performed" in html
    assert "no behavioural telemetry" in html
    assert "not a negative finding" in html
    assert "genuine negative" not in html


def test_a_run_with_telemetry_and_no_detection_is_a_genuine_negative():
    """The mirror case: a real run that fired nothing is a real result."""
    html = report_service.render_html(_build(_seed(with_run=True)))

    assert "genuine negative" in html
    assert "No detonation was performed" not in html
    # The run's own numbers are on the page, so the claim is auditable.
    assert "smahg-win-test" in html


def test_a_candidate_family_is_never_presented_as_an_asserted_attribution():
    analysis_id = _seed()
    with SessionLocal() as db:
        analysis = db.query(Analysis).filter(Analysis.analysis_id == analysis_id).one()
        analysis.summary = {"verdict": "MALICIOUS", "risk_score": 88, "risk_level": "Critical",
                            "families": ["emotet"], "findings": ["family attribution"]}
        db.commit()

    html = report_service.render_html(_build(analysis_id))
    md = report_service.render_markdown(_build(analysis_id))

    assert "emotet" in html
    assert "candidate" in html.lower()
    assert "not an asserted attribution" in html
    assert "Candidate family" in md


def test_attacker_controlled_text_is_escaped():
    """A filename or command line is attacker-controlled input to a document."""
    analysis_id = _seed(filename='<script>alert("xss")</script>.exe')
    with SessionLocal() as db:
        analysis = db.query(Analysis).filter(Analysis.analysis_id == analysis_id).one()
        db.add(Detection(
            analysis_id=analysis.id,
            detection_id="X",
            name="<img src=x onerror=alert(1)>",
            description="desc",
            severity="HIGH",
            evidence=["<b>not bold</b>"],
        ))
        db.commit()

    html = report_service.render_html(_build(analysis_id))

    assert "<script>alert" not in html
    assert "<img src=x" not in html
    assert "&lt;script&gt;" in html
    assert "&lt;img src=x" in html


def test_a_computed_score_outranks_a_stale_sample_column():
    """The per-analysis breakdown is the authoritative record.

    `samples.risk_score` is a denormalised copy that can lag behind it. A real
    stored row had a computed 7.3 in `analyses.risk_breakdown` while its sample
    still read PENDING — reading the sample first printed "PENDING" over a score
    the analysis had actually computed, hiding a real finding behind a null.
    """
    analysis_id = _seed()  # sample columns default to PENDING / None
    with SessionLocal() as db:
        analysis = db.query(Analysis).filter(Analysis.analysis_id == analysis_id).one()
        analysis.risk_breakdown = {
            "score": 7.3, "level": "Informational", "verdict": "BENIGN",
            "raw_total": 8.0, "max_total": 110, "attainable_max": 110,
            "contributions": {
                "static_indicators": {"points": 4.0, "max": 10, "reasons": ["imphash available"]}
            },
        }
        db.commit()

    model = _build(analysis_id)

    assert model["verdict"]["risk_score"] == 7.3
    assert model["verdict"]["risk_level"] == "Informational"
    assert model["verdict"]["verdict"] == "BENIGN"

    html = report_service.render_html(model)
    assert "7.3" in html
    assert "Informational" in html


def test_a_partial_analysis_still_renders():
    """Half the columns are null on a failed analysis; none of it may raise."""
    analysis_id = _seed()
    with SessionLocal() as db:
        analysis = db.query(Analysis).filter(Analysis.analysis_id == analysis_id).one()
        analysis.status = "FAILED"
        analysis.error = "TimeoutExpired: ssh timed out"
        analysis.risk_breakdown = None
        analysis.summary = None
        db.commit()

    model = _build(analysis_id)
    html = report_service.render_html(model)

    assert "TimeoutExpired" in html
    assert "—" in html  # the null-placeholder, rather than the string "None"


def test_json_columns_holding_legacy_strings_do_not_break_rendering():
    """A stored column may be a JSON string; the report must not assume dicts."""
    analysis_id = _seed()
    with SessionLocal() as db:
        analysis = db.query(Analysis).filter(Analysis.analysis_id == analysis_id).one()
        analysis.summary = '{"families": ["loader"], "findings": ["f"]}'  # type: ignore[assignment]
        db.commit()

    html = report_service.render_html(_build(analysis_id))
    assert "loader" in html


# --------------------------------------------------------------------------- #
# endpoints
# --------------------------------------------------------------------------- #
def _login(client: TestClient) -> str:
    resp = client.post("/api/v1/auth/login", data={"username": "admin", "password": "admin123"})
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


def _headers(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def test_the_report_endpoints_serve_json_html_and_markdown():
    analysis_id = _seed(with_evidence=True, with_run=True)

    with TestClient(app) as client:
        token = _login(client)
        headers = _headers(token)

        model = client.get(f"/api/v1/analyses/{analysis_id}/report", headers=headers)
        assert model.status_code == 200, model.text
        assert model.json()["sample"]["filename"] == "invoice.exe"

        html = client.get(f"/api/v1/analyses/{analysis_id}/report.html", headers=headers)
        assert html.status_code == 200, html.text
        assert html.headers["content-type"].startswith("text/html")
        assert html.text.startswith("<!DOCTYPE html>")
        assert "NETWORK_BEACONING" in html.text

        md = client.get(f"/api/v1/analyses/{analysis_id}/report.md", headers=headers)
        assert md.status_code == 200, md.text
        assert "text/markdown" in md.headers["content-type"]
        assert md.text.startswith("# Investigation Report")


def test_the_analysis_detail_advertises_its_report():
    """The console needs to know a report exists before offering a link to it."""
    analysis_id = _seed(with_evidence=True)

    with TestClient(app) as client:
        token = _login(client)
        detail = client.get(f"/api/v1/analyses/{analysis_id}", headers=_headers(token))

        assert detail.status_code == 200, detail.text
        body = detail.json()
        assert body["has_report"] is True
        assert body["report_url"].endswith(f"/{analysis_id}/report.html")


def test_an_unknown_analysis_is_a_404_on_every_report_route():
    with TestClient(app) as client:
        token = _login(client)
        for suffix in ("report", "report.html", "report.md"):
            resp = client.get(f"/api/v1/analyses/an-does-not-exist/{suffix}", headers=_headers(token))
            assert resp.status_code == 404, f"{suffix} -> {resp.status_code}"


def test_the_report_requires_authentication():
    analysis_id = _seed()
    with TestClient(app) as client:
        assert client.get(f"/api/v1/analyses/{analysis_id}/report.html").status_code == 401


# --------------------------------------------------------------------------- #
# the pipeline actually produces the artefact
# --------------------------------------------------------------------------- #
def test_report_generation_writes_the_document_at_the_end_of_an_analysis():
    """The renderer being correct is worth nothing if nothing calls it.

    Drives the real pipeline over a real (if minimal) upload and asserts that
    `REPORT_GENERATION` left behind a rendered document on disk and recorded
    where it went.
    """
    from app.config import settings

    mini_pe = (
        b"MZ" + b"\x90" * 58 + (64).to_bytes(4, "little")
        + b"PE\x00\x00" + b"\x4c\x01" + b"\x03\x00" + b"\x00" * 12
        + b"\xe0\x00" + b"\x02\x01" + b"\x0b\x01" + b"\x00" * 8
        + b"\x00" * 224
    )

    with TestClient(app) as client:
        token = _login(client)
        resp = client.post(
            "/api/v1/samples",
            files={"file": ("report-e2e.exe", mini_pe, "application/x-dosexec")},
            headers=_headers(token),
        )
        assert resp.status_code == 201, resp.text
        sample_ref = resp.json()["sample_id"]

        # This is the only test that drives the full pipeline end to end. In a
        # whole-suite run it follows the YARA corpus and sandbox tests, so a
        # 120s budget expired here while the isolated run finished in ~78s.
        # Give the real pipeline room to finish under load; the assertions
        # below still fail on an incomplete or failed analysis.
        deadline = time.time() + 300
        analysis = None
        while time.time() < deadline:
            detail = client.get(f"/api/v1/samples/{sample_ref}", headers=_headers(token)).json()
            analysis = detail["latest_analysis"]
            if analysis and analysis["status"] in ("COMPLETED", "FAILED"):
                break
            time.sleep(0.25)
        assert analysis is not None, "the analysis never appeared"
        assert analysis["status"] == "COMPLETED", analysis

        # Stages are served by the analysis detail route, not by the sample's
        # `latest_analysis` (which is the narrower `AnalysisOut` shape).
        detail_resp = client.get(
            f"/api/v1/analyses/{analysis['analysis_id']}", headers=_headers(token)
        )
        assert detail_resp.status_code == 200, detail_resp.text
        stage = next(
            s for s in detail_resp.json()["stages"] if s["name"] == "REPORT_GENERATION"
        )
        assert stage["status"] == "COMPLETED", stage

        detail = stage["detail"] or {}
        assert detail.get("report_path"), f"no report artefact was recorded: {detail}"
        assert detail.get("report_sha256"), detail

        from pathlib import Path

        artefact = Path(detail["report_path"])
        assert artefact.is_file(), f"the recorded artefact does not exist: {artefact}"
        assert artefact.parent == Path(settings.report_dir)
        # Size *and* digest, because the stage detail publishes both as the
        # artefact's integrity record. Writing the document as text let Windows
        # newline translation grow the file, so the advertised digest described
        # bytes that were never on disk.
        payload = artefact.read_bytes()
        assert len(payload) == detail["report_bytes"], (
            f"recorded {detail['report_bytes']} bytes but the artefact is "
            f"{len(payload)} — the integrity record does not describe the file"
        )
        assert hashlib.sha256(payload).hexdigest() == detail["report_sha256"]

        served = client.get(
            f"/api/v1/analyses/{analysis['analysis_id']}/report.html", headers=_headers(token)
        )
        assert served.status_code == 200, served.text
        assert served.text.startswith("<!DOCTYPE html>")

        # The PDF is the second artefact written by the same stage; the pipeline
        # records it exactly like the HTML, and it must describe the bytes on
        # disk (the same integrity rule that caught the newline-translation bug).
        assert detail.get("report_pdf_path"), f"no PDF artefact was recorded: {detail}"
        from pathlib import Path

        pdf = Path(detail["report_pdf_path"])
        assert pdf.is_file(), f"the recorded PDF does not exist: {pdf}"
        pdf_payload = pdf.read_bytes()
        assert pdf_payload.startswith(b"%PDF-")
        assert len(pdf_payload) == detail["report_pdf_bytes"]
        assert hashlib.sha256(pdf_payload).hexdigest() == detail["report_pdf_sha256"]

        pdf_served = client.get(
            f"/api/v1/analyses/{analysis['analysis_id']}/report.pdf", headers=_headers(token)
        )
        assert pdf_served.status_code == 200, pdf_served.text
        assert pdf_served.headers["content-type"] == "application/pdf"
        assert pdf_served.content.startswith(b"%PDF-")


# --------------------------------------------------------------------------- #
# the PDF artefact
# --------------------------------------------------------------------------- #
def test_the_pdf_is_a_well_formed_self_contained_document():
    """A dependency-free writer must still produce a document a reader accepts.

    Checked structurally: the header, the trailer, the object graph and the page
    count. A PDF that is not well-formed is worse than no PDF, because it is
    offered to the analyst as the deliverable.
    """
    from app.services import report_pdf as report_pdf_service

    payload = report_pdf_service.render_pdf(_build(_seed(with_evidence=True, with_run=True)))

    assert payload.startswith(b"%PDF-1.4")
    assert payload.rstrip().endswith(b"%%EOF")
    assert b"/Type /Catalog" in payload
    assert b"/Type /Pages" in payload
    assert payload.count(b"/Type /Page") >= payload.count(b"/Type /Pages")
    assert b"xref" in payload and b"trailer" in payload
    assert len(payload) > 2000
    # No control bytes: a NUL in a PDF makes readers treat it as corrupt or
    # binary. Every value passes through `_to_latin1`, which strips them.
    assert b"\x00" not in payload


def test_the_pdf_carries_the_same_sections_as_the_other_renderers():
    from app.services import report_pdf as report_pdf_service

    payload = report_pdf_service.render_pdf(_build(_seed(with_evidence=True, with_run=True)))
    text = payload.decode("latin-1")

    for title in SECTION_TITLES:
        assert title in text, f"missing section: {title}"
    assert "NETWORK_BEACONING" in text
    assert "185.220.101.5" in text


def test_the_pdf_states_that_no_detonation_was_performed():
    """Zero must not be ambiguous: the PDF has to say *why* there is no telemetry."""
    from app.services import report_pdf as report_pdf_service

    payload = report_pdf_service.render_pdf(_build(_seed()))
    text = payload.decode("latin-1")

    assert "No detonation was performed" in text


def test_the_pdf_escapes_parentheses_and_backslashes():
    """Evidence text is attacker-controlled; an unescaped `(` breaks the stream."""
    from app.services import report_pdf as report_pdf_service

    model = _build(_seed(with_evidence=True))
    model["sample"]["filename"] = "weird (name) \\back.exe"
    payload = report_pdf_service.render_pdf(model)

    assert payload.startswith(b"%PDF-") and payload.rstrip().endswith(b"%%EOF")
    # The literal name is escaped, so the raw unescaped form must not appear.
    assert b"weird (name)" not in payload


def test_the_pdf_cross_reference_table_points_at_real_objects():
    """The most likely defect in a hand-rolled writer is a wrong xref offset.

    A reader follows `startxref` into the cross-reference table and jumps to the
    byte each entry names; if any offset is off, the document opens blank or not
    at all even though every visible byte is correct. Parsed here rather than
    eyeballed.
    """
    import re

    from app.services import report_pdf as report_pdf_service

    payload = report_pdf_service.render_pdf(_build(_seed(with_evidence=True, with_run=True)))
    start = int(re.search(rb"startxref\s+(\d+)", payload).group(1))
    assert payload[start:start + 4] == b"xref"

    match = re.search(rb"xref\s+0 (\d+)\s+(.*?)trailer", payload[start:], re.S)
    count = int(match.group(1))
    entries = match.group(2).splitlines()
    assert len(entries) == count
    assert entries[0].split()[2] == b"f"  # the free head entry (offset gen f)
    for number in range(1, count):
        offset = int(entries[number].split()[0])
        expected = f"{number} 0 obj".encode()
        assert payload[offset:offset + len(expected)] == expected, (
            f"xref entry {number} points to {offset}, not an object header"
        )


def test_the_report_endpoints_serve_a_pdf_and_advertise_it():
    analysis_id = _seed(with_evidence=True, with_run=True)

    with TestClient(app) as client:
        token = _login(client)
        headers = _headers(token)

        pdf = client.get(f"/api/v1/analyses/{analysis_id}/report.pdf", headers=headers)
        assert pdf.status_code == 200, pdf.text
        assert pdf.headers["content-type"] == "application/pdf"
        assert pdf.content.startswith(b"%PDF-")
        assert "inline" in pdf.headers.get("content-disposition", "")

        detail = client.get(f"/api/v1/analyses/{analysis_id}", headers=headers).json()
        assert detail["report_pdf_url"].endswith(f"/{analysis_id}/report.pdf")


def test_an_unknown_analysis_is_a_404_on_the_pdf_route():
    with TestClient(app) as client:
        token = _login(client)
        resp = client.get(
            "/api/v1/analyses/an-does-not-exist/report.pdf", headers=_headers(token)
        )
    assert resp.status_code == 404


def test_report_states_the_conformal_decision_and_its_guarantee():
    """The document an analyst hands to a third party must carry the guarantee.

    The renderer is the unit here: `build()` attaches whatever the stored
    prediction holds, and these are the three shapes it can hold — an applied
    set, a withheld negative with an automated CLEAR rewritten to REVIEW, and a
    model with no calibration at all.
    """
    base = _build(_seed(with_evidence=True))

    applied = deepcopy(base)
    applied["ml"] = {
        "available": True,
        "verdict": {
            "label": "MALICIOUS",
            "probability": 0.97,
            "calibrated_probability": 0.98,
            "threshold": 0.5,
            "confidence": 0.96,
            "coverage_withheld": False,
        },
        "model": {"name": "sentinel", "version": "unit", "feature_version": 2,
                  "feature_count": 2381, "sha256": "a" * 64},
        "coverage": {"mapped_ratio": 0.99, "overlay_bytes": 0},
        "conformal": {
            "available": True,
            "alpha": 0.05,
            "q": 0.4545,
            "guarantee": 0.95,
            "prediction_set": ["MALICIOUS"],
            "triage": {
                "decision": "ESCALATE",
                "action": "escalate to malware analyst",
                "reason": "the only label surviving at 95% is MALICIOUS",
            },
        },
    }
    html = report_service.render_html(applied)
    markdown = report_service.render_markdown(applied)
    for document in (html, markdown):
        assert "Conformal decision" in document
        assert "ESCALATE" in document
        assert "95%" in document
    # The quantile is part of the claim, not decoration: a reader must be able
    # to see the number the set was cut at.
    assert "0.4545" in markdown

    unavailable = deepcopy(applied)
    unavailable["ml"]["conformal"] = {
        "available": False,
        "reason": "the installed model carries no conformal calibration",
    }
    document = report_service.render_markdown(unavailable)
    assert "Conformal decision" in document
    assert "no conformal calibration" in document


def test_pdf_carries_the_conformal_decision():
    """The PDF is the artefact that leaves the building; it must state the set.

    The content stream is written uncompressed (one of the reasons the
    generator is dependency-free), so the text can be asserted directly.
    """
    from app.services import report_pdf as report_pdf_service

    model = _build(_seed(with_evidence=True))
    model["ml"] = {
        "available": True,
        "prediction_id": "MLP-UNIT00000000",
        "verdict": {
            "label": "MALICIOUS",
            "probability": 0.97,
            "calibrated_probability": 0.98,
            "threshold": 0.5,
            "confidence": 0.96,
            "coverage_withheld": False,
        },
        "model": {"name": "sentinel", "version": "unit", "feature_version": 2,
                  "feature_count": 2381, "sha256": "a" * 64},
        "coverage": {"mapped_ratio": 0.31, "overlay_bytes": 4096, "overlay_entropy": 7.9},
        "conformal": {
            "available": True,
            "alpha": 0.05,
            "q": 0.4545,
            "guarantee": 0.95,
            "prediction_set": ["MALICIOUS"],
            "triage": {
                "decision": "ESCALATE",
                "action": "escalate to malware analyst",
                "reason": "the only label surviving at 95% is MALICIOUS",
            },
        },
    }

    payload = report_pdf_service.render_pdf(model)
    assert payload.startswith(b"%PDF")
    text = payload.decode("latin-1")
    assert "Conformal decision" in text
    assert "ESCALATE" in text
    assert "0.4545" in text
    # The coverage caveat must travel with the verdict in the same document.
    assert "Feature coverage" in text
