"""Investigation report generation.

`REPORT_GENERATION` used to persist only `analysis.summary` — a one-screen
digest. This module turns the whole stored analysis into a *document*: the same
evidence, laid out the way an analyst actually reads it, rendered to standalone
HTML and to Markdown.

Everything here is **derived**. It reads stored rows and never re-runs a
detector, so a report can be regenerated at any moment and cannot disagree with
the findings it describes. When `rederive` refreshes an analysis the report
follows automatically, because there is no frozen copy to go stale — the same
argument that keeps `ioc_scoring.refuses` behind every indicator exporter.

Two properties are load-bearing and are deliberately visible in the output:

* **Zero is never ambiguous.** "No detections" and "no telemetry" must not look
  the same on the page, so the dynamic section states whether a run happened and
  why not when it did not.
* **The platform never fabricates attribution.** Families are reported as
  candidate families with the evidence that suggested them, and every inferred
  rule label is marked as inferred.
"""

from __future__ import annotations

import html
import json
import re
from datetime import datetime, timezone
from typing import Any

#: Risk bands, restated from `risk.level_for` so the report can render the whole
#: scale and show where this sample sits on it. Kept as data, not prose, so the
#: page cannot drift from the scorer.
RISK_BANDS: list[tuple[int, int, str]] = [
    (0, 29, "Informational"),
    (30, 49, "Low"),
    (50, 69, "Medium"),
    (70, 84, "High"),
    (85, 100, "Critical"),
]

#: Component order and human labels. `risk.compute` returns these keys; a
#: component that is missing from a stored breakdown is rendered as absent
#: rather than silently dropped, because "0 points" and "not evaluated" differ.
RISK_COMPONENTS: list[tuple[str, str]] = [
    ("static_indicators", "Static indicators"),
    ("yara_matches", "Signature (YARA) matches"),
    ("external_intelligence", "External intelligence"),
    ("behavior", "Behavioural telemetry"),
    ("extracted_artifacts", "Extracted artifacts"),
    ("persistence", "Persistence"),
    ("c2", "Command and control"),
    ("credential_access", "Credential access"),
]

METHODOLOGY: list[str] = [
    "Hashes (MD5/SHA1/SHA256) are computed on ingest and the sample is stored "
    "content-addressed, so re-analysis always reads the same bytes.",
    "Static analysis parses the PE structure without executing anything and "
    "requires no network access, so it always produces a result.",
    "Signature detection runs the platform's YARA rule set; a rule is admitted to "
    "that set only if the scanner's own compile call accepts it, so an admitted "
    "rule cannot fail to fire.",
    "Dynamic analysis executes the sample only inside a disposable virtual "
    "machine cloned from a known-clean snapshot, which is destroyed after the "
    "run. Samples are never executed on the host.",
    "Behavioural detections are deterministic rule outputs over normalised "
    "telemetry — never model guesses.",
    "Risk is a published weighted sum over the evidence above, normalised against "
    "the maximum attainable for this sample, and every component is listed with "
    "its points and the reasons that produced them.",
]

LIMITATIONS: list[str] = [
    "Absence of evidence is not evidence of absence: a sample that detects the "
    "analysis environment, or that is triggered by a condition the run never "
    "reached, can behave benignly for the whole observation window.",
    "A family name is a *candidate* — behavioural or signature similarity to a "
    "known family. The platform does not assert attribution it cannot evidence.",
    "Severity and family on community YARA rules are frequently inferred from the "
    "rule's own metadata rather than declared by its author; each match states "
    "which it was.",
    "Behavioural detection coverage is bounded by the telemetry the guest agent "
    "collects; a technique with no corresponding event source cannot be detected "
    "however it manifests.",
    "A risk score is a triage aid, not a verdict. It ranks where an analyst "
    "should look first; it does not replace reading the evidence.",
]


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _iso(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.isoformat()
    return str(value)


def _as_dict(value: Any) -> dict:
    """Stored JSON columns come back as dicts, but a legacy row may hold a string."""
    if isinstance(value, dict):
        return value
    if isinstance(value, str) and value.strip():
        try:
            parsed = json.loads(value)
            return parsed if isinstance(parsed, dict) else {}
        except ValueError:
            return {}
    return {}


def _as_list(value: Any) -> list:
    if isinstance(value, list):
        return value
    if isinstance(value, str) and value.strip():
        try:
            parsed = json.loads(value)
            return parsed if isinstance(parsed, list) else []
        except ValueError:
            return []
    return []


def _bucket(event_type: str) -> str:
    """Map a normalised event type onto a report section.

    Substring matching rather than an exact vocabulary: drivers and collectors
    legitimately name their events slightly differently (`file_create` vs
    `file_drop`), and a new one must appear in the report rather than vanish.
    """
    et = (event_type or "").lower()
    if "process" in et:
        return "process"
    if "network" in et or "dns" in et or "connect" in et or "socket" in et:
        return "network"
    if "registry" in et:
        return "registry"
    if "file" in et or "drop" in et:
        return "file"
    if "service" in et or "scheduled" in et or "persist" in et or "task" in et:
        return "persistence"
    return "other"


# --------------------------------------------------------------------------- #
# model
# --------------------------------------------------------------------------- #
def build(db, analysis, *, final_status: str | None = None) -> dict:
    """Assemble the report model from stored rows. Never raises on missing data.

    ``final_status`` overrides the analysis status written into the document.
    The pipeline writes its artefact from `REPORT_GENERATION`, which runs
    *before* the analysis is marked `COMPLETED` — so the row still reads
    `RUNNING` at that instant and the finished report announced itself as
    running, which is simply wrong for a document nobody sees until the run is
    over. The pipeline therefore passes the status it is about to set. An
    on-demand render passes nothing and reports the live row, which is what
    makes it a truthful view of a *failed* or still-running analysis.
    """
    from ..models import (
        AttackObservation,
        BehaviorEvent,
        Detection,
        IOC,
        SandboxRun,
        TimelineEvent,
        YARAMatch,
    )

    sample = analysis.sample
    risk = _as_dict(analysis.risk_breakdown)
    summary = _as_dict(analysis.summary)

    yara = (
        db.query(YARAMatch)
        .filter(YARAMatch.analysis_id == analysis.id)
        .order_by(YARAMatch.severity.desc(), YARAMatch.rule_name)
        .all()
    )
    detections = (
        db.query(Detection)
        .filter(Detection.analysis_id == analysis.id)
        .order_by(Detection.severity.desc(), Detection.detection_id)
        .all()
    )
    attacks = (
        db.query(AttackObservation)
        .filter(AttackObservation.analysis_id == analysis.id)
        .order_by(AttackObservation.technique_id)
        .all()
    )
    iocs = db.query(IOC).filter(IOC.analysis_id == analysis.id).all()
    stages = list(analysis.stages)

    run = (
        db.query(SandboxRun)
        .filter(SandboxRun.analysis_id == analysis.id)
        .order_by(SandboxRun.id.desc())
        .first()
    )
    events: list[BehaviorEvent] = []
    if run is not None:
        events = (
            db.query(BehaviorEvent)
            .filter(BehaviorEvent.run_id == run.id)
            .order_by(BehaviorEvent.timestamp, BehaviorEvent.id)
            .all()
        )

    timeline = (
        db.query(TimelineEvent)
        .filter(TimelineEvent.analysis_id == analysis.id)
        .order_by(TimelineEvent.timestamp)
        .all()
    )

    # --- behaviour, grouped so the page reads like a run, not a log dump ------
    grouped: dict[str, list[dict]] = {
        "process": [], "network": [], "file": [], "registry": [], "persistence": [], "other": []
    }
    for ev in events:
        grouped[_bucket(ev.event_type)].append(
            {
                "event_type": ev.event_type,
                "timestamp": _iso(ev.timestamp),
                "process": ev.process,
                "pid": ev.pid,
                "parent_pid": ev.parent_pid,
                "command_line": ev.command_line,
                "target": ev.target,
                "severity": ev.severity,
            }
        )

    behaviour: dict = {
        "observed": run is not None,
        "run": None,
        "counts": {k: len(v) for k, v in grouped.items()},
        "events": grouped,
        "skipped_reason": "",
    }
    if run is not None:
        behaviour["run"] = {
            "run_id": run.run_id,
            "backend": run.backend,
            "vm_name": run.vm_name,
            "status": run.status,
            "started_at": _iso(run.started_at),
            "finished_at": _iso(run.finished_at),
            "duration_ms": run.duration_ms,
            "timeout_seconds": run.timeout_seconds,
            "exit_code": run.exit_code,
            "process_count": run.process_count,
            "file_event_count": run.file_event_count,
            "network_event_count": run.network_event_count,
            "error": run.error or "",
            "baseline": _as_dict(run.baseline),
            "artifacts": _as_list(run.artifacts) if isinstance(run.artifacts, list) else _as_dict(run.artifacts),
        }
    else:
        # The distinction the whole report hinges on: no run is a *reason*, not a
        # silent zero. Read it off the stage record so it is the pipeline's own
        # account rather than a guess made at render time.
        stage = next((s for s in stages if s.name == "SANDBOX_QUEUED"), None)
        detail = _as_dict(stage.detail) if stage is not None else {}
        behaviour["skipped_reason"] = (
            detail.get("reason")
            or (stage.error if stage is not None and stage.error else "")
            or ("Dynamic analysis was not performed for this analysis.")
        )

    ioc_rows = [
        {
            "type": _text(ioc.type),
            # An indicator is attacker-controlled data, and the pcap extractor
            # in particular can emit raw bytes where a domain name belongs. The
            # model is the one place both renderers read from, so cleaning here
            # covers the HTML *and* the Markdown rather than escaping each in
            # turn — the Markdown table writes these values unescaped by design.
            "value": _text(ioc.value),
            "source": _text(ioc.source),
            "confidence": ioc.confidence,
            "score": ioc.score,
            "filtered": bool(ioc.filtered),
            "reasons": [_text(r) for r in _as_list(ioc.reasons)],
        }
        for ioc in iocs
    ]
    ioc_by_type: dict[str, int] = {}
    for row in ioc_rows:
        ioc_by_type[row["type"]] = ioc_by_type.get(row["type"], 0) + 1

    static = _as_dict(analysis.static_result.data) if analysis.static_result else {}

    # --- Sentinel ML ----------------------------------------------------------
    # The prediction row is the signed artefact; the stage record explains a
    # SKIPPED outcome when no model (or no PE) was available. Reports must show
    # both, because "the model did not run" and "the model said benign" are
    # different statements and only one of them is evidence about the sample.
    from .ml import sentinel as ml_sentinel  # noqa: PLC0415 — avoid import at module load

    ml_record = ml_sentinel.latest_for_analysis(db, analysis.id)
    ml_data = ml_sentinel.serialize(ml_record)
    ml_stage = next((s for s in stages if s.name == "ML_DETECTION"), None)
    if ml_data is None:
        detail = _as_dict(ml_stage.detail) if ml_stage is not None else {}
        ml_data = {
            "available": False,
            "status": ml_stage.status if ml_stage is not None else "NOT_RUN",
            "reason": detail.get("reason") or "no machine-learning assessment was recorded",
        }

    return {
        "report": {
            "id": f"RPT-{analysis.analysis_id}",
            "generated_at": _iso(datetime.now(timezone.utc)),
            "analysis_id": analysis.analysis_id,
            "analysis_status": final_status or analysis.status,
            "analysis_error": analysis.error or "",
            "started_at": _iso(analysis.started_at),
            "completed_at": _iso(analysis.completed_at),
            "stages_total": len(stages),
            "stages_completed": sum(1 for s in stages if s.status == "COMPLETED"),
            "stages_skipped": sum(1 for s in stages if s.status == "SKIPPED"),
            "stages_failed": sum(1 for s in stages if s.status == "FAILED"),
        },
        "sample": {
            "sample_id": sample.sample_id,
            "filename": sample.filename,
            "sha256": sample.sha256,
            "sha1": sample.sha1,
            "md5": sample.md5,
            "size": sample.size,
            "mime_type": sample.mime_type,
            "architecture": sample.architecture,
            "submitted_by": sample.submitted_by,
            "created_at": _iso(sample.created_at),
            "storage_path": sample.storage_path,
        },
        "verdict": {
            # The per-analysis breakdown is authoritative; the `samples` columns
            # are a denormalised copy that can lag behind it (an older row, or a
            # re-derivation that touched the analysis). Reading the sample first
            # printed "PENDING" over a score the analysis had actually computed —
            # a report that hides a real finding behind a stale null.
            "verdict": risk.get("verdict") or sample.verdict,
            "risk_score": (
                risk.get("score") if risk.get("score") is not None else sample.risk_score
            ),
            "risk_level": risk.get("level") or sample.risk_level,
            "families": _as_list(summary.get("families")),
            "findings": _as_list(summary.get("findings")),
        },
        "risk": {
            "score": risk.get("score"),
            "level": risk.get("level") or sample.risk_level,
            "verdict": risk.get("verdict") or sample.verdict,
            "raw_total": risk.get("raw_total"),
            "max_total": risk.get("max_total"),
            "attainable_max": risk.get("attainable_max"),
            "contributions": _as_dict(risk.get("contributions")),
        },
        "static": static,
        "ml": ml_data,
        "yara": [
            {
                "rule_name": m.rule_name,
                "family": m.family,
                "severity": m.severity,
                "description": m.description,
                "matched_strings": _as_list(m.matched_strings),
                "rule_id": m.rule_id,
            }
            for m in yara
        ],
        "detections": [
            {
                "detection_id": d.detection_id,
                "name": d.name,
                "description": d.description,
                "severity": d.severity,
                "confidence": d.confidence,
                "technique_id": d.technique_id,
                "technique_name": d.technique_name,
                "tactic": d.tactic,
                "count": d.count,
                "evidence": _as_list(d.evidence),
            }
            for d in detections
        ],
        "attack": [
            {
                "technique_id": a.technique_id,
                "technique_name": a.technique_name,
                "tactic": a.tactic,
                "source": a.source,
                "confidence": a.confidence,
                "evidence": _as_list(a.evidence),
            }
            for a in attacks
        ],
        "intelligence": _as_list(summary.get("intel")),
        "behaviour": behaviour,
        "iocs": {
            "total": len(ioc_rows),
            "by_type": ioc_by_type,
            "items": ioc_rows,
        },
        "timeline": [
            {
                "timestamp": _iso(t.timestamp),
                "event_type": t.event_type,
                "source": t.source,
                "description": t.description,
                "severity": t.severity,
            }
            for t in timeline
        ],
        "stages": [
            {
                "name": s.name,
                "status": s.status,
                "detail": _as_dict(s.detail),
                "error": s.error or "",
                "started_at": _iso(s.started_at),
                "finished_at": _iso(s.finished_at),
            }
            for s in stages
        ],
        "methodology": METHODOLOGY,
        "limitations": LIMITATIONS,
        "integrity": {
            "sha256": sample.sha256,
            "sha1": sample.sha1,
            "md5": sample.md5,
            "evidence_hash": sample.sha256,
            "statement": (
                "This report is derived from evidence stored by the platform. It "
                "was rendered from the stored analysis record; re-rendering it "
                "produces the same document from the same evidence. It is not a "
                "frozen artefact — if a detection rule or the scoring model is "
                "later revised and the analysis re-derived, the report changes "
                "with it, which is the intended behaviour."
            ),
        },
    }


# --------------------------------------------------------------------------- #
# markdown
# --------------------------------------------------------------------------- #
def _md_table(headers: list[str], rows: list[list[Any]]) -> str:
    if not rows:
        return "_(none)_\n"
    out = ["| " + " | ".join(headers) + " |", "|" + "|".join(["---"] * len(headers)) + "|"]
    for row in rows:
        cells = [str(c).replace("|", "\\|").replace("\n", " ") for c in row]
        out.append("| " + " | ".join(cells) + " |")
    return "\n".join(out) + "\n"


def render_markdown(report: dict) -> str:
    r = report["report"]
    s = report["sample"]
    v = report["verdict"]
    risk = report["risk"]
    static = report["static"]
    beh = report["behaviour"]

    L: list[str] = []
    add = L.append

    add(f"# Investigation Report — {s['filename']}\n")
    add(f"**Report ID:** {r['id']}  ")
    add(f"**Analysis:** {r['analysis_id']} ({r['analysis_status']})  ")
    add(f"**Generated:** {r['generated_at']}  ")
    add(f"**Verdict:** {v['verdict']} — risk {v['risk_score']}/100 ({v['risk_level']})\n")

    add("## Executive summary\n")
    if v["findings"]:
        for f in v["findings"]:
            add(f"- {f}")
    else:
        add("- No findings were recorded for this analysis.")
    if v["families"]:
        add(f"- Candidate family: {', '.join(str(x) for x in v['families'])}")
    add("")

    add("## 1. Sample identification\n")
    add(_md_table(
        ["Field", "Value"],
        [
            ["Filename", s["filename"]],
            ["Sample ID", s["sample_id"]],
            ["Size", f"{s['size']} bytes"],
            ["MIME type", s["mime_type"] or "—"],
            ["Architecture", s["architecture"] or "—"],
            ["MD5", s["md5"] or "—"],
            ["SHA1", s["sha1"] or "—"],
            ["SHA256", s["sha256"]],
            ["Submitted by", s["submitted_by"] or "—"],
            ["Submitted at", s["created_at"]],
        ],
    ))

    add("## 2. Risk assessment\n")
    add(f"**{risk['score']}/100 — {risk['level']}** "
        f"(raw {risk['raw_total']} of {risk['max_total']}, "
        f"normalised against an attainable maximum of {risk['attainable_max']})\n")
    rows = []
    for key, label in RISK_COMPONENTS:
        c = risk["contributions"].get(key)
        if c is None:
            rows.append([label, "not evaluated", "—", ""])
            continue
        rows.append([label, f"{c.get('points', 0)}", f"{c.get('max', 0)}",
                     "; ".join(str(x) for x in _as_list(c.get("reasons")))])
    add(_md_table(["Component", "Points", "Max", "Reasons"], rows))
    add("\n**Bands:** " + " · ".join(f"{lo}–{hi} {name}" for lo, hi, name in RISK_BANDS) + "\n")

    add("## 3. Static analysis\n")
    if not static:
        add("_No static result was stored for this analysis._\n")
    else:
        pe = _as_dict(static.get("pe_header"))
        packer = _as_dict(static.get("packer"))
        sec = _as_dict(static.get("security"))
        ov = _as_dict(static.get("overlay"))
        add(_md_table(["Field", "Value"], [
            ["Format", static.get("format", "—")],
            ["Entropy (whole file)", static.get("entropy", "—")],
            ["Machine", pe.get("machine_name") or pe.get("machine") or "—"],
            ["Subsystem", pe.get("subsystem_name") or pe.get("subsystem") or "—"],
            ["Compile time", pe.get("compile_time") or "—"],
            ["Entry point", pe.get("entry_point") or "—"],
            ["Image base", pe.get("image_base") or "—"],
            ["Sections", pe.get("number_of_sections", "—")],
            ["Imphash", static.get("imphash") or "—"],
            ["Digital signature", "present" if sec.get("certificates_present") else "absent"],
            ["Overlay", f"{ov.get('size', 0)} bytes at {ov.get('offset', 0)}" if ov.get("present") else "none"],
            ["Packer indicators", ", ".join(str(x) for x in _as_list(packer.get("reasons"))) or ("possible" if packer.get("possible") else "none")],
        ]))
        sections = _as_list(static.get("sections"))
        if sections:
            add("\n**Sections**\n")
            add(_md_table(
                ["Name", "Virtual size", "Raw size", "Entropy", "Flags"],
                [[x.get("name"), x.get("virtual_size"), x.get("raw_size"), x.get("entropy"),
                  ", ".join(str(f) for f in _as_list(x.get("flags")))] for x in sections],
            ))
        imports = _as_list(static.get("imports"))
        if imports:
            add("\n**Imports**\n")
            add(_md_table(
                ["DLL", "Functions"],
                [[x.get("dll"), ", ".join(str(f) for f in _as_list(x.get("functions"))[:14])]
                 for x in imports],
            ))
        suspicious = _as_list(static.get("suspicious_imports"))
        if suspicious:
            add(f"\n**Suspicious imports:** {', '.join(str(x) for x in suspicious)}\n")

    add("## 4. Signature detection (YARA)\n")
    if report["yara"]:
        add(_md_table(
            ["Rule", "Family", "Severity", "Description"],
            [[m["rule_name"], m["family"] or "—", m["severity"], m["description"] or "—"]
             for m in report["yara"]],
        ))
    else:
        add("_No YARA rule matched this sample._\n")

    add("## 4b. Machine-learning assessment (Sentinel)\n")
    ml = _as_dict(report.get("ml"))
    if not ml or not ml.get("available", True) or not ml.get("verdict"):
        add("_No machine-learning assessment was produced for this sample._\n")
        if ml.get("reason"):
            add(f"**Status:** {ml.get('status', 'SKIPPED')} — {ml.get('reason')}\n")
        add("_The deterministic evidence above and below stands on its own; a missing "
            "model is not a negative result._\n")
    else:
        mv = _as_dict(ml.get("verdict"))
        mm = _as_dict(ml.get("model"))
        ap = _as_dict(_as_dict(ml.get("attestation")).get("payload"))
        ae = _as_dict(_as_dict(ml.get("attestation")).get("envelope"))
        prob = float(mv.get("probability") or 0.0)
        cal = float(mv.get("calibrated_probability") or 0.0)
        add(f"**Verdict:** {mv.get('label')} — {cal * 100:.1f}% calibrated "
            f"(raw {prob:.4f}, decision threshold {mv.get('threshold')})\n")
        add(f"**Model:** {mm.get('name')} {mm.get('version')} · feature v{mm.get('feature_version')} "
            f"({mm.get('feature_count', 2381)} dimensions) · SHA256 `{mm.get('sha256')}`\n")
        add(f"**Confidence:** {float(mv.get('confidence') or 0.0):.3f} "
            f"({_as_dict(ap.get('verdict')).get('confidence') or 'separation from 0.5'})\n")
        coverage = _as_dict(ml.get("coverage"))
        if coverage:
            ratio = float(coverage.get("mapped_ratio") or 0.0) * 100
            overlay = int(coverage.get("overlay_bytes") or 0)
            add(f"**Feature coverage:** {ratio:.1f}% of the file is described by its PE "
                "structures"
                + (f"; {overlay:,} bytes of overlay (entropy {coverage.get('overlay_entropy')}) "
                   "were never scored by the model" if overlay else "")
                + ".\n")
        if mv.get("coverage_withheld"):
            add(f"**Verdict withheld:** {mv.get('coverage_reason') or 'the model saw too little of the file'}. "
                "A negative model result on a file whose payload was not visible is "
                "reported as unknown rather than benign.\n")
        conformal = _as_dict(ml.get("conformal"))
        triage = _as_dict(conformal.get("triage"))
        if conformal.get("available"):
            members = _as_list(conformal.get("prediction_set"))
            shown = "{ " + ", ".join(str(m) for m in members) + " }" if members else "{ } (no label survives)"
            add(f"**Conformal decision (α={conformal.get('alpha')}):** prediction set "
                f"{shown} — the true label is in this set with at least "
                f"{float(conformal.get('guarantee') or 0) * 100:.0f}% marginal coverage "
                f"(q={conformal.get('q')}).\n")
            if triage:
                add(f"**Triage:** {triage.get('decision')} — {triage.get('action')}. "
                    f"{triage.get('reason')}\n")
        elif conformal:
            add(f"**Conformal decision:** unavailable — {conformal.get('reason')}\n")
        fusion = _as_dict(ml.get("fusion"))
        add(f"**Fusion:** {fusion.get('agreement', 'not fused')} — {fusion.get('summary', '')}\n")
        signals = _as_list(fusion.get("signals"))
        if signals:
            add(_md_table(
                ["Signal", "Positive", "Detail"],
                [[x.get("name"), "yes" if x.get("positive") else "no", x.get("detail")]
                 for x in signals],
            ))
        groups = _as_list(ml.get("feature_groups"))
        if groups:
            add("\n**Feature groups driving the score** (log-odds contribution)\n")
            add(_md_table(
                ["Group", "Direction", "Contribution"],
                [[g.get("label") or g.get("name"), g.get("direction"), g.get("contribution")]
                 for g in groups],
            ))
        features = _as_list(ml.get("top_features"))
        if features:
            add("\n**Top contributing features**\n")
            add(_md_table(
                ["Group", "Feature", "Value", "Contribution"],
                [[f.get("group"), f.get("description"), f.get("value"), f.get("contribution")]
                 for f in features[:8]],
            ))
        attestation_block = _as_dict(ml.get("attestation"))
        add(f"\n**Signed attestation:** `{ml.get('prediction_id')}` · payload digest "
            f"`{attestation_block.get('payload_sha256') or ''}` · key "
            f"`{ae.get('key_id') or 'unknown'}`. "
            "The Ed25519 signature binds the sample digest, model digest, feature "
            "digest and verdict to this installation's key, which is published at "
            "`/api/v1/ml/public-key`. It proves provenance and integrity; it does "
            "not assert that the model is correct.\n")
        add("_A model probability is a statistical signal, not a malware-family "
            "attribution or ground truth. The deterministic evidence in sections "
            "1–13 is authoritative where the two disagree._\n")

    add("## 5. External intelligence\n")
    if report["intelligence"]:
        add(_md_table(
            ["Provider", "Verdict", "Signature"],
            [[i.get("provider"), i.get("verdict"), i.get("signature") or "—"]
             for i in report["intelligence"]],
        ))
    else:
        add("_No external intelligence was recorded._\n")

    add("## 6. Dynamic analysis (detonation)\n")
    if not beh["observed"]:
        add(f"**No detonation was performed.** {beh['skipped_reason']}\n")
        add("_Consequently there is no behavioural telemetry for this sample, and "
            "the behavioural component of the risk score is not evidence of "
            "benign behaviour._\n")
    else:
        run = beh["run"]
        add(_md_table(["Field", "Value"], [
            ["Run ID", run["run_id"]],
            ["Backend", run["backend"]],
            ["Guest VM", run["vm_name"] or "—"],
            ["Status", run["status"]],
            ["Started", run["started_at"]],
            ["Finished", run["finished_at"]],
            ["Duration", f"{run['duration_ms']} ms" if run["duration_ms"] else "—"],
            ["Execution timeout", f"{run['timeout_seconds']} s"],
            ["Processes observed", run["process_count"]],
            ["File events", run["file_event_count"]],
            ["Network events", run["network_event_count"]],
        ]))
        bl = _as_dict(run.get("baseline"))
        if bl:
            add(f"\n**Baseline subtraction:** {bl.get('source', 'none')} profile, "
                f"{bl.get('signatures', 0)} signature(s), "
                f"scope `{bl.get('scope', '') or 'unscoped'}`\n")
        for key, title in (("process", "Processes"), ("network", "Network activity"),
                           ("file", "File activity"), ("registry", "Registry activity"),
                           ("persistence", "Persistence activity"), ("other", "Other events")):
            items = beh["events"].get(key) or []
            if not items:
                continue
            add(f"\n**{title}** ({len(items)})\n")
            add(_md_table(
                ["Time", "Process", "Target", "Command line"],
                [[i["timestamp"], i["process"], i["target"], (i["command_line"] or "")[:120]]
                 for i in items[:60]],
            ))

    add("## 7. Behavioural detections\n")
    if report["detections"]:
        add(_md_table(
            ["ID", "Name", "Severity", "Technique", "Count", "Evidence"],
            [[d["detection_id"], d["name"], d["severity"],
              f"{d['technique_id']} {d['technique_name']}".strip(),
              d["count"], "; ".join(str(x) for x in d["evidence"][:3])]
             for d in report["detections"]],
        ))
    else:
        add("_No behavioural detection fired._ " +
            ("This run produced no telemetry, so this is not evidence of benign behaviour.\n"
             if not beh["observed"] else
             "The run produced telemetry, so this is a genuine negative for the current rule set.\n"))

    add("## 8. MITRE ATT&CK mapping\n")
    if report["attack"]:
        add(_md_table(
            ["Technique", "Name", "Tactic", "Source", "Confidence", "Evidence"],
            [[a["technique_id"], a["technique_name"], a["tactic"], a["source"],
              a["confidence"], "; ".join(str(x) for x in a["evidence"][:2])]
             for a in report["attack"]],
        ))
    else:
        add("_No ATT&CK technique was mapped._\n")

    add("## 9. Indicators of compromise\n")
    if report["iocs"]["items"]:
        add(f"Total: {report['iocs']['total']} — "
            + ", ".join(f"{k}: {n}" for k, n in sorted(report["iocs"]["by_type"].items())) + "\n")
        add(_md_table(
            ["Type", "Value", "Source", "Score", "Confidence", "Filtered"],
            [[i["type"], i["value"], i["source"], i["score"], i["confidence"],
              "yes" if i["filtered"] else "no"] for i in report["iocs"]["items"][:200]],
        ))
    else:
        add("_No indicators were extracted._\n")

    add("## 10. Case timeline\n")
    if report["timeline"]:
        add(_md_table(
            ["Time", "Type", "Source", "Severity", "Description"],
            [[t["timestamp"], t["event_type"], t["source"], t["severity"], t["description"]]
             for t in report["timeline"]],
        ))
    else:
        add("_No timeline events were recorded._\n")

    add("## 11. Analysis provenance\n")
    add(f"{r['stages_completed']} completed, {r['stages_skipped']} skipped, "
        f"{r['stages_failed']} failed of {r['stages_total']} stages.\n")
    add(_md_table(
        ["Stage", "Status", "Started", "Finished", "Detail / error"],
        [[st["name"], st["status"], st["started_at"], st["finished_at"],
          st["error"] or json.dumps(st["detail"], default=str)[:150]] for st in report["stages"]],
    ))
    if r["analysis_error"]:
        add(f"\n**Analysis error:** {r['analysis_error']}\n")

    add("## 12. Integrity\n")
    add(f"- SHA256: `{report['integrity']['sha256']}`")
    add(f"- SHA1: `{report['integrity']['sha1']}`")
    add(f"- MD5: `{report['integrity']['md5']}`\n")
    add(report["integrity"]["statement"] + "\n")

    add("## 13. Methodology and limitations\n")
    add("**Methodology**\n")
    for item in report["methodology"]:
        add(f"- {item}")
    add("\n**Limitations**\n")
    for item in report["limitations"]:
        add(f"- {item}")
    add("")
    return "\n".join(L)


# --------------------------------------------------------------------------- #
# html
# --------------------------------------------------------------------------- #
_CSS = """
:root{--ink:#12181f;--muted:#5b6672;--line:#dfe4ea;--bg:#ffffff;--panel:#f7f9fc;
--accent:#1f3864;--accent2:#2e4a7a;--crit:#a1121b;--high:#c2410c;--med:#a16207;
--low:#15803d;--info:#475569;}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);
font:15px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
.wrap{max-width:1080px;margin:0 auto;padding:40px 32px 80px}
h1{font-size:26px;line-height:1.25;margin:0 0 6px;color:var(--accent)}
h2{font-size:19px;margin:38px 0 10px;padding-bottom:6px;border-bottom:2px solid var(--line);color:var(--accent)}
h3{font-size:15px;margin:22px 0 8px;color:var(--accent2);text-transform:uppercase;letter-spacing:.04em}
p{margin:8px 0}
code,.mono{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:13px}
table{border-collapse:collapse;width:100%;margin:10px 0;font-size:13.5px}
th,td{border:1px solid var(--line);padding:7px 9px;text-align:left;vertical-align:top}
th{background:var(--panel);color:var(--accent);font-weight:600}
tbody tr:nth-child(even){background:#fcfdff}
.meta{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:10px;margin:16px 0 6px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:12px 14px}
.card .k{font-size:11px;text-transform:uppercase;letter-spacing:.05em;color:var(--muted)}
.card .v{font-size:15px;font-weight:600;margin-top:3px;word-break:break-word}
.badge{display:inline-block;padding:3px 11px;border-radius:999px;font-size:12px;font-weight:700;
color:#fff;letter-spacing:.03em}
.b-crit{background:var(--crit)}.b-high{background:var(--high)}.b-med{background:var(--med)}
.b-low{background:var(--low)}.b-info{background:var(--info)}
.score{font-size:40px;font-weight:700;line-height:1;color:var(--accent)}
.bar{height:9px;border-radius:5px;background:#e8edf4;overflow:hidden;min-width:70px}
.bar>span{display:block;height:100%;background:var(--accent2)}
.note{background:#fff8e6;border-left:4px solid var(--med);padding:10px 14px;margin:12px 0;border-radius:0 6px 6px 0}
.stop{background:#fdeced;border-left:4px solid var(--crit);padding:10px 14px;margin:12px 0;border-radius:0 6px 6px 0}
.ok{background:#eefaf1;border-left:4px solid var(--low);padding:10px 14px;margin:12px 0;border-radius:0 6px 6px 0}
ul{margin:8px 0;padding-left:22px}li{margin:4px 0}
.small{color:var(--muted);font-size:13px}
hr{border:0;border-top:1px solid var(--line);margin:26px 0}
.ellip{max-width:420px;overflow-wrap:anywhere}
@media print{.wrap{max-width:none;padding:0}h2{page-break-after:avoid}table{page-break-inside:auto}
tr{page-break-inside:avoid}}
"""


#: Control characters that must never reach the document. Tab/newline/carriage
#: return are legitimate in text; everything else in C0 and C1 is not, and a NUL
#: byte in particular makes a strict HTML parser treat the whole file as binary.
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")


def _text(value: Any) -> str:
    """A value as displayable text, with control characters made visible.

    Escaping alone was not enough. Evidence is attacker-controlled *and* the
    pcap IOC extractor emits values that are raw bytes rather than text — so a
    real report came out of the pipeline carrying 1 962 NUL bytes, which makes
    `grep` call the file binary and lets a browser truncate the page.

    Each control character becomes a visible ``\\xNN`` escape rather than the
    Unicode replacement character. Both keep the byte out of the document, but
    only the escape keeps it *legible*: a report that had rejected 283
    byte-blob indicators rendered 5 974 consecutive U+FFFD, which reads as a
    broken document and destroys the one thing a filtered-indicator list exists
    to show — what was actually rejected. ``\\x16|F\\x17`` still says "this was
    never a domain name", and it does so without 6 000 tofu boxes.
    """
    text = "" if value is None else str(value)
    if not _CONTROL_RE.search(text):
        return text
    return _CONTROL_RE.sub(lambda m: "\\x%02x" % ord(m.group()), text)


def _e(value: Any) -> str:
    """`_text`, escaped for HTML."""
    return html.escape(_text(value))


def _sev_class(level: str) -> str:
    return {
        "CRITICAL": "b-crit", "HIGH": "b-high", "MEDIUM": "b-med",
        "LOW": "b-low", "INFORMATIONAL": "b-info", "INFO": "b-info",
        "MALICIOUS": "b-crit", "SUSPICIOUS": "b-high",
        "UNCERTAIN": "b-med", "BENIGN": "b-low",
    }.get((level or "").upper(), "b-info")


def _table(headers: list[str], rows: list[list[Any]], cls: str = "") -> str:
    if not rows:
        return '<p class="small">None.</p>'
    out = [f'<table class="{cls}"><thead><tr>']
    out += [f"<th>{_e(h)}</th>" for h in headers]
    out.append("</tr></thead><tbody>")
    for row in rows:
        out.append("<tr>" + "".join(f"<td>{c}</td>" for c in row) + "</tr>")
    out.append("</tbody></table>")
    return "".join(out)


def _card(label: str, value: Any) -> str:
    return f'<div class="card"><div class="k">{_e(label)}</div><div class="v">{_e(value)}</div></div>'


def render_html(report: dict) -> str:
    r = report["report"]
    s = report["sample"]
    v = report["verdict"]
    risk = report["risk"]
    static = report["static"]
    beh = report["behaviour"]
    P: list[str] = []

    P.append("<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>")
    P.append("<meta name='viewport' content='width=device-width,initial-scale=1'>")
    P.append(f"<title>{_e(r['id'])} — {_e(s['filename'])}</title>")
    P.append(f"<style>{_CSS}</style></head><body><div class='wrap'>")

    # header
    P.append(f"<h1>Investigation Report — {_e(s['filename'])}</h1>")
    P.append(
        "<div class='meta'>"
        + _card("Report ID", r["id"])
        + _card("Analysis", f"{r['analysis_id']} · {r['analysis_status']}")
        + _card("Generated (UTC)", r["generated_at"])
        + "</div>"
    )
    P.append(
        "<div class='meta'>"
        + f"<div class='card'><div class='k'>Verdict</div><div class='v'>"
          f"<span class='badge {_sev_class(v['risk_level'])}'>{_e(v['verdict'])}</span></div></div>"
        + f"<div class='card'><div class='k'>Risk score</div><div class='v'>"
          f"<span class='score'>{_e(v['risk_score'])}</span> "
          f"<span class='small'>/100 · {_e(v['risk_level'])}</span></div></div>"
        + _card("SHA256", s["sha256"][:32] + "…")
        + "</div>"
    )

    # executive summary
    P.append("<h2>Executive summary</h2>")
    if v["findings"]:
        P.append("<ul>" + "".join(f"<li>{_e(f)}</li>" for f in v["findings"]) + "</ul>")
    else:
        P.append("<p class='small'>No findings were recorded for this analysis.</p>")
    if v["families"]:
        P.append(
            "<div class='note'><strong>Candidate family:</strong> "
            + _e(", ".join(str(x) for x in v["families"]))
            + " — reported as a candidate: similarity to a known family, not an "
              "asserted attribution.</div>"
        )

    # 1 sample
    P.append("<h2>1. Sample identification</h2>")
    P.append(_table(["Field", "Value"], [
        ["Filename", _e(s["filename"])],
        ["Sample ID", _e(s["sample_id"])],
        ["Size", f"{_e(s['size'])} bytes"],
        ["MIME type", _e(s["mime_type"] or "—")],
        ["Architecture", _e(s["architecture"] or "—")],
        ["MD5", f"<span class='mono'>{_e(s['md5'] or '—')}</span>"],
        ["SHA1", f"<span class='mono'>{_e(s['sha1'] or '—')}</span>"],
        ["SHA256", f"<span class='mono ellip'>{_e(s['sha256'])}</span>"],
        ["Submitted by", _e(s["submitted_by"] or "—")],
        ["Submitted at", _e(s["created_at"])],
    ]))

    # 2 risk
    P.append("<h2>2. Risk assessment</h2>")
    P.append(
        f"<p><strong>{_e(risk['score'])}/100 — {_e(risk['level'])}</strong>. "
        f"Raw {_e(risk['raw_total'])} of {_e(risk['max_total'])} available points, "
        f"normalised against an attainable maximum of {_e(risk['attainable_max'])} "
        "for this sample.</p>"
    )
    rows = []
    for key, label in RISK_COMPONENTS:
        c = risk["contributions"].get(key)
        if c is None:
            rows.append([_e(label), "—", "—",
                         "<span class='small'>not evaluated</span>", ""])
            continue
        pts = float(c.get("points") or 0)
        mx = float(c.get("max") or 0) or 1.0
        pct = max(0.0, min(100.0, pts / mx * 100))
        reasons = _as_list(c.get("reasons"))
        rows.append([
            _e(label),
            f"<strong>{_e(c.get('points', 0))}</strong>",
            _e(c.get("max", 0)),
            f"<div class='bar'><span style='width:{pct:.1f}%'></span></div>",
            "<br>".join(_e(x) for x in reasons) if reasons else "<span class='small'>—</span>",
        ])
    P.append(_table(["Component", "Points", "Max", "", "Reasons"], rows))
    P.append(
        "<p class='small'>Bands: "
        + " · ".join(f"{lo}–{hi} {_e(name)}" for lo, hi, name in RISK_BANDS)
        + "</p>"
    )

    # 3 static
    P.append("<h2>3. Static analysis</h2>")
    if not static:
        P.append("<p class='small'>No static result was stored for this analysis.</p>")
    else:
        pe = _as_dict(static.get("pe_header"))
        packer = _as_dict(static.get("packer"))
        sec = _as_dict(static.get("security"))
        ov = _as_dict(static.get("overlay"))
        P.append(_table(["Field", "Value"], [
            ["Format", _e(static.get("format", "—"))],
            ["Entropy (whole file)", _e(static.get("entropy", "—"))],
            ["Machine", _e(pe.get("machine_name") or pe.get("machine") or "—")],
            ["Subsystem", _e(pe.get("subsystem_name") or pe.get("subsystem") or "—")],
            ["Compile time", _e(pe.get("compile_time") or "—")],
            ["Entry point", _e(pe.get("entry_point") or "—")],
            ["Image base", _e(pe.get("image_base") or "—")],
            ["Sections", _e(pe.get("number_of_sections", "—"))],
            ["Imphash", f"<span class='mono'>{_e(static.get('imphash') or '—')}</span>"],
            ["Digital signature", "present" if sec.get("certificates_present") else "absent"],
            ["Overlay",
             _e(f"{ov.get('size', 0)} bytes at offset {ov.get('offset', 0)}")
             if ov.get("present") else "none"],
            ["Packer indicators",
             _e(", ".join(str(x) for x in _as_list(packer.get("reasons")))
                or ("possible" if packer.get("possible") else "none"))],
        ]))
        sections = _as_list(static.get("sections"))
        if sections:
            P.append("<h3>Sections</h3>")
            P.append(_table(
                ["Name", "Virtual size", "Raw size", "Entropy", "Flags"],
                [[f"<span class='mono'>{_e(x.get('name'))}</span>", _e(x.get("virtual_size")),
                  _e(x.get("raw_size")), _e(x.get("entropy")),
                  _e(", ".join(str(f) for f in _as_list(x.get("flags"))))]
                 for x in sections],
            ))
        imports = _as_list(static.get("imports"))
        if imports:
            P.append("<h3>Imports</h3>")
            P.append(_table(
                ["DLL", "Functions"],
                [[f"<span class='mono'>{_e(x.get('dll'))}</span>",
                  _e(", ".join(str(f) for f in _as_list(x.get("functions"))[:16]))]
                 for x in imports],
            ))
        suspicious = _as_list(static.get("suspicious_imports"))
        if suspicious:
            P.append(
                "<div class='note'><strong>Suspicious imports:</strong> "
                + _e(", ".join(str(x) for x in suspicious)) + "</div>"
            )
        for name, label in (("capa", "CAPA"), ("floss", "FLOSS")):
            block = _as_dict(static.get(name))
            if block and not block.get("available"):
                P.append(f"<p class='small'>{_e(label)}: not available — {_e(block.get('reason'))}</p>")

    # 4 yara
    P.append("<h2>4. Signature detection (YARA)</h2>")
    if report["yara"]:
        P.append(_table(
            ["Rule", "Family", "Severity", "Description"],
            [[f"<span class='mono'>{_e(m['rule_name'])}</span>", _e(m["family"] or "—"),
              f"<span class='badge {_sev_class(m['severity'])}'>{_e(m['severity'])}</span>",
              _e(m["description"] or "—")] for m in report["yara"]],
        ))
    else:
        P.append("<p class='small'>No YARA rule matched this sample.</p>")

    # 4b sentinel ml
    P.append("<h2>4b. Machine-learning assessment (Sentinel)</h2>")
    ml = _as_dict(report.get("ml"))
    if not ml or not ml.get("available", True) or not ml.get("verdict"):
        P.append("<p class='small'>No machine-learning assessment was produced for this sample.</p>")
        if ml.get("reason"):
            P.append(
                "<div class='note'><strong>Status:</strong> "
                + _e(f"{ml.get('status', 'SKIPPED')} — {ml.get('reason')}")
                + "</div>"
            )
        P.append(
            "<p class='small'>The deterministic evidence stands on its own; a missing "
            "model is not a negative result.</p>"
        )
    else:
        mv = _as_dict(ml.get("verdict"))
        mm = _as_dict(ml.get("model"))
        envelope = _as_dict(_as_dict(ml.get("attestation")).get("envelope"))
        attestation_block = _as_dict(ml.get("attestation"))
        cal = float(mv.get("calibrated_probability") or 0.0)
        prob = float(mv.get("probability") or 0.0)
        P.append(
            "<div class='note'><strong>Verdict:</strong> "
            + f"<span class='badge {_sev_class(mv.get('label'))}'>{_e(mv.get('label'))}</span> "
            + f"{cal * 100:.1f}% calibrated probability (raw {prob:.4f}, threshold "
            + _e(mv.get("threshold"))
            + ")</div>"
        )
        P.append(_table(["Field", "Value"], [
            ["Model", _e(f"{mm.get('name')} {mm.get('version')}")],
            ["Algorithm", _e("LightGBM")],
            ["Features", _e(f"v{mm.get('feature_version')} · {mm.get('feature_count', 2381)} dimensions")],
            ["Model SHA256", f"<span class='mono'>{_e(mm.get('sha256'))}</span>"],
            ["Confidence", _e(f"{float(mv.get('confidence') or 0.0):.3f}")],
            ["Prediction ID", f"<span class='mono'>{_e(ml.get('prediction_id'))}</span>"],
        ]))
        # Coverage and the conformal decision belong in the HTML document too.
        # They were only ever rendered into the Markdown/PDF variants, so the
        # report an analyst actually opens in the browser could show a confident
        # label with no indication that the model never saw the payload, and no
        # statement of the error rate behind the verdict.
        coverage = _as_dict(ml.get("coverage"))
        if coverage:
            ratio = float(coverage.get("mapped_ratio") or 0.0) * 100
            overlay = int(coverage.get("overlay_bytes") or 0)
            coverage_text = f"{ratio:.1f}% of the file is described by its PE structures"
            if overlay:
                coverage_text += (
                    f"; {overlay:,} bytes of overlay (entropy "
                    f"{coverage.get('overlay_entropy')}) were never scored by the model"
                )
            P.append(f"<p><strong>Feature coverage:</strong> {_e(coverage_text)}.</p>")
        if mv.get("coverage_withheld"):
            P.append(
                "<div class='note'><strong>Verdict withheld:</strong> "
                + _e(mv.get("coverage_reason") or "the model saw too little of the file")
                + ". A negative model result on a file whose payload was not visible is "
                "reported as unknown rather than benign.</div>"
            )

        conformal = _as_dict(ml.get("conformal"))
        triage = _as_dict(conformal.get("triage"))
        if conformal.get("available"):
            members = _as_list(conformal.get("prediction_set"))
            shown = "{ " + ", ".join(_e(m) for m in members) + " }" if members else "{ } (no label survives)"
            guarantee = float(conformal.get("guarantee") or 0.0) * 100
            P.append(
                "<div class='note'><strong>Conformal decision "
                + _e(f"(alpha={conformal.get('alpha')})") + ":</strong> prediction set "
                + f"<span class='mono'>{shown}</span> — the true label is in this set with "
                + f"at least {guarantee:.0f}% marginal coverage (q="
                + _e(conformal.get("q")) + ")."
                + (
                    f" <strong>Triage:</strong> {_e(triage.get('decision'))} — "
                    f"{_e(triage.get('action'))}. {_e(triage.get('reason'))}"
                    if triage else ""
                )
                + "</div>"
            )
        elif conformal:
            P.append(
                "<div class='note'><strong>Conformal decision:</strong> unavailable — "
                + _e(conformal.get("reason")) + "</div>"
            )

        fusion = _as_dict(ml.get("fusion"))
        P.append(
            "<p><strong>Fusion:</strong> "
            + _e(f"{fusion.get('agreement', 'not fused')} — {fusion.get('summary', '')}")
            + "</p>"
        )
        signals = _as_list(fusion.get("signals"))
        if signals:
            P.append(_table(
                ["Signal", "Positive", "Detail"],
                [[_e(x.get("name")), "yes" if x.get("positive") else "no", _e(x.get("detail"))]
                 for x in signals],
            ))
        groups = _as_list(ml.get("feature_groups"))
        if groups:
            P.append("<h3>Feature groups driving the score</h3>")
            P.append(_table(
                ["Group", "Direction", "Contribution (log-odds)"],
                [[_e(g.get("label") or g.get("name")), _e(g.get("direction")), _e(g.get("contribution"))]
                 for g in groups],
            ))
        features = _as_list(ml.get("top_features"))
        if features:
            P.append("<h3>Top contributing features</h3>")
            P.append(_table(
                ["Group", "Feature", "Value", "Contribution"],
                [[_e(f.get("group")), _e(f.get("description")), _e(f.get("value")), _e(f.get("contribution"))]
                 for f in features[:8]],
            ))
        P.append(
            "<div class='note'><strong>Signed attestation:</strong> "
            + f"<span class='mono'>{_e(ml.get('prediction_id'))}</span> · payload digest "
            + f"<span class='mono'>{_e(attestation_block.get('payload_sha256') or '')}</span> · key "
            + f"<span class='mono'>{_e(envelope.get('key_id') or 'unknown')}</span>. "
            + "The Ed25519 signature binds the sample digest, model digest, feature digest and "
            + "verdict to this installation's key, published at <span class='mono'>/api/v1/ml/public-key</span>. "
            + "It proves provenance and integrity; it does not assert that the model is correct.</div>"
        )
        P.append(
            "<p class='small'>A model probability is a statistical signal, not a malware-family "
            "attribution or ground truth. The deterministic evidence above is authoritative "
            "where the two disagree.</p>"
        )

    # 5 intel
    P.append("<h2>5. External intelligence</h2>")
    if report["intelligence"]:
        P.append(_table(
            ["Provider", "Verdict", "Signature"],
            [[_e(i.get("provider")), _e(i.get("verdict")), _e(i.get("signature") or "—")]
             for i in report["intelligence"]],
        ))
    else:
        P.append("<p class='small'>No external intelligence was recorded.</p>")

    # 6 dynamic
    P.append("<h2>6. Dynamic analysis (detonation)</h2>")
    if not beh["observed"]:
        P.append(
            "<div class='stop'><strong>No detonation was performed.</strong> "
            + _e(beh["skipped_reason"])
            + "<br><br>There is therefore <strong>no behavioural telemetry</strong> "
              "for this sample. The behavioural component of the risk score is not "
              "evidence of benign behaviour.</div>"
        )
    else:
        run = beh["run"]
        P.append(
            "<div class='meta'>"
            + _card("Run ID", run["run_id"])
            + _card("Backend", run["backend"])
            + _card("Guest VM", run["vm_name"] or "—")
            + _card("Status", run["status"])
            + "</div>"
        )
        P.append(_table(["Field", "Value"], [
            ["Started", _e(run["started_at"])],
            ["Finished", _e(run["finished_at"])],
            ["Duration", _e(f"{run['duration_ms']} ms" if run["duration_ms"] else "—")],
            ["Execution timeout", _e(f"{run['timeout_seconds']} s")],
            ["Exit code", _e(run["exit_code"] if run["exit_code"] is not None else "—")],
            ["Processes observed", _e(run["process_count"])],
            ["File events", _e(run["file_event_count"])],
            ["Network events", _e(run["network_event_count"])],
        ]))
        if run["error"]:
            P.append(f"<div class='note'><strong>Run error:</strong> {_e(run['error'])}</div>")
        bl = _as_dict(run.get("baseline"))
        if bl:
            P.append(
                f"<p class='small'>Baseline subtraction: <strong>{_e(bl.get('source', 'none'))}</strong> "
                f"profile, {_e(bl.get('signatures', 0))} signature(s), "
                f"scope <span class='mono'>{_e(bl.get('scope', '') or 'unscoped')}</span> — "
                "operating-system noise is removed so the events below are attributable "
                "to the sample.</p>"
            )
        for key, title in (("process", "Processes"), ("network", "Network activity"),
                           ("file", "File activity"), ("registry", "Registry activity"),
                           ("persistence", "Persistence activity"), ("other", "Other events")):
            items = beh["events"].get(key) or []
            if not items:
                continue
            P.append(f"<h3>{_e(title)} ({len(items)})</h3>")
            P.append(_table(
                ["Time", "Process", "Target", "Command line"],
                [[_e(i["timestamp"][:19]), f"<span class='mono'>{_e(i['process'])}</span>",
                  f"<span class='mono ellip'>{_e(i['target'])}</span>",
                  f"<span class='mono ellip'>{_e((i['command_line'] or '')[:160])}</span>"]
                 for i in items[:120]],
            ))

    # 7 detections
    P.append("<h2>7. Behavioural detections</h2>")
    if report["detections"]:
        P.append(_table(
            ["ID", "Name", "Severity", "Technique", "Count", "Evidence"],
            [[f"<span class='mono'>{_e(d['detection_id'])}</span>", _e(d["name"]),
              f"<span class='badge {_sev_class(d['severity'])}'>{_e(d['severity'])}</span>",
              _e(f"{d['technique_id']} {d['technique_name']}".strip()),
              _e(d["count"]),
              "<br>".join(_e(x) for x in d["evidence"][:4]) or "<span class='small'>—</span>"]
             for d in report["detections"]],
        ))
    elif not beh["observed"]:
        P.append(
            "<div class='stop'>No behavioural detection fired, <strong>and no run "
            "produced telemetry</strong> — so this is not a negative finding. The "
            "rules had nothing to evaluate.</div>"
        )
    else:
        P.append(
            "<div class='ok'>No behavioural detection fired. The run produced "
            "telemetry, so this is a genuine negative against the current rule set.</div>"
        )

    # 8 attack
    P.append("<h2>8. MITRE ATT&amp;CK mapping</h2>")
    if report["attack"]:
        P.append(_table(
            ["Technique", "Name", "Tactic", "Source", "Confidence", "Evidence"],
            [[f"<span class='mono'>{_e(a['technique_id'])}</span>", _e(a["technique_name"]),
              _e(a["tactic"]), _e(a["source"]), _e(a["confidence"]),
              "<br>".join(_e(x) for x in a["evidence"][:3]) or "<span class='small'>—</span>"]
             for a in report["attack"]],
        ))
    else:
        P.append("<p class='small'>No ATT&amp;CK technique was mapped.</p>")

    # 9 iocs
    P.append("<h2>9. Indicators of compromise</h2>")
    if report["iocs"]["items"]:
        P.append(
            f"<p>{_e(report['iocs']['total'])} indicator(s) — "
            + _e(", ".join(f"{k}: {n}" for k, n in sorted(report["iocs"]["by_type"].items())))
            + "</p>"
        )
        P.append(_table(
            ["Type", "Value", "Source", "Score", "Confidence", "Filtered"],
            [[_e(i["type"]), f"<span class='mono ellip'>{_e(i['value'])}</span>",
              _e(i["source"]), _e(i["score"]), _e(i["confidence"]),
              "yes" if i["filtered"] else "no"] for i in report["iocs"]["items"][:300]],
        ))
    else:
        P.append("<p class='small'>No indicators were extracted.</p>")

    # 10 timeline
    P.append("<h2>10. Case timeline</h2>")
    if report["timeline"]:
        P.append(_table(
            ["Time", "Type", "Source", "Severity", "Description"],
            [[_e(t["timestamp"][:19]), _e(t["event_type"]), _e(t["source"]),
              _e(t["severity"]), _e(t["description"])] for t in report["timeline"]],
        ))
    else:
        P.append("<p class='small'>No timeline events were recorded.</p>")

    # 11 provenance
    P.append("<h2>11. Analysis provenance</h2>")
    P.append(
        f"<p>{_e(r['stages_completed'])} completed · {_e(r['stages_skipped'])} skipped · "
        f"{_e(r['stages_failed'])} failed — of {_e(r['stages_total'])} stages.</p>"
    )
    P.append(_table(
        ["Stage", "Status", "Started", "Finished", "Detail / error"],
        [[f"<span class='mono'>{_e(st['name'])}</span>",
          f"<span class='badge {_sev_class('CRITICAL' if st['status']=='FAILED' else ('INFO' if st['status'] in ('SKIPPED','PENDING') else 'LOW'))}'>{_e(st['status'])}</span>",
          _e(st["started_at"][:19]), _e(st["finished_at"][:19]),
          f"<span class='mono small ellip'>{_e(st['error'] or json.dumps(st['detail'], default=str))[:220]}</span>"]
         for st in report["stages"]],
    ))
    if r["analysis_error"]:
        P.append(f"<div class='note'><strong>Analysis error:</strong> {_e(r['analysis_error'])}</div>")

    # 12 integrity
    P.append("<h2>12. Integrity</h2>")
    P.append(_table(["Digest", "Value"], [
        ["MD5", f"<span class='mono'>{_e(report['integrity']['md5'])}</span>"],
        ["SHA1", f"<span class='mono'>{_e(report['integrity']['sha1'])}</span>"],
        ["SHA256", f"<span class='mono ellip'>{_e(report['integrity']['sha256'])}</span>"],
    ]))
    P.append(f"<p class='small'>{_e(report['integrity']['statement'])}</p>")

    # 13 methodology
    P.append("<h2>13. Methodology and limitations</h2>")
    P.append("<h3>Methodology</h3><ul>"
             + "".join(f"<li>{_e(x)}</li>" for x in report["methodology"]) + "</ul>")
    P.append("<h3>Limitations</h3><ul>"
             + "".join(f"<li>{_e(x)}</li>" for x in report["limitations"]) + "</ul>")

    P.append(
        "<hr><p class='small'>Generated by SM AHG XDR-DFIR. Every figure in this "
        "report is derived from stored evidence and can be reproduced from the "
        "analysis record.</p>"
    )
    P.append("</div></body></html>")
    return "".join(P)
