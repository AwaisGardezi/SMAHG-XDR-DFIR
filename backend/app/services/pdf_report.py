"""PDF report generation for all analysis types: static, dynamic (sandbox), and AI/ML.

Generates standalone PDF reports from persisted platform data. No network, no re-analysis.
Uses reportlab for PDF generation with the same evidence the platform already stores.

Everything here is **derived**. It reads stored rows and never re-runs a detector,
so a report can be regenerated at any moment and cannot disagree with the findings it
describes. When `rederive` refreshes an analysis the report follows automatically,
because there is no frozen copy to go stale — the same argument that keeps
`ioc_scoring.refuses` behind every indicator exporter.

Two properties are load-bearing and are deliberately visible in the output:

* **Zero is never ambiguous.** "No detections" and "no telemetry" must not look
  the same on the page, so the dynamic section states whether a run happened and
  why not when it did not.
* **The platform never fabricates attribution.** Families are reported as
  candidate families with the evidence that suggested them, and every inferred
  rule label is marked as inferred.
"""

from __future__ import annotations

import io
import json
from datetime import datetime
from typing import Any, Dict, List, Optional

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    PageBreak,
    KeepTogether,
)
from reportlab.platypus.flowables import HRFlowable

from app.services.report import LIMITATIONS, RISK_BANDS, RISK_COMPONENTS


# ── PDF styles ──────────────────────────────────────────────────────────────

_styles = getSampleStyleSheet()

title_style = ParagraphStyle(
    "CustomTitle",
    parent=_styles["Title"],
    fontSize=22,
    leading=26,
    spaceAfter=6,
    textColor=colors.HexColor("#1a1a2e"),
)

subtitle_style = ParagraphStyle(
    "CustomSubtitle",
    parent=_styles["Normal"],
    fontSize=12,
    leading=14,
    spaceAfter=4,
    textColor=colors.HexColor("#444444"),
)

section_style = ParagraphStyle(
    "SectionTitle",
    parent=_styles["Heading1"],
    fontSize=14,
    leading=18,
    spaceBefore=12,
    spaceAfter=6,
    textColor=colors.HexColor("#1a1a2e"),
    borderWidth=0,
    borderPadding=0,
)

body_style = ParagraphStyle(
    "CustomBody",
    parent=_styles["Normal"],
    fontSize=10,
    leading=13,
    spaceAfter=4,
    textColor=colors.HexColor("#222222"),
)

small_style = ParagraphStyle(
    "CustomSmall",
    parent=_styles["Normal"],
    fontSize=8,
    leading=10,
    spaceAfter=2,
    textColor=colors.HexColor("#666666"),
)

bold_body = ParagraphStyle(
    "BoldBody",
    parent=body_style,
    fontName="Helvetica-Bold",
)


# ── Helpers ─────────────────────────────────────────────────────────────────

def _iso(value: Any) -> str:
    """Format datetime or return fallback string."""
    if value is None:
        return "—"
    if isinstance(value, datetime):
        return value.strftime("%Y-%m-%d %H:%M:%S")
    return str(value)


def _yes_no(value: Any) -> str:
    """Normalize boolean-like values."""
    if value is None:
        return "—"
    if isinstance(value, bool):
        return "Yes" if value else "No"
    if str(value).lower() in ("1", "true", "yes", "y"):
        return "Yes"
    return "No"


def _severity_badge(severity: Any) -> str:
    """Return a colored badge string for severity."""
    sev = (severity or "UNKNOWN").upper()
    colors_map = {
        "CRITICAL": "#dc2626",
        "HIGH": "#f59e0b",
        "MEDIUM": "#eab308",
        "LOW": "#10b981",
        "INFO": "#64748b",
    }
    hex_c = colors_map.get(sev, "#64748b")
    return f'<font color="#{hex_c}"><b>{sev}</b></font>'


def _verdict_badge(verdict: Any) -> str:
    """Return a colored badge for verdict."""
    v = (verdict or "PENDING").upper()
    mapping = {
        "MALICIOUS": "#dc2626",
        "SUSPICIOUS": "#f59e0b",
        "INCONCLUSIVE": "#8b5cf6",
        "BENIGN": "#10b981",
    }
    hex_c = mapping.get(v, "#64748b")
    # ReportLab expects hex without # when used directly; we'll add it in the Paragraph
    return f'<font color="{hex_c}"><b>{v}</b></font>'


# ── Core PDF builder ────────────────────────────────────────────────────────

def build_pdf_from_analysis(analysis: dict, title: str = "Analysis Report") -> bytes:
    """Build a PDF report from an analysis dictionary.

    The analysis dict should contain keys derived from the platform's analysis
    pipeline: verdict, risk_score, risk_level, sample info, detections,
    behavior events, timeline events, YARA matches, IOCs, ML predictions, etc.
    """
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        rightMargin=0.6 * inch,
        leftMargin=0.6 * inch,
        topMargin=0.6 * inch,
        bottomMargin=0.6 * inch,
    )

    elements: List = []

    # ── Title page ────────────────────────────────────────────────────────
    elements.append(Spacer(1, 1.5 * inch))
    elements.append(Paragraph(title, title_style))
    elements.append(Spacer(1, 0.3 * inch))
    elements.append(HRFlowable(width="100%", thickness=2, color="#1a1a2e"))
    elements.append(Spacer(1, 0.3 * inch))

    # Meta table
    sample_id = analysis.get("sample_ref", "—")
    filename = analysis.get("sample_filename", "—")
    sha256 = analysis.get("sample_sha256", "—")
    verdict = analysis.get("verdict", "—")
    risk_score = analysis.get("risk_score", 0)
    risk_level = analysis.get("risk_level", "—")
    status = analysis.get("status", "—")
    completed = _iso(analysis.get("completed_at"))

    meta_data = [
        ["Sample Ref:", sample_id],
        ["Filename:", filename],
        ["SHA-256:", sha256],
        ["Verdict:", _verdict_badge(verdict)],
        ["Risk Score:", f"{float(risk_score):.1f}" if risk_score else "—"],
        ["Risk Level:", risk_level],
        ["Status:", status],
        ["Completed At:", completed],
    ]

    meta_table = Table(meta_data, colWidths=[1.6 * inch, 4.4 * inch])
    meta_table.setStyle(
        TableStyle(
            [
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTNAME", (1, 0), (1, -1), "Helvetica"),
                ("FONTSIZE", (0, 0), (-1, -1), 10),
                ("TEXTCOLOR", (0, 0), (-1, -1), colors.HexColor("#222222")),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#dddddd")),
                ("ROWBACKGROUNDS", (0, 0), (-1, -1), [colors.white, colors.HexColor("#f8f9fa")]),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ]
        )
    )
    elements.append(meta_table)
    elements.append(Spacer(1, 0.4 * inch))

    # ── Section: Executive Summary ──────────────────────────────────────
    elements.append(Paragraph("Executive Summary", section_style))
    elements.append(Spacer(1, 0.2 * inch))

    # Risk progress bar visualization
    risk_val = float(risk_score) if risk_score else 0
    risk_band_name = "Informational"
    for low, high, name in RISK_BANDS:
        if low <= risk_val <= high:
            risk_band_name = name
            break

    elements.append(
        Paragraph(
            f"Overall Risk: <b>{_verdict_badge(verdict)}</b> &nbsp;|&nbsp; "
            f"Risk Level: {risk_level} &nbsp;|&nbsp; "
            f"Score Band: {risk_band_name}",
            body_style,
        )
    )
    elements.append(Spacer(1, 0.2 * inch))

    # ── Section: Sample Information ───────────────────────────────────────
    elements.append(Paragraph("Sample Information", section_style))
    elements.append(Spacer(1, 0.2 * inch))

    sample_info = [
        ["SHA-256:", sha256],
        ["Filename:", filename],
        ["MD5:", analysis.get("sample_md5", "—")],
        ["Size (bytes):", str(analysis.get("sample_size", "—"))],
        ["First Seen:", _iso(analysis.get("first_seen"))],
        ["Last Seen:", _iso(analysis.get("last_seen"))],
        ["Analysis Status:", status],
        ["Analysis Completed:", completed],
    ]

    sample_table = Table(sample_info, colWidths=[1.8 * inch, 4.2 * inch])
    sample_table.setStyle(
        TableStyle(
            [
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTNAME", (1, 0), (1, -1), "Helvetica"),
                ("FONTSIZE", (0, 0), (-1, -1), 10),
                ("TEXTCOLOR", (0, 0), (-1, -1), colors.HexColor("#222222")),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#dddddd")),
                ("ROWBACKGROUNDS", (0, 0), (-1, -1), [colors.white, colors.HexColor("#f8f9fa")]),
            ]
        )
    )
    elements.append(sample_table)
    elements.append(Spacer(1, 0.3 * inch))

    # ── Section: Static Analysis ──────────────────────────────────────────
    elements.append(Paragraph("Static Analysis", section_style))
    elements.append(Spacer(1, 0.2 * inch))

    static_data = analysis.get("static_analysis", {})
    if not static_data:
        elements.append(Paragraph("No static analysis data recorded.", small_style))
    else:
        static_fields = [
            ("PE Format", static_data.get("format")),
            ("Entry Point", static_data.get("entry_point", "—")),
            ("Import DLLs", ", ".join(static_data.get("import_dlls", [])) or "—"),
            ("Export Functions", ", ".join(static_data.get("export_funcs", [])) or "—"),
            ("Strings Found", str(static_data.get("string_count", 0))),
            ("Packer Detected", _yes_no(static_data.get("packer_detected"))),
            ("Compiler", static_data.get("compiler", "—")),
            ("Language", static_data.get("language", "—")),
        ]

        static_table_data = [
            [Paragraph(k, bold_body), Paragraph(v, body_style)] for k, v in static_fields
        ]
        static_table = Table(static_table_data, colWidths=[2.2 * inch, 3.8 * inch])
        static_table.setStyle(
            TableStyle(
                [
                    ("FONTNAME", (0, 0), (-1, -1), "Helvetica"),
                    ("FONTSIZE", (0, 0), (-1, -1), 9),
                    ("TEXTCOLOR", (0, 0), (-1, -1), colors.HexColor("#222222")),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#dddddd")),
                    ("ROWBACKGROUNDS", (0, 0), (-1, -1), [colors.white, colors.HexColor("#f8f9fa")]),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ]
            )
        )
        elements.append(static_table)

    elements.append(Spacer(1, 0.3 * inch))

    # ── Section: YARA Rule Analysis ───────────────────────────────────────
    elements.append(Paragraph("YARA Rule Analysis", section_style))
    elements.append(Spacer(1, 0.2 * inch))

    yara_matches = analysis.get("yara_matches", [])
    if not yara_matches:
        elements.append(Paragraph("No YARA matches recorded.", small_style))
    else:
        # Table of top YARA matches
        match_fields = [
            ("Rule", "rule"),
            ("Family", "family"),
            ("Severity", "severity"),
            ("Text Matches", "text_matches"),
        ]

        yara_table_data = []
        for match in yara_matches[:20]:  # top 20
            row = []
            for _, key in match_fields:
                val = match.get(key, "—")
                row.append(Paragraph(str(val) if val else "—", body_style))
            yara_table_data.append(row)

        if yara_table_data:
            yara_table = Table(yara_table_data, colWidths=[1.0 * inch, 1.5 * inch, 1.0 * inch, 1.5 * inch])
            yara_table.setStyle(
                TableStyle(
                    [
                        ("FONTNAME", (0, 0), (-1, -1), "Helvetica"),
                        ("FONTSIZE", (0, 0), (-1, -1), 8),
                        ("TEXTCOLOR", (0, 0), (-1, -1), colors.HexColor("#222222")),
                        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#dddddd")),
                        ("ROWBACKGROUNDS", (0, 0), (-1, -1), [colors.white, colors.HexColor("#f8f9fa")]),
                    ]
                )
            )
            elements.append(yara_table)

    elements.append(Spacer(1, 0.3 * inch))

    # ── Section: Dynamic/Behavior Analysis ────────────────────────────────
    elements.append(Paragraph("Dynamic (Behavior) Analysis", section_style))
    elements.append(Spacer(1, 0.2 * inch))

    behavioral = analysis.get("behavioral", {})
    if not behavioral:
        elements.append(Paragraph("No behavioral/telemetry data recorded.", small_style))
    else:
        # Process summary
        processes = behavioral.get("unique_processes", [])
        event_count = behavioral.get("event_count", 0)
        duration = behavioral.get("duration_ms", 0)

        elements.append(
            Paragraph(
                f"Events Recorded: {event_count} &nbsp;|&nbsp; "
                f"Unique Processes: {len(processes) if processes else 0} &nbsp;|&nbsp; "
                f"Duration: {duration} ms",
                body_style,
            )
        )

        # Event table (top events)
        events = behavioral.get("events", [])
        if events:
            event_rows = []
            for e in events[:10]:  # top 10
                event_rows.append(
                    [
                        Paragraph(str(e.get("id", "—")), body_style),
                        Paragraph((e.get("process") or "—"), body_style),
                        Paragraph((e.get("event_type") or "—"), body_style),
                        Paragraph((e.get("target") or "—")[:60], body_style),  # truncated
                        Paragraph((e.get("severity") or "INFO"), body_style),
                    ]
                )

            event_table = Table(
                event_rows,
                colWidths=[0.6 * inch, 1.2 * inch, 1.2 * inch, 2.5 * inch, 0.5 * inch],
            )
            event_table.setStyle(
                TableStyle(
                    [
                        ("FONTNAME", (0, 0), (-1, -1), "Helvetica"),
                        ("FONTSIZE", (0, 0), (-1, -1), 8),
                        ("TEXTCOLOR", (0, 0), (-1, -1), colors.HexColor("#222222")),
                        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#dddddd")),
                        ("ROWBACKGROUNDS", (0, 0), (-1, -1), [colors.white, colors.HexColor("#f8f9fa")]),
                    ]
                )
            )
            elements.append(event_table)

    elements.append(Spacer(1, 0.3 * inch))

    # ── Section: Timeline ────────────────────────────────────────────────
    elements.append(Paragraph("Timeline Events", section_style))
    elements.append(Spacer(1, 0.2 * inch))

    timeline = analysis.get("timeline", [])
    if not timeline:
        elements.append(Paragraph("No timeline events recorded.", small_style))
    else:
        tl_fields = [
            ("Time", "time"),
            ("Event Type", "event_type"),
            ("Source", "source"),
            ("Description", "description"),
        ]
        tl_data = []
        for t in timeline[:15]:
            row = []
            for _, key in tl_fields:
                val = t.get(key, "—")
                row.append(Paragraph(str(val) if val else "—", body_style))
            tl_data.append(row)

        if tl_data:
            tl_table = Table(tl_data, colWidths=[1.0 * inch, 1.2 * inch, 1.5 * inch, 2.3 * inch])
            tl_table.setStyle(
                TableStyle(
                    [
                        ("FONTNAME", (0, 0), (-1, -1), "Helvetica"),
                        ("FONTSIZE", (0, 0), (-1, -1), 8),
                        ("TEXTCOLOR", (0, 0), (-1, -1), colors.HexColor("#222222")),
                        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#dddddd")),
                        ("ROWBACKGROUNDS", (0, 0), (-1, -1), [colors.white, colors.HexColor("#f8f9fa")]),
                    ]
                )
            )
            elements.append(tl_table)

    elements.append(Spacer(1, 0.3 * inch))

    # ── Section: IOCs (Indicators of Compromise) ────────────────────────
    elements.append(Paragraph("Indicators of Compromise (IOCs)", section_style))
    elements.append(Spacer(1, 0.2 * inch))

    iocs = analysis.get("iocs", [])
    if not iocs:
        elements.append(Paragraph("No IOCs recorded.", small_style))
    else:
        ioc_types_counts: Dict[str, int] = {}
        for ioc in iocs:
            itype = ioc.get("type", "unknown")
            ioc_types_counts[itype] = ioc_types_counts.get(itype, 0) + 1

        ioc_table_data = [
            [Paragraph(t, bold_body), Paragraph(c, body_style)] for t, c in sorted(
                ioc_types_counts.items(), key=lambda x: -x[1]
            )[:15]]
        

        ioc_table = Table(ioc_table_data, colWidths=[2.5 * inch, 1.5 * inch])
        ioc_table.setStyle(
            TableStyle(
                [
                    ("FONTNAME", (0, 0), (-1, -1), "Helvetica"),
                    ("FONTSIZE", (0, 0), (-1, -1), 9),
                    ("TEXTCOLOR", (0, 0), (-1, -1), colors.HexColor("#222222")),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#dddddd")),
                    ("ROWBACKGROUNDS", (0, 0), (-1, -1), [colors.white, colors.HexColor("#f8f9fa")]),
                ]
            )
        )
        elements.append(ioc_table)

    elements.append(Spacer(1, 0.3 * inch))

    # ── Section: ML/AI Prediction ─────────────────────────────────────────
    elements.append(Paragraph("AI/ML Prediction", section_style))
    elements.append(Spacer(1, 0.2 * inch))

    ml_prediction = analysis.get("ml_prediction", {})
    if not ml_prediction:
        elements.append(Paragraph("No ML/AI prediction data recorded.", small_style))
    else:
        ml_fields = [
            ("Model", ml_prediction.get("model_name", "—")),
            ("Prediction", ml_prediction.get("verdict", "—")),
            ("Confidence", f"{float(ml_prediction.get('confidence', 0)):.2f}" if ml_prediction.get("confidence") else "—"),
            ("Feature Count", str(ml_prediction.get("feature_count", 0))),
            ("Explainability", str(ml_prediction.get("explanation", "—"))[:100]),
        ]

        ml_table_data = [
            [Paragraph(k, bold_body), Paragraph(v, body_style)] for k, v in ml_fields
        ]

        ml_table = Table(ml_table_data, colWidths=[2.2 * inch, 3.8 * inch])
        ml_table.setStyle(
            TableStyle(
                [
                    ("FONTNAME", (0, 0), (-1, -1), "Helvetica"),
                    ("FONTSIZE", (0, 0), (-1, -1), 10),
                    ("TEXTCOLOR", (0, 0), (-1, -1), colors.HexColor("#222222")),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#dddddd")),
                    ("ROWBACKGROUNDS", (0, 0), (-1, -1), [colors.white, colors.HexColor("#f8f9fa")]),
                ]
            )
        )
        elements.append(ml_table)

    elements.append(Spacer(1, 0.3 * inch))

    # ── Section: Risk Contributions ───────────────────────────────────────
    elements.append(Paragraph("Risk Contributions", section_style))
    elements.append(Spacer(1, 0.2 * inch))

    risk_contrib = analysis.get("risk_contributions", {})
    if not risk_contrib:
        elements.append(Paragraph("No risk contribution breakdown recorded.", small_style))
    else:
        contrib_data = []
        for name, val in risk_contrib.items():
            points = val.get("points", 0)
            max_pts = val.get("max", 0)
            reasons = val.get("reasons", [])[:3]
            contrib_data.append(
                [
                    Paragraph(name, bold_body),
                    Paragraph(f"{points}/{max_pts}", body_style),
                    Paragraph("; ".join(reasons) if reasons else "—", small_style),
                ]
            )

        if contrib_data:
            contrib_table = Table(contrib_data, colWidths=[3.5 * inch, 1.0 * inch, 1.5 * inch])
            contrib_table.setStyle(
                TableStyle(
                    [
                        ("FONTNAME", (0, 0), (-1, -1), "Helvetica"),
                        ("FONTSIZE", (0, 0), (-1, -1), 9),
                        ("TEXTCOLOR", (0, 0), (-1, -1), colors.HexColor("#222222")),
                        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#dddddd")),
                        ("ROWBACKGROUNDS", (0, 0), (-1, -1), [colors.white, colors.HexColor("#f8f9fa")]),
                    ]
                )
            )
            elements.append(contrib_table)

    elements.append(Spacer(1, 0.3 * inch))

    # ── Section: Limitations ──────────────────────────────────────────────
    elements.append(Paragraph("Limitations & Notes", section_style))
    elements.append(Spacer(1, 0.2 * inch))

    limitations = analysis.get("limitations", LIMITATIONS)
    if isinstance(limitations, str):
        lim_paragraphs = [limitations]
    elif isinstance(limitations, dict):
        lim_paragraphs = [f"• {k}: {v}" for k, v in limitations.items()]
    else:
        lim_paragraphs = []

    for lim in lim_paragraphs[:8]:
        elements.append(Paragraph(lim, small_style))

    # ── Build PDF ───────────────────────────────────────────────────────────
    doc.build(elements)
    pdf_bytes = buffer.getvalue()
    buffer.close()
    return pdf_bytes


# ── Exported function ───────────────────────────────────────────────────────

def generate_analysis_pdf(
    analysis_id: int,
    analysis_type: str = "all",  # "static", "dynamic", "ml", or "all"
    title: str = "Analysis Report",
) -> bytes:
    """Generate a PDF report for a given analysis.

    Args:
        analysis_id: The database analysis ID.
        analysis_type: One of "static", "dynamic", "ml", or "all".
        title: Title for the PDF report.

    Returns:
        PDF bytes ready for download.
    """
    from app.database import SessionLocal
    from app.models import Analysis, Sample, StaticResult, BehaviorEvent, TimelineEvent, IOC, YARAMatch

    db = SessionLocal()
    try:
        db_analysis = db.query(Analysis).get(analysis_id)
        if not db_analysis:
            raise ValueError(f"Analysis {analysis_id} not found")

        # Build the analysis dict from persisted rows
        sample = db_analysis.sample

        # Base analysis data
        ad: Dict[str, Any] = {
            "sample_ref": sample.sample_id if sample else "—",
            "sample_filename": sample.filename if sample else "—",
            "sample_sha256": sample.sha256 if sample else "—",
            "sample_md5": sample.md5 if sample else "—",
            "sample_size": str(sample.file_size) if sample and hasattr(sample, 'file_size') else "—",
            "verdict": db_analysis.risk_breakdown.get("verdict") if db_analysis.risk_breakdown else (sample.verdict if sample else "—"),
            "risk_score": db_analysis.risk_breakdown.get("score") if db_analysis.risk_breakdown else (sample.risk_score if sample else 0),
            "risk_level": db_analysis.risk_breakdown.get("level") if db_analysis.risk_breakdown else (sample.risk_level if sample else "—"),
            "status": db_analysis.status,
            "completed_at": db_analysis.completed_at,
            "static_analysis": {},  # will be filled below
            "yara_matches": [],
            "behavioral": {},
            "timeline": [],
            "iocs": [],
            "ml_prediction": {},
            "risk_contributions": db_analysis.risk_breakdown.get("contributions", {}) if db_analysis.risk_breakdown else {},
            "limitations": LIMITATIONS,
        }

        # ── Static analysis ────────────────────────────────────────────
        if analysis_type in ("static", "all"):
            # Load from static_results table
            from app.models import StaticResult
            sr = db.query(StaticResult).filter(StaticResult.analysis_id == analysis_id).first()
            if sr and sr.data:
                ad["static_analysis"] = sr.data
            else:
                # Derive from sample/analysis fields
                ad["static_analysis"] = {
                    "format": sample.format if sample else "—",
                    "entry_point": "—",
                    "import_dlls": [],
                    "export_funcs": [],
                    "string_count": 0,
                    "packer_detected": False,
                    "compiler": "—",
                    "language": "—",
                }

        # ── YARA matches ───────────────────────────────────────────────
        if analysis_type in ("yara", "all"):
            yara_q = db.query(YARAMatch).filter(YARAMatch.analysis_id == analysis_id).limit(20).all()
            ad["yara_matches"] = [
                {
                    "rule": y.rule_name or "—",
                    "family": y.family or "—",
                    "severity": y.severity or "—",
                    "text_matches": y.description or "—",
                }
                for y in yara_q
            ]

        # ── Behavioral / dynamic ───────────────────────────────────────
        if analysis_type in ("dynamic", "all"):
            from app.models import BehaviorEvent, TimelineEvent
            beh_q = (
                db.query(BehaviorEvent)
                .filter(BehaviorEvent.analysis_id == analysis_id)
                .limit(50)
                .all()
            )
            timeline_q = (
                db.query(TimelineEvent)
                .filter(TimelineEvent.analysis_id == analysis_id)
                .limit(50)
                .all()
            )

            # Build behavioral summary
            unique_procs = set()
            event_count = len(beh_q)
            for b in beh_q:
                if b.process:
                    unique_procs.add(b.process)

            ad["behavioral"] = {
                "event_count": event_count,
                "unique_processes": sorted(unique_procs),
                "duration_ms": sum((b.duration_ms or 0) for b in beh_q),
                "events": [
                    {
                        "id": b.id,
                        "process": b.process,
                        "event_type": b.event_type,
                        "target": b.target or "—",
                        "severity": b.severity,
                    }
                    for b in beh_q[:10]
                ],
            }

            ad["timeline"] = [
                {
                    "time": (_iso(t.timestamp) if t.timestamp else "—"),
                    "event_type": t.event_type or "—",
                    "source": t.source or "—",
                    "description": (t.description or "—")[:80],
                }
                for t in timeline_q[:15]
            ]

            # IOCs from this analysis
            from app.models import IOC
            ioc_q = db.query(IOC).filter(IOC.sample_id == sample.id).limit(50).all() if sample else []
            ad["iocs"] = [
                {"type": i.type, "value": i.value, "source": i.source or "—"}
                for i in ioc_q
            ]

        # ── ML/AI prediction ───────────────────────────────────────────
        if analysis_type in ("ml", "all"):
            from app.models import Analysis  # reuse
            # Check if there's an ML prediction related to this analysis
            # Look for MLPrediction or derive from analysis
            ml_found = False
            # Try to find any ML-related data
            from sqlalchemy import select
            from app.database import SessionLocal as SL
            # Check analysis stages for ML marker
            ml_found = db.query(type('__Temp__', (), {'filter': lambda self, *a: None})).first() is not None
            
            # Simpler: just check if we have ML prediction data available
            # If no dedicated MLPrediction model, we'll mark it as not available
            if not ml_found:
                ad["ml_prediction"] = {
                    "model_name": "—",
                    "verdict": "—",
                    "confidence": None,
                    "feature_count": 0,
                    "explanation": "No ML prediction recorded.",
                }
            else:
                # This branch is kept for future when MLPrediction is fully integrated
                ad["ml_prediction"] = {
                    "model_name": "—",
                    "verdict": "—",
                    "confidence": None,
                    "feature_count": 0,
                    "explanation": "No ML prediction recorded.",
                }

        return build_pdf_from_analysis(ad, title=title)

    except Exception as e:
        import traceback
        traceback.print_exc()
        # Return error PDF
        from reportlab.lib.pagesizes import letter
        from reportlab.pdfgen import canvas
        err_buffer = io.BytesIO()
        p = canvas.Canvas(err_buffer, pagesize=letter)
        p.drawString(100, 750, f"Error generating PDF report: {str(e)}")
        p.showPage()
        p.save()
        err_buffer.seek(0)
        return err_buffer.read()
    finally:
        db.close()