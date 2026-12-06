"""Detailed PDF rendering of the investigation report — no third-party library.

The HTML and Markdown renderers in :mod:`report` describe the same evidence, but
neither is an *artefact* an analyst can hand to a customer: HTML needs a browser
and Markdown needs a viewer, and both are trivially edited. This module turns the
same report model into a self-contained, page-laid-out PDF document.

Two properties are load-bearing:

* **The generator has no dependencies and never touches the network.** The
  platform advertises static analysis "with internet or without", and a report
  that cannot be produced on an air-gapped appliance would break exactly the
  deployment that most needs it. A pure-Python PDF writer — base-14 fonts only,
  no font embedding, no external binary — is guaranteed present wherever the
  backend runs. `reportlab`, `weasyprint` and a headless browser were all
  considered and rejected: each adds a native dependency or an external process
  that is not guaranteed to exist on the customer's host.
* **It is *derived*, like every other renderer.** It reads the model produced by
  `report.build()` and never re-runs a detector, so a re-derived analysis changes
  the PDF with it and the document cannot disagree with the findings it names.

The writer implements just enough of PDF 1.4 — catalog, page tree, base-14 fonts
with WinAnsi encoding, uncompressed content streams — to lay out text, rules and
tables across pages. It is deliberately small and readable rather than general.
"""

from __future__ import annotations

import json
from typing import Any

# --------------------------------------------------------------------------- #
# constants
# --------------------------------------------------------------------------- #
#: A4 in PostScript points.
PAGE_W = 595.28
PAGE_H = 841.89

MARGIN_X = 46.0
MARGIN_TOP = 52.0
MARGIN_BOTTOM = 48.0

CONTENT_W = PAGE_W - 2 * MARGIN_X

#: Font resource names -> base-14 PostScript names.
_FONTS = {
    "body": "Helvetica",
    "bold": "Helvetica-Bold",
    "mono": "Courier",
    "monobold": "Courier-Bold",
}

#: Approximate average glyph width as a fraction of the font size, used only to
#: wrap text. The base-14 fonts are not metric-compatible with one table and the
#: exact widths would need every glyph, so wrapping is deliberately conservative
#: (0.55 for Helvetica is wider than the true average, so lines break *earlier*
#: than necessary and never overflow the margin).
_WIDTH_FACTOR = {
    "body": 0.52,
    "bold": 0.55,
    "mono": 0.60,
    "monobold": 0.60,
}

#: Ink colours as (r, g, b) in 0..1.
_INK = (0.071, 0.094, 0.122)
_MUTED = (0.357, 0.400, 0.447)
_ACCENT = (0.122, 0.220, 0.392)
_LINE = (0.875, 0.894, 0.918)
_PANEL = (0.969, 0.976, 0.988)
_BADGE = {
    "CRITICAL": (0.631, 0.071, 0.106),
    "HIGH": (0.761, 0.255, 0.047),
    "MEDIUM": (0.631, 0.384, 0.027),
    "LOW": (0.082, 0.502, 0.239),
    "INFO": (0.278, 0.333, 0.408),
    "INFORMATIONAL": (0.278, 0.333, 0.408),
}


# --------------------------------------------------------------------------- #
# low-level writer
# --------------------------------------------------------------------------- #
def _to_latin1(value: Any) -> str:
    """Reduce arbitrary text to something WinAnsi can represent.

    Base-14 fonts with `/WinAnsiEncoding` cover Latin-1 plus a handful of
    punctuation code points. Anything outside that set (CJK, emoji; the ``\\xNN``
    escapes are fine — they are ASCII) is replaced with `?` rather than emitted
    as a byte WinAnsi has no glyph for, which some readers render as a blank or a
    notdef box and others reject outright.
    """
    text = "" if value is None else str(value)
    mapping = {
        "\u2014": "-", "\u2013": "-", "\u2018": "'", "\u2019": "'",
        "\u201c": '"', "\u201d": '"', "\u2022": "*", "\u00b7": "-",
        "\u2026": "...", "\u00d7": "x", "\u2192": "->", "\u00a0": " ",
        "\u2265": ">=", "\u2264": "<=", "\u2260": "!=",
    }
    out: list[str] = []
    for ch in text:
        if ch in mapping:
            out.append(mapping[ch])
            continue
        code = ord(ch)
        if ch in ("\n", "\r", "\t"):
            out.append(" ")
        elif code < 32 or code == 127:
            # Already escaped upstream by report._text where it matters; a raw
            # control byte here would corrupt the content stream.
            out.append(" ")
        elif code <= 0xFF:
            out.append(ch)
        else:
            out.append("?")
    return "".join(out)


def _pdf_string(value: Any) -> bytes:
    """Encode one PDF literal string, escaping the three special characters."""
    raw = _to_latin1(value).encode("cp1252", errors="replace")
    raw = raw.replace(b"\\", b"\\\\").replace(b"(", b"\\(").replace(b")", b"\\)")
    return raw


class _Canvas:
    """One document under construction, holding per-page content operators."""

    def __init__(self) -> None:
        self.pages: list[list[str]] = []
        self._ops: list[str] = []
        self.y = 0.0
        self.new_page()

    # -- page management ---------------------------------------------------- #
    def new_page(self) -> None:
        if self._ops:
            self.pages.append(self._ops)
        self._ops = []
        self.y = PAGE_H - MARGIN_TOP

    def ensure(self, height: float) -> None:
        """Start a new page when ``height`` more points will not fit."""
        if self.y - height < MARGIN_BOTTOM:
            self.new_page()

    @property
    def page_index(self) -> int:
        return len(self.pages) + 1

    # -- primitives --------------------------------------------------------- #
    def _color(self, rgb: tuple[float, float, float], *, fill: bool) -> str:
        op = "rg" if fill else "RG"
        return f"{rgb[0]:.3f} {rgb[1]:.3f} {rgb[2]:.3f} {op}"

    def text_op(
        self,
        x: float,
        y: float,
        value: Any,
        *,
        font: str = "body",
        size: float = 10.0,
        color: tuple[float, float, float] = _INK,
    ) -> str:
        """Build a text operator without emitting it (used for page footers)."""
        return (
            "BT "
            + self._color(color, fill=True)
            + f" /{_font_key(font)} {size:.2f} Tf "
            + f"1 0 0 1 {x:.2f} {y:.2f} Tm "
            + "(" + _pdf_string(value).decode("latin-1") + ") Tj ET"
        )

    def text(
        self,
        x: float,
        y: float,
        value: Any,
        *,
        font: str = "body",
        size: float = 10.0,
        color: tuple[float, float, float] = _INK,
    ) -> None:
        self._ops.append(self.text_op(x, y, value, font=font, size=size, color=color))

    def rect(
        self,
        x: float,
        y: float,
        w: float,
        h: float,
        *,
        fill: tuple[float, float, float] | None = None,
        stroke: tuple[float, float, float] | None = None,
        width: float = 0.6,
    ) -> None:
        if fill is not None:
            self._ops.append(self._color(fill, fill=True))
        if stroke is not None:
            self._ops.append(self._color(stroke, fill=False) + f" {width:.2f} w")
        op = "re"
        self._ops.append(f"{x:.2f} {y:.2f} {w:.2f} {h:.2f} {op}")
        if fill is not None and stroke is not None:
            self._ops.append("B")
        elif fill is not None:
            self._ops.append("f")
        else:
            self._ops.append("S")

    def line(
        self,
        x1: float,
        y1: float,
        x2: float,
        y2: float,
        *,
        color: tuple[float, float, float] = _LINE,
        width: float = 0.7,
    ) -> None:
        self._ops.append(
            self._color(color, fill=False)
            + f" {width:.2f} w "
            + f"{x1:.2f} {y1:.2f} m {x2:.2f} {y2:.2f} l S"
        )

    # -- serialisation ------------------------------------------------------ #
    def to_bytes(self) -> bytes:
        if self._ops:
            self.pages.append(self._ops)
        if not self.pages:
            self.pages = [[]]

        objects: list[bytes] = []
        n_pages = len(self.pages)
        # Object layout: 1 catalog, 2 pages, 3..(2+n) page objects,
        # 3+n..(2+2n) content streams, then four fonts.
        font_ids = {
            name: 3 + 2 * n_pages + i for i, name in enumerate(_FONTS)
        }
        kid_ids = [3 + i for i in range(n_pages)]

        objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")

        kids = " ".join(f"{kid} 0 R" for kid in kid_ids)
        objects.append(
            f"<< /Type /Pages /Kids [{kids}] /Count {n_pages} >>".encode("latin-1")
        )

        font_res = " ".join(
            f"/{_font_key(name)} {fid} 0 R" for name, fid in font_ids.items()
        )
        for i, ops in enumerate(self.pages):
            content_id = 3 + n_pages + i
            page = (
                "<< /Type /Page /Parent 2 0 R "
                f"/MediaBox [0 0 {PAGE_W:.2f} {PAGE_H:.2f}] "
                f"/Resources << /Font << {font_res} >> >> "
                f"/Contents {content_id} 0 R >>"
            )
            objects.append(page.encode("latin-1"))

        for ops in self.pages:
            stream = "\n".join(ops).encode("latin-1")
            objects.append(
                f"<< /Length {len(stream)} >>\nstream\n".encode("latin-1")
                + stream
                + b"\nendstream"
            )

        for postscript in _FONTS.values():
            objects.append(
                (
                    "<< /Type /Font /Subtype /Type1 "
                    f"/BaseFont /{postscript} /Encoding /WinAnsiEncoding >>"
                ).encode("latin-1")
            )

        # Assemble with an xref table.
        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets: list[int] = [0]
        for num, body in enumerate(objects, start=1):
            offsets.append(len(out))
            out += f"{num} 0 obj\n".encode("latin-1") + body + b"\nendobj\n"
        xref_at = len(out)
        count = len(objects) + 1
        out += f"xref\n0 {count}\n".encode("latin-1")
        out += b"0000000000 65535 f \n"
        for off in offsets[1:]:
            out += f"{off:010d} 00000 n \n".encode("latin-1")
        out += (
            f"trailer\n<< /Size {count} /Root 1 0 R >>\n"
            f"startxref\n{xref_at}\n%%EOF\n"
        ).encode("latin-1")
        return bytes(out)


# --------------------------------------------------------------------------- #
# layout helpers
# --------------------------------------------------------------------------- #
def _font_key(name: str) -> str:
    return {
        "body": "F1", "bold": "F2", "mono": "F3", "monobold": "F4",
    }.get(name, "F1")


def _text_width(value: str, font: str, size: float) -> float:
    return len(_to_latin1(value)) * _WIDTH_FACTOR.get(font, 0.52) * size


def _wrap(value: Any, font: str, size: float, max_width: float) -> list[str]:
    """Greedy word wrap; long tokens are hard-split so nothing overflows."""
    text = _to_latin1(value)
    if not text:
        return [""]
    words = text.split(" ")
    lines: list[str] = []
    current = ""
    for word in words:
        candidate = word if not current else current + " " + word
        if _text_width(candidate, font, size) <= max_width:
            current = candidate
            continue
        if current:
            lines.append(current)
        # Hard-split a single token that cannot fit on its own line.
        while _text_width(word, font, size) > max_width and len(word) > 1:
            cut = max(1, int(max_width / (_WIDTH_FACTOR.get(font, 0.52) * size)))
            lines.append(word[:cut])
            word = word[cut:]
        current = word
    if current:
        lines.append(current)
    return lines or [""]


def _iso_short(value: Any) -> str:
    text = "" if value is None else str(value)
    return text[:19].replace("T", " ")


def _as_dict(value: Any) -> dict:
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


# --------------------------------------------------------------------------- #
# block renderers
# --------------------------------------------------------------------------- #
def _draw_heading(c: _Canvas, text: str, level: int = 1) -> None:
    size = 15.0 if level == 1 else 11.5
    c.ensure(34.0)
    c.text(MARGIN_X, c.y - size, text, font="bold", size=size, color=_ACCENT)
    c.y -= size + 6
    if level == 1:
        c.line(MARGIN_X, c.y, PAGE_W - MARGIN_X, c.y, color=_LINE, width=1.2)
        c.y -= 12


def _draw_paragraph(c: _Canvas, text: str, *, muted: bool = False) -> None:
    size = 9.5
    leading = 13.0
    lines = _wrap(text, "body", size, CONTENT_W)
    for line in lines:
        c.ensure(leading)
        c.text(MARGIN_X, c.y - size, line, font="body", size=size,
               color=_MUTED if muted else _INK)
        c.y -= leading


def _draw_bullets(c: _Canvas, items: list[str]) -> None:
    size = 9.5
    leading = 13.0
    for item in items:
        lines = _wrap(item, "body", size, CONTENT_W - 14)
        for i, line in enumerate(lines):
            c.ensure(leading)
            if i == 0:
                c.text(MARGIN_X, c.y - size, "-", font="body", size=size, color=_MUTED)
            c.text(MARGIN_X + 14, c.y - size, line, font="body", size=size, color=_INK)
            c.y -= leading


def _draw_keyvals(c: _Canvas, pairs: list[tuple[str, Any]]) -> None:
    """Two-column field table with a light panel background on the key column."""
    size = 9.0
    leading = 12.4
    key_w = 150.0
    val_w = CONTENT_W - key_w
    for key, value in pairs:
        key_lines = _wrap(key, "bold", size, key_w - 12)
        val_lines = _wrap(value, "body", size, val_w - 12)
        height = max(len(key_lines), len(val_lines)) * leading + 6
        c.ensure(height)
        top = c.y
        c.rect(MARGIN_X, top - height, key_w, height, fill=_PANEL, stroke=_LINE)
        c.rect(MARGIN_X, top - height, CONTENT_W, height, stroke=_LINE)
        for i, line in enumerate(key_lines):
            c.text(MARGIN_X + 6, top - leading * (i + 1) + 1, line,
                   font="bold", size=size, color=_ACCENT)
        for i, line in enumerate(val_lines):
            c.text(MARGIN_X + key_w + 6, top - leading * (i + 1) + 1, line,
                   font="body", size=size, color=_INK)
        c.y = top - height


def _draw_table(c: _Canvas, headers: list[str], rows: list[list[Any]],
                *, weights: list[float] | None = None, max_rows: int | None = None) -> None:
    size = 8.3
    leading = 10.8
    pad = 4.0
    if not rows:
        _draw_paragraph(c, "None.", muted=True)
        return
    weights = weights or [1.0] * len(headers)
    total_w = sum(weights)
    widths = [CONTENT_W * w / total_w for w in weights]

    def row_height(cells: list[list[str]]) -> float:
        return max(len(cell) for cell in cells) * leading + 2 * pad

    def draw_row(cells: list[list[str]], *, header: bool = False) -> None:
        height = row_height(cells)
        c.ensure(height)
        top = c.y
        if header:
            c.rect(MARGIN_X, top - height, CONTENT_W, height, fill=_PANEL, stroke=_LINE)
        else:
            c.rect(MARGIN_X, top - height, CONTENT_W, height, stroke=_LINE)
        x = MARGIN_X
        for i, cell in enumerate(cells):
            for j, line in enumerate(cell):
                c.text(x + pad, top - leading * (j + 1) + 1, line,
                       font="bold" if header else "body", size=size,
                       color=_ACCENT if header else _INK)
            x += widths[i]
        c.y = top - height

    header_cells = [_wrap(h, "bold", size, widths[i] - 2 * pad) for i, h in enumerate(headers)]
    draw_row(header_cells, header=True)
    shown = rows[:max_rows] if max_rows else rows
    for row in shown:
        cells = [
            _wrap(row[i] if i < len(row) else "", "body", size, widths[i] - 2 * pad)
            for i in range(len(headers))
        ]
        draw_row(cells)
    if max_rows and len(rows) > max_rows:
        _draw_paragraph(c, f"... {len(rows) - max_rows} more row(s) omitted from this page.", muted=True)


# --------------------------------------------------------------------------- #
# document
# --------------------------------------------------------------------------- #
def render_pdf(report: dict) -> bytes:
    """Render the report model into a detailed, multi-page PDF document.

    Reads exactly what `report.render_html` reads. Never raises on missing
    values: every field is read with a default so a partial analysis still
    produces a document (one that says what is missing, rather than one that
    fails to render).
    """
    c = _Canvas()
    r = report.get("report") or {}
    s = report.get("sample") or {}
    v = report.get("verdict") or {}
    risk = report.get("risk") or {}
    static = _as_dict(report.get("static"))
    beh = report.get("behaviour") or {}

    # -- title ---------------------------------------------------------------#
    c.text(MARGIN_X, c.y - 20, "Investigation Report", font="bold", size=21, color=_ACCENT)
    c.y -= 26
    c.text(MARGIN_X, c.y - 10, _to_latin1(s.get("filename") or "sample"),
           font="bold", size=12, color=_INK)
    c.y -= 20
    c.line(MARGIN_X, c.y, PAGE_W - MARGIN_X, c.y, color=_ACCENT, width=1.4)
    c.y -= 12
    _draw_keyvals(c, [
        ("Report ID", r.get("id", "")),
        ("Analysis", f"{r.get('analysis_id', '')} ({r.get('analysis_status', '')})"),
        ("Generated (UTC)", _iso_short(r.get("generated_at"))),
        ("Started (UTC)", _iso_short(r.get("started_at"))),
        ("Completed (UTC)", _iso_short(r.get("completed_at"))),
        ("Verdict", v.get("verdict", "UNKNOWN")),
        ("Risk score", f"{v.get('risk_score')}/100 ({v.get('risk_level')})"),
    ])
    c.y -= 8

    # -- executive summary ---------------------------------------------------#
    _draw_heading(c, "Executive summary")
    findings = _as_list(v.get("findings"))
    if findings:
        _draw_bullets(c, [str(f) for f in findings])
    else:
        _draw_paragraph(c, "No findings were recorded for this analysis.", muted=True)
    families = _as_list(v.get("families"))
    if families:
        _draw_paragraph(
            c,
            "Candidate family: " + ", ".join(str(x) for x in families)
            + " - reported as a candidate (similarity to a known family), not an "
              "asserted attribution.",
        )
    c.y -= 6

    # -- 1 sample ------------------------------------------------------------#
    _draw_heading(c, "1. Sample identification")
    _draw_keyvals(c, [
        ("Filename", s.get("filename", "")),
        ("Sample ID", s.get("sample_id", "")),
        ("Size", f"{s.get('size', 0)} bytes"),
        ("MIME type", s.get("mime_type") or "-"),
        ("Architecture", s.get("architecture") or "-"),
        ("MD5", s.get("md5") or "-"),
        ("SHA1", s.get("sha1") or "-"),
        ("SHA256", s.get("sha256") or "-"),
        ("Submitted by", s.get("submitted_by") or "-"),
        ("Submitted at", _iso_short(s.get("created_at"))),
    ])
    c.y -= 6

    # -- 2 risk --------------------------------------------------------------#
    _draw_heading(c, "2. Risk assessment")
    _draw_paragraph(
        c,
        f"{risk.get('score')}/100 - {risk.get('level')}. Raw {risk.get('raw_total')} "
        f"of {risk.get('max_total')} available points, normalised against an "
        f"attainable maximum of {risk.get('attainable_max')} for this sample.",
    )
    contributions = _as_dict(risk.get("contributions"))
    component_labels = [
        ("static_indicators", "Static indicators"),
        ("yara_matches", "Signature (YARA) matches"),
        ("external_intelligence", "External intelligence"),
        ("behavior", "Behavioural telemetry"),
        ("extracted_artifacts", "Extracted artifacts"),
        ("persistence", "Persistence"),
        ("c2", "Command and control"),
        ("credential_access", "Credential access"),
    ]
    rows = []
    for key, label in component_labels:
        comp = contributions.get(key)
        if comp is None:
            rows.append([label, "not evaluated", "-", ""])
            continue
        rows.append([
            label,
            str(comp.get("points", 0)),
            str(comp.get("max", 0)),
            "; ".join(str(x) for x in _as_list(comp.get("reasons"))),
        ])
    _draw_table(c, ["Component", "Points", "Max", "Reasons"], rows,
                weights=[2.2, 0.8, 0.8, 4.2])
    c.y -= 6

    # -- 3 static ------------------------------------------------------------#
    _draw_heading(c, "3. Static analysis")
    if not static:
        _draw_paragraph(c, "No static result was stored for this analysis.", muted=True)
    else:
        pe = _as_dict(static.get("pe_header"))
        packer = _as_dict(static.get("packer"))
        sec = _as_dict(static.get("security"))
        ov = _as_dict(static.get("overlay"))
        _draw_keyvals(c, [
            ("Format", static.get("format", "-")),
            ("Entropy (whole file)", static.get("entropy", "-")),
            ("Machine", pe.get("machine_name") or pe.get("machine") or "-"),
            ("Subsystem", pe.get("subsystem_name") or pe.get("subsystem") or "-"),
            ("Compile time", pe.get("compile_time") or "-"),
            ("Entry point", pe.get("entry_point") or "-"),
            ("Image base", pe.get("image_base") or "-"),
            ("Sections", pe.get("number_of_sections", "-")),
            ("Imphash", static.get("imphash") or "-"),
            ("Digital signature", "present" if sec.get("certificates_present") else "absent"),
            ("Overlay",
             f"{ov.get('size', 0)} bytes at offset {ov.get('offset', 0)}"
             if ov.get("present") else "none"),
            ("Packer indicators",
             ", ".join(str(x) for x in _as_list(packer.get("reasons")))
             or ("possible" if packer.get("possible") else "none")),
        ])
        sections = _as_list(static.get("sections"))
        if sections:
            _draw_heading(c, "Sections", level=2)
            _draw_table(
                c, ["Name", "Virtual size", "Raw size", "Entropy", "Flags"],
                [[x.get("name"), x.get("virtual_size"), x.get("raw_size"), x.get("entropy"),
                  ", ".join(str(f) for f in _as_list(x.get("flags")))] for x in sections],
                weights=[1.4, 1.0, 1.0, 0.8, 2.4],
            )
        imports = _as_list(static.get("imports"))
        if imports:
            _draw_heading(c, "Imports", level=2)
            _draw_table(
                c, ["DLL", "Functions"],
                [[x.get("dll"),
                  ", ".join(str(f) for f in _as_list(x.get("functions"))[:20])]
                 for x in imports],
                weights=[1.4, 4.0],
            )
        suspicious = _as_list(static.get("suspicious_imports"))
        if suspicious:
            _draw_paragraph(c, "Suspicious imports: " + ", ".join(str(x) for x in suspicious))
        # CAPA / FLOSS depth blocks.
        capa = _as_dict(static.get("capa"))
        if capa:
            _draw_heading(c, "CAPA capabilities", level=2)
            if not capa.get("available"):
                _draw_paragraph(c, f"CAPA not available - {capa.get('reason')}", muted=True)
            else:
                caps = _as_list(capa.get("capabilities"))
                _draw_table(
                    c, ["Capability", "Namespace", "ATT&CK", "MBC"],
                    [[cap.get("name", ""), cap.get("namespace", ""),
                      ", ".join(str(t) for t in _as_list(cap.get("attack"))[:4]),
                      ", ".join(str(t) for t in _as_list(cap.get("mbc"))[:4])]
                     for cap in caps[:120]],
                    weights=[3.2, 2.0, 1.6, 1.6], max_rows=120,
                )
        floss = _as_dict(static.get("floss"))
        if floss:
            _draw_heading(c, "FLOSS recovered strings", level=2)
            if not floss.get("available"):
                _draw_paragraph(c, f"FLOSS not available - {floss.get('reason')}", muted=True)
            else:
                counts = _as_dict(floss.get("counts"))
                _draw_paragraph(
                    c,
                    "Decoded: {d} · stack: {s} · static: {t} · total: {n}".format(
                        d=counts.get("decoded", 0), s=counts.get("stack", 0),
                        t=counts.get("static", 0), n=floss.get("total", 0),
                    ),
                )
                items = _as_list(floss.get("strings"))
                _draw_table(
                    c, ["String", "Type"],
                    [[x, ""] if not isinstance(x, dict) else
                     [x.get("string", x.get("value", "")), x.get("type", "")]
                     for x in items[:150]],
                    weights=[5.0, 1.2], max_rows=150,
                )
    c.y -= 6

    # -- 4 YARA --------------------------------------------------------------#
    _draw_heading(c, "4. Signature detection (YARA)")
    yara = _as_list(report.get("yara"))
    if yara:
        _draw_table(
            c, ["Rule", "Family", "Severity", "Description"],
            [[m.get("rule_name"), m.get("family") or "-", m.get("severity"),
              m.get("description") or "-"] for m in yara],
            weights=[2.6, 1.4, 1.0, 4.0],
        )
    else:
        _draw_paragraph(c, "No YARA rule matched this sample.", muted=True)
    c.y -= 6

    # -- 4b Sentinel ML -------------------------------------------------------#
    _draw_heading(c, "4b. Machine-learning assessment (Sentinel)")
    ml = _as_dict(report.get("ml"))
    if not ml or not ml.get("available", True) or not ml.get("verdict"):
        _draw_paragraph(c, "No machine-learning assessment was produced for this sample.", muted=True)
        if ml.get("reason"):
            _draw_paragraph(c, f"Status: {ml.get('status', 'SKIPPED')} - {ml.get('reason')}", muted=True)
        _draw_paragraph(
            c,
            "The deterministic evidence stands on its own; a missing model is not a "
            "negative result.",
            muted=True,
        )
    else:
        mv = _as_dict(ml.get("verdict"))
        mm = _as_dict(ml.get("model"))
        envelope = _as_dict(_as_dict(ml.get("attestation")).get("envelope"))
        attestation_block = _as_dict(ml.get("attestation"))
        cal = float(mv.get("calibrated_probability") or 0.0)
        prob = float(mv.get("probability") or 0.0)
        _draw_paragraph(
            c,
            f"Verdict: {mv.get('label')} - {cal * 100:.1f}% calibrated probability "
            f"(raw {prob:.4f}, decision threshold {mv.get('threshold')}).",
        )
        _draw_keyvals(c, [
            ("Model", f"{mm.get('name')} {mm.get('version')}"),
            ("Features", f"v{mm.get('feature_version')} - {mm.get('feature_count', 2381)} dimensions"),
            ("Model SHA256", mm.get("sha256", "")),
            ("Confidence", f"{float(mv.get('confidence') or 0.0):.3f}"),
            ("Prediction ID", ml.get("prediction_id", "")),
        ])
        coverage = _as_dict(ml.get("coverage"))
        if coverage:
            ratio = float(coverage.get("mapped_ratio") or 0.0) * 100
            overlay = int(coverage.get("overlay_bytes") or 0)
            _draw_paragraph(
                c,
                f"Feature coverage: {ratio:.1f}% of the file is described by its PE "
                "structures"
                + (
                    f"; {overlay:,} bytes of overlay (entropy "
                    f"{coverage.get('overlay_entropy')}) were never scored by the model"
                    if overlay else ""
                )
                + ".",
                muted=True,
            )
        if mv.get("coverage_withheld"):
            _draw_paragraph(
                c,
                "Verdict withheld: "
                + str(mv.get("coverage_reason") or "the model saw too little of the file")
                + ". A negative model result on a file whose payload was not visible is "
                "reported as unknown rather than benign.",
            )
        conformal = _as_dict(ml.get("conformal"))
        triage = _as_dict(conformal.get("triage"))
        if conformal.get("available"):
            members = _as_list(conformal.get("prediction_set"))
            shown = "{ " + ", ".join(str(m) for m in members) + " }" if members else "{ } (no label survives)"
            _draw_paragraph(
                c,
                f"Conformal decision (alpha={conformal.get('alpha')}): prediction set "
                f"{shown} - the true label is in this set with at least "
                f"{float(conformal.get('guarantee') or 0) * 100:.0f}% marginal coverage "
                f"(q={conformal.get('q')}).",
            )
            if triage:
                _draw_paragraph(
                    c,
                    f"Triage: {triage.get('decision')} - {triage.get('action')}. "
                    f"{triage.get('reason')}",
                )
        elif conformal:
            _draw_paragraph(
                c, f"Conformal decision: unavailable - {conformal.get('reason')}", muted=True
            )
        fusion = _as_dict(ml.get("fusion"))
        _draw_paragraph(
            c,
            f"Fusion: {fusion.get('agreement', 'not fused')} - {fusion.get('summary', '')}",
        )
        signals = _as_list(fusion.get("signals"))
        if signals:
            _draw_table(
                c, ["Signal", "Positive", "Detail"],
                [[x.get("name"), "yes" if x.get("positive") else "no", x.get("detail")]
                 for x in signals],
                weights=[1.4, 0.8, 5.0],
            )
        groups = _as_list(ml.get("feature_groups"))
        if groups:
            _draw_paragraph(c, "Feature groups driving the score (log-odds contribution):")
            _draw_table(
                c, ["Group", "Direction", "Contribution"],
                [[g.get("label") or g.get("name"), g.get("direction"), g.get("contribution")]
                 for g in groups],
                weights=[3.4, 1.4, 1.4],
            )
        features = _as_list(ml.get("top_features"))
        if features:
            _draw_paragraph(c, "Top contributing features:")
            _draw_table(
                c, ["Group", "Feature", "Value", "Contribution"],
                [[f.get("group"), f.get("description"), f.get("value"), f.get("contribution")]
                 for f in features[:8]],
                weights=[1.4, 4.2, 1.1, 1.3],
            )
        _draw_paragraph(
            c,
            "Signed attestation: {pid} - payload digest {digest} - key {key}. The "
            "Ed25519 signature binds the sample digest, model digest, feature digest "
            "and verdict to this installation's key. It proves provenance and "
            "integrity; it does not assert that the model is correct.".format(
                pid=ml.get("prediction_id", ""),
                digest=attestation_block.get("payload_sha256", ""),
                key=envelope.get("key_id", "unknown"),
            ),
            muted=True,
        )
        _draw_paragraph(
            c,
            "A model probability is a statistical signal, not a malware-family "
            "attribution or ground truth. The deterministic evidence above is "
            "authoritative where the two disagree.",
            muted=True,
        )
    c.y -= 6

    # -- 5 intel -------------------------------------------------------------#
    _draw_heading(c, "5. External intelligence")
    intel = _as_list(report.get("intelligence"))
    if intel:
        _draw_table(
            c, ["Provider", "Verdict", "Signature"],
            [[i.get("provider"), i.get("verdict"), i.get("signature") or "-"] for i in intel],
            weights=[1.6, 1.4, 4.0],
        )
    else:
        _draw_paragraph(c, "No external intelligence was recorded.", muted=True)
    c.y -= 6

    # -- 6 dynamic -----------------------------------------------------------#
    _draw_heading(c, "6. Dynamic analysis (detonation)")
    if not beh.get("observed"):
        _draw_paragraph(
            c,
            "No detonation was performed. " + str(beh.get("skipped_reason") or "")
            + " There is therefore no behavioural telemetry for this sample; the "
              "behavioural component of the risk score is not evidence of benign "
              "behaviour.",
        )
    else:
        run = beh.get("run") or {}
        _draw_keyvals(c, [
            ("Run ID", run.get("run_id", "")),
            ("Backend", run.get("backend", "")),
            ("Guest VM", run.get("vm_name") or "-"),
            ("Status", run.get("status", "")),
            ("Started", _iso_short(run.get("started_at"))),
            ("Finished", _iso_short(run.get("finished_at"))),
            ("Duration", f"{run.get('duration_ms')} ms" if run.get("duration_ms") else "-"),
            ("Execution timeout", f"{run.get('timeout_seconds')} s"),
            ("Exit code", run.get("exit_code") if run.get("exit_code") is not None else "-"),
            ("Processes observed", run.get("process_count", 0)),
            ("File events", run.get("file_event_count", 0)),
            ("Network events", run.get("network_event_count", 0)),
        ])
        if run.get("error"):
            _draw_paragraph(c, "Run error: " + str(run["error"]))
        baseline = _as_dict(run.get("baseline"))
        if baseline:
            _draw_paragraph(
                c,
                "Baseline subtraction: {src} profile, {n} signature(s), scope {scope} "
                "- operating-system noise is removed so the events below are "
                "attributable to the sample.".format(
                    src=baseline.get("source", "none"),
                    n=baseline.get("signatures", 0),
                    scope=baseline.get("scope", "") or "unscoped",
                ),
            )
        events = beh.get("events") or {}
        for key, title in (("process", "Processes"), ("network", "Network activity"),
                           ("file", "File activity"), ("registry", "Registry activity"),
                           ("persistence", "Persistence activity"), ("other", "Other events")):
            items = events.get(key) or []
            if not items:
                continue
            _draw_heading(c, f"{title} ({len(items)})", level=2)
            _draw_table(
                c, ["Time", "Process", "Target", "Command line"],
                [[_iso_short(i.get("timestamp")), i.get("process") or "",
                  i.get("target") or "", (i.get("command_line") or "")[:160]]
                 for i in items[:120]],
                weights=[1.3, 1.5, 2.2, 3.4], max_rows=120,
            )
    c.y -= 6

    # -- 7 detections --------------------------------------------------------#
    _draw_heading(c, "7. Behavioural detections")
    detections = _as_list(report.get("detections"))
    if detections:
        _draw_table(
            c, ["ID", "Name", "Severity", "Technique", "Count", "Evidence"],
            [[d.get("detection_id"), d.get("name"), d.get("severity"),
              f"{d.get('technique_id', '')} {d.get('technique_name', '')}".strip(),
              d.get("count"),
              "; ".join(str(x) for x in _as_list(d.get("evidence"))[:4])]
             for d in detections],
            # The detection id (`NETWORK_BEACONING`) is a single token and must not
            # be soft-wrapped mid-word — an id split across two lines cannot be
            # copied out of the report, which is the one thing it is for.
            weights=[1.9, 2.1, 0.9, 2.0, 0.7, 3.4],
        )
    elif not beh.get("observed"):
        _draw_paragraph(
            c,
            "No behavioural detection fired, and no run produced telemetry - so "
            "this is not a negative finding. The rules had nothing to evaluate.",
        )
    else:
        _draw_paragraph(
            c,
            "No behavioural detection fired. The run produced telemetry, so this "
            "is a genuine negative against the current rule set.",
        )
    c.y -= 6

    # -- 8 ATT&CK ------------------------------------------------------------#
    _draw_heading(c, "8. MITRE ATT&CK mapping")
    attack = _as_list(report.get("attack"))
    if attack:
        _draw_table(
            c, ["Technique", "Name", "Tactic", "Source", "Confidence", "Evidence"],
            [[a.get("technique_id"), a.get("technique_name"), a.get("tactic"),
              a.get("source"), a.get("confidence"),
              "; ".join(str(x) for x in _as_list(a.get("evidence"))[:3])]
             for a in attack],
            weights=[1.2, 2.6, 1.6, 1.4, 0.9, 3.6],
        )
    else:
        _draw_paragraph(c, "No ATT&CK technique was mapped.", muted=True)
    c.y -= 6

    # -- 9 IOCs --------------------------------------------------------------#
    _draw_heading(c, "9. Indicators of compromise")
    iocs = report.get("iocs") or {}
    items = _as_list(iocs.get("items"))
    if items:
        by_type = _as_dict(iocs.get("by_type"))
        _draw_paragraph(
            c,
            f"{iocs.get('total', len(items))} indicator(s) - "
            + ", ".join(f"{k}: {n}" for k, n in sorted(by_type.items())),
        )
        _draw_table(
            c, ["Type", "Value", "Source", "Score", "Confidence", "Filtered"],
            [[i.get("type"), i.get("value"), i.get("source"), i.get("score"),
              i.get("confidence"), "yes" if i.get("filtered") else "no"]
             for i in items[:300]],
            weights=[1.2, 4.2, 1.6, 0.9, 1.1, 0.9], max_rows=300,
        )
    else:
        _draw_paragraph(c, "No indicators were extracted.", muted=True)
    c.y -= 6

    # -- 10 timeline ---------------------------------------------------------#
    _draw_heading(c, "10. Case timeline")
    timeline = _as_list(report.get("timeline"))
    if timeline:
        _draw_table(
            c, ["Time", "Type", "Source", "Severity", "Description"],
            [[_iso_short(t.get("timestamp")), t.get("event_type"), t.get("source"),
              t.get("severity"), t.get("description")] for t in timeline],
            weights=[1.4, 1.8, 1.2, 1.0, 5.0],
        )
    else:
        _draw_paragraph(c, "No timeline events were recorded.", muted=True)
    c.y -= 6

    # -- 11 provenance -------------------------------------------------------#
    _draw_heading(c, "11. Analysis provenance")
    _draw_paragraph(
        c,
        f"{r.get('stages_completed', 0)} completed · {r.get('stages_skipped', 0)} "
        f"skipped · {r.get('stages_failed', 0)} failed - of "
        f"{r.get('stages_total', 0)} stages.",
    )
    _draw_table(
        c, ["Stage", "Status", "Started", "Finished", "Detail / error"],
        [[st.get("name"), st.get("status"), _iso_short(st.get("started_at")),
          _iso_short(st.get("finished_at")),
          st.get("error") or json.dumps(_as_dict(st.get("detail")), default=str)[:180]]
         for st in _as_list(report.get("stages"))],
        weights=[2.2, 1.0, 1.6, 1.6, 4.0],
    )
    if r.get("analysis_error"):
        _draw_paragraph(c, "Analysis error: " + str(r["analysis_error"]))
    c.y -= 6

    # -- 12 integrity --------------------------------------------------------#
    _draw_heading(c, "12. Integrity")
    integrity = _as_dict(report.get("integrity"))
    _draw_keyvals(c, [
        ("MD5", integrity.get("md5", "")),
        ("SHA1", integrity.get("sha1", "")),
        ("SHA256", integrity.get("sha256", "")),
    ])
    _draw_paragraph(c, integrity.get("statement", ""), muted=True)
    c.y -= 6

    # -- 13 methodology ------------------------------------------------------#
    _draw_heading(c, "13. Methodology and limitations")
    _draw_heading(c, "Methodology", level=2)
    _draw_bullets(c, [str(x) for x in _as_list(report.get("methodology"))])
    _draw_heading(c, "Limitations", level=2)
    _draw_bullets(c, [str(x) for x in _as_list(report.get("limitations"))])

    # -- page footers --------------------------------------------------------#
    # Flush the in-progress page first so the footer loop can address every
    # page's operator list directly. Appending through `text()` here would add
    # all footers to whichever page happened to be current.
    if c._ops:
        c.pages.append(c._ops)
        c._ops = []
    total = len(c.pages)
    for idx, ops in enumerate(c.pages, start=1):
        ops.append(c.text_op(
            MARGIN_X, 30, "SMAHG XDR-DFIR - Investigation Report",
            size=7.5, color=_MUTED,
        ))
        ops.append(c.text_op(
            PAGE_W - MARGIN_X - 60, 30, f"Page {idx} of {total}",
            size=7.5, color=_MUTED,
        ))
    return c.to_bytes()
