"""Build a submission-ready .docx from docs/PROPOSAL.md.

Deterministic Markdown -> Word conversion, tailored to the constructs used in the
proposal: metadata block, ATX headings, GitHub tables, bullet and numbered lists,
block quotes, horizontal rules, and inline **bold** / *italic* / `code`.

Usage:
    <venv>/Scripts/python.exe tools/build_proposal_docx.py [src.md] [out.docx]

Defaults: docs/PROPOSAL.md -> docs/PROPOSAL.docx (paths relative to the repo root).
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

REPO = Path(__file__).resolve().parent.parent

ACCENT = RGBColor(0x1F, 0x38, 0x64)      # navy
ACCENT_HEX = "1F3864"
SUBTLE_HEX = "EDF0F7"
RULE_HEX = "B4C0D8"
BODY_FONT = "Calibri"
MONO_FONT = "Consolas"

# Column widths (cm) per table, matched by column count.
COL_WIDTHS = {
    2: [4.2, 12.8],
    4: [4.4, 3.4, 6.8, 2.4],
}

INLINE = re.compile(r"(\*\*.+?\*\*|`[^`]+?`|\*[^*]+?\*)")


# --------------------------------------------------------------------------- #
# low-level helpers
# --------------------------------------------------------------------------- #
def set_run_font(run, name: str, size: float | None = None) -> None:
    run.font.name = name
    rpr = run._element.get_or_add_rPr()
    rfonts = rpr.find(qn("w:rFonts"))
    if rfonts is None:
        rfonts = OxmlElement("w:rFonts")
        rpr.append(rfonts)
    for attr in ("w:ascii", "w:hAnsi", "w:cs", "w:eastAsia"):
        rfonts.set(qn(attr), name)
    if size is not None:
        run.font.size = Pt(size)


def add_inline(paragraph, text: str, size: float | None = None) -> None:
    """Render inline markdown into runs of an existing paragraph."""
    for part in INLINE.split(text):
        if not part:
            continue
        if part.startswith("**") and part.endswith("**") and len(part) > 4:
            run = paragraph.add_run(part[2:-2])
            run.bold = True
            set_run_font(run, BODY_FONT, size)
        elif part.startswith("`") and part.endswith("`") and len(part) > 2:
            run = paragraph.add_run(part[1:-1])
            set_run_font(run, MONO_FONT, (size or 11) - 1.5)
            run.font.color.rgb = RGBColor(0x1F, 0x38, 0x64)
        elif part.startswith("*") and part.endswith("*") and len(part) > 2:
            run = paragraph.add_run(part[1:-1])
            run.italic = True
            set_run_font(run, BODY_FONT, size)
        else:
            run = paragraph.add_run(part)
            set_run_font(run, BODY_FONT, size)


def shade_cell(cell, fill_hex: str) -> None:
    tc_pr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), fill_hex)
    tc_pr.append(shd)


def set_table_borders(table, colour: str = RULE_HEX, size: int = 6) -> None:
    tbl_pr = table._tbl.tblPr
    borders = OxmlElement("w:tblBorders")
    for edge in ("top", "left", "bottom", "right", "insideH", "insideV"):
        el = OxmlElement(f"w:{edge}")
        el.set(qn("w:val"), "single")
        el.set(qn("w:sz"), str(size))
        el.set(qn("w:space"), "0")
        el.set(qn("w:color"), colour)
        borders.append(el)
    tbl_pr.append(borders)


def clear_table_borders(table) -> None:
    tbl_pr = table._tbl.tblPr
    borders = OxmlElement("w:tblBorders")
    for edge in ("top", "left", "bottom", "right", "insideH", "insideV"):
        el = OxmlElement(f"w:{edge}")
        el.set(qn("w:val"), "none")
        el.set(qn("w:sz"), "0")
        borders.append(el)
    tbl_pr.append(borders)


def repeat_header(row) -> None:
    tr_pr = row._tr.get_or_add_trPr()
    el = OxmlElement("w:tblHeader")
    el.set(qn("w:val"), "true")
    tr_pr.append(el)


def cell_margins(table, top=60, bottom=60, left=100, right=100) -> None:
    tbl_pr = table._tbl.tblPr
    mar = OxmlElement("w:tblCellMar")
    for name, val in (("top", top), ("left", left), ("bottom", bottom), ("right", right)):
        el = OxmlElement(f"w:{name}")
        el.set(qn("w:w"), str(val))
        el.set(qn("w:type"), "dxa")
        mar.append(el)
    tbl_pr.append(mar)


def add_page_field(paragraph) -> None:
    run = paragraph.add_run()
    begin = OxmlElement("w:fldChar")
    begin.set(qn("w:fldCharType"), "begin")
    instr = OxmlElement("w:instrText")
    instr.set(qn("xml:space"), "preserve")
    instr.text = "PAGE"
    end = OxmlElement("w:fldChar")
    end.set(qn("w:fldCharType"), "end")
    run._r.append(begin)
    run._r.append(instr)
    run._r.append(end)


def horizontal_rule(doc) -> None:
    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(6)
    p.paragraph_format.space_after = Pt(6)
    p_pr = p._p.get_or_add_pPr()
    borders = OxmlElement("w:pBdr")
    bottom = OxmlElement("w:bottom")
    bottom.set(qn("w:val"), "single")
    bottom.set(qn("w:sz"), "6")
    bottom.set(qn("w:space"), "1")
    bottom.set(qn("w:color"), RULE_HEX)
    borders.append(bottom)
    p_pr.append(borders)


# --------------------------------------------------------------------------- #
# markdown parsing
# --------------------------------------------------------------------------- #
def split_row(line: str) -> list[str]:
    cells = line.strip().strip("|").split("|")
    return [c.strip() for c in cells]


def is_separator(line: str) -> bool:
    return bool(re.fullmatch(r"\|[\s:|-]+\|", line.strip()))


def is_table_row(line: str) -> bool:
    return line.strip().startswith("|") and line.strip().endswith("|")


def parse_blocks(lines: list[str]) -> list[dict]:
    blocks: list[dict] = []
    i = 0
    while i < len(lines):
        raw = lines[i]
        line = raw.rstrip()
        stripped = line.strip()

        if not stripped:
            i += 1
            continue

        if stripped == "---":
            blocks.append({"kind": "hr"})
            i += 1
            continue

        m = re.match(r"^(#{1,4})\s+(.*)$", stripped)
        if m:
            blocks.append({"kind": "heading", "level": len(m.group(1)), "text": m.group(2).strip()})
            i += 1
            continue

        if is_table_row(line):
            rows: list[list[str]] = []
            while i < len(lines) and is_table_row(lines[i]):
                if not is_separator(lines[i]):
                    rows.append(split_row(lines[i]))
                i += 1
            blocks.append({"kind": "table", "rows": rows})
            continue

        if stripped.startswith("> "):
            quote: list[str] = []
            while i < len(lines) and lines[i].strip().startswith("> "):
                quote.append(lines[i].strip()[2:].strip())
                i += 1
            blocks.append({"kind": "quote", "text": " ".join(quote)})
            continue

        m = re.match(r"^[-*]\s+(.*)$", stripped)
        if m:
            items: list[str] = []
            while i < len(lines):
                mm = re.match(r"^[-*]\s+(.*)$", lines[i].strip())
                if not mm:
                    break
                items.append(mm.group(1).strip())
                i += 1
            blocks.append({"kind": "bullets", "items": items})
            continue

        m = re.match(r"^\d+[.)]\s+(.*)$", stripped)
        if m:
            items = []
            while i < len(lines):
                mm = re.match(r"^\d+[.)]\s+(.*)$", lines[i].strip())
                if not mm:
                    break
                items.append(mm.group(1).strip())
                i += 1
            blocks.append({"kind": "numbers", "items": items})
            continue

        # paragraph: consume until a blank line or a structural line
        para: list[str] = []
        while i < len(lines):
            cur = lines[i].strip()
            if (
                not cur
                or cur == "---"
                or cur.startswith("#")
                or cur.startswith("> ")
                or is_table_row(lines[i])
                or re.match(r"^[-*]\s+", cur)
                or re.match(r"^\d+[.)]\s+", cur)
            ):
                break
            para.append(cur)
            i += 1
        if para:
            blocks.append({"kind": "para", "text": " ".join(para)})
    return blocks


# --------------------------------------------------------------------------- #
# rendering
# --------------------------------------------------------------------------- #
def build_cover(doc, meta: dict) -> None:
    for _ in range(3):
        doc.add_paragraph()

    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = p.add_run("PROJECT PROPOSAL")
    set_run_font(run, BODY_FONT, 13)
    run.bold = True
    run.font.color.rgb = ACCENT
    run.font.all_caps = True

    horizontal_rule(doc)

    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(18)
    p.paragraph_format.space_after = Pt(6)
    run = p.add_run(meta.get("Project Title", ""))
    set_run_font(run, BODY_FONT, 22)
    run.bold = True
    run.font.color.rgb = ACCENT

    subtitle = (
        "A self-hosted, end-to-end malware investigation platform: static analysis, "
        "isolated dynamic detonation, threat-intelligence correlation, MITRE ATT&CK mapping, "
        "explainable risk scoring and forensic reconstruction \u2014 in one auditable case."
    )
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.left_indent = Cm(2.0)
    p.paragraph_format.right_indent = Cm(2.0)
    run = p.add_run(subtitle)
    set_run_font(run, BODY_FONT, 11.5)
    run.italic = True
    run.font.color.rgb = RGBColor(0x44, 0x4A, 0x55)

    horizontal_rule(doc)

    for _ in range(2):
        doc.add_paragraph()

    fields = [
        ("Submitted by", meta.get("Submitted by", "")),
        ("Program", meta.get("Program", "")),
        ("Internship", meta.get("Internship", "")),
        ("Supervisor", meta.get("Supervisor", "")),
        ("Date", meta.get("Date", "")),
    ]
    table = doc.add_table(rows=len(fields), cols=2)
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    clear_table_borders(table)
    cell_margins(table, top=40, bottom=40)
    table.autofit = False
    for r, (label, value) in enumerate(fields):
        row = table.rows[r]
        row.cells[0].width = Cm(4.0)
        row.cells[1].width = Cm(8.0)
        pl = row.cells[0].paragraphs[0]
        rl = pl.add_run(label)
        set_run_font(rl, BODY_FONT, 11)
        rl.bold = True
        rl.font.color.rgb = ACCENT
        add_inline(row.cells[1].paragraphs[0], value, size=11)


def build_contents(doc, headings: list[str]) -> None:
    p = doc.add_paragraph()
    run = p.add_run("Contents")
    set_run_font(run, BODY_FONT, 16)
    run.bold = True
    run.font.color.rgb = ACCENT
    horizontal_rule(doc)
    for h in headings:
        para = doc.add_paragraph()
        para.paragraph_format.space_after = Pt(4)
        add_inline(para, h, size=11)


def render_table(doc, rows: list[list[str]]) -> None:
    if not rows:
        return

    metadata_block = all(not c.strip() for c in rows[0])
    if metadata_block:
        rows = rows[1:]

    if not rows:
        return

    ncols = max(len(r) for r in rows)
    rows = [r + [""] * (ncols - len(r)) for r in rows]

    table = doc.add_table(rows=len(rows), cols=ncols)
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.autofit = False
    cell_margins(table)

    if metadata_block:
        clear_table_borders(table)
    else:
        set_table_borders(table)

    widths = COL_WIDTHS.get(ncols)
    for r, row in enumerate(rows):
        is_header = (r == 0 and not metadata_block)
        for c, text in enumerate(row):
            cell = table.cell(r, c)
            if widths:
                cell.width = Cm(widths[c])
            para = cell.paragraphs[0]
            para.paragraph_format.space_before = Pt(2)
            para.paragraph_format.space_after = Pt(2)
            add_inline(para, text, size=9.5)
            if is_header:
                for run in para.runs:
                    run.bold = True
                    run.font.color.rgb = ACCENT
                shade_cell(cell, SUBTLE_HEX)
            elif metadata_block and c == 0:
                for run in para.runs:
                    run.bold = True
        if is_header:
            repeat_header(table.rows[r])
    doc.add_paragraph().paragraph_format.space_after = Pt(2)


def render_body(doc, blocks: list[dict]) -> None:
    for block in blocks:
        kind = block["kind"]

        if kind == "hr":
            continue

        if kind == "heading":
            level = block["level"]
            if level <= 2:
                p = doc.add_paragraph()
                p.paragraph_format.space_before = Pt(18)
                p.paragraph_format.space_after = Pt(6)
                p.paragraph_format.keep_with_next = True
                run = p.add_run(block["text"])
                set_run_font(run, BODY_FONT, 15)
                run.bold = True
                run.font.color.rgb = ACCENT
                horizontal_rule(doc)
            else:
                p = doc.add_paragraph()
                p.paragraph_format.space_before = Pt(12)
                p.paragraph_format.space_after = Pt(4)
                p.paragraph_format.keep_with_next = True
                run = p.add_run(block["text"])
                set_run_font(run, BODY_FONT, 12)
                run.bold = True
                run.font.color.rgb = RGBColor(0x2E, 0x4A, 0x7A)
            continue

        if kind == "para":
            p = doc.add_paragraph()
            p.paragraph_format.space_after = Pt(7)
            p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
            add_inline(p, block["text"])
            continue

        if kind == "bullets":
            for item in block["items"]:
                p = doc.add_paragraph(style="List Bullet")
                p.paragraph_format.space_after = Pt(3)
                add_inline(p, item)
            continue

        if kind == "numbers":
            for item in block["items"]:
                p = doc.add_paragraph(style="List Number")
                p.paragraph_format.space_after = Pt(3)
                add_inline(p, item)
            continue

        if kind == "quote":
            table = doc.add_table(rows=1, cols=1)
            table.autofit = False
            clear_table_borders(table)
            cell = table.cell(0, 0)
            cell.width = Cm(17.0)
            shade_cell(cell, SUBTLE_HEX)
            cell_margins(table, top=120, bottom=120, left=180, right=180)
            para = cell.paragraphs[0]
            # A fully back-ticked quote is a code-style callout: the delimiters are
            # markdown, not content, and must not reach the rendered document.
            quote_text = block["text"].strip()
            if quote_text.startswith("`") and quote_text.endswith("`") and len(quote_text) > 2:
                quote_text = quote_text[1:-1]
            run = para.add_run(quote_text)
            set_run_font(run, MONO_FONT, 9.5)
            doc.add_paragraph().paragraph_format.space_after = Pt(2)
            continue

        if kind == "table":
            render_table(doc, block["rows"])
            continue


# --------------------------------------------------------------------------- #
# main
# --------------------------------------------------------------------------- #
def main() -> int:
    src = Path(sys.argv[1]) if len(sys.argv) > 1 else REPO / "docs" / "PROPOSAL.md"
    out = Path(sys.argv[2]) if len(sys.argv) > 2 else REPO / "docs" / "PROPOSAL.docx"
    if not src.is_absolute():
        src = REPO / src
    if not out.is_absolute():
        out = REPO / out

    text = src.read_text(encoding="utf-8")
    lines = text.splitlines()

    # Cover metadata: everything before the first horizontal rule.
    split_at = next((n for n, ln in enumerate(lines) if ln.strip() == "---"), len(lines))
    head_lines, body_lines = lines[:split_at], lines[split_at + 1:]

    meta: dict[str, str] = {}
    for ln in head_lines:
        if is_table_row(ln) and not is_separator(ln):
            cells = split_row(ln)
            if len(cells) >= 2 and cells[0]:
                meta[cells[0].replace("**", "").strip()] = cells[1].strip()

    body_blocks = parse_blocks(body_lines)
    headings = [
        b["text"].replace("**", "")
        for b in body_blocks
        if b["kind"] == "heading" and b["level"] == 2
    ]

    doc = Document()

    section = doc.sections[0]
    section.top_margin = Cm(2.2)
    section.bottom_margin = Cm(2.2)
    section.left_margin = Cm(2.0)
    section.right_margin = Cm(2.0)

    normal = doc.styles["Normal"]
    normal.font.name = BODY_FONT
    normal.font.size = Pt(11)
    normal.paragraph_format.space_after = Pt(7)
    normal.paragraph_format.line_spacing = 1.15

    build_cover(doc, meta)

    doc.add_paragraph().add_run().add_break(WD_BREAK.PAGE)
    build_contents(doc, headings)

    doc.add_paragraph().add_run().add_break(WD_BREAK.PAGE)
    render_body(doc, body_blocks)

    footer = section.footer
    fp = footer.paragraphs[0]
    fp.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = fp.add_run("SM AHG XDR-DFIR \u2014 Project Proposal    |    Page ")
    set_run_font(run, BODY_FONT, 8.5)
    run.font.color.rgb = RGBColor(0x77, 0x7F, 0x8C)
    add_page_field(fp)

    out.parent.mkdir(parents=True, exist_ok=True)
    doc.save(str(out))
    print(f"wrote {out}  ({out.stat().st_size / 1024:.1f} KB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
