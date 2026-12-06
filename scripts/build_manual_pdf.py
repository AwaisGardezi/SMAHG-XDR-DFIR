"""Render docs/PROJECT_MANUAL.md to a print-quality, illustrated PDF.

The manual is written once in Markdown and rendered twice: to HTML for the
repository/GitHub view and to PDF for submission. The PDF is produced by
headless Chrome so the typography matches a browser, then post-processed:

* a cover page and a table of contents are generated from the document itself;
* `![caption](screenshots/x.png)` becomes a numbered figure;
* every page gets a running header and a footer with "Page x of y";
* the contents carry the real page number of each section, resolved by
  rendering once, reading the heading positions with pypdf, and re-rendering.

Usage:
    python scripts/build_manual_pdf.py
"""
from __future__ import annotations

import html
import io
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MANUAL_MD = ROOT / "docs" / "PROJECT_MANUAL.md"
MANUAL_HTML = ROOT / "docs" / "PROJECT_MANUAL.html"
MANUAL_PDF = ROOT / "docs" / "PROJECT_MANUAL.pdf"

CHROME_CANDIDATES = [
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
]


def find_chrome() -> str | None:
    for path in CHROME_CANDIDATES:
        if Path(path).exists():
            return path
    for name in ("google-chrome", "chromium", "chrome", "msedge"):
        found = shutil.which(name)
        if found:
            return found
    return None


def slugify(text: str) -> str:
    # Prefix so an identifier never starts with a digit: `#9-aegis` is a valid
    # fragment but an invalid CSS selector, which breaks :target and tooling.
    slug = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return f"h-{slug or 'section'}"


def inline(text: str) -> str:
    """Inline Markdown → HTML (code, bold, links, escapes)."""
    stash: list[str] = []

    def keep(fragment: str) -> str:
        stash.append(fragment)
        return f"\x00{len(stash) - 1}\x00"

    text = re.sub(r"`([^`]+)`", lambda m: keep(f"<code>{html.escape(m.group(1))}</code>"), text)
    text = re.sub(
        r"\[([^\]]+)\]\(([^)]+)\)",
        lambda m: keep(f'<a href="{html.escape(m.group(2))}">{inline(m.group(1))}</a>'),
        text,
    )
    text = re.sub(r"\*\*([^*]+)\*\*", lambda m: keep(f"<strong>{html.escape(m.group(1))}</strong>"), text)
    text = re.sub(r"(?<!\*)\*([^*]+)\*(?!\*)", lambda m: keep(f"<em>{html.escape(m.group(1))}</em>"), text)
    text = html.escape(text)
    for i, fragment in enumerate(stash):
        text = text.replace(f"\x00{i}\x00", fragment)
    return text


def figure(caption: str, target: str, number: int) -> str:
    path = (ROOT / "docs" / target).resolve()
    if not path.exists():
        return f"<p class='missing'>[missing figure: {html.escape(target)}]</p>"
    # Relative to docs/PROJECT_MANUAL.html: Chrome resolves it for the PDF,
    # GitHub resolves it for the repository view, and the site mirror rewrites
    # it to a local copy. Absolute file:// URIs would work for none but Chrome.
    return (
        "<figure>"
        f"<img src='{html.escape(target)}' alt='{html.escape(caption)}'>"
        f"<figcaption>Figure {number}. {inline(caption)}</figcaption>"
        "</figure>"
    )


def parse_meta(lines: list[str]) -> dict[str, str]:
    meta: dict[str, str] = {}
    for line in lines:
        if ":" in line:
            key, value = line.split(":", 1)
            meta[key.strip().lower()] = value.strip()
    return meta


def cover_html(meta: dict[str, str]) -> str:
    rows = [
        ("Document", meta.get("document", "Project Manual")),
        ("Version", meta.get("version", "0.1")),
        ("Author", meta.get("author", "")),
        ("Repository", meta.get("repository", "")),
        ("Website", meta.get("website", "")),
        ("Date", meta.get("date", "")),
        ("Classification", meta.get("classification", "Public")),
    ]
    table = "".join(
        f"<tr><th>{html.escape(k)}</th><td>{inline(v)}</td></tr>" for k, v in rows if v
    )
    return f"""
<section class="cover">
  <div class="cover-brand">SMAHG <span>XDR · DFIR</span></div>
  <div class="cover-kicker">{html.escape(meta.get("context", "Competition submission"))}</div>
  <h1 class="cover-title">{html.escape(meta.get("title", "SMAHG XDR-DFIR"))}</h1>
  <p class="cover-sub">{html.escape(meta.get("subtitle", ""))}</p>
  <div class="cover-rule"></div>
  <table class="cover-meta">{table}</table>
  <p class="cover-note">{html.escape(meta.get("note", ""))}</p>
</section>
<div class="pagebreak"></div>
"""


def convert(markdown: str) -> tuple[str, list[dict], int]:
    """Markdown → (html, headings, figure_count)."""
    lines = markdown.splitlines()
    out: list[str] = []
    headings: list[dict] = []
    figures = 0
    i = 0
    in_code = False
    in_cover = False
    code: list[str] = []
    list_open: str | None = None

    def close_list() -> None:
        nonlocal list_open
        if list_open:
            out.append(f"</{list_open}>")
            list_open = None

    while i < len(lines):
        line = lines[i]

        if line.strip() == ":::meta":
            in_cover = True
            i += 1
            continue
        if in_cover:
            if line.strip() == ":::":
                in_cover = False
            i += 1
            continue

        if line.strip().startswith("```"):
            if not in_code:
                close_list()
                in_code = True
                code = []
            else:
                out.append(f"<pre><code>{html.escape(chr(10).join(code))}</code></pre>")
                in_code = False
            i += 1
            continue
        if in_code:
            code.append(line)
            i += 1
            continue

        if line.strip() in {":pagebreak", ":::pagebreak"}:
            close_list()
            out.append('<div class="pagebreak"></div>')
            i += 1
            continue

        if line.strip() == "{{TOC}}":
            close_list()
            out.append("{{TOC}}")
            i += 1
            continue

        image = re.match(r"^!\[(.*)\]\(([^)]+)\)\s*$", line)
        if image:
            close_list()
            figures += 1
            out.append(figure(image.group(1), image.group(2), figures))
            i += 1
            continue

        # tables: a header row followed by a delimiter row
        if line.strip().startswith("|") and i + 1 < len(lines) and re.match(r"^\s*\|[\s:\-|]+\|\s*$", lines[i + 1]):
            close_list()
            header = [c.strip() for c in line.strip().strip("|").split("|")]
            out.append("<table><thead><tr>" + "".join(f"<th>{inline(c)}</th>" for c in header) + "</tr></thead><tbody>")
            i += 2
            while i < len(lines) and lines[i].strip().startswith("|"):
                cells = [c.strip() for c in lines[i].strip().strip("|").split("|")]
                out.append("<tr>" + "".join(f"<td>{inline(c)}</td>" for c in cells) + "</tr>")
                i += 1
            out.append("</tbody></table>")
            continue

        heading = re.match(r"^(#{1,4})\s+(.*)$", line)
        if heading:
            close_list()
            level = len(heading.group(1))
            text = heading.group(2).strip()
            slug = slugify(text)
            if level in (2, 3):
                headings.append({"level": level, "text": text, "id": slug, "page": None})
            out.append(f'<h{level} id="{slug}">{inline(text)}</h{level}>')
            i += 1
            continue

        if re.match(r"^\s*---+$", line):
            close_list()
            out.append("<hr/>")
            i += 1
            continue

        bullet = re.match(r"^(\s*)[-*]\s+(.*)$", line)
        ordered = re.match(r"^(\s*)\d+\.\s+(.*)$", line)
        if bullet or ordered:
            tag = "ul" if bullet else "ol"
            if list_open != tag:
                close_list()
                out.append(f"<{tag}>")
                list_open = tag
            out.append(f"<li>{inline((bullet or ordered).group(2))}</li>")  # type: ignore[union-attr]
            i += 1
            continue

        if not line.strip():
            close_list()
            i += 1
            continue

        close_list()
        out.append(f"<p>{inline(line)}</p>")
        i += 1

    close_list()
    if in_code:
        out.append(f"<pre><code>{html.escape(chr(10).join(code))}</code></pre>")
    return "\n".join(out), headings, figures


def toc_html(headings: list[dict]) -> str:
    rows = ['<h2 class="toc-title">Contents</h2><nav class="toc">']
    for h in headings:
        page = h["page"] if h["page"] else ""
        rows.append(
            f'<div class="toc-row lvl{h["level"]}">'
            f'<a href="#{h["id"]}">{inline(h["text"])}</a>'
            f'<span class="dots"></span>'
            f'<span class="tocpage">{page}</span></div>'
        )
    rows.append("</nav>")
    return "".join(rows)


CSS = """
@page { size: A4; margin: 18mm 16mm 20mm 16mm; }
* { box-sizing: border-box; }
body {
  font-family: 'Segoe UI', -apple-system, 'Helvetica Neue', Arial, sans-serif;
  color: #1a2130; font-size: 10.2pt; line-height: 1.58; margin: 0;
  -webkit-print-color-adjust: exact; print-color-adjust: exact;
}
h1 { font-size: 20pt; line-height: 1.16; letter-spacing: -0.02em; color: #0b1220;
     margin: 0 0 10pt; padding-bottom: 10pt; border-bottom: 3px solid #0891b2; page-break-after: avoid; }
h2 { font-size: 15pt; color: #0b1220; margin: 22pt 0 8pt; padding-top: 8pt;
     border-top: 1px solid #dde3ec; page-break-after: avoid; }
h3 { font-size: 11.8pt; color: #0e7490; margin: 15pt 0 5pt; page-break-after: avoid; }
h4 { font-size: 10.5pt; margin: 12pt 0 4pt; page-break-after: avoid; }
p { margin: 0 0 7pt; orphans: 2; widows: 2; }
a { color: #0e7490; text-decoration: none; }
ul, ol { margin: 0 0 8pt; padding-left: 18pt; }
li { margin-bottom: 1pt; }
li > p { margin: 0; }
code { font-family: 'Cascadia Mono', Consolas, 'Courier New', monospace; font-size: 8.7pt;
       background: #f1f5f9; border: 1px solid #e2e8f0; border-radius: 3px; padding: 0.5pt 3pt; color: #0f4f5e; }
pre { background: #0b1220; color: #d7e3f2; padding: 10pt 12pt; border-radius: 6px; font-size: 8pt;
      line-height: 1.45; overflow: hidden; page-break-inside: avoid; margin: 0 0 10pt; }
pre code { background: none; border: 0; color: inherit; padding: 0; font-size: inherit; }
table { width: 100%; border-collapse: collapse; margin: 6pt 0 12pt; font-size: 9pt; page-break-inside: avoid; }
th { background: #0e7490; color: #fff; text-align: left; padding: 5pt 7pt; font-size: 8.6pt; letter-spacing: 0.03em; }
td { border-bottom: 1px solid #e5eaf2; padding: 5pt 7pt; vertical-align: top; }
tr:nth-child(even) td { background: #f8fafc; }
hr { border: 0; border-top: 1px solid #dde3ec; margin: 16pt 0; }
strong { color: #0b1220; }
blockquote { border-left: 3px solid #0891b2; margin: 8pt 0; padding: 4pt 0 4pt 12pt; color: #334155; }
h2 + p, h3 + p { margin-top: 2pt; }
figure { margin: 10pt 0 14pt; page-break-inside: avoid; text-align: center; }
figure img { max-width: 100%; max-height: 108mm; border: 1px solid #d8e0ea; border-radius: 5px; }
figcaption { font-size: 8.6pt; color: #56708a; margin-top: 5pt; text-align: left; }
.pagebreak { page-break-after: always; height: 0; }
.missing { color: #b91c1c; font-size: 9pt; }
.cover { height: 245mm; display: flex; flex-direction: column; justify-content: center; }
.cover-brand { font-size: 13pt; letter-spacing: 0.3em; font-weight: 800; color: #0e7490; }
.cover-brand span { display: block; font-size: 8pt; letter-spacing: 0.34em; color: #64748b; margin-top: 2pt; }
.cover-kicker { margin-top: 26mm; font-size: 9pt; letter-spacing: 0.28em; text-transform: uppercase; color: #64748b; }
.cover-title { font-size: 34pt; line-height: 1.05; border: 0; margin: 6mm 0 0; padding: 0; letter-spacing: -0.03em; }
.cover-sub { font-size: 13pt; color: #334155; margin: 5mm 0 0; max-width: 150mm; }
.cover-rule { height: 3pt; width: 42mm; background: #0891b2; margin: 10mm 0 8mm; }
.cover-meta { width: 100%; font-size: 9.4pt; margin: 0; table-layout: fixed; }
.cover-meta th { background: none; color: #64748b; font-weight: 600; width: 32mm; border: 0; padding: 3pt 0; letter-spacing: 0.06em; text-transform: uppercase; font-size: 7.6pt; }
.cover-meta td { border: 0; padding: 3pt 0; color: #1a2130; overflow-wrap: anywhere; word-break: break-word; }
.cover-note { position: absolute; bottom: 22mm; left: 16mm; right: 16mm; font-size: 8.4pt; color: #64748b; }
.toc-title { border: 0; margin: 0 0 12pt; padding: 0; font-size: 20pt; }
.toc { font-size: 10pt; }
.toc-row { display: flex; align-items: baseline; gap: 4pt; padding: 2.2pt 0; border-bottom: 1px dotted #dfe6ef; }
.toc-row a { color: #1a2130; }
.toc-row.lvl2 { font-weight: 600; margin-top: 4pt; }
.toc-row.lvl3 { padding-left: 12pt; font-size: 9.2pt; color: #475569; }
.toc-row.lvl3 a { color: #475569; }
.toc-row .dots { flex: 1; }
.tocpage { font-variant-numeric: tabular-nums; color: #0e7490; font-weight: 600; }

/* Screen (GitHub view and site/manual.html). The print rules above assume the
   @page box: full-bleed cover, absolute footer note, no margins. On screen that
   clipped the left edge and dropped the cover note on top of the contents. */
@media screen {
  body { max-width: 940px; margin: 0 auto; padding: 26px 40px 60px; font-size: 11pt; }
  .cover { height: auto; display: block; padding: 30px 0 10px; border-bottom: 1px solid #dde3ec; }
  .cover-kicker { margin-top: 40px; }
  .cover-title { font-size: 30pt; }
  .cover-note { position: static; margin: 34px 0 0; }
  .pagebreak { height: 30px; }
  .toc-page { margin-top: 34px; }
  .toc-row { padding: 4pt 0; }
  pre { white-space: pre-wrap; }
  figure img { max-height: none; }
}
"""


def assemble(body: str, headings: list[dict], meta: dict[str, str], with_pages: bool) -> str:
    toc = toc_html(headings) if with_pages else toc_html([{**h, "page": ""} for h in headings])
    toc_block = f'<section class="toc-page">{toc}</section><div class="pagebreak"></div>'
    # The anchor marks where the body starts. It must come *after* the contents,
    # otherwise heading lookups find their entry in the TOC and every page
    # number is off by the TOC length.
    anchor = '<span style="color:#ffffff;font-size:2pt">SMANCHOR</span>'
    if "{{TOC}}" in body:
        body = body.replace("{{TOC}}", toc_block + anchor)
    else:
        body = toc_block + anchor + body
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>{html.escape(meta.get('title', 'Project Manual'))} — Project Manual</title>
<style>{CSS}</style></head>
<body>
{cover_html(meta)}
{body}
<hr/>
<p style="color:#64748b;font-size:8.5pt">
{html.escape(meta.get('title', 'SMAHG XDR-DFIR'))} · Project Manual · {html.escape(meta.get('author', ''))} ·
{html.escape(meta.get('repository', ''))}
</p>
</body></html>"""


def chrome_pdf(chrome: str, html_path: Path, pdf_path: Path) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        profile = Path(tmp) / "profile"
        cmd = [
            chrome, "--headless=new", "--disable-gpu", f"--user-data-dir={profile}",
            "--no-pdf-header-footer", "--print-to-pdf-no-header",
            f"--print-to-pdf={pdf_path}", html_path.as_uri(),
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=240)
    if proc.returncode != 0 or not pdf_path.exists():
        raise RuntimeError(proc.stderr[-800:])


def read_headings(pdf_path: Path, headings: list[dict]) -> tuple[list[int], int]:
    from pypdf import PdfReader

    reader = PdfReader(str(pdf_path))
    texts = [re.sub(r"\s+", " ", (p.extract_text() or "")) for p in reader.pages]

    start = 0
    for index, text in enumerate(texts):
        if "SMANCHOR" in text:
            start = index
            break

    pages: list[int] = []
    cursor = start
    for h in headings:
        needle = re.sub(r"\s+", " ", h["text"])[:70]
        found = None
        for index in range(cursor, len(texts)):
            if needle and needle in texts[index]:
                found = index
                break
        if found is None:
            pages.append(pages[-1] if pages else start + 1)
        else:
            cursor = found
            pages.append(found + 1)
    return pages, len(texts)


def stamp(pdf_path: Path, total: int, meta: dict[str, str]) -> None:
    from pypdf import PdfReader, PdfWriter
    from reportlab.lib.colors import HexColor
    from reportlab.pdfgen import canvas

    reader = PdfReader(str(pdf_path))
    writer = PdfWriter()
    left = f"{meta.get('title', 'SMAHG XDR-DFIR')} · Project Manual"
    right_meta = f"v{meta.get('version', '0.1')} · {meta.get('date', '')}"
    for index, page in enumerate(reader.pages):
        if index == 0:
            writer.add_page(page)
            continue
        box = page.mediabox
        width, height = float(box.width), float(box.height)
        buffer = io.BytesIO()
        c = canvas.Canvas(buffer, pagesize=(width, height))
        c.setStrokeColor(HexColor("#d8e0ea"))
        c.setLineWidth(0.5)
        c.line(45, height - 34, width - 45, height - 34)
        c.setFont("Helvetica", 7.2)
        c.setFillColor(HexColor("#8aa0b4"))
        c.drawString(45, height - 28, left)
        c.drawRightString(width - 45, height - 28, right_meta)
        c.line(45, 34, width - 45, 34)
        c.drawString(45, 24, meta.get("author", ""))
        c.drawRightString(width - 45, 24, f"Page {index + 1} of {total}")
        c.save()
        buffer.seek(0)
        writer.add_page(page)
        # pypdf 7 only merges pages that belong to a writer, so attach first.
        writer.pages[-1].merge_page(PdfReader(buffer).pages[0])
    with open(pdf_path, "wb") as handle:
        writer.write(handle)


def main() -> int:
    if not MANUAL_MD.exists():
        print(f"missing {MANUAL_MD}", file=sys.stderr)
        return 1

    markdown = MANUAL_MD.read_text(encoding="utf-8")
    meta_match = re.search(r":::meta\n(.*?)\n:::", markdown, re.S)
    meta = parse_meta(meta_match.group(1).splitlines()) if meta_match else {}
    body, headings, figures = convert(markdown)

    chrome = find_chrome()
    if not chrome:
        MANUAL_HTML.write_text(assemble(body, headings, meta, False), encoding="utf-8")
        print("Chrome not found — HTML written, PDF skipped", file=sys.stderr)
        return 0

    pages: list[int] = [0] * len(headings)
    for attempt in range(3):
        for h, page in zip(headings, pages):
            h["page"] = page
        MANUAL_HTML.write_text(assemble(body, headings, meta, True), encoding="utf-8")
        chrome_pdf(chrome, MANUAL_HTML, MANUAL_PDF)
        found, total = read_headings(MANUAL_PDF, headings)
        if found == pages:
            break
        pages = found

    stamp(MANUAL_PDF, total, meta)
    size_kb = MANUAL_PDF.stat().st_size / 1024
    print(f"wrote {MANUAL_HTML.relative_to(ROOT)}")
    print(f"wrote {MANUAL_PDF.relative_to(ROOT)} ({size_kb:.0f} KB, {total} pages, {figures} figures)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
