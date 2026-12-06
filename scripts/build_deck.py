"""Build the 14-slide exhibition deck (.pptx) from the project manual.

Every number on a slide is copied from docs/PROJECT_MANUAL.md, which in turn
records a measurement produced by the platform or a test — nothing here is an
invented marketing figure. Speaker notes on each slide carry the stage line.

Usage:
    python scripts/build_deck.py
"""
from __future__ import annotations

from pathlib import Path

from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.util import Inches, Pt

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs" / "SMAHG_Exhibition_Deck.pptx"
SHOT = ROOT / "docs" / "screenshots" / "31-arena-report.png"

BG = RGBColor(0x08, 0x09, 0x0C)
S1 = RGBColor(0x0C, 0x0F, 0x14)
S2 = RGBColor(0x11, 0x15, 0x1C)
S3 = RGBColor(0x17, 0x1C, 0x25)
EDGE = RGBColor(0x23, 0x2A, 0x3A)
INK0 = RGBColor(0xEE, 0xF0, 0xF4)
INK1 = RGBColor(0xBC, 0xC3, 0xCF)
INK2 = RGBColor(0x86, 0x90, 0xA4)
INK3 = RGBColor(0x5A, 0x64, 0x78)
CYAN = RGBColor(0x22, 0xD3, 0xEE)
CYAN_DIM = RGBColor(0x0E, 0x74, 0x90)
VIOLET = RGBColor(0xA7, 0x8B, 0xFA)
AMBER = RGBColor(0xFB, 0xBF, 0x24)
GREEN = RGBColor(0x34, 0xD3, 0x99)
RED = RGBColor(0xF8, 0x71, 0x71)

SANS = "Segoe UI"
MONO = "Consolas"

W, H = Inches(13.333), Inches(7.5)


def new_deck() -> Presentation:
    prs = Presentation()
    prs.slide_width, prs.slide_height = W, H
    return prs


def slide(prs: Presentation, fill: RGBColor = BG):
    s = prs.slides.add_slide(prs.slide_layouts[6])
    s.background.fill.solid()
    s.background.fill.fore_color.rgb = fill
    return s


def text(
    s,
    x,
    y,
    w,
    h,
    content,
    size=18,
    color=INK1,
    bold=False,
    font=SANS,
    align=PP_ALIGN.LEFT,
    spacing=1.15,
    italic=False,
    anchor=MSO_ANCHOR.TOP,
):
    box = s.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = box.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = anchor
    tf.margin_left = tf.margin_right = 0
    tf.margin_top = tf.margin_bottom = 0
    lines = content.split("\n") if isinstance(content, str) else content
    for i, line in enumerate(lines):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.alignment = align
        p.line_spacing = spacing
        run = p.add_run()
        run.text = line
        f = run.font
        f.size = Pt(size)
        f.bold = bold
        f.italic = italic
        f.name = font
        f.color.rgb = color
    return box


def rect(s, x, y, w, h, color, line=None, shape=MSO_SHAPE.RECTANGLE, radius=None):
    shp = s.shapes.add_shape(shape, Inches(x), Inches(y), Inches(w), Inches(h))
    shp.fill.solid()
    shp.fill.fore_color.rgb = color
    if line is None:
        shp.line.fill.background()
    else:
        shp.line.color.rgb = line
        shp.line.width = Pt(1)
    shp.shadow.inherit = False
    if radius is not None and shape == MSO_SHAPE.ROUNDED_RECTANGLE:
        shp.adjustments[0] = radius
    return shp


def header(s, kicker, title, accent=CYAN):
    rect(s, 0, 0, 0.09, 7.5, accent)
    text(s, 0.72, 0.55, 9.5, 0.3, kicker.upper(), 10.5, accent, bold=True, font=MONO, spacing=1.0)
    text(s, 0.72, 0.92, 11.9, 1.15, title, 31, INK0, bold=True, spacing=1.06)


def footer(s, n: int, label="SMAHG XDR-DFIR · Exhibition"):
    rect(s, 0.72, 6.93, 11.9, 0.012, EDGE)
    text(s, 0.72, 7.02, 8.0, 0.25, label, 9, INK3, font=MONO, spacing=1.0)
    text(s, 11.4, 7.02, 1.2, 0.25, f"{n:02d} / 14", 9, INK3, font=MONO, align=PP_ALIGN.RIGHT, spacing=1.0)


def bullets(s, x, y, w, items, size=16, gap=0.86, color=INK1):
    for i, item in enumerate(items):
        rect(s, x, y + i * gap + 0.11, 0.055, 0.2, CYAN)
        text(s, x + 0.22, y + i * gap, w - 0.22, 0.8, item, size, color, spacing=1.25)


def stat(s, x, y, w, value, label, tone=CYAN, value_size=30):
    rect(s, x, y, w, 1.18, S2, EDGE, MSO_SHAPE.ROUNDED_RECTANGLE, 0.08)
    text(s, x + 0.22, y + 0.2, w - 0.4, 0.5, value, value_size, tone, bold=True, spacing=1.0)
    text(s, x + 0.22, y + 0.74, w - 0.4, 0.35, label.upper(), 8.5, INK3, bold=True, spacing=1.0)


def notes(s, body: str):
    s.notes_slide.notes_text_frame.text = body


def build() -> Presentation:
    prs = new_deck()

    # ── 01 · title ────────────────────────────────────────────────────────
    s = slide(prs)
    rect(s, 0, 0, 0.14, 7.5, CYAN)
    rect(s, 0, 0, 13.333, 0.06, CYAN)
    text(s, 0.9, 0.85, 6.0, 0.3, "ENTERPRISE XDR · MALWARE INTEL · DFIR", 10.5, CYAN, bold=True, font=MONO)
    text(s, 0.9, 1.45, 11.6, 1.0, "SMAHG XDR-DFIR", 20, INK2, bold=True, spacing=1.0)
    text(s, 0.9, 2.05, 11.2, 2.2, "We do not ask you\nto trust a verdict.", 52, INK0, bold=True, spacing=0.98)
    rect(s, 0.92, 4.42, 2.2, 0.05, CYAN)
    text(
        s, 0.9, 4.72, 10.8, 1.1,
        "Five capabilities that turn a malware verdict into evidence a reviewer can check —\nand a sixth that makes them credible: the platform publishes what it cannot do.",
        16.5, INK1, spacing=1.35,
    )
    text(s, 0.9, 6.35, 8.0, 0.3, "Syed Muhammad Awais Haider Gardezi · 2026", 11, INK3, font=MONO)
    text(s, 9.4, 6.35, 3.1, 0.3, "SMAHG · XDR · DFIR", 11, INK3, font=MONO, align=PP_ALIGN.RIGHT)
    notes(
        s,
        "Say it once, slowly, before touching the keyboard. The deck is not a product tour; "
        "it is one argument in fourteen beats: a verdict is only worth what it can prove.",
    )

    # ── 02 · the gap ──────────────────────────────────────────────────────
    s = slide(prs)
    header(s, "01 · The gap", "One verdict, one file, one uncheckable number.")
    bullets(
        s, 0.72, 2.35, 6.4,
        [
            "A scanner scores a sample the adversary will rebuild within hours. Nothing says whether the detection survives that rebuild.",
            "“97% accurate” is a claim about a dataset the customer cannot inspect — calibration and error correlation unknown.",
            "A fluent report inherits credibility for every sentence, including the invented one.",
            "Sandboxes cannot run air-gapped, regulated, or without nested virtualisation.",
        ],
        15,
    )
    rect(s, 7.55, 2.15, 5.05, 4.05, S1, EDGE, MSO_SHAPE.ROUNDED_RECTANGLE, 0.04)
    text(s, 7.9, 2.5, 4.4, 0.3, "THE QUESTION", 10, AMBER, bold=True, font=MONO)
    text(s, 7.9, 2.95, 4.35, 2.9, "Can the platform\nprove the verdict —\nnot just print it?", 28, INK0, bold=True, spacing=1.1)
    text(s, 7.9, 5.55, 4.35, 0.5, "Every feature in this deck answers one clause of that question.", 11.5, INK2)
    footer(s, 2)
    notes(s, "Hold on this slide. Do not demo yet. The audience must feel the gap before they see the answer.")

    # ── 03 · STRATA ───────────────────────────────────────────────────────
    s = slide(prs)
    header(s, "02 · STRATA", "A scanner output is not a workflow.")
    text(s, 0.72, 2.2, 7.3, 0.9, "16 artefact classes × 6 ordered phases\nframe → fingerprint → map → decompile → observe → prove", 17, INK0, bold=True, spacing=1.35)
    bullets(
        s, 0.72, 3.55, 7.2,
        [
            "Every phase: toolchain, commands, look-for list, checkpoint, evidence spec.",
            "`prove` is deliberately tool-less — proof is human judgement.",
            "Coverage published, not implied: 96 phases, 49 executable.",
        ],
        14.5, gap=0.8,
    )
    stat(s, 8.55, 2.35, 3.9, "96", "phases audited", CYAN)
    stat(s, 8.55, 3.7, 3.9, "51%", "platform-executable", AMBER)
    stat(s, 8.55, 5.05, 3.9, "0", "doctrine defects", GREEN)
    footer(s, 3)
    notes(s, "The honest 51% is the credibility line, not a weakness. A tool claiming 100% replaced verification with a green tick.")

    # ── 04 · STRATA live ──────────────────────────────────────────────────
    s = slide(prs)
    header(s, "03 · STRATA live", "Drop a file. It routes, and shows what it rejected.")
    bullets(
        s, 0.72, 2.25, 6.2,
        [
            "Magic bytes first, then format, extension and filename — weighted, not guessed.",
            "Runner-up classes stay on screen with their reasons and scores.",
            "Ties are reported as `ambiguous`; low confidence is visible.",
            "A bounded prefill runs the real analysis into the fingerprint layer.",
        ],
        15,
    )
    rect(s, 7.35, 2.1, 5.25, 4.1, S1, EDGE, MSO_SHAPE.ROUNDED_RECTANGLE, 0.04)
    text(s, 7.7, 2.4, 4.6, 0.3, "ROUTING RESULT", 10, CYAN, bold=True, font=MONO)
    text(s, 7.7, 2.82, 4.6, 0.55, "Windows executable", 24, INK0, bold=True)
    text(s, 7.7, 3.42, 4.6, 0.3, "confidence 100%", 12, GREEN, font=MONO)
    for i, (c, score) in enumerate([("Android application package", "0.21"), ("ELF executable", "0.08"), ("ZIP archive", "0.04")]):
        text(s, 7.7, 3.95 + i * 0.52, 3.6, 0.3, c, 12, INK2)
        text(s, 11.45, 3.95 + i * 0.52, 0.7, 0.3, score, 12, INK3, font=MONO, align=PP_ALIGN.RIGHT)
    text(s, 7.7, 5.6, 4.5, 0.45, "Rejected candidates remain auditable — not hidden behind the winner.", 10.5, INK3, italic=True, spacing=1.2)
    footer(s, 4)
    notes(s, "Drop, do not browse. Point at the runner-up list: it is the difference between routing and guessing.")

    # ── 05 · Polymorph ────────────────────────────────────────────────────
    s = slide(prs)
    header(s, "04 · POLYMORPH", "Magic first, consensus second, floor last.")
    text(s, 0.72, 2.2, 11.6, 0.5, "PE · APK/AAB/DEX · Java · ELF · Mach-O · documents · scripts · archives", 16, INK1, font=MONO)
    classifiers = ["Structural", "Capability", "Indicator", "Statistical", "Signature / YARA", "Model"]
    for i, c in enumerate(classifiers):
        x = 0.72 + (i % 3) * 3.95
        y = 2.95 + (i // 3) * 1.05
        rect(s, x, y, 3.6, 0.8, S2, EDGE, MSO_SHAPE.ROUNDED_RECTANGLE, 0.1)
        text(s, x + 0.24, y + 0.2, 2.6, 0.35, c, 13, INK0, bold=True)
    rect(s, 0.72, 5.35, 11.55, 1.05, RGBColor(0x2A, 0x1E, 0x08), RGBColor(0x78, 0x52, 0x11), MSO_SHAPE.ROUNDED_RECTANGLE, 0.08)
    text(s, 0.98, 5.55, 11.0, 0.65, "A deterministic critical-evidence floor cannot be averaged away by a model vote —\nand an abstaining classifier is reported as `unobserved`, never as a pass.", 13, AMBER, spacing=1.3)
    footer(s, 5)
    notes(s, "The floor is the punchline for AEGIS later. Say it now, remind them there.")

    # ── 06 · CONSILIUM ────────────────────────────────────────────────────
    s = slide(prs)
    header(s, "05 · CONSILIUM", "Five learners, measured disagreement, one probability.")
    rows = [
        ("LightGBM", "boosted trees", "primary"),
        ("XGBoost", "boosted trees", "primary"),
        ("HistGradientBoosting", "scikit-learn", "reference"),
        ("ExtraTrees", "bagged trees", "diversity"),
        ("Logistic regression", "linear", "floor"),
    ]
    for i, (model, family, role) in enumerate(rows):
        y = 2.2 + i * 0.72
        rect(s, 0.72, y, 7.1, 0.58, S2 if i % 2 == 0 else S1, EDGE, MSO_SHAPE.ROUNDED_RECTANGLE, 0.1)
        text(s, 0.95, y + 0.14, 3.1, 0.3, model, 12.5, INK0, bold=True)
        text(s, 4.2, y + 0.15, 2.2, 0.3, family, 11, INK2, font=MONO)
        text(s, 6.55, y + 0.15, 1.1, 0.3, role, 10, CYAN if role != "floor" else AMBER, font=MONO, align=PP_ALIGN.RIGHT)
    stat(s, 8.35, 2.25, 4.2, "0.9027", "ROC AUC · synthetic PE", CYAN)
    stat(s, 8.35, 3.55, 4.2, "0.8321", "F1", INK0)
    stat(s, 8.35, 4.85, 4.2, "0.7922", "strongest single feature", GREEN)
    footer(s, 6)
    notes(s, "If the trees cannot beat a linear model, they are memorising. That is why the logistic floor stays visible.")

    # ── 07 · no measurable lift ───────────────────────────────────────────
    s = slide(prs, RGBColor(0x0B, 0x0C, 0x10))
    header(s, "06 · The credibility moment", "The ensemble cannot prove it beats its best member.", AMBER)
    text(s, 0.72, 2.2, 11.8, 0.4, "ENSEMBLE LIFT — MEASURED, NOT ASSUMED", 10.5, AMBER, bold=True, font=MONO)
    cols = [
        ("0.9081", "weighted average", "deployed", GREEN),
        ("0.9038", "fitted stack", "not adopted", INK2),
        ("0.9062", "best single member", "XGBoost", INK1),
    ]
    for i, (v, label, sub, tone) in enumerate(cols):
        x = 0.72 + i * 4.0
        rect(s, x, 2.75, 3.7, 1.85, S2, EDGE, MSO_SHAPE.ROUNDED_RECTANGLE, 0.06)
        text(s, x + 0.3, 3.0, 3.1, 0.6, v, 34, tone, bold=True, spacing=1.0)
        text(s, x + 0.3, 3.72, 3.1, 0.3, label, 12, INK1)
        text(s, x + 0.3, 4.05, 3.1, 0.3, sub.upper(), 9, INK3, font=MONO)
    rect(s, 0.72, 5.0, 11.75, 1.35, RGBColor(0x2A, 0x1E, 0x08), RGBColor(0x78, 0x52, 0x11), MSO_SHAPE.ROUNDED_RECTANGLE, 0.06)
    text(s, 1.0, 5.2, 11.2, 0.95, "Lift vs best member: −0.0034, bootstrap CI [−0.0092, +0.0023] — it includes zero.\nSo we deploy the weighted average and print “no measurable lift”.", 14, AMBER, spacing=1.35)
    footer(s, 7)
    notes(s, "Do not explain this away. This refusal is the strongest credibility moment in the demo; judges remember it.")

    # ── 08 · calibration + conformal ──────────────────────────────────────
    s = slide(prs)
    header(s, "07 · Calibration & conformal", "A probability that means what it says — and an answer that can abstain.")
    rect(s, 0.72, 2.2, 5.55, 1.65, S2, EDGE, MSO_SHAPE.ROUNDED_RECTANGLE, 0.06)
    text(s, 0.98, 2.4, 5.0, 0.3, "EXPECTED CALIBRATION ERROR", 9.5, CYAN, bold=True, font=MONO)
    text(s, 0.98, 2.78, 5.0, 0.7, "0.0315  →  0.0206", 28, INK0, bold=True, spacing=1.0)
    text(s, 0.98, 3.42, 5.0, 0.3, "cross-fitted isotonic · costs ~0.005 AUC, shown not hidden", 10, INK3)
    text(s, 0.72, 4.2, 6.0, 0.3, "SPLIT-CONFORMAL PREDICTION SETS", 9.5, CYAN, bold=True, font=MONO)
    header_row = ["α", "guarantee", "coverage", "commit"]
    for j, h in enumerate(header_row):
        text(s, 0.75 + j * 1.5, 4.55, 1.4, 0.25, h.upper(), 8.5, INK3, font=MONO)
    for i, (a, g, cov, commit) in enumerate([("0.10", "90%", "0.9008", "82%"), ("0.05", "95%", "0.9550", "58%"), ("0.01", "99%", "0.9917", "26%")]):
        y = 4.9 + i * 0.5
        rect(s, 0.72, y - 0.08, 5.6, 0.42, S1 if i % 2 == 0 else S2, None, MSO_SHAPE.ROUNDED_RECTANGLE, 0.1)
        text(s, 0.85, y, 1.2, 0.3, a, 11, INK1, font=MONO)
        text(s, 2.35, y, 1.3, 0.3, g, 11, INK2, font=MONO)
        text(s, 3.85, y, 1.3, 0.3, cov, 11, GREEN, font=MONO)
        text(s, 5.35, y, 0.9, 0.3, commit, 11, INK0, font=MONO)
    rect(s, 6.75, 2.2, 5.75, 4.3, S1, EDGE, MSO_SHAPE.ROUNDED_RECTANGLE, 0.05)
    text(s, 7.05, 2.5, 5.1, 0.3, "WHY IT MATTERS", 10, INK3, bold=True, font=MONO)
    text(s, 7.05, 2.95, 5.15, 3.2, "The output is not a label.\nIt is a set — with a\nfinite-sample coverage\nguarantee.\n\nAt 99% confidence the\ncouncil commits on 26% of\nfiles and abstains on the rest.", 16, INK1, spacing=1.45)
    footer(s, 8)
    notes(s, "Move α on the live page from 0.10 to 0.01 and let the commit rate fall. Confidence has a price the operator chooses.")

    # ── 09 · falsification receipt ────────────────────────────────────────
    s = slide(prs)
    header(s, "08 · Falsification receipt", "Here is what would have to be false for me to change my mind.")
    rect(s, 0.72, 2.2, 6.0, 3.9, S1, EDGE, MSO_SHAPE.ROUNDED_RECTANGLE, 0.05)
    text(s, 1.0, 2.45, 5.4, 0.3, "MALICIOUS · p = 0.990", 12, RED, bold=True, font=MONO)
    vals = [("neutralise 12 observations", "p = 0.387")]
    text(s, 1.0, 2.95, 5.4, 0.9, "0.990", 40, RED, bold=True, spacing=1.0)
    text(s, 1.0, 3.75, 5.4, 0.4, "→  0.387 after the ranked prefix is removed", 13, INK1, font=MONO)
    rect(s, 1.0, 4.3, 5.3, 0.03, EDGE)
    text(s, 1.0, 4.5, 5.3, 1.4, "Twelve observations, named in order, each with the score after it is\nremoved — not a claim the model is wrong, but a receipt for what\nwould change the verdict.", 11.5, INK2, spacing=1.35)
    bullets(s, 7.3, 2.35, 5.3, [
        "On a benign verdict it says “nothing to falsify”.",
        "It never manufactures a counterfactual in the wrong direction.",
        "Every feature in the receipt is one the model actually used.",
    ], 13.5, gap=0.95)
    footer(s, 9)
    notes(s, "This is the difference between “99% malicious” and “99% malicious, and here are the twelve things that would have to be false”.")

    # ── 10 · AEGIS ────────────────────────────────────────────────────────
    s = slide(prs)
    header(s, "09 · AEGIS", "We attack our own verdict — and publish which classifier broke.")
    text(s, 0.72, 2.2, 5.4, 0.4, "22 deterministic mutators · 5 families · 3 risk classes", 13, INK1, font=MONO)
    bullets(s, 0.72, 2.75, 5.4, [
        "Every mutant re-runs the whole pipeline.",
        "Robustness = preserved ÷ valid mutants — parser denials are damage, not evasion.",
        "Per-classifier survival, the winning evasion recipe, and an adversarial consensus.",
    ], 13, gap=1.0)
    text(s, 0.72, 5.95, 5.4, 0.4, "Same sample + same seed = byte-identical table.", 11, CYAN, font=MONO)
    if SHOT.exists():
        pic = s.shapes.add_picture(str(SHOT), Inches(6.6), Inches(2.1), width=Inches(6.0))
        if pic.height > Inches(4.6):
            pic.height = Inches(4.6)
            pic.width = int(pic.height * 1680 / 1280)
    footer(s, 10)
    notes(s, "Press Run with seed 1337. Then verify the certificate — that is the closing beat of the feature.")

    # ── 11 · signed certificate ───────────────────────────────────────────
    s = slide(prs)
    header(s, "10 · The certificate", "Ed25519 over the sample hash, the seed and every number you saw.")
    bullets(s, 0.72, 2.3, 6.4, [
        "Canonical payload → signature → one-click verify.",
        "A changed field fails immediately; that is the point.",
        "It attests provenance and integrity — never correctness.",
        "The public key is bound to this installation.",
    ], 15, gap=0.9)
    rect(s, 7.55, 2.2, 5.0, 3.9, RGBColor(0x07, 0x1A, 0x14), RGBColor(0x14, 0x5A, 0x42), MSO_SHAPE.ROUNDED_RECTANGLE, 0.05)
    text(s, 7.9, 2.5, 4.4, 0.3, "VERIFY SIGNATURE", 10, GREEN, bold=True, font=MONO)
    text(s, 7.9, 2.95, 4.4, 0.75, "VALID", 48, GREEN, bold=True, spacing=1.0)
    text(s, 7.9, 3.95, 4.4, 1.7, "sample  d6cc4d96…\nseed    1337\npayload sha256  ✔\nkey id  smahg-ed25519", 11.5, INK1, font=MONO, spacing=1.5)
    footer(s, 11)
    notes(s, "Ask a judge to change one field and re-verify. The failure is the proof.")

    # ── 12 · VERITAS ──────────────────────────────────────────────────────
    s = slide(prs)
    header(s, "11 · VERITAS", "Two invented sentences, struck in public.")
    text(s, 0.72, 2.2, 7.4, 0.35, "PROVABLE RATIO", 9.5, CYAN, bold=True, font=MONO)
    text(s, 0.72, 2.55, 3.0, 0.9, "71%", 46, INK0, bold=True, spacing=1.0)
    text(s, 3.7, 2.75, 4.2, 0.6, "sentences bound to a hashed observation", 12, INK2)
    rect(s, 0.72, 3.65, 6.9, 0.03, EDGE)
    text(s, 0.72, 3.95, 6.9, 1.7,
         "“The sample contacts APT28 infrastructure in Moscow and was signed\nwith a stolen certificate.”",
         15, RGBColor(0x7A, 0x35, 0x35), italic=True, spacing=1.45)
    text(s, 0.72, 5.45, 6.9, 0.5, "STRUCK — no evidence id, no place in the provable ratio.", 11.5, RED, font=MONO)
    bullets(s, 7.9, 2.3, 4.7, [
        "Explicit [ev:id] or two distinctive shared tokens.",
        "Weak bindings are `partial`, never proven.",
        "Nothing is silently deleted; the omission is auditable.",
    ], 13, gap=1.0)
    footer(s, 12)
    notes(s, "Load the untrustworthy example. Watch the strike-through land. Do not pre-explain it.")

    # ── 13 · ledger intact ────────────────────────────────────────────────
    s = slide(prs)
    header(s, "12 · The ledger", "INTACT — including the sentences we struck.")
    rows = [
        ("payload hash", "sha256 · canonical"),
        ("key id", "bound to this installation"),
        ("signature", "Ed25519 · verifies"),
        ("merkle paths", "one per claim, struck included"),
    ]
    for i, (k, v) in enumerate(rows):
        y = 2.25 + i * 0.78
        rect(s, 0.72, y, 7.4, 0.64, S2 if i % 2 == 0 else S1, EDGE, MSO_SHAPE.ROUNDED_RECTANGLE, 0.08)
        text(s, 0.98, y + 0.18, 2.2, 0.3, k, 12, INK1, font=MONO)
        text(s, 3.25, y + 0.18, 4.6, 0.3, v, 11.5, INK2)
        text(s, 7.55, y + 0.18, 0.45, 0.3, "✔", 12, GREEN, bold=True, align=PP_ALIGN.RIGHT)
    rect(s, 8.55, 2.25, 3.95, 3.9, RGBColor(0x07, 0x1A, 0x14), RGBColor(0x14, 0x5A, 0x42), MSO_SHAPE.ROUNDED_RECTANGLE, 0.05)
    text(s, 8.85, 2.6, 3.4, 0.3, "LEDGER STATUS", 9.5, GREEN, bold=True, font=MONO)
    text(s, 8.85, 3.0, 3.4, 0.8, "INTACT", 40, GREEN, bold=True, spacing=1.0)
    text(s, 8.85, 4.15, 3.4, 1.6, "Edit a struck sentence and\nre-export: the check fails.\nThat is how you know the\ndeletion was part of the\noriginal decision.", 11, INK2, spacing=1.4)
    footer(s, 13)
    notes(s, "This closes VERITAS and the whole evidence argument. Pause after INTACT.")

    # ── 14 · close ────────────────────────────────────────────────────────
    s = slide(prs, RGBColor(0x0A, 0x0B, 0x0F))
    rect(s, 0, 0, 0.14, 7.5, CYAN)
    text(s, 0.95, 1.3, 11.5, 0.3, "THE ARC", 10.5, CYAN, bold=True, font=MONO)
    text(s, 0.95, 1.85, 11.4, 2.0, "Method. Disagreement.\nCalibration. Failure modes.\nEvidence. Signed.", 40, INK0, bold=True, spacing=1.12)
    rect(s, 0.97, 4.55, 2.3, 0.05, CYAN)
    text(s, 0.95, 4.9, 11.2, 0.9,
         "We do not ask you to trust a verdict, a score or a paragraph. We show you the method,\nthe disagreement, the calibration, the failure modes and the evidence for every sentence —\nand then we sign it.",
         16, INK1, spacing=1.4)
    text(s, 0.95, 6.45, 8.0, 0.3, "SMAHG XDR-DFIR · /innovation", 11, INK3, font=MONO)
    text(s, 9.4, 6.45, 3.05, 0.3, "github.com/AwaisGardezi", 11, INK3, font=MONO, align=PP_ALIGN.RIGHT)
    footer(s, 14, "Thank you · questions welcome")
    notes(s, "Stop talking and let the slide sit. Then invite the hostile question — the platform can answer it with a measurement, a citation or a signature.")

    return prs


def main() -> int:
    prs = build()
    OUT.parent.mkdir(parents=True, exist_ok=True)
    prs.save(OUT)
    print(f"wrote {OUT.relative_to(ROOT)} ({OUT.stat().st_size / 1024:.0f} KB, {len(prs.slides.__iter__.__self__._sldIdLst)} slides)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
