#!/usr/bin/env python3
"""Generate the printable GSAI video-demo companion PDF.

Parses SCENE_INFO + STEP_INFO directly out of
``src/dashboard/static/gsai_video_demo.html`` (single source of truth - the
PDF can never drift from the web storyboard) and renders a clean A4 PDF with
reportlab: cover, per-scene WHAT/WHY/HOW deep dives, the step-by-step
sequences, under-the-hood references and honesty notes.

Usage (from the "Git Shield" directory):
    .\\git-shield\\.venv\\Scripts\\python.exe scripts\\generate_demo_pdf.py
"""
from __future__ import annotations

import re
import sys
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HTML = ROOT / "src" / "dashboard" / "static" / "gsai_video_demo.html"
OUT = ROOT / "src" / "dashboard" / "static" / "gsai_video_demo.pdf"

# ----------------------------------------------------------------------------
# Parsing helpers (the storyboard format is controlled, so targeted regexes
# with proper escape handling are safe here)
# ----------------------------------------------------------------------------

def unesc(s: str) -> str:
    """Resolve JS string escapes + HTML entities; strip tags for print."""
    s = re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), s)
    s = re.sub(r"\\x([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), s)
    s = s.replace("\\'", "'").replace('\\"', '"').replace("\\n", "\n")
    s = s.replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">")
    s = re.sub(r"<[^>]+>", "", s)  # <code> etc. -> plain text
    return s.replace("\\\\", "\\")


def array_body(js: str, name: str) -> str:
    """Return the text between the [ ... ] of `const NAME = [ ... ];`."""
    m = re.search(r"const\s+" + name + r"\s*=\s*\[", js)
    if not m:
        raise SystemExit(f"could not locate const {name} in {HTML}")
    start = m.end()
    depth, i, in_str, quote = 1, start, False, ""
    while i < len(js) and depth:
        c = js[i]
        if in_str:
            if c == "\\":
                i += 2
                continue
            if c == quote:
                in_str = False
        elif c in "'\"":
            in_str, quote = True, c
        elif c == "[":
            depth += 1
        elif c == "]":
            depth -= 1
        i += 1
    return js[start:i - 1]


def str_field(block: str, key: str) -> str:
    m = re.search(key + r":\s*'((?:[^'\\]|\\.)*)'", block)
    return unesc(m.group(1)) if m else ""


def str_list(block: str, key: str) -> list[str]:
    m = re.search(key + r":\s*\[((?:[^\[\]]|\n)*)\]", block)
    if not m:
        return []
    return [unesc(x) for x in re.findall(r"'((?:[^'\\]|\\.)*)'", m.group(1))]


def parse_scenes(body: str) -> list[tuple[int, str, str]]:
    parts = re.split(r"\{\s*//\s*(\d+)\s*-\s*([^\n]*)", body)
    scenes = []
    for i in range(1, len(parts) - 2, 3):
        scenes.append((int(parts[i]), parts[i + 1].strip(), parts[i + 2]))
    return scenes


def parse_steps(body: str) -> list[list[tuple[str, str]]]:
    """STEP_INFO = [ [ {t:'..',d:'..'}, ... ], ... ] -> list per scene."""
    scenes = []
    for inner in re.findall(r"\[((?:[^\[\]]|\n)*)\]", body):
        steps = [
            (unesc(t), unesc(d))
            for t, d in re.findall(
                r"\{\s*t:\s*'((?:[^'\\]|\\.)*)'\s*,\s*d:\s*'((?:[^'\\]|\\.)*)'\s*\}",
                inner,
            )
        ]
        scenes.append(steps)
    return scenes


# ----------------------------------------------------------------------------
# PDF construction
# ----------------------------------------------------------------------------

def build_pdf() -> None:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.platypus import (
        BaseDocTemplate, Frame, KeepTogether, PageBreak, PageTemplate,
        Paragraph, Spacer, Table, TableStyle,
    )

    js = HTML.read_text(encoding="utf-8")
    scenes = parse_scenes(array_body(js, "SCENE_INFO"))
    steps = parse_steps(array_body(js, "STEP_INFO"))
    if len(scenes) != 10:
        raise SystemExit(f"expected 10 scenes, parsed {len(scenes)}")

    ACCENT = colors.HexColor("#0891b2")   # print-safe cyan-600
    DARK = colors.HexColor("#0f172a")
    MUTED = colors.HexColor("#475569")
    FAINT = colors.HexColor("#94a3b8")
    BG_SOFT = colors.HexColor("#f0f9ff")
    BG_NOTE = colors.HexColor("#fefce8")
    BORDER = colors.HexColor("#bae6fd")

    st_title = ParagraphStyle("t", fontName="Helvetica-Bold", fontSize=26, leading=32, textColor=DARK)
    st_sub = ParagraphStyle("s", fontName="Helvetica", fontSize=12.5, leading=18, textColor=MUTED)
    st_scene = ParagraphStyle("sc", fontName="Helvetica-Bold", fontSize=15, leading=19, textColor=colors.white)
    st_label = ParagraphStyle("l", fontName="Helvetica-Bold", fontSize=9, leading=12, textColor=ACCENT, spaceBefore=8, spaceAfter=2)
    st_body = ParagraphStyle("b", fontName="Helvetica", fontSize=9.8, leading=14.5, textColor=DARK)
    st_step_t = ParagraphStyle("st", fontName="Helvetica-Bold", fontSize=9.8, leading=13.5, textColor=DARK)
    st_step_d = ParagraphStyle("sd", fontName="Helvetica", fontSize=9.2, leading=13.2, textColor=MUTED)
    st_li = ParagraphStyle("li", fontName="Helvetica", fontSize=9.2, leading=13.4, textColor=DARK, leftIndent=10, bulletIndent=0)
    st_note = ParagraphStyle("n", fontName="Helvetica-Oblique", fontSize=9, leading=13, textColor=colors.HexColor("#713f12"))
    st_foot = ParagraphStyle("f", fontName="Helvetica", fontSize=7.6, leading=10, textColor=FAINT)

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setStrokeColor(BORDER)
        canvas.setLineWidth(0.6)
        canvas.line(20 * mm, 14 * mm, A4[0] - 20 * mm, 14 * mm)
        canvas.setFont("Helvetica", 7.6)
        canvas.setFillColor(FAINT)
        canvas.drawString(20 * mm, 10 * mm,
            "GitShield v0.2.0 - scripted storyboard: illustrative product walkthrough, not live attack data")
        canvas.drawRightString(A4[0] - 20 * mm, 10 * mm, f"Page {doc.page}")
        canvas.restoreState()

    doc = BaseDocTemplate(
        str(OUT), pagesize=A4,
        leftMargin=20 * mm, rightMargin=20 * mm, topMargin=18 * mm, bottomMargin=20 * mm,
        title="GitShield - Threat Detection Tutorial (Video Storyboard Companion)",
        author="Bhabesh Kumar Das (BKD)",
        subject="GitShield platform walkthrough - printable companion to /gsai-demo",
    )
    frame = Frame(doc.leftMargin, doc.bottomMargin, doc.width, doc.height, id="main")
    doc.addPageTemplates([PageTemplate(id="all", frames=[frame], onPage=footer)])

    story: list = []

    # ---- Cover ----
    story.append(Spacer(1, 30 * mm))
    story.append(Paragraph("GitShield", st_title))
    story.append(Paragraph("Threat Detection Tutorial — Video Storyboard (Printable Companion)", st_sub))
    story.append(Spacer(1, 6 * mm))
    cover_tbl = Table(
        [[Paragraph("<b>Version</b>", st_body), Paragraph("v0.2.0", st_body)],
         [Paragraph("<b>Generated</b>", st_body), Paragraph(date.today().isoformat(), st_body)],
         [Paragraph("<b>Interactive</b>", st_body), Paragraph("/gsai-demo (10 scenes, auto-play, step sequences)", st_body)],
         [Paragraph("<b>Source</b>", st_body), Paragraph("github.com/bhabex0/GitShield — MIT licensed", st_body)],
         [Paragraph("<b>Author</b>", st_body), Paragraph("Bhabesh Kumar Das (BKD)", st_body)]],
        colWidths=[32 * mm, 108 * mm],
    )
    cover_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), BG_SOFT),
        ("BOX", (0, 0), (-1, -1), 0.8, BORDER),
        ("INNERGRID", (0, 0), (-1, -1), 0.4, BORDER),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ("LEFTPADDING", (0, 0), (-1, -1), 9),
    ]))
    story.append(cover_tbl)
    story.append(Spacer(1, 8 * mm))
    story.append(Paragraph(
        "<b>Honesty statement.</b> This document is a <b>scripted product walkthrough</b>. "
        "Every scene illustrates how GitShield works; the numbers, actors and attack visuals shown in the "
        "interactive demo are <b>illustrative</b> and are labelled as such. GitShield's live surfaces "
        "(dashboards, Global Threat Map, Live Attack &amp; Incident Feed) plot <b>real data only</b> — "
        "CISA KEV, abuse.ch Feodo C2 blocklist, your findings and your imported intelligence — and never "
        "simulate attacks or invent events.", st_body))
    story.append(Spacer(1, 8 * mm))
    story.append(Paragraph("<b>Contents</b>", st_label))
    toc_items = [f"Scene {n} — {name}" for n, name, _ in scenes]
    story.append(Paragraph("<br/>".join(toc_items), st_li))
    story.append(PageBreak())

    # ---- Scenes ----
    for idx, (n, name, block) in enumerate(scenes):
        head = Table(
            [[Paragraph(f"SCENE {n} &nbsp;·&nbsp; {unesc(name)}", st_scene)]],
            colWidths=[doc.width],
        )
        head.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), DARK),
            ("LEFTPADDING", (0, 0), (-1, -1), 10),
            ("TOPPADDING", (0, 0), (-1, -1), 7),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
        ]))
        parts: list = [head, Spacer(1, 3 * mm)]

        for label, text in (
            ("WHAT YOU'RE SEEING", str_field(block, "what")),
            ("WHY IT MATTERS", str_field(block, "why")),
            ("HOW GITSHIELD DOES IT", str_field(block, "how")),
        ):
            if text:
                parts.append(Paragraph(label, st_label))
                parts.append(Paragraph(text, st_body))

        note = str_field(block, "note")
        if note:
            parts.append(Spacer(1, 2.5 * mm))
            note_tbl = Table([[Paragraph("⚠ " + note, st_note)]], colWidths=[doc.width])
            note_tbl.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, -1), BG_NOTE),
                ("BOX", (0, 0), (-1, -1), 0.7, colors.HexColor("#fde047")),
                ("LEFTPADDING", (0, 0), (-1, -1), 9),
                ("RIGHTPADDING", (0, 0), (-1, -1), 9),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]))
            parts.append(note_tbl)

        scene_steps = steps[n] if n < len(steps) else []
        if scene_steps:
            parts.append(Paragraph("STEP-BY-STEP SEQUENCE", st_label))
            for i, (t, d) in enumerate(scene_steps, 1):
                parts.append(Paragraph(f"<b>{i}. {t}</b> — {d}", st_body))
                parts.append(Spacer(1, 1.1 * mm))

        hood = str_list(block, "hood")
        if hood:
            parts.append(Paragraph("UNDER THE HOOD", st_label))
            for h in hood:
                parts.append(Paragraph(f"• {h}", st_li))

        parts.append(Spacer(1, 3 * mm))
        parts.append(Paragraph(
            f"Illustrative walkthrough content — GitShield's live surfaces report real data only. "
            f"Scene {n} of 10.", st_foot))

        # keep the scene header together with its first content block
        n_keep = min(4, len(parts))
        if n_keep > 1:
            story.append(KeepTogether(parts[:n_keep]))
            story.extend(parts[n_keep:])
        else:
            story.extend(parts)
        if idx < len(scenes) - 1:
            story.append(Spacer(1, 4 * mm))
            story.append(PageBreak())

    doc.build(story)
    print(f"wrote {OUT} ({OUT.stat().st_size:,} bytes)")


if __name__ == "__main__":
    build_pdf()