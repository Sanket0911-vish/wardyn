"""
Wardyn - Reporting theme, document template and data-driven charts.

All visual assets are generated locally from assessment data. The renderer
never loads remote resources and uses only standard PDF base fonts.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.graphics.shapes import Drawing, Rect, String
from reportlab.platypus import BaseDocTemplate, Frame, PageTemplate, Paragraph
from reportlab.platypus.tableofcontents import TableOfContents

if TYPE_CHECKING:
    from reportlab.platypus import Table

from backend.report.options import ReportOptions

# ── Palette ─────────────────────────────────────────────────────────

NAVY = colors.HexColor("#071827")
NAVY_2 = colors.HexColor("#0D2638")
CYAN = colors.HexColor("#00CFE8")
INK = colors.HexColor("#1B2A36")
MUTED = colors.HexColor("#5B6B78")
LINE = colors.HexColor("#D7E1E8")
PAPER_ALT = colors.HexColor("#F4F8FA")
WHITE = colors.white

SEV_COLORS = {
    "critical": colors.HexColor("#E5484D"),
    "high": colors.HexColor("#F0663F"),
    "medium": colors.HexColor("#F5A524"),
    "low": colors.HexColor("#3B82F6"),
    "info": colors.HexColor("#94A3B8"),
}
SEV_BG = {
    "critical": colors.HexColor("#FDECEC"),
    "high": colors.HexColor("#FEF0EB"),
    "medium": colors.HexColor("#FFF6E5"),
    "low": colors.HexColor("#EAF2FE"),
    "info": colors.HexColor("#F1F5F7"),
}

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
STATUS_ORDER = [
    "open",
    "in-progress",
    "fixed",
    "pending-retest",
    "closed",
    "risk-accepted",
]

PAGE_W, PAGE_H = A4
MARGIN = 18 * mm
CONTENT_W = PAGE_W - 2 * MARGIN


def build_styles() -> dict:
    """Consistent typography shared by every report section."""
    base = getSampleStyleSheet()
    common = dict(fontName="Helvetica")
    return {
        "title": ParagraphStyle(
            "WTitle",
            parent=base["Title"],
            fontName="Helvetica-Bold",
            fontSize=25,
            leading=30,
            textColor=WHITE,
            spaceAfter=4 * mm,
        ),
        "subtitle": ParagraphStyle(
            "WSub",
            parent=base["Normal"],
            fontName="Helvetica",
            fontSize=11,
            leading=16,
            textColor=CYAN,
            spaceAfter=6 * mm,
        ),
        "h1": ParagraphStyle(
            "SectionTitle",
            parent=base["Heading1"],
            fontName="Helvetica-Bold",
            fontSize=15,
            leading=19,
            textColor=NAVY,
            spaceBefore=8 * mm,
            spaceAfter=4 * mm,
            keepWithNext=True,
        ),
        "h2": ParagraphStyle(
            "WSubTitle",
            parent=base["Heading2"],
            fontName="Helvetica-Bold",
            fontSize=11.5,
            leading=15,
            textColor=NAVY_2,
            spaceBefore=5 * mm,
            spaceAfter=2.5 * mm,
            keepWithNext=True,
        ),
        "h3": ParagraphStyle(
            "WMinor",
            parent=base["Heading3"],
            fontName="Helvetica-Bold",
            fontSize=9.5,
            leading=13,
            textColor=NAVY_2,
            spaceBefore=3 * mm,
            spaceAfter=1.5 * mm,
            keepWithNext=True,
        ),
        "body": ParagraphStyle(
            "WBody",
            parent=base["Normal"],
            **common,
            fontSize=9,
            leading=13.5,
            spaceAfter=2.5 * mm,
            textColor=INK,
        ),
        "small": ParagraphStyle(
            "WSmall",
            parent=base["Normal"],
            **common,
            fontSize=7.8,
            leading=11,
            textColor=MUTED,
            spaceAfter=2 * mm,
        ),
        "caption": ParagraphStyle(
            "WCaption",
            parent=base["Normal"],
            fontName="Helvetica-Oblique",
            fontSize=7.5,
            leading=10,
            textColor=MUTED,
            alignment=1,
            spaceBefore=1.5 * mm,
            spaceAfter=3 * mm,
        ),
        "code": ParagraphStyle(
            "WCode",
            parent=base["Normal"],
            fontName="Courier",
            fontSize=7.4,
            leading=10,
            textColor=NAVY_2,
            backColor=PAPER_ALT,
            leftIndent=6,
            rightIndent=6,
            borderPadding=4,
            spaceBefore=1 * mm,
            spaceAfter=2.5 * mm,
        ),
        "bullet": ParagraphStyle(
            "WBullet",
            parent=base["Normal"],
            **common,
            fontSize=9,
            leading=13.5,
            leftIndent=12,
            bulletIndent=2,
            spaceAfter=1.5 * mm,
            textColor=INK,
        ),
        "confidential": ParagraphStyle(
            "WConf",
            parent=base["Normal"],
            fontName="Helvetica-Bold",
            fontSize=8.5,
            leading=12,
            textColor=WHITE,
            alignment=1,
        ),
        "cover_meta": ParagraphStyle(
            "WCoverMeta",
            parent=base["Normal"],
            fontName="Helvetica",
            fontSize=9.5,
            leading=15,
            textColor=WHITE,
        ),
        "toc0": ParagraphStyle(
            "toc0",
            parent=base["Normal"],
            fontName="Helvetica-Bold",
            fontSize=9,
            leading=15,
            textColor=NAVY,
        ),
        "toc1": ParagraphStyle(
            "toc1",
            parent=base["Normal"],
            fontName="Helvetica",
            fontSize=8.5,
            leading=13,
            textColor=NAVY_2,
            leftIndent=12,
        ),
    }


class ReportDocTemplate(BaseDocTemplate):
    """Doc template with running header/footer and TOC page registration."""

    def __init__(self, filename: str, options: ReportOptions, styles: dict, **kwargs):
        super().__init__(filename, pagesize=A4, **kwargs)
        self.options = options
        self.styles = styles
        self.total_pages: int | None = None
        self._register_toc = True
        frame = Frame(
            MARGIN,
            MARGIN,
            CONTENT_W,
            PAGE_H - 2 * MARGIN,
            id="body",
            leftPadding=0,
            rightPadding=0,
            topPadding=0,
            bottomPadding=0,
        )
        self.addPageTemplates(
            [
                PageTemplate(id="cover", frames=[frame], onPage=self._draw_cover_page),
                PageTemplate(id="content", frames=[frame], onPage=self._draw_page),
            ]
        )

    def afterFlowable(self, flowable) -> None:
        if not self._register_toc:
            return
        if isinstance(flowable, Paragraph) and flowable.style.name == "SectionTitle":
            text = flowable.getPlainText()
            self.notify("TOCEntry", (0, text, self.page))

    def _draw_cover_page(self, canvas, doc) -> None:
        if canvas.getPageNumber() == 1:
            canvas.setTitle(self.options.title)
            canvas.setAuthor(self.options.prepared_by or "Wardyn")
            canvas.setSubject(
                "Web Application Vulnerability Assessment and Penetration Testing Report"
            )
            canvas.setKeywords("VAPT, OWASP, CVSS, security assessment, confidential")
        canvas.saveState()
        canvas.setFillColor(NAVY)
        canvas.rect(0, 0, PAGE_W, PAGE_H, fill=1, stroke=0)
        canvas.setFillColor(NAVY_2)
        canvas.rect(0, 0, PAGE_W, 95 * mm, fill=1, stroke=0)
        canvas.setFillColor(CYAN)
        canvas.rect(0, PAGE_H - 4 * mm, PAGE_W, 4 * mm, fill=1, stroke=0)
        canvas.setFont("Helvetica-Bold", 8)
        canvas.setFillColor(CYAN)
        canvas.drawString(MARGIN, 12 * mm, "WARDYN • SECURITY ASSESSMENT REPORT")
        canvas.drawRightString(PAGE_W - MARGIN, 12 * mm, "CONFIDENTIAL")
        canvas.restoreState()

    def _draw_page(self, canvas, doc) -> None:
        canvas.saveState()
        canvas.setFillColor(NAVY)
        canvas.rect(0, PAGE_H - 12 * mm, PAGE_W, 12 * mm, fill=1, stroke=0)
        canvas.setFillColor(NAVY_2)
        canvas.rect(0, 0, PAGE_W, 11 * mm, fill=1, stroke=0)
        canvas.setFillColor(CYAN)
        canvas.rect(0, PAGE_H - 12.6 * mm, PAGE_W, 0.6 * mm, fill=1, stroke=0)

        canvas.setFont("Helvetica-Bold", 7.5)
        canvas.setFillColor(WHITE)
        title = self.options.title or "VAPT Assessment Report"
        max_chars = 78
        canvas.drawString(MARGIN, PAGE_H - 8 * mm, title[:max_chars])
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(CYAN)
        canvas.drawRightString(PAGE_W - MARGIN, PAGE_H - 8 * mm, "CONFIDENTIAL")

        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(WHITE)
        stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        canvas.drawString(
            MARGIN, 4 * mm, f"Generated {stamp}  •  {self.options.version}"
        )
        page_no = canvas.getPageNumber()
        label = (
            f"Page {page_no}"
            if not self.total_pages
            else f"Page {page_no} of {self.total_pages}"
        )
        canvas.drawRightString(PAGE_W - MARGIN, 4 * mm, label)
        canvas.restoreState()

    def build_snapshot(self, story_factory, output: Path, toc) -> int:
        """Two-pass build: pass 1 resolves TOC pages, pass 2 renders them."""
        first_pass = output.with_name(output.stem + ".pass1.pdf")
        tmp_doc = self.__class__(
            str(first_pass),
            self.options,
            self.styles,
            rightMargin=MARGIN,
            leftMargin=MARGIN,
            topMargin=MARGIN,
            bottomMargin=MARGIN,
        )
        tmp_doc._indexingFlowables = [toc]
        tmp_doc.build(story_factory(tmp_doc))
        self.total_pages = tmp_doc.page
        toc.beforeBuild()
        self._indexingFlowables = [toc]
        self._register_toc = False
        try:
            self.build(story_factory(self))
        finally:
            self._register_toc = True
        first_pass.unlink(missing_ok=True)
        return self.total_pages


def make_toc(styles: dict) -> TableOfContents:
    toc = TableOfContents()
    toc.levelStyles = [styles["toc0"], styles["toc1"]]
    toc.dotsMinLevel = 0
    return toc


def _bar_drawing(
    title: str,
    rows: list[tuple[str, int, object]],
    max_value: int,
    height_pad: float = 12,
) -> Drawing:
    width = CONTENT_W
    row_h = 12
    height = 18 + len(rows) * row_h + height_pad
    d = Drawing(width, height)
    d.add(
        String(
            0,
            height - 11,
            title,
            fontName="Helvetica-Bold",
            fontSize=8.5,
            fillColor=NAVY,
        )
    )
    bar_x, bar_w = 68 * mm, width - 68 * mm - 16 * mm
    if max_value <= 0:
        max_value = 1
    for i, (label, value, color) in enumerate(rows):
        y = height - 24 - i * row_h
        d.add(
            String(
                0, y + 3, label[:26], fontName="Helvetica", fontSize=7.8, fillColor=INK
            )
        )
        d.add(
            Rect(
                bar_x,
                y,
                bar_w,
                7,
                fillColor=colors.HexColor("#EAF0F4"),
                strokeColor=None,
            )
        )
        if value:
            d.add(
                Rect(
                    bar_x,
                    y,
                    max(1.2, bar_w * value / max_value),
                    7,
                    fillColor=color,
                    strokeColor=None,
                )
            )
        d.add(
            String(
                bar_x + bar_w + 3 * mm,
                y + 1,
                str(value),
                fontName="Helvetica-Bold",
                fontSize=8,
                fillColor=INK,
            )
        )
    return d


def severity_chart(counts: dict[str, int]) -> Drawing:
    rows = [
        (sev.capitalize(), counts.get(sev, 0), SEV_COLORS[sev])
        for sev in ("critical", "high", "medium", "low", "info")
    ]
    return _bar_drawing(
        "Vulnerability severity distribution", rows, max(counts.values(), default=0)
    )


def category_chart(categories: Counter) -> Drawing:
    rows = [(name[:26], count, CYAN) for name, count in categories.most_common(8)]
    if not rows:
        rows = [("No categorized findings", 0, MUTED)]
    return _bar_drawing(
        "Finding categories (top 8)", rows, max(categories.values(), default=0)
    )


def remediation_chart(statuses: Counter) -> Drawing:
    rows = [
        (
            s.replace("-", " ").title(),
            statuses.get(s, 0),
            (
                colors.HexColor("#2BB1C4")
                if s in ("fixed", "closed")
                else (
                    colors.HexColor("#F5A524")
                    if s in ("in-progress", "pending-retest")
                    else colors.HexColor("#94A3B8")
                )
            ),
        )
        for s in STATUS_ORDER
    ]
    return _bar_drawing("Remediation progress", rows, max(statuses.values(), default=0))


def risk_distribution_chart(rows: list[tuple[str, int]]) -> Drawing:
    """Compact data-driven risk heat map (severity × confidence)."""
    severities = ["critical", "high", "medium", "low", "info"]
    confidences = ["high", "medium", "low"]
    lookup = {(s, c): 0 for s in severities for c in confidences}
    for (sev, conf), count in rows:
        if (sev, conf) in lookup:
            lookup[(sev, conf)] = count
    cell_w, cell_h = 32 * mm, 9 * mm
    width = 40 * mm + len(confidences) * cell_w
    height = 14 * mm + len(severities) * cell_h
    d = Drawing(width, height)
    d.add(
        String(
            0,
            height - 8,
            "Risk distribution (severity × confidence)",
            fontName="Helvetica-Bold",
            fontSize=8.5,
            fillColor=NAVY,
        )
    )
    for c_idx, conf in enumerate(confidences):
        d.add(
            String(
                40 * mm + c_idx * cell_w + 8,
                height - 18,
                conf.upper(),
                fontName="Helvetica-Bold",
                fontSize=7,
                fillColor=MUTED,
            )
        )
    for s_idx, sev in enumerate(severities):
        y = height - 24 - (s_idx + 1) * cell_h
        d.add(
            String(
                0,
                y + 5,
                sev.upper(),
                fontName="Helvetica-Bold",
                fontSize=7,
                fillColor=SEV_COLORS[sev],
            )
        )
        for c_idx, conf in enumerate(confidences):
            count = lookup[(sev, conf)]
            bg = SEV_BG[sev] if count else colors.HexColor("#F7F9FA")
            d.add(
                Rect(
                    40 * mm + c_idx * cell_w,
                    y,
                    cell_w - 2,
                    cell_h - 2,
                    fillColor=bg,
                    strokeColor=LINE,
                    strokeWidth=0.4,
                )
            )
            d.add(
                String(
                    40 * mm + c_idx * cell_w + 6,
                    y + 5,
                    str(count),
                    fontName="Helvetica-Bold",
                    fontSize=8,
                    fillColor=INK,
                )
            )
    return d


def severity_badge_table(sev: str, label: str, width: float = CONTENT_W) -> Table:
    """Coloured severity band used as a finding header."""
    from reportlab.platypus import Table, TableStyle

    color = SEV_COLORS.get(sev, MUTED)
    from reportlab.lib.styles import ParagraphStyle

    heading = Paragraph(
        f"  {label}",
        ParagraphStyle(
            "BadgeLabel",
            fontName="Helvetica-Bold",
            fontSize=10,
            leading=13,
            textColor=WHITE,
        ),
    )
    t = Table([[heading]], colWidths=[width], rowHeights=[9 * mm])
    t.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), color),
                ("TEXTCOLOR", (0, 0), (-1, -1), WHITE),
                ("FONTNAME", (0, 0), (-1, -1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 10),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ]
        )
    )
    return t
