"""
Wardyn - Enterprise VAPT Report Generator.

One generator produces JSON, interactive HTML and the enterprise PDF report.
The PDF is built in two passes so the table of contents and page numbering are
accurate. All content is derived from recorded assessment data; unavailable
information is labelled instead of being invented.

Sections (full/complete report):
  1. Cover Page
  2. Document Control
  3. Confidentiality Statement
  4. Executive Summary
  5. Assessment Scope
  6. Methodology
  7. Risk Rating Methodology
  8. Vulnerability Dashboard
  9. Vulnerability Summary
 10. Detailed Vulnerability Findings (description, technical details, PoC,
     evidence, technical/business impact, root cause, remediation, developer
     guidance, retest recommendations)
 11. Remediation Roadmap
 12. Retesting Results
 13. Conclusion
 14. Appendix (evidence register, tools, limitations, references, sign-off)
"""

from __future__ import annotations

import json
import os
from collections import Counter
from pathlib import Path

from loguru import logger
from reportlab.lib import colors
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    Image,
    KeepTogether,
    NextPageTemplate,
    PageBreak,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)

from backend.models import ScanReport, Vulnerability
from backend.report import content as C
from backend.report.options import ReportOptions, ReportType, decode_logo
from backend.report.theme import (
    CONTENT_W,
    LINE,
    NAVY,
    NAVY_2,
    PAPER_ALT,
    SEV_COLORS,
    SEV_ORDER,
    CYAN,
    WHITE,
    ReportDocTemplate,
    build_styles,
    category_chart,
    make_toc,
    remediation_chart,
    risk_distribution_chart,
    severity_badge_table,
    severity_chart,
)

DATA_DIR = Path(__file__).resolve().parent.parent.parent / "data"


def _restrict_file(path: Path) -> None:
    """Set owner-only permissions on a generated report artifact."""
    try:
        os.chmod(path, 0o600)
    except OSError as exc:
        logger.warning(f"[report] Could not restrict {path.name}: {exc}")


COMPLIANCE_MAP = {
    "A01:2021 - Broken Access Control": {
        "PCI DSS 4.0": "Req 6.2.4, 7.2",
        "SOC 2": "CC6.1, CC6.3",
        "GDPR": "Art. 25, 32",
        "ISO 27001": "A.9.4",
    },
    "A02:2021 - Cryptographic Failures": {
        "PCI DSS 4.0": "Req 3.4, 4.1",
        "SOC 2": "CC6.1, CC6.7",
        "GDPR": "Art. 32",
        "ISO 27001": "A.10.1",
    },
    "A03:2021 - Injection": {
        "PCI DSS 4.0": "Req 6.2.4, 6.5.1",
        "SOC 2": "CC6.1",
        "GDPR": "Art. 32",
        "ISO 27001": "A.14.2",
    },
    "A04:2021 - Insecure Design": {
        "PCI DSS 4.0": "Req 6.3",
        "SOC 2": "CC8.1",
        "GDPR": "Art. 25",
        "ISO 27001": "A.14.1",
    },
    "A05:2021 - Security Misconfiguration": {
        "PCI DSS 4.0": "Req 2.2, 6.4",
        "SOC 2": "CC6.1, CC7.1",
        "GDPR": "Art. 32",
        "ISO 27001": "A.12.6, A.14.2",
    },
    "A07:2021 - Identification and Authentication Failures": {
        "PCI DSS 4.0": "Req 8.2, 8.3",
        "SOC 2": "CC6.1, CC6.2",
        "GDPR": "Art. 32",
        "ISO 27001": "A.9.2, A.9.4",
    },
    "A10:2021 - Server-Side Request Forgery": {
        "PCI DSS 4.0": "Req 6.2.4",
        "SOC 2": "CC6.1",
        "GDPR": "Art. 32",
        "ISO 27001": "A.13.1, A.14.2",
    },
}

OWASP_CATEGORIES = [
    "A01:2021 - Broken Access Control",
    "A02:2021 - Cryptographic Failures",
    "A03:2021 - Injection",
    "A04:2021 - Insecure Design",
    "A05:2021 - Security Misconfiguration",
    "A06:2021 - Vulnerable and Outdated Components",
    "A07:2021 - Identification and Authentication Failures",
    "A08:2021 - Software and Data Integrity Failures",
    "A09:2021 - Security Logging and Monitoring Failures",
    "A10:2021 - Server-Side Request Forgery",
]


class ReportGenerator:
    """Generates professional VAPT reports (JSON + HTML + enterprise PDF)."""

    def __init__(
        self,
        report: ScanReport,
        options: ReportOptions | None = None,
        data_dir: Path | None = None,
    ) -> None:
        self.report = report
        self.options = options or ReportOptions()
        self.data_dir = Path(data_dir) if data_dir else DATA_DIR
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self._styles = build_styles()
        self._generated_at = C.generated_now()
        self._toc = None
        self._figure_no = 0
        self._findings = self._select_findings()
        self._evidence: dict[str, list[C.EvidenceItem]] = {}
        for finding in self._findings:
            self._evidence[finding.vuln_id] = C.collect_evidence(
                finding, self.data_dir, self.options.include_evidence
            )

    # ── Public API ──────────────────────────────────────────────────

    def generate_json(self) -> str:
        filepath = self.data_dir / f"report_{self.report.scan_id}.json"
        payload = self.report.model_dump(mode="json")
        payload["report_options"] = self.options.model_dump(
            mode="json", exclude={"logo_data_url"}
        )
        with open(filepath, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, default=str)
        _restrict_file(filepath)
        logger.info(f"[report] JSON saved: {filepath}")
        return str(filepath)

    def generate_html(self) -> str:
        """Interactive HTML report (kept backwards compatible)."""
        filepath = self.data_dir / f"report_{self.report.scan_id}.html"
        e = C.esc
        s = self.report.severity_summary
        sorted_v = C.sorted_findings(self._findings)
        high_conf_count = sum(1 for v in sorted_v if C.confidence_label(v) == "high")

        rows = ""
        for v in sorted_v:
            conf = C.confidence_label(v)
            rows += f"""<tr class="vrow" data-sev="{e(v.severity)}" data-conf="{conf}" onclick="this.nextElementSibling.classList.toggle('open')">
<td><span class="pill {e(C.sev_of(v))}">{e(C.sev_of(v)).upper()}</span></td>
<td><b>{e(v.name)}</b>{'<br><small>'+e(v.owasp_category)+'</small>' if v.owasp_category else ''}</td>
<td class="mono">{e(v.url)}</td>
<td><span class="conf conf-{conf}">{conf.upper()}</span></td>
<td>{e(v.scanner)}</td></tr>
<tr class="detail"><td colspan="5"><div>
{'<p><b>CVSS:</b> '+e(C.cvss_display(v)[0])+'</p>' if v.cvss_score else '<p><b>CVSS:</b> Requires assessment</p>'}
{'<p><b>CWE:</b> '+e(v.cwe_id)+'</p>' if v.cwe_id else ''}
{'<p><b>Parameter:</b> '+e(v.parameter)+'</p>' if v.parameter else ''}
{'<p><b>Payload:</b> <code>'+C.redact(v.payload)+'</code></p>' if v.payload else ''}
{'<p><b>Evidence:</b> <code>'+C.redact(v.evidence)+'</code></p>' if v.evidence else ''}
<p><b>Description:</b> {e(v.description[:800])}</p>
{'<p><b>Impact:</b> '+e(v.impact[:500])+'</p>' if v.impact else ''}
{'<p><b>Recommendation:</b> '+e(v.recommendation[:500])+'</p>' if v.recommendation else ''}
</div></td></tr>"""

        ai_html = ""
        ai = self.report.ai_analysis
        if ai and ai.summary and self.options.include_ai_analysis:
            ai_html = f"""<div class="ai-section"><h2>AI-Assisted Analysis (unverified)</h2>
<p>{e(ai.summary)}</p>
{'<h3>Attacker Narrative</h3><blockquote>'+e(ai.attacker_narrative)+'</blockquote>' if ai.attacker_narrative else ''}
{'<h3>Attack Chains</h3><ul>'+''.join('<li>'+e(c)+'</li>' for c in ai.attack_chains)+'</ul>' if ai.attack_chains else ''}
</div>"""

        html = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>{e(self.options.title)} — {e(self.report.target_url)}</title>
<style>
*{{margin:0;padding:0;box-sizing:border-box}}
body{{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;padding:32px;max-width:1200px;margin:0 auto}}
h1{{font-size:28px;font-weight:800;margin-bottom:4px}}h2{{font-size:18px;margin:28px 0 12px;color:#94a3b8}}h3{{font-size:14px;margin:16px 0 6px}}
p{{font-size:13px;line-height:1.7;margin-bottom:8px;color:#94a3b8}}
.meta{{font-size:12px;color:#64748b;margin-bottom:24px}}
.metrics{{display:grid;grid-template-columns:repeat(5,1fr);gap:12px;margin-bottom:28px}}
.mc{{background:#1e293b;border:1px solid #334155;border-radius:12px;padding:20px;text-align:center}}
.mc .n{{font-size:32px;font-weight:800}}.mc .l{{font-size:10px;text-transform:uppercase;color:#64748b;margin-top:4px}}
.mc.critical .n{{color:#ef4444}}.mc.high .n{{color:#f97316}}.mc.medium .n{{color:#eab308}}.mc.low .n{{color:#3b82f6}}.mc.info .n{{color:#64748b}}
table{{width:100%;border-collapse:collapse;margin-bottom:24px}}
th{{text-align:left;padding:10px 14px;background:#1e293b;font-size:10px;text-transform:uppercase;letter-spacing:1px;color:#64748b}}
td{{padding:12px 14px;border-bottom:1px solid #1e293b;font-size:12px;vertical-align:top}}
.vrow{{cursor:pointer}}.vrow:hover td{{background:#1e293b}}
.detail td{{padding:0 14px;background:#0b1120}}.detail div{{max-height:0;overflow:hidden;transition:max-height .3s}}
.detail.open div{{max-height:1000px;padding:14px 0}}
.pill{{display:inline-block;padding:3px 10px;border-radius:8px;font-size:10px;font-weight:700;text-transform:uppercase}}
.critical{{background:rgba(239,68,68,.15);color:#ef4444}}.high{{background:rgba(249,115,22,.15);color:#f97316}}
.medium{{background:rgba(234,179,8,.1);color:#eab308}}.low{{background:rgba(59,130,246,.15);color:#3b82f6}}.info{{background:rgba(100,116,139,.15);color:#94a3b8}}
code{{background:#1e293b;padding:2px 6px;border-radius:4px;font-size:11px;color:#67e8f9}}
.mono{{font-family:monospace;font-size:11px;word-break:break-all;max-width:300px}}
blockquote{{border-left:3px solid #f97316;padding:10px 14px;background:#1e293b;border-radius:0 8px 8px 0;font-style:italic;margin:8px 0}}
.ai-section{{background:#1e293b;border:1px solid #334155;border-radius:12px;padding:24px;margin-bottom:24px}}
.filter{{margin-bottom:16px;display:flex;gap:8px;flex-wrap:wrap}}
.fbtn{{padding:6px 14px;border:1px solid #334155;background:transparent;border-radius:6px;color:#94a3b8;font-size:11px;cursor:pointer}}
.cgroup{{display:flex;gap:8px;align-items:center;margin-bottom:8px;padding-bottom:10px;border-bottom:1px solid #1e293b}}
.cgroup label{{font-size:10px;color:#64748b;text-transform:uppercase;letter-spacing:1px;margin-right:4px}}
.cbtn{{padding:5px 12px;border:1px solid #334155;background:transparent;border-radius:6px;color:#94a3b8;font-size:11px;cursor:pointer}}
.cbtn.active{{border-color:#10b981;color:#10b981;background:rgba(16,185,129,.08)}}
input[type=text]{{padding:8px 12px;background:#1e293b;border:1px solid #334155;border-radius:6px;color:#e2e8f0;font-size:12px;width:250px;outline:none}}
.footer{{margin-top:32px;font-size:11px;color:#475569;text-align:center}}
@media print{{body{{background:white;color:#111;padding:16px}}.mc{{border:1px solid #ddd}}th{{background:#f5f5f5;color:#333}}td{{border-color:#eee}}}}
</style></head><body>
<h1>Wardyn Security Report</h1>
<div class="meta">Target: {e(self.report.target_url)} &nbsp;|&nbsp; Report ID: {e(self.report.scan_id)} &nbsp;|&nbsp; Version: {e(self.options.version)} &nbsp;|&nbsp; Generated: {e(self._generated_at)}</div>
<div class="metrics">
<div class="mc critical"><div class="n">{s.critical}</div><div class="l">Critical</div></div>
<div class="mc high"><div class="n">{s.high}</div><div class="l">High</div></div>
<div class="mc medium"><div class="n">{s.medium}</div><div class="l">Medium</div></div>
<div class="mc low"><div class="n">{s.low}</div><div class="l">Low</div></div>
<div class="mc info"><div class="n">{s.info}</div><div class="l">Info</div></div>
</div>
{ai_html}
<h2>Vulnerability Findings ({len(self._findings)})</h2>
<div class="cgroup"><label>Confidence</label>
<button class="cbtn active" onclick="filterConf('all',this)">All ({len(self._findings)})</button>
<button class="cbtn" onclick="filterConf('high',this)">Confirmed only ({high_conf_count})</button>
<button class="cbtn" onclick="filterConf('not-low',this)">Hide low-confidence</button></div>
<div class="filter">
<button class="fbtn active" onclick="filterSev('all',this)">All severities</button>
<button class="fbtn" onclick="filterSev('critical',this)">Critical</button><button class="fbtn" onclick="filterSev('high',this)">High</button>
<button class="fbtn" onclick="filterSev('medium',this)">Medium</button><button class="fbtn" onclick="filterSev('low',this)">Low</button>
<button class="fbtn" onclick="filterSev('info',this)">Info</button>
<input type="text" placeholder="Search findings..." oninput="searchV(this.value)" /></div>
<table><thead><tr><th>Severity</th><th>Finding</th><th>URL</th><th>Confidence</th><th>Scanner</th></tr></thead><tbody id="vtb">{rows}</tbody></table>
<p id="noResults" style="display:none;padding:24px;text-align:center;color:#64748b;font-size:12px">No findings match the current filter.</p>
<div class="footer">Generated by Wardyn &mdash; CONFIDENTIAL &mdash; Authorized security testing only</div>
<script>
let _sev='all',_conf='all',_q='';
function _apply(){{let visible=0;document.querySelectorAll('.vrow').forEach(r=>{{
const sev=r.dataset.sev,conf=r.dataset.conf||'medium',txt=r.textContent.toLowerCase();
const show=(_sev==='all'||sev===_sev)&&(_conf==='all'||(_conf==='high'&&conf==='high')||(_conf==='not-low'&&conf!=='low'))&&(!_q||txt.includes(_q));
r.style.display=show?'':'none';r.nextElementSibling.style.display=show?'':'none';if(show)visible++;}});
document.getElementById('noResults').style.display=visible?'none':'block';}}
function filterSev(s,b){{_sev=s;document.querySelectorAll('.fbtn').forEach(x=>x.classList.remove('active'));b.classList.add('active');_apply();}}
function filterConf(c,b){{_conf=c;document.querySelectorAll('.cbtn').forEach(x=>x.classList.remove('active'));b.classList.add('active');_apply();}}
function searchV(q){{_q=q.toLowerCase();_apply();}}
</script></body></html>"""
        with open(filepath, "w", encoding="utf-8") as fh:
            fh.write(html)
        _restrict_file(filepath)
        logger.info(f"[report] HTML saved: {filepath}")
        return str(filepath)

    def generate_pdf(self, snapshot: bool = False) -> str:
        """Generate the PDF. ``snapshot=True`` writes an immutable versioned file."""
        path = self.output_path(snapshot=snapshot)
        doc = ReportDocTemplate(
            str(path),
            self.options,
            self._styles,
            rightMargin=18 * mm,
            leftMargin=18 * mm,
            topMargin=18 * mm,
            bottomMargin=18 * mm,
        )
        toc = make_toc(self._styles)
        self._toc = toc

        def story_factory(active_doc):
            return self._build_story(toc)

        doc.build_snapshot(story_factory, path, toc)
        _restrict_file(path)
        logger.info(
            f"[report] PDF saved: {path} (type={self.options.report_type.value})"
        )
        return str(path)

    def generate_pdf_snapshot(self) -> str:
        return self.generate_pdf(snapshot=True)

    def publish_latest(self, snapshot_path: str | Path) -> str:
        """Copy a generated snapshot to the canonical path used by /pdf."""
        import shutil

        target = self.output_path(snapshot=False)
        shutil.copyfile(str(snapshot_path), str(target))
        _restrict_file(target)
        return str(target)

    def output_path(self, snapshot: bool = False) -> Path:
        if not snapshot:
            return self.data_dir / f"report_{self.report.scan_id}.pdf"
        stamp = (
            self._generated_at.replace(":", "").replace(" ", "T").replace(" UTC", "Z")
        )
        import uuid

        return self.data_dir / (
            f"report_{self.report.scan_id}_{self.options.version}_"
            f"{stamp}_{self.options.options_fingerprint()}_{uuid.uuid4().hex[:6]}.pdf"
        )

    # ── Selection / helpers ─────────────────────────────────────────

    def _select_findings(self) -> list[Vulnerability]:
        findings = list(self.report.vulnerabilities)
        if self.options.finding_ids:
            wanted = set(self.options.finding_ids)
            selected = [v for v in findings if v.vuln_id in wanted]
            return C.sorted_findings(selected)
        return C.sorted_findings(findings)

    def _esc(self, text: object, max_len: int = 0) -> str:
        return C.esc(text, max_len)

    def _h1(self, text: str):
        return Paragraph(text, self._styles["h1"])

    def _h2(self, text: str):
        return Paragraph(text, self._styles["h2"])

    def _h3(self, text: str):
        return Paragraph(text, self._styles["h3"])

    def _p(self, text: str):
        return Paragraph(text, self._styles["body"])

    def _small(self, text: str):
        return Paragraph(text, self._styles["small"])

    def _bullet(self, text: str):
        return Paragraph(f"• {text}", self._styles["bullet"])

    def _spacer(self, height: float = 3):
        return Spacer(1, height * mm)

    def _divider(self, el: list) -> None:
        t = Table([[""]], colWidths=[CONTENT_W], rowHeights=[0.6])
        t.setStyle(TableStyle([("LINEABOVE", (0, 0), (-1, 0), 0.6, LINE)]))
        el.append(t)

    def _table(
        self,
        rows: list[list],
        widths: list[float] | None = None,
        header: bool = True,
        font_size: float = 8,
    ) -> Table:
        if widths is None:
            widths = [CONTENT_W / len(rows[0])] * len(rows[0])
        cells = []
        for r_idx, row in enumerate(rows):
            cells.append(
                [
                    (
                        cell
                        if isinstance(cell, Paragraph)
                        else Paragraph(
                            str(cell) if cell not in (None, "") else "—",
                            ParagraphStyle(
                                f"cell_{r_idx}_{c_idx}",
                                parent=self._styles["small"],
                                fontName=(
                                    "Helvetica-Bold"
                                    if (header and r_idx == 0)
                                    else "Helvetica"
                                ),
                                fontSize=(
                                    font_size
                                    if not (header and r_idx == 0)
                                    else font_size + 0.4
                                ),
                                leading=font_size + 3,
                                textColor=(
                                    NAVY
                                    if (header and r_idx == 0)
                                    else colors.HexColor("#1B2A36")
                                ),
                            ),
                        )
                    )
                    for c_idx, cell in enumerate(row)
                ]
            )
        t = Table(cells, colWidths=widths, repeatRows=1 if header else 0, hAlign="LEFT")
        style = [
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("GRID", (0, 0), (-1, -1), 0.35, LINE),
            ("TOPPADDING", (0, 0), (-1, -1), 3),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
            ("LEFTPADDING", (0, 0), (-1, -1), 5),
            ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ]
        if header:
            style += [
                ("BACKGROUND", (0, 0), (-1, 0), NAVY_2),
                ("TEXTCOLOR", (0, 0), (-1, 0), WHITE),
            ]
            for idx in range(1, len(rows)):
                if idx % 2 == 0:
                    style.append(("BACKGROUND", (0, idx), (-1, idx), PAPER_ALT))
        else:
            for idx in range(len(rows)):
                if idx % 2 == 0:
                    style.append(("BACKGROUND", (0, idx), (-1, idx), PAPER_ALT))
        t.setStyle(TableStyle(style))
        return t

    def _kv_table(
        self, pairs: list[tuple[str, object]], widths=(45 * mm, CONTENT_W - 45 * mm)
    ):
        rows = [["Field", "Value"]] + [
            [k, v if v not in (None, "", [], {}) else C.NOT_RECORDED] for k, v in pairs
        ]
        return self._table(rows, widths=list(widths))

    def _section(self, el: list, title: str, *flowables) -> None:
        el.append(self._h1(title))
        for item in flowables:
            el.append(item)
        el.append(PageBreak())

    # ── 1. Cover ────────────────────────────────────────────────────

    def _cover(self, el: list) -> None:
        logo_path = decode_logo(self.options, self.data_dir)
        if logo_path:
            logo_img = Image(str(logo_path))
            max_w = 45 * mm
            scale = min(max_w / logo_img.imageWidth, 28 * mm / logo_img.imageHeight)
            logo_img.drawWidth = logo_img.imageWidth * scale
            logo_img.drawHeight = logo_img.imageHeight * scale
            el.append(logo_img)
        else:
            mark = Table([["WARDYN"]], colWidths=[45 * mm], rowHeights=[14 * mm])
            mark.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, -1), CYAN),
                        ("TEXTCOLOR", (0, 0), (-1, -1), NAVY),
                        ("FONTNAME", (0, 0), (-1, -1), "Helvetica-Bold"),
                        ("FONTSIZE", (0, 0), (-1, -1), 12),
                        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                    ]
                )
            )
            el.append(mark)
        el.append(self._spacer(14))

        cover_title = Paragraph(self._esc(self.options.title), self._styles["title"])
        el.append(cover_title)
        el.append(
            Paragraph("CONFIDENTIAL SECURITY ASSESSMENT", self._styles["subtitle"])
        )
        self._divider(el)
        el.append(self._spacer(4))

        client = (
            self.options.client_name
            or self.report.client_name
            or "Not recorded in assessment records"
        )
        app = (
            self.options.application_name
            or self.report.application_name
            or "Not recorded in assessment records"
        )
        period = (
            self.options.assessment_period
            or self.report.assessment_period
            or f"{self.report.scan_start[:10]}"
            + (f" – {self.report.scan_end[:10]}" if self.report.scan_end else "")
        )
        meta_rows = [
            ["Client organization", C.esc(client, 180)],
            ["Application", C.esc(app, 180)],
            ["Application URL", C.esc(self.report.target_url, 180)],
            [
                "Assessment type",
                C.esc(
                    self.report.assessment_type or self.options.report_type.value, 180
                ),
            ],
            ["Assessment period", C.esc(period, 180)],
            ["Report generated", self._generated_at],
            ["Report version", self.options.version],
            [
                "Prepared by",
                C.esc(
                    self.options.prepared_by or self.report.prepared_by or "Wardyn", 180
                ),
            ],
            ["Report ID", C.esc(self.report.scan_id)],
            ["Classification", "CONFIDENTIAL — restricted to authorized recipients"],
        ]
        t = Table(
            [
                [
                    Paragraph(f"<b>{C.esc(k)}</b>", self._styles["cover_meta"]),
                    Paragraph(v, self._styles["cover_meta"]),
                ]
                for k, v in meta_rows
            ],
            colWidths=[52 * mm, CONTENT_W - 52 * mm],
            hAlign="LEFT",
        )
        t.setStyle(
            TableStyle(
                [
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LINEBELOW", (0, 0), (-1, -2), 0.3, colors.HexColor("#33506A")),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        el.append(t)
        el.append(self._spacer(12))
        el.append(
            Paragraph(
                "This document contains sensitive security information. Distribution, copying "
                "and retention are restricted to personnel with a legitimate need to know.",
                self._styles["confidential"],
            )
        )
        el.append(NextPageTemplate("content"))
        el.append(PageBreak())

    # ── 2. Document control ─────────────────────────────────────────

    def _document_control(self, el: list) -> None:
        rows = [
            ["Report ID", self.report.scan_id],
            ["Version", self.options.version],
            [
                "Prepared by",
                C.esc(self.options.prepared_by or self.report.prepared_by or "Wardyn"),
            ],
            [
                "Reviewed by",
                C.available(self.options.reviewed_by or self.report.reviewed_by),
            ],
            [
                "Approved by",
                C.available(self.options.approved_by or self.report.approved_by),
            ],
            [
                "Assessment date",
                self.report.scan_start[:19].replace("T", " ") or C.NOT_RECORDED,
            ],
            ["Report date", self._generated_at],
            ["Document classification", "CONFIDENTIAL"],
            ["Report template", C.esc(self.options.template)],
            [
                "Report scope",
                f"{len(self._findings)} of {len(self.report.vulnerabilities)} recorded findings included",
            ],
        ]
        version_history = [
            ["Version", "Date", "Summary", "Author"],
            [
                self.options.version,
                self._generated_at,
                "Initial report generation",
                C.esc(self.options.prepared_by or "Wardyn"),
            ],
        ]
        self._section(
            el,
            "2. Document Control",
            self._kv_table([(k, v) for k, v in rows]),
            self._spacer(4),
            self._h2("Version history"),
            self._table(
                version_history, [24 * mm, 42 * mm, 70 * mm, CONTENT_W - 136 * mm]
            ),
            self._small(
                "No prior versions were recorded in the assessment data for this report ID."
            ),
        )

    # ── 3. Confidentiality ─────────────────────────────────────────

    def _confidentiality(self, el: list) -> None:
        paragraphs = [
            "This report and all accompanying evidence are confidential and were prepared "
            "solely for the authorized recipient named in the cover page. They contain "
            "details of security weaknesses that could be used to compromise the target "
            "application if disclosed to unauthorized parties.",
            "Authorized use: the recipient may use this document only to assess, remediate "
            "and manage the reported security issues for the assessed application. Any "
            " redistribution, publication or use for testing against systems other than "
            "the authorized target is prohibited.",
            "Handling: store the report and evidence in access-controlled systems, limit "
            "distribution to personnel with a need to know, and remove it from records "
            "when retention is no longer required by policy or regulation.",
            "Evidence integrity: evidence references and hashes, where recorded, are "
            "reproduced from the assessment records. The report generator does not create "
            "or alter evidence and does not claim exploitation that was not recorded.",
        ]
        self._section(
            el, "3. Confidentiality Statement", *[self._p(p) for p in paragraphs]
        )

    # ── 4. Executive summary ───────────────────────────────────────

    def _executive_summary(self, el: list) -> None:
        overview = C.executive_overview(self.report, self.options)
        block: list = [
            self._h2("Assessment objective"),
            self._p(overview["objective"]),
            self._h2("Application overview"),
            self._p(overview["overview"]),
            self._h2("Overall security observations"),
            self._p(overview["observations"]),
            self._h2("Major vulnerabilities and critical business risks"),
        ]
        if self._findings:
            for v in C.sorted_findings(self._findings)[:8]:
                c = SEV_COLORS.get(C.sev_of(v), colors.black)
                block.append(
                    Paragraph(
                        f'<font color="{c.hexval()}"><b>[{C.sev_of(v).upper()}]</b></font> '
                        f"{C.esc(v.name, 120)} — {C.esc(v.url, 90)}",
                        self._styles["bullet"],
                    )
                )
        else:
            block.append(self._p("No findings were recorded for this assessment."))
        block += [
            self._h2("Important remediation recommendations"),
            self._p(overview["recommendations"]),
            self._h2("Overall security posture"),
            self._p(overview["posture_text"]),
            self._spacer(3),
            severity_chart(
                {
                    sev: sum(1 for v in self._findings if C.sev_of(v) == sev)
                    for sev in SEV_ORDER
                }
            ),
            self._small("Figure 1 — Severity distribution from recorded findings."),
        ]
        self._section(el, "4. Executive Summary", *block)

    # ── 5. Scope ────────────────────────────────────────────────────

    def _scope(self, el: list) -> None:
        cr = self.report.crawl_result
        period = (
            self.options.assessment_period
            or self.report.assessment_period
            or (
                self.report.scan_start[:19].replace("T", " ")
                + (
                    f" – {self.report.scan_end[:19].replace('T', ' ')}"
                    if self.report.scan_end
                    else " – not recorded"
                )
            )
        )
        rows = [
            ["Target application", C.esc(self.report.target_url)],
            [
                "Application name",
                C.available(
                    self.options.application_name or self.report.application_name
                ),
            ],
            ["Assessment environment", C.available(self.report.testing_environment)],
            ["Testing period", C.esc(period)],
            [
                "Application roles tested",
                (
                    ", ".join(self.report.roles_tested)
                    if self.report.roles_tested
                    else C.NOT_RECORDED
                ),
            ],
            [
                "Authorization context",
                "Scan authorization attestation is tracked in the assessment records; "
                "the report generator does not assert authorization beyond that record.",
            ],
            [
                "Excluded components",
                (
                    ", ".join(self.report.excluded_components)
                    if self.report.excluded_components
                    else C.NOT_RECORDED
                ),
            ],
        ]
        block: list = [
            self._kv_table(
                [(k, v) for k, v in rows], widths=[48 * mm, CONTENT_W - 48 * mm]
            )
        ]
        block.append(self._h2("In-scope URLs and assets"))
        if cr and cr.discovered_urls:
            block.append(
                self._p(
                    f"{len(cr.discovered_urls)} URLs were discovered during the assessment. "
                    f"The first 25 are listed below."
                )
            )
            for url in cr.discovered_urls[:25]:
                block.append(Paragraph(C.esc(url, 180), self._styles["code"]))
        else:
            block.append(
                self._p("No discovered URL inventory was recorded for this assessment.")
            )
        block.append(self._h2("Assessment limitations"))
        for text in [
            "Automated scanning does not replace manual testing of business logic or multi-step flows.",
            "Stored and second-order vulnerabilities may not be observable in automated responses.",
            "Authenticated coverage is limited to the roles and credentials recorded for the assessment.",
            "Scanner payloads may be blocked by protective controls, which can cause false negatives.",
            "Findings with no supporting response evidence remain unverified until manually retested.",
        ]:
            block.append(self._bullet(text))
        self._section(el, "5. Assessment Scope", *block)

    # ── 6. Methodology ─────────────────────────────────────────────

    def _methodology(self, el: list) -> None:
        categories = C.methodology_categories([v for v in self._findings])
        scanners = sorted(
            {(v.scanner or "unspecified scanner") for v in self._findings}
        )
        tools = [["Tool / component", "Evidence in records", "Use"]]
        if self.report.crawl_result:
            tools.append(
                ["Crawler", "Crawl result recorded", "Endpoint and form discovery"]
            )
        for scanner in scanners:
            tools.append(
                [
                    C.esc(scanner, 60),
                    "Scanner attribution on findings",
                    "Automated detection",
                ]
            )
        if self.report.ai_analysis:
            tools.append(
                [
                    "AI analysis",
                    "AI analysis record present",
                    "Correlation and narrative support (unverified)",
                ]
            )
        if len(tools) == 1:
            tools.append(
                [C.NOT_RECORDED, "No tool attribution recorded", C.NOT_RECORDED]
            )
        block: list = [
            self._p(
                "The categories below are listed only where the recorded scanner categories "
                "support them. Reference standards describe the testing approach; they do not "
                "imply certification or full standards conformance."
            ),
            self._h2("Testing categories supported by records"),
        ]
        block += [self._bullet(C.esc(c)) for c in categories]
        block += [
            self._h2("Referenced standards"),
            self._bullet(
                "OWASP Web Security Testing Guide (WSTG) — testing workflow reference"
            ),
            self._bullet(
                "OWASP Application Security Verification Standard (ASVS) — control reference"
            ),
            self._bullet("OWASP Top 10 — risk category reference"),
            self._bullet("MITRE CWE — weakness classification reference"),
            self._h2("Tools and components evidenced by the assessment records"),
            self._table(tools, [58 * mm, 62 * mm, CONTENT_W - 120 * mm]),
        ]
        self._section(el, "6. Methodology", *block)

    # ── 7. Risk rating methodology ─────────────────────────────────

    def _risk_methodology(self, el: list) -> None:
        versions = sorted(
            {
                C.cvss_version(v.cvss_vector)
                for v in self._findings
                if C.cvss_version(v.cvss_vector)
            }
        )
        version_text = (
            ", ".join(f"v{v}" for v in versions) if versions else "none recorded"
        )
        definitions = [
            [
                "Severity",
                "Definition used in this report",
                "Suggested remediation window",
            ],
            [
                "Critical",
                "Direct, low-effort compromise with major impact",
                "Immediate (24–48 hours)",
            ],
            [
                "High",
                "Serious weakness with meaningful impact or prerequisites",
                "Urgent (1–2 weeks)",
            ],
            [
                "Medium",
                "Important weakness with limited reach or impact",
                "Short-term (30 days)",
            ],
            ["Low", "Limited-impact weakness or hardening gap", "Planned (90 days)"],
            [
                "Informational",
                "Observation without demonstrated security impact",
                "Best effort",
            ],
        ]
        table = self._table(definitions, [30 * mm, 84 * mm, CONTENT_W - 114 * mm])
        block = [
            self._p(
                "Severity labels are reproduced from the assessment records. Where a CVSS "
                "vector is present, its version is shown with the score. This report does not "
                "generate new CVSS scores; findings without a recorded vector are marked as "
                "requiring assessment."
            ),
            self._p(
                f"CVSS versions present in the recorded vectors: {C.esc(version_text)}. "
                "CVSS v4.0 vectors are displayed when supplied; otherwise the recorded version "
                "(commonly v3.1) is displayed verbatim."
            ),
            table,
            self._h2("Confidence and validation"),
            self._bullet(
                "High confidence — strong automated signal, possibly with response evidence; manual validation is recorded only when present."
            ),
            self._bullet(
                "Medium confidence — moderate automated signal; treat as unverified until retested."
            ),
            self._bullet(
                "Low confidence — weak or heuristic signal; validate before acting on it."
            ),
            self._h2("Scoring rationale"),
            self._p(
                "The base scores recorded by the scanning engine are severity-derived and have "
                "not been independently recalculated with a validated CVSS calculator. Each "
                "finding repeats the exact recorded vector so a qualified assessor can verify "
                "or recalculate it."
            ),
        ]
        self._section(el, "7. Risk Rating Methodology", *block)

    # ── 8. Dashboard ───────────────────────────────────────────────

    def _dashboard(self, el: list) -> None:
        counts = {
            sev: sum(1 for v in self._findings if C.sev_of(v) == sev)
            for sev in SEV_ORDER
        }
        statuses = C.status_counts(self._findings)
        confirmed = sum(
            1
            for v in self._findings
            if C.confidence_label(v) == "high"
            and (v.evidence or v.raw_response_snippet)
        )
        needs_validation = sum(
            1
            for v in self._findings
            if C.confidence_label(v) != "high" or not v.validation_status
        )
        kpi = [
            ["Metric", "Value", "Basis"],
            [
                "Total findings",
                str(len(self._findings)),
                "Findings included in this report",
            ],
            ["Critical", str(counts["critical"]), "Recorded severity"],
            ["High", str(counts["high"]), "Recorded severity"],
            ["Medium", str(counts["medium"]), "Recorded severity"],
            ["Low", str(counts["low"]), "Recorded severity"],
            ["Informational", str(counts["info"]), "Recorded severity"],
            ["Confirmed", str(confirmed), "High confidence with response evidence"],
            [
                "False positives",
                "Not tracked",
                "No false-positive flag in assessment records",
            ],
            [
                "Requiring validation",
                str(needs_validation),
                "No manual validation status recorded",
            ],
            [
                "Fixed",
                str(statuses.get("fixed", 0) + statuses.get("closed", 0)),
                "Recorded remediation status",
            ],
            ["Open", str(statuses.get("open", 0)), "Recorded remediation status"],
            [
                "Risk accepted",
                str(statuses.get("risk-accepted", 0)),
                "Recorded remediation status",
            ],
        ]
        risk_rows = [(C.sev_of(v), C.confidence_label(v)) for v in self._findings]
        risk_counter = Counter(risk_rows)
        block = [
            self._p(
                "All figures below are computed from the findings included in this report."
            ),
            self._table(kpi, [56 * mm, 28 * mm, CONTENT_W - 84 * mm]),
            self._spacer(3),
            severity_chart(counts),
            self._small("Figure 2 — Severity distribution."),
            category_chart(
                Counter((v.category or "Uncategorized") for v in self._findings)
            ),
            self._small("Figure 3 — Finding categories."),
            remediation_chart(statuses),
            self._small("Figure 4 — Remediation progress."),
            risk_distribution_chart(list(risk_counter.items())),
            self._small(
                "Figure 5 — Risk distribution by recorded severity and confidence."
            ),
        ]
        self._section(el, "8. Vulnerability Dashboard", *block)

    # ── 9. Summary table ───────────────────────────────────────────

    def _summary_table(self, el: list) -> None:
        rows = [
            [
                "Finding ID",
                "Vulnerability",
                "Affected asset",
                "Severity",
                "CVSS",
                "Status",
            ]
        ]
        for v in C.sorted_findings(self._findings):
            score, _ = C.cvss_display(v)
            rows.append(
                [
                    C.esc(v.vuln_id),
                    C.esc(v.name, 90),
                    C.esc(v.url, 90),
                    C.sev_of(v).upper(),
                    C.esc(score, 40),
                    C.esc((v.remediation_status or "open").replace("-", " ").title()),
                ]
            )
        if len(rows) == 1:
            rows.append(["—", "No findings recorded", "—", "—", "—", "—"])
        widths = [20 * mm, 42 * mm, 38 * mm, 18 * mm, 20 * mm, CONTENT_W - 138 * mm]
        self._section(
            el,
            "9. Vulnerability Summary",
            self._p(f"{len(self._findings)} finding(s) included in this report."),
            self._table(rows, widths, font_size=7.6),
        )

    # ── 10. Detailed findings ──────────────────────────────────────

    def _findings_section(self, el: list) -> None:
        el.append(self._h1("10. Detailed Vulnerability Findings"))
        if not self._findings:
            el.append(self._p("No findings were included in this report."))
            el.append(PageBreak())
            return
        for idx, v in enumerate(C.sorted_findings(self._findings), 1):
            el.append(
                KeepTogether(
                    [
                        severity_badge_table(
                            C.sev_of(v), f"  V-{idx:02d}  {C.esc(v.name, 110)}"
                        ),
                        self._spacer(2),
                    ]
                )
            )
            score, vector = C.cvss_display(v)
            meta = [
                ["Property", "Value"],
                ["Finding ID", C.esc(v.vuln_id)],
                ["Vulnerability title", C.esc(v.name)],
                ["Severity", C.sev_of(v).upper()],
                ["CVSS score / version", C.esc(score)],
                ["CVSS vector", C.esc(vector)],
                ["CVSS scoring rationale", C.esc(C.cvss_rationale(v))],
                ["Confidence level", C.confidence_label(v).upper()],
                ["Validation status", C.validation_label(v)],
                ["CWE ID", C.available(v.cwe_id)],
                ["OWASP category", C.available(v.owasp_category)],
                ["Affected hostname", C.esc(self._hostname(v.url))],
                ["Affected URL", C.esc(v.url, 240)],
                ["HTTP method", C.available(v.method)],
                ["Affected parameter", C.available(v.parameter)],
                ["Application role", C.available(", ".join(self.report.roles_tested))],
                ["Detection source", C.available(v.scanner)],
                ["First detected", C.available(v.first_detected)],
                [
                    "Remediation status",
                    C.esc((v.remediation_status or "open").replace("-", " ").title()),
                ],
            ]
            el.append(self._table(meta, [45 * mm, CONTENT_W - 45 * mm], font_size=7.8))

            el.append(self._h3("A. Description"))
            desc = v.description or "No description was recorded for this finding."
            el.append(
                self._p(
                    C.redact(
                        desc.split("--- ATTACKER PERSPECTIVE ---")[0].strip(), 1800
                    )
                )
            )
            if "--- ATTACKER PERSPECTIVE ---" in desc:
                attacker = desc.split("--- ATTACKER PERSPECTIVE ---", 1)[1].strip()
                el.append(self._h3("Attacker perspective (recorded narrative)"))
                el.append(self._p(C.redact(attacker, 900)))

            el.append(self._h3("B. Technical Details"))
            for line in C.technical_details(v):
                el.append(self._bullet(C.esc(line, 700)))

            el.append(self._h3("C. Proof of Concept (sanitized)"))
            el.append(
                self._small(
                    "Authorized validation context only. Parameters and values are "
                    "redacted where they may contain credentials or tokens."
                )
            )
            evidences = self._evidence.get(v.vuln_id, [])
            poc_rows = [["Element", "Sanitized excerpt"]]
            if v.payload:
                poc_rows.append(["Validation payload", C.redact(v.payload, 600)])
            for item in evidences:
                poc_rows.append(
                    [f"{item.ref} — {item.description}", C.esc(item.text, 700)]
                )
            if len(poc_rows) == 1:
                poc_rows.append(
                    [
                        C.NOT_RECORDED,
                        "No request/response excerpt was recorded for this finding.",
                    ]
                )
            el.append(
                self._table(poc_rows, [45 * mm, CONTENT_W - 45 * mm], font_size=7.6)
            )

            el.append(self._h3("D. Evidence and Screenshots"))
            if evidences:
                e_rows = [["Evidence ID", "Description", "Timestamp", "SHA-256"]]
                for item in evidences:
                    e_rows.append(
                        [
                            C.esc(item.ref),
                            C.esc(item.description, 90),
                            C.esc(item.timestamp, 40),
                            C.esc(item.sha256, 32),
                        ]
                    )
                el.append(
                    self._table(
                        e_rows,
                        [32 * mm, 62 * mm, 38 * mm, CONTENT_W - 132 * mm],
                        font_size=7.2,
                    )
                )
                for item in evidences:
                    if item.image_path and item.image_path.is_file():
                        self._figure_no += 1
                        screenshot = Image(str(item.image_path))
                        max_w, max_h = CONTENT_W, 70 * mm
                        scale = min(
                            max_w / screenshot.imageWidth,
                            max_h / screenshot.imageHeight,
                            1.0,
                        )
                        screenshot.drawWidth = screenshot.imageWidth * scale
                        screenshot.drawHeight = screenshot.imageHeight * scale
                        el.append(
                            KeepTogether(
                                [
                                    screenshot,
                                    Paragraph(
                                        f"Figure {self._figure_no} — Evidence {item.ref} for finding "
                                        f"{v.vuln_id} ({C.esc(item.description, 60)}).",
                                        self._styles["caption"],
                                    ),
                                ]
                            )
                        )
            else:
                el.append(
                    self._p(
                        "No evidence was attached to this finding in the assessment records. "
                        "No screenshot or proof of exploitation is presented."
                    )
                )

            el.append(self._h3("E. Technical Impact"))
            el.append(
                self._p(
                    C.redact(
                        v.impact
                        or "Technical impact was not recorded for this finding.",
                        900,
                    )
                )
            )

            el.append(self._h3("F. Business Impact"))
            el.append(self._p(C.business_impact(v)))

            el.append(self._h3("G. Root Cause"))
            el.append(self._p(C.root_cause(v)))

            el.append(self._h3("H. Remediation Recommendations"))
            if v.recommendation:
                for line in v.recommendation.split("\n"):
                    line = line.strip()
                    if line:
                        el.append(self._bullet(C.redact(line, 500)))
            else:
                el.append(
                    self._p(
                        "No specific remediation was recorded. Restrict access to the "
                        "affected functionality where practical and have a qualified "
                        "engineer determine and implement the appropriate control."
                    )
                )
            el.append(
                self._bullet(
                    "Permanent fix: implement the recorded recommendation and add a "
                    "regression test in the affected code path."
                )
            )
            el.append(
                self._bullet(
                    "Recommended controls: validate input at trust boundaries, apply "
                    "context-aware output encoding, and enforce authorization on every "
                    "request that accesses or changes application state."
                )
            )
            el.append(
                self._bullet(
                    "Configuration: remove verbose diagnostics in production, retain "
                    "security headers, and keep frameworks and dependencies patched."
                )
            )

            el.append(self._h3("I. Developer Guidance"))
            framework, example = C.developer_guidance(v, self.report)
            el.append(
                self._small(
                    f"Technology basis: {C.esc(framework)}. "
                    "Code below is illustrative and must be adapted to the actual framework."
                )
            )
            el.append(Paragraph(C.esc(example), self._styles["code"]))

            el.append(self._h3("J. Retest Recommendations"))
            for text in [
                f"Verify that {C.esc(v.name, 100)} is no longer reproducible on {C.esc(v.url, 100)} "
                f"using the recorded method {C.esc(v.method)} and parameter {C.esc(v.parameter or 'n/a')}.",
                "Expected secure behavior: the original payload must be rejected, encoded or ignored, "
                "and the application must continue to enforce the relevant authorization control.",
                "Regression test: add an automated test that replays the sanitized request and asserts "
                "the secure response; include negative and authenticated-role cases where applicable.",
                "Evidence required for closure: sanitized request/response, retest date, tester identity "
                "and a recorded retest result of Pass. Findings are not marked fixed without this evidence.",
            ]:
                el.append(self._bullet(text))
            self._divider(el)
            el.append(self._spacer(3))
        el.append(PageBreak())

    # ── 11. Roadmap ────────────────────────────────────────────────

    def _roadmap(self, el: list) -> None:
        priority = {
            "critical": "P0",
            "high": "P1",
            "medium": "P2",
            "low": "P3",
            "info": "P4",
        }
        rows = [
            [
                "Finding ID",
                "Severity",
                "Recommended action",
                "Owner",
                "Priority",
                "Target",
                "Ticket",
                "Status",
            ]
        ]
        for v in C.sorted_findings(self._findings):
            action = (v.recommendation or "See detailed finding").split("\n")[0].strip()
            rows.append(
                [
                    C.esc(v.vuln_id),
                    C.sev_of(v).upper(),
                    C.esc(action, 140),
                    C.available(v.assigned_owner),
                    priority.get(C.sev_of(v), "P4"),
                    C.available(v.target_date),
                    C.available(v.ticket_reference),
                    C.esc((v.remediation_status or "open").replace("-", " ").title()),
                ]
            )
        if len(rows) == 1:
            rows.append(["—", "—", "No findings to remediate", "—", "—", "—", "—", "—"])
        widths = [
            20 * mm,
            18 * mm,
            50 * mm,
            20 * mm,
            12 * mm,
            18 * mm,
            16 * mm,
            CONTENT_W - 154 * mm,
        ]
        self._section(
            el,
            "11. Remediation Roadmap",
            self._p(
                "Owners, target dates and ticket references are shown only when they "
                "were recorded. Default status is Open; no finding is treated as fixed "
                "without a recorded retest."
            ),
            self._table(rows, widths, font_size=7.1),
        )

    # ── 12. Retesting ──────────────────────────────────────────────

    def _retesting(self, el: list) -> None:
        rows = [
            [
                "Finding",
                "Original evidence",
                "Remediated",
                "Retested",
                "Result",
                "Evidence",
                "Remaining risk",
                "Closure",
            ]
        ]
        recorded = 0
        for v in C.sorted_findings(self._findings):
            record = C.retest_for(self.report, v)
            if record:
                recorded += 1
                rows.append(
                    [
                        C.esc(v.vuln_id),
                        C.available(record.original_evidence_ref),
                        C.available(record.remediation_date),
                        C.available(record.retest_date),
                        C.esc(record.result.replace("-", " ").title()),
                        C.available(record.evidence_ref),
                        C.available(record.remaining_risk),
                        C.esc(record.closure_status.replace("-", " ").title()),
                    ]
                )
            else:
                items = self._evidence.get(v.vuln_id, [])
                rows.append(
                    [
                        C.esc(v.vuln_id),
                        C.esc(items[0].ref) if items else C.NOT_RECORDED,
                        C.available(
                            v.remediation_status
                            if v.remediation_status != "open"
                            else ""
                        ),
                        C.NOT_RECORDED,
                        "Not Retested",
                        C.NOT_RECORDED,
                        "Not assessed",
                        "Open",
                    ]
                )
        if len(rows) == 1:
            rows.append(["—", "—", "—", "—", "Not Retested", "—", "—", "—"])
        widths = [
            20 * mm,
            24 * mm,
            20 * mm,
            20 * mm,
            20 * mm,
            22 * mm,
            24 * mm,
            CONTENT_W - 150 * mm,
        ]
        self._section(
            el,
            "12. Retesting Results",
            self._p(
                f"{recorded} retest record(s) were present in the assessment data. "
                "Findings without a retest record are shown as Not Retested and must "
                "not be treated as remediated."
            ),
            self._table(rows, widths, font_size=7.0),
        )

    # ── 13. Conclusion ────────────────────────────────────────────

    def _conclusion(self, el: list) -> None:
        overview = C.executive_overview(self.report, self.options)
        s = self.report.severity_summary
        concluded = (
            f"The assessment recorded {len(self._findings)} finding(s), including "
            f"{s.critical} critical and {s.high} high severity item(s). {overview['posture_text']} "
            "Remediation should follow the prioritized roadmap, and every fix should be "
            "confirmed with a documented retest before closure."
        )
        self._section(
            el,
            "13. Conclusion",
            self._p(concluded),
            self._p(
                "This conclusion is limited to the findings and scope recorded in the "
                "assessment data and does not constitute a security certification."
            ),
        )

    # ── 14. Appendix ──────────────────────────────────────────────

    def _appendix(self, el: list) -> None:
        block: list = []
        block.append(self._h2("A. Evidence register"))
        e_rows = [
            [
                "Finding ID",
                "Evidence ID",
                "Description",
                "Timestamp",
                "SHA-256",
                "Screenshot",
            ]
        ]
        for v in C.sorted_findings(self._findings):
            items = self._evidence.get(v.vuln_id, [])
            if not items:
                e_rows.append(
                    [C.esc(v.vuln_id), "—", "No evidence attached", "—", "—", "No"]
                )
                continue
            for item in items:
                e_rows.append(
                    [
                        C.esc(v.vuln_id),
                        C.esc(item.ref),
                        C.esc(item.description, 80),
                        C.esc(item.timestamp, 30),
                        C.esc(item.sha256, 32),
                        "Yes" if item.image_path else "No",
                    ]
                )
        block.append(
            self._table(
                e_rows,
                [20 * mm, 26 * mm, 42 * mm, 24 * mm, 30 * mm, CONTENT_W - 142 * mm],
                font_size=7.0,
            )
        )

        block.append(self._h2("B. Tools and standards"))
        scanners = sorted({v.scanner for v in self._findings if v.scanner})
        block.append(
            self._p(
                "Scanner attribution recorded: "
                + (C.esc(", ".join(scanners)) if scanners else C.NOT_RECORDED)
            )
        )
        for label, url in C.REFERENCE_LINKS:
            block.append(
                Paragraph(
                    f'<link href="{url}" color="#0066CC">{C.esc(label)}</link> — {C.esc(url)}',
                    self._styles["small"],
                )
            )

        block.append(self._h2("C. CWE and OWASP references by finding"))
        ref_rows = [["Finding ID", "CWE", "OWASP", "Reference links"]]
        for v in C.sorted_findings(self._findings):
            refs = C.references_for(v)
            ref_rows.append(
                [
                    C.esc(v.vuln_id),
                    C.available(v.cwe_id),
                    C.available(v.owasp_category),
                    ", ".join(
                        f'<link href="{url}" color="#0066CC">{C.esc(label)}</link>'
                        for label, url in refs
                    )
                    or C.NOT_RECORDED,
                ]
            )
        block.append(
            self._table(
                ref_rows,
                [24 * mm, 22 * mm, 64 * mm, CONTENT_W - 110 * mm],
                font_size=7.2,
            )
        )

        block.append(self._h2("D. Approval and sign-off"))
        sign_rows = [
            ["Role", "Name", "Date", "Signature / status"],
            [
                "Prepared by",
                C.esc(self.options.prepared_by or self.report.prepared_by or "Wardyn"),
                self._generated_at,
                "Generated",
            ],
            [
                "Reviewed by",
                C.available(self.options.reviewed_by or self.report.reviewed_by),
                "—",
                "Not recorded",
            ],
            [
                "Approved by",
                C.available(self.options.approved_by or self.report.approved_by),
                "—",
                "Not recorded",
            ],
        ]
        block.append(
            self._table(sign_rows, [30 * mm, 55 * mm, 42 * mm, CONTENT_W - 127 * mm])
        )

        ai = self.report.ai_analysis
        if ai and self.options.include_ai_analysis:
            block.append(self._h2("E. AI-assisted content status"))
            status = self.options.ai_review_status.value
            block.append(
                self._p(
                    f"AI-generated narrative is stored separately from scanner findings. Review status "
                    f"for this report: {C.esc(status.upper())}. "
                    + (
                        "It is provided for analyst consideration and must not be treated as verified "
                        "until approved by a human reviewer."
                        if status != "approved"
                        else "It was marked approved by the report requester; scanner facts remain the source "
                        "of truth for URLs, evidence and scores."
                    )
                )
            )
            if ai.summary:
                block.append(self._small(C.esc(ai.summary, 1200)))

        self._section(el, "14. Appendix", *block)

    # ── Compliance (complete report) ───────────────────────────────

    def _compliance(self, el: list) -> None:
        cats = sorted({v.owasp_category for v in self._findings if v.owasp_category})
        rows = [["OWASP category", "PCI DSS 4.0", "SOC 2", "GDPR", "ISO 27001"]]
        for cat in cats:
            mapping = COMPLIANCE_MAP.get(cat, {})
            rows.append(
                [C.esc(cat, 90)]
                + [
                    C.available(mapping.get(k))
                    for k in ("PCI DSS 4.0", "SOC 2", "GDPR", "ISO 27001")
                ]
            )
        if len(rows) == 1:
            rows.append([C.NOT_RECORDED, "—", "—", "—", "—"])
        self._section(
            el,
            "15. Compliance Mapping (supplementary)",
            self._p(
                "Mappings are indicative and reproduced from static category references; "
                "they are not a compliance certification."
            ),
            self._table(
                rows,
                [56 * mm, 30 * mm, 30 * mm, 28 * mm, CONTENT_W - 144 * mm],
                font_size=7.2,
            ),
        )

    # ── Story assembly ─────────────────────────────────────────────

    def _build_story(self, toc):
        el: list = []
        self._cover(el)
        el.append(toc)
        el.append(PageBreak())

        self._document_control(el)
        self._confidentiality(el)
        self._executive_summary(el)

        rtype = self.options.report_type
        if rtype in (ReportType.FULL, ReportType.COMPLETE, ReportType.EXECUTIVE):
            self._scope(el)
            self._methodology(el)
            self._risk_methodology(el)
        self._dashboard(el)
        self._summary_table(el)
        if rtype in (ReportType.FULL, ReportType.COMPLETE, ReportType.REMEDIATION):
            self._findings_section(el)
        self._roadmap(el)
        if self.options.include_retest:
            self._retesting(el)
        self._conclusion(el)
        self._appendix(el)
        if rtype == ReportType.COMPLETE:
            self._compliance(el)

        el.append(Spacer(1, 8 * mm))
        el.append(
            Paragraph(
                "END OF REPORT — CONFIDENTIAL",
                ParagraphStyle(
                    "WEnd",
                    parent=self._styles["body"],
                    alignment=1,
                    fontSize=9,
                    textColor=NAVY,
                    spaceBefore=6 * mm,
                ),
            )
        )
        return el

    @staticmethod
    def _hostname(url: str) -> str:
        from urllib.parse import urlparse

        try:
            return urlparse(url).hostname or C.NOT_RECORDED
        except ValueError:
            return C.esc(url, 120)
