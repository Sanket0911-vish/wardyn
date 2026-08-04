"""
Wardyn - Professional VAPT Report Generator

Produces industry-standard VAPT reports with:
 1. Cover Page
 2. Document Control (confidentiality, version, assessor)
 3. Table of Contents
 4. Executive Summary (risk rating, severity chart, key findings)
 5. Scope & Methodology (target, tools, approach, limitations)
 6. OWASP Top 10 Coverage Matrix
 7. Vulnerability Findings (each with CVSS, CWE, OWASP, PoC, remediation)
 8. AI Pentester Analysis (attacker narrative, attack chains, quick wins)
 9. Remediation Roadmap (Immediate / Short-term / Long-term)
10. Compliance Mapping (PCI DSS, SOC 2, GDPR, ISO 27001)
11. Technical Appendix (crawl data, tool output, scan config)
12. Disclaimer & Confidentiality Notice

Output: JSON + PDF
"""

from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from loguru import logger
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.graphics.shapes import Drawing, Rect, String, Polygon, Circle, PolyLine
from reportlab.graphics import renderPDF
from reportlab.platypus import (
    Image,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from backend.models import ScanReport, Vulnerability

# ── Constants ──────────────────────────────────────────────────────

DATA_DIR = Path(__file__).resolve().parent.parent.parent / "data"

SEV_COLORS = {
    "critical": colors.HexColor("#b71c1c"),
    "high": colors.HexColor("#d84315"),
    "medium": colors.HexColor("#ef6c00"),
    "low": colors.HexColor("#1565c0"),
    "info": colors.HexColor("#616161"),
}

SEV_BG = {
    "critical": colors.HexColor("#ffebee"),
    "high": colors.HexColor("#fbe9e7"),
    "medium": colors.HexColor("#fff3e0"),
    "low": colors.HexColor("#e3f2fd"),
    "info": colors.HexColor("#f5f5f5"),
}

BRAND_DARK = colors.HexColor("#0d1b2a")
BRAND_MID = colors.HexColor("#1b263b")
BRAND_ACCENT = colors.HexColor("#415a77")
BRAND_LIGHT = colors.HexColor("#778da9")
TABLE_HEADER_BG = colors.HexColor("#1b263b")
TABLE_HEADER_FG = colors.white
TABLE_ALT_ROW = colors.HexColor("#f8f9fa")
DIVIDER = colors.HexColor("#dee2e6")

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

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


class ReportGenerator:
    """Generates professional VAPT reports (JSON + PDF)."""

    def __init__(self, report: ScanReport) -> None:
        self.report = report
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        self._styles = self._build_styles()

    # ── JSON ───────────────────────────────────────────────────────

    def generate_json(self) -> str:
        filename = f"report_{self.report.scan_id}.json"
        filepath = DATA_DIR / filename
        report_dict = self.report.model_dump(mode="json")
        with open(filepath, "w") as f:
            json.dump(report_dict, f, indent=2, default=str)
        logger.info(f"[report] JSON saved: {filepath}")
        return str(filepath)

    # ── HTML (interactive) ─────────────────────────────────────────

    def generate_html(self) -> str:
        filename = f"report_{self.report.scan_id}.html"
        filepath = DATA_DIR / filename
        r = self.report
        s = r.severity_summary
        e = self._esc

        sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        sorted_v = sorted(r.vulnerabilities, key=lambda v: sev_order.get(v.severity, 5))

        # Count for the "confirmed-only" badge in the filter bar
        high_conf_count = sum(1 for v in sorted_v if (v.confidence or "medium").lower() == "high")

        vuln_rows = ""
        for v in sorted_v:
            conf = (v.confidence or "medium").lower()
            vuln_rows += f"""<tr class="vrow" data-sev="{v.severity}" data-conf="{conf}" onclick="this.nextElementSibling.classList.toggle('open')">
<td><span class="pill {v.severity}">{v.severity.upper()}</span></td>
<td><b>{e(v.name)}</b>{'<br><small>'+e(v.owasp_category)+'</small>' if v.owasp_category else ''}</td>
<td class="mono">{e(v.url)}</td>
<td><span class="conf conf-{conf}">{conf.upper()}</span></td>
<td>{e(v.scanner)}</td></tr>
<tr class="detail"><td colspan="5"><div>
{'<p><b>CVSS:</b> '+str(v.cvss_score)+' ('+e(v.cvss_vector)+')</p>' if v.cvss_score else ''}
{'<p><b>CWE:</b> '+e(v.cwe_id)+'</p>' if v.cwe_id else ''}
{'<p><b>Parameter:</b> '+e(v.parameter)+'</p>' if v.parameter else ''}
{'<p><b>Payload:</b> <code>'+e(v.payload)+'</code></p>' if v.payload else ''}
{'<p><b>Evidence:</b> <code>'+e(v.evidence)+'</code></p>' if v.evidence else ''}
<p><b>Description:</b> {e(v.description[:800])}</p>
{'<p><b>Impact:</b> '+e(v.impact[:500])+'</p>' if v.impact else ''}
{'<p><b>Recommendation:</b> '+e(v.recommendation[:500])+'</p>' if v.recommendation else ''}
</div></td></tr>"""

        ai_html = ""
        if r.ai_analysis and r.ai_analysis.summary:
            ai = r.ai_analysis
            ai_html = f"""<div class="ai-section">
<h2>AI Pentester Analysis</h2>
<span class="pill {ai.risk_rating.lower()}" style="margin-bottom:12px;display:inline-block">{ai.risk_rating} Risk</span>
<p>{e(ai.summary)}</p>
{'<h3>Attacker Narrative</h3><blockquote>'+e(ai.attacker_narrative)+'</blockquote>' if ai.attacker_narrative else ''}
{'<h3>Attack Chains</h3><ul>'+''.join('<li>'+e(c)+'</li>' for c in ai.attack_chains)+'</ul>' if ai.attack_chains else ''}
{'<h3>Quick Wins</h3><ul>'+''.join('<li class="green">'+e(w)+'</li>' for w in ai.quick_wins)+'</ul>' if ai.quick_wins else ''}
</div>"""

        html = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>Wardyn Report — {e(r.target_url)}</title>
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
.green{{color:#22c55e}}
.ai-section{{background:#1e293b;border:1px solid #334155;border-radius:12px;padding:24px;margin-bottom:24px}}
.filter{{margin-bottom:16px;display:flex;gap:8px;flex-wrap:wrap}}
.fbtn{{padding:6px 14px;border:1px solid #334155;background:transparent;border-radius:6px;color:#94a3b8;font-size:11px;cursor:pointer}}
.fbtn:hover,.fbtn.active{{border-color:#2563eb;color:#3b82f6;background:rgba(37,99,235,.08)}}
.conf{{display:inline-block;padding:2px 8px;border-radius:6px;font-size:10px;font-weight:700;letter-spacing:.4px}}
.conf-high{{background:rgba(16,185,129,.12);color:#10b981;border:1px solid rgba(16,185,129,.3)}}
.conf-medium{{background:rgba(100,116,139,.12);color:#94a3b8;border:1px solid rgba(100,116,139,.3)}}
.conf-low{{background:rgba(245,158,11,.1);color:#f59e0b;border:1px solid rgba(245,158,11,.3)}}
.cgroup{{display:flex;gap:8px;align-items:center;margin-bottom:8px;padding-bottom:10px;border-bottom:1px solid #1e293b}}
.cgroup label{{font-size:10px;color:#64748b;text-transform:uppercase;letter-spacing:1px;margin-right:4px}}
.cbtn{{padding:5px 12px;border:1px solid #334155;background:transparent;border-radius:6px;color:#94a3b8;font-size:11px;cursor:pointer}}
.cbtn.active{{border-color:#10b981;color:#10b981;background:rgba(16,185,129,.08)}}
input[type=text]{{padding:8px 12px;background:#1e293b;border:1px solid #334155;border-radius:6px;color:#e2e8f0;font-size:12px;width:250px;outline:none}}
input:focus{{border-color:#2563eb}}
.footer{{margin-top:32px;font-size:11px;color:#475569;text-align:center}}
.report-header{{display:flex;align-items:center;gap:16px;margin-bottom:16px}}
.report-header svg{{width:64px;height:64px;flex-shrink:0}}
.report-header h1{{margin:0;font-size:28px;font-weight:800;letter-spacing:-0.5px}}
.report-header h1 span{{background:linear-gradient(135deg,#60a5fa,#a78bfa);-webkit-background-clip:text;-webkit-text-fill-color:transparent}}
.report-header .subtitle{{font-size:12px;color:#64748b;margin-top:4px}}
@media print{{body{{background:white;color:#111;padding:16px}}.mc{{border:1px solid #ddd}}th{{background:#f5f5f5;color:#333}}td{{border-color:#eee}}blockquote{{border-color:#f97316}}}}
</style></head><body>
<div class="report-header">
<svg viewBox="0 0 240 240" width="48" height="48" xmlns="http://www.w3.org/2000/svg">
<polygon points="60,20 180,20 220,60 220,180 180,220 60,220 20,180 20,60" fill="#1E1147"/>
<polygon points="68,34 172,34 206,68 206,172 172,206 68,206 34,172 34,68" fill="#5B3DE0"/>
<polygon points="68,34 172,34 120,95" fill="#A78BFA"/>
<circle cx="206" cy="68" r="6" fill="#A78BFA"/>
<path d="M97,108 L97,86 Q97,54 120,54 Q143,54 143,86 L143,108" fill="none" stroke="#F3EEFF" stroke-width="17" stroke-linecap="round"/>
<rect x="82" y="100" width="76" height="64" rx="12" fill="#F3EEFF"/>
<path d="M90,108 L103,150 L120,124 L137,150 L150,108" fill="none" stroke="#5B3DE0" stroke-width="13" stroke-linecap="round" stroke-linejoin="round"/>
</svg>
<div>
<h1>Wardyn Security Report</h1>
<div class="subtitle">AI-Powered Vulnerability Assessment &amp; Penetration Testing</div>
</div>
</div>
<div class="meta">Target: {e(r.target_url)} &nbsp;|&nbsp; Scan ID: {r.scan_id} &nbsp;|&nbsp; Date: {r.scan_start[:10]} &nbsp;|&nbsp; Status: {r.status.value}</div>

<div class="metrics">
<div class="mc critical"><div class="n">{s.critical}</div><div class="l">Critical</div></div>
<div class="mc high"><div class="n">{s.high}</div><div class="l">High</div></div>
<div class="mc medium"><div class="n">{s.medium}</div><div class="l">Medium</div></div>
<div class="mc low"><div class="n">{s.low}</div><div class="l">Low</div></div>
<div class="mc info"><div class="n">{s.info}</div><div class="l">Info</div></div>
</div>

{ai_html}

<h2>Vulnerability Findings ({len(r.vulnerabilities)})</h2>
<div class="cgroup">
<label>Confidence</label>
<button class="cbtn active" onclick="filterConf('all',this)">All ({len(r.vulnerabilities)})</button>
<button class="cbtn" onclick="filterConf('high',this)">Confirmed only ({high_conf_count})</button>
<button class="cbtn" onclick="filterConf('not-low',this)">Hide low-confidence</button>
</div>
<div class="filter">
<button class="fbtn active" onclick="filterSev('all',this)">All severities</button>
<button class="fbtn" onclick="filterSev('critical',this)">Critical</button>
<button class="fbtn" onclick="filterSev('high',this)">High</button>
<button class="fbtn" onclick="filterSev('medium',this)">Medium</button>
<button class="fbtn" onclick="filterSev('low',this)">Low</button>
<button class="fbtn" onclick="filterSev('info',this)">Info</button>
<input type="text" placeholder="Search findings..." oninput="searchV(this.value)" />
</div>
<table><thead><tr><th>Severity</th><th>Finding</th><th>URL</th><th>Confidence</th><th>Scanner</th></tr></thead>
<tbody id="vtb">{vuln_rows}</tbody></table>
<p id="noResults" style="display:none;padding:24px;text-align:center;color:#64748b;font-size:12px">No findings match the current filter.</p>

<div class="footer">
<div style="margin-bottom:8px">
<svg viewBox="0 0 48 48" fill="none" xmlns="http://www.w3.org/2000/svg" style="width:24px;height:24px;vertical-align:middle">
<defs><linearGradient id="fg" x1="0%" y1="0%" x2="100%" y2="100%"><stop offset="0%" style="stop-color:#3b82f6"/><stop offset="100%" style="stop-color:#8b5cf6"/></linearGradient></defs>
<path d="M24 4L6 14v12c0 10.5 7.6 20.4 18 22.4C34.4 46.4 42 36.5 42 26V14L24 4z" fill="url(#fg)"/>
</svg>
&nbsp;Generated by <b style="color:#94a3b8">Wardyn</b> &mdash; CONFIDENTIAL &mdash; Authorized security testing only
</div>
</div>

<script>
let _sev='all',_conf='all',_q='';
function _apply(){{
  let visible=0;
  document.querySelectorAll('.vrow').forEach(r=>{{
    const sev=r.dataset.sev,conf=r.dataset.conf||'medium',txt=r.textContent.toLowerCase();
    const okSev=_sev==='all'||sev===_sev;
    const okConf=_conf==='all'||(_conf==='high'&&conf==='high')||(_conf==='not-low'&&conf!=='low');
    const okQ=!_q||txt.includes(_q);
    const show=okSev&&okConf&&okQ;
    r.style.display=show?'':'none';
    r.nextElementSibling.style.display=show?'':'none';
    if(show)visible++;
  }});
  document.getElementById('noResults').style.display=visible?'none':'block';
}}
function filterSev(s,btn){{_sev=s;document.querySelectorAll('.fbtn').forEach(b=>b.classList.remove('active'));btn.classList.add('active');_apply();}}
function filterConf(c,btn){{_conf=c;document.querySelectorAll('.cbtn').forEach(b=>b.classList.remove('active'));btn.classList.add('active');_apply();}}
function searchV(q){{_q=q.toLowerCase();_apply();}}
</script></body></html>"""

        with open(filepath, "w") as f:
            f.write(html)
        logger.info(f"[report] HTML saved: {filepath}")
        return str(filepath)

    # ── PDF ────────────────────────────────────────────────────────

    def generate_pdf(self) -> str:
        filename = f"report_{self.report.scan_id}.pdf"
        filepath = DATA_DIR / filename

        doc = SimpleDocTemplate(
            str(filepath), pagesize=A4,
            rightMargin=18 * mm, leftMargin=18 * mm,
            topMargin=18 * mm, bottomMargin=18 * mm,
        )

        elements: list = []
        S = self._styles

        self._cover_page(elements, S)
        self._document_control(elements, S)
        self._table_of_contents(elements, S)
        self._executive_summary(elements, S)
        self._scope_methodology(elements, S)
        self._owasp_coverage(elements, S)
        self._vulnerability_findings(elements, S)
        self._ai_analysis_section(elements, S)
        self._remediation_roadmap(elements, S)
        self._compliance_mapping(elements, S)
        self._technical_appendix(elements, S)
        self._disclaimer(elements, S)

        doc.build(elements)
        logger.info(f"[report] PDF saved: {filepath}")
        return str(filepath)

    # ── Style sheet ────────────────────────────────────────────────

    def _build_styles(self) -> dict:
        base = getSampleStyleSheet()
        return {
            "title": ParagraphStyle(
                "VaptTitle", parent=base["Title"], fontSize=28,
                textColor=BRAND_DARK, spaceAfter=6 * mm, leading=34,
            ),
            "subtitle": ParagraphStyle(
                "VaptSub", parent=base["Heading2"], fontSize=14,
                textColor=BRAND_ACCENT, spaceAfter=8 * mm,
            ),
            "h1": ParagraphStyle(
                "VaptH1", parent=base["Heading1"], fontSize=18,
                textColor=BRAND_DARK, spaceBefore=10 * mm, spaceAfter=5 * mm,
                borderColor=BRAND_ACCENT, borderWidth=0,
            ),
            "h2": ParagraphStyle(
                "VaptH2", parent=base["Heading2"], fontSize=14,
                textColor=BRAND_MID, spaceBefore=6 * mm, spaceAfter=3 * mm,
            ),
            "h3": ParagraphStyle(
                "VaptH3", parent=base["Heading3"], fontSize=11,
                textColor=BRAND_ACCENT, spaceBefore=4 * mm, spaceAfter=2 * mm,
            ),
            "body": ParagraphStyle(
                "VaptBody", parent=base["Normal"], fontSize=9.5,
                leading=14, spaceAfter=3 * mm, textColor=colors.HexColor("#212529"),
            ),
            "small": ParagraphStyle(
                "VaptSmall", parent=base["Normal"], fontSize=8,
                leading=11, textColor=colors.HexColor("#6c757d"), spaceAfter=2 * mm,
            ),
            "code": ParagraphStyle(
                "VaptCode", parent=base["Normal"], fontSize=8,
                fontName="Courier", leading=10,
                textColor=colors.HexColor("#495057"),
                backColor=colors.HexColor("#f8f9fa"),
                spaceAfter=2 * mm, leftIndent=8, rightIndent=8,
            ),
            "bullet": ParagraphStyle(
                "VaptBullet", parent=base["Normal"], fontSize=9.5,
                leading=14, spaceAfter=1.5 * mm, leftIndent=12,
                bulletIndent=0, textColor=colors.HexColor("#212529"),
            ),
            "confidential": ParagraphStyle(
                "VaptConf", parent=base["Normal"], fontSize=9,
                textColor=colors.HexColor("#b71c1c"), alignment=1,
                spaceAfter=4 * mm,
            ),
        }

    # ── Helpers ─────────────────────────────────────────────────────

    def _create_logo_drawing(self, size: int = 80) -> Drawing:
        """Create Wardyn gem seal logo as a ReportLab Drawing."""
        d = Drawing(size, size)
        # Outer octagon — deep violet
        d.add(Polygon(
            [size*0.25, size*0.083, size*0.75, size*0.083, size*0.917, size*0.25,
             size*0.917, size*0.75, size*0.75, size*0.917, size*0.25, size*0.917,
             size*0.083, size*0.75, size*0.083, size*0.25],
            fillColor=colors.HexColor("#1E1147"),
            strokeColor=None,
        ))
        # Inner octagon — violet
        d.add(Polygon(
            [size*0.283, size*0.142, size*0.717, size*0.142, size*0.858, size*0.283,
             size*0.858, size*0.717, size*0.717, size*0.858, size*0.283, size*0.858,
             size*0.142, size*0.717, size*0.142, size*0.283],
            fillColor=colors.HexColor("#5B3DE0"),
            strokeColor=None,
        ))
        # Top facet — lilac
        d.add(Polygon(
            [size*0.283, size*0.142, size*0.717, size*0.142, size*0.5, size*0.396],
            fillColor=colors.HexColor("#A78BFA"),
            strokeColor=None,
        ))
        # Corner accent dot — lilac
        d.add(Circle(size*0.858, size*0.283, size*0.025,
                     fillColor=colors.HexColor("#A78BFA"), strokeColor=None))
        # Lock body — ivory
        d.add(Rect(size*0.342, size*0.417, size*0.317, size*0.267, rx=3, ry=3,
                    fillColor=colors.HexColor("#F3EEFF"), strokeColor=None))
        # Lock shackle — ivory
        d.add(Rect(size*0.404, size*0.583, size*0.192, size*0.083, rx=2, ry=2,
                    fillColor=colors.HexColor("#F3EEFF"), strokeColor=None))
        # W Monogram — violet (proportional to size)
        w_points = [
            (size*0.375, size*0.45),   # M90,108 → 90/240, 108/240
            (size*0.429, size*0.625),  # L103,150
            (size*0.5, size*0.517),    # L120,124
            (size*0.571, size*0.625),  # L137,150
            (size*0.625, size*0.45),   # L150,108
        ]
        d.add(PolyLine(
            [coord for point in w_points for coord in point],
            strokeColor=colors.HexColor("#5B3DE0"),
            strokeWidth=size*0.054,
            strokeLineCap=1,
            strokeLineJoin=1,
        ))
        return d

    def _divider(self, elements: list) -> None:
        elements.append(Spacer(1, 2 * mm))
        t = Table([[""]],  colWidths=[174 * mm], rowHeights=[0.5])
        t.setStyle(TableStyle([("LINEABOVE", (0, 0), (-1, 0), 0.5, DIVIDER)]))
        elements.append(t)
        elements.append(Spacer(1, 2 * mm))

    def _styled_table(self, data: list[list], col_widths: list | None = None) -> Table:
        t = Table(data, colWidths=col_widths, repeatRows=1)
        style = [
            ("BACKGROUND", (0, 0), (-1, 0), TABLE_HEADER_BG),
            ("TEXTCOLOR", (0, 0), (-1, 0), TABLE_HEADER_FG),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, 0), 9),
            ("FONTSIZE", (0, 1), (-1, -1), 8),
            ("ALIGN", (0, 0), (-1, 0), "LEFT"),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("GRID", (0, 0), (-1, -1), 0.4, DIVIDER),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ]
        for i in range(1, len(data)):
            if i % 2 == 0:
                style.append(("BACKGROUND", (0, i), (-1, i), TABLE_ALT_ROW))
        t.setStyle(TableStyle(style))
        return t

    def _esc(self, text: str, max_len: int = 0) -> str:
        if not text:
            return ""
        text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        if max_len and len(text) > max_len:
            text = text[:max_len] + "..."
        return text

    def _sorted_vulns(self) -> list[Vulnerability]:
        return sorted(
            self.report.vulnerabilities,
            key=lambda v: SEV_ORDER.get(v.severity, 5),
        )

    # ── 1. Cover Page ──────────────────────────────────────────────

    def _cover_page(self, el: list, S: dict) -> None:
        el.append(Spacer(1, 30 * mm))

        # Add Wardyn logo
        logo = self._create_logo_drawing(size=80)
        el.append(logo)
        el.append(Spacer(1, 6 * mm))

        # App name
        el.append(Paragraph(
            '<font color="#3b82f6">Wardyn</font>',
            ParagraphStyle("LogoText", parent=S["title"], fontSize=32, spaceAfter=2 * mm)
        ))
        el.append(Paragraph(
            '<font color="#64748b" size="12">AI-Powered Security Testing Platform</font>',
            ParagraphStyle("LogoSub", parent=S["subtitle"], fontSize=12, spaceAfter=8 * mm)
        ))

        el.append(Spacer(1, 4 * mm))
        el.append(Paragraph("VULNERABILITY ASSESSMENT", S["title"]))
        el.append(Paragraph("&amp; PENETRATION TESTING REPORT", S["title"]))
        el.append(Spacer(1, 10 * mm))
        self._divider(el)
        el.append(Spacer(1, 8 * mm))

        meta = [
            ["Target", self.report.target_url],
            ["Report ID", self.report.scan_id],
            ["Assessment Date", self.report.scan_start[:10]],
            ["Report Generated", datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")],
            ["Classification", "CONFIDENTIAL"],
        ]
        for label, value in meta:
            el.append(Paragraph(f"<b>{label}:</b>  {self._esc(value)}", S["body"]))

        el.append(Spacer(1, 20 * mm))
        el.append(Paragraph(
            "CONFIDENTIAL - This document contains sensitive security findings. "
            "Distribution is restricted to authorized personnel only.",
            S["confidential"],
        ))
        el.append(PageBreak())

    # ── 2. Document Control ────────────────────────────────────────

    def _document_control(self, el: list, S: dict) -> None:
        el.append(Paragraph("Document Control", S["h1"]))

        data = [
            ["Field", "Details"],
            ["Document Title", "VAPT Assessment Report"],
            ["Target Application", self.report.target_url],
            ["Assessment Type", "Automated + AI-Assisted VAPT"],
            ["Assessor", "Wardyn v2.0"],
            ["Classification", "CONFIDENTIAL"],
            ["Version", "1.0"],
            ["Scan Start", self.report.scan_start[:19].replace("T", " ")],
            ["Scan End", self.report.scan_end[:19].replace("T", " ") if self.report.scan_end else "N/A"],
        ]
        el.append(self._styled_table(data, col_widths=[45 * mm, 129 * mm]))

        el.append(Spacer(1, 6 * mm))
        el.append(Paragraph(
            "This report is intended solely for the authorized recipient. "
            "Unauthorized disclosure, copying, or distribution is prohibited. "
            "Findings must be remediated per the roadmap provided.",
            S["small"],
        ))
        el.append(PageBreak())

    # ── 3. Table of Contents ───────────────────────────────────────

    def _table_of_contents(self, el: list, S: dict) -> None:
        el.append(Paragraph("Table of Contents", S["h1"]))
        sections = [
            "1.  Executive Summary",
            "2.  Scope &amp; Methodology",
            "3.  OWASP Top 10 Coverage",
            "4.  Vulnerability Findings",
            "5.  AI Pentester Analysis",
            "6.  Remediation Roadmap",
            "7.  Compliance Mapping",
            "8.  Technical Appendix",
            "9.  Disclaimer",
        ]
        for s in sections:
            el.append(Paragraph(s, S["body"]))
        el.append(PageBreak())

    # ── 4. Executive Summary ───────────────────────────────────────

    def _executive_summary(self, el: list, S: dict) -> None:
        el.append(Paragraph("1. Executive Summary", S["h1"]))
        s = self.report.severity_summary
        total = len(self.report.vulnerabilities)

        # Risk rating
        risk = "Informational"
        if s.critical > 0: risk = "Critical"
        elif s.high > 0: risk = "High"
        elif s.medium > 0: risk = "Medium"
        elif s.low > 0: risk = "Low"

        risk_color = SEV_COLORS.get(risk.lower(), colors.black)
        el.append(Paragraph(
            f'<b>Overall Risk Rating:</b> <font color="{risk_color.hexval()}">'
            f'<b>{risk.upper()}</b></font>', S["body"]
        ))

        if self.report.ai_analysis and self.report.ai_analysis.summary:
            el.append(Paragraph(self._esc(self.report.ai_analysis.summary), S["body"]))
        else:
            el.append(Paragraph(
                f"The automated assessment of {self._esc(self.report.target_url)} "
                f"identified {total} findings across "
                f"{len(self.report.crawl_result.discovered_urls) if self.report.crawl_result else 0} pages.",
                S["body"],
            ))

        # Severity breakdown table
        el.append(Paragraph("<b>Findings Summary</b>", S["h3"]))
        sev_data = [
            ["Severity", "Count", "CVSS Range", "Remediation Window"],
            ["Critical", str(s.critical), "9.0 - 10.0", "Immediate (24-48h)"],
            ["High", str(s.high), "7.0 - 8.9", "Urgent (1-2 weeks)"],
            ["Medium", str(s.medium), "4.0 - 6.9", "Short-term (30 days)"],
            ["Low", str(s.low), "0.1 - 3.9", "Planned (90 days)"],
            ["Informational", str(s.info), "0.0", "Best effort"],
            ["Total", str(total), "", ""],
        ]
        t = self._styled_table(sev_data, col_widths=[30 * mm, 20 * mm, 35 * mm, 89 * mm])
        # Color severity cells
        sev_styles = []
        for i, sev in enumerate(["critical", "high", "medium", "low", "info"], 1):
            sev_styles.append(("TEXTCOLOR", (0, i), (0, i), SEV_COLORS.get(sev, colors.black)))
            sev_styles.append(("FONTNAME", (0, i), (0, i), "Helvetica-Bold"))
        sev_styles.append(("FONTNAME", (0, -1), (-1, -1), "Helvetica-Bold"))
        sev_styles.append(("BACKGROUND", (0, -1), (-1, -1), colors.HexColor("#e9ecef")))
        t.setStyle(TableStyle(t._argW and [] or sev_styles))  # merge styles
        el.append(t)

        # Top findings
        if total > 0:
            el.append(Spacer(1, 4 * mm))
            el.append(Paragraph("<b>Critical / High Findings</b>", S["h3"]))
            top_vulns = [v for v in self._sorted_vulns() if v.severity in ("critical", "high")]
            if top_vulns:
                for v in top_vulns[:5]:
                    c = SEV_COLORS.get(v.severity, colors.black)
                    el.append(Paragraph(
                        f'<font color="{c.hexval()}">[{v.severity.upper()}]</font> '
                        f'<b>{self._esc(v.name)}</b> - {self._esc(v.url, 80)}',
                        S["bullet"],
                    ))
            else:
                el.append(Paragraph("No critical or high severity findings.", S["body"]))

        el.append(PageBreak())

    # ── 5. Scope & Methodology ─────────────────────────────────────

    def _scope_methodology(self, el: list, S: dict) -> None:
        el.append(Paragraph("2. Scope &amp; Methodology", S["h1"]))

        el.append(Paragraph("<b>2.1 Target Scope</b>", S["h2"]))
        el.append(Paragraph(f"Target URL: {self._esc(self.report.target_url)}", S["body"]))
        if self.report.crawl_result:
            cr = self.report.crawl_result
            el.append(Paragraph(
                f"Pages Discovered: {len(cr.discovered_urls)} | "
                f"Forms: {len(cr.forms)} | "
                f"Endpoints: {len(cr.endpoints)} | "
                f"Scan Duration: {cr.crawl_duration_seconds}s",
                S["body"],
            ))

        el.append(Paragraph("<b>2.2 Assessment Methodology</b>", S["h2"]))
        methodology = [
            "Automated crawling with JavaScript rendering fallback (Playwright)",
            "13 specialized security scanners covering OWASP Top 10",
            "External tool integration (nmap, nuclei, curl) in safe mode",
            "AI-powered analysis with attacker-mindset simulation",
            "WAF/CDN detection and technology fingerprinting",
            "OWASP Top 10 (2021) and CWE vulnerability classification",
            "CVSS v3.1 severity scoring",
        ]
        for m in methodology:
            el.append(Paragraph(f"&bull; {m}", S["bullet"]))

        el.append(Paragraph("<b>2.3 Tools Used</b>", S["h2"]))
        tools = [
            ["Tool", "Purpose", "Mode"],
            ["Wardyn Scanner", "XSS, SQLi, CSRF, SSRF, IDOR, etc.", "Safe payloads"],
            ["Wardyn Crawler", "Endpoint discovery, form extraction", "BFS + Playwright"],
            ["nmap", "Port/service discovery", "Non-aggressive (-T3)"],
            ["nuclei", "Known CVE detection", "Safe templates only"],
            ["curl", "HTTP method + SSL analysis", "Read-only probes"],
            ["AI Agent", "Risk analysis, attack narrative", "Claude API / rule-based"],
        ]
        el.append(self._styled_table(tools, col_widths=[38 * mm, 80 * mm, 56 * mm]))

        el.append(Paragraph("<b>2.4 Limitations</b>", S["h2"]))
        limitations = [
            "Automated scanning cannot detect business logic vulnerabilities",
            "Stored XSS and second-order injection require manual validation",
            "Authenticated testing requires valid credentials provided by the client",
            "WAF/CDN may block some scanner payloads, causing false negatives",
            "JavaScript-heavy SPAs may have unreachable endpoints",
        ]
        for lim in limitations:
            el.append(Paragraph(f"&bull; {lim}", S["bullet"]))
        el.append(PageBreak())

    # ── 6. OWASP Coverage ──────────────────────────────────────────

    def _owasp_coverage(self, el: list, S: dict) -> None:
        el.append(Paragraph("3. OWASP Top 10 (2021) Coverage", S["h1"]))
        el.append(Paragraph(
            "The following matrix shows which OWASP Top 10 categories were "
            "tested and whether findings were identified in each.",
            S["body"],
        ))

        owasp_counts: Counter = Counter()
        for v in self.report.vulnerabilities:
            if v.owasp_category:
                owasp_counts[v.owasp_category] += 1

        owasp_categories = [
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

        data = [["OWASP Category", "Tested", "Findings"]]
        for cat in owasp_categories:
            count = owasp_counts.get(cat, 0)
            tested = "Yes" if count > 0 or any(
                cat.split(" - ")[1].lower()[:6] in s.lower()
                for s in ["Access Control", "Injection", "Misconfiguration",
                          "Authentication", "SSRF", "Cryptographic"]
                if s.lower()[:6] in cat.lower()
            ) else "Partial"
            findings = str(count) if count > 0 else "-"
            data.append([cat, tested, findings])

        el.append(self._styled_table(data, col_widths=[100 * mm, 30 * mm, 44 * mm]))
        el.append(PageBreak())

    # ── 7. Vulnerability Findings ──────────────────────────────────

    def _vulnerability_findings(self, el: list, S: dict) -> None:
        el.append(Paragraph("4. Vulnerability Findings", S["h1"]))

        if not self.report.vulnerabilities:
            el.append(Paragraph("No vulnerabilities were identified during this assessment.", S["body"]))
            el.append(PageBreak())
            return

        for idx, v in enumerate(self._sorted_vulns(), 1):
            sev_color = SEV_COLORS.get(v.severity, colors.black)
            sev_bg = SEV_BG.get(v.severity, colors.white)

            # Finding header with severity badge
            el.append(Paragraph(
                f'<b>Finding {idx}:</b> '
                f'<font color="{sev_color.hexval()}">[{v.severity.upper()}]</font> '
                f'<b>{self._esc(v.name)}</b>',
                S["h2"],
            ))

            # Metadata table
            meta = [
                ["Property", "Value"],
                ["Affected URL", self._esc(v.url, 120)],
                ["HTTP Method", v.method],
                ["Severity", v.severity.upper()],
                ["CVSS v3.1 Score", f"{v.cvss_score} ({v.cvss_vector})" if v.cvss_score else "N/A"],
                ["OWASP Category", v.owasp_category or "N/A"],
                ["CWE", v.cwe_id or "N/A"],
                ["Confidence", v.confidence.capitalize()],
                ["Scanner", v.scanner],
            ]
            if v.parameter:
                meta.append(["Parameter", self._esc(v.parameter)])
            el.append(self._styled_table(meta, col_widths=[40 * mm, 134 * mm]))

            # Description
            if v.description:
                # Split off attacker perspective if present
                desc_parts = v.description.split("--- ATTACKER PERSPECTIVE ---")
                el.append(Paragraph("<b>Description</b>", S["h3"]))
                el.append(Paragraph(self._esc(desc_parts[0].strip(), 600), S["body"]))

                if len(desc_parts) > 1:
                    el.append(Paragraph("<b>Attacker Perspective</b>", S["h3"]))
                    el.append(Paragraph(
                        f"<i>{self._esc(desc_parts[1].strip(), 500)}</i>", S["small"]
                    ))

            # Proof of Concept
            if v.payload or v.evidence:
                el.append(Paragraph("<b>Proof of Concept (Safe)</b>", S["h3"]))
                if v.payload:
                    el.append(Paragraph(f"Payload: {self._esc(v.payload, 200)}", S["code"]))
                if v.evidence:
                    el.append(Paragraph(f"Evidence: {self._esc(v.evidence, 300)}", S["code"]))

            # Impact
            if v.impact:
                el.append(Paragraph("<b>Impact</b>", S["h3"]))
                el.append(Paragraph(self._esc(v.impact, 400), S["body"]))

            # Remediation
            if v.recommendation:
                el.append(Paragraph("<b>Remediation</b>", S["h3"]))
                for line in v.recommendation.split("\n"):
                    line = line.strip()
                    if line:
                        el.append(Paragraph(self._esc(line, 300), S["bullet"]))

            self._divider(el)
            el.append(Spacer(1, 3 * mm))

        el.append(PageBreak())

    # ── 8. AI Analysis ─────────────────────────────────────────────

    def _ai_analysis_section(self, el: list, S: dict) -> None:
        ai = self.report.ai_analysis
        if not ai:
            return

        el.append(Paragraph("5. AI Pentester Analysis", S["h1"]))

        if ai.risk_rating:
            c = SEV_COLORS.get(ai.risk_rating.lower(), BRAND_DARK)
            el.append(Paragraph(
                f'<b>Overall Risk:</b> <font color="{c.hexval()}"><b>'
                f'{ai.risk_rating.upper()}</b></font>', S["body"]
            ))

        if ai.summary:
            el.append(Paragraph(self._esc(ai.summary), S["body"]))

        if ai.attacker_narrative:
            el.append(Paragraph("<b>5.1 Attacker Narrative</b>", S["h2"]))
            el.append(Paragraph(
                f"<i>{self._esc(ai.attacker_narrative, 800)}</i>", S["body"]
            ))

        if ai.attack_chains:
            el.append(Paragraph("<b>5.2 Attack Chains</b>", S["h2"]))
            for chain in ai.attack_chains:
                el.append(Paragraph(f"&bull; {self._esc(chain, 300)}", S["bullet"]))

        if ai.quick_wins:
            el.append(Paragraph("<b>5.3 Quick Wins</b>", S["h2"]))
            for win in ai.quick_wins:
                el.append(Paragraph(f"&bull; {self._esc(win)}", S["bullet"]))

        if ai.missed_attack_surfaces:
            el.append(Paragraph("<b>5.4 Potential Missed Attack Surfaces</b>", S["h2"]))
            for surface in ai.missed_attack_surfaces:
                el.append(Paragraph(f"&bull; {self._esc(surface)}", S["bullet"]))

        if ai.suggested_next_tests:
            el.append(Paragraph("<b>5.5 Recommended Manual Tests</b>", S["h2"]))
            for test in ai.suggested_next_tests:
                el.append(Paragraph(f"&bull; {self._esc(test)}", S["bullet"]))

        if ai.payload_ideas:
            el.append(Paragraph("<b>5.6 Safe PoC Payload Ideas</b>", S["h2"]))
            for p in ai.payload_ideas:
                el.append(Paragraph(self._esc(p), S["code"]))

        el.append(PageBreak())

    # ── 9. Remediation Roadmap ─────────────────────────────────────

    def _remediation_roadmap(self, el: list, S: dict) -> None:
        el.append(Paragraph("6. Remediation Roadmap", S["h1"]))
        el.append(Paragraph(
            "Findings are grouped by priority to guide remediation efforts.",
            S["body"],
        ))

        groups = {
            "Immediate (24-48 hours)": [v for v in self._sorted_vulns() if v.severity == "critical"],
            "Urgent (1-2 weeks)": [v for v in self._sorted_vulns() if v.severity == "high"],
            "Short-term (30 days)": [v for v in self._sorted_vulns() if v.severity == "medium"],
            "Planned (90 days)": [v for v in self._sorted_vulns() if v.severity in ("low", "info")],
        }

        for timeline, vulns in groups.items():
            if not vulns:
                continue
            el.append(Paragraph(f"<b>{timeline}</b> ({len(vulns)} findings)", S["h2"]))
            data = [["Finding", "CVSS", "Remediation"]]
            for v in vulns:
                rec_short = (v.recommendation or "See finding details").split("\n")[0][:80]
                data.append([
                    self._esc(v.name, 50),
                    str(v.cvss_score),
                    self._esc(rec_short),
                ])
            el.append(self._styled_table(data, col_widths=[60 * mm, 18 * mm, 96 * mm]))
            el.append(Spacer(1, 4 * mm))

        el.append(PageBreak())

    # ── 10. Compliance Mapping ─────────────────────────────────────

    def _compliance_mapping(self, el: list, S: dict) -> None:
        el.append(Paragraph("7. Compliance Mapping", S["h1"]))
        el.append(Paragraph(
            "Findings are mapped to relevant compliance frameworks to assist "
            "with regulatory requirements and audit preparation.",
            S["body"],
        ))

        owasp_cats = set()
        for v in self.report.vulnerabilities:
            if v.owasp_category:
                owasp_cats.add(v.owasp_category)

        if not owasp_cats:
            el.append(Paragraph("No compliance-mapped findings.", S["body"]))
            el.append(PageBreak())
            return

        data = [["OWASP Category", "PCI DSS 4.0", "SOC 2", "GDPR", "ISO 27001"]]
        for cat in sorted(owasp_cats):
            mapping = COMPLIANCE_MAP.get(cat, {})
            data.append([
                cat,
                mapping.get("PCI DSS 4.0", "-"),
                mapping.get("SOC 2", "-"),
                mapping.get("GDPR", "-"),
                mapping.get("ISO 27001", "-"),
            ])
        el.append(self._styled_table(data, col_widths=[56 * mm, 30 * mm, 30 * mm, 28 * mm, 30 * mm]))
        el.append(PageBreak())

    # ── 11. Technical Appendix ─────────────────────────────────────

    def _technical_appendix(self, el: list, S: dict) -> None:
        el.append(Paragraph("8. Technical Appendix", S["h1"]))

        if self.report.crawl_result:
            cr = self.report.crawl_result
            el.append(Paragraph("<b>8.1 Crawl Statistics</b>", S["h2"]))
            stats = [
                ["Metric", "Value"],
                ["Pages Discovered", str(len(cr.discovered_urls))],
                ["Endpoints", str(len(cr.endpoints))],
                ["Forms Detected", str(len(cr.forms))],
                ["Login Forms", str(sum(1 for f in cr.forms if f.is_login_form))],
                ["File Upload Forms", str(sum(1 for f in cr.forms if f.is_file_upload))],
                ["External URLs", str(len(cr.external_urls))],
                ["Emails Found", str(len(cr.emails))],
                ["Crawl Duration", f"{cr.crawl_duration_seconds}s"],
            ]
            el.append(self._styled_table(stats, col_widths=[60 * mm, 114 * mm]))

            el.append(Paragraph("<b>8.2 Discovered URLs</b>", S["h2"]))
            for url in cr.discovered_urls[:30]:
                el.append(Paragraph(self._esc(url), S["code"]))

        if self.report.errors:
            el.append(Paragraph("<b>8.3 Scan Errors &amp; Warnings</b>", S["h2"]))
            for err in self.report.errors:
                el.append(Paragraph(f"&bull; {self._esc(err, 200)}", S["small"]))

        el.append(PageBreak())

    # ── 12. Disclaimer ─────────────────────────────────────────────

    def _disclaimer(self, el: list, S: dict) -> None:
        el.append(Paragraph("9. Disclaimer &amp; Confidentiality", S["h1"]))

        el.append(Paragraph(
            "This report documents the findings of a Vulnerability Assessment and "
            "Penetration Testing (VAPT) engagement conducted using the Wardyn "
            "automated security framework. The assessment was performed in a "
            "non-destructive manner using safe detection techniques only.",
            S["body"],
        ))
        el.append(Paragraph(
            "<b>Limitations:</b> This assessment provides a point-in-time snapshot of "
            "the security posture. New vulnerabilities may emerge after the assessment "
            "date. The absence of findings does not guarantee the absence of "
            "vulnerabilities. Manual testing by qualified security professionals is "
            "recommended to complement automated results.",
            S["body"],
        ))
        el.append(Paragraph(
            "<b>Confidentiality:</b> This report contains sensitive security information. "
            "It must be handled in accordance with the recipient's information security "
            "policies. Unauthorized disclosure may enable malicious actors to exploit "
            "identified vulnerabilities.",
            S["body"],
        ))
        el.append(Paragraph(
            "<b>Ethical Use:</b> All testing was performed using safe, non-destructive "
            "techniques. No data was extracted, modified, or destroyed. Proof-of-concept "
            "demonstrations use harmless payloads that verify vulnerability existence "
            "without causing damage.",
            S["body"],
        ))

        el.append(Spacer(1, 10 * mm))
        el.append(Paragraph(
            f"Report generated by Wardyn v2.0 on "
            f"{datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}",
            S["small"],
        ))
        el.append(Paragraph(
            "END OF REPORT",
            ParagraphStyle("End", parent=S["body"], alignment=1, fontSize=10,
                           textColor=BRAND_ACCENT, spaceBefore=10 * mm),
        ))
