"""
Wardyn - Grounded report content helpers.

Every helper in this module works only from assessment data that already
exists in ``ScanReport``/``Vulnerability``. Missing information is reported as
"not recorded" — it is never inferred or invented.
"""

from __future__ import annotations

import hashlib
import re
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING

from backend.models import ScanReport, Vulnerability

if TYPE_CHECKING:
    from backend.report.options import ReportOptions

NOT_RECORDED = "Not recorded in assessment records"
REQUIRES_ASSESSMENT = "Requires assessment — insufficient scoring data"

_SENSITIVE_PATTERNS = [
    (
        re.compile(r"(?i)(authorization\s*:\s*)(bearer\s+)?[A-Za-z0-9._\-+/=]{8,}"),
        r"\1[REDACTED]",
    ),
    (re.compile(r"(?i)(cookie\s*:\s*)[^\r\n]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(set-cookie\s*:\s*)[^\r\n]+"), r"\1[REDACTED]"),
    (
        re.compile(
            r'(?i)("?(?:password|passwd|pwd|api[_-]?key|access[_-]?token|secret)"?\s*[:=]\s*)("?)([^"\s,&]{3,})("?)'
        ),
        r"\1\2[REDACTED]\4",
    ),
    (
        re.compile(r"(?i)\b(bearer|token|apikey)\s+[A-Za-z0-9._\-+/=]{12,}"),
        r"\1 [REDACTED]",
    ),
]


def esc(text: object, limit: int = 0) -> str:
    """Escape untrusted text for HTML text and quoted attributes."""
    if text is None:
        return ""
    out = str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    out = out.replace('"', "&quot;").replace("'", "&#x27;")
    out = out.replace("\x00", "")
    if limit and len(out) > limit:
        out = out[:limit] + " <i>[truncated]</i>"
    return out


def redact(text: object, limit: int = 0) -> str:
    """Sanitize evidence before it is placed in a shareable report."""
    out = "" if text is None else str(text)
    for pattern, replacement in _SENSITIVE_PATTERNS:
        out = pattern.sub(replacement, out)
    return esc(out, limit)


def available(value: object, fallback: str = NOT_RECORDED) -> str:
    return esc(value) if value not in (None, "", [], {}) else fallback


def sev_of(v: Vulnerability) -> str:
    value = (v.severity or "info").lower()
    return value if value in {"critical", "high", "medium", "low", "info"} else "info"


def sorted_findings(findings: list[Vulnerability]) -> list[Vulnerability]:
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    return sorted(findings, key=lambda v: (order.get(sev_of(v), 5), v.name.lower()))


def cvss_version(vector: str) -> str:
    match = re.match(r"\s*CVSS:(\d+\.\d+)", vector or "")
    return match.group(1) if match else ""


def cvss_display(v: Vulnerability) -> tuple[str, str]:
    """Return (score, vector) without ever generating a new score."""
    version = cvss_version(v.cvss_vector)
    score = float(v.cvss_score or 0)
    if score <= 0 or not version:
        return REQUIRES_ASSESSMENT, NOT_RECORDED
    return f"{score:.1f} (CVSS v{version})", v.cvss_vector


def cvss_rationale(v: Vulnerability) -> str:
    version = cvss_version(v.cvss_vector)
    if not version or not v.cvss_score:
        return (
            "No validated CVSS vector was recorded for this finding. "
            "A qualified assessor must score it before it is used for prioritization."
        )
    return (
        f"The recorded base score is derived from the scanner's severity classification "
        f"and supplied with a CVSS v{version} vector. It has not been independently "
        f"recalculated with a validated CVSS calculator; confirm the vector metrics "
        f"against the observed preconditions before using it for risk acceptance."
    )


def confidence_label(v: Vulnerability) -> str:
    conf = (v.confidence or "medium").lower()
    if conf not in {"low", "medium", "high"}:
        conf = "medium"
    return conf


def validation_label(v: Vulnerability) -> str:
    recorded = (v.validation_status or "").strip()
    if recorded:
        return esc(recorded)
    conf = confidence_label(v)
    if conf == "high" and (v.evidence or v.raw_response_snippet):
        return "Automated detection with supporting response evidence; manual validation not recorded"
    if conf == "high":
        return "High-confidence automated detection; manual validation not recorded"
    return f"{conf.capitalize()}-confidence automated detection; manual validation not recorded"


@dataclass
class EvidenceItem:
    ref: str
    description: str
    timestamp: str
    text: str
    sha256: str
    image_path: Path | None = None


_IMAGE_RE = re.compile(r"(?i)([A-Za-z0-9_\-./]+\.(?:png|jpe?g|webp))")


def collect_evidence(
    v: Vulnerability, data_dir: Path, include_screenshots: bool = True
) -> list[EvidenceItem]:
    """Associate only evidence that is actually present in assessment records."""
    items: list[EvidenceItem] = []
    recorded_refs = [str(x) for x in (v.evidence_refs or []) if str(x).strip()]
    hashes = [str(x) for x in (v.evidence_hashes or []) if str(x).strip()]

    payloads: list[tuple[str, str]] = []
    if v.evidence:
        payloads.append(("Recorded scanner evidence", v.evidence))
    if v.raw_response_snippet:
        payloads.append(("Recorded HTTP response excerpt", v.raw_response_snippet))
    if v.payload:
        payloads.append(("Safe validation payload", v.payload))

    for idx, (description, text) in enumerate(payloads, 1):
        ref = (
            recorded_refs[idx - 1]
            if idx <= len(recorded_refs)
            else f"EV-{v.vuln_id}-{idx}"
        )
        image_path = None
        if include_screenshots:
            for candidate in _IMAGE_RE.findall(text):
                path = Path(candidate)
                if not path.is_absolute():
                    path = data_dir / path.name
                resolved = path.resolve()
                if resolved.is_file() and str(resolved).startswith(
                    str(data_dir.resolve())
                ):
                    if resolved.suffix.lower() in {".png", ".jpg", ".jpeg", ".webp"}:
                        image_path = resolved
                        break
        items.append(
            EvidenceItem(
                ref=ref,
                description=description,
                timestamp=v.first_detected or NOT_RECORDED,
                text=redact(text),
                sha256=(
                    hashes[idx - 1]
                    if idx <= len(hashes)
                    else hashlib.sha256(text.encode("utf-8", "ignore")).hexdigest()
                ),
                image_path=image_path,
            )
        )
    return items


def root_cause(v: Vulnerability) -> str:
    """Distinguish confirmed causes from common, unconfirmed explanations."""
    recorded = (v.description or "").strip()
    if "root cause" in recorded.lower():
        return redact(recorded, 900)
    common = {
        "XSS": "Untrusted input is reflected into an HTML context without context-aware output encoding.",
        "SQLi": "User-controlled input is concatenated into a SQL statement instead of using parameterized queries.",
        "CSRF": "State-changing requests do not enforce a per-session, unpredictable anti-CSRF token.",
        "SSRF": "The application fetches a caller-supplied destination without an allowlist or network egress controls.",
        "IDOR": "Object identifiers are trusted without an authorization check against the requesting user.",
        "Security Misconfiguration": "A security control is absent or a default configuration was retained during deployment.",
        "Information Disclosure": "Verbose responses or headers expose implementation details to unauthenticated callers.",
    }
    guess = common.get(v.category, "")
    if not guess:
        return "Insufficient evidence recorded to determine the underlying implementation weakness."
    return f"Common cause for this finding class (not confirmed for this application): {esc(guess)}"


_CIA = {
    "XSS": "Confidentiality and integrity of session data may be affected if the flaw is exploitable in a privileged context.",
    "SQLi": "Confidentiality, integrity and availability of stored data may be affected if the flaw is exploitable.",
    "CSRF": "Integrity of user actions may be affected if a privileged user is tricked into submitting a request.",
    "SSRF": "Confidentiality of internal services and metadata may be affected if outbound requests can be steered.",
    "IDOR": "Confidentiality and integrity of other users' records may be affected if identifiers are enumerable.",
    "Information Disclosure": "Confidentiality is reduced through exposure of implementation details that can accelerate targeted attacks.",
    "Security Misconfiguration": "Defence-in-depth is reduced, which may increase the impact of other vulnerabilities.",
}


def business_impact(v: Vulnerability) -> str:
    observed = (v.impact or "").strip()
    parts: list[str] = []
    if observed:
        if "Real-world:" in observed:
            technical, real = observed.split("Real-world:", 1)
            parts.append(f"Observed/assessed impact: {redact(technical.strip(), 500)}")
            parts.append(f"Assessed business consequence: {redact(real.strip(), 400)}")
        else:
            parts.append(f"Assessed impact: {redact(observed, 600)}")
    potential = _CIA.get(v.category)
    if potential:
        parts.append(f"Potential (not demonstrated): {esc(potential)}")
    if not parts:
        parts.append("Business impact was not separately recorded for this finding.")
    return " ".join(parts)


def technical_details(v: Vulnerability) -> list[str]:
    lines = [
        f"Affected functionality: {available(v.category)}. The affected component was "
        f"{available(v.scanner)}; no deeper component attribution was recorded.",
        (
            f"Observed behaviour: {redact(v.evidence or v.raw_response_snippet or v.description, 500)}"
            if (v.evidence or v.raw_response_snippet or v.description)
            else f"Observed behaviour: {NOT_RECORDED}."
        ),
        f"Preconditions: a request to {available(v.url)} using {available(v.method)}"
        + (f" with parameter {esc(v.parameter)}" if v.parameter else "")
        + ". Additional preconditions were not recorded.",
        f"Validation outcome: {validation_label(v)}.",
    ]
    return lines


def executive_overview(report: ScanReport, options: ReportOptions) -> dict[str, str]:
    s = report.severity_summary
    total = len(report.vulnerabilities)
    pages = len(report.crawl_result.discovered_urls) if report.crawl_result else 0
    target = options.client_name or report.client_name or report.target_url
    objective = (
        "Assess the recorded attack surface of the target application using automated "
        "security testing and, where available, AI-assisted correlation. The objective "
        "is to identify, classify and communicate security weaknesses so that the "
        "application owner can prioritize remediation."
    )
    overview = (
        f"The assessment covered {esc(report.target_url)}"
        + (f" ({pages} discovered URLs were recorded)." if pages else ".")
        + (
            f" The client organization recorded for this report is {esc(target)}."
            if target != report.target_url
            else ""
        )
    )
    counts = ", ".join(
        f"{k} {getattr(s, k)}" for k in ("critical", "high", "medium", "low", "info")
    )
    observations = f"The assessment recorded {total} findings ({counts})."
    if total == 0:
        observations += " No findings were recorded; this does not prove the absence of vulnerabilities."
    top = [
        v
        for v in sorted_findings(report.vulnerabilities)
        if sev_of(v) in {"critical", "high"}
    ]
    majors = (
        "; ".join(
            f"{esc(v.name)} ({sev_of(v).upper()}, {esc(v.url, 90)})" for v in top[:5]
        )
        or "No critical or high severity findings were recorded."
    )
    recs: list[str] = []
    for v in sorted_findings(report.vulnerabilities):
        first = (v.recommendation or "").split("\n")[0].strip()
        if first and first not in recs:
            recs.append(first)
        if len(recs) == 5:
            break
    recommendations = (
        "; ".join(esc(r, 160) for r in recs)
        or "No remediation actions were recorded for the findings in this assessment."
    )
    if s.critical:
        posture = "Critical"
    elif s.high:
        posture = "High"
    elif s.medium:
        posture = "Medium"
    elif s.low:
        posture = "Low"
    else:
        posture = "Informational"
    posture_text = (
        f"Overall security posture is rated {posture} based solely on the recorded severity "
        f"distribution. This rating reflects the assessed scope and point in time, not a "
        f"certification of the application's security."
    )
    return {
        "objective": objective,
        "overview": overview,
        "observations": observations,
        "majors": majors,
        "recommendations": recommendations,
        "posture_text": posture_text,
        "posture_rating": posture,
    }


# Illustrative guidance is only emitted when the stack is established by
# assessment records (crawl_result.spa_framework); otherwise a generic note
# is used. These examples are labelled illustrative in the report.
_STACK_EXAMPLES: dict[str, dict[str, str]] = {
    "react": {
        "framework": "JavaScript / React (detected by crawler)",
        "example": "return <div>{untrustedValue}</div>;  // React escapes text by default\n"
        "// Avoid: dangerouslySetInnerHTML={{__html: untrustedValue}}",
    },
    "next": {
        "framework": "JavaScript / Next.js (detected by crawler)",
        "example": "return <div>{untrustedValue}</div>;  // escape on render\n"
        "// Validate input on the server route before use.",
    },
    "vue": {
        "framework": "JavaScript / Vue (detected by crawler)",
        "example": "<div>{{ untrustedValue }}</div>  <!-- Vue escapes text by default -->\n"
        "// Avoid v-html with untrusted content.",
    },
    "angular": {
        "framework": "TypeScript / Angular (detected by crawler)",
        "example": "{{ untrustedValue }}  // Angular escapes interpolated text\n"
        "// Avoid bypassSecurityTrustHtml on untrusted input.",
    },
}

_LANGUAGE_EXAMPLES: dict[str, str] = {
    "python": "cursor.execute('SELECT * FROM users WHERE id = %s', (user_id,))  # parameterized",
    "java": 'PreparedStatement ps = con.prepareStatement("SELECT * FROM users WHERE id = ?");\nps.setString(1, userId);',
    "php": "$stmt = $pdo->prepare('SELECT * FROM users WHERE id = :id');\n$stmt->execute(['id' => $id]);",
    "javascript": "const safe = encodeURIComponent(userInput); // context-aware encoding",
    "dotnet": 'var cmd = new SqlCommand("SELECT * FROM users WHERE id = @id", conn);\ncmd.Parameters.AddWithValue("@id", userId);',
    "sql": "CREATE PROCEDURE GetUser @id INT AS SELECT * FROM users WHERE id = @id;",
}


def developer_guidance(v: Vulnerability, report: ScanReport) -> tuple[str, str]:
    framework = (report.crawl_result.spa_framework if report.crawl_result else "") or ""
    key = framework.lower()
    stack = next((item for name, item in _STACK_EXAMPLES.items() if name in key), None)
    if stack:
        return stack["framework"], stack["example"]
    language = (getattr(report, "technology_stack", "") or "").lower()
    lang_key = next((name for name in _LANGUAGE_EXAMPLES if name in language), "")
    if lang_key:
        return (
            f"{lang_key.upper()} (recorded in assessment context)",
            _LANGUAGE_EXAMPLES[lang_key],
        )
    return (
        "Not established",
        "The application's programming language and framework were not "
        "established by the assessment records. Apply the framework-appropriate equivalent "
        "of the remediation above; no language-specific example is provided.",
    )


def references_for(v: Vulnerability) -> list[tuple[str, str]]:
    refs: list[tuple[str, str]] = []
    if v.cwe_id:
        cwe_num = re.sub(r"[^0-9]", "", v.cwe_id)
        if cwe_num:
            refs.append(
                (v.cwe_id, f"https://cwe.mitre.org/data/definitions/{cwe_num}.html")
            )
    if v.owasp_category:
        match = re.search(r"A(\d{2}):(\d{4})", v.owasp_category)
        if match:
            refs.append(
                (
                    f"OWASP Top 10 {match.group(2)} A{match.group(1)}",
                    "https://owasp.org/www-project-top-ten/",
                )
            )
    return refs


REFERENCE_LINKS = [
    (
        "OWASP Web Security Testing Guide (WSTG)",
        "https://owasp.org/www-project-web-security-testing-guide/",
    ),
    (
        "OWASP Application Security Verification Standard (ASVS)",
        "https://owasp.org/www-project-application-security-verification-standard/",
    ),
    ("OWASP Top 10", "https://owasp.org/www-project-top-ten/"),
    ("MITRE CWE", "https://cwe.mitre.org/"),
    ("FIRST CVSS v4.0", "https://www.first.org/cvss/v4.0/"),
    ("FIRST CVSS calculator", "https://www.first.org/cvss/calculator/4.0"),
]


def methodology_categories(findings: list[Vulnerability]) -> list[str]:
    """Only claim categories that are backed by recorded scanner categories."""
    categories = {(v.category or "").lower() for v in findings}
    mapping = [
        ("Authentication testing", ("auth", "authentication", "jwt", "session")),
        ("Authorization testing", ("idor", "access control", "authorization", "bac")),
        ("Input validation", ("input", "xss", "ssti", "cmdi", "template")),
        (
            "Injection testing",
            ("sqli", "sql injection", "injection", "cmdi", "ssti", "xxe"),
        ),
        ("Session management", ("session", "csrf", "cookie")),
        ("Business logic testing", ("business logic", "race", "dos")),
        (
            "Security configuration",
            ("misconfiguration", "header", "security configuration", "tls", "ssl"),
        ),
        (
            "Information disclosure",
            ("disclosure", "information", "verbose", "directory"),
        ),
        ("File upload security", ("upload", "file")),
        ("API security", ("api", "graphql", "rest")),
        ("Client-side security", ("xss", "cors", "clickjack", "javascript")),
    ]
    claimed = [
        name for name, keys in mapping if any(k in c for c in categories for k in keys)
    ]
    if not claimed:
        claimed = ["Automated discovery and signature-based detection"]
    return claimed


def retest_for(report: ScanReport, v: Vulnerability) -> object | None:
    for record in report.retests:
        if record.vuln_id == v.vuln_id:
            return record
    return None


def status_counts(findings: list[Vulnerability]) -> Counter:
    statuses = [(v.remediation_status or "open").lower() for v in findings]
    normalized = []
    for status in statuses:
        normalized.append(
            status
            if status
            in {
                "open",
                "in-progress",
                "fixed",
                "pending-retest",
                "closed",
                "risk-accepted",
            }
            else "open"
        )
    return Counter(normalized)


def generated_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
