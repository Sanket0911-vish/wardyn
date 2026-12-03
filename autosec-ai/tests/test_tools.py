"""Tests for the tool orchestration layer and attack surface analyzer."""

import pytest
from backend.tools.tool_runner import ToolRunner, ToolResult
from backend.tools.nmap_tool import NmapTool
from backend.tools.nuclei_tool import NucleiTool
from backend.tools.curl_tool import CurlProbe
from backend.tools.attack_surface import AttackSurfaceAnalyzer, EXPLOITATION_PLAYBOOK
from backend.models import (
    CrawlResult,
    EndpointInfo,
    FormData,
    FormField,
    Vulnerability,
)


# ── ToolRunner tests ────────────────────────────────────────────


def test_tool_result_defaults():
    r = ToolResult(tool="test", command="echo hello")
    assert r.tool == "test"
    assert r.exit_code == -1
    assert r.available is True
    assert r.error == ""


def test_is_available_curl():
    # curl is always available on Linux
    assert ToolRunner.is_available("curl") is True


def test_is_available_nonexistent():
    assert ToolRunner.is_available("nonexistent_tool_xyz") is False


@pytest.mark.asyncio
async def test_tool_runner_echo():
    result = await ToolRunner.run(["echo", "hello"], "test-echo", timeout=5)
    assert result.exit_code == 0
    assert "hello" in result.stdout
    assert result.duration_seconds >= 0
    assert result.error == ""


@pytest.mark.asyncio
async def test_tool_runner_timeout():
    result = await ToolRunner.run(["sleep", "10"], "test-timeout", timeout=1)
    assert result.exit_code == -1
    assert "Timeout" in result.error


@pytest.mark.asyncio
async def test_tool_runner_blocked_binary():
    """Non-allowlisted binaries are rejected before execution."""
    result = await ToolRunner.run(["nonexistent_binary_xyz"], "test-missing", timeout=5)
    assert "not in the allowed list" in result.error


# ── Nmap parser tests ───────────────────────────────────────────


def test_nmap_parse_open_ports():
    sample = """
Starting Nmap 7.94 ( https://nmap.org )
PORT     STATE SERVICE VERSION
22/tcp   open  ssh     OpenSSH 8.9
80/tcp   open  http    Apache httpd 2.4.52
443/tcp  open  ssl/http Apache httpd 2.4.52
3306/tcp open  mysql   MySQL 8.0.33
"""
    ports = NmapTool.parse_open_ports(sample)
    assert len(ports) == 4
    assert ports[0]["port"] == 22
    assert ports[0]["service"] == "ssh"
    assert ports[1]["port"] == 80
    assert ports[3]["port"] == 3306


def test_nmap_parse_no_ports():
    ports = NmapTool.parse_open_ports("All 100 scanned ports are filtered")
    assert ports == []


def test_nmap_parse_scripts():
    sample = """
|_http-title: Welcome to Apache
|_http-server-header: Apache/2.4.52
"""
    scripts = NmapTool.parse_scripts(sample)
    assert len(scripts) == 2
    assert scripts[0]["script"] == "http-title"
    assert scripts[0]["output"] == "Welcome to Apache"


# ── Nuclei parser tests ────────────────────────────────────────


def test_nuclei_parse_findings():
    sample = '{"template-id":"tech-detect","info":{"name":"Nginx Detected","severity":"info","description":"Nginx web server detected","tags":["tech"],"reference":[]},"matched-at":"https://example.com","matcher-name":"nginx"}\n'
    findings = NucleiTool.parse_findings(sample)
    assert len(findings) == 1
    assert findings[0]["name"] == "Nginx Detected"
    assert findings[0]["severity"] == "info"
    assert findings[0]["template_id"] == "tech-detect"


def test_nuclei_parse_empty():
    assert NucleiTool.parse_findings("") == []
    assert NucleiTool.parse_findings("some non-json line\n") == []


# ── Curl tool tests ────────────────────────────────────────────


def test_curl_parse_headers():
    sample = """HTTP/1.1 200 OK
Server: nginx/1.18
Content-Type: text/html; charset=utf-8
X-Powered-By: Express
X-Frame-Options: DENY
"""
    headers = CurlProbe.parse_headers(sample)
    assert headers["server"] == "nginx/1.18"
    assert headers["content-type"] == "text/html; charset=utf-8"
    assert headers["x-powered-by"] == "Express"


# ── Attack Surface Analyzer tests ──────────────────────────────


@pytest.fixture
def rich_crawl():
    return CrawlResult(
        target_url="https://example.com",
        discovered_urls=[
            "https://example.com",
            "https://example.com/login",
            "https://example.com/admin",
            "https://example.com/api/users",
            "https://example.com/upload",
        ],
        endpoints=[
            EndpointInfo(
                url="https://example.com/search?q=test",
                method="GET",
                status_code=200,
                content_type="text/html",
                params=["q"],
                headers={"server": "nginx/1.18", "x-powered-by": "Express"},
            ),
            EndpointInfo(
                url="https://example.com/api/users",
                method="GET",
                status_code=200,
                content_type="application/json",
                params=["id"],
                headers={},
            ),
        ],
        forms=[
            FormData(
                url="https://example.com/login",
                action="https://example.com/auth",
                method="POST",
                fields=[
                    FormField(name="username", field_type="text"),
                    FormField(name="password", field_type="password"),
                ],
                is_login_form=True,
                has_csrf_token=False,
            ),
            FormData(
                url="https://example.com/upload",
                action="https://example.com/upload",
                method="POST",
                fields=[
                    FormField(name="file", field_type="file"),
                    FormField(name="desc", field_type="text"),
                ],
                is_file_upload=True,
                has_csrf_token=True,
            ),
        ],
    )


def test_attack_surface_analysis(rich_crawl):
    analyzer = AttackSurfaceAnalyzer(rich_crawl)
    surface = analyzer.analyze()

    assert surface["total_attack_vectors"] > 0
    assert len(surface["entry_points"]) > 0
    assert len(surface["high_value_targets"]) > 0
    assert len(surface["api_endpoints"]) > 0
    assert len(surface["file_upload_points"]) > 0
    assert surface["authentication_surface"]["login_forms_found"] == 1
    assert surface["technology_fingerprint"]["server"] == "nginx/1.18"


def test_attack_surface_high_value_targets(rich_crawl):
    analyzer = AttackSurfaceAnalyzer(rich_crawl)
    surface = analyzer.analyze()

    target_urls = [t["url"] for t in surface["high_value_targets"]]
    assert "https://example.com/login" in target_urls
    assert "https://example.com/admin" in target_urls
    assert "https://example.com/api/users" in target_urls


def test_enrich_vulnerability_xss(rich_crawl):
    analyzer = AttackSurfaceAnalyzer(rich_crawl)
    vuln = Vulnerability(
        name="Reflected XSS",
        category="XSS",
        severity="high",
        url="https://example.com/search",
        parameter="q",
        description="XSS found in search param.",
    )

    enriched = analyzer.enrich_vulnerability(vuln)
    assert "ATTACKER PERSPECTIVE" in enriched.description
    assert (
        "phishing" in enriched.description.lower()
        or "session" in enriched.description.lower()
    )


def test_enrich_vulnerability_sqli(rich_crawl):
    analyzer = AttackSurfaceAnalyzer(rich_crawl)
    vuln = Vulnerability(
        name="SQL Injection",
        category="SQLi",
        severity="critical",
        url="https://example.com/api/users",
        parameter="id",
        description="SQL injection in id param.",
    )

    enriched = analyzer.enrich_vulnerability(vuln)
    assert "ATTACKER PERSPECTIVE" in enriched.description
    assert "database" in enriched.description.lower()


def test_enrich_vulnerability_unknown_category(rich_crawl):
    analyzer = AttackSurfaceAnalyzer(rich_crawl)
    vuln = Vulnerability(
        name="Custom Finding",
        category="Custom Category",
        severity="low",
        url="https://example.com",
        description="Some finding.",
    )

    enriched = analyzer.enrich_vulnerability(vuln)
    # Should not crash, description stays the same
    assert enriched.description == "Some finding."


def test_exploitation_playbook_coverage():
    """Verify we have playbooks for all major categories."""
    expected = [
        "XSS",
        "SQLi",
        "CSRF",
        "Broken Access Control",
        "Security Misconfiguration",
        "Sensitive Data Exposure",
        "Command Injection",
        "SSRF",
        "Directory Traversal",
    ]
    for cat in expected:
        assert cat in EXPLOITATION_PLAYBOOK, f"Missing playbook for {cat}"
        pb = EXPLOITATION_PLAYBOOK[cat]
        assert "attacker_approach" in pb
        assert "exploitation_steps" in pb
        assert "real_world_impact" in pb
        assert len(pb["exploitation_steps"]) >= 3
