"""Tests for scanner modules."""

import pytest
from backend.config import ScanConfig
from backend.models import CrawlResult, EndpointInfo, FormData, FormField
from backend.scanner import ALL_SCANNERS
from backend.scanner.xss import XSSScanner
from backend.scanner.sqli import SQLiScanner
from backend.scanner.csrf import CSRFScanner
from backend.scanner.headers import HeadersScanner
from backend.scanner.clickjack import ClickjackScanner


@pytest.fixture
def config():
    return ScanConfig(
        target_url="http://example.com",
        verify_ssl=False,
    )


@pytest.fixture
def crawl_result():
    return CrawlResult(
        target_url="http://example.com",
        discovered_urls=["http://example.com"],
        endpoints=[
            EndpointInfo(
                url="http://example.com",
                method="GET",
                status_code=200,
                content_type="text/html",
                headers={},
            )
        ],
        forms=[],
    )


@pytest.fixture
def crawl_result_with_forms():
    return CrawlResult(
        target_url="http://example.com",
        discovered_urls=["http://example.com", "http://example.com/login"],
        endpoints=[
            EndpointInfo(
                url="http://example.com",
                method="GET",
                status_code=200,
                content_type="text/html",
            ),
        ],
        forms=[
            FormData(
                url="http://example.com/login",
                action="http://example.com/auth",
                method="POST",
                fields=[
                    FormField(name="username", field_type="text"),
                    FormField(name="password", field_type="password"),
                ],
                is_login_form=True,
                has_csrf_token=False,
            ),
        ],
    )


def test_all_scanners_registered():
    assert len(ALL_SCANNERS) == 30
    names = [s.name for s in ALL_SCANNERS]
    assert "xss" in names
    assert "sqli" in names
    assert "csrf" in names
    assert "headers" in names
    assert "traversal" in names
    assert "cmdi" in names
    assert "ssrf" in names
    assert "idor" in names
    assert "auth" in names
    assert "upload" in names
    assert "redirect" in names
    assert "clickjack" in names
    assert "jwt" in names
    assert "admin" in names
    assert "infoleak" in names
    assert "cors" in names
    assert "secrets" in names
    assert "api_mass_assignment" in names
    assert "api_method_auth" in names
    assert "api_inventory" in names
    assert "api_pagination" in names
    assert "dos" in names


def test_scanner_init(config, crawl_result):
    for scanner_cls in ALL_SCANNERS:
        scanner = scanner_cls(config, crawl_result)
        assert scanner.name
        assert scanner.config is config
        assert scanner.crawl_result is crawl_result
        assert scanner.findings == []


@pytest.mark.asyncio
async def test_headers_scanner(config, crawl_result):
    scanner = HeadersScanner(config, crawl_result)
    findings = await scanner.scan()
    # example.com should be missing several security headers
    assert len(findings) > 0
    categories = {f.category for f in findings}
    assert "Security Misconfiguration" in categories


@pytest.mark.asyncio
async def test_clickjack_scanner(config, crawl_result):
    scanner = ClickjackScanner(config, crawl_result)
    findings = await scanner.scan()
    assert len(findings) > 0
    assert findings[0].category == "Clickjacking"


@pytest.mark.asyncio
async def test_csrf_with_no_token(config, crawl_result_with_forms):
    scanner = CSRFScanner(config, crawl_result_with_forms)
    findings = await scanner.scan()
    csrf_findings = [f for f in findings if "CSRF Token" in f.name]
    assert len(csrf_findings) > 0


@pytest.mark.asyncio
async def test_xss_csp_check(config, crawl_result):
    scanner = XSSScanner(config, crawl_result)
    findings = await scanner.scan()
    csp_findings = [f for f in findings if "Content-Security-Policy" in f.name]
    assert len(csp_findings) > 0


@pytest.mark.asyncio
async def test_sqli_no_false_positives(config, crawl_result):
    """SQLi scanner should not flag example.com (no injectable params)."""
    scanner = SQLiScanner(config, crawl_result)
    findings = await scanner.scan()
    assert len(findings) == 0


def test_sqli_error_patterns():
    scanner = SQLiScanner.__new__(SQLiScanner)

    # Should detect MySQL error
    found, match = scanner._check_sql_errors(
        "You have an error in your SQL syntax near 'test'"
    )
    assert found is True

    # Should detect Oracle error
    found, match = scanner._check_sql_errors("ORA-01756: quoted string")
    assert found is True

    # Should not flag normal text
    found, match = scanner._check_sql_errors("Welcome to our website")
    assert found is False
