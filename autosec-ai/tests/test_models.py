"""Tests for data models."""

from backend.config import ScanConfig, Severity
from backend.models import (
    CrawlResult,
    FormData,
    FormField,
    EndpointInfo,
    ScanReport,
    ScanRequest,
    ScanResponse,
    ScanStatus,
    Vulnerability,
)


def test_scan_config_defaults():
    config = ScanConfig(target_url="https://example.com")
    assert config.max_crawl_depth == 3
    assert config.max_pages == 50
    assert config.crawl_timeout == 10.0
    assert config.stay_in_scope is True
    assert config.verify_ssl is False  # Default False for scanner compatibility


def test_scan_config_custom():
    config = ScanConfig(
        target_url="https://test.com",
        max_crawl_depth=5,
        max_pages=100,
        auth_token="abc123",
    )
    assert config.max_crawl_depth == 5
    assert config.auth_token == "abc123"


def test_vulnerability_model():
    v = Vulnerability(
        name="Test XSS",
        category="XSS",
        severity=Severity.HIGH,
        url="https://example.com/search",
        parameter="q",
        payload="<script>alert(1)</script>",
    )
    assert v.severity == "high"
    assert v.category == "XSS"
    assert len(v.vuln_id) == 8


def test_form_data_model():
    form = FormData(
        url="https://example.com/login",
        action="https://example.com/auth",
        method="POST",
        fields=[
            FormField(name="username", field_type="text"),
            FormField(name="password", field_type="password"),
            FormField(name="csrf_token", field_type="hidden", value="abc"),
        ],
        is_login_form=True,
        has_csrf_token=True,
    )
    assert form.is_login_form is True
    assert len(form.fields) == 3


def test_scan_report_model():
    report = ScanReport(target_url="https://example.com")
    assert report.status == ScanStatus.COMPLETED
    assert len(report.scan_id) == 12
    assert report.vulnerabilities == []


def test_crawl_result_model():
    result = CrawlResult(
        target_url="https://example.com",
        discovered_urls=["https://example.com", "https://example.com/about"],
    )
    assert len(result.discovered_urls) == 2
    assert result.errors == []
