"""Tests for the scan orchestrator."""

import pytest
from backend.config import ScanConfig
from backend.models import ScanReport, ScanStatus
from backend.orchestrator import ScanOrchestrator


@pytest.fixture
def config():
    return ScanConfig(
        target_url="http://example.com",
        max_crawl_depth=1,
        max_pages=3,
        scan_policy="quick",  # Fast policy for tests
        verify_ssl=False,
        zap_enabled=False,
        ai_enabled=False,
    )


@pytest.mark.asyncio
async def test_full_scan(config):
    """Full end-to-end scan against example.com."""
    report = ScanReport(scan_id="e2e_test", target_url=config.target_url)
    orchestrator = ScanOrchestrator(config, report)
    result = await orchestrator.run()

    assert result.status == ScanStatus.COMPLETED
    assert result.scan_end != ""
    assert result.crawl_result is not None
    assert len(result.crawl_result.discovered_urls) >= 1
    assert len(result.vulnerabilities) > 0
    assert result.ai_analysis is not None
    assert result.ai_analysis.risk_rating != ""
    # Allow tool-related warnings (e.g., nuclei timeout) but no fatal errors
    fatal_errors = [e for e in result.errors if "Fatal" in e]
    assert fatal_errors == []


@pytest.mark.asyncio
async def test_scan_unreachable_target():
    """Scan should handle unreachable targets gracefully."""
    config = ScanConfig(
        target_url="http://192.0.2.1",  # TEST-NET — guaranteed unreachable
        max_crawl_depth=1,
        max_pages=1,
        verify_ssl=False,
        zap_enabled=False,
        ai_enabled=False,
        crawl_timeout=3.0,
        scan_timeout=3.0,
    )
    report = ScanReport(scan_id="unreachable", target_url=config.target_url)
    orchestrator = ScanOrchestrator(config, report)
    result = await orchestrator.run()

    # Should complete (not crash), but with errors or no findings
    assert result.status == ScanStatus.COMPLETED
    assert result.scan_end != ""


def test_deduplication():
    """Test that duplicate findings are removed."""
    config = ScanConfig(target_url="http://example.com", verify_ssl=False)
    report = ScanReport(scan_id="dedup", target_url="http://example.com")
    orchestrator = ScanOrchestrator(config, report)

    from backend.models import Vulnerability

    dupes = [
        Vulnerability(
            name="Test Finding",
            category="XSS",
            severity="high",
            url="http://example.com",
            parameter="q",
        ),
        Vulnerability(
            name="Test Finding",
            category="XSS",
            severity="high",
            url="http://example.com",
            parameter="q",
        ),
        Vulnerability(
            name="Different Finding",
            category="SQLi",
            severity="critical",
            url="http://example.com",
            parameter="id",
        ),
    ]

    result = orchestrator._deduplicate(dupes)
    assert len(result) == 2
