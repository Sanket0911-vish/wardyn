"""Tests for the crawler module."""

import pytest
from backend.config import ScanConfig
from backend.crawler import Crawler


@pytest.fixture
def config():
    return ScanConfig(
        target_url="http://example.com",
        max_crawl_depth=1,
        max_pages=3,
        verify_ssl=False,
    )


def test_crawler_init(config):
    crawler = Crawler(config)
    assert crawler.base_domain == "example.com"
    assert crawler.base_scheme == "http"
    assert len(crawler.visited) == 0


def test_is_in_scope(config):
    crawler = Crawler(config)
    assert crawler._is_in_scope("http://example.com/page") is True
    assert crawler._is_in_scope("http://other.com/page") is False
    assert crawler._is_in_scope("/relative/path") is True


def test_should_skip(config):
    crawler = Crawler(config)
    assert crawler._should_skip("http://example.com/image.png") is True
    assert crawler._should_skip("http://example.com/style.css") is True
    assert crawler._should_skip("javascript:void(0)") is True
    assert crawler._should_skip("mailto:test@test.com") is True
    assert crawler._should_skip("http://example.com/page") is False


def test_normalize_url(config):
    crawler = Crawler(config)

    # Relative URL
    result = crawler._normalize_url("/about", "http://example.com/page")
    assert result == "http://example.com/about"

    # Fragment stripping
    result = crawler._normalize_url("/about#section", "http://example.com/")
    assert result == "http://example.com/about"

    # Empty and anchor-only
    assert crawler._normalize_url("", "http://example.com/") is None
    assert crawler._normalize_url("#top", "http://example.com/") is None

    # Out of scope
    result = crawler._normalize_url(
        "http://other.com/page", "http://example.com/"
    )
    assert result is None
    assert "http://other.com/page" in crawler.external_urls


def test_extract_params(config):
    crawler = Crawler(config)
    params = crawler._extract_params("http://example.com/search?q=test&page=1")
    assert "q" in params
    assert "page" in params


def test_extract_emails(config):
    crawler = Crawler(config)
    html = '<a href="mailto:admin@example.com">Contact admin@example.com</a>'
    emails = crawler._extract_emails(html)
    assert "admin@example.com" in emails


@pytest.mark.asyncio
async def test_crawl_live(config):
    """Integration test against example.com."""
    crawler = Crawler(config)
    result = await crawler.crawl()

    assert result.target_url == "http://example.com"
    assert len(result.discovered_urls) >= 1
    assert len(result.endpoints) >= 1
    assert result.crawl_duration_seconds > 0
    assert "http://example.com" in result.discovered_urls
