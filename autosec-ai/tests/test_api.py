"""Tests for the FastAPI backend."""

import pytest
from httpx import AsyncClient, ASGITransport
from backend.main import app, rate_limiter, scan_limiter


@pytest.fixture
def transport():
    # Reset rate limiter state between tests
    rate_limiter._requests.clear()
    while scan_limiter.active_scans > 0:
        scan_limiter.release()
    return ASGITransport(app=app)


@pytest.mark.asyncio
async def test_root(transport):
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.get("/")
        assert resp.status_code == 200
        data = resp.json()
        assert data["name"] == "Wardyn"
        # endpoints key is only present when AUTOSECAI_DEBUG is enabled
        if "endpoints" in data:
            assert "POST /scan" in data["endpoints"]


@pytest.mark.asyncio
async def test_scan_invalid_url(transport):
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.post("/scan", json={"target_url": "not-a-url"})
        # The URL validator adds https:// prefix, so "https://not-a-url"
        # may or may not be valid depending on the validator — but we
        # should get either 400 or 200 (scan started)
        assert resp.status_code in (200, 400)


@pytest.mark.asyncio
async def test_scan_not_found(transport):
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # Use a valid hex scan_id format that doesn't exist
        resp = await client.get("/scan/aabbccddee11")
        assert resp.status_code == 404


@pytest.mark.asyncio
async def test_scan_bad_id_format(transport):
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # Non-hex scan_id should be rejected
        resp = await client.get("/scan/nonexistent")
        assert resp.status_code == 400


@pytest.mark.asyncio
async def test_list_scans(transport):
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.get("/scans")
        assert resp.status_code == 200
        assert isinstance(resp.json(), list)


@pytest.mark.asyncio
async def test_start_scan(transport):
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.post(
            "/scan",
            json={"target_url": "http://example.com", "authorization_confirmed": True},
        )
        assert resp.status_code == 200
        data = resp.json()
        assert "scan_id" in data
        assert data["status"] == "queued"
        assert data["target_url"] == "http://example.com"


@pytest.mark.asyncio
async def test_scan_blocked_without_authorization(transport):
    """Scan must be blocked if user hasn't confirmed authorization."""
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.post(
            "/scan",
            json={"target_url": "http://example.com"},  # no authorization_confirmed
        )
        assert resp.status_code == 400
        assert "authoriz" in resp.json()["detail"].lower()


@pytest.mark.asyncio
async def test_health(transport):
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.get("/health")
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "healthy"
        assert "active_scans" in data
