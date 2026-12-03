"""
Offline tests for the opencode AI backend integration:

  * OpencodeClient event-stream parsing + availability detection
  * AIAgent provider chain (opencode -> anthropic -> rule-based) fallbacks
  * MasterTester safety guards (scope, methods, headers) and the bounded
    agentic loop, executed against a fake HTTP transport (no sockets).

Nothing here launches opencode or opens a network connection.
"""

import json

import pytest

from backend.ai_agent.opencode_client import OpencodeClient
from backend.ai_agent.master_tester import MasterTester
from backend.ai_agent.agent import (
    AIAgent,
    PROVIDER_OPENCODE,
    PROVIDER_RULE,
)
from backend.config import ScanConfig
from backend.models import CrawlResult, EndpointInfo


TARGET = "https://target.example"


@pytest.fixture
def config():
    return ScanConfig(target_url=TARGET, verify_ssl=False)


# --------------------------------------------------------------------------
# OpencodeClient.parse_events
# --------------------------------------------------------------------------


def test_parse_events_joins_text_parts():
    raw = "\n".join(
        [
            json.dumps({"type": "step_start"}),
            json.dumps({"type": "text", "part": {"type": "text", "text": "Hello "}}),
            json.dumps({"type": "tool", "part": {"type": "tool"}}),
            json.dumps({"type": "text", "part": {"type": "text", "text": "world"}}),
            json.dumps({"type": "step_finish"}),
        ]
    )
    assert OpencodeClient.parse_events(raw) == "Hello world"


def test_parse_events_ignores_non_text_parts():
    raw = json.dumps({"type": "text", "part": {"type": "reasoning", "text": "nope"}})
    assert OpencodeClient.parse_events(raw) == ""


def test_parse_events_plain_text_fallback():
    assert OpencodeClient.parse_events("not json at all") == "not json at all"


def test_parse_events_empty():
    assert OpencodeClient.parse_events("") == ""


def test_is_available_existing_and_missing():
    assert OpencodeClient.is_available("/bin/sh") is True
    assert OpencodeClient.is_available("/no/such/binary-opencode") is False


def test_lockdown_does_not_deny_read():
    # Regression: denying `read` makes opencode's free tier 403. The managed
    # agent must keep read enabled.
    cfg = OpencodeClient()._ensure_runtime_dir()
    import pathlib

    data = json.loads((pathlib.Path(cfg) / "opencode.json").read_text())
    assert data["permission"].get("read") != "deny"
    assert data["permission"]["bash"] == "deny"
    assert data["permission"]["webfetch"] == "deny"


# --------------------------------------------------------------------------
# AIAgent provider chain
# --------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_agent_falls_back_to_rule_when_nothing_available(config, monkeypatch):
    monkeypatch.setattr(
        OpencodeClient, "is_available", staticmethod(lambda binary="opencode": False)
    )
    config.anthropic_api_key = ""
    agent = AIAgent(config)
    analysis = await agent.analyze(CrawlResult(target_url=TARGET), [])
    assert agent.provider == PROVIDER_RULE
    assert analysis.summary


@pytest.mark.asyncio
async def test_agent_uses_opencode_when_available(config, monkeypatch):
    monkeypatch.setattr(
        OpencodeClient, "is_available", staticmethod(lambda binary="opencode": True)
    )

    async def fake_run(self, prompt, **kwargs):
        return json.dumps(
            {
                "summary": "ok",
                "risk_rating": "Low",
                "attacker_narrative": "n",
                "attack_chains": [],
                "missed_attack_surfaces": [],
                "suggested_next_tests": [],
                "payload_ideas": [],
                "prioritized_vulns": [],
                "quick_wins": [],
            }
        )

    monkeypatch.setattr(OpencodeClient, "run", fake_run)
    agent = AIAgent(config)
    analysis = await agent.analyze(CrawlResult(target_url=TARGET), [])
    assert agent.provider == PROVIDER_OPENCODE
    assert analysis.risk_rating == "Low"


@pytest.mark.asyncio
async def test_agent_falls_back_when_opencode_errors(config, monkeypatch):
    from backend.ai_agent.opencode_client import OpencodeError

    monkeypatch.setattr(
        OpencodeClient, "is_available", staticmethod(lambda binary="opencode": True)
    )

    async def boom(self, prompt, **kwargs):
        raise OpencodeError("nope")

    monkeypatch.setattr(OpencodeClient, "run", boom)
    config.anthropic_api_key = ""
    agent = AIAgent(config)
    analysis = await agent.analyze(CrawlResult(target_url=TARGET), [])
    assert agent.provider == PROVIDER_RULE
    assert analysis.summary


# --------------------------------------------------------------------------
# MasterTester guards
# --------------------------------------------------------------------------


def test_scope_guard(config):
    mt = MasterTester(config)
    assert mt.is_in_scope(f"{TARGET}/api/x", mt.target_host)
    assert mt.is_in_scope("https://www.target.example/a", mt.target_host)
    assert not mt.is_in_scope("https://evil.example/a", mt.target_host)
    assert not mt.is_in_scope("ftp://target.example/a", mt.target_host)
    assert not mt.is_in_scope("http://localhost/a", "localhost")
    assert not mt.is_in_scope("", mt.target_host)


def test_method_guard():
    assert MasterTester._safe_method("get") == "GET"
    assert MasterTester._safe_method("POST") == "POST"
    assert MasterTester._safe_method("DELETE") is None
    assert MasterTester._safe_method("TRACE") is None


def test_header_cleaning():
    cleaned = MasterTester._clean_headers(
        {
            "Host": "evil.example",
            "Content-Length": "10",
            "X-Test": "1",
            "Authorization": "Bearer x",
        }
    )
    assert "Host" not in cleaned and "Content-Length" not in cleaned
    assert cleaned["X-Test"] == "1"
    assert cleaned["Authorization"] == "Bearer x"


def test_parse_plan_fenced_and_prose():
    assert MasterTester.parse_plan('```json\n{"done": true}\n```') == {"done": True}
    assert MasterTester.parse_plan('sure: {"done": false} ok') == {"done": False}
    assert MasterTester.parse_plan("not json") is None


def test_finding_conversion_scope_and_evidence(config):
    mt = MasterTester(config)
    assert (
        mt._to_vulnerability(
            {"name": "X", "url": "https://evil.example/x", "severity": "high"}, {}
        )
        is None
    )

    v = mt._to_vulnerability(
        {
            "name": "Reflected XSS",
            "category": "XSS",
            "severity": "high",
            "url": f"{TARGET}/?q=1",
            "evidence": "payload reflected unencoded",
        },
        {},
    )
    assert v is not None
    assert v.scanner == "master-opencode"
    assert v.confidence == "medium"

    # evidence inferred from the referenced probe result
    executed = {
        "r1": {
            "id": "r1",
            "method": "GET",
            "url": f"{TARGET}/?q=1",
            "status": 200,
            "body_snippet": "<script>",
        }
    }
    v2 = mt._to_vulnerability(
        {"name": "XSS", "url": f"{TARGET}/?q=1", "request_id": "r1"}, executed
    )
    assert "status 200" in v2.evidence

    # no evidence -> low confidence (would be filtered in moderate)
    v3 = mt._to_vulnerability({"name": "N", "url": f"{TARGET}/x"}, {})
    assert v3.confidence == "low"


def test_invalid_severity_and_confidence_default(config):
    mt = MasterTester(config)
    v = mt._to_vulnerability(
        {
            "name": "N",
            "url": f"{TARGET}/x",
            "severity": "bogus",
            "confidence": "bogus",
            "evidence": "e",
        },
        {},
    )
    assert v.severity == "medium"
    assert v.confidence == "medium"


# --------------------------------------------------------------------------
# MasterTester execution + bounded loop
# --------------------------------------------------------------------------


class _FakeResponse:
    def __init__(self, status=200, text="ok", headers=None):
        self.status_code = status
        self.text = text
        self.headers = headers or {"content-type": "text/html"}


class _FakeHTTP:
    def __init__(self):
        self.calls = []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def request(self, method, url, headers=None, content=None):
        self.calls.append({"method": method, "url": url, "headers": headers or {}})
        return _FakeResponse()


@pytest.mark.asyncio
async def test_execute_refuses_out_of_scope_and_bad_method(config):
    mt = MasterTester(config)
    http = _FakeHTTP()

    assert (
        await mt._execute(http, {"method": "GET", "url": "https://evil.example/x"})
        is None
    )
    assert await mt._execute(http, {"method": "DELETE", "url": f"{TARGET}/x"}) is None
    assert http.calls == []

    ok = await mt._execute(http, {"method": "GET", "url": f"{TARGET}/x"})
    assert ok["status"] == 200
    assert len(http.calls) == 1


@pytest.mark.asyncio
async def test_execute_strips_forbidden_headers(config):
    mt = MasterTester(config)
    http = _FakeHTTP()
    await mt._execute(
        http,
        {"method": "GET", "url": f"{TARGET}/x", "headers": {"Host": "evil.example"}},
    )
    assert "Host" not in http.calls[0]["headers"]


@pytest.mark.asyncio
async def test_run_disabled_without_flag(config):
    mt = MasterTester(config)
    assert await mt.run(CrawlResult(target_url=TARGET)) == []


@pytest.mark.asyncio
async def test_run_bounded_loop_filters_out_of_scope(config, monkeypatch):
    config.ai_active_testing = True
    config.scan_mode = "moderate"
    config.ai_active_max_rounds = 3

    monkeypatch.setattr(
        OpencodeClient, "is_available", staticmethod(lambda binary="opencode": True)
    )

    plans = [
        json.dumps(
            {
                "done": False,
                "requests": [
                    {"id": "r1", "method": "GET", "url": f"{TARGET}/ok"},
                    {"id": "r2", "method": "GET", "url": "https://evil.example/steal"},
                ],
                "findings": [
                    {
                        "name": "XSS",
                        "category": "XSS",
                        "severity": "high",
                        "url": f"{TARGET}/ok",
                        "evidence": "reflected",
                        "request_id": "r1",
                    },
                    {
                        "name": "Bad",
                        "url": "https://evil.example/x",
                        "severity": "high",
                    },
                ],
            }
        ),
        json.dumps({"done": True, "requests": [], "findings": []}),
    ]
    calls = {"n": 0}

    async def fake_run(self, prompt, **kwargs):
        i = calls["n"]
        calls["n"] += 1
        return (
            plans[i] if i < len(plans) else json.dumps({"done": True, "requests": []})
        )

    monkeypatch.setattr(OpencodeClient, "run", fake_run)

    http = _FakeHTTP()
    monkeypatch.setattr(MasterTester, "_make_client", lambda self: http)

    mt = MasterTester(config)
    findings = await mt.run(CrawlResult(target_url=TARGET))

    # only the in-scope request was executed
    assert len(http.calls) == 1
    assert http.calls[0]["url"] == f"{TARGET}/ok"
    # only the in-scope finding survived
    assert [v.name for v in findings] == ["XSS"]
    assert findings[0].scanner == "master-opencode"


@pytest.mark.asyncio
async def test_run_stops_at_request_cap(config, monkeypatch):
    config.ai_active_testing = True
    config.scan_mode = "attack"
    config.ai_active_max_rounds = 5
    config.ai_active_max_requests = 2

    monkeypatch.setattr(
        OpencodeClient, "is_available", staticmethod(lambda binary="opencode": True)
    )

    async def fake_run(self, prompt, **kwargs):
        return json.dumps(
            {
                "done": False,
                "requests": [
                    {"id": "a", "method": "GET", "url": f"{TARGET}/a"},
                    {"id": "b", "method": "GET", "url": f"{TARGET}/b"},
                    {"id": "c", "method": "GET", "url": f"{TARGET}/c"},
                ],
                "findings": [],
            }
        )

    monkeypatch.setattr(OpencodeClient, "run", fake_run)

    http = _FakeHTTP()
    monkeypatch.setattr(MasterTester, "_make_client", lambda self: http)

    mt = MasterTester(config)
    await mt.run(CrawlResult(target_url=TARGET))
    assert len(http.calls) == 2


def test_base_context_excludes_out_of_scope(config):
    mt = MasterTester(config)
    crawl = CrawlResult(
        target_url=TARGET,
        discovered_urls=[f"{TARGET}/a", "https://evil.example/b"],
        endpoints=[EndpointInfo(url="https://evil.example/c")],
    )
    ctx = mt._build_base_context(crawl)
    assert f"{TARGET}/a" in ctx
    assert "evil.example" not in ctx
