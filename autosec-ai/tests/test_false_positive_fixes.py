"""
Regression tests for the false positives reported against a live target:

  * cmdi  -> 2 CRITICAL ("| whoami" matched a single backslash in the page)
  * xss   -> 2 HIGH (HTML/JS-encoded reflection still matched the alnum marker)
  * recon -> 2 HIGH (PUT/DELETE returned 200 because the SPA front controller
             answers 200 for every method) + TRACE 500 misreported as XST

Everything here is offline: responses are canned, no sockets are opened.
"""

import pytest

from backend.config import ScanConfig
from backend.models import CrawlResult, EndpointInfo
from backend.scanner.cmdi import CommandInjectionScanner, OUTPUT_PAYLOADS
from backend.scanner.xss import XSSScanner, XSS_PAYLOADS, _sub
from backend.scanner.dos import DoSScanner
from backend.scanner.cors import CORSScanner
from backend.scanner.ssti import SSTIScanner
from backend.tools.curl_tool import CurlProbe


# --------------------------------------------------------------------------
# fixtures
# --------------------------------------------------------------------------


@pytest.fixture
def config():
    return ScanConfig(target_url="https://target.example", verify_ssl=False)


@pytest.fixture
def crawl_result():
    return CrawlResult(
        target_url="https://target.example",
        discovered_urls=["https://target.example"],
        endpoints=[
            EndpointInfo(
                url="https://target.example",
                method="GET",
                status_code=200,
                content_type="text/html",
                headers={},
                params=["username", "password"],
            )
        ],
        forms=[],
    )


def _resp(text: str, status: int = 200, url: str = "https://target.example"):
    """Build a canned httpx.Response."""
    import httpx

    return httpx.Response(
        status,
        text=text,
        request=httpx.Request("GET", url),
    )


# The app served this for the injected XSS payload: tags/brackets escaped
# for a JS context, while the alphanumeric marker survived verbatim.
ENCODED_SAFE_RESPONSE = (
    '<html><body><div data-x="\\u003cscript\\u003e'
    'alert(\\u0022ASAIx0001\\u0022)\\u003c/script\\u003e">'
    "ASAIx0001</div></body></html>"
)

# A genuinely vulnerable response: the payload present and unescaped.
RAW_VULNERABLE_RESPONSE = (
    '<html><body>search: <script>alert("ASAIx0001")</script> ' "injected</body></html>"
)

# Benign page body — contains a backslash (escaped quote / JS path), which is
# what made the single-character cmdi marker match 100% of the time.
BASELINE_PAGE = (
    "<html><head><title>App</title></head><body>"
    'var p = "C:\\windows\\system32"; var q = \\"ok\\";'
    "form username and password fields here</body></html>"
)


# ==========================================================================
# XSS
# ==========================================================================
def test_xss_does_not_flag_encoded_reflection():
    """Alphanumeric marker present, but markup escaped -> NOT a finding."""
    s = XSSScanner.__new__(XSSScanner)
    for payload_t, raw_t in XSS_PAYLOADS:
        raw = _sub(raw_t, "x0001")
        reflected, _ = XSSScanner._is_reflected(s, ENCODED_SAFE_RESPONSE, raw)
        assert reflected is False, f"encoded response matched raw={raw!r}"


def test_xss_still_flags_unescaped_reflection():
    """Control: a truly unescaped payload must still be detected."""
    s = XSSScanner.__new__(XSSScanner)
    payload_t, raw_t = XSS_PAYLOADS[0]  # <script>alert(...)
    raw = _sub(raw_t, "x0001")
    reflected, evidence = XSSScanner._is_reflected(s, RAW_VULNERABLE_RESPONSE, raw)
    assert reflected is True
    assert evidence == raw


def test_xss_payload_templates_expand_without_brace_errors():
    """Regression: str.format() raised ValueError on the ${...} payloads."""
    for payload_t, raw_t in XSS_PAYLOADS:
        p = _sub(payload_t, "x0007")
        r = _sub(raw_t, "x0007")
        assert "ASAIx0007" in p
        assert "ASAIx0007" in r
        assert "{marker}" not in p and "{marker}" not in r


# ==========================================================================
# CMDi
# ==========================================================================
def test_cmdi_has_no_vacuous_markers():
    """A marker that is mere page noise can never be a signal."""
    weak = [
        m
        for _, m in OUTPUT_PAYLOADS
        if m in ("\\", "", " ", "a", "0", "/") or len(m) < 3
    ]
    assert weak == [], f"weak cmdi markers still present: {weak}"


def test_cmdi_no_finding_when_marker_only_in_baseline():
    """
    Marker already exists before injection -> baseline gate must suppress it.
    This is the exact '| whoami' + backslash failure mode.
    """
    s = CommandInjectionScanner(
        config=ScanConfig(target_url="https://target.example", verify_ssl=False),
        crawl_result=CrawlResult(
            target_url="https://target.example",
            discovered_urls=[],
            endpoints=[
                EndpointInfo(
                    url="https://target.example",
                    method="GET",
                    status_code=200,
                    content_type="text/html",
                    headers={},
                )
            ],
            forms=[],
        ),
    )

    # Every request (control + injected) returns the same page, which
    # contains "uid=" so the marker is present in the baseline.
    page = BASELINE_PAGE + " runtime uid=abc123 root:x"

    async def _fake_request(client, method, url, **kwargs):
        return _resp(page)

    s._request = _fake_request
    result = __import__("asyncio").run(
        s._test_output_based(None, "https://target.example", "username", "GET")
    )
    assert result is False, "baseline marker must suppress the finding"
    assert s.findings == []


def test_cmdi_reports_only_new_output():
    """Control: a marker absent from baseline but present after injection."""
    s = CommandInjectionScanner(
        config=ScanConfig(target_url="https://target.example", verify_ssl=False),
        crawl_result=CrawlResult(
            target_url="https://target.example",
            discovered_urls=[],
            endpoints=[
                EndpointInfo(
                    url="https://target.example",
                    method="GET",
                    status_code=200,
                    content_type="text/html",
                    headers={},
                )
            ],
            forms=[],
        ),
    )

    baseline = BASELINE_PAGE  # no 'root:' anywhere
    injected = BASELINE_PAGE + "\nroot:x:0:0:root:/root:/bin/sh"

    async def _fake_request(client, method, url, **kwargs):
        params = kwargs.get("params")
        if params and list(params.values())[0] == "wardyn_baseline_probe":
            return _resp(baseline)
        return _resp(injected)

    s._request = _fake_request
    result = __import__("asyncio").run(
        s._test_output_based(None, "https://target.example", "username", "GET")
    )
    assert result is True
    assert len(s.findings) == 1


def test_cmdi_fails_closed_without_baseline():
    """No control response -> report nothing rather than guess."""
    s = CommandInjectionScanner(
        config=ScanConfig(target_url="https://target.example", verify_ssl=False),
        crawl_result=CrawlResult(
            target_url="https://target.example",
            discovered_urls=[],
            endpoints=[],
            forms=[],
        ),
    )

    async def _fake_request(client, method, url, **kwargs):
        return None

    s._request = _fake_request
    result = __import__("asyncio").run(
        s._test_output_based(None, "https://target.example", "username", "GET")
    )
    assert result is False
    assert s.findings == []


# ==========================================================================
# HTTP dangerous methods
# ==========================================================================
def test_method_helpers():
    # same page (front controller) -> suppress
    assert CurlProbe._same_page(BASELINE_PAGE, BASELINE_PAGE) is True
    assert CurlProbe._same_page(BASELINE_PAGE, BASELINE_PAGE + "\n") is True
    # genuinely different content -> not the same page
    assert CurlProbe._same_page(BASELINE_PAGE, '{"created":"id-1"}') is False
    # missing baseline -> fail closed (treated as same)
    assert CurlProbe._same_page("", '{"created":"id-1"}') is True

    # TRACE 500 / no echo -> not XST
    assert CurlProbe._trace_echoes("Internal Server Error") is False
    assert CurlProbe._trace_echoes("") is False
    # real TRACE echo
    assert (
        CurlProbe._trace_echoes("TRACE / HTTP/1.1\r\nHost: target.example\r\n\r\n")
        is True
    )


def _run_methods(monkeypatch, responses):
    """responses: {method: (status, body)} keyed by method; GET is baseline."""
    calls = []

    async def _capture(url, method):
        calls.append(method)
        return responses.get(method, (None, ""))

    monkeypatch.setattr(CurlProbe, "_capture", staticmethod(_capture))
    return (
        __import__("asyncio").run(
            CurlProbe.test_dangerous_methods("https://target.example")
        ),
        calls,
    )


def test_method_trace_500_is_not_reported(monkeypatch):
    """Original FP: TRACE -> 500 was reported as XST risk."""
    results, _ = _run_methods(
        monkeypatch,
        {
            "GET": (200, BASELINE_PAGE),
            "TRACE": (500, "Internal Server Error"),
            "PUT": (200, BASELINE_PAGE),
            "DELETE": (200, BASELINE_PAGE),
        },
    )
    assert results == [], f"expected no findings, got {results}"


def test_method_spa_shell_200_is_not_reported(monkeypatch):
    """Original FP: Next.js answers 200 with the same page for PUT/DELETE."""
    results, _ = _run_methods(
        monkeypatch,
        {
            "GET": (200, BASELINE_PAGE),
            "TRACE": (405, ""),
            "PUT": (200, BASELINE_PAGE),
            "DELETE": (200, BASELINE_PAGE),
        },
    )
    assert results == [], f"expected no findings, got {results}"


def test_method_unavailable_baseline_reports_nothing(monkeypatch):
    """Fail-closed: without a control response nothing can be inferred."""
    results, _ = _run_methods(
        monkeypatch,
        {
            "GET": (None, ""),
            "PUT": (200, "different content"),
        },
    )
    assert results == []


def test_method_true_positive_still_reported(monkeypatch):
    """Control: a real distinct 2xx read-only response must still be caught."""
    results, _ = _run_methods(
        monkeypatch,
        {
            "GET": (200, BASELINE_PAGE),
            "TRACE": (405, ""),
            "OPTIONS": (200, "Allow: GET, HEAD, OPTIONS"),
            "HEAD": (200, ""),
        },
    )
    methods = {r["method"] for r in results}
    assert methods == {"OPTIONS"}, f"got {results}"


def test_trace_echoing_is_reported(monkeypatch):
    results, _ = _run_methods(
        monkeypatch,
        {
            "GET": (200, BASELINE_PAGE),
            "TRACE": (200, "TRACE / HTTP/1.1\r\nHost: target.example\r\n\r\n"),
            "PUT": (405, ""),
            "DELETE": (405, ""),
        },
    )
    assert {r["method"] for r in results} == {"TRACE"}


# ==========================================================================
# Helpers for building scanners offline
# ==========================================================================
def _mk(cls, crawl_result):
    return cls(
        config=ScanConfig(target_url="https://target.example", verify_ssl=False),
        crawl_result=crawl_result,
    )


def _cr():
    return CrawlResult(
        target_url="https://target.example",
        discovered_urls=["https://target.example"],
        endpoints=[
            EndpointInfo(
                url="https://target.example",
                method="GET",
                status_code=200,
                content_type="text/html",
                headers={},
            )
        ],
        forms=[],
    )


# ==========================================================================
# XSS — context-dependent payloads must not FP in JSON/JS reflection
# ==========================================================================
def test_xss_bare_javascript_in_json_is_not_flagged():
    """A `javascript:` echoed into a JSON blob is not executable XSS."""
    body = '{"username":"javascript:alert(\'ASAIx0015\')"}'
    s = XSSScanner.__new__(XSSScanner)
    # no markup in the raw confirmation -> gate rejects it
    assert (
        XSSScanner._is_reflected(s, body, "javascript:alert('ASAIx0015')")[0] is False
    )


def test_xss_anchor_javascript_positive_control():
    """The full markup (href=javascript:) must still be detected."""
    s = XSSScanner.__new__(XSSScanner)
    raw = "<a href=\"javascript:alert('ASAIx0015')\">x</a>"
    assert XSSScanner._is_reflected(s, f"<div>{raw}</div>", raw)[0] is True


def test_xss_all_payloads_have_markup_confirmations():
    """Every confirmation string must contain real markup (parser guarantee)."""
    for _, raw_t in XSS_PAYLOADS:
        raw = _sub(raw_t, "x0001")
        assert "<" in raw or ">" in raw, f"non-markup raw still present: {raw!r}"


# ==========================================================================
# DoS — correct rejection / no-429 are not vulnerabilities
# ==========================================================================
def test_dos_oversized_header_rejection_is_not_reported():
    """431/413 means the server protected itself -> no finding."""
    s = _mk(DoSScanner, _cr())

    async def _fake_request(client, method, url, **kwargs):
        return _resp("", status=431, url=url)

    s._request = _fake_request
    __import__("asyncio").run(s._test_large_header(None, "https://target.example"))
    assert s.findings == [], "431 rejection must not be a DoS finding"


def test_dos_rapid_requests_without_rate_limit_is_not_reported():
    """10 successful GETs is normal; missing 429s is the ratelimit scanner."""
    s = _mk(DoSScanner, _cr())

    async def _fake_request(client, method, url, **kwargs):
        return _resp(BASELINE_PAGE, status=200, url=url)

    s._request = _fake_request
    __import__("asyncio").run(s._test_rapid_requests(None, "https://target.example"))
    assert s.findings == [], "no-429 must not be a HIGH DoS finding"


def test_dos_rapid_requests_with_errors_reported_low():
    """Server 5xx under load IS a real (low) signal."""
    s = _mk(DoSScanner, _cr())

    async def _fake_request(client, method, url, **kwargs):
        return _resp("err", status=503, url=url)

    s._request = _fake_request
    __import__("asyncio").run(s._test_rapid_requests(None, "https://target.example"))
    assert len(s.findings) == 1
    assert str(s.findings[0].severity) == "low"


# ==========================================================================
# BaseScanner._request must accept a per-call timeout (cors crashed without)
# ==========================================================================
def test_request_accepts_timeout_kwarg():
    s = _mk(CORSScanner, _cr())
    seen = {}

    class _FakeClient:
        async def request(self, method, url, **kwargs):
            seen.update(kwargs)
            return _resp("ok", status=200, url=url)

    s._request_count = 0  # skip inter-request delay
    out = __import__("asyncio").run(
        s._request(_FakeClient(), "GET", "https://target.example", timeout=7.0)
    )
    assert out is not None
    assert seen.get("timeout") == 7.0


# ==========================================================================
# SSTI payload construction must not raise on literal braces
# ==========================================================================
def test_ssti_payloads_build_without_brace_errors():
    s = _mk(SSTIScanner, _cr())

    async def _fake_request(client, method, url, **kwargs):
        return _resp("nothing reflected here", status=200, url=url)

    s._request = _fake_request
    # Would previously raise ValueError: unexpected '{' in field name
    __import__("asyncio").run(s._test_param(None, "https://target.example", "q", "GET"))
    assert s.findings == []
