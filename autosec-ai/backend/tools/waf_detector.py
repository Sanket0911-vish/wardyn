"""
Wardyn - WAF/CDN Detection

Detects Web Application Firewalls and CDNs before scanning.
If a WAF is detected, scanners can adjust behavior and the
report notes the limitation.

Detection methods:
- WAF-specific response headers
- WAF-specific cookies
- Behavioral: send benign vs malicious request, compare responses
"""

from __future__ import annotations

import httpx
from loguru import logger


WAF_HEADERS = {
    "cf-ray": "Cloudflare",
    "cf-cache-status": "Cloudflare",
    "x-sucuri-id": "Sucuri",
    "x-sucuri-cache": "Sucuri",
    "server: cloudflare": "Cloudflare",
    "server: AkamaiGHost": "Akamai",
    "x-akamai-transformed": "Akamai",
    "x-cdn": "Imperva/Incapsula",
    "x-iinfo": "Imperva/Incapsula",
    "x-protected-by": "Generic WAF",
    "x-waf-event-info": "Generic WAF",
    "server: Varnish": "Varnish CDN",
    "x-fastly-request-id": "Fastly",
}

WAF_COOKIES = {
    "__cf_bm": "Cloudflare",
    "_cf_bm": "Cloudflare",
    "incap_ses_": "Imperva/Incapsula",
    "visid_incap_": "Imperva/Incapsula",
    "sucuri_cloudproxy_": "Sucuri",
    "ak_bmsc": "Akamai",
}

WAF_BODY_SIGNATURES = [
    ("cloudflare", "Cloudflare"),
    ("attention required", "Cloudflare/WAF"),
    ("sucuri website firewall", "Sucuri"),
    ("access denied", "Generic WAF"),
    ("request blocked", "Generic WAF"),
    ("web application firewall", "Generic WAF"),
    ("ddos-guard", "DDoS-Guard"),
    ("imperva", "Imperva"),
]


class WAFDetector:
    """Detects WAF/CDN presence before scanning."""

    def __init__(
        self, target_url: str, verify_ssl: bool = False, timeout: float = 10.0
    ) -> None:
        self.target_url = target_url
        self.verify_ssl = verify_ssl
        self.timeout = timeout
        self.detected_waf: str | None = None
        self.detection_method: str = ""

    async def detect(self) -> dict:
        """
        Run WAF detection. Returns dict with:
        - detected: bool
        - waf_name: str or None
        - method: str (how it was detected)
        - impact: str (how this affects scanning)
        """
        logger.info(f"[waf] Checking for WAF/CDN on {self.target_url}")

        result = {
            "detected": False,
            "waf_name": None,
            "method": "",
            "impact": "",
        }

        try:
            async with httpx.AsyncClient(
                verify=self.verify_ssl, timeout=self.timeout, follow_redirects=False
            ) as client:
                # Method 1: Check headers on normal request
                resp = await client.get(self.target_url)
                for _ in range(3):
                    if resp.status_code in (301,302,303,307,308) and resp.headers.get("location"):
                        from urllib.parse import urljoin
                        from backend.utils.security import validate_target_url
                        try:
                            next_url = validate_target_url(urljoin(str(resp.url), resp.headers["location"]))
                        except Exception:
                            break
                        resp = await client.get(next_url)
                    else:
                        break

                # Check headers
                for header_key, waf_name in WAF_HEADERS.items():
                    if ":" in header_key:
                        hk, hv = header_key.split(": ", 1)
                        if resp.headers.get(hk, "").lower() == hv.lower():
                            result.update(
                                detected=True, waf_name=waf_name, method=f"Header: {hk}"
                            )
                            break
                    elif header_key in resp.headers:
                        result.update(
                            detected=True,
                            waf_name=waf_name,
                            method=f"Header: {header_key}",
                        )
                        break

                # Check cookies
                if not result["detected"]:
                    for cookie_name, waf_name in WAF_COOKIES.items():
                        for c in resp.cookies:
                            if cookie_name in c:
                                result.update(
                                    detected=True,
                                    waf_name=waf_name,
                                    method=f"Cookie: {c}",
                                )
                                break

                # Method 2: Behavioral — send a malicious payload
                if not result["detected"]:
                    benign = await client.get(self.target_url)
                    malicious = await client.get(
                        self.target_url,
                        params={"test": '<script>alert("xss")</script>'},
                    )

                    if (
                        malicious.status_code in (403, 406, 429, 503)
                        and benign.status_code == 200
                    ):
                        # Check body for WAF signatures
                        body = malicious.text.lower()
                        for sig, waf_name in WAF_BODY_SIGNATURES:
                            if sig in body:
                                result.update(
                                    detected=True,
                                    waf_name=waf_name,
                                    method=f"Behavioral: {malicious.status_code} + body signature",
                                )
                                break

                        if not result["detected"]:
                            result.update(
                                detected=True,
                                waf_name="Unknown WAF",
                                method=f"Behavioral: benign=200, malicious={malicious.status_code}",
                            )

        except Exception as exc:
            logger.warning(f"[waf] Detection failed: {exc}")

        if result["detected"]:
            result["impact"] = (
                f"{result['waf_name']} detected. Some scanner payloads may be "
                f"blocked, potentially causing false negatives. Consider "
                f"testing from an allowlisted IP or disabling the WAF for testing."
            )
            logger.info(
                f"[waf] WAF detected: {result['waf_name']} ({result['method']})"
            )
        else:
            logger.info("[waf] No WAF/CDN detected")

        return result
