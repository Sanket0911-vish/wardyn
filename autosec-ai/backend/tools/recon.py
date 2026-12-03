"""
Wardyn - Reconnaissance Orchestrator

Coordinates external tool execution and converts raw tool output
into normalized Vulnerability findings.

Runs the configured tools sequentially, handles unavailability
gracefully, and logs everything.
"""

from __future__ import annotations


from loguru import logger

from backend.config import ScanConfig, Severity
from backend.models import CrawlResult, Vulnerability
from backend.tools.curl_tool import CurlProbe
from backend.tools.nmap_tool import NmapTool
from backend.tools.nuclei_tool import NucleiTool
from backend.tools.tool_runner import ToolResult


class ReconOrchestrator:
    """Runs external security tools and normalizes results."""

    def __init__(self, config: ScanConfig) -> None:
        self.config = config
        self.findings: list[Vulnerability] = []
        self.tool_results: list[ToolResult] = []

    async def run(self, crawl_result: CrawlResult) -> list[Vulnerability]:
        """Run all available external tools and return findings."""

        logger.info("[recon] Starting external tool reconnaissance...")

        # Report tool availability
        tools = {
            "nmap": NmapTool.available(),
            "nuclei": NucleiTool.available(),
            "curl": CurlProbe.available(),
        }
        for name, avail in tools.items():
            status = "available" if avail else "NOT INSTALLED"
            logger.info(f"[recon] {name}: {status}")

        # ── Curl probes (always available on Linux) ────────────
        if tools["curl"]:
            await self._run_curl_probes(crawl_result)

        # ── Nmap port scan ─────────────────────────────────────
        if tools["nmap"]:
            await self._run_nmap()

        # ── Nuclei vulnerability scan ──────────────────────────
        if tools["nuclei"]:
            await self._run_nuclei()

        logger.info(
            f"[recon] ═══ Recon complete ═══\n"
            f"  Tools run:    {sum(1 for v in tools.values() if v)}/{len(tools)}\n"
            f"  Findings:     {len(self.findings)}\n"
            f"  Tool results: {len(self.tool_results)}"
        )

        return self.findings

    async def _run_curl_probes(self, crawl_result: CrawlResult) -> None:
        """Run curl-based HTTP probes."""
        logger.info("[recon] Running curl probes...")
        target = self.config.target_url

        # Probe read-only HTTP methods (no request bodies, no data modification)
        try:
            method_results = await CurlProbe.test_dangerous_methods(target)
            for m in method_results:
                if m["method"] not in CurlProbe.SAFE_PROBE_METHODS:
                    continue
                is_trace = m["method"] == "TRACE"
                if is_trace:
                    evidence = (
                        f"HTTP TRACE returned {m['status_code']} and echoed "
                        f"the request back (server-side reflection confirmed)"
                    )
                else:
                    evidence = (
                        f"HTTP {m['method']} returned {m['status_code']} with a "
                        f"response body that differs from the benign GET "
                        f"baseline (not the front-controller page)"
                    )
                self.findings.append(
                    Vulnerability(
                        name=f"Unsafe HTTP Method Enabled: {m['method']}",
                        category="Security Misconfiguration",
                        severity=Severity.MEDIUM if is_trace else Severity.HIGH,
                        url=m["url"],
                        method=m["method"],
                        evidence=evidence,
                        description=m["risk"],
                        impact=(
                            f"The server responds to the read-only {m['method']} "
                            f"method with a distinct successful response, which "
                            f"may expose unintended information or behavior."
                            if not is_trace
                            else "TRACE reflects the request to the caller, which "
                            "may allow credentials to be stolen via XST."
                        ),
                        recommendation=(
                            f"Disable the {m['method']} method in your web server "
                            f"configuration unless explicitly required."
                        ),
                        scanner="recon/curl",
                        confidence="high",
                    )
                )
        except Exception as exc:
            logger.error(f"[recon] Curl method check failed: {exc}")

        # Check SSL
        try:
            ssl_result = await CurlProbe.check_ssl(target)
            self.tool_results.append(ssl_result)

            if ssl_result.stderr:
                stderr_lower = ssl_result.stderr.lower()
                if "expired" in stderr_lower:
                    self.findings.append(
                        Vulnerability(
                            name="Expired SSL/TLS Certificate",
                            category="Security Misconfiguration",
                            severity=Severity.HIGH,
                            url=target,
                            evidence="SSL certificate has expired",
                            description="The SSL/TLS certificate for this site has expired.",
                            impact="Browsers will show security warnings. Users may be vulnerable to MITM attacks.",
                            recommendation="Renew the SSL certificate immediately.",
                            scanner="recon/curl",
                            confidence="high",
                        )
                    )
                if "self signed" in stderr_lower or "self-signed" in stderr_lower:
                    self.findings.append(
                        Vulnerability(
                            name="Self-Signed SSL Certificate",
                            category="Security Misconfiguration",
                            severity=Severity.MEDIUM,
                            url=target,
                            evidence="SSL certificate is self-signed",
                            description="The site uses a self-signed certificate not trusted by browsers.",
                            impact="Users will see certificate warnings. Susceptible to MITM attacks.",
                            recommendation="Obtain a certificate from a trusted Certificate Authority (e.g., Let's Encrypt).",
                            scanner="recon/curl",
                            confidence="high",
                        )
                    )
        except Exception as exc:
            logger.error(f"[recon] SSL check failed: {exc}")

    async def _run_nmap(self) -> None:
        """Run nmap port scan and parse results."""
        logger.info("[recon] Running nmap port scan (safe mode)...")

        result = await NmapTool.scan_ports(self.config.target_url, timeout=90)
        self.tool_results.append(result)

        if result.error or not result.stdout:
            logger.warning(f"[recon] Nmap scan failed: {result.error}")
            return

        # Parse open ports
        ports = NmapTool.parse_open_ports(result.stdout)
        logger.info(f"[recon] Nmap found {len(ports)} open ports")

        for p in ports:
            # Flag potentially risky open ports
            risky_ports = {
                21: (
                    "FTP",
                    "FTP may allow anonymous access or transmit credentials in cleartext",
                ),
                23: (
                    "Telnet",
                    "Telnet transmits all data including passwords in cleartext",
                ),
                25: ("SMTP", "Open SMTP relay can be used for spam/phishing"),
                445: ("SMB", "SMB exposure can lead to EternalBlue-type attacks"),
                3306: ("MySQL", "Database port exposed to the internet"),
                5432: ("PostgreSQL", "Database port exposed to the internet"),
                6379: ("Redis", "Redis typically has no authentication by default"),
                27017: ("MongoDB", "MongoDB may be unauthenticated"),
                9200: ("Elasticsearch", "Elasticsearch may be unauthenticated"),
            }

            if p["port"] in risky_ports:
                svc_name, risk_desc = risky_ports[p["port"]]
                self.findings.append(
                    Vulnerability(
                        name=f"Risky Open Port: {p['port']}/{p['protocol']} ({svc_name})",
                        category="Security Misconfiguration",
                        severity=Severity.HIGH,
                        url=self.config.target_url,
                        evidence=f"Port {p['port']}/{p['protocol']} open — {p['service']} {p['version']}",
                        description=risk_desc,
                        impact=f"Port {p['port']} ({svc_name}) is accessible from the network. {risk_desc}.",
                        recommendation=f"Restrict access to port {p['port']} via firewall rules. If the service is not needed, disable it.",
                        scanner="recon/nmap",
                        confidence="high",
                    )
                )

        # Parse script output
        scripts = NmapTool.parse_scripts(result.stdout)
        for s in scripts:
            logger.debug(f"[recon] Nmap script: {s['script']} = {s['output']}")

    async def _run_nuclei(self) -> None:
        """Run Nuclei vulnerability scanner and parse results."""
        logger.info("[recon] Running Nuclei scan (safe templates)...")

        result = await NucleiTool.scan(self.config.target_url, timeout=120)
        self.tool_results.append(result)

        if result.error or not result.stdout:
            logger.warning(f"[recon] Nuclei scan failed: {result.error}")
            return

        findings = NucleiTool.parse_findings(result.stdout)
        logger.info(f"[recon] Nuclei found {len(findings)} issues")

        severity_map = {
            "info": Severity.INFO,
            "low": Severity.LOW,
            "medium": Severity.MEDIUM,
            "high": Severity.HIGH,
            "critical": Severity.CRITICAL,
        }

        for f in findings:
            refs = f.get("reference", [])
            ref_str = ", ".join(refs[:3]) if isinstance(refs, list) else str(refs)

            self.findings.append(
                Vulnerability(
                    name=f.get("name", "Nuclei Finding"),
                    category=f"Known Vulnerability ({f.get('template_id', '')})",
                    severity=severity_map.get(f.get("severity", "info"), Severity.INFO),
                    url=f.get("url", self.config.target_url),
                    evidence=f.get("matcher_name", ""),
                    description=f.get("description", "Detected by Nuclei template"),
                    impact=(
                        f"Known vulnerability detected. References: {ref_str}"
                        if ref_str
                        else "Known vulnerability detected."
                    ),
                    recommendation="Apply vendor patches or update to a fixed version. See references for details.",
                    scanner=f"recon/nuclei/{f.get('template_id', '')}",
                    confidence="high",
                )
            )
