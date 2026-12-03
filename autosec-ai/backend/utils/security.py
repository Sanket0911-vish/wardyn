"""
Wardyn - Security Utilities

Provides defense-in-depth protections for the framework itself:

1. SSRF Protection — blocks scans against localhost, private IPs,
   cloud metadata, and link-local addresses
2. URL Validation — strict scheme/format checking
3. Input Sanitization — prevents path traversal in scan IDs
4. Sensitive Data Masking — redacts tokens/passwords in logs
"""

from __future__ import annotations

import ipaddress
import re
import socket
from urllib.parse import urlparse

from loguru import logger


# ── SSRF Protection ───────────────────────────────────────────────

# Private/reserved IP ranges that must NEVER be scanned
_BLOCKED_NETWORKS = [
    ipaddress.ip_network("127.0.0.0/8"),  # Loopback
    ipaddress.ip_network("10.0.0.0/8"),  # Private Class A
    ipaddress.ip_network("172.16.0.0/12"),  # Private Class B
    ipaddress.ip_network("192.168.0.0/16"),  # Private Class C
    ipaddress.ip_network("169.254.0.0/16"),  # Link-local / AWS metadata
    ipaddress.ip_network("0.0.0.0/8"),  # "This" network
    ipaddress.ip_network("100.64.0.0/10"),  # Carrier-grade NAT
    ipaddress.ip_network("198.18.0.0/15"),  # Benchmarking
    ipaddress.ip_network("224.0.0.0/4"),  # Multicast
    ipaddress.ip_network("240.0.0.0/4"),  # Reserved
    ipaddress.ip_network("255.255.255.255/32"),  # Broadcast
    ipaddress.ip_network("::1/128"),  # IPv6 loopback
    ipaddress.ip_network("fc00::/7"),  # IPv6 unique local
    ipaddress.ip_network("fe80::/10"),  # IPv6 link-local
]

_BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "metadata.google.internal",
    "metadata.internal",
}

# Bypass tricks attackers use to hit localhost
_BLOCKED_HOSTNAME_PATTERNS = [
    re.compile(r"^0+$"),  # 0, 00, 000
    re.compile(r"^0x7f", re.I),  # 0x7f000001 (hex localhost)
    re.compile(r"^2130706433$"),  # Decimal for 127.0.0.1
    re.compile(r"^017700000001$"),  # Octal for 127.0.0.1
    re.compile(r"\.local$", re.I),  # mDNS local
    re.compile(r"^.*\.localdomain$", re.I),
    re.compile(r"^-"),  # tool-option-like hostnames (nmap/curl injection)
    re.compile(r"\s"),  # whitespace is never valid in a hostname
]

_OPTION_LIKE_HOSTNAME = re.compile(r"^-")


def _normalize_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse an IP literal, mapping IPv4-mapped IPv6 back to IPv4."""
    candidate = value.strip().strip("[]")
    try:
        addr = ipaddress.ip_address(candidate)
    except ValueError:
        return None
    mapped = getattr(addr, "ipv4_mapped", None)
    return mapped if mapped is not None else addr


def _is_blocked_addr(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return any(addr in net for net in _BLOCKED_NETWORKS)


def is_option_like_hostname(hostname: str) -> bool:
    """Return True when a value would be parsed as a CLI option, not a host."""
    value = (hostname or "").strip()
    return not value or bool(_OPTION_LIKE_HOSTNAME.match(value)) or bool(
        re.search(r"\s", value)
    )


def is_private_ip(hostname: str) -> bool:
    """
    Check if a hostname resolves to a private/reserved IP address.
    Also catches DNS rebinding, IPv4-mapped IPv6, and bypass tricks.
    """
    value = (hostname or "").strip()
    if not value:
        return True

    if value.lower() in _BLOCKED_HOSTNAMES:
        return True

    if is_option_like_hostname(value):
        logger.warning(f"[security] Blocked tool-option-like hostname: {value!r}")
        return True

    for pattern in _BLOCKED_HOSTNAME_PATTERNS:
        if pattern.match(value):
            return True

    addr = _normalize_ip(value)
    if addr is not None:
        return _is_blocked_addr(addr)

    try:
        old_timeout = socket.getdefaulttimeout()
        socket.setdefaulttimeout(2.0)
        try:
            resolved = socket.getaddrinfo(value, None, socket.AF_UNSPEC)
        finally:
            socket.setdefaulttimeout(old_timeout)
        for family, _, _, _, sockaddr in resolved:
            resolved_addr = _normalize_ip(sockaddr[0])
            if resolved_addr is not None and _is_blocked_addr(resolved_addr):
                logger.warning(
                    f"[security] SSRF blocked: {value} resolves to "
                    f"private IP {sockaddr[0]}"
                )
                return True
    except (socket.gaierror, socket.timeout, OSError):
        pass  # DNS failed or timed out — allow (will fail fast at crawl time)

    return False


# ── URL Validation ────────────────────────────────────────────────


def validate_target_url(url: str) -> str:
    """
    Validate and normalize a target URL with strict security checks.

    Raises ValueError with a safe message if validation fails.
    """
    url = url.strip()

    # Must not be empty
    if not url:
        raise ValueError("Target URL is required")

    # Length limit
    if len(url) > 2048:
        raise ValueError("URL exceeds maximum length (2048 characters)")

    # Block dangerous schemes BEFORE adding https:// prefix
    blocked_schemes = (
        "file:",
        "ftp:",
        "gopher:",
        "data:",
        "javascript:",
        "dict:",
        "ldap:",
        "sftp:",
        "tftp:",
        "telnet:",
        "ssh:",
    )
    if any(url.lower().startswith(s) for s in blocked_schemes):
        scheme = url.split(":")[0]
        raise ValueError(f"Invalid URL scheme: {scheme}. Only http/https allowed.")

    # Add scheme if missing
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    # Remove trailing slash for normalization
    url = url.rstrip("/")

    # Parse
    parsed = urlparse(url)

    # Scheme must be http or https — block file://, ftp://, gopher://, etc.
    if parsed.scheme not in ("http", "https"):
        raise ValueError(
            f"Invalid URL scheme: {parsed.scheme}. Only http/https allowed."
        )

    # Must have a hostname
    if not parsed.hostname:
        raise ValueError("URL must contain a valid hostname")

    # Hostname length check
    if len(parsed.hostname) > 253:
        raise ValueError("Hostname too long")

    # Block HTML/script injection characters in hostname (stored XSS via target_url)
    if re.search(r'[<>"\'\x00-\x1f]', parsed.hostname):
        raise ValueError("Hostname contains invalid characters")

    if is_option_like_hostname(parsed.hostname):
        raise ValueError(
            "Invalid hostname: tool-option-like hostnames are not allowed"
        )

    # Block credentials in URL (http://user:pass@host)
    if parsed.username or parsed.password:
        raise ValueError("URLs with embedded credentials are not allowed")

    # SSRF protection — block private/internal targets
    if is_private_ip(parsed.hostname):
        raise ValueError(
            f"Scanning private/internal addresses is not allowed: " f"{parsed.hostname}"
        )

    # Block common port abuse
    if parsed.port:
        dangerous_ports = {6379, 11211, 27017, 5432, 3306, 1433, 9200}
        if parsed.port in dangerous_ports:
            raise ValueError(
                f"Port {parsed.port} is blocked — database/cache ports "
                f"cannot be scanned via HTTP"
            )

    return url


# ── Input Sanitization ────────────────────────────────────────────

_SAFE_ID_PATTERN = re.compile(r"^[a-f0-9]{8,16}$")


def sanitize_scan_id(scan_id: str) -> str:
    """
    Validate a scan_id to prevent path traversal and injection.
    Scan IDs must be lowercase hex strings, 8-16 characters.
    """
    scan_id = scan_id.strip()
    if not _SAFE_ID_PATTERN.match(scan_id):
        raise ValueError("Invalid scan ID format. Must be 8-16 hex characters.")
    return scan_id


# ── Sensitive Data Masking ────────────────────────────────────────

_SENSITIVE_KEYS = {
    "password",
    "passwd",
    "pass",
    "secret",
    "token",
    "api_key",
    "apikey",
    "authorization",
    "auth_token",
    "cookie",
    "session",
    "csrf",
    "key",
    "credential",
}

_SENSITIVE_PATTERN = re.compile(
    r"(password|passwd|token|secret|api_key|apikey|authorization|cookie|session)"
    r"\s*[:=]\s*\S+",
    re.I,
)


def mask_sensitive(text: str) -> str:
    """Mask sensitive values in log output."""
    return _SENSITIVE_PATTERN.sub(
        lambda m: m.group(0).split("=")[0].split(":")[0] + "=***MASKED***",
        text,
    )


def mask_dict(data: dict) -> dict:
    """Mask sensitive values in a dictionary for logging."""
    masked = {}
    for key, value in data.items():
        if key.lower() in _SENSITIVE_KEYS:
            masked[key] = "***MASKED***"
        elif isinstance(value, str) and len(value) > 50:
            masked[key] = value[:20] + "...[truncated]"
        else:
            masked[key] = value
    return masked


_QUERY_VALUE_PATTERN = re.compile(r"([?&][^=&?#\s]+=)([^&\s]+)")
_OPTION_VALUE_PATTERN = re.compile(
    r"(?i)(--(?:data|data-raw|data-binary|data-urlencode|header|cookie|form|"
    r"script-args|password|token|api[-_]?key|auth)[= ])(\S+)"
)
_LONG_TOKEN_PATTERN = re.compile(r"(?<![A-Za-z0-9])[A-Za-z0-9_\-+/]{28,}={0,2}")


def sanitize_command_for_log(cmd: list[str]) -> str:
    """Return a command string with query values, tokens and secrets removed."""
    text = " ".join(str(part) for part in cmd)
    text = _QUERY_VALUE_PATTERN.sub(r"\1***REDACTED***", text)
    text = _OPTION_VALUE_PATTERN.sub(r"\1***REDACTED***", text)
    text = mask_sensitive(text)
    return _LONG_TOKEN_PATTERN.sub("***REDACTED***", text)
