from backend.scanner.base import BaseScanner
from backend.scanner.xss import XSSScanner
from backend.scanner.stored_xss import StoredXSSScanner
from backend.scanner.sqli import SQLiScanner
from backend.scanner.csrf import CSRFScanner
from backend.scanner.headers import HeadersScanner
from backend.scanner.traversal import TraversalScanner
from backend.scanner.cmdi import CommandInjectionScanner
from backend.scanner.ssrf import SSRFScanner
from backend.scanner.idor import IDORScanner
from backend.scanner.auth import AuthScanner
from backend.scanner.upload import UploadScanner
from backend.scanner.redirect import RedirectScanner
from backend.scanner.clickjack import ClickjackScanner
from backend.scanner.jwt import JWTScanner
from backend.scanner.session import SessionScanner
from backend.scanner.admin import AdminProbeScanner
from backend.scanner.infoleak import InfoLeakScanner
# Phase A scanners
from backend.scanner.xxe import XXEScanner
from backend.scanner.ssti import SSTIScanner
from backend.scanner.nosql import NoSQLiScanner
from backend.scanner.ldap import LDAPScanner
from backend.scanner.graphql import GraphQLScanner
from backend.scanner.ratelimit import RateLimitScanner
from backend.scanner.secrets import SecretsScanner
from backend.scanner.cors import CORSScanner
# API Security scanners (OWASP API Top 10 2023)
from backend.scanner.api_mass_assignment import MassAssignmentScanner
from backend.scanner.api_method_auth import APIMethodAuthScanner
from backend.scanner.api_inventory import APIInventoryScanner
from backend.scanner.api_pagination import APIPaginationScanner
# DoS / resource exhaustion scanner
from backend.scanner.dos import DoSScanner

# Registry: all scanners in recommended execution order
# Web scanners (OWASP Top 10 2021) + API scanners (OWASP API Top 10 2023) + DoS scanner
# Total: 30 scanners
ALL_SCANNERS: list[type[BaseScanner]] = [
    # ── Passive / header-based (fast, safe) ──────────────────
    HeadersScanner,           # Fast, no injection
    ClickjackScanner,         # Fast, header-based
    CORSScanner,              # CORS misconfiguration
    CSRFScanner,              # Form analysis + light requests
    JWTScanner,               # JWT token analysis
    SessionScanner,           # Session management
    SecretsScanner,           # Scrape JS/HTML for exposed credentials
    AdminProbeScanner,        # Unauthenticated admin endpoints
    InfoLeakScanner,          # Sensitive field exposure + CVE matching
    GraphQLScanner,           # GraphQL introspection probe
    # ── Injection scanners ───────────────────────────────────
    XSSScanner,               # Reflected XSS
    StoredXSSScanner,         # Stored (persistent) XSS
    SQLiScanner,              # Error + blind SQL
    NoSQLiScanner,            # NoSQL operator injection
    LDAPScanner,              # LDAP filter injection
    SSTIScanner,              # Template expression evaluation
    XXEScanner,               # XML external entity
    TraversalScanner,         # Path traversal + exposed files
    CommandInjectionScanner,  # OS command injection
    SSRFScanner,              # Server-side request forgery
    IDORScanner,              # ID manipulation
    AuthScanner,              # Login form + API auth testing
    RateLimitScanner,         # Rate limiting on auth + API endpoints
    UploadScanner,            # File upload testing
    RedirectScanner,          # Open redirect
    # ── API Security scanners (OWASP API Top 10 2023) ────────
    MassAssignmentScanner,    # API3: Broken Object Property Level Auth
    APIMethodAuthScanner,     # API5: Broken Function Level Auth
    APIInventoryScanner,      # API9: Improper Inventory Management
    APIPaginationScanner,     # API4: Unrestricted Resource Consumption
    DoSScanner,               # DoS: Resource exhaustion detection
]

__all__ = [
    "BaseScanner",
    "ALL_SCANNERS",
    "XSSScanner", "StoredXSSScanner", "SQLiScanner", "CSRFScanner", "HeadersScanner",
    "TraversalScanner", "CommandInjectionScanner", "SSRFScanner",
    "IDORScanner", "AuthScanner", "UploadScanner", "RedirectScanner",
    "ClickjackScanner", "JWTScanner", "SessionScanner",
    "AdminProbeScanner", "InfoLeakScanner",
    "XXEScanner", "SSTIScanner", "NoSQLiScanner", "LDAPScanner",
    "GraphQLScanner", "RateLimitScanner", "SecretsScanner",
    "CORSScanner",
    "MassAssignmentScanner", "APIMethodAuthScanner",
    "APIInventoryScanner", "APIPaginationScanner",
    "DoSScanner",
]
