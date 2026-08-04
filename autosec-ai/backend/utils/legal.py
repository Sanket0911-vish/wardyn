"""
Wardyn - Legal Authorization & Terms of Service

IMPORTANT: This text is a PLACEHOLDER. A production platform should have
these reviewed by a lawyer. Wardyn (the framework) is not a legal entity
and this text does not constitute legal advice.
"""

from __future__ import annotations

TOS_VERSION = "1.0"

TOS_TEXT = """
WARDYN — TERMS OF SERVICE & RESPONSIBLE USE POLICY
Version 1.0

By using Wardyn, you agree to the following:

1. AUTHORIZATION REQUIREMENT
   You may only scan web applications that YOU OWN or have EXPLICIT WRITTEN
   AUTHORIZATION to test. Scanning third-party systems without authorization
   is illegal in most jurisdictions (including violations of the Computer
   Fraud and Abuse Act in the US, the Computer Misuse Act in the UK, and
   equivalent laws worldwide).

2. NON-DESTRUCTIVE TESTING
   Wardyn uses non-destructive detection techniques. It does not:
   - Extract or dump database contents
   - Execute destructive commands
   - Perform denial-of-service attacks
   - Modify or delete target data

3. YOUR RESPONSIBILITY
   You are solely responsible for:
   - Ensuring you have authorization to scan each target
   - Complying with applicable laws in your jurisdiction
   - Any consequences of your use of this tool

4. NO WARRANTY
   Wardyn is provided "as is" without warranty of any kind. Findings are
   informational and may include false positives. Always verify findings
   manually before taking action. The absence of findings does not guarantee
   security.

5. DATA HANDLING
   Scan data is stored securely in your database. Sensitive fields are
   encrypted at rest when encryption is configured. Authentication tokens
   provided for scan authentication are never logged in cleartext.

6. PROHIBITED USES
   You may NOT use Wardyn to:
   - Scan systems without authorization
   - Bypass security controls maliciously
   - Facilitate unauthorized access to any system
   - Aid in commission of any crime

7. ACCEPTANCE
   By clicking "I Agree" you confirm that:
   - You have read and understand these terms
   - You will only scan authorized targets
   - You accept sole responsibility for your use of the tool
   - You are of legal age to enter into this agreement

If you do not agree, you must not use Wardyn.
""".strip()


PER_SCAN_AUTHORIZATION_NOTICE = (
    "I confirm that I am authorized to perform security testing on this "
    "target. I understand that scanning without authorization may violate "
    "applicable laws and I accept sole responsibility for this scan."
)
