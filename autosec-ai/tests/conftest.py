"""
Shared test configuration.
Disables auth for all tests (tested separately in test_security.py).
"""

import os

# Disable auth for functional tests — auth is tested in test_auth.py
os.environ["AUTOSECAI_AUTH_ENABLED"] = "false"
