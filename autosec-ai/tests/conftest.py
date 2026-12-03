"""
Shared test configuration.
Disables auth for all tests (tested separately in test_security.py).
"""

import os

# Disable auth for functional tests — auth is tested in test_auth.py
os.environ["AUTOSECAI_AUTH_ENABLED"] = "false"
# pytest-asyncio uses a fresh event loop per test; pooled connections must not
# be reused across loops.
os.environ["AUTOSECAI_TESTING"] = "true"
