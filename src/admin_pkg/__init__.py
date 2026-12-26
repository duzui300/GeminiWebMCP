"""Modular backend services for the Astrolabe local Admin GUI & API server.

Stdlib only (Python 3.9+). Zero third-party packages.
"""

from __future__ import annotations

import os
import sys

# Ensure sibling modules in src/ (registry.py, server.py, common/) are importable
_SRC_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from .auth import (  # noqa: E402
    LoginRateLimiter,
    SECURITY_HEADERS,
    SESSION_COOKIE_NAME,
    SESSION_TTL_SECONDS,
    TUNNEL_FORWARD_HEADERS,
    sign_session_cookie,
    verify_session_cookie,
)
from .rpc_client import (  # noqa: E402
    MAX_MCP_TEST_BODY_BYTES,
    MCP_TEST_STEP_TIMEOUT,
    SENSITIVE_HEADER_NAMES,
    UPSTREAM_TIMEOUT_SECONDS,
    redact_headers,
    redact_text,
)
from .servers_service import (  # noqa: E402
    ACCEPTED_MASKED_PLACEHOLDERS,
    MASKED_ENV_PLACEHOLDER,
)

__all__ = [
    "ACCEPTED_MASKED_PLACEHOLDERS",
    "LoginRateLimiter",
    "MASKED_ENV_PLACEHOLDER",
    "MAX_MCP_TEST_BODY_BYTES",
    "MCP_TEST_STEP_TIMEOUT",
    "SECURITY_HEADERS",
    "SENSITIVE_HEADER_NAMES",
    "SESSION_COOKIE_NAME",
    "SESSION_TTL_SECONDS",
    "TUNNEL_FORWARD_HEADERS",
    "UPSTREAM_TIMEOUT_SECONDS",
    "redact_headers",
    "redact_text",
    "sign_session_cookie",
    "verify_session_cookie",
]
