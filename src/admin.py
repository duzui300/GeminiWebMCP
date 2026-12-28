#!/usr/bin/env python3
"""Standalone localhost-only Astrolabe Local Admin GUI & API server.

Thin compatibility facade & CLI entrypoint delegating to ``src/admin_pkg/``.
Binds strictly to 127.0.0.1:8030 (configurable via --port / MCP_ADMIN_PORT)
and refuses any non-loopback bind address even if MCP_ALLOW_REMOTE=1 is set.

Stdlib only (Python 3.9+). Zero third-party packages.
"""

from __future__ import annotations

import os
import sys

# Ensure sibling modules in src/ (admin_pkg/, common/, registry.py, server.py) are importable
_SRC_DIR = os.path.dirname(os.path.abspath(__file__))
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

try:
    import registry as mcp_registry
except ImportError:
    mcp_registry = None  # type: ignore[assignment]

from admin_pkg import auth as admin_auth
from admin_pkg import (
    cli as _admin_cli,
    diagnostics_service,
    logs_service,
    mcp_tester,
    oauth_service,
    rpc_client,
    servers_service,
)
from admin_pkg.cli import _build_parser, _check_admin_config, _emit_startup_error, main
from admin_pkg.config import (
    AdminConfig,
    DEFAULT_ADMIN_HOST,
    DEFAULT_ADMIN_PORT,
    DEFAULT_BRIDGE_PORT,
    DEFAULT_CLIENT_SOCKET_TIMEOUT,
    DEFAULT_CONF_DIR,
    DEFAULT_PROXY_PORT,
    MAX_MCP_TEST_BODY_BYTES,
    MAX_REQUEST_BODY_BYTES,
    MCP_TEST_STEP_TIMEOUT,
    SESSION_COOKIE_NAME,
    SESSION_TTL_SECONDS,
    UPSTREAM_TIMEOUT_SECONDS,
    _env_int,
    _format_host_for_header,
    _read_secret_file,
    _resolve_client_socket_timeout,
    resolve_admin_config,
    resolve_conf_dir,
    validate_bind_host,
)
from admin_pkg.http_handler import (
    AdminRequestHandler,
    _CSS_MODULES,
    _JS_MODULES,
    _STATIC_DIR,
    _STATIC_FILES,
)
from admin_pkg.http_helpers import (
    _HTTP_ERROR_MAP,
    _enrich_admin_error,
    prepare_connection_for_response as _prepare_connection_for_response,
    read_json_body as _read_json_body_helper,
    send_bytes_response as _send_bytes_response,
    send_json_error as _send_json_error,
    validate_body_framing as _validate_body_framing_helper,
)
from admin_pkg.server import AdminServer
from common.cli import JsonArgumentParser
from common.env import env_int as _common_env_int
from common.envfile import load_merged_env as _load_merged_env
from common.http_server import BoundedThreadingHTTPServer
from common.logging import DEFAULT_LOG_MAX_BYTES, RotatingLogStream
from common.net import is_loopback_host

_RotatingLogStream = RotatingLogStream

MASKED_ENV_PLACEHOLDER = servers_service.MASKED_ENV_PLACEHOLDER
_SECURITY_HEADERS = admin_auth.SECURITY_HEADERS

# Re-export helper functions for backward compatibility
sign_session_cookie = admin_auth.sign_session_cookie
verify_session_cookie = admin_auth.verify_session_cookie
redact_text = rpc_client.redact_text
redact_headers = rpc_client.redact_headers


if __name__ == "__main__":
    raise SystemExit(main())
