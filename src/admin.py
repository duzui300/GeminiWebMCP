#!/usr/bin/env python3
"""Standalone localhost-only Astrolabe Local Admin GUI & API server.

Binds strictly to 127.0.0.1:8030 (configurable via --port / MCP_ADMIN_PORT)
and refuses any non-loopback bind address even if MCP_ALLOW_REMOTE=1 is set.
Consumes Wave 3A internal endpoints on local Bridge (127.0.0.1:8010) and
local Proxy (127.0.0.1:8020) over loopback http.client with X-Bridge-Token
and no Origin header.

Stdlib only (Python 3.9+). Zero third-party packages.
"""

from __future__ import annotations

import argparse
import http
import http.server
import ipaddress
import json
import os
import secrets
import socket
import sys
import threading
import urllib.parse
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

# Ensure sibling modules in src/ (admin_pkg/, common/, registry.py, server.py) are importable
_SRC_DIR = os.path.dirname(os.path.abspath(__file__))
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

try:
    import registry as mcp_registry
except ImportError:
    try:
        from . import registry as mcp_registry  # type: ignore[no-redef]
    except ImportError:
        mcp_registry = None  # type: ignore[assignment]

try:
    from admin_pkg import auth as admin_auth
    from admin_pkg import (
        diagnostics_service,
        logs_service,
        mcp_tester,
        oauth_service,
        rpc_client,
        servers_service,
    )
    from common.cli import JsonArgumentParser
    from common.env import (
        env_int as _common_env_int,
        resolve_conf_dir as _common_resolve_conf_dir,
    )
    from common.envfile import load_merged_env as _load_merged_env
    from common.http_server import BoundedThreadingHTTPServer
    from common.logging import DEFAULT_LOG_MAX_BYTES, _RotatingLogStream
    from common.net import (
        is_loopback_host,
        validate_bind_host as _common_validate_bind_host,
    )
except ImportError:
    from .admin_pkg import auth as admin_auth  # type: ignore[no-redef]
    from .admin_pkg import (  # type: ignore[no-redef]
        diagnostics_service,
        logs_service,
        mcp_tester,
        oauth_service,
        rpc_client,
        servers_service,
    )
    from .common.cli import JsonArgumentParser  # type: ignore[no-redef]
    from .common.env import (  # type: ignore[no-redef]
        env_int as _common_env_int,
        resolve_conf_dir as _common_resolve_conf_dir,
    )
    from .common.envfile import load_merged_env as _load_merged_env  # type: ignore[no-redef]
    from .common.http_server import BoundedThreadingHTTPServer  # type: ignore[no-redef]
    from .common.logging import DEFAULT_LOG_MAX_BYTES, _RotatingLogStream  # type: ignore[no-redef]
    from .common.net import (  # type: ignore[no-redef]
        is_loopback_host,
        validate_bind_host as _common_validate_bind_host,
    )

DEFAULT_ADMIN_HOST = "127.0.0.1"
DEFAULT_ADMIN_PORT = 8030
DEFAULT_BRIDGE_PORT = 8010
DEFAULT_PROXY_PORT = 8020
DEFAULT_CONF_DIR = "~/.config/mcp-auth-proxy"

SESSION_COOKIE_NAME = admin_auth.SESSION_COOKIE_NAME
SESSION_TTL_SECONDS = admin_auth.SESSION_TTL_SECONDS
MAX_REQUEST_BODY_BYTES = 1024 * 1024  # 1 MiB
DEFAULT_CLIENT_SOCKET_TIMEOUT = 30.0
MAX_MCP_TEST_BODY_BYTES = rpc_client.MAX_MCP_TEST_BODY_BYTES
UPSTREAM_TIMEOUT_SECONDS = rpc_client.UPSTREAM_TIMEOUT_SECONDS
MCP_TEST_STEP_TIMEOUT = rpc_client.MCP_TEST_STEP_TIMEOUT

_HTTP_ERROR_MAP: Dict[int, Tuple[str, str, str]] = {
    400: ("bad_request", "Malformed HTTP request.", "Check the request syntax and headers, then retry."),
    401: ("unauthorized", "Authentication required.", "Sign in with the owner code and retry."),
    403: ("forbidden", "Request forbidden by Admin security boundary.", "Verify Host, Origin, and CSRF headers."),
    404: ("not_found", "Requested resource was not found.", "Verify the API path and retry."),
    405: ("method_not_allowed", "HTTP method is not allowed for this endpoint.", "Use a supported HTTP method."),
    413: ("payload_too_large", "Request body exceeds maximum allowed size.", "Reduce the request payload size and retry."),
    414: ("uri_too_long", "Request URI exceeds maximum allowed length.", "Shorten the request URL and retry."),
    429: ("too_many_requests", "Too many requests.", "Wait for the Retry-After interval before retrying."),
    431: ("request_header_fields_too_large", "Request headers exceed maximum allowed size.", "Reduce header size and retry."),
    500: ("internal_server_error", "Internal server error.", "Inspect Admin server logs and retry."),
    501: ("not_implemented", "Unsupported HTTP method.", "Use a standard HTTP method (GET, POST, PUT, DELETE)."),
    502: ("bad_gateway", "Upstream service returned an invalid response.", "Check Bridge and Proxy health."),
    503: ("service_unavailable", "Service temporarily unavailable.", "Ensure dependent local services are running."),
}

MASKED_ENV_PLACEHOLDER = servers_service.MASKED_ENV_PLACEHOLDER
_SECURITY_HEADERS = admin_auth.SECURITY_HEADERS

# Re-export helper functions for backward compatibility
sign_session_cookie = admin_auth.sign_session_cookie
verify_session_cookie = admin_auth.verify_session_cookie
redact_text = rpc_client.redact_text
redact_headers = rpc_client.redact_headers

_JS_MODULES: Tuple[str, ...] = (
    "state.js",
    "api.js",
    "auth.js",
    "overview.js",
    "logs.js",
    "servers.js",
    "connect.js",
    "oauth.js",
    "tester.js",
    "diagnostics.js",
)

_STATIC_DIR = os.path.join(_SRC_DIR, "admin_static")
_STATIC_FILES: Dict[str, Tuple[str, str]] = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/static/app.css": ("app.css", "text/css; charset=utf-8"),
    "/static/app.js": ("app.js", "application/javascript; charset=utf-8"),
    **{
        f"/static/js/{mod}": (f"js/{mod}", "application/javascript; charset=utf-8")
        for mod in _JS_MODULES
    },
}


# ---------------------------------------------------------------------------
# Helpers: config & loopback validation
# ---------------------------------------------------------------------------

def _env_int(
    name: str,
    default: int,
    minimum: int = 1,
    maximum: int = 65535,
    *,
    env: Optional[Mapping[str, str]] = None,
) -> int:
    return _common_env_int(
        name,
        default,
        minimum=minimum,
        maximum=maximum,
        env=env,
        strict_bounds=True,
    )


def resolve_conf_dir(
    conf_dir: Optional[str] = None,
    *,
    env: Optional[Mapping[str, str]] = None,
) -> str:
    return _common_resolve_conf_dir(
        conf_dir,
        env=env,
        env_keys=("MCP_CONF_DIR", "MCP_PROXY_CONF"),
        default=DEFAULT_CONF_DIR,
    )


def validate_bind_host(host: str) -> str:
    """Enforce hard loopback-only bind regardless of MCP_ALLOW_REMOTE."""
    return _common_validate_bind_host(
        host,
        allow_remote=False,
        service_name="admin server",
        exc_cls=ValueError,
    )


def _read_secret_file(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return ""


def _format_host_for_header(host: str) -> str:
    h = (host or "").strip()
    if ":" in h and not h.startswith("["):
        return f"[{h}]"
    return h


def _resolve_client_socket_timeout(override: Optional[float]) -> float:
    if override is not None:
        return max(0.0, float(override))
    raw = os.environ.get("MCP_CLIENT_TIMEOUT", "").strip()
    if not raw:
        return DEFAULT_CLIENT_SOCKET_TIMEOUT
    try:
        val = float(raw)
        return val if val > 0 else DEFAULT_CLIENT_SOCKET_TIMEOUT
    except ValueError:
        return DEFAULT_CLIENT_SOCKET_TIMEOUT


# ---------------------------------------------------------------------------
# Admin Server
# ---------------------------------------------------------------------------

class AdminServer(BoundedThreadingHTTPServer):
    def __init__(
        self,
        server_address: Tuple[str, int] = (DEFAULT_ADMIN_HOST, DEFAULT_ADMIN_PORT),
        *,
        conf_dir: Optional[str] = None,
        bridge_port: Optional[int] = None,
        proxy_port: Optional[int] = None,
        registry_path: Optional[str] = None,
        bridge_token_file: Optional[str] = None,
        public_host: Optional[str] = None,
        public_base_domain: Optional[str] = None,
        max_connections: int = 64,
        client_socket_timeout: Optional[float] = None,
        login_rate_limiter: Optional[admin_auth.LoginRateLimiter] = None,
    ) -> None:
        host = validate_bind_host(server_address[0])
        port = int(server_address[1])
        self.bind_host = host
        try:
            if ipaddress.ip_address(host).version == 6:
                self.address_family = socket.AF_INET6
            else:
                self.address_family = socket.AF_INET
        except ValueError:
            self.address_family = socket.AF_INET
        self.conf_dir = resolve_conf_dir(conf_dir)
        self.bridge_port = (
            int(bridge_port)
            if bridge_port is not None
            else _env_int("MCP_BRIDGE_PORT", _env_int("MCP_UPSTREAM_PORT", DEFAULT_BRIDGE_PORT))
        )
        self.proxy_port = (
            int(proxy_port)
            if proxy_port is not None
            else _env_int("MCP_PROXY_PORT", DEFAULT_PROXY_PORT)
        )
        self.registry_path = (
            os.path.expanduser(registry_path)
            if registry_path
            else (
                os.path.expanduser(os.environ.get("MCP_REGISTRY_FILE", "").strip())
                if os.environ.get("MCP_REGISTRY_FILE", "").strip()
                else os.path.join(self.conf_dir, "mcp_servers.json")
            )
        )
        self.bridge_token_file = (
            os.path.expanduser(bridge_token_file)
            if bridge_token_file
            else (
                os.path.expanduser(os.environ.get("MCP_BRIDGE_TOKEN_FILE", "").strip())
                if os.environ.get("MCP_BRIDGE_TOKEN_FILE", "").strip()
                else os.path.join(self.conf_dir, "bridge_token")
            )
        )
        self.public_host_override = public_host
        self.public_base_domain_override = public_base_domain
        self.client_socket_timeout = _resolve_client_socket_timeout(client_socket_timeout)
        self._ephemeral_cookie_secret = secrets.token_urlsafe(32)
        self._registry_lock = threading.RLock()
        self._diagnostics_lock = threading.Lock()
        self._diagnostics_cache: Dict[Any, Tuple[float, Dict[str, Any]]] = {}
        self._login_rate_limiter = (
            login_rate_limiter if login_rate_limiter is not None else admin_auth.LoginRateLimiter()
        )
        super().__init__((host, port), AdminRequestHandler, max_connections=max_connections)
        self.bound_port = int(self.server_address[1])

    def get_owner_code(self) -> str:
        return _read_secret_file(os.path.join(self.conf_dir, "owner_code"))

    def get_cookie_secret(self) -> str:
        sec = _read_secret_file(os.path.join(self.conf_dir, "cookie_secret"))
        return sec if sec else self._ephemeral_cookie_secret

    def get_bridge_token(self) -> str:
        env_tok = os.environ.get("MCP_BRIDGE_TOKEN", "").strip()
        if env_tok:
            return env_tok
        return _read_secret_file(self.bridge_token_file)

    def get_master_bearer(self) -> str:
        return _read_secret_file(os.path.join(self.conf_dir, "master_bearer"))

    def get_public_host(self) -> str:
        if self.public_host_override is not None:
            return self.public_host_override.strip()
        env_host = os.environ.get("MCP_PUBLIC_HOST", "").strip()
        if env_host:
            return env_host
        return _read_secret_file(os.path.join(self.conf_dir, "public_host"))

    def get_public_base_domain(self) -> str:
        if self.public_base_domain_override is not None:
            return self.public_base_domain_override.strip().lower().rstrip(".")
        env_domain = os.environ.get("MCP_PUBLIC_BASE_DOMAIN", "").strip().lower().rstrip(".")
        if env_domain:
            return env_domain
        return _read_secret_file(os.path.join(self.conf_dir, "public_base_domain")).lower().rstrip(".")

    def _collect_registry_env_secrets(self) -> List[str]:
        collected: List[str] = []
        try:
            snap = servers_service.load_registry_snapshot(self.registry_path)
            for spec in snap.servers.values():
                for val in spec.env.values():
                    if isinstance(val, str) and len(val) >= 6:
                        collected.append(val)
        except Exception:
            pass
        return collected

    def _collect_oauth_store_secrets(self) -> List[str]:
        collected: List[str] = []
        path = self.store_path()
        if not os.path.exists(path):
            return collected
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError):
            return collected
        if not isinstance(data, dict):
            return collected
        for bucket in ("access", "refresh", "codes"):
            bmap = data.get(bucket)
            if isinstance(bmap, dict):
                for tok in bmap.keys():
                    if isinstance(tok, str) and len(tok) >= 4:
                        collected.append(tok)
        clients = data.get("clients")
        if isinstance(clients, dict):
            for cli in clients.values():
                if isinstance(cli, dict):
                    sec = cli.get("secret")
                    if isinstance(sec, str) and len(sec.strip()) >= 4:
                        collected.append(sec.strip())
        return collected

    def get_known_secrets(self) -> Tuple[str, ...]:
        items: List[str] = [
            self.get_owner_code(),
            self.get_cookie_secret(),
            self.get_bridge_token(),
            self.get_master_bearer(),
        ]
        items.extend(self._collect_registry_env_secrets())
        items.extend(self._collect_oauth_store_secrets())
        return tuple(dict.fromkeys(s for s in items if s))

    def store_path(self) -> str:
        return os.path.join(self.conf_dir, "store.json")

    def allowed_hosts(self) -> frozenset:
        p = self.bound_port
        formatted_bind = _format_host_for_header(self.bind_host).lower()
        hosts = {f"127.0.0.1:{p}", f"localhost:{p}", f"[::1]:{p}", f"{formatted_bind}:{p}"}
        if p == 80:
            hosts.update({"127.0.0.1", "localhost", "[::1]", formatted_bind})
        return frozenset(hosts)


# ---------------------------------------------------------------------------
# Thin HTTP Router / Request Handler
# ---------------------------------------------------------------------------

class AdminRequestHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: AdminServer

    def setup(self) -> None:
        super().setup()
        timeout = float(getattr(self.server, "client_socket_timeout", DEFAULT_CLIENT_SOCKET_TIMEOUT))
        if timeout > 0:
            self.connection.settimeout(timeout)

    def log_message(self, format: str, *args: Any) -> None:
        return

    def send_error(
        self,
        code: int,
        message: Optional[str] = None,
        explain: Optional[str] = None,
    ) -> None:
        """Emit structured JSON error responses with Admin security headers (never HTML)."""
        try:
            short_msg = message or http.HTTPStatus(code).phrase
        except ValueError:
            short_msg = "Error"
        err_key, default_detail, default_hint = _HTTP_ERROR_MAP.get(
            code,
            ("http_error", short_msg, "Check the HTTP request and retry."),
        )
        detail = explain or message or default_detail
        payload = {
            "error": err_key,
            "detail": detail,
            "hint": default_hint,
        }
        body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        self.close_connection = True
        self._response_sent = True
        if getattr(self, "request_version", "HTTP/0.9") == "HTTP/0.9":
            self.request_version = "HTTP/1.1"
        self.send_response(code, short_msg)
        for k, v in _SECURITY_HEADERS:
            self.send_header(k, v)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if getattr(self, "command", "") != "HEAD" and code >= 200 and code not in (204, 304):
            self.wfile.write(body)

    def _validate_body_framing(self) -> Tuple[Optional[int], Optional[Tuple[int, str]]]:
        """Validate HTTP/1.1 Transfer-Encoding and Content-Length headers strictly."""
        if self.headers is None:
            return 0, None
        te_vals = self.headers.get_all("Transfer-Encoding") or []
        cl_vals = self.headers.get_all("Content-Length") or []
        if te_vals:
            if cl_vals:
                return None, (400, "invalid_framing")
            return None, (400, "unsupported_transfer_encoding")
        if len(cl_vals) > 1:
            return None, (400, "invalid_content_length")
        if len(cl_vals) == 1:
            raw_cl = (cl_vals[0] or "").strip()
            if not (raw_cl.isascii() and raw_cl.isdigit()) or len(raw_cl) > 16:
                return None, (400, "invalid_content_length")
            length = int(raw_cl)
            if length > MAX_REQUEST_BODY_BYTES:
                return None, (413, "payload_too_large")
            return length, None
        return 0, None

    def _prepare_connection_for_response(self, status: int) -> None:
        """Prevent HTTP/1.1 keep-alive desync when a request body has not been consumed."""
        if getattr(self, "_body_consumed", False):
            return
        length, err = self._validate_body_framing()
        if err is not None:
            self.close_connection = True
            return
        if length is not None and length > 0:
            if status >= 400:
                self.close_connection = True
                return
            try:
                drained = self.rfile.read(length)
                if len(drained) != length:
                    self.close_connection = True
                else:
                    self._body_consumed = True
            except OSError:
                self.close_connection = True

    def _send_bytes(
        self,
        status: int,
        body: bytes,
        content_type: str,
        extra_headers: Optional[Sequence[Tuple[str, str]]] = None,
    ) -> None:
        self._prepare_connection_for_response(status)
        self._response_sent = True
        self.send_response(status)
        for k, v in _SECURITY_HEADERS:
            self.send_header(k, v)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        has_conn_hdr = False
        if extra_headers:
            for k, v in extra_headers:
                if k.lower() == "connection":
                    has_conn_hdr = True
                self.send_header(k, v)
        if self.close_connection and not has_conn_hdr:
            self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _send_no_content(self) -> None:
        self._prepare_connection_for_response(204)
        self._response_sent = True
        self.send_response(204)
        for k, v in _SECURITY_HEADERS:
            self.send_header(k, v)
        self.send_header("Content-Length", "0")
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()

    def _send_json(
        self,
        status: int,
        payload: Any,
        extra_headers: Optional[Sequence[Tuple[str, str]]] = None,
    ) -> None:
        body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        self._send_bytes(status, body, "application/json; charset=utf-8", extra_headers=extra_headers)

    def _read_json_body(self) -> Tuple[Optional[Any], Optional[Tuple[int, str]]]:
        length, framing_err = self._validate_body_framing()
        if framing_err is not None or length is None:
            self.close_connection = True
            return None, framing_err or (400, "invalid_content_length")
        if length == 0:
            self._body_consumed = True
            return {}, None
        raw = self.rfile.read(length)
        if len(raw) != length:
            self.close_connection = True
            return None, (400, "incomplete_body")
        self._body_consumed = True
        try:
            return json.loads(raw.decode("utf-8")), None
        except (ValueError, UnicodeDecodeError):
            return None, (400, "invalid_json")

    def _require_auth(self, *, require_csrf: bool = False) -> Optional[Dict[str, Any]]:
        session, err = admin_auth.authenticate_request(
            self.headers,
            self.server.get_cookie_secret(),
            require_csrf=require_csrf,
        )
        if err is not None:
            self._send_json(err[0], {"error": err[1]})
            return None
        return session

    def _bridge_call(self, method: str, path: str, **kwargs: Any) -> Tuple[Optional[int], Any, Optional[str]]:
        return rpc_client.call_bridge(
            self.server.bridge_port, self.server.get_bridge_token(), method, path, **kwargs
        )

    def _proxy_call(self, method: str, path: str, **kwargs: Any) -> Tuple[Optional[int], Any, Optional[str]]:
        return rpc_client.call_proxy(
            self.server.proxy_port, self.server.get_bridge_token(), method, path, **kwargs
        )

    def do_GET(self) -> None: self._dispatch()
    def do_HEAD(self) -> None: self._dispatch()
    def do_POST(self) -> None: self._dispatch()
    def do_PUT(self) -> None: self._dispatch()
    def do_DELETE(self) -> None: self._dispatch()
    def do_PATCH(self) -> None: self._dispatch()

    def _dispatch(self) -> None:
        self._body_consumed = False
        self._response_sent = False
        try:
            self._dispatch_inner()
        except (BrokenPipeError, ConnectionResetError, TimeoutError, socket.timeout):
            self.close_connection = True
        except Exception:
            self.close_connection = True
            if not getattr(self, "_response_sent", False):
                try:
                    self._send_json(
                        500,
                        {
                            "error": "internal_server_error",
                            "detail": "An unexpected internal error occurred.",
                            "hint": "Inspect the Admin server logs and retry.",
                        },
                    )
                except OSError:
                    pass

    def _dispatch_inner(self) -> None:
        err = admin_auth.validate_request_boundary(
            self.command, self.headers, self.server.allowed_hosts()
        )
        if err is not None:
            return self._send_json(err[0], {"error": err[1]})

        _, framing_err = self._validate_body_framing()
        if framing_err is not None:
            self.close_connection = True
            return self._send_json(framing_err[0], {"error": framing_err[1]})

        try:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
        except ValueError:
            return self._send_json(400, {"error": "invalid_request"})

        if path == "/favicon.ico":
            if self.command not in ("GET", "HEAD"):
                return self._send_json(405, {"error": "method_not_allowed"})
            return self._send_no_content()

        if path in _STATIC_FILES:
            if self.command not in ("GET", "HEAD"):
                return self._send_json(405, {"error": "method_not_allowed"})
            return self._serve_static(path)
        if path.startswith("/static/"):
            return self._send_json(404, {"error": "not_found"})

        if path == "/api/health":
            if self.command not in ("GET", "HEAD"):
                return self._send_json(405, {"error": "method_not_allowed"})
            formatted_bind = _format_host_for_header(self.server.bind_host)
            return self._send_json(
                200,
                {
                    "ok": True,
                    "status": "ok",
                    "service": "admin",
                    "admin_bind": f"{formatted_bind}:{self.server.bound_port}",
                    "bridge_port": self.server.bridge_port,
                    "proxy_port": self.server.proxy_port,
                    "owner_code_configured": bool(self.server.get_owner_code()),
                },
            )

        if path in ("/api/auth/session", "/api/auth/login", "/api/auth/logout"):
            return self._dispatch_auth(path)

        if path.startswith("/api/"):
            require_csrf = self.command in ("POST", "PUT", "DELETE", "PATCH")
            if self._require_auth(require_csrf=require_csrf) is None:
                return
            return self._dispatch_api(parsed)

        self._send_json(404, {"error": "not_found"})

    def _serve_static(self, path: str) -> None:
        filename, content_type = _STATIC_FILES[path]
        full_path = os.path.realpath(os.path.join(_STATIC_DIR, filename))
        static_root = os.path.realpath(_STATIC_DIR)
        if not full_path.startswith(static_root + os.sep):
            return self._send_json(403, {"error": "forbidden"})
        try:
            with open(full_path, "rb") as f:
                data = f.read()
        except OSError:
            return self._send_json(404, {"error": "static_asset_missing"})
        self._send_bytes(200, data, content_type)

    def _dispatch_auth(self, path: str) -> None:
        if path == "/api/auth/session":
            if self.command != "GET":
                return self._send_json(405, {"error": "method_not_allowed"})
            session = admin_auth.extract_session_from_cookie_header(
                self.headers.get("Cookie", ""), self.server.get_cookie_secret()
            )
            status, payload = admin_auth.build_session_response(session)
            return self._send_json(status, payload)

        if path == "/api/auth/login":
            if self.command != "POST":
                return self._send_json(405, {"error": "method_not_allowed"})
            client_key = str(self.client_address[0]) if self.client_address else "local"
            retry_after = self.server._login_rate_limiter.check(client_key)
            if retry_after is not None:
                return self._send_json(
                    429,
                    {
                        "error": "too_many_requests",
                        "detail": f"Too many failed login attempts. Retry after {retry_after} seconds.",
                        "retry_after": retry_after,
                    },
                    extra_headers=[("Retry-After", str(retry_after))],
                )
            body, err = self._read_json_body()
            if err is not None:
                return self._send_json(err[0], {"error": err[1]})
            status, payload, hdrs = admin_auth.build_login_response(
                body, self.server.get_owner_code(), self.server.get_cookie_secret()
            )
            if status == 200:
                self.server._login_rate_limiter.record_success(client_key)
            elif status == 401:
                self.server._login_rate_limiter.record_failure(client_key)
            return self._send_json(status, payload, extra_headers=hdrs)

        if self.command != "POST":
            return self._send_json(405, {"error": "method_not_allowed"})
        if self._require_auth(require_csrf=True) is None:
            return
        status, payload, hdrs = admin_auth.build_logout_response()
        self._send_json(status, payload, extra_headers=hdrs)

    def _dispatch_api(self, parsed: urllib.parse.ParseResult) -> None:
        parts = [urllib.parse.unquote(p) for p in parsed.path.split("/") if p]
        if parts == ["api", "overview"]:
            return self._route_method("GET", self._handle_overview)
        if parts == ["api", "diagnostics"]:
            return self._route_method("GET", lambda: self._handle_diagnostics(parsed.query))
        if parts == ["api", "logs"]:
            return self._route_method("GET", lambda: self._handle_logs(parsed.query))
        if parts == ["api", "aggregated", "snippets"]:
            if self.command != "GET":
                return self._send_json(405, {"error": "method_not_allowed"})
            return self._send_json(*servers_service.get_aggregated_snippets(
                registry_path=self.server.registry_path,
                proxy_port=self.server.proxy_port,
                public_host=self.server.get_public_host(),
                public_base_domain=self.server.get_public_base_domain(),
            ))
        if parts[:2] == ["api", "servers"]:
            return self._dispatch_servers(parts)
        if parts[:2] == ["api", "bundles"]:
            return self._dispatch_bundles(parts)
        if parts[:2] == ["api", "oauth"]:
            return self._dispatch_oauth(parts)
        if parts == ["api", "mcp-test", "run"]:
            if self.command != "POST":
                return self._send_json(405, {"error": "method_not_allowed"})
            return self._route_with_body(self._handle_mcp_test)
        self._send_json(404, {"error": "not_found"})

    def _route_method(self, expected: str, handler: Any) -> None:
        if self.command != expected:
            return self._send_json(405, {"error": "method_not_allowed"})
        if self.command in ("POST", "PUT", "PATCH", "DELETE"):
            _, err = self._read_json_body()
            if err is not None:
                return self._send_json(err[0], {"error": err[1]})
        status, payload = handler()
        self._send_json(status, payload)

    def _route_with_body(self, handler: Any) -> None:
        body, err = self._read_json_body()
        if err is not None:
            return self._send_json(err[0], {"error": err[1]})
        status, payload = handler(body)
        self._send_json(status, payload)

    def _handle_overview(self) -> Tuple[int, Dict[str, Any]]:
        return logs_service.get_overview(
            bind_host=self.server.bind_host,
            bound_port=self.server.bound_port,
            bridge_port=self.server.bridge_port,
            proxy_port=self.server.proxy_port,
            public_host=self.server.get_public_host(),
            public_base_domain=self.server.get_public_base_domain(),
            conf_dir=self.server.conf_dir,
            store_path=self.server.store_path(),
            registry_path=self.server.registry_path,
            bridge_caller=self._bridge_call,
            proxy_caller=self._proxy_call,
        )

    def _handle_diagnostics(self, query: str) -> Tuple[int, Dict[str, Any]]:
        return diagnostics_service.get_diagnostics(
            query,
            bind_host=self.server.bind_host,
            bound_port=self.server.bound_port,
            bridge_port=self.server.bridge_port,
            proxy_port=self.server.proxy_port,
            conf_dir=self.server.conf_dir,
            registry_path=self.server.registry_path,
            bridge_token_file=self.server.bridge_token_file,
            public_host=self.server.get_public_host(),
            public_base_domain=self.server.get_public_base_domain(),
            known_secrets=self.server.get_known_secrets(),
            cache_store=self.server._diagnostics_cache,
            cache_lock=self.server._diagnostics_lock,
        )

    def _handle_logs(self, query: str) -> Tuple[int, Dict[str, Any]]:
        return logs_service.get_logs(
            query,
            known_secrets=self.server.get_known_secrets(),
            bridge_caller=self._bridge_call,
            proxy_caller=self._proxy_call,
        )

    def _handle_mcp_test(self, body: Any) -> Tuple[int, Dict[str, Any]]:
        return mcp_tester.run_mcp_test(
            body,
            bridge_port=self.server.bridge_port,
            proxy_port=self.server.proxy_port,
            bridge_token=self.server.get_bridge_token(),
            master_bearer=self.server.get_master_bearer(),
            known_secrets=self.server.get_known_secrets(),
        )

    def _server_kwargs(self) -> Dict[str, Any]:
        return {
            "registry_path": self.server.registry_path,
            "registry_lock": self.server._registry_lock,
            "proxy_port": self.server.proxy_port,
            "public_host": self.server.get_public_host(),
            "public_base_domain": self.server.get_public_base_domain(),
            "bridge_caller": self._bridge_call,
        }

    def _dispatch_servers(self, parts: Sequence[str]) -> None:
        if parts == ["api", "servers"]:
            if self.command == "GET":
                return self._send_json(*servers_service.list_servers(
                    self.server.registry_path,
                    proxy_port=self.server.proxy_port,
                    public_host=self.server.get_public_host(),
                    public_base_domain=self.server.get_public_base_domain(),
                ))
            if self.command == "POST":
                return self._route_with_body(
                    lambda b: servers_service.create_server(b, **self._server_kwargs())
                )
            return self._send_json(405, {"error": "method_not_allowed"})
        if self.command == "POST" and parts == ["api", "servers", "validate"]:
            return self._route_with_body(lambda b: servers_service.validate_server(
                b,
                registry_path=self.server.registry_path,
                registry_lock=self.server._registry_lock,
            ))
        if self.command == "POST" and parts == ["api", "servers", "import"]:
            return self._route_with_body(lambda b: servers_service.import_servers(
                b,
                registry_path=self.server.registry_path,
                registry_lock=self.server._registry_lock,
                bridge_caller=self._bridge_call,
            ))
        if self.command == "POST" and parts == ["api", "servers", "reload"]:
            return self._route_method("POST", lambda: servers_service.reload_servers(self._bridge_call))
        if len(parts) == 4 and parts[3] == "snippets":
            if self.command != "GET":
                return self._send_json(405, {"error": "method_not_allowed"})
            return self._send_json(*servers_service.get_server_snippets(
                parts[2],
                registry_path=self.server.registry_path,
                proxy_port=self.server.proxy_port,
                public_host=self.server.get_public_host(),
                public_base_domain=self.server.get_public_base_domain(),
            ))
        if len(parts) == 3:
            sid = parts[2]
            if self.command == "PUT":
                return self._route_with_body(
                    lambda b: servers_service.update_server(sid, b, **self._server_kwargs())
                )
            if self.command == "DELETE":
                return self._send_json(*servers_service.delete_server(
                    sid,
                    registry_path=self.server.registry_path,
                    registry_lock=self.server._registry_lock,
                    bridge_caller=self._bridge_call,
                ))
            return self._send_json(405, {"error": "method_not_allowed"})
        self._send_json(404, {"error": "not_found"})

    def _dispatch_bundles(self, parts: Sequence[str]) -> None:
        if parts == ["api", "bundles"]:
            if self.command == "GET":
                return self._send_json(*servers_service.list_bundles(
                    self.server.registry_path,
                    proxy_port=self.server.proxy_port,
                    public_host=self.server.get_public_host(),
                    public_base_domain=self.server.get_public_base_domain(),
                ))
            if self.command == "POST":
                return self._route_with_body(
                    lambda b: servers_service.create_bundle(b, **self._server_kwargs())
                )
            return self._send_json(405, {"error": "method_not_allowed"})
        if len(parts) == 4 and parts[3] == "snippets":
            if self.command != "GET":
                return self._send_json(405, {"error": "method_not_allowed"})
            return self._send_json(*servers_service.get_bundle_snippets(
                parts[2],
                registry_path=self.server.registry_path,
                proxy_port=self.server.proxy_port,
                public_host=self.server.get_public_host(),
                public_base_domain=self.server.get_public_base_domain(),
            ))
        if len(parts) == 3:
            bid = parts[2]
            if self.command == "PUT":
                return self._route_with_body(
                    lambda b: servers_service.update_bundle(bid, b, **self._server_kwargs())
                )
            if self.command == "DELETE":
                return self._send_json(*servers_service.delete_bundle(
                    bid,
                    registry_path=self.server.registry_path,
                    registry_lock=self.server._registry_lock,
                    bridge_caller=self._bridge_call,
                ))
            return self._send_json(405, {"error": "method_not_allowed"})
        self._send_json(404, {"error": "not_found"})

    def _dispatch_oauth(self, parts: Sequence[str]) -> None:
        if parts == ["api", "oauth", "state"]:
            return self._route_method("GET", lambda: oauth_service.get_oauth_state(
                conf_dir=self.server.conf_dir,
                store_path=self.server.store_path(),
                proxy_caller=self._proxy_call,
            ))
        if len(parts) == 5 and parts[2] == "pending" and parts[4] in ("approve", "deny"):
            return self._route_method("POST", lambda: oauth_service.pending_action(
                parts[3], parts[4], proxy_caller=self._proxy_call,
            ))
        if len(parts) == 5 and parts[2] == "clients" and parts[4] == "revoke":
            return self._route_method("POST", lambda: oauth_service.revoke_client(
                parts[3],
                conf_dir=self.server.conf_dir,
                store_path=self.server.store_path(),
                proxy_caller=self._proxy_call,
            ))
        if parts == ["api", "oauth", "tokens", "revoke"]:
            if self.command != "POST":
                return self._send_json(405, {"error": "method_not_allowed"})
            return self._route_with_body(lambda b: oauth_service.revoke_tokens(
                b,
                conf_dir=self.server.conf_dir,
                store_path=self.server.store_path(),
                proxy_caller=self._proxy_call,
            ))
        self._send_json(404, {"error": "not_found"})


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------

def _build_parser() -> argparse.ArgumentParser:
    parser = JsonArgumentParser(
        prog="admin.py",
        description="Astrolabe standalone localhost-only Admin GUI for GeminiWebMCP.",
    )
    parser.add_argument(
        "--host",
        default=None,
        help="Bind host (strictly loopback only; default MCP_ADMIN_HOST or 127.0.0.1).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=None,
        help="Bind port (default MCP_ADMIN_PORT or 8030).",
    )
    parser.add_argument(
        "--conf-dir",
        default=None,
        help="Config directory containing owner_code, cookie_secret, bridge_token, store.json, mcp_servers.json.",
    )
    parser.add_argument(
        "--check-config",
        action="store_true",
        help="Validate effective host, port, and config directory read-only without starting the server.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output (for use with --check-config).",
    )
    return parser


def _check_admin_config(
    host: Optional[str],
    port_arg: Optional[int],
    conf_dir_arg: Optional[str],
    *,
    env: Optional[Mapping[str, str]] = None,
) -> Tuple[bool, Dict[str, Any]]:
    """Validate admin server configuration read-only with zero side effects."""
    errors: List[str] = []
    base_env: Mapping[str, str] = os.environ if env is None else env
    resolved_conf = resolve_conf_dir(conf_dir_arg, env=base_env)
    effective_env, parsed_env = _load_merged_env(resolved_conf, base_env=base_env)

    raw_host = (
        host.strip()
        if host is not None and str(host).strip()
        else effective_env.get("MCP_ADMIN_HOST", "").strip()
    )
    effective_host = raw_host or DEFAULT_ADMIN_HOST
    try:
        effective_host = validate_bind_host(effective_host)
    except ValueError as exc:
        errors.append(str(exc))

    effective_port: Optional[int] = None
    if port_arg is not None:
        if port_arg < 1 or port_arg > 65535:
            errors.append(f"--port must be between 1 and 65535, got {port_arg}")
        else:
            effective_port = int(port_arg)
    else:
        try:
            effective_port = _env_int("MCP_ADMIN_PORT", DEFAULT_ADMIN_PORT, env=effective_env)
        except ValueError as exc:
            errors.append(str(exc))

    bridge_port: Optional[int] = None
    try:
        default_bp = _env_int("MCP_UPSTREAM_PORT", DEFAULT_BRIDGE_PORT, env=effective_env)
        bridge_port = _env_int("MCP_BRIDGE_PORT", default_bp, env=effective_env)
    except ValueError as exc:
        errors.append(str(exc))

    proxy_port: Optional[int] = None
    try:
        proxy_port = _env_int("MCP_PROXY_PORT", DEFAULT_PROXY_PORT, env=effective_env)
    except ValueError as exc:
        errors.append(str(exc))

    conf_exists = os.path.exists(resolved_conf)
    if conf_exists and not os.path.isdir(resolved_conf):
        errors.append(f"config path exists but is not a directory: {resolved_conf}")

    reg_env = effective_env.get("MCP_REGISTRY_FILE", "").strip()
    registry_path = (
        os.path.expanduser(reg_env)
        if reg_env
        else os.path.join(resolved_conf, "mcp_servers.json")
    )
    registry_exists = os.path.exists(registry_path)
    if registry_exists and mcp_registry is not None:
        try:
            mcp_registry.ServerRegistry(path=registry_path, env=effective_env).load()
        except mcp_registry.RegistryError as exc:
            errors.append(f"registry invalid ({registry_path}): {exc}")

    store_file = os.path.join(resolved_conf, "store.json")
    store_exists = os.path.exists(store_file)
    if store_exists:
        try:
            with open(store_file, "r", encoding="utf-8") as fh:
                store_obj = json.load(fh)
            if not isinstance(store_obj, dict):
                errors.append(f"store.json root must be a JSON object ({store_file})")
        except (ValueError, OSError) as exc:
            errors.append(f"store.json unreadable or invalid JSON ({store_file}): {exc}")

    tok_env = effective_env.get("MCP_BRIDGE_TOKEN_FILE", "").strip()
    bridge_token_file = (
        os.path.expanduser(tok_env)
        if tok_env
        else os.path.join(resolved_conf, "bridge_token")
    )

    ok = len(errors) == 0
    payload: Dict[str, Any] = {
        "ok": ok,
        "service": "admin",
        "config": {
            "host": effective_host,
            "port": effective_port,
            "bridge_port": bridge_port,
            "proxy_port": proxy_port,
            "conf_dir": resolved_conf,
            "conf_dir_exists": conf_exists,
            "env_file": parsed_env.path,
            "env_file_exists": parsed_env.exists,
            "registry_path": registry_path,
            "registry_exists": registry_exists,
            "store_file": store_file,
            "store_exists": store_exists,
            "bridge_token_file": bridge_token_file,
        },
        "errors": errors,
    }
    return ok, payload


def _emit_startup_error(message: str, *, as_json: bool, prog: str) -> None:
    if as_json:
        print(
            json.dumps(
                {
                    "ok": False,
                    "service": "admin",
                    "error": message,
                    "errors": [message],
                    "prog": prog,
                },
                indent=2,
            )
        )
    else:
        print(f"Error: {message}", file=sys.stderr)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.check_config:
        ok, payload = _check_admin_config(args.host, args.port, args.conf_dir)
        if args.json:
            print(json.dumps(payload, indent=2))
        elif ok:
            cfg = payload["config"]
            print(
                f"Config OK (admin): host={cfg['host']} port={cfg['port']} "
                f"conf_dir={cfg['conf_dir']} bridge_port={cfg['bridge_port']} proxy_port={cfg['proxy_port']}"
            )
        else:
            for err in payload["errors"]:
                print(f"Error: {err}", file=sys.stderr)
        return 0 if ok else 1

    log_file = os.environ.get("MCP_LOG_FILE", "").strip()
    log_fh: Optional[_RotatingLogStream] = None
    orig_stdout = sys.stdout
    orig_stderr = sys.stderr

    try:
        if log_file:
            log_max_bytes = _common_env_int(
                "MCP_LOG_MAX_BYTES",
                DEFAULT_LOG_MAX_BYTES,
                minimum=1024,
                on_invalid="default",
            )
            log_fh = _RotatingLogStream(os.path.expanduser(log_file), max_bytes=log_max_bytes)
            sys.stdout = log_fh  # type: ignore[assignment]
            sys.stderr = log_fh  # type: ignore[assignment]

        effective_host = (
            args.host.strip()
            if args.host is not None and str(args.host).strip()
            else os.environ.get("MCP_ADMIN_HOST", "").strip() or DEFAULT_ADMIN_HOST
        )
        try:
            effective_port = (
                args.port
                if args.port is not None
                else _env_int("MCP_ADMIN_PORT", DEFAULT_ADMIN_PORT)
            )
            if effective_port < 0 or effective_port > 65535:
                raise ValueError(f"--port must be between 0 and 65535, got {effective_port}")
            validate_bind_host(effective_host)
            httpd = AdminServer(
                (effective_host, effective_port),
                conf_dir=args.conf_dir,
            )
        except ValueError as exc:
            _emit_startup_error(str(exc), as_json=bool(args.json), prog=parser.prog)
            return 2
        except OSError as exc:
            _emit_startup_error(
                f"Error binding admin server: {exc}",
                as_json=bool(args.json),
                prog=parser.prog,
            )
            return 1

        formatted_bind = _format_host_for_header(httpd.bind_host)
        print(
            f"Astrolabe Local Admin GUI listening on http://{formatted_bind}:{httpd.bound_port} "
            f"(bridge=127.0.0.1:{httpd.bridge_port}, proxy=127.0.0.1:{httpd.proxy_port})",
            flush=True,
        )
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            httpd.server_close()
        return 0
    finally:
        if log_fh is not None:
            sys.stdout = orig_stdout
            sys.stderr = orig_stderr
            log_fh.close()


if __name__ == "__main__":
    raise SystemExit(main())
