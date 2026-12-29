"""HTTP request handler and static asset routing for Astrolabe Local Admin.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import http.server
import json
import socket
import urllib.parse
from typing import Any, Dict, Optional, Sequence, Tuple

from common.net import format_http_host

from . import (
    api_router,
    auth as admin_auth,
    rpc_client,
)
from .config import (
    DEFAULT_CLIENT_SOCKET_TIMEOUT,
    MAX_REQUEST_BODY_BYTES,
)
from .http_helpers import (
    _enrich_admin_error,
    prepare_connection_for_response as _prepare_connection_for_response,
    read_json_body as _read_json_body_helper,
    send_bytes_response as _send_bytes_response,
    send_json_error as _send_json_error,
    validate_body_framing as _validate_body_framing_helper,
)
from .static_assets import (
    _CSS_MODULES as _CSS_MODULES,
    _JS_MODULES as _JS_MODULES,
    _STATIC_DIR as _STATIC_DIR,
    _STATIC_FILES as _STATIC_FILES,
    serve_static_asset as _serve_static_asset,
)

_SECURITY_HEADERS = admin_auth.SECURITY_HEADERS


class AdminRequestHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: Any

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
        _send_json_error(self, code, message, explain)

    def _validate_body_framing(self) -> Tuple[Optional[int], Optional[Tuple[int, str]]]:
        """Validate HTTP/1.1 Transfer-Encoding and Content-Length headers strictly."""
        return _validate_body_framing_helper(self.headers, max_body_bytes=MAX_REQUEST_BODY_BYTES)

    def _prepare_connection_for_response(self, status: int) -> None:
        """Prevent HTTP/1.1 keep-alive desync when a request body has not been consumed."""
        _prepare_connection_for_response(self, status)

    def _send_bytes(
        self,
        status: int,
        body: bytes,
        content_type: str,
        extra_headers: Optional[Sequence[Tuple[str, str]]] = None,
    ) -> None:
        _send_bytes_response(self, status, body, content_type, extra_headers=extra_headers)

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
        enriched = _enrich_admin_error(status, payload)
        body = json.dumps(enriched, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        self._send_bytes(status, body, "application/json; charset=utf-8", extra_headers=extra_headers)

    def _read_json_body(self) -> Tuple[Optional[Any], Optional[Tuple[int, str]]]:
        return _read_json_body_helper(self)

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
            formatted_bind = format_http_host(self.server.bind_host)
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
        _serve_static_asset(self, path)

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
        api_router._dispatch_api(self, parsed)


__all__ = [
    "AdminRequestHandler",
    "_CSS_MODULES",
    "_JS_MODULES",
    "_STATIC_DIR",
    "_STATIC_FILES",
]
