"""HTTP request handler and static asset routing for Astrolabe Local Admin.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import http.server
import json
import os
import socket
import urllib.parse
from typing import Any, Callable, Dict, Optional, Sequence, Tuple

from common.net import format_http_host

from . import (
    auth as admin_auth,
    diagnostics_service,
    logs_service,
    mcp_tester,
    oauth_service,
    rpc_client,
    servers_service,
    simple_api,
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

_SECURITY_HEADERS = admin_auth.SECURITY_HEADERS
_SRC_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

_JS_MODULES: Tuple[str, ...] = (
    "state.js",
    "ui_helpers.js",
    "dom_utils.js",
    "api.js",
    "auth.js",
    "almanac.js",
    "astrolabe_runes.js",
    "astrolabe.js",
    "overview.js",
    "logs.js",
    "servers_form.js",
    "servers_import.js",
    "servers.js",
    "bundles.js",
    "connect_drawer.js",
    "connect.js",
    "oauth_covenants.js",
    "oauth.js",
    "tester.js",
    "diagnostics.js",
    "simple_dom.js",
    "simple_logic.js",
    "simple_home.js",
    "simple_tools.js",
    "simple_health.js",
    "simple_settings.js",
    "simple.js",
)

_CSS_MODULES: Tuple[str, ...] = (
    "tokens.css",
    "layout.css",
    "astrolabe.css",
    "components.css",
    "panels.css",
    "modals.css",
    "responsive.css",
)

_STATIC_DIR = os.path.join(_SRC_DIR, "admin_static")
_STATIC_FILES: Dict[str, Tuple[str, str]] = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/static/app.js": ("app.js", "application/javascript; charset=utf-8"),
    **{f"/static/css/{mod}": (f"css/{mod}", "text/css; charset=utf-8") for mod in _CSS_MODULES},
    **{f"/static/js/{mod}": (f"js/{mod}", "application/javascript; charset=utf-8") for mod in _JS_MODULES},
}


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
        if parts == ["api", "home"]:
            return self._route_method("GET", self._handle_home)
        if parts == ["api", "settings"]:
            if self.command == "GET":
                return self._send_json(*self._handle_settings(parsed.query))
            if self.command == "POST":
                return self._route_with_body(self._handle_settings_update)
            return self._send_json(405, {"error": "method_not_allowed"})
        if parts == ["api", "health-check"]:
            return self._route_method("GET", self._handle_health_check)
        if parts == ["api", "health-check", "repair"]:
            if self.command != "POST":
                return self._send_json(405, {"error": "method_not_allowed"})
            return self._route_with_body(self._handle_health_repair)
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
                registry_path=self.server.registry_path, proxy_port=self.server.proxy_port,
                public_host=self.server.get_public_host(),
                public_base_domain=self.server.get_public_base_domain(),
                env=self.server._runtime_env(),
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

    def _route_method(self, expected: str, handler: Callable[[], Tuple[int, Any]]) -> None:
        if self.command != expected:
            return self._send_json(405, {"error": "method_not_allowed"})
        if self.command in ("POST", "PUT", "PATCH", "DELETE"):
            _, err = self._read_json_body()
            if err is not None:
                return self._send_json(err[0], {"error": err[1]})
        status, payload = handler()
        self._send_json(status, payload)

    def _route_with_body(self, handler: Callable[[Any], Tuple[int, Any]]) -> None:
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
            env=self.server._runtime_env(),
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
            base_env=self.server._runtime_env(),
        )

    def _handle_logs(self, query: str) -> Tuple[int, Dict[str, Any]]:
        return logs_service.get_logs(
            query,
            known_secrets=self.server.get_known_secrets(),
            bridge_caller=self._bridge_call,
            proxy_caller=self._proxy_call,
        )

    def _handle_home(self) -> Tuple[int, Dict[str, Any]]:
        return simple_api.handle_home(self.server, self._bridge_call, self._proxy_call)

    def _handle_settings(self, query: str) -> Tuple[int, Dict[str, Any]]:
        return simple_api.handle_settings(self.server, query, self._bridge_call, self._proxy_call)

    def _handle_settings_update(self, body: Any) -> Tuple[int, Dict[str, Any]]:
        return simple_api.handle_settings_update(self.server, body, self._bridge_call, self._proxy_call)

    def _handle_health_check(self) -> Tuple[int, Dict[str, Any]]:
        return simple_api.handle_health_check(self.server, self._bridge_call, self._proxy_call)

    def _handle_health_repair(self, body: Any) -> Tuple[int, Dict[str, Any]]:
        return simple_api.handle_health_repair(self.server, body, self._bridge_call, self._proxy_call)

    def _handle_quick_add(self, body: Any) -> Tuple[int, Dict[str, Any]]:
        return simple_api.handle_quick_add(self.server, body, self._bridge_call, self._proxy_call)

    def _handle_mcp_test(self, body: Any) -> Tuple[int, Any]:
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
            "env": self.server._runtime_env(),
        }

    def _dispatch_servers(self, parts: Sequence[str]) -> None:
        env = self.server._runtime_env()
        if parts == ["api", "servers"]:
            if self.command == "GET":
                return self._send_json(*servers_service.list_servers(
                    self.server.registry_path, proxy_port=self.server.proxy_port,
                    public_host=self.server.get_public_host(),
                    public_base_domain=self.server.get_public_base_domain(), env=env,
                ))
            if self.command == "POST":
                return self._route_with_body(
                    lambda b: servers_service.create_server(b, **self._server_kwargs())
                )
            return self._send_json(405, {"error": "method_not_allowed"})
        if self.command == "POST" and parts == ["api", "servers", "quick-add"]:
            return self._route_with_body(self._handle_quick_add)
        if self.command == "POST" and parts == ["api", "servers", "validate"]:
            return self._route_with_body(lambda b: servers_service.validate_server(
                b, registry_path=self.server.registry_path,
                registry_lock=self.server._registry_lock, env=env,
            ))
        if self.command == "POST" and parts == ["api", "servers", "import"]:
            return self._route_with_body(lambda b: servers_service.import_servers(
                b, registry_path=self.server.registry_path,
                registry_lock=self.server._registry_lock,
                bridge_caller=self._bridge_call, env=env,
            ))
        if self.command == "POST" and parts == ["api", "servers", "reload"]:
            return self._route_method("POST", lambda: servers_service.reload_servers(self._bridge_call))
        if len(parts) == 4 and parts[3] == "snippets":
            if self.command != "GET":
                return self._send_json(405, {"error": "method_not_allowed"})
            return self._send_json(*servers_service.get_server_snippets(
                parts[2], registry_path=self.server.registry_path,
                proxy_port=self.server.proxy_port, public_host=self.server.get_public_host(),
                public_base_domain=self.server.get_public_base_domain(), env=env,
            ))
        if len(parts) == 3:
            sid = parts[2]
            if self.command == "PUT":
                return self._route_with_body(
                    lambda b: servers_service.update_server(sid, b, **self._server_kwargs())
                )
            if self.command == "DELETE":
                return self._send_json(*servers_service.delete_server(
                    sid, registry_path=self.server.registry_path,
                    registry_lock=self.server._registry_lock,
                    bridge_caller=self._bridge_call, env=env,
                ))
            return self._send_json(405, {"error": "method_not_allowed"})
        self._send_json(404, {"error": "not_found"})

    def _dispatch_bundles(self, parts: Sequence[str]) -> None:
        env = self.server._runtime_env()
        if parts == ["api", "bundles"]:
            if self.command == "GET":
                return self._send_json(*servers_service.list_bundles(
                    self.server.registry_path, proxy_port=self.server.proxy_port,
                    public_host=self.server.get_public_host(),
                    public_base_domain=self.server.get_public_base_domain(), env=env,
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
                parts[2], registry_path=self.server.registry_path,
                proxy_port=self.server.proxy_port, public_host=self.server.get_public_host(),
                public_base_domain=self.server.get_public_base_domain(), env=env,
            ))
        if len(parts) == 3:
            bid = parts[2]
            if self.command == "PUT":
                return self._route_with_body(
                    lambda b: servers_service.update_bundle(bid, b, **self._server_kwargs())
                )
            if self.command == "DELETE":
                return self._send_json(*servers_service.delete_bundle(
                    bid, registry_path=self.server.registry_path,
                    registry_lock=self.server._registry_lock,
                    bridge_caller=self._bridge_call, env=env,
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


__all__ = [
    "AdminRequestHandler",
    "_CSS_MODULES",
    "_JS_MODULES",
    "_STATIC_DIR",
    "_STATIC_FILES",
]
