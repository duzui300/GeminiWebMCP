"""HTTP request handler for the MCP OAuth2 + Bearer auth proxy.

Python 3.9+ standard library only.
"""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler
import urllib.parse
from typing import Any, Callable, Dict, List, Optional, Tuple

from common.types import OAuthStoreDict

from . import (
    errors as _errors,
    internal_api as _internal_api,
    mcp_proxy as _mcp_proxy,
    oauth as _oauth,
    origin as _origin,
    registry_loader as _registry_loader,
    routing as _routing,
    runtime_state as _runtime_state,
    security as _security,
    store as _store,
)


class Handler(BaseHTTPRequestHandler):
    server_version: str = "MCPAuthProxy/1.2"
    sys_version: str = ""

    def setup(self) -> None:
        super().setup()
        timeout = _runtime_state.config_for(self).client_socket_timeout
        if timeout > 0:
            self.connection.settimeout(timeout)

    def log_message(self, format: str, *args: Any) -> None:
        raw_msg = " ".join(str(a) for a in args)
        msg = _security._sanitize_log_message(raw_msg)
        req_path = (getattr(self, "path", "") or "").split("?", 1)[0]
        skip_ring = getattr(self, "command", "") == "GET" and req_path == "/internal/logs"
        _security._log(
            f"{_security._client_ip(self)} {msg}",
            record_ring=not skip_ring,
            log_buffer=_runtime_state.log_buffer_for(self),
        )

    def send_error(
        self,
        code: int,
        message: Optional[str] = None,
        explain: Optional[str] = None,
    ) -> None:
        _errors.send_handler_send_error_json(self, code, message=message, explain=explain)

    def _body(self, max_bytes: Optional[int] = None) -> Tuple[Optional[bytes], int]:
        return _mcp_proxy.read_request_body(self, max_bytes=max_bytes)

    def _read_chunked(self, max_bytes: Optional[int] = None) -> Tuple[Optional[bytes], int]:
        return _mcp_proxy.read_chunked_body(self, max_bytes=max_bytes)

    def do_OPTIONS(self) -> None:
        try:
            path = urllib.parse.urlparse(self.path).path
        except ValueError:
            return _security._send_json(self, 400, {"error": "invalid_request"})
        if path.startswith("/internal/"):
            rejected = _security._check_internal_admin_request(self)
            if rejected is not None:
                return _security._send_json(self, rejected[0], rejected[1])
        elif not _security._valid_host(self):
            return _security._send_json(self, 403, {"error": "forbidden_host"})
        self.send_response(204)
        if (
            path not in ("/oauth/authorize", "/oauth/authorize/status", "/oauth/register", "/oauth/token")
            and not path.startswith("/internal/")
        ):
            _security._cors(self)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_HEAD(self) -> None:
        _mcp_proxy.handle_head(self)

    def do_GET(self) -> None:
        self._route()

    def do_POST(self) -> None:
        self._route()

    def do_DELETE(self) -> None:
        self._route()

    def do_PUT(self) -> None:
        self._route()

    def do_PATCH(self) -> None:
        self._route()

    def _route(self) -> None:
        log_buf = _runtime_state.log_buffer_for(self)
        try:
            self._dispatch()
        except _store.StoreCorruptError as e:
            _security._log(f"{self.address_string()} store error: {e}", log_buffer=log_buf)
            _security._send_json(
                self, 500, {"error": "server_error", "error_description": "store file is unreadable"}
            )
        except _registry_loader._RegistryError as e:
            _security._log(f"{self.address_string()} registry error: {e}", log_buffer=log_buf)
            _security._send_json(
                self, 500, {"error": "server_error", "error_description": "registry file is unreadable"}
            )

    def _dispatch(self) -> None:
        try:
            parsed = urllib.parse.urlparse(self.path)
        except ValueError:
            return _security._send_json(self, 400, {"error": "invalid_request"})
        if parsed.path.startswith("/internal/"):
            return self._handle_internal(parsed)
        req_origin = _origin._resolve_request_context(self)
        if req_origin is None:
            return _security._send_json(self, 403, {"error": "forbidden_host"})
        _mcp_proxy.dispatch_route(self, parsed, req_origin=req_origin)

    def _dcr(self) -> None:
        _oauth.handle_dcr(self)

    def _authorize_form(self, parsed: urllib.parse.ParseResult) -> None:
        _oauth.handle_authorize_form(self, parsed)

    def _authorize_status(self, parsed: urllib.parse.ParseResult) -> None:
        _oauth.handle_authorize_status(self, parsed)

    def _authorize_submit(self) -> None:
        _oauth.handle_authorize_submit(self)

    def _client_auth(self, form: Dict[str, List[str]]) -> Tuple[str, bool]:
        return _oauth.authenticate_client(self, form)

    def _token(self) -> None:
        _oauth.handle_token(self)

    def _issue_access(
        self,
        data: OAuthStoreDict,
        client_id: str,
        scope: str,
        resource: Optional[str] = None,
    ) -> str:
        return _oauth.issue_access_token(
            data, client_id, scope, resource=resource, cfg=_runtime_state.config_for(self)
        )

    def _issue_refresh(
        self,
        data: OAuthStoreDict,
        client_id: str,
        scope: str,
        resource: Optional[str] = None,
    ) -> str:
        return _oauth.issue_refresh_token(
            data, client_id, scope, resource=resource, cfg=_runtime_state.config_for(self)
        )

    def _grant_code(self, form: Dict[str, List[str]], g: Callable[[str], str]) -> None:
        _oauth.handle_grant_code(self, form, g)

    def _grant_refresh(self, form: Dict[str, List[str]], g: Callable[[str], str]) -> None:
        _oauth.handle_grant_refresh(self, form, g)

    def _handle_internal(self, parsed: urllib.parse.ParseResult) -> None:
        _internal_api.handle_internal(self, parsed)

    def _proxy_mcp(self, parsed: urllib.parse.ParseResult, route: _routing._McpRoute) -> None:
        _mcp_proxy.proxy_mcp(self, parsed, route)


__all__ = ["Handler"]
