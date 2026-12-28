"""HTTP server and Streamable-HTTP MCP request handler for the bridge.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import http
from http.server import BaseHTTPRequestHandler
import json
import threading
import time
from typing import Any, Dict, Optional, Tuple, Type
import urllib.parse

from common.http_body import (
    read_chunked_body as _common_read_chunked_body,
    read_request_body as _common_read_request_body,
)
from common.http_server import BoundedThreadingHTTPServer

from .config import (
    BridgeConfig,
    DEFAULT_LOG_BUFFER,
    LogRingBuffer,
    _ensure_bridge_token,
    get_default_config,
    get_facade_attr,
    resolve_cfg_value,
)
from .http_endpoints import (
    check_request_security,
    handle_healthz,
    handle_internal_logs,
    handle_internal_reload,
    handle_server_healthz,
    resolve_mcp_route,
)
from .http_rpc import handle_mcp_delete, handle_mcp_post
from .http_sse import (
    _BRIDGE_STATUS_ERROR_META,
    _enrich_bridge_error,
    accept_wants_sse,
    handle_mcp_sse,
)
from .pool import MCPChildPool
from .pool_registry import PoolRegistry
from .sessions import SessionManager


class BridgeServer(BoundedThreadingHTTPServer):
    """Bounded ThreadingHTTPServer holding bridge pool registry, token, and SSE semaphore."""

    def __init__(
        self,
        server_address: Tuple[str, int],
        handler_cls: Type[BaseHTTPRequestHandler],
        sessions: Optional[SessionManager] = None,
        pool: Optional[MCPChildPool] = None,
        bridge_token: Optional[str] = None,
        max_connections: Optional[int] = None,
        max_sse_streams: Optional[int] = None,
        registry: Optional[PoolRegistry] = None,
        log_buffer: Optional[LogRingBuffer] = None,
        *,
        config: Optional[BridgeConfig] = None,
    ) -> None:
        self._explicit_config: Optional[BridgeConfig] = config
        self.config: BridgeConfig = config if config is not None else get_default_config()
        if registry is not None:
            self.registry = registry
            default_entry = registry.get_existing(None)
            self.pool = default_entry[0] if default_entry else pool
            self.sessions = default_entry[1] if default_entry else sessions
        else:
            if sessions is None or pool is None:
                raise ValueError("BridgeServer requires either registry or (sessions, pool)")
            self.sessions = sessions
            self.pool = pool
            self.registry = PoolRegistry.from_single_pool(sessions, pool, config=config)
        if log_buffer is not None:
            self.log_buffer: LogRingBuffer = log_buffer
        elif config is not None:
            self.log_buffer = LogRingBuffer(
                max_entries=config.log_ring_max_entries,
                max_chars=config.log_ring_max_chars,
                service="bridge",
            )
        else:
            self.log_buffer = get_facade_attr("_LOG_BUFFER", DEFAULT_LOG_BUFFER)
        self.bridge_token: str = (
            _ensure_bridge_token(config=config) if bridge_token is None else bridge_token
        )
        default_conns = int(resolve_cfg_value(config, "MAX_CONNECTIONS", "max_connections"))
        default_sse = int(resolve_cfg_value(config, "MAX_SSE_STREAMS", "max_sse_streams"))
        cap = default_conns if max_connections is None else max(1, int(max_connections))
        sse_limit = max(1, cap - 1)
        sse_cap = (
            min(default_sse, sse_limit)
            if max_sse_streams is None
            else min(max(1, int(max_sse_streams)), sse_limit)
        )
        self._max_sse_streams = sse_cap
        self._sse_sem = threading.BoundedSemaphore(sse_cap)
        super().__init__(server_address, handler_cls, max_connections=cap)


class BridgeHandler(BaseHTTPRequestHandler):
    """Streamable-HTTP MCP, healthz, internal logs, and reload request handler."""

    server_version = "BoundedPoolMCPBridge/1.2"
    sys_version = ""
    server: BridgeServer

    def _cfg(self, facade_name: str, field_name: str) -> Any:
        explicit = getattr(self.server, "_explicit_config", None)
        return resolve_cfg_value(explicit, facade_name, field_name)

    def setup(self) -> None:
        super().setup()
        timeout = float(self._cfg("CLIENT_SOCKET_TIMEOUT", "client_socket_timeout"))
        if timeout > 0:
            self.connection.settimeout(timeout)

    def _check_request_security(self, require_token: bool = True) -> bool:
        return check_request_security(self, require_token=require_token)

    def log_message(self, format: str, *args: Any) -> None:
        # Keep bridge logs concise; avoid noisy per-request dumps.
        pass

    def send_error(
        self,
        code: int,
        message: Optional[str] = None,
        explain: Optional[str] = None,
    ) -> None:
        """Emit structured JSON instead of stdlib HTML error pages."""
        try:
            short_msg = message or http.HTTPStatus(code).phrase
        except ValueError:
            short_msg = "Error"
        err_key, default_detail, default_hint, retryable = _BRIDGE_STATUS_ERROR_META.get(
            code,
            ("http_error", short_msg, "Check the HTTP request and retry.", code >= 500),
        )
        payload = {
            "error": err_key,
            "detail": explain or message or default_detail,
            "hint": default_hint,
            "retryable": retryable,
        }
        body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        self.close_connection = True
        self.send_response(code, short_msg)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Connection", "close")
        self.end_headers()
        if getattr(self, "command", "") != "HEAD" and code >= 200 and code not in (204, 304):
            self.wfile.write(body)

    def _send_json(
        self,
        status: int,
        obj: Any,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> None:
        payload = _enrich_bridge_error(status, obj)
        body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        if status >= 400:
            self.close_connection = True
        self.end_headers()
        self.wfile.write(body)

    def _send_mcp_payload(
        self,
        obj: Any,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> None:
        want_sse = accept_wants_sse(self.headers.get("Accept") or "")
        if not want_sse:
            self._send_json(200, obj, extra_headers=extra_headers)
            return
        payload = _enrich_bridge_error(200, obj)
        raw = (
            f"event: message\ndata: "
            f"{json.dumps(payload, separators=(',', ':'), ensure_ascii=False)}\n\n"
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-cache")
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def _read_chunked_body(self, max_body: int) -> Tuple[Optional[bytes], int]:
        timeout = float(self._cfg("CLIENT_SOCKET_TIMEOUT", "client_socket_timeout") or 0.0)
        return _common_read_chunked_body(
            self, max_body, timeout=timeout if timeout > 0.0 else None
        )

    def _read_body(self) -> Tuple[Optional[bytes], int]:
        max_body = int(self._cfg("MAX_BODY_BYTES", "max_body_bytes"))
        timeout = float(self._cfg("CLIENT_SOCKET_TIMEOUT", "client_socket_timeout") or 0.0)
        return _common_read_request_body(
            self,
            max_body,
            timeout=timeout if timeout > 0.0 else None,
            chunked_reader=self._read_chunked_body,
        )

    def _client_id_header(self) -> Optional[str]:
        val = (self.headers.get("X-Client-Id") or self.headers.get("X-Mcp-Client-Id") or "").strip()
        return val if val else None

    def _resolve_request_mcp_route(self, path: str) -> Tuple[bool, Optional[str]]:
        return resolve_mcp_route(path, mcp_path=str(self._cfg("MCP_PATH", "mcp_path")))

    def do_OPTIONS(self) -> None:
        if not self._check_request_security(require_token=False):
            return
        self.send_response(204)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self) -> None:
        try:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
        except ValueError:
            self._send_json(400, {"error": "invalid_request"})
            return
        if path == "/healthz":
            handle_healthz(self)
            return
        if path.startswith("/healthz/"):
            handle_server_healthz(self, path)
            return
        if not self._check_request_security(require_token=True):
            return
        if path == "/internal/logs":
            handle_internal_logs(self, parsed.query)
            return
        if path.startswith("/internal/"):
            self._send_json(404, {"error": "not_found"})
            return
        matched, route_server_id = self._resolve_request_mcp_route(path)
        if not matched:
            self._send_json(404, {"error": "not_found"})
            return
        route = self.server.registry.resolve_route(route_server_id)
        if route is None:
            self._send_json(404, {"error": "not_found"})
            return
        handle_mcp_sse(self, route)

    def do_DELETE(self) -> None:
        if not self._check_request_security(require_token=True):
            return
        t0 = time.monotonic()
        try:
            path = urllib.parse.urlparse(self.path).path
        except ValueError:
            self._send_json(400, {"error": "invalid_request"})
            return
        matched, route_server_id = self._resolve_request_mcp_route(path)
        if not matched:
            self._send_json(404, {"error": "not_found"})
            return
        route = self.server.registry.resolve_route(route_server_id)
        handle_mcp_delete(self, route, route_server_id, t0)

    def do_POST(self) -> None:
        if not self._check_request_security(require_token=True):
            return
        try:
            path = urllib.parse.urlparse(self.path).path
        except ValueError:
            self._send_json(400, {"error": "invalid_request"})
            return
        if path == "/internal/reload":
            handle_internal_reload(self)
            return
        if path.startswith("/internal/"):
            self._send_json(404, {"error": "not_found"})
            return
        matched, route_server_id = self._resolve_request_mcp_route(path)
        if not matched:
            self._send_json(404, {"error": "not_found"})
            return
        route = self.server.registry.resolve_route(route_server_id)
        if route is None:
            self._send_json(404, {"error": "not_found"})
            return
        handle_mcp_post(self, route)


__all__ = ["BridgeHandler", "BridgeServer"]
