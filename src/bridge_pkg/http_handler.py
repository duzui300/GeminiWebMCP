"""HTTP server and Streamable-HTTP MCP request handler for the bridge.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import http
from http.server import BaseHTTPRequestHandler
import json
import threading
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple, Type
import urllib.parse

from common.http_body import (
    HEX_CHUNK_RE as _HEX_CHUNK_RE,
    read_chunked_body as _common_read_chunked_body,
    read_request_body as _common_read_request_body,
)
from common.http_server import BoundedThreadingHTTPServer

from .config import (
    BridgeConfig,
    DEFAULT_LOG_BUFFER,
    LogRingBuffer,
    _ct_eq,
    _ensure_bridge_token,
    _is_loopback_host_header,
    _is_valid_server_id,
    _log,
    format_mcp_log_summary,
    get_default_config,
    get_facade_attr,
    mcp_registry,
    resolve_cfg_value,
)
from .http_rpc import (
    dispatch_mcp_messages,
    dispatch_one_direct,
    first_rpc_error_code,
    handle_mcp_initialize,
    handle_mcp_post,
    handle_multiplex_post,
    log_post_summary,
    parse_jsonrpc_body,
)
from .http_sse import (
    _BRIDGE_HTTP_ERROR_META,
    _BRIDGE_STATUS_ERROR_META,
    _JSONRPC_CODE_HINTS,
    _enrich_bridge_error,
    accept_wants_sse,
    handle_mcp_sse,
    handle_multiplex_sse,
    run_direct_sse_stream,
    stream_sse_events,
)
from .multiplex import RouteTarget
from .pool import MCPChildPool, PoolRegistry
from .sessions import SessionManager, _SSEStream
from .worker import MCPChildWorker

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
        """Enforce loopback Host, reject browser Origin, and verify X-Bridge-Token."""
        expected_port = self.server.server_address[1]
        explicit = getattr(self.server, "_explicit_config", None)
        hosts = self.headers.get_all("Host") or []
        if len(hosts) != 1 or not _is_loopback_host_header(
            hosts[0], expected_port=expected_port, config=explicit
        ):
            self._send_json(403, {"error": "forbidden_host"})
            return False
        origins = self.headers.get_all("Origin") or []
        if any((o or "").strip() for o in origins) or len(origins) > 1:
            self._send_json(403, {"error": "forbidden_origin"})
            return False
        if require_token:
            expected_tok = getattr(self.server, "bridge_token", "")
            toks = self.headers.get_all("X-Bridge-Token") or []
            if len(toks) != 1:
                self._send_json(401, {"error": "unauthorized"})
                return False
            provided_tok = (toks[0] or "").strip()
            if not expected_tok or not _ct_eq(provided_tok, expected_tok):
                self._send_json(401, {"error": "unauthorized"})
                return False
        return True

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

    @staticmethod
    def _accept_wants_sse(accept_header: str) -> bool:
        return accept_wants_sse(accept_header)

    def _send_mcp_payload(
        self,
        obj: Any,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> None:
        want_sse = self._accept_wants_sse(self.headers.get("Accept") or "")
        if not want_sse:
            self._send_json(200, obj, extra_headers=extra_headers)
            return
        raw = f"event: message\ndata: {json.dumps(obj, separators=(',', ':'), ensure_ascii=False)}\n\n".encode("utf-8")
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

    def do_OPTIONS(self) -> None:
        if not self._check_request_security(require_token=False):
            return
        self.send_response(204)
        self.send_header("Content-Length", "0")
        self.end_headers()

    @staticmethod
    def _resolve_mcp_route(
        path: str,
        mcp_path: Optional[str] = None,
    ) -> Tuple[bool, Optional[str]]:
        """Parse MCP_PATH or MCP_PATH/<id> into (matched, server_id_or_None)."""
        raw_base = (
            str(resolve_cfg_value(None, "MCP_PATH", "mcp_path"))
            if mcp_path is None
            else mcp_path
        )
        base = raw_base.rstrip("/") or "/mcp"
        if path == base:
            return True, None
        prefix = base + "/"
        if path.startswith(prefix):
            rest = path[len(prefix):]
            if not rest or "/" in rest or "%" in rest or not _is_valid_server_id(rest):
                return False, None
            return True, rest
        return False, None

    def _resolve_request_mcp_route(self, path: str) -> Tuple[bool, Optional[str]]:
        return self._resolve_mcp_route(path, mcp_path=str(self._cfg("MCP_PATH", "mcp_path")))

    def _handle_healthz(self) -> None:
        if not self._check_request_security(require_token=False):
            return
        self._send_json(200, self.server.registry.health_stats())

    def _handle_server_healthz(self, path: str) -> None:
        if not self._check_request_security(require_token=False):
            return
        rest = path[len("/healthz/"):]
        if not rest or "/" in rest or "%" in rest or not _is_valid_server_id(rest):
            self._send_json(404, {"error": "not_found"})
            return
        stats = self.server.registry.server_health_stats(rest)
        if stats is None:
            self._send_json(404, {"error": "not_found"})
            return
        self._send_json(200, stats)

    def _handle_internal_logs(self, query: str) -> None:
        max_limit = int(self._cfg("LOG_QUERY_MAX_LIMIT", "log_query_max_limit"))
        qs = urllib.parse.parse_qs(query, keep_blank_values=False)
        raw_after = (qs.get("after") or ["0"])[0]
        raw_limit = (qs.get("limit") or [str(max_limit)])[0]
        try:
            after = int(raw_after)
            limit = int(raw_limit)
        except ValueError:
            self._send_json(400, {"error": "invalid_query"})
            return
        if after < 0 or limit <= 0:
            self._send_json(400, {"error": "invalid_query"})
            return
        buf = getattr(self.server, "log_buffer", None) or get_facade_attr("_LOG_BUFFER", DEFAULT_LOG_BUFFER)
        self._send_json(200, buf.query(after=after, limit=limit))


    def _stream_sse_events(self, sid: str, q: _SSEStream) -> None:
        stream_sse_events(self, sid, q)

    def _client_id_header(self) -> Optional[str]:
        val = (self.headers.get("X-Client-Id") or self.headers.get("X-Mcp-Client-Id") or "").strip()
        return val if val else None

    @staticmethod
    def _first_rpc_error_code(responses: Sequence[Dict[str, Any]]) -> Optional[Any]:
        return first_rpc_error_code(responses)

    def _log_post_summary(
        self,
        target_id: str,
        *,
        worker: Optional[Any],
        sid: Optional[str],
        messages: Sequence[Dict[str, Any]],
        is_batch: bool,
        status: int,
        responses: Sequence[Dict[str, Any]] = (),
        rpc_err: Optional[Any] = None,
        t0: float,
    ) -> None:
        log_post_summary(
            self,
            target_id,
            worker=worker,
            sid=sid,
            messages=messages,
            is_batch=is_batch,
            status=status,
            responses=responses,
            rpc_err=rpc_err,
            t0=t0,
        )

    def _handle_multiplex_sse(self, route: RouteTarget) -> None:
        handle_multiplex_sse(self, route)

    def _handle_mcp_sse(self, route: RouteTarget) -> None:
        handle_mcp_sse(self, route)

    def _run_direct_sse_stream(
        self,
        target_id: str,
        sid: str,
        worker: MCPChildWorker,
        sessions: SessionManager,
    ) -> None:
        run_direct_sse_stream(self, target_id, sid, worker, sessions)

    def do_GET(self) -> None:
        try:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
        except ValueError:
            self._send_json(400, {"error": "invalid_request"})
            return
        if path == "/healthz":
            self._handle_healthz()
            return
        if path.startswith("/healthz/"):
            self._handle_server_healthz(path)
            return
        if not self._check_request_security(require_token=True):
            return
        if path == "/internal/logs":
            self._handle_internal_logs(parsed.query)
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
        self._handle_mcp_sse(route)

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
        if route is None:
            self._send_json(404, {"error": "not_found"})
            return
        if route.kind == "bundle_empty":
            self._send_json(503, {
                "jsonrpc": "2.0", "id": None,
                "error": {"code": -32002, "message": f"Bundle {route.target_id!r} has no enabled member servers"},
            })
            return
        sid = (self.headers.get("Mcp-Session-Id") or "").strip()
        if not sid:
            self._send_json(400, {
                "jsonrpc": "2.0", "id": None,
                "error": {"code": -32000, "message": "Missing Mcp-Session-Id header"},
            })
            return
        if route.kind in ("aggregate", "bundle"):
            deleted = self.server.registry.multiplex_sessions.delete(sid, route.target_id, self.server.registry)
            if not deleted:
                self._send_json(404, {"jsonrpc": "2.0", "id": None, "error": {"code": -32001, "message": "Session not found"}})
                return
            _log(format_mcp_log_summary(
                route.target_id, event="session_close", worker="mux", sid=sid, status=200, ms=(time.monotonic() - t0) * 1000.0
            ))
            self._send_json(200, {"ok": True})
            return
        entry = self.server.registry.get_existing(route.target_id)
        if entry is None or not entry[1].delete(sid):
            self._send_json(404, {"jsonrpc": "2.0", "id": None, "error": {"code": -32001, "message": "Session not found"}})
            return
        _log(format_mcp_log_summary(
            route.target_id, event="session_close", sid=sid, status=200, ms=(time.monotonic() - t0) * 1000.0
        ))
        self._send_json(200, {"ok": True})

    def _handle_internal_reload(self) -> None:
        raw, err = self._read_body()
        if raw is None:
            self._send_json(err, {"error": "invalid_request_body"})
            return
        reload_err_types: Tuple[Type[BaseException], ...] = (ValueError, TypeError)
        if mcp_registry is not None:
            reload_err_types = (mcp_registry.RegistryError,) + reload_err_types
        try:
            summary = self.server.registry.reload()
        except reload_err_types as e:
            _log(f"registry reload failed: {e}", level="ERROR")
            self._send_json(400, {"error": str(e)})
            return
        except Exception as e:
            _log(f"registry reload error: {e}", level="ERROR")
            self._send_json(500, {"error": str(e)})
            return
        servers = (
            summary["servers"]
            if isinstance(summary, dict)
            else list(self.server.registry.server_ids())
        )
        default_server = (
            summary["default_server"]
            if isinstance(summary, dict)
            else self.server.registry.default_server
        )
        _log(f"reloaded registry (default={default_server}, servers={len(servers)})")
        self._send_json(200, {
            "ok": True,
            "servers": servers,
            "default_server": default_server,
        })


    def _parse_jsonrpc_body(self) -> Optional[Tuple[List[Dict[str, Any]], bool]]:
        return parse_jsonrpc_body(self)

    def _handle_mcp_initialize(
        self,
        target_id: str,
        msg: Dict[str, Any],
        t0: float,
    ) -> None:
        handle_mcp_initialize(self, target_id, msg, t0)

    def _dispatch_one_direct(
        self,
        target_id: str,
        sid: str,
        worker: MCPChildWorker,
        msg: Dict[str, Any],
        tool_filter: Optional[Any],
        client_id: Optional[str],
    ) -> Optional[Dict[str, Any]]:
        return dispatch_one_direct(self, target_id, sid, worker, msg, tool_filter, client_id)

    def _dispatch_mcp_messages(
        self,
        target_id: str,
        worker: MCPChildWorker,
        messages: List[Dict[str, Any]],
        *,
        sid: str = "",
        tool_filter: Optional[Any] = None,
        client_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        return dispatch_mcp_messages(
            self,
            target_id,
            worker,
            messages,
            sid=sid,
            tool_filter=tool_filter,
            client_id=client_id,
        )

    def _handle_multiplex_post(
        self,
        route: RouteTarget,
        messages: List[Dict[str, Any]],
        is_batch: bool,
        t0: float,
    ) -> None:
        handle_multiplex_post(self, route, messages, is_batch, t0)

    def _handle_mcp_post(self, route: RouteTarget) -> None:
        handle_mcp_post(self, route)

    def do_POST(self) -> None:
        if not self._check_request_security(require_token=True):
            return
        try:
            path = urllib.parse.urlparse(self.path).path
        except ValueError:
            self._send_json(400, {"error": "invalid_request"})
            return
        if path == "/internal/reload":
            self._handle_internal_reload()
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
        self._handle_mcp_post(route)


__all__ = ["BridgeHandler", "BridgeServer"]
