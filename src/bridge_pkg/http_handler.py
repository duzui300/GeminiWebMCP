"""HTTP server and Streamable-HTTP MCP request handler for the bridge.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import http
from http.server import BaseHTTPRequestHandler
import json
import queue
import re
import threading
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple, Type
import urllib.parse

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
    summarize_jsonrpc_messages,
)
from .multiplex import (
    RouteTarget,
    ToolFilter,
    filter_tools_list_response,
    rewrite_and_check_tool_call,
)
from .pool import MCPChildPool, PoolCapacityError, PoolRegistry
from .sessions import SessionManager, _SSEStream
from .worker import MCPChildWorker, RequestContext, extract_progress_token

try:
    from common.http_server import BoundedThreadingHTTPServer
except ImportError:
    from ..common.http_server import BoundedThreadingHTTPServer  # type: ignore[no-redef]

_HEX_CHUNK_RE = re.compile(rb"^[0-9a-fA-F]{1,8}$")

_BRIDGE_HTTP_ERROR_META: Dict[str, Tuple[str, str, bool]] = {
    "forbidden_host": (
        "Request Host header is not an allowed loopback or configured bridge host.",
        "Send requests with a loopback Host header (127.0.0.1 or localhost) matching the bridge port.",
        False,
    ),
    "forbidden_origin": (
        "Browser Origin headers are rejected by the local MCP bridge.",
        "Omit the Origin header and connect via the OAuth proxy rather than directly from a browser.",
        False,
    ),
    "unauthorized": (
        "Missing or invalid X-Bridge-Token header.",
        "Provide the bridge token from <MCP_PROXY_CONF>/bridge_token in X-Bridge-Token.",
        True,
    ),
    "not_found": (
        "Requested bridge route, server ID, or bundle was not found.",
        "Verify the URL path and check GET /healthz for enabled servers.",
        False,
    ),
    "invalid_request": (
        "HTTP request is malformed or missing required parameters.",
        "Verify the request URL, HTTP headers, and JSON body.",
        False,
    ),
    "invalid_query": (
        "Query parameters are invalid or out of bounds.",
        "Provide non-negative integer 'after' and positive integer 'limit' parameters.",
        False,
    ),
    "invalid_request_body": (
        "HTTP request body framing is invalid or exceeds MAX_BODY_BYTES.",
        "Send a valid Content-Length or chunked body within the configured size limit.",
        False,
    ),
}

_BRIDGE_STATUS_ERROR_META: Dict[int, Tuple[str, str, str, bool]] = {
    400: ("invalid_request", "Malformed HTTP request.", "Check the request syntax and headers.", False),
    401: ("unauthorized", "Authentication required.", "Provide a valid X-Bridge-Token header.", True),
    403: ("forbidden", "Request is forbidden.", "Verify Host and Origin headers.", False),
    404: ("not_found", "Endpoint not found.", "Check the request path against /healthz.", False),
    405: ("method_not_allowed", "HTTP method is not supported.", "Use GET, POST, DELETE, or OPTIONS.", False),
    413: ("payload_too_large", "Request body exceeds MAX_BODY_BYTES.", "Reduce the payload size and retry.", False),
    500: ("internal_error", "Internal bridge error.", "Inspect bridge logs for details.", True),
    501: ("method_not_implemented", "HTTP method is not implemented.", "Use GET, POST, DELETE, or OPTIONS.", False),
    502: ("upstream_error", "MCP child worker error.", "Retry or inspect child stderr in bridge logs.", True),
    503: ("service_unavailable", "Bridge capacity or target server unavailable.", "Wait for Retry-After and retry.", True),
}

_JSONRPC_CODE_HINTS: Dict[int, Tuple[str, str, bool]] = {
    -32700: ("parse_error", "Send valid UTF-8 JSON within MAX_BODY_BYTES.", False),
    -32600: ("invalid_request", "Send a valid JSON-RPC 2.0 request object or non-empty batch.", False),
    -32601: ("method_not_found", "Verify the JSON-RPC method name against MCP capabilities.", False),
    -32602: ("invalid_params", "Check required parameters and permitted tool/resource/prompt names.", False),
    -32000: ("missing_session", "Send initialize first and pass the returned Mcp-Session-Id header.", False),
    -32001: ("session_not_found", "Session expired or unknown; send a fresh initialize request.", True),
    -32002: ("upstream_error", "Verify the target MCP server is enabled and healthy via /healthz.", True),
    -32003: ("timeout", "The MCP child worker timed out; retry or increase rpc_timeout.", True),
    -32004: ("capacity_exhausted", "Wait for Retry-After or close an existing session (DELETE).", True),
}


def _enrich_bridge_error(status: int, obj: Any) -> Any:
    if status < 400 or not isinstance(obj, dict):
        return obj
    if obj.get("jsonrpc") == "2.0" and isinstance(obj.get("error"), dict):
        err = dict(obj["error"])
        code = err.get("code")
        reason, hint, retryable = _JSONRPC_CODE_HINTS.get(
            int(code) if isinstance(code, int) else 0,
            ("rpc_error", "Check the JSON-RPC request and bridge logs.", False),
        )
        data = dict(err["data"]) if isinstance(err.get("data"), dict) else {}
        data.setdefault("reason", reason)
        data.setdefault("detail", str(err.get("message") or reason))
        data.setdefault("hint", hint)
        data.setdefault("retryable", retryable)
        err["data"] = data
        out = dict(obj)
        out["error"] = err
        return out
    if isinstance(obj.get("error"), str):
        err_code = obj["error"]
        default_detail, default_hint, default_retry = _BRIDGE_HTTP_ERROR_META.get(
            err_code,
            (err_code.replace("_", " "), "Check the request parameters and bridge logs.", status >= 500),
        )
        out = dict(obj)
        out.setdefault("detail", default_detail)
        out.setdefault("hint", default_hint)
        out.setdefault("retryable", default_retry)
        return out
    return obj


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
        """Parse RFC 9110 Accept quality weights; return True iff SSE is preferred over JSON."""
        if not accept_header:
            return False
        q_sse: Optional[float] = None
        q_json: Optional[float] = None
        q_any: Optional[float] = None
        for item in accept_header.split(","):
            parts = [p.strip().lower() for p in item.split(";") if p.strip()]
            if not parts:
                continue
            media = parts[0]
            q = 1.0
            for param in parts[1:]:
                if param.startswith("q="):
                    try:
                        q = max(0.0, min(1.0, float(param[2:])))
                    except ValueError:
                        q = 0.0
                    break
            if media == "text/event-stream":
                q_sse = q if q_sse is None else max(q_sse, q)
            elif media == "application/json":
                q_json = q if q_json is None else max(q_json, q)
            elif media in ("*/*", "application/*"):
                q_any = q if q_any is None else max(q_any, q)
        if not q_sse:
            return False
        best_json = max(q_json or 0.0, q_any or 0.0)
        return best_json == 0.0 or q_sse > best_json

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
        out = bytearray()
        for _ in range(4096):
            line = self.rfile.readline(4096)
            if not line or not line.endswith(b"\r\n"):
                return None, 400
            size_tok = line[:-2].split(b";", 1)[0].strip()
            if not _HEX_CHUNK_RE.match(size_tok):
                return None, 400
            size = int(size_tok, 16)
            if size == 0:
                for _ in range(64):
                    tr = self.rfile.readline(4096)
                    if tr == b"\r\n":
                        return bytes(out), 0
                    if not tr or not tr.endswith(b"\r\n"):
                        return None, 400
                return None, 400
            if len(out) + size > max_body:
                return None, 413
            chunk = self.rfile.read(size)
            if len(chunk) != size or self.rfile.read(2) != b"\r\n":
                return None, 400
            out += chunk
        return None, 400

    def _read_body(self) -> Tuple[Optional[bytes], int]:
        max_body = int(self._cfg("MAX_BODY_BYTES", "max_body_bytes"))
        te_vals = self.headers.get_all("Transfer-Encoding") or []
        cl_vals = self.headers.get_all("Content-Length") or []
        if te_vals and cl_vals:
            return None, 400
        if te_vals:
            tokens = [t.strip().lower() for v in te_vals for t in v.split(",") if t.strip()]
            if tokens != ["chunked"]:
                return None, 400
            return self._read_chunked_body(max_body)
        if len(cl_vals) > 1:
            return None, 400
        if cl_vals:
            raw_cl = cl_vals[0].strip()
            if not (raw_cl.isascii() and raw_cl.isdigit()) or len(raw_cl) > 16:
                return None, 400
            length = int(raw_cl)
            if length > max_body:
                return None, 413
            if length == 0:
                return b"", 0
            data = self.rfile.read(length)
            if len(data) != length:
                return None, 400
            return data, 0
        return b"", 0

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
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.send_header("Mcp-Session-Id", sid)
        self.end_headers()
        self.close_connection = True
        self.wfile.write(b": connected\n\n")
        self.wfile.flush()
        while True:
            keepalive = float(self._cfg("SSE_KEEPALIVE", "sse_keepalive"))
            try:
                item = q.get(timeout=keepalive)
            except queue.Empty:
                self.wfile.write(b": keepalive\n\n")
                self.wfile.flush()
                continue
            if item is None:
                break
            payload = f"event: message\ndata: {json.dumps(item, separators=(',', ':'), ensure_ascii=False)}\n\n"
            self.wfile.write(payload.encode("utf-8"))
            self.wfile.flush()

    def _client_id_header(self) -> Optional[str]:
        val = (self.headers.get("X-Client-Id") or self.headers.get("X-Mcp-Client-Id") or "").strip()
        return val if val else None

    @staticmethod
    def _first_rpc_error_code(responses: Sequence[Dict[str, Any]]) -> Optional[Any]:
        for resp in responses:
            err = resp.get("error") if isinstance(resp, dict) else None
            if isinstance(err, dict) and "code" in err:
                return err["code"]
        return None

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
        info = summarize_jsonrpc_messages(messages, is_batch=is_batch)
        err_code = rpc_err if rpc_err is not None else self._first_rpc_error_code(responses)
        ms = (time.monotonic() - t0) * 1000.0
        _log(
            format_mcp_log_summary(
                target_id,
                worker=worker,
                sid=sid,
                method=info["method"],
                tool=info["tool"],
                batch=info["batch"],
                status=status,
                rpc_err=err_code,
                ms=ms,
            )
        )

    def _handle_multiplex_sse(self, route: RouteTarget) -> None:
        sid = (self.headers.get("Mcp-Session-Id") or "").strip()
        if not sid:
            self._send_json(400, {
                "jsonrpc": "2.0", "id": None,
                "error": {"code": -32000, "message": "Missing Mcp-Session-Id header"},
            })
            return
        mux = self.server.registry.multiplex_sessions
        if not mux.touch(sid, route.target_id):
            self._send_json(404, {
                "jsonrpc": "2.0", "id": None,
                "error": {"code": -32001, "message": "Session not found"},
            })
            return
        if not self.server._sse_sem.acquire(blocking=False):
            self._send_json(
                503,
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32004, "message": "Too many concurrent SSE streams"}},
                extra_headers={"Retry-After": "5"},
            )
            return
        q = _SSEStream(maxsize=64)
        t0 = time.monotonic()
        try:
            if not mux.add_sse_queue(sid, route.target_id, q, registry=self.server.registry):
                self._send_json(404, {
                    "jsonrpc": "2.0", "id": None,
                    "error": {"code": -32001, "message": "Session not found"},
                })
                return
            _log(format_mcp_log_summary(route.target_id, event="sse_open", worker="mux", sid=sid))
            self._stream_sse_events(sid, q)
        except (BrokenPipeError, ConnectionResetError, TimeoutError, OSError):
            pass
        finally:
            q.close()
            mux.remove_sse_queue(sid, q)
            self.server._sse_sem.release()
            _log(format_mcp_log_summary(
                route.target_id, event="sse_close", worker="mux", sid=sid, ms=(time.monotonic() - t0) * 1000.0
            ))

    def _handle_mcp_sse(self, route: RouteTarget) -> None:
        if route.kind == "bundle_empty":
            self._send_json(503, {
                "jsonrpc": "2.0", "id": None,
                "error": {"code": -32002, "message": f"Bundle {route.target_id!r} has no enabled member servers"},
            })
            return
        if route.kind in ("aggregate", "bundle"):
            self._handle_multiplex_sse(route)
            return
        target_id = route.target_id
        sid = (self.headers.get("Mcp-Session-Id") or "").strip()
        if not sid:
            self._send_json(400, {
                "jsonrpc": "2.0", "id": None,
                "error": {"code": -32000, "message": "Missing Mcp-Session-Id header"},
            })
            return
        entry = self.server.registry.get_existing(target_id)
        if entry is None:
            self._send_json(404, {
                "jsonrpc": "2.0", "id": None,
                "error": {"code": -32001, "message": "Session not found"},
            })
            return
        pool, sessions = entry
        worker_id = sessions.touch_worker(sid)
        if worker_id is None:
            self._send_json(404, {
                "jsonrpc": "2.0", "id": None,
                "error": {"code": -32001, "message": "Session not found"},
            })
            return
        if not self.server._sse_sem.acquire(blocking=False):
            self._send_json(
                503,
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32004, "message": "Too many concurrent SSE streams"}},
                extra_headers={"Retry-After": "5"},
            )
            return
        self._run_direct_sse_stream(target_id, sid, pool.worker(worker_id), sessions)

    def _run_direct_sse_stream(
        self,
        target_id: str,
        sid: str,
        worker: MCPChildWorker,
        sessions: SessionManager,
    ) -> None:
        q = _SSEStream(maxsize=64)
        stream_started = False
        t0 = time.monotonic()
        try:
            worker.begin_stream()
            stream_started = True
            if not sessions.add_sse_queue(sid, q):
                self._send_json(404, {
                    "jsonrpc": "2.0", "id": None,
                    "error": {"code": -32001, "message": "Session not found"},
                })
                return
            _log(format_mcp_log_summary(target_id, event="sse_open", worker=worker.slot_id, sid=sid))
            self._stream_sse_events(sid, q)
        except (BrokenPipeError, ConnectionResetError, TimeoutError, OSError):
            pass
        finally:
            if stream_started:
                worker.end_stream()
            q.close()
            sessions.remove_sse_queue(sid, q)
            self.server._sse_sem.release()
            _log(format_mcp_log_summary(
                target_id, event="sse_close", worker=worker.slot_id, sid=sid, ms=(time.monotonic() - t0) * 1000.0
            ))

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
        raw, err = self._read_body()
        if raw is None:
            self._send_json(err, {
                "jsonrpc": "2.0", "id": None,
                "error": {"code": -32700, "message": "invalid or oversized request body"},
            })
            return None
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError, RecursionError):
            self._send_json(400, {
                "jsonrpc": "2.0", "id": None,
                "error": {"code": -32700, "message": "Parse error"},
            })
            return None

        if isinstance(payload, list):
            max_batch = int(self._cfg("MAX_BATCH_SIZE", "max_batch_size"))
            if not payload:
                self._send_json(400, {
                    "jsonrpc": "2.0", "id": None,
                    "error": {"code": -32600, "message": "Invalid Request"},
                })
                return None
            if len(payload) > max_batch:
                self._send_json(400, {
                    "jsonrpc": "2.0", "id": None,
                    "error": {
                        "code": -32600,
                        "message": f"Batch size exceeds maximum ({max_batch})",
                    },
                })
                return None
            if not all(isinstance(m, dict) for m in payload):
                self._send_json(400, {
                    "jsonrpc": "2.0", "id": None,
                    "error": {"code": -32600, "message": "Invalid Request"},
                })
                return None
            return payload, True
        if isinstance(payload, dict):
            return [payload], False
        self._send_json(400, {
            "jsonrpc": "2.0", "id": None,
            "error": {"code": -32600, "message": "Invalid Request"},
        })
        return None

    def _handle_mcp_initialize(self, target_id: str, msg: Dict[str, Any], t0: float) -> None:
        init_params = msg.get("params")
        if init_params is not None and not isinstance(init_params, dict):
            self._send_json(400, {
                "jsonrpc": "2.0", "id": msg.get("id"),
                "error": {"code": -32602, "message": "Invalid params: expected object"},
            })
            self._log_post_summary(target_id, worker=None, sid=None, messages=[msg], is_batch=False, status=400, rpc_err=-32602, t0=t0)
            return
        entry = self.server.registry.get_or_create(target_id)
        if entry is None:
            self._send_json(404, {"error": "not_found"})
            return
        pool, sessions = entry
        try:
            sid, init_result = pool.initialize_session(init_params)
        except PoolCapacityError as e:
            self._send_json(
                503,
                {
                    "jsonrpc": "2.0",
                    "id": msg.get("id"),
                    "error": {"code": -32004, "message": str(e), "data": e.to_error_data()},
                },
                extra_headers={"Retry-After": "5"},
            )
            self._log_post_summary(target_id, worker=None, sid=None, messages=[msg], is_batch=False, status=503, rpc_err=-32004, t0=t0)
            return
        except Exception as e:
            _log(f"mcp[{target_id}] initialize error: {e}")
            self._send_json(502, {
                "jsonrpc": "2.0", "id": msg.get("id"),
                "error": {"code": -32002, "message": str(e)},
            })
            self._log_post_summary(target_id, worker=None, sid=None, messages=[msg], is_batch=False, status=502, rpc_err=-32002, t0=t0)
            return
        worker_id = sessions.touch_worker(sid)
        self._log_post_summary(target_id, worker=worker_id, sid=sid, messages=[msg], is_batch=False, status=200, t0=t0)
        self._send_mcp_payload(
            {"jsonrpc": "2.0", "id": msg["id"], "result": init_result},
            extra_headers={"Mcp-Session-Id": sid},
        )

    def _dispatch_one_direct(
        self,
        target_id: str,
        sid: str,
        worker: MCPChildWorker,
        msg: Dict[str, Any],
        tool_filter: Optional[ToolFilter],
        client_id: Optional[str],
    ) -> Optional[Dict[str, Any]]:
        method = msg.get("method")
        if "id" not in msg:
            if isinstance(method, str) and method and method != "notifications/initialized":
                ctx = RequestContext(server_id=target_id, session_id=sid, client_id=client_id)
                worker.notify(msg, context=ctx)
            return None
        if method is None and ("result" in msg or "error" in msg):
            return None
        if not isinstance(method, str) or not method:
            return {"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -32600, "message": "Invalid Request"}}
        if method == "ping":
            return {"jsonrpc": "2.0", "id": msg["id"], "result": {}}
        if method == "initialize":
            init_params = msg.get("params")
            if init_params is not None and not isinstance(init_params, dict):
                return {"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -32602, "message": "Invalid params: expected object"}}
            try:
                _, init_result = worker.ensure_ready(init_params)
                return {"jsonrpc": "2.0", "id": msg["id"], "result": init_result}
            except Exception as e:
                return {"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -32002, "message": str(e)}}
        call_msg = msg
        if method == "tools/call" and tool_filter is not None:
            rewritten, err_resp = rewrite_and_check_tool_call(msg, tool_filter)
            if err_resp is not None:
                return err_resp
            assert rewritten is not None
            call_msg = rewritten
        ctx = RequestContext(
            server_id=target_id,
            session_id=sid,
            client_id=client_id,
            orig_req_id=msg["id"],
            orig_progress_token=extract_progress_token(call_msg),
        )
        try:
            resp = worker.request(call_msg, context=ctx)
        except Exception as e:
            _log(f"mcp[{target_id}] request error ({method}): {e}")
            return {"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -32002, "message": str(e)}}
        if method == "tools/list" and tool_filter is not None:
            return filter_tools_list_response(resp, tool_filter)
        return resp

    def _dispatch_mcp_messages(
        self,
        target_id: str,
        worker: MCPChildWorker,
        messages: List[Dict[str, Any]],
        *,
        sid: str = "",
        tool_filter: Optional[ToolFilter] = None,
        client_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        responses: List[Dict[str, Any]] = []
        for msg in messages:
            resp = self._dispatch_one_direct(target_id, sid, worker, msg, tool_filter, client_id)
            if resp is not None:
                responses.append(resp)
        return responses

    def _handle_multiplex_post(
        self,
        route: RouteTarget,
        messages: List[Dict[str, Any]],
        is_batch: bool,
        t0: float,
    ) -> None:
        router = self.server.registry.aggregated_router
        mux = self.server.registry.multiplex_sessions
        existing_sid = (self.headers.get("Mcp-Session-Id") or "").strip()
        if (not is_batch) and messages[0].get("method") == "initialize" and ("id" in messages[0]):
            if existing_sid:
                self._send_json(400, {
                    "jsonrpc": "2.0",
                    "id": messages[0].get("id"),
                    "error": {
                        "code": -32600,
                        "message": "Invalid Request: initialize cannot be called on an existing session",
                    },
                })
                self._log_post_summary(route.target_id, worker="mux", sid=existing_sid, messages=messages, is_batch=False, status=400, rpc_err=-32600, t0=t0)
                return
            init_params = messages[0].get("params")
            if init_params is not None and not isinstance(init_params, dict):
                self._send_json(400, {"jsonrpc": "2.0", "id": messages[0].get("id"), "error": {"code": -32602, "message": "Invalid params: expected object"}})
                self._log_post_summary(route.target_id, worker="mux", sid=None, messages=messages, is_batch=False, status=400, rpc_err=-32602, t0=t0)
                return
            sid, init_result = router.initialize(route, init_params)
            self._log_post_summary(route.target_id, worker="mux", sid=sid, messages=messages, is_batch=False, status=200, t0=t0)
            self._send_mcp_payload({"jsonrpc": "2.0", "id": messages[0]["id"], "result": init_result}, extra_headers={"Mcp-Session-Id": sid})
            return
        sid = existing_sid
        if not sid:
            self._send_json(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32000, "message": "Missing Mcp-Session-Id header"}})
            return
        if not mux.touch(sid, route.target_id):
            self._send_json(404, {"jsonrpc": "2.0", "id": None, "error": {"code": -32001, "message": "Session not found"}})
            return
        client_id = self._client_id_header()
        responses: List[Dict[str, Any]] = []
        for msg in messages:
            resp = router.dispatch_one(route, sid, msg, client_id=client_id)
            if resp is not None:
                responses.append(resp)
        if not responses:
            self._log_post_summary(route.target_id, worker="mux", sid=sid, messages=messages, is_batch=is_batch, status=202, t0=t0)
            self.send_response(202)
            self.send_header("Mcp-Session-Id", sid)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self._log_post_summary(route.target_id, worker="mux", sid=sid, messages=messages, is_batch=is_batch, status=200, responses=responses, t0=t0)
        out = responses if is_batch else responses[0]
        self._send_mcp_payload(out, extra_headers={"Mcp-Session-Id": sid})

    def _handle_mcp_post(self, route: RouteTarget) -> None:
        t0 = time.monotonic()
        if route.kind == "bundle_empty":
            self._send_json(503, {
                "jsonrpc": "2.0", "id": None,
                "error": {"code": -32002, "message": f"Bundle {route.target_id!r} has no enabled member servers"},
            })
            return
        parsed_body = self._parse_jsonrpc_body()
        if parsed_body is None:
            return
        messages, is_batch = parsed_body
        if route.kind in ("aggregate", "bundle"):
            self._handle_multiplex_post(route, messages, is_batch, t0)
            return
        target_id = route.target_id
        if (not is_batch) and messages[0].get("method") == "initialize" and ("id" in messages[0]):
            self._handle_mcp_initialize(target_id, messages[0], t0)
            return
        sid = (self.headers.get("Mcp-Session-Id") or "").strip()
        if not sid:
            self._send_json(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32000, "message": "Missing Mcp-Session-Id header"}})
            return
        entry = self.server.registry.get_existing(target_id)
        if entry is None:
            self._send_json(404, {"jsonrpc": "2.0", "id": None, "error": {"code": -32001, "message": "Session not found"}})
            return
        pool, sessions = entry
        worker_id = sessions.touch_worker(sid)
        if worker_id is None:
            self._send_json(404, {"jsonrpc": "2.0", "id": None, "error": {"code": -32001, "message": "Session not found"}})
            return
        tool_filter = self.server.registry.server_tool_filter(target_id)
        responses = self._dispatch_mcp_messages(
            target_id,
            pool.worker(worker_id),
            messages,
            sid=sid,
            tool_filter=tool_filter,
            client_id=self._client_id_header(),
        )
        if not responses:
            self._log_post_summary(target_id, worker=worker_id, sid=sid, messages=messages, is_batch=is_batch, status=202, t0=t0)
            self.send_response(202)
            self.send_header("Mcp-Session-Id", sid)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self._log_post_summary(target_id, worker=worker_id, sid=sid, messages=messages, is_batch=is_batch, status=200, responses=responses, t0=t0)
        out = responses if is_batch else responses[0]
        self._send_mcp_payload(out, extra_headers={"Mcp-Session-Id": sid})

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
