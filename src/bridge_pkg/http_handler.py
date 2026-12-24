"""HTTP server and Streamable-HTTP MCP request handler for the bridge.

Python 3.9+ standard library only.
"""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler
import json
import queue
import re
import threading
from typing import Any, Dict, List, Optional, Tuple, Type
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
    get_default_config,
    get_facade_attr,
    mcp_registry,
    resolve_cfg_value,
)
from .pool import MCPChildPool, PoolRegistry
from .sessions import SessionManager, _SSEStream
from .worker import MCPChildWorker

try:
    from common.http_server import BoundedThreadingHTTPServer
except ImportError:
    from ..common.http_server import BoundedThreadingHTTPServer  # type: ignore[no-redef]

_HEX_CHUNK_RE = re.compile(rb"^[0-9a-fA-F]{1,8}$")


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

    def _send_json(
        self,
        status: int,
        obj: Any,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> None:
        body = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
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

    def _handle_mcp_sse(self, target_id: str) -> None:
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
                {
                    "jsonrpc": "2.0", "id": None,
                    "error": {"code": -32004, "message": "Too many concurrent SSE streams"},
                },
                extra_headers={"Retry-After": "5"},
            )
            return
        worker = pool.worker(worker_id)
        q = _SSEStream(maxsize=64)
        stream_started = False
        try:
            worker.begin_stream()
            stream_started = True
            if not sessions.add_sse_queue(sid, q):
                self._send_json(404, {
                    "jsonrpc": "2.0", "id": None,
                    "error": {"code": -32001, "message": "Session not found"},
                })
                return
            self._stream_sse_events(sid, q)
        except (BrokenPipeError, ConnectionResetError, TimeoutError, OSError):
            pass
        finally:
            if stream_started:
                worker.end_stream()
            q.close()
            sessions.remove_sse_queue(sid, q)
            self.server._sse_sem.release()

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
        target_id = self.server.registry.resolve_id(route_server_id)
        if target_id is None:
            self._send_json(404, {"error": "not_found"})
            return
        self._handle_mcp_sse(target_id)

    def do_DELETE(self) -> None:
        if not self._check_request_security(require_token=True):
            return
        try:
            path = urllib.parse.urlparse(self.path).path
        except ValueError:
            self._send_json(400, {"error": "invalid_request"})
            return
        matched, route_server_id = self._resolve_request_mcp_route(path)
        if not matched:
            self._send_json(404, {"error": "not_found"})
            return
        target_id = self.server.registry.resolve_id(route_server_id)
        if target_id is None:
            self._send_json(404, {"error": "not_found"})
            return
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
        _, sessions = entry
        if not sessions.delete(sid):
            self._send_json(404, {
                "jsonrpc": "2.0", "id": None,
                "error": {"code": -32001, "message": "Session not found"},
            })
            return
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

    def _handle_mcp_initialize(self, target_id: str, msg: Dict[str, Any]) -> None:
        init_params = msg.get("params")
        if init_params is not None and not isinstance(init_params, dict):
            self._send_json(400, {
                "jsonrpc": "2.0", "id": msg.get("id"),
                "error": {"code": -32602, "message": "Invalid params: expected object"},
            })
            return
        entry = self.server.registry.get_or_create(target_id)
        if entry is None:
            self._send_json(404, {"error": "not_found"})
            return
        pool, _ = entry
        try:
            sid, init_result = pool.initialize_session(init_params)
        except Exception as e:
            _log(f"mcp[{target_id}] initialize error: {e}")
            self._send_json(502, {
                "jsonrpc": "2.0", "id": msg.get("id"),
                "error": {"code": -32002, "message": str(e)},
            })
            return
        self._send_mcp_payload(
            {"jsonrpc": "2.0", "id": msg["id"], "result": init_result},
            extra_headers={"Mcp-Session-Id": sid},
        )

    def _dispatch_mcp_messages(
        self,
        target_id: str,
        worker: MCPChildWorker,
        messages: List[Dict[str, Any]],
    ) -> List[Dict[str, Any]]:
        responses: List[Dict[str, Any]] = []
        for msg in messages:
            method = msg.get("method")
            if "id" not in msg:
                if isinstance(method, str) and method and method != "notifications/initialized":
                    worker.notify(msg)
                continue
            if method is None and ("result" in msg or "error" in msg):
                continue
            if not isinstance(method, str) or not method:
                responses.append({
                    "jsonrpc": "2.0",
                    "id": msg["id"],
                    "error": {"code": -32600, "message": "Invalid Request"},
                })
                continue
            if method == "ping":
                responses.append({"jsonrpc": "2.0", "id": msg["id"], "result": {}})
                continue
            if method == "initialize":
                init_params = msg.get("params")
                if init_params is not None and not isinstance(init_params, dict):
                    responses.append({
                        "jsonrpc": "2.0", "id": msg["id"],
                        "error": {"code": -32602, "message": "Invalid params: expected object"},
                    })
                    continue
                try:
                    _, init_result = worker.ensure_ready(init_params)
                    responses.append({"jsonrpc": "2.0", "id": msg["id"], "result": init_result})
                except Exception as e:
                    responses.append({
                        "jsonrpc": "2.0", "id": msg["id"],
                        "error": {"code": -32002, "message": str(e)},
                    })
                continue
            try:
                responses.append(worker.request(msg))
            except Exception as e:
                _log(f"mcp[{target_id}] request error ({method}): {e}")
                responses.append({
                    "jsonrpc": "2.0", "id": msg["id"],
                    "error": {"code": -32002, "message": str(e)},
                })
        return responses

    def _handle_mcp_post(self, target_id: str) -> None:
        parsed_body = self._parse_jsonrpc_body()
        if parsed_body is None:
            return
        messages, is_batch = parsed_body

        if (not is_batch) and messages[0].get("method") == "initialize" and ("id" in messages[0]):
            self._handle_mcp_initialize(target_id, messages[0])
            return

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
        responses = self._dispatch_mcp_messages(target_id, pool.worker(worker_id), messages)
        if not responses:
            self.send_response(202)
            self.send_header("Mcp-Session-Id", sid)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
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
        target_id = self.server.registry.resolve_id(route_server_id)
        if target_id is None:
            self._send_json(404, {"error": "not_found"})
            return
        self._handle_mcp_post(target_id)


__all__ = ["BridgeHandler", "BridgeServer"]
