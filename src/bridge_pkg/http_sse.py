"""Bridge error enrichment and Server-Sent Events (SSE) streaming helpers.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import json
import queue
import time
from typing import Any, Dict, Optional, Tuple

from common.types import BridgeHandlerProtocol

from .config import _log, format_mcp_log_summary
from .multiplex import RouteTarget
from .sessions import SessionManager, _SSEStream
from .worker import MCPChildWorker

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
    "reload_config_error": (
        "Bridge registry or environment configuration is invalid.",
        "Validate mcp_servers.json (e.g. python3 src/registry.py validate) and <MCP_PROXY_CONF>/env, fix the error, and retry reload.",
        False,
    ),
    "reload_failed": (
        "Bridge failed to reload configuration.",
        "Inspect bridge logs for the reload failure details and retry.",
        True,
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


def _enrich_jsonrpc_error(obj: Dict[str, Any]) -> Dict[str, Any]:
    if obj.get("jsonrpc") != "2.0" or not isinstance(obj.get("error"), dict):
        return obj
    err = dict(obj["error"])
    code = err.get("code")
    reason, hint, retryable = _JSONRPC_CODE_HINTS.get(
        int(code) if isinstance(code, int) and not isinstance(code, bool) else 0,
        ("rpc_error", "Check the JSON-RPC request and bridge logs.", False),
    )
    raw_data = err.get("data")
    if isinstance(raw_data, dict):
        data: Dict[str, Any] = dict(raw_data)
    elif raw_data is not None:
        data = {"upstream_data": raw_data}
    else:
        data = {}
    data.setdefault("reason", reason)
    data.setdefault("category", reason)
    data.setdefault("detail", str(err.get("message") or reason))
    data.setdefault("hint", hint)
    data.setdefault("retryable", retryable)
    err["data"] = data
    out = dict(obj)
    out["error"] = err
    return out


def _enrich_bridge_error(status: int, obj: Any) -> Any:
    if isinstance(obj, list):
        return [_enrich_jsonrpc_error(item) if isinstance(item, dict) else item for item in obj]
    if not isinstance(obj, dict):
        return obj
    if obj.get("jsonrpc") == "2.0" and isinstance(obj.get("error"), dict):
        return _enrich_jsonrpc_error(obj)
    if status < 400:
        return obj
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



def accept_wants_sse(accept_header: str) -> bool:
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


def stream_sse_events(handler: BridgeHandlerProtocol, sid: str, q: _SSEStream) -> None:
    handler.send_response(200)
    handler.send_header("Content-Type", "text/event-stream")
    handler.send_header("Cache-Control", "no-cache")
    handler.send_header("Connection", "close")
    handler.send_header("Mcp-Session-Id", sid)
    handler.end_headers()
    handler.close_connection = True
    handler.wfile.write(b": connected\n\n")
    handler.wfile.flush()
    while True:
        keepalive = float(handler._cfg("SSE_KEEPALIVE", "sse_keepalive"))
        try:
            item = q.get(timeout=keepalive)
        except queue.Empty:
            handler.wfile.write(b": keepalive\n\n")
            handler.wfile.flush()
            continue
        if item is None:
            break
        enriched = _enrich_bridge_error(200, item)
        payload = f"event: message\ndata: {json.dumps(enriched, separators=(',', ':'), ensure_ascii=False)}\n\n"
        handler.wfile.write(payload.encode("utf-8"))
        handler.wfile.flush()


def handle_multiplex_sse(handler: BridgeHandlerProtocol, route: RouteTarget) -> None:
    sid = (handler.headers.get("Mcp-Session-Id") or "").strip()
    if not sid:
        handler._send_json(400, {
            "jsonrpc": "2.0", "id": None,
            "error": {"code": -32000, "message": "Missing Mcp-Session-Id header"},
        })
        return
    mux = handler.server.registry.multiplex_sessions
    if not mux.touch(sid, route.target_id):
        handler._send_json(404, {
            "jsonrpc": "2.0", "id": None,
            "error": {"code": -32001, "message": "Session not found"},
        })
        return
    if not handler.server._sse_sem.acquire(blocking=False):
        handler._send_json(
            503,
            {"jsonrpc": "2.0", "id": None, "error": {"code": -32004, "message": "Too many concurrent SSE streams"}},
            extra_headers={"Retry-After": "5"},
        )
        return
    q = _SSEStream(maxsize=64)
    t0 = time.monotonic()
    try:
        if not mux.add_sse_queue(sid, route.target_id, q, registry=handler.server.registry):
            handler._send_json(404, {
                "jsonrpc": "2.0", "id": None,
                "error": {"code": -32001, "message": "Session not found"},
            })
            return
        _log(format_mcp_log_summary(route.target_id, event="sse_open", worker="mux", sid=sid))
        stream_sse_events(handler, sid, q)
    except (BrokenPipeError, ConnectionResetError, TimeoutError, OSError):
        pass
    finally:
        q.close()
        mux.remove_sse_queue(sid, q)
        handler.server._sse_sem.release()
        _log(format_mcp_log_summary(
            route.target_id, event="sse_close", worker="mux", sid=sid, ms=(time.monotonic() - t0) * 1000.0
        ))


def handle_mcp_sse(handler: BridgeHandlerProtocol, route: RouteTarget) -> None:
    if route.kind == "bundle_empty":
        handler._send_json(503, {
            "jsonrpc": "2.0", "id": None,
            "error": {"code": -32002, "message": f"Bundle {route.target_id!r} has no enabled member servers"},
        })
        return
    if route.kind in ("aggregate", "bundle"):
        handle_multiplex_sse(handler, route)
        return
    target_id = route.target_id
    sid = (handler.headers.get("Mcp-Session-Id") or "").strip()
    if not sid:
        handler._send_json(400, {
            "jsonrpc": "2.0", "id": None,
            "error": {"code": -32000, "message": "Missing Mcp-Session-Id header"},
        })
        return
    entry = handler.server.registry.get_existing(target_id)
    if entry is None:
        handler._send_json(404, {
            "jsonrpc": "2.0", "id": None,
            "error": {"code": -32001, "message": "Session not found"},
        })
        return
    pool, sessions = entry
    worker_id = sessions.touch_worker(sid)
    if worker_id is None:
        handler._send_json(404, {
            "jsonrpc": "2.0", "id": None,
            "error": {"code": -32001, "message": "Session not found"},
        })
        return
    if not handler.server._sse_sem.acquire(blocking=False):
        handler._send_json(
            503,
            {"jsonrpc": "2.0", "id": None, "error": {"code": -32004, "message": "Too many concurrent SSE streams"}},
            extra_headers={"Retry-After": "5"},
        )
        return
    run_direct_sse_stream(handler, target_id, sid, pool.worker(worker_id), sessions)


def run_direct_sse_stream(
    handler: BridgeHandlerProtocol,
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
            handler._send_json(404, {
                "jsonrpc": "2.0", "id": None,
                "error": {"code": -32001, "message": "Session not found"},
            })
            return
        _log(format_mcp_log_summary(target_id, event="sse_open", worker=worker.slot_id, sid=sid))
        stream_sse_events(handler, sid, q)
    except (BrokenPipeError, ConnectionResetError, TimeoutError, OSError):
        pass
    finally:
        if stream_started:
            worker.end_stream()
        q.close()
        sessions.remove_sse_queue(sid, q)
        handler.server._sse_sem.release()
        _log(format_mcp_log_summary(
            target_id, event="sse_close", worker=worker.slot_id, sid=sid, ms=(time.monotonic() - t0) * 1000.0
        ))
