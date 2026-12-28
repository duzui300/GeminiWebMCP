"""JSON-RPC body parsing and direct/multiplex POST dispatch helpers for BridgeHandler.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import json
import time
from typing import Any, List, Mapping, Optional, Sequence, Tuple, Union

from common.types import (
    BridgeHandlerProtocol,
    JsonRpcErrorDict,
    JsonRpcId,
    JsonRpcMessageDict,
)

from .config import _log, format_mcp_log_summary, summarize_jsonrpc_messages
from .multiplex import (
    RouteTarget,
    ToolFilter,
    filter_tools_list_response,
    rewrite_and_check_tool_call,
)
from .pool import PoolCapacityError
from .worker import MCPChildWorker, RequestContext, extract_progress_token


def first_rpc_error_code(responses: Sequence[Mapping[str, Any]]) -> Optional[JsonRpcId]:
    for resp in responses:
        err: Optional[JsonRpcErrorDict] = resp.get("error") if isinstance(resp, dict) else None
        if isinstance(err, dict) and "code" in err:
            code = err["code"]
            if isinstance(code, (int, str)):
                return code
    return None


def log_post_summary(
    handler: BridgeHandlerProtocol,
    target_id: str,
    *,
    worker: Optional[Any],
    sid: Optional[str],
    messages: Sequence[Union[JsonRpcMessageDict, Mapping[str, Any]]],
    is_batch: bool,
    status: int,
    responses: Sequence[Mapping[str, Any]] = (),
    rpc_err: Optional[Any] = None,
    t0: float,
) -> None:
    _ = handler
    info = summarize_jsonrpc_messages(messages, is_batch=is_batch)
    err_code = rpc_err if rpc_err is not None else first_rpc_error_code(responses)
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


def parse_jsonrpc_body(
    handler: BridgeHandlerProtocol,
) -> Optional[Tuple[List[JsonRpcMessageDict], bool]]:
    raw, err = handler._read_body()
    if raw is None:
        handler._send_json(err, {
            "jsonrpc": "2.0", "id": None,
            "error": {"code": -32700, "message": "invalid or oversized request body"},
        })
        return None
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, RecursionError):
        handler._send_json(400, {
            "jsonrpc": "2.0", "id": None,
            "error": {"code": -32700, "message": "Parse error"},
        })
        return None

    if isinstance(payload, list):
        max_batch = int(handler._cfg("MAX_BATCH_SIZE", "max_batch_size"))
        if not payload:
            handler._send_json(400, {
                "jsonrpc": "2.0", "id": None,
                "error": {"code": -32600, "message": "Invalid Request"},
            })
            return None
        if len(payload) > max_batch:
            handler._send_json(400, {
                "jsonrpc": "2.0", "id": None,
                "error": {
                    "code": -32600,
                    "message": f"Batch size exceeds maximum ({max_batch})",
                },
            })
            return None
        if not all(isinstance(m, dict) for m in payload):
            handler._send_json(400, {
                "jsonrpc": "2.0", "id": None,
                "error": {"code": -32600, "message": "Invalid Request"},
            })
            return None
        return payload, True
    if isinstance(payload, dict):
        return [payload], False  # type: ignore[list-item]
    handler._send_json(400, {
        "jsonrpc": "2.0", "id": None,
        "error": {"code": -32600, "message": "Invalid Request"},
    })
    return None


def handle_mcp_initialize(
    handler: BridgeHandlerProtocol,
    target_id: str,
    msg: JsonRpcMessageDict,
    t0: float,
) -> None:
    init_params = msg.get("params")
    if init_params is not None and not isinstance(init_params, dict):
        handler._send_json(400, {
            "jsonrpc": "2.0", "id": msg.get("id"),
            "error": {"code": -32602, "message": "Invalid params: expected object"},
        })
        log_post_summary(
            handler, target_id, worker=None, sid=None, messages=[msg],
            is_batch=False, status=400, rpc_err=-32602, t0=t0,
        )
        return
    entry = handler.server.registry.get_or_create(target_id)
    if entry is None:
        handler._send_json(404, {"error": "not_found"})
        return
    pool, sessions = entry
    try:
        sid, init_result = pool.initialize_session(init_params)
    except PoolCapacityError as e:
        handler._send_json(
            503,
            {
                "jsonrpc": "2.0",
                "id": msg.get("id"),
                "error": {"code": -32004, "message": str(e), "data": e.to_error_data()},
            },
            extra_headers={"Retry-After": "5"},
        )
        log_post_summary(
            handler, target_id, worker=None, sid=None, messages=[msg],
            is_batch=False, status=503, rpc_err=-32004, t0=t0,
        )
        return
    except Exception as e:
        _log(f"mcp[{target_id}] initialize error: {e}")
        handler._send_json(502, {
            "jsonrpc": "2.0", "id": msg.get("id"),
            "error": {"code": -32002, "message": str(e)},
        })
        log_post_summary(
            handler, target_id, worker=None, sid=None, messages=[msg],
            is_batch=False, status=502, rpc_err=-32002, t0=t0,
        )
        return
    worker_id = sessions.touch_worker(sid)
    log_post_summary(
        handler, target_id, worker=worker_id, sid=sid, messages=[msg],
        is_batch=False, status=200, t0=t0,
    )
    handler._send_mcp_payload(
        {"jsonrpc": "2.0", "id": msg["id"], "result": init_result},
        extra_headers={"Mcp-Session-Id": sid},
    )


def dispatch_one_direct(
    handler: BridgeHandlerProtocol,
    target_id: str,
    sid: str,
    worker: MCPChildWorker,
    msg: JsonRpcMessageDict,
    tool_filter: Optional[ToolFilter],
    client_id: Optional[str],
) -> Optional[JsonRpcMessageDict]:
    _ = handler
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
    call_msg: Mapping[str, Any] = msg
    if method == "tools/call" and tool_filter is not None:
        rewritten, err_resp = rewrite_and_check_tool_call(dict(msg), tool_filter)
        if err_resp is not None:
            return err_resp  # type: ignore[return-value]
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
        return filter_tools_list_response(dict(resp), tool_filter)  # type: ignore[return-value]
    return resp


def dispatch_mcp_messages(
    handler: BridgeHandlerProtocol,
    target_id: str,
    worker: MCPChildWorker,
    messages: Sequence[JsonRpcMessageDict],
    *,
    sid: str = "",
    tool_filter: Optional[ToolFilter] = None,
    client_id: Optional[str] = None,
) -> List[JsonRpcMessageDict]:
    responses: List[JsonRpcMessageDict] = []
    for msg in messages:
        resp = dispatch_one_direct(handler, target_id, sid, worker, msg, tool_filter, client_id)
        if resp is not None:
            responses.append(resp)
    return responses


def _handle_multiplex_initialize(
    handler: BridgeHandlerProtocol,
    route: RouteTarget,
    router: Any,
    messages: Sequence[JsonRpcMessageDict],
    existing_sid: str,
    t0: float,
) -> None:
    if existing_sid:
        handler._send_json(400, {
            "jsonrpc": "2.0",
            "id": messages[0].get("id"),
            "error": {
                "code": -32600,
                "message": "Invalid Request: initialize cannot be called on an existing session",
            },
        })
        log_post_summary(
            handler, route.target_id, worker="mux", sid=existing_sid, messages=messages,
            is_batch=False, status=400, rpc_err=-32600, t0=t0,
        )
        return
    init_params = messages[0].get("params")
    if init_params is not None and not isinstance(init_params, dict):
        handler._send_json(400, {
            "jsonrpc": "2.0", "id": messages[0].get("id"),
            "error": {"code": -32602, "message": "Invalid params: expected object"},
        })
        log_post_summary(
            handler, route.target_id, worker="mux", sid=None, messages=messages,
            is_batch=False, status=400, rpc_err=-32602, t0=t0,
        )
        return
    sid, init_result = router.initialize(route, init_params)
    log_post_summary(
        handler, route.target_id, worker="mux", sid=sid, messages=messages,
        is_batch=False, status=200, t0=t0,
    )
    handler._send_mcp_payload(
        {"jsonrpc": "2.0", "id": messages[0]["id"], "result": init_result},
        extra_headers={"Mcp-Session-Id": sid},
    )


def handle_multiplex_post(
    handler: BridgeHandlerProtocol,
    route: RouteTarget,
    messages: Sequence[JsonRpcMessageDict],
    is_batch: bool,
    t0: float,
) -> None:
    router = handler.server.registry.aggregated_router
    mux = handler.server.registry.multiplex_sessions
    existing_sid = (handler.headers.get("Mcp-Session-Id") or "").strip()
    if (not is_batch) and messages[0].get("method") == "initialize" and ("id" in messages[0]):
        _handle_multiplex_initialize(handler, route, router, messages, existing_sid, t0)
        return
    sid = existing_sid
    if not sid:
        handler._send_json(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32000, "message": "Missing Mcp-Session-Id header"}})
        return
    if not mux.touch(sid, route.target_id):
        handler._send_json(404, {"jsonrpc": "2.0", "id": None, "error": {"code": -32001, "message": "Session not found"}})
        return
    client_id = handler._client_id_header()
    responses: List[JsonRpcMessageDict] = []
    for msg in messages:
        resp = router.dispatch_one(route, sid, msg, client_id=client_id)
        if resp is not None:
            responses.append(resp)
    if not responses:
        log_post_summary(
            handler, route.target_id, worker="mux", sid=sid, messages=messages,
            is_batch=is_batch, status=202, t0=t0,
        )
        handler.send_response(202)
        handler.send_header("Mcp-Session-Id", sid)
        handler.send_header("Content-Length", "0")
        handler.end_headers()
        return
    log_post_summary(
        handler, route.target_id, worker="mux", sid=sid, messages=messages,
        is_batch=is_batch, status=200, responses=responses, t0=t0,
    )
    out: Any = responses if is_batch else responses[0]
    handler._send_mcp_payload(out, extra_headers={"Mcp-Session-Id": sid})


def handle_mcp_post(handler: BridgeHandlerProtocol, route: RouteTarget) -> None:
    t0 = time.monotonic()
    if route.kind == "bundle_empty":
        handler._send_json(503, {
            "jsonrpc": "2.0", "id": None,
            "error": {"code": -32002, "message": f"Bundle {route.target_id!r} has no enabled member servers"},
        })
        return
    parsed_body = parse_jsonrpc_body(handler)
    if parsed_body is None:
        return
    messages, is_batch = parsed_body
    if route.kind in ("aggregate", "bundle"):
        handle_multiplex_post(handler, route, messages, is_batch, t0)
        return
    target_id = route.target_id
    if (not is_batch) and messages[0].get("method") == "initialize" and ("id" in messages[0]):
        handle_mcp_initialize(handler, target_id, messages[0], t0)
        return
    sid = (handler.headers.get("Mcp-Session-Id") or "").strip()
    if not sid:
        handler._send_json(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32000, "message": "Missing Mcp-Session-Id header"}})
        return
    entry = handler.server.registry.get_existing(target_id)
    if entry is None:
        handler._send_json(404, {"jsonrpc": "2.0", "id": None, "error": {"code": -32001, "message": "Session not found"}})
        return
    pool, sessions = entry
    worker_id = sessions.touch_worker(sid)
    if worker_id is None:
        handler._send_json(404, {"jsonrpc": "2.0", "id": None, "error": {"code": -32001, "message": "Session not found"}})
        return
    tool_filter = handler.server.registry.server_tool_filter(target_id)
    responses = dispatch_mcp_messages(
        handler,
        target_id,
        pool.worker(worker_id),
        messages,
        sid=sid,
        tool_filter=tool_filter,
        client_id=handler._client_id_header(),
    )
    if not responses:
        log_post_summary(
            handler, target_id, worker=worker_id, sid=sid, messages=messages,
            is_batch=is_batch, status=202, t0=t0,
        )
        handler.send_response(202)
        handler.send_header("Mcp-Session-Id", sid)
        handler.send_header("Content-Length", "0")
        handler.end_headers()
        return
    log_post_summary(
        handler, target_id, worker=worker_id, sid=sid, messages=messages,
        is_batch=is_batch, status=200, responses=responses, t0=t0,
    )
    out: Any = responses if is_batch else responses[0]
    handler._send_mcp_payload(out, extra_headers={"Mcp-Session-Id": sid})


def _send_delete_ok(
    handler: BridgeHandlerProtocol,
    target_id: str,
    sid: str,
    t0: float,
    *,
    worker: Optional[Any] = None,
) -> None:
    _log(format_mcp_log_summary(
        target_id, event="session_close", worker=worker, sid=sid, status=200, ms=(time.monotonic() - t0) * 1000.0
    ))
    handler._send_json(200, {"ok": True})


def handle_mcp_delete(
    handler: BridgeHandlerProtocol,
    route: Optional[RouteTarget],
    route_server_id: Optional[str],
    t0: float,
) -> None:
    """Handle HTTP DELETE for active direct/multiplex sessions and orphaned multiplex sessions."""
    sid = (handler.headers.get("Mcp-Session-Id") or "").strip()
    reg = handler.server.registry
    mux = reg.multiplex_sessions
    if route is None:
        if sid and route_server_id and mux.delete(sid, route_server_id, reg):
            _send_delete_ok(handler, route_server_id, sid, t0, worker="mux")
            return
        handler._send_json(404, {"error": "not_found"})
        return
    if route.kind == "bundle_empty":
        if sid and mux.delete(sid, route.target_id, reg):
            _send_delete_ok(handler, route.target_id, sid, t0, worker="mux")
            return
        handler._send_json(503, {
            "jsonrpc": "2.0", "id": None,
            "error": {"code": -32002, "message": f"Bundle {route.target_id!r} has no enabled member servers"},
        })
        return
    if not sid:
        handler._send_json(400, {
            "jsonrpc": "2.0", "id": None,
            "error": {"code": -32000, "message": "Missing Mcp-Session-Id header"},
        })
        return
    if route.kind in ("aggregate", "bundle"):
        if not mux.delete(sid, route.target_id, reg):
            handler._send_json(404, {"jsonrpc": "2.0", "id": None, "error": {"code": -32001, "message": "Session not found"}})
            return
        _send_delete_ok(handler, route.target_id, sid, t0, worker="mux")
        return
    entry = reg.get_existing(route.target_id)
    if entry is not None and entry[1].delete(sid):
        _send_delete_ok(handler, route.target_id, sid, t0)
        return
    orphan_key = "__aggregate__" if route_server_id is None else route.target_id
    if mux.delete(sid, orphan_key, reg):
        _send_delete_ok(handler, orphan_key, sid, t0, worker="mux")
        return
    handler._send_json(404, {"jsonrpc": "2.0", "id": None, "error": {"code": -32001, "message": "Session not found"}})
