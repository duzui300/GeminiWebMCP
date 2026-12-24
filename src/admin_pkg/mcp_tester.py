"""Interactive MCP endpoint tester with decomposed lifecycle steps and guaranteed cleanup."""

from __future__ import annotations

import json
import time
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

import registry as mcp_registry
from .rpc_client import (
    MCP_TEST_STEP_TIMEOUT,
    LoopbackRequestFn,
    loopback_http_request,
    parse_json_or_sse,
    redact_headers,
    redact_obj,
    redact_text,
)


def validate_mcp_test_request(
    body: Any,
) -> Tuple[Optional[Dict[str, Any]], Optional[Tuple[int, Dict[str, Any]]]]:
    """Validate and normalize POST /api/mcp-test/run request parameters."""
    if not isinstance(body, dict):
        return None, (400, {"error": "invalid_request"})

    target = str(body.get("target") or "bridge").strip().lower()
    if target not in ("bridge", "proxy"):
        return None, (
            400,
            {"error": "invalid_target", "detail": "target must be 'bridge' or 'proxy'"},
        )

    server_id = str(body.get("server_id") or "").strip()
    if server_id == "__aggregate__":
        server_id = ""
    if server_id:
        try:
            server_id = mcp_registry.validate_server_id(server_id, field="server_id")
        except mcp_registry.RegistryValidationError as exc:
            return None, (400, {"error": "invalid_server_id", "detail": str(exc)})
        mcp_path = f"/mcp/{server_id}"
    else:
        mcp_path = "/mcp"

    tool_name = body.get("tool_name")
    if tool_name is not None:
        tool_name = str(tool_name).strip() or None
    confirm_tool_call = body.get("confirm_tool_call") is True
    if tool_name and not confirm_tool_call:
        return None, (
            400,
            {
                "error": "confirmation_required",
                "detail": "tools/call requires explicit confirm_tool_call: true",
            },
        )

    tool_args = body.get("tool_args", {})
    if tool_args is None:
        tool_args = {}
    if not isinstance(tool_args, dict):
        return None, (
            400,
            {"error": "invalid_tool_args", "detail": "tool_args must be a JSON object"},
        )

    return {
        "target": target,
        "server_id": server_id,
        "mcp_path": mcp_path,
        "tool_name": tool_name,
        "confirm_tool_call": confirm_tool_call,
        "tool_args": tool_args,
        "protocol_version": str(body.get("protocol_version") or "2025-03-26").strip(),
        "accept": str(body.get("accept") or "application/json, text/event-stream").strip(),
    }, None


def build_target_headers(
    target: str,
    accept_hdr: str,
    *,
    bridge_port: int,
    proxy_port: int,
    bridge_token: str,
    master_bearer: str,
) -> Tuple[Optional[Tuple[int, Dict[str, str]]], Optional[Tuple[int, Dict[str, Any]]]]:
    """Resolve target loopback port and authentication headers."""
    base_headers: Dict[str, str] = {
        "Content-Type": "application/json",
        "Accept": accept_hdr,
    }
    if target == "bridge":
        if bridge_token:
            base_headers["X-Bridge-Token"] = bridge_token
        return (bridge_port, base_headers), None

    if not master_bearer:
        return None, (
            400,
            {
                "error": "missing_master_bearer",
                "detail": "master_bearer file not found in config directory",
            },
        )
    base_headers["Authorization"] = f"Bearer {master_bearer}"
    return (proxy_port, base_headers), None


def execute_mcp_step(
    step_name: str,
    method: str,
    target_port: int,
    mcp_path: str,
    base_headers: Mapping[str, str],
    known_secrets: Sequence[str],
    *,
    payload_obj: Optional[Dict[str, Any]] = None,
    session_id: Optional[str] = None,
    http_request: LoopbackRequestFn = loopback_http_request,
    timeout: float = MCP_TEST_STEP_TIMEOUT,
) -> Tuple[bool, Optional[int], Dict[str, str], Any, Dict[str, Any]]:
    """Execute one MCP HTTP lifecycle step and return its redacted trace record."""
    hdrs = dict(base_headers)
    if session_id:
        hdrs["Mcp-Session-Id"] = session_id
    req_bytes = (
        json.dumps(payload_obj, separators=(",", ":")).encode("utf-8")
        if payload_obj is not None
        else None
    )
    t0 = time.monotonic()
    status, resp_hdrs, raw, err_msg = http_request(
        target_port,
        method,
        mcp_path,
        headers=hdrs,
        body=req_bytes,
        timeout=timeout,
    )
    latency_ms = round((time.monotonic() - t0) * 1000.0, 2)
    parsed_resp = (
        parse_json_or_sse(raw, resp_hdrs.get("Content-Type", ""))
        if err_msg is None
        else None
    )
    step_ok = (
        err_msg is None
        and status is not None
        and 200 <= status < 300
        and not (isinstance(parsed_resp, dict) and "error" in parsed_resp)
    )
    record: Dict[str, Any] = {
        "step": step_name,
        "method": method,
        "path": mcp_path,
        "ok": step_ok,
        "status": status,
        "latency_ms": latency_ms,
        "error": redact_text(err_msg, extra_secrets=known_secrets) if err_msg else None,
        "request_headers": redact_headers(hdrs, extra_secrets=known_secrets),
        "request_body": redact_obj(payload_obj, extra_secrets=known_secrets),
        "response_headers": redact_headers(resp_hdrs, extra_secrets=known_secrets),
        "response_body": redact_obj(parsed_resp, extra_secrets=known_secrets),
    }
    return step_ok, status, resp_hdrs, parsed_resp, record


def step_initialize(
    target_port: int,
    mcp_path: str,
    base_headers: Mapping[str, str],
    protocol_version: str,
    known_secrets: Sequence[str],
    *,
    http_request: LoopbackRequestFn = loopback_http_request,
) -> Tuple[bool, Optional[str], Any, Optional[str], Dict[str, Any]]:
    """Run MCP initialize handshake and extract session_id, serverInfo, and protocolVersion."""
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": protocol_version,
            "capabilities": {},
            "clientInfo": {"name": "astrolabe-admin-tester", "version": "1.0.0"},
        },
    }
    ok, _, resp_hdrs, resp_body, record = execute_mcp_step(
        "initialize",
        "POST",
        target_port,
        mcp_path,
        base_headers,
        known_secrets,
        payload_obj=payload,
        http_request=http_request,
    )
    session_id: Optional[str] = None
    for hk, hv in resp_hdrs.items():
        if hk.lower() == "mcp-session-id" and hv.strip():
            session_id = hv.strip()
            break
    server_info: Any = None
    negotiated_protocol: Optional[str] = None
    if isinstance(resp_body, dict) and isinstance(resp_body.get("result"), dict):
        server_info = resp_body["result"].get("serverInfo")
        negotiated_protocol = resp_body["result"].get("protocolVersion")
    return ok, session_id, server_info, negotiated_protocol, record


def step_notifications_initialized(
    target_port: int,
    mcp_path: str,
    base_headers: Mapping[str, str],
    session_id: Optional[str],
    known_secrets: Sequence[str],
    *,
    http_request: LoopbackRequestFn = loopback_http_request,
) -> Tuple[bool, Dict[str, Any]]:
    """Send notifications/initialized for the active MCP session."""
    payload = {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}
    ok, _, _, _, record = execute_mcp_step(
        "notifications/initialized",
        "POST",
        target_port,
        mcp_path,
        base_headers,
        known_secrets,
        payload_obj=payload,
        session_id=session_id,
        http_request=http_request,
    )
    return ok, record


def step_tools_list(
    target_port: int,
    mcp_path: str,
    base_headers: Mapping[str, str],
    session_id: Optional[str],
    known_secrets: Sequence[str],
    *,
    http_request: LoopbackRequestFn = loopback_http_request,
) -> Tuple[bool, List[Dict[str, Any]], Dict[str, Any]]:
    """Run tools/list and return redacted discovered tool definitions."""
    payload = {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}
    ok, _, _, resp_body, record = execute_mcp_step(
        "tools/list",
        "POST",
        target_port,
        mcp_path,
        base_headers,
        known_secrets,
        payload_obj=payload,
        session_id=session_id,
        http_request=http_request,
    )
    discovered_tools: List[Dict[str, Any]] = []
    if ok and isinstance(resp_body, dict):
        res = resp_body.get("result")
        if isinstance(res, dict) and isinstance(res.get("tools"), list):
            discovered_tools = redact_obj(res["tools"], extra_secrets=known_secrets)
    return ok, discovered_tools, record


def step_tools_call(
    target_port: int,
    mcp_path: str,
    base_headers: Mapping[str, str],
    session_id: Optional[str],
    tool_name: str,
    tool_args: Mapping[str, Any],
    known_secrets: Sequence[str],
    *,
    http_request: LoopbackRequestFn = loopback_http_request,
) -> Tuple[bool, Dict[str, Any]]:
    """Run an explicitly confirmed tools/call request."""
    payload = {
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {"name": tool_name, "arguments": dict(tool_args)},
    }
    ok, _, _, _, record = execute_mcp_step(
        f"tools/call ({tool_name})",
        "POST",
        target_port,
        mcp_path,
        base_headers,
        known_secrets,
        payload_obj=payload,
        session_id=session_id,
        http_request=http_request,
    )
    return ok, record


def step_cleanup_delete(
    target_port: int,
    mcp_path: str,
    base_headers: Mapping[str, str],
    session_id: str,
    known_secrets: Sequence[str],
    *,
    http_request: LoopbackRequestFn = loopback_http_request,
) -> Dict[str, Any]:
    """Terminate the MCP session via DELETE."""
    _, _, _, _, record = execute_mcp_step(
        "cleanup (DELETE)",
        "DELETE",
        target_port,
        mcp_path,
        base_headers,
        known_secrets,
        payload_obj=None,
        session_id=session_id,
        http_request=http_request,
    )
    return record


def _run_post_init_steps(
    target_port: int,
    req: Mapping[str, Any],
    base_headers: Mapping[str, str],
    session_id: Optional[str],
    known_secrets: Sequence[str],
    steps: List[Dict[str, Any]],
    *,
    http_request: LoopbackRequestFn = loopback_http_request,
) -> Tuple[bool, List[Dict[str, Any]]]:
    """Run notifications/initialized, tools/list, and optional confirmed tools/call."""
    ok2, rec2 = step_notifications_initialized(
        target_port, req["mcp_path"], base_headers, session_id,
        known_secrets, http_request=http_request,
    )
    steps.append(rec2)
    if not ok2:
        return False, []

    ok3, discovered_tools, rec3 = step_tools_list(
        target_port, req["mcp_path"], base_headers, session_id,
        known_secrets, http_request=http_request,
    )
    steps.append(rec3)
    if not ok3:
        return False, discovered_tools

    if req["tool_name"] and req["confirm_tool_call"]:
        ok4, rec4 = step_tools_call(
            target_port, req["mcp_path"], base_headers, session_id,
            req["tool_name"], req["tool_args"], known_secrets,
            http_request=http_request,
        )
        steps.append(rec4)
        return ok4, discovered_tools
    return True, discovered_tools


def run_mcp_test(
    body: Any,
    *,
    bridge_port: int,
    proxy_port: int,
    bridge_token: str,
    master_bearer: str,
    known_secrets: Sequence[str],
    http_request: LoopbackRequestFn = loopback_http_request,
) -> Tuple[int, Dict[str, Any]]:
    """Execute full MCP lifecycle diagnostic with guaranteed DELETE cleanup."""
    req, req_err = validate_mcp_test_request(body)
    if req_err is not None or req is None:
        return req_err

    target_info, hdr_err = build_target_headers(
        req["target"], req["accept"],
        bridge_port=bridge_port, proxy_port=proxy_port,
        bridge_token=bridge_token, master_bearer=master_bearer,
    )
    if hdr_err is not None or target_info is None:
        return hdr_err
    target_port, base_headers = target_info

    steps: List[Dict[str, Any]] = []
    session_id: Optional[str] = None
    server_info: Any = None
    negotiated_protocol: Optional[str] = None
    discovered_tools: List[Dict[str, Any]] = []
    overall_ok = False

    try:
        ok1, session_id, server_info, negotiated_protocol, rec1 = step_initialize(
            target_port, req["mcp_path"], base_headers, req["protocol_version"],
            known_secrets, http_request=http_request,
        )
        steps.append(rec1)
        if ok1:
            overall_ok, discovered_tools = _run_post_init_steps(
                target_port, req, base_headers, session_id, known_secrets, steps,
                http_request=http_request,
            )
    finally:
        if session_id:
            steps.append(step_cleanup_delete(
                target_port, req["mcp_path"], base_headers, session_id,
                known_secrets, http_request=http_request,
            ))

    return 200, {
        "ok": overall_ok,
        "target": req["target"],
        "endpoint": f"http://127.0.0.1:{target_port}{req['mcp_path']}",
        "server_id": req["server_id"] or "default",
        "protocol_version": negotiated_protocol,
        "server_info": redact_obj(server_info, extra_secrets=known_secrets),
        "tools": discovered_tools,
        "session_cleaned": bool(session_id),
        "steps": steps,
    }
