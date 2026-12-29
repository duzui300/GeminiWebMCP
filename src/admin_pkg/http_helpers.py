"""HTTP error formatting and request body framing helpers for Astrolabe Admin.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import http
import json
from typing import Any, Dict, Optional, Sequence, Tuple

from common.http_body import validate_body_framing as _common_validate_body_framing
from common.types import AdminHandlerProtocol

from . import auth as admin_auth
from .config import MAX_REQUEST_BODY_BYTES

_SECURITY_HEADERS = admin_auth.SECURITY_HEADERS

_HTTP_ERROR_MAP: Dict[int, Tuple[str, str, str]] = {
    400: ("bad_request", "Malformed HTTP request.", "Check the request syntax and headers, then retry."),
    401: ("unauthorized", "Authentication required.", "Sign in with the owner code and retry."),
    403: ("forbidden", "Request forbidden by Admin security boundary.", "Verify Host, Origin, and CSRF headers."),
    404: ("not_found", "Requested resource was not found.", "Verify the API path and retry."),
    405: ("method_not_allowed", "HTTP method is not allowed for this endpoint.", "Use a supported HTTP method."),
    413: ("payload_too_large", "Request body exceeds maximum allowed size.", "Reduce the request payload size and retry."),
    414: ("uri_too_long", "Request URI exceeds maximum allowed length.", "Shorten the request URL and retry."),
    429: ("too_many_requests", "Too many requests.", "Wait for the Retry-After interval before retrying."),
    431: ("request_header_fields_too_large", "Request headers exceed maximum allowed size.", "Reduce header size and retry."),
    500: ("internal_server_error", "Internal server error.", "Inspect Admin server logs and retry."),
    501: ("not_implemented", "Unsupported HTTP method.", "Use a standard HTTP method (GET, POST, PUT, DELETE)."),
    502: ("bad_gateway", "Upstream service returned an invalid response.", "Check Bridge and Proxy health."),
    503: ("service_unavailable", "Service temporarily unavailable.", "Ensure dependent local services are running."),
}


_ADMIN_ERROR_META: Dict[str, Tuple[str, str, bool]] = {
    "unauthorized": (
        "Authentication required.",
        "Sign in with the owner code and retry.",
        True,
    ),
    "forbidden_origin": (
        "Request Origin header is missing or does not match the Admin origin.",
        "Send a same-origin Origin header matching the loopback Host and retry.",
        False,
    ),
    "forbidden_forwarding_header": (
        "Forwarded proxy headers are rejected by the Local Admin security boundary.",
        "Access the Local Admin directly over loopback without a reverse proxy.",
        False,
    ),
    "invalid_host": (
        "Request Host header is not an allowed loopback address.",
        "Connect directly to the loopback Admin host and port.",
        False,
    ),
    "invalid_csrf_token": (
        "Missing or invalid CSRF token.",
        "Refresh the session via GET /api/auth/session and retry with X-CSRF-Token.",
        True,
    ),
    "invalid_credentials": (
        "Invalid owner code.",
        "Verify the owner code in <conf-dir>/owner_code and retry.",
        False,
    ),
    "owner_code_not_configured": (
        "Owner code is not configured.",
        "Start the Auth Proxy once to generate owner_code or create it in <conf-dir>.",
        True,
    ),
    "too_many_requests": (
        "Too many requests.",
        "Wait for the Retry-After interval before retrying.",
        True,
    ),
    "invalid_json": (
        "Request body is not valid JSON.",
        "Send a valid UTF-8 JSON payload and retry.",
        False,
    ),
    "invalid_query": (
        "Invalid query parameter.",
        "Check the query parameter names and values, then retry.",
        False,
    ),
    "invalid_request": (
        "Invalid request.",
        "Check the request syntax and payload, then retry.",
        False,
    ),
    "invalid_framing": (
        "Conflicting Content-Length and Transfer-Encoding headers.",
        "Send a valid Content-Length header without Transfer-Encoding.",
        False,
    ),
    "unsupported_transfer_encoding": (
        "Transfer-Encoding is not supported on Local Admin.",
        "Send a fixed Content-Length request body instead.",
        False,
    ),
    "invalid_content_length": (
        "Invalid Content-Length header.",
        "Send a single non-negative integer Content-Length header.",
        False,
    ),
    "incomplete_body": (
        "Request body ended before Content-Length bytes were received.",
        "Send the complete request body matching Content-Length.",
        True,
    ),
    "payload_too_large": (
        "Request body exceeds maximum allowed size.",
        "Reduce the request payload size and retry.",
        False,
    ),
    "method_not_allowed": (
        "HTTP method is not allowed for this endpoint.",
        "Use a supported HTTP method for this route.",
        False,
    ),
    "not_found": (
        "Requested resource was not found.",
        "Verify the API path or resource ID and retry.",
        False,
    ),
    "forbidden": (
        "Request forbidden by Admin security boundary.",
        "Verify Host, Origin, and CSRF headers.",
        False,
    ),
    "static_asset_missing": (
        "Static UI asset could not be found.",
        "Verify the Admin installation files under src/admin_static/.",
        False,
    ),
    "validation_error": (
        "Request payload failed validation.",
        "Fix the reported validation errors and retry.",
        False,
    ),
    "already_exists": (
        "Resource already exists.",
        "Choose a different ID or update the existing resource.",
        False,
    ),
    "cannot_delete_last_server": (
        "Cannot delete the last remaining server.",
        "Add another server before deleting this one.",
        False,
    ),
    "confirmation_required": (
        "Explicit confirmation is required for this action.",
        "Confirm the action with the required confirmation flag and retry.",
        False,
    ),
    "invalid_mode": (
        "Invalid mode parameter.",
        "Specify a supported mode value and retry.",
        False,
    ),
    "invalid_server_id": (
        "Invalid server or target ID.",
        "Use a valid registered server or bundle ID.",
        False,
    ),
    "invalid_target": (
        "Invalid test target.",
        "Choose 'bridge' or 'proxy' as the target and retry.",
        False,
    ),
    "invalid_tool_args": (
        "Invalid tool arguments.",
        "Provide tool_args as a JSON object matching the tool schema.",
        False,
    ),
    "missing_master_bearer": (
        "Master bearer token is not configured.",
        "Start the Auth Proxy to generate master_bearer in <conf-dir>.",
        True,
    ),
    "no_enabled_default": (
        "No enabled default server is available.",
        "Enable at least one server in the registry.",
        False,
    ),
    "bridge_unreachable": (
        "Local MCP Bridge is unreachable.",
        "Ensure src/bridge.py is running on the configured bridge port and retry.",
        True,
    ),
    "bridge_auth_error": (
        "Authentication to the local MCP Bridge failed.",
        "Verify MCP_BRIDGE_TOKEN or bridge_token parity between Bridge and Admin (check Readiness & Doctor).",
        False,
    ),
    "bridge_reload_config_error": (
        "Local MCP Bridge rejected the registry configuration during reload.",
        "Validate mcp_servers.json (e.g. python3 src/registry.py validate) and fix configuration errors before retrying.",
        False,
    ),
    "bridge_reload_failed": (
        "Local MCP Bridge failed to reload configuration.",
        "Check Bridge logs in Workers & Wire Log and retry.",
        True,
    ),
    "proxy_auth_error": (
        "Authentication to the local Auth Proxy failed.",
        "Verify bridge_token matches between Admin and Proxy.",
        True,
    ),
    "proxy_unreachable": (
        "Local Auth Proxy is unreachable.",
        "Ensure src/server.py is running on the configured proxy port.",
        True,
    ),
    "upstream_error": (
        "Upstream local service returned an error.",
        "Check Bridge and Proxy health and logs, then retry.",
        True,
    ),
    "registry_error": (
        "Registry file could not be read or saved.",
        "Inspect mcp_servers.json and file permissions, then retry.",
        True,
    ),
    "store_read_error": (
        "OAuth store file could not be read.",
        "Inspect store.json and file permissions, then retry.",
        True,
    ),
    "store_write_error": (
        "OAuth store file could not be saved.",
        "Inspect store.json and file permissions, then retry.",
        True,
    ),
    "config_write_error": (
        "Configuration file could not be written.",
        "Check file permissions and available disk space in <conf-dir>, then retry.",
        True,
    ),
    "detected_host_unavailable": (
        "Public HTTPS hostname could not be auto-detected.",
        "Ensure Tailscale is connected or enter your public HTTPS hostname manually in Advanced settings.",
        False,
    ),
    "invalid_action": (
        "Unsupported repair action.",
        "Specify a supported action such as 'detect_public_host' or 'reload_stack'.",
        False,
    ),
    "invalid_command": (
        "Command string is invalid or contains unsupported shell syntax.",
        "Paste a single command and its arguments without shell metacharacters, or paste valid MCP JSON.",
        False,
    ),
    "not_implemented": (
        "Unsupported HTTP method.",
        "Use a standard HTTP method (GET, POST, PUT, DELETE).",
        False,
    ),
    "internal_server_error": (
        "Internal server error.",
        "Inspect Admin server logs and retry.",
        True,
    ),
}


def _enrich_admin_error(status: int, payload: Any) -> Any:
    """Attach default detail, hint, and retryable fields to HTTP >= 400 Admin error dicts."""
    if status < 400 or not isinstance(payload, dict):
        return payload
    err_code = payload.get("error")
    if not isinstance(err_code, str) or not err_code:
        return payload
    meta = _ADMIN_ERROR_META.get(err_code)
    if meta is not None:
        default_detail, default_hint, default_retryable = meta
    elif status in _HTTP_ERROR_MAP:
        _, default_detail, default_hint = _HTTP_ERROR_MAP[status]
        default_retryable = status >= 500 or status == 429
    else:
        default_detail = err_code.replace("_", " ")
        default_hint = "Check the request parameters and Admin server logs."
        default_retryable = status >= 500 or status == 429
    out = dict(payload)
    if not isinstance(out.get("detail"), str) or not out["detail"].strip():
        err_desc = out.get("error_description")
        if isinstance(err_desc, str) and err_desc.strip():
            out["detail"] = err_desc.strip()
        else:
            out["detail"] = default_detail
    if not isinstance(out.get("hint"), str) or not out["hint"].strip():
        out["hint"] = default_hint
    if "retryable" not in out or out["retryable"] is None:
        out["retryable"] = default_retryable
    return out


def send_json_error(
    handler: AdminHandlerProtocol,
    code: int,
    message: Optional[str] = None,
    explain: Optional[str] = None,
) -> None:
    """Emit structured JSON error responses with Admin security headers (never HTML)."""
    try:
        short_msg = message or http.HTTPStatus(code).phrase
    except ValueError:
        short_msg = "Error"
    err_key, default_detail, default_hint = _HTTP_ERROR_MAP.get(
        code,
        ("http_error", short_msg, "Check the HTTP request and retry."),
    )
    detail = explain or message or default_detail
    payload = _enrich_admin_error(
        code,
        {
            "error": err_key,
            "detail": detail,
            "hint": default_hint,
        },
    )
    body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    handler.close_connection = True
    handler._response_sent = True
    if getattr(handler, "request_version", "HTTP/0.9") == "HTTP/0.9":
        handler.request_version = "HTTP/1.1"
    handler.send_response(code, short_msg)
    for k, v in _SECURITY_HEADERS:
        handler.send_header(k, v)
    handler.send_header("Content-Type", "application/json; charset=utf-8")
    handler.send_header("Content-Length", str(len(body)))
    handler.send_header("Connection", "close")
    handler.end_headers()
    if getattr(handler, "command", "") != "HEAD" and code >= 200 and code not in (204, 304):
        handler.wfile.write(body)


def validate_body_framing(
    headers: Any,
    *,
    max_body_bytes: int = MAX_REQUEST_BODY_BYTES,
) -> Tuple[Optional[int], Optional[Tuple[int, str]]]:
    """Validate HTTP/1.1 Transfer-Encoding and Content-Length headers strictly."""
    length, _, err = _common_validate_body_framing(
        headers,
        max_body_bytes,
        allow_chunked=False,
    )
    return length, err


def prepare_connection_for_response(handler: AdminHandlerProtocol, status: int) -> None:
    """Prevent HTTP/1.1 keep-alive desync when a request body has not been consumed."""
    if getattr(handler, "_body_consumed", False):
        return
    length, err = handler._validate_body_framing()
    if err is not None:
        handler.close_connection = True
        return
    if length is not None and length > 0:
        if status >= 400:
            handler.close_connection = True
            return
        try:
            drained = handler.rfile.read(length)
            if len(drained) != length:
                handler.close_connection = True
            else:
                handler._body_consumed = True
        except OSError:
            handler.close_connection = True


def read_json_body(handler: AdminHandlerProtocol) -> Tuple[Optional[Any], Optional[Tuple[int, str]]]:
    """Read and parse a strictly framed JSON request body from an AdminRequestHandler."""
    length, framing_err = handler._validate_body_framing()
    if framing_err is not None or length is None:
        handler.close_connection = True
        return None, framing_err or (400, "invalid_content_length")
    if length == 0:
        handler._body_consumed = True
        return {}, None
    raw = handler.rfile.read(length)
    if len(raw) != length:
        handler.close_connection = True
        return None, (400, "incomplete_body")
    handler._body_consumed = True
    try:
        return json.loads(raw.decode("utf-8")), None
    except (ValueError, UnicodeDecodeError):
        return None, (400, "invalid_json")


def send_bytes_response(
    handler: AdminHandlerProtocol,
    status: int,
    body: bytes,
    content_type: str,
    extra_headers: Optional[Sequence[Tuple[str, str]]] = None,
) -> None:
    """Write a complete HTTP response with Admin security headers."""
    handler._prepare_connection_for_response(status)
    handler._response_sent = True
    handler.send_response(status)
    for k, v in _SECURITY_HEADERS:
        handler.send_header(k, v)
    handler.send_header("Content-Type", content_type)
    handler.send_header("Content-Length", str(len(body)))
    has_conn_hdr = False
    if extra_headers:
        for k, v in extra_headers:
            if k.lower() == "connection":
                has_conn_hdr = True
            handler.send_header(k, v)
    if handler.close_connection and not has_conn_hdr:
        handler.send_header("Connection", "close")
    handler.end_headers()
    if handler.command != "HEAD":
        handler.wfile.write(body)


__all__ = [
    "_ADMIN_ERROR_META",
    "_HTTP_ERROR_MAP",
    "_enrich_admin_error",
    "prepare_connection_for_response",
    "read_json_body",
    "send_bytes_response",
    "send_json_error",
    "validate_body_framing",
]
