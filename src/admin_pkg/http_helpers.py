"""HTTP error formatting and request body framing helpers for Astrolabe Admin.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import http
import json
from typing import Any, Dict, Optional, Sequence, Tuple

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


def send_json_error(
    handler: Any,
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
    payload = {
        "error": err_key,
        "detail": detail,
        "hint": default_hint,
    }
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
    if headers is None:
        return 0, None
    te_vals = headers.get_all("Transfer-Encoding") or []
    cl_vals = headers.get_all("Content-Length") or []
    if te_vals:
        if cl_vals:
            return None, (400, "invalid_framing")
        return None, (400, "unsupported_transfer_encoding")
    if len(cl_vals) > 1:
        return None, (400, "invalid_content_length")
    if len(cl_vals) == 1:
        raw_cl = (cl_vals[0] or "").strip()
        if not (raw_cl.isascii() and raw_cl.isdigit()) or len(raw_cl) > 16:
            return None, (400, "invalid_content_length")
        length = int(raw_cl)
        if length > max_body_bytes:
            return None, (413, "payload_too_large")
        return length, None
    return 0, None


def prepare_connection_for_response(handler: Any, status: int) -> None:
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


def read_json_body(handler: Any) -> Tuple[Optional[Any], Optional[Tuple[int, str]]]:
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
    handler: Any,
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
    "_HTTP_ERROR_MAP",
    "prepare_connection_for_response",
    "read_json_body",
    "send_bytes_response",
    "send_json_error",
    "validate_body_framing",
]
