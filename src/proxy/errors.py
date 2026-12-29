"""Canonical HTTP JSON and JSON-RPC 2.0 error payloads and writers for the proxy.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import http
import json
import threading
from typing import Any, Dict, Mapping, Optional, Tuple

from common.http_server import (
    drain_overload_socket as _common_drain_overload_socket,
    send_overload_503 as _common_send_overload_503,
)
from common.types import ProxyHandlerProtocol

JSONRPC_INVALID_REQUEST: int = -32600
JSONRPC_INTERNAL_ERROR: int = -32603
JSONRPC_UPSTREAM_ERROR: int = -32002
JSONRPC_AUTH_ERROR: int = -32003
JSONRPC_NOT_FOUND: int = -32004

_DEFAULT_HTTP_ERRORS: Dict[int, Tuple[str, str, str, bool]] = {
    400: ("invalid_request", "Request is malformed or missing required parameters.", "Check the HTTP method, headers, query parameters, and request body.", False),
    401: ("unauthorized", "Authentication is required.", "Provide valid credentials and retry the request.", True),
    403: ("forbidden", "Request is not permitted for this host, origin, or scope.", "Verify the Host/Origin headers and granted OAuth scopes.", False),
    404: ("not_found", "The requested endpoint or resource was not found.", "Verify the request path and target server ID.", False),
    405: ("method_not_allowed", "HTTP method is not supported on this endpoint.", "Use a supported HTTP method for this route.", False),
    408: ("request_timeout", "Request body read timed out.", "Send the complete HTTP request body within the configured timeout.", True),
    409: ("invalid_state", "Request conflicts with the current resource state.", "Refresh the current state before retrying.", False),
    413: ("too_large", "Request body exceeds the configured size limit.", "Reduce the request payload size and retry.", False),
    415: ("unsupported_media_type", "Unsupported Content-Type header.", "Send the request with the expected Content-Type header.", False),
    429: ("too_many_requests", "Rate limit exceeded.", "Wait for the Retry-After interval before retrying.", True),
    500: ("server_error", "Internal proxy error.", "Inspect proxy logs and verify store/registry files are readable.", True),
    501: ("method_not_implemented", "HTTP method is not implemented by this server.", "Use a standard supported HTTP method such as GET, POST, HEAD, DELETE, or OPTIONS.", False),
    502: ("upstream_unavailable", "Upstream MCP bridge is unreachable or returned an error.", "Verify the local MCP bridge is running and retry shortly.", True),
    503: ("server_busy", "Proxy connection limit reached.", "Wait for the Retry-After interval and retry the request.", True),
}

_ERROR_CODE_DEFAULTS: Dict[str, Tuple[str, str, Optional[bool]]] = {
    "forbidden_host": (
        "Request Host or forwarded host header is not allowed.",
        "Send requests to the configured MCP_PUBLIC_HOST or an enabled subdomain under MCP_PUBLIC_BASE_DOMAIN.",
        False,
    ),
    "forbidden_origin": (
        "Request Origin header is not allowed for this endpoint.",
        "Send requests from the matching HTTPS origin or omit the browser Origin header.",
        False,
    ),
    "invalid_request": (
        "Request is malformed or missing required parameters.",
        "Verify the request syntax, headers, and required parameters.",
        False,
    ),
    "invalid_client": (
        "Client authentication failed or client is not registered.",
        "Register via /oauth/register and verify client_id, client_secret, and auth method.",
        False,
    ),
    "invalid_client_metadata": (
        "Client registration metadata is invalid.",
        "Use a supported token_endpoint_auth_method (client_secret_post, client_secret_basic, or none).",
        False,
    ),
    "invalid_redirect_uri": (
        "One or more redirect_uris are invalid or unregistered.",
        "Use an exact registered HTTPS or loopback redirect URI.",
        False,
    ),
    "invalid_target": (
        "Target MCP resource indicator is unknown, disabled, or mismatches this origin.",
        "Use the canonical https://<host>/mcp resource URL for an enabled server.",
        False,
    ),
    "invalid_scope": (
        "Requested OAuth scope is invalid or not allowed for this target.",
        "Request scopes listed in /.well-known/oauth-protected-resource.",
        False,
    ),
    "invalid_grant": (
        "Authorization code, PKCE verifier, or refresh token is invalid or expired.",
        "Re-run the OAuth authorization flow to obtain a fresh grant.",
        False,
    ),
    "unsupported_grant_type": (
        "Grant type is not supported.",
        "Use grant_type=authorization_code or grant_type=refresh_token.",
        False,
    ),
    "invalid_csrf": (
        "CSRF token is missing, expired, or bound to a different request.",
        "Reload /oauth/authorize to obtain a fresh consent form and retry.",
        True,
    ),
    "access_denied": (
        "Owner authorization was denied.",
        "Verify the owner_code and retry approval.",
        False,
    ),
    "too_many_requests": (
        "Rate limit exceeded.",
        "Wait for the Retry-After interval before retrying.",
        True,
    ),
    "too_large": ("Request payload exceeds the maximum allowed size.", "Reduce the request body size and retry.", False),
    "request_timeout": ("Request body read timed out.", "Send the complete request body promptly and retry.", True),
    "unsupported_media_type": (
        "Unsupported Content-Type header.",
        "Send Content-Type: application/json for this endpoint.",
        False,
    ),
    "method_not_allowed": (
        "HTTP method is not allowed for this endpoint.",
        "Use a supported HTTP method for this route.",
        False,
    ),
    "not_found": (
        "Requested route or resource was not found.",
        "Verify the URL path and target identifier.",
        False,
    ),
    "unauthorized": (
        "Missing or invalid authentication credentials.",
        "Provide a valid X-Bridge-Token or Bearer token and retry.",
        True,
    ),
    "invalid_state": (
        "Resource is not in a valid state for this operation.",
        "Fetch the latest state before retrying.",
        False,
    ),
    "conf_dir_unset": (
        "Proxy configuration directory is not set.",
        "Start the Auth Proxy with --conf-dir or set MCP_PROXY_CONF before requesting reload.",
        False,
    ),
    "reload_failed": (
        "Proxy failed to reload configuration.",
        "Verify <MCP_PROXY_CONF>/env and proxy configuration values, then retry reload.",
        False,
    ),
    "server_error": (
        "Internal server error.",
        "Check proxy logs and verify local configuration files.",
        True,
    ),
}


def http_error_payload(
    error: str,
    error_description: Optional[str] = None,
    hint: Optional[str] = None,
    *,
    retryable: Optional[bool] = None,
    reason: Optional[str] = None,
) -> Dict[str, Any]:
    """Build a canonical HTTP JSON error payload preserving RFC 6749 keys."""
    default_desc, default_hint, default_retry = _ERROR_CODE_DEFAULTS.get(
        error,
        (error.replace("_", " "), "Check the request parameters and try again.", None),
    )
    payload: Dict[str, Any] = {
        "error": error,
        "error_description": error_description or default_desc,
        "hint": hint or default_hint,
    }
    effective_retryable = default_retry if retryable is None else retryable
    if effective_retryable is not None:
        payload["retryable"] = bool(effective_retryable)
    if reason is not None:
        payload["reason"] = reason
    return payload


def jsonrpc_error_payload(
    code: int,
    message: str,
    *,
    reason: str,
    hint: str,
    retryable: bool,
    req_id: Any = None,
    extra_data: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    """Build a canonical JSON-RPC 2.0 error envelope with structured error.data."""
    data: Dict[str, Any] = {
        "reason": reason,
        "hint": hint,
        "retryable": bool(retryable),
    }
    if extra_data:
        for k, v in extra_data.items():
            if k not in data:
                data[k] = v
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {
            "code": int(code),
            "message": message,
            "data": data,
        },
    }


def enrich_http_error_obj(status: int, obj: Any) -> Any:
    """Ensure error JSON dicts (status >= 400) include error_description, hint, and retryable."""
    if status < 400 or not isinstance(obj, dict):
        return obj
    if "jsonrpc" in obj or "error" not in obj or not isinstance(obj["error"], str):
        return obj
    err_code = obj["error"]
    default_desc, default_hint, default_retry = _ERROR_CODE_DEFAULTS.get(
        err_code,
        (err_code.replace("_", " "), "Check the request and try again.", None),
    )
    if default_retry is None and status in _DEFAULT_HTTP_ERRORS:
        default_retry = _DEFAULT_HTTP_ERRORS[status][3]
    enriched = dict(obj)
    if not enriched.get("error_description"):
        enriched["error_description"] = default_desc
    if not enriched.get("hint"):
        enriched["hint"] = default_hint
    if "retryable" not in enriched and default_retry is not None:
        enriched["retryable"] = bool(default_retry)
    return enriched


def auth_failure_details(reason: str, auth_server_base: str) -> Tuple[str, str]:
    """Return (message, hint) for a proxy HTTP 401 auth failure without leaking secrets."""
    meta = f"{auth_server_base}/.well-known/oauth-authorization-server"
    if reason == "missing_token":
        return (
            f"Missing Bearer token. Use OAuth flow at {meta}",
            f"Obtain a Bearer access token via OAuth discovery at {meta} and send it in the Authorization header.",
        )
    if reason == "token_expired":
        return (
            f"Bearer token has expired. Refresh or re-authorize via {meta}",
            f"Use your refresh_token at {auth_server_base}/oauth/token or re-authorize via {meta}.",
        )
    if reason == "wrong_resource":
        return (
            f"Bearer token is bound to a different MCP resource. Authorize for this resource via {meta}",
            f"Request a new token targeting this endpoint's resource URL via {meta}.",
        )
    return (
        f"Invalid or revoked Bearer token. Use OAuth flow at {meta}",
        f"Re-authenticate via OAuth discovery at {meta} to obtain a valid Bearer token.",
    )


def route_not_found_details(reason: str, path: str) -> Tuple[str, str]:
    """Return (message, hint) for a /mcp/* HTTP 404 route resolution failure."""
    if reason == "disabled_server":
        return (
            "Target MCP server is disabled.",
            "Enable the server in mcp_servers.json or the Admin GUI and retry.",
        )
    if reason == "invalid_server_id":
        return (
            "Invalid MCP server ID in request path.",
            "Use a valid lowercase server ID matching [a-z0-9][a-z0-9_-]{0,63}.",
        )
    if reason == "cross_server_not_allowed":
        return (
            "Cross-server /mcp/<id> paths are not allowed on a subdomain host.",
            "Send MCP requests to /mcp on this subdomain, or use the primary host for /mcp/<id>.",
        )
    return (
        f"Unknown MCP server route: {path}",
        "Verify the server ID against /health or mcp_servers.json.",
    )


def send_handler_send_error_json(
    handler: ProxyHandlerProtocol,
    code: int,
    message: Optional[str] = None,
    explain: Optional[str] = None,
) -> None:
    """JSON replacement for BaseHTTPRequestHandler.send_error (never emits HTML)."""
    try:
        short_msg = message or http.HTTPStatus(code).phrase
    except ValueError:
        short_msg = "Error"
    err_key, default_desc, default_hint, retryable = _DEFAULT_HTTP_ERRORS.get(
        code,
        ("http_error", short_msg, "Check the HTTP request and retry.", code >= 500),
    )
    desc = explain or message or default_desc
    payload = http_error_payload(err_key, desc, default_hint, retryable=retryable)
    body = json.dumps(payload).encode("utf-8")
    handler.close_connection = True
    handler.log_error("code %d, message %s", code, short_msg)
    handler.send_response(code, short_msg)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(body)))
    handler.send_header("Cache-Control", "no-store")
    handler.send_header("X-Content-Type-Options", "nosniff")
    handler.send_header("Connection", "close")
    handler.end_headers()
    if getattr(handler, "command", "") != "HEAD" and code >= 200 and code not in (204, 304):
        handler.wfile.write(body)


def mcp_body_error_payload(err_status: int) -> Dict[str, Any]:
    """Return canonical JSON-RPC 2.0 payload for HTTP 400, 408, or 413 body read errors."""
    if err_status == 413:
        return jsonrpc_error_payload(
            JSONRPC_INVALID_REQUEST, "Request body exceeds maximum allowed size.",
            reason="payload_too_large", hint="Reduce the MCP request payload size and retry.", retryable=False,
        )
    if err_status == 408:
        return jsonrpc_error_payload(
            JSONRPC_INVALID_REQUEST, "Timed out reading HTTP request body.",
            reason="request_timeout", hint="Send the complete MCP request body promptly and retry.", retryable=True,
        )
    return jsonrpc_error_payload(
        JSONRPC_INVALID_REQUEST, "Malformed HTTP request body or framing.",
        reason="invalid_request", hint="Send a valid Content-Length or chunked HTTP request body.", retryable=False,
    )


def mcp_scope_error_payload(missing_scope: str) -> Dict[str, Any]:
    """Return canonical JSON-RPC 2.0 payload for HTTP 403 insufficient_scope."""
    return jsonrpc_error_payload(
        JSONRPC_AUTH_ERROR,
        f"{missing_scope} scope is required for this operation",
        reason="insufficient_scope",
        hint=f"Re-authorize with scope '{missing_scope}' and retry.",
        retryable=False,
        extra_data={"required_scope": missing_scope},
    )


def _drain_overload_socket(
    request: Any,
    drain_timeout: float = 0.2,
    max_drain_bytes: int = 65536,
) -> None:
    """Half-close write side and drain unread peer bytes/EOF to avoid TCP RST."""
    _common_drain_overload_socket(
        request,
        drain_timeout=drain_timeout,
        max_drain_bytes=max_drain_bytes,
    )


def send_overload_503(
    request: Any,
    retry_after: int = 5,
    drain_timeout: float = 0.2,
) -> None:
    """Write a bounded non-blocking HTTP 503 JSON response when _conn_sem is exhausted."""
    payload = http_error_payload(
        "server_busy",
        "Proxy connection limit reached.",
        f"Retry after {retry_after} seconds.",
        retryable=True,
        reason="connection_limit_reached",
    )
    _common_send_overload_503(
        request,
        retry_after=retry_after,
        drain_timeout=drain_timeout,
        write_timeout=0.5,
        payload=payload,
        drain_fn=_drain_overload_socket,
    )


def dispatch_overload_503(
    server: Any,
    request: Any,
    overload_sem: threading.BoundedSemaphore,
) -> None:
    """Send 503 overload response off the accept loop using a bounded daemon worker."""
    if not overload_sem.acquire(blocking=False):
        server.shutdown_request(request)
        return

    def _worker() -> None:
        try:
            send_overload_503(request)
        finally:
            try:
                server.shutdown_request(request)
            finally:
                overload_sem.release()

    try:
        threading.Thread(target=_worker, daemon=True).start()
    except Exception:
        overload_sem.release()
        server.shutdown_request(request)
