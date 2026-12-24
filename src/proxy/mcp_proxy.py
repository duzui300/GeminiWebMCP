"""Chunked request body reading and streaming HTTP/SSE upstream MCP forwarding.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import http.client
import time
import urllib.parse
from typing import Any, Dict, Optional, Set, Tuple

from . import config, errors, log_summary, origin as origin_mod, routing, security, store

_MCP_CORS_HEADERS: Dict[str, str] = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Expose-Headers": "WWW-Authenticate, Mcp-Session-Id",
}


def _unpack_auth_result(res: Tuple[Any, ...]) -> Tuple[bool, Optional[str], Set[str], Optional[str]]:
    if len(res) == 4:
        return bool(res[0]), res[1], res[2], res[3]
    ok, who, scopes = res[0], res[1], res[2]
    return bool(ok), who, scopes, (None if ok else "invalid_token")


def read_request_body(
    handler: Any,
    max_bytes: Optional[int] = None,
) -> Tuple[Optional[bytes], int]:
    """Read Content-Length or chunked Transfer-Encoding request body with strict limits."""
    limit = int(config.get_setting("MAX_BODY_BYTES")) if max_bytes is None else max_bytes
    te_vals = handler.headers.get_all("Transfer-Encoding") or []
    cl_vals = handler.headers.get_all("Content-Length") or []
    if te_vals and cl_vals:
        handler.close_connection = True
        return None, 400
    if te_vals:
        tokens = [t.strip().lower() for v in te_vals for t in v.split(",") if t.strip()]
        if tokens != ["chunked"]:
            handler.close_connection = True
            return None, 400
        res, err = handler._read_chunked(limit)
        if res is None:
            handler.close_connection = True
            return None, err
        return res, 0
    if len(cl_vals) > 1:
        handler.close_connection = True
        return None, 400
    if cl_vals:
        raw_cl = cl_vals[0].strip()
        if not (raw_cl.isascii() and raw_cl.isdigit()) or len(raw_cl) > 16:
            handler.close_connection = True
            return None, 400
        length = int(raw_cl)
        if length > limit:
            handler.close_connection = True
            return None, 413
        if length == 0:
            return b"", 0
        data = handler.rfile.read(length)
        if len(data) != length:
            handler.close_connection = True
            return None, 400
        return data, 0
    return b"", 0


def read_chunked_body(
    handler: Any,
    max_bytes: Optional[int] = None,
) -> Tuple[Optional[bytes], int]:
    """Decode HTTP/1.1 chunked Transfer-Encoding body with strict framing checks."""
    limit = int(config.get_setting("MAX_BODY_BYTES")) if max_bytes is None else max_bytes
    out = bytearray()
    chunks = 0
    while True:
        chunks += 1
        if chunks > 4096:
            return None, 400
        line = handler.rfile.readline(4096)
        if not line or not line.endswith(b"\r\n"):
            return None, 400
        size_tok = line[:-2].split(b";", 1)[0].strip()
        if not config._HEX_CHUNK_RE.match(size_tok):
            return None, 400
        size = int(size_tok, 16)
        if size == 0:
            for _ in range(64):
                trailer = handler.rfile.readline(4096)
                if trailer == b"\r\n":
                    return bytes(out), 0
                if not trailer or not trailer.endswith(b"\r\n"):
                    return None, 400
            return None, 400
        if len(out) + size > limit:
            return None, 413
        chunk = handler.rfile.read(size)
        if len(chunk) != size:
            return None, 400
        out += chunk
        if handler.rfile.read(2) != b"\r\n":
            return None, 400


def _send_empty_head(
    handler: Any,
    status: int,
    *,
    close: bool = True,
    cors: bool = False,
    www_authenticate: Optional[str] = None,
) -> None:
    if close:
        handler.close_connection = True
    handler.send_response(status)
    if www_authenticate:
        handler.send_header("WWW-Authenticate", www_authenticate)
    if cors:
        security._cors(handler)
    handler.send_header("Content-Length", "0")
    handler.end_headers()


def handle_head(handler: Any) -> None:
    """Handle HEAD requests for /healthz and /mcp[/<id>]."""
    try:
        path = urllib.parse.urlparse(handler.path).path
    except ValueError:
        return _send_empty_head(handler, 400)
    if path.startswith("/internal/"):
        rejected = security._check_internal_admin_request(handler)
        return _send_empty_head(handler, rejected[0] if rejected is not None else 405)
    try:
        req_origin = origin_mod._resolve_request_context(handler)
    except routing._RegistryError as e:
        security._log(f"{security._client_ip(handler)} registry error: {e}")
        return _send_empty_head(handler, 500)
    if req_origin is None:
        return _send_empty_head(handler, 403)
    if path == "/healthz":
        handler.send_response(200)
        handler.send_header("Content-Type", "text/plain")
        handler.send_header("Content-Length", "2")
        handler.end_headers()
        return
    try:
        route = routing._call_route_resolver(path, origin=req_origin)
    except routing._RegistryError as e:
        security._log(f"{security._client_ip(handler)} registry error: {e}")
        return _send_empty_head(handler, 500)
    if route is None:
        return _send_empty_head(handler, 404)
    check_auth = config.resolve_attr("_check_mcp_auth", routing._check_mcp_auth)
    try:
        ok, who, scopes, _ = _unpack_auth_result(
            check_auth(handler, expected_resource=route.resource, allowed_scopes=route.scopes)
        )
    except store.StoreCorruptError as e:
        security._log(f"{security._client_ip(handler)} store error: {e}")
        return _send_empty_head(handler, 500)
    if not ok:
        return _send_empty_head(
            handler, 401, cors=True,
            www_authenticate=f'Bearer resource_metadata="{route.metadata_url}"',
        )
    missing_scope = routing._mcp_scope_error(
        "HEAD", b"", scopes, allowed_scopes=None if who == "master" else route.scopes
    )
    if missing_scope:
        return _send_empty_head(
            handler, 403, cors=True,
            www_authenticate=f'Bearer error="insufficient_scope", scope="{missing_scope}"',
        )
    return _send_empty_head(handler, 200, close=False, cors=True)


def _build_upstream_headers(handler: Any) -> Dict[str, str]:
    fwd: Dict[str, str] = {
        k: v for k, v in handler.headers.items()
        if k.lower() not in config.HOP_BY_HOP
        and k.lower() not in ("cookie", "authorization", "origin", "x-bridge-token")
    }
    bridge_tok = security._get_bridge_token()
    if bridge_tok:
        fwd["X-Bridge-Token"] = bridge_tok
    fwd["Connection"] = "close"
    return fwd


def _stream_upstream_response(
    handler: Any,
    resp: http.client.HTTPResponse,
) -> Tuple[int, Optional[int]]:
    handler.send_response(resp.status)
    sent_headers = set()
    has_te = any(k.lower() == "transfer-encoding" for k, _ in resp.getheaders())
    ctype = ""
    for k, v in resp.getheaders():
        kl = k.lower()
        if kl in config.RESPONSE_HOP_BY_HOP:
            continue
        if kl == "content-length" and has_te:
            continue
        if kl == "content-type":
            ctype = v.split(";")[0].strip().lower()
        handler.send_header(k, v)
        sent_headers.add(kl)
    if "access-control-allow-origin" not in sent_headers:
        security._cors(handler)
    handler.send_header("Connection", "close")
    handler.end_headers()
    handler.close_connection = True
    first_chunk: bytes = b""
    while True:
        try:
            chunk = resp.read1(65536)
        except (TimeoutError, OSError, http.client.HTTPException) as e:
            security._log(f"{security._client_ip(handler)} upstream read interrupted: {e}")
            break
        if not chunk:
            break
        if not first_chunk and ctype == "application/json":
            first_chunk = chunk
        try:
            handler.wfile.write(chunk)
            handler.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, TimeoutError, OSError):
            break
    rpc_err = log_summary.extract_rpc_error_code(first_chunk) if first_chunk else None
    return resp.status, rpc_err


def _send_well_known_oauth(
    handler: Any,
    req_origin: Optional[origin_mod._RequestOrigin],
) -> None:
    base = req_origin.base_url if req_origin is not None else str(config.get_setting("PUBLIC_BASE"))
    scopes = (
        list(req_origin.scopes)
        if (req_origin is not None and req_origin.is_subdomain and req_origin.scopes)
        else routing._all_supported_scopes()
    )
    security._send_json(handler, 200, {
        "issuer": base,
        "authorization_endpoint": f"{base}/oauth/authorize",
        "token_endpoint": f"{base}/oauth/token",
        "registration_endpoint": f"{base}/oauth/register",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": [
            "client_secret_basic", "client_secret_post", "none",
        ],
        "scopes_supported": scopes,
    }, {"Access-Control-Allow-Origin": "*"})


def _resolve_dispatch_mcp_route(
    path: str,
    req_origin: Optional[origin_mod._RequestOrigin],
) -> Tuple[Optional[routing._McpRoute], Optional[str]]:
    custom = config.resolve_attr("_resolve_mcp_route", routing._resolve_mcp_route)
    if custom is not routing._resolve_mcp_route:
        route = routing._call_route_resolver(path, origin=req_origin)
        return route, (None if route is not None else "unknown_server")
    return routing._resolve_mcp_route_with_reason(path, origin=req_origin)


def dispatch_route(
    handler: Any,
    parsed: urllib.parse.ParseResult,
    req_origin: Optional[origin_mod._RequestOrigin] = None,
) -> None:
    """Dispatch validated HTTP requests to health, metadata, OAuth, internal, or MCP handlers."""
    path = parsed.path
    if path.startswith("/internal/"):
        return handler._handle_internal(parsed)
    resolved = req_origin if req_origin is not None else origin_mod._resolve_request_context(handler)
    if resolved is None:
        return security._send_json(handler, 403, {"error": "forbidden_host"})
    if path == "/healthz":
        handler.send_response(200)
        handler.send_header("Content-Type", "text/plain")
        handler.send_header("Content-Length", "2")
        handler.end_headers()
        handler.wfile.write(b"ok")
        return
    if path == "/health":
        snap = routing._load_registry_readonly()
        return security._send_json(handler, 200, {
            "ok": True, "status": "ok", "default_server": snap.default_server,
            "servers": [spec.id for spec in snap.list_enabled_servers()],
            "synthetic": snap.synthetic,
        })
    if path in ("/.well-known/oauth-authorization-server", "/.well-known/openid-configuration"):
        return _send_well_known_oauth(handler, resolved)
    if path == "/oauth/register":
        return handler._dcr() if handler.command == "POST" else security._send_json(handler, 405, {"error": "method_not_allowed"})
    if path == "/oauth/authorize":
        if handler.command == "GET":
            return handler._authorize_form(parsed)
        if handler.command == "POST":
            return handler._authorize_submit()
        return security._send_json(handler, 405, {"error": "method_not_allowed"})
    if path == "/oauth/authorize/status":
        return handler._authorize_status(parsed) if handler.command == "GET" else security._send_json(handler, 405, {"error": "method_not_allowed"})
    if path == "/oauth/token":
        return handler._token() if handler.command == "POST" else security._send_json(handler, 405, {"error": "method_not_allowed"})
    pr_route = routing._resolve_protected_resource_route(path, origin=resolved)
    if pr_route is not None:
        return security._send_json(handler, 200, {
            "resource": pr_route.resource,
            "authorization_servers": [resolved.base_url],
            "scopes_supported": list(pr_route.scopes),
            "bearer_methods_supported": ["header"],
        }, {"Access-Control-Allow-Origin": "*"})
    if path == "/mcp" or path.startswith("/mcp/"):
        return _dispatch_mcp_path(handler, parsed, resolved)
    security._send_json(handler, 404, {"error": "not_found"})


def _dispatch_mcp_path(
    handler: Any,
    parsed: urllib.parse.ParseResult,
    req_origin: origin_mod._RequestOrigin,
) -> None:
    mcp_route, reason = _resolve_dispatch_mcp_route(parsed.path, req_origin)
    if mcp_route is None:
        eff_reason = reason or "unknown_server"
        msg, hint = errors.route_not_found_details(eff_reason, parsed.path)
        payload = errors.jsonrpc_error_payload(
            errors.JSONRPC_NOT_FOUND, msg, reason=eff_reason, hint=hint, retryable=False,
        )
        return security._send_json(handler, 404, payload, _MCP_CORS_HEADERS)
    if handler.command not in ("GET", "POST", "DELETE"):
        payload = errors.jsonrpc_error_payload(
            errors.JSONRPC_INVALID_REQUEST,
            f"HTTP method {handler.command} is not allowed on MCP endpoints.",
            reason="method_not_allowed",
            hint="Use GET, POST, or DELETE for MCP requests.",
            retryable=False,
        )
        return security._send_json(handler, 405, payload, _MCP_CORS_HEADERS)
    return handler._proxy_mcp(parsed, mcp_route)


def _authorize_mcp_request(
    handler: Any,
    route: routing._McpRoute,
    req_origin: Optional[origin_mod._RequestOrigin],
) -> Tuple[Optional[bytes], str, int, Optional[int]]:
    """Check bearer token, read body, and verify scope; return (body, who, err_status, rpc_err)."""
    check_auth = config.resolve_attr("_check_mcp_auth", routing._check_mcp_auth)
    ok, who, scopes, reason = _unpack_auth_result(
        check_auth(handler, expected_resource=route.resource, allowed_scopes=route.scopes)
    )
    if not ok:
        auth_reason = reason or "invalid_token"
        base = req_origin.base_url if req_origin is not None else str(config.get_setting("PUBLIC_BASE"))
        msg, hint = errors.auth_failure_details(auth_reason, base)
        payload = errors.jsonrpc_error_payload(
            errors.JSONRPC_AUTH_ERROR, msg, reason=auth_reason, hint=hint, retryable=True,
        )
        security._send_json(handler, 401, payload, {
            "WWW-Authenticate": f'Bearer resource_metadata="{route.metadata_url}"',
            **_MCP_CORS_HEADERS,
        })
        return None, "anonymous", 401, errors.JSONRPC_AUTH_ERROR
    body, err = handler._body()
    if body is None:
        security._send_json(handler, err, errors.mcp_body_error_payload(err), _MCP_CORS_HEADERS)
        return None, who or "?", err, errors.JSONRPC_INVALID_REQUEST
    missing_scope = routing._mcp_scope_error(
        handler.command, body, scopes, headers=handler.headers,
        allowed_scopes=None if who == "master" else route.scopes,
    )
    if missing_scope:
        security._send_json(handler, 403, errors.mcp_scope_error_payload(missing_scope), {
            "WWW-Authenticate": f'Bearer error="insufficient_scope", scope="{missing_scope}"',
            **_MCP_CORS_HEADERS,
        })
        return None, who or "?", 403, errors.JSONRPC_AUTH_ERROR
    return body, who or "?", 0, None


def proxy_mcp(
    handler: Any,
    parsed: urllib.parse.ParseResult,
    route: routing._McpRoute,
) -> None:
    """Authenticate, enforce scopes, stream MCP HTTP/SSE requests, and log redacted summary."""
    t0 = time.monotonic()
    sid_hash = log_summary.hash_session_id(handler.headers.get("Mcp-Session-Id"))
    req_origin = origin_mod._resolve_request_context(handler)
    body, who, err_status, err_rpc = _authorize_mcp_request(handler, route, req_origin)
    if body is None:
        security._log(log_summary.format_mcp_summary(
            server_id=route.server_id, client_id=who, sid_hash=sid_hash,
            method=handler.command.lower(), status=err_status, rpc_err=err_rpc,
            duration_ms=int((time.monotonic() - t0) * 1000),
        ))
        return
    summary = log_summary.summarize_jsonrpc_body(body, handler.headers, http_method=handler.command)
    fwd = _build_upstream_headers(handler)
    upstream_path = route.upstream_path + (f"?{parsed.query}" if parsed.query else "")
    upstream_timeout = (
        float(config.get_setting("UPSTREAM_SSE_TIMEOUT"))
        if handler.command == "GET"
        else float(config.get_setting("UPSTREAM_TIMEOUT"))
    )
    conn = http.client.HTTPConnection(
        str(config.get_setting("UPSTREAM_HOST")),
        int(config.get_setting("UPSTREAM_PORT")),
        timeout=upstream_timeout,
    )
    try:
        conn.request(handler.command, upstream_path, body=body if body else None, headers=fwd)
        resp = conn.getresponse()
    except (OSError, http.client.HTTPException) as e:
        conn.close()
        security._log(f"{security._client_ip(handler)} upstream error: {e}")
        payload = errors.jsonrpc_error_payload(
            errors.JSONRPC_UPSTREAM_ERROR,
            "Upstream MCP bridge is unavailable.",
            reason="upstream_unavailable",
            hint="Verify the local MCP bridge is running and retry shortly.",
            retryable=True,
        )
        security._send_json(handler, 502, payload, _MCP_CORS_HEADERS)
        security._log(log_summary.format_mcp_summary(
            server_id=route.server_id, client_id=who, sid_hash=sid_hash,
            method=summary["method"], tool=summary["tool"], batch=summary["batch"],
            status=502, rpc_err=errors.JSONRPC_UPSTREAM_ERROR,
            duration_ms=int((time.monotonic() - t0) * 1000),
        ))
        return
    try:
        status, rpc_err = _stream_upstream_response(handler, resp)
    finally:
        conn.close()
    security._log(log_summary.format_mcp_summary(
        server_id=route.server_id, client_id=who, sid_hash=sid_hash,
        method=summary["method"], tool=summary["tool"], batch=summary["batch"],
        status=status, rpc_err=rpc_err, duration_ms=int((time.monotonic() - t0) * 1000),
    ))
