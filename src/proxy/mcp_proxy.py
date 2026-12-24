"""Chunked request body reading and streaming HTTP/SSE upstream MCP forwarding.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import http.client
import urllib.parse
from typing import Any, Dict, Optional, Tuple

from . import config, routing, security, store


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
    if not security._valid_host(handler):
        return _send_empty_head(handler, 403)
    try:
        path = urllib.parse.urlparse(handler.path).path
    except ValueError:
        return _send_empty_head(handler, 400)
    if path == "/healthz":
        handler.send_response(200)
        handler.send_header("Content-Type", "text/plain")
        handler.send_header("Content-Length", "2")
        handler.end_headers()
        return
    resolve_route = config.resolve_attr("_resolve_mcp_route", routing._resolve_mcp_route)
    try:
        route = resolve_route(path)
    except routing._RegistryError as e:
        security._log(f"{handler.address_string()} registry error: {e}")
        return _send_empty_head(handler, 500)
    if route is None:
        return _send_empty_head(handler, 404)
    check_auth = config.resolve_attr("_check_mcp_auth", routing._check_mcp_auth)
    try:
        ok, who, scopes = check_auth(
            handler, expected_resource=route.resource, allowed_scopes=route.scopes
        )
    except store.StoreCorruptError as e:
        security._log(f"{handler.address_string()} store error: {e}")
        return _send_empty_head(handler, 500)
    if not ok:
        return _send_empty_head(
            handler,
            401,
            cors=True,
            www_authenticate=f'Bearer resource_metadata="{route.metadata_url}"',
        )
    missing_scope = routing._mcp_scope_error(
        "HEAD", b"", scopes, allowed_scopes=None if who == "master" else route.scopes
    )
    if missing_scope:
        return _send_empty_head(
            handler,
            403,
            cors=True,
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


def _stream_upstream_response(handler: Any, resp: http.client.HTTPResponse) -> None:
    handler.send_response(resp.status)
    sent_headers = set()
    has_te = any(k.lower() == "transfer-encoding" for k, _ in resp.getheaders())
    for k, v in resp.getheaders():
        kl = k.lower()
        if kl in config.RESPONSE_HOP_BY_HOP:
            continue
        if kl == "content-length" and has_te:
            continue
        handler.send_header(k, v)
        sent_headers.add(kl)
    if "access-control-allow-origin" not in sent_headers:
        security._cors(handler)
    handler.send_header("Connection", "close")
    handler.end_headers()
    handler.close_connection = True
    while True:
        try:
            chunk = resp.read1(65536)
        except (TimeoutError, OSError, http.client.HTTPException) as e:
            security._log(f"{handler.address_string()} upstream read interrupted: {e}")
            break
        if not chunk:
            break
        try:
            handler.wfile.write(chunk)
            handler.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, TimeoutError, OSError):
            break


def _send_well_known_oauth(handler: Any) -> None:
    pub = str(config.get_setting("PUBLIC_BASE"))
    security._send_json(handler, 200, {
        "issuer": pub,
        "authorization_endpoint": f"{pub}/oauth/authorize",
        "token_endpoint": f"{pub}/oauth/token",
        "registration_endpoint": f"{pub}/oauth/register",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": [
            "client_secret_basic", "client_secret_post", "none",
        ],
        "scopes_supported": routing._all_supported_scopes(),
    }, {"Access-Control-Allow-Origin": "*"})


def dispatch_route(handler: Any, parsed: urllib.parse.ParseResult) -> None:
    """Dispatch validated HTTP requests to health, metadata, OAuth, internal, or MCP handlers."""
    path = parsed.path
    if path == "/healthz":
        handler.send_response(200)
        handler.send_header("Content-Type", "text/plain")
        handler.send_header("Content-Length", "2")
        handler.end_headers()
        handler.wfile.write(b"ok")
        return
    if path == "/health":
        snap = routing._load_registry_readonly()
        security._send_json(handler, 200, {
            "ok": True, "status": "ok", "default_server": snap.default_server,
            "servers": [spec.id for spec in snap.list_enabled_servers()],
            "synthetic": snap.synthetic,
        })
        return
    if path in ("/.well-known/oauth-authorization-server", "/.well-known/openid-configuration"):
        return _send_well_known_oauth(handler)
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
    if path.startswith("/internal/"):
        return handler._handle_internal(parsed)
    pr_route = routing._resolve_protected_resource_route(path)
    if pr_route is not None:
        return security._send_json(handler, 200, {
            "resource": pr_route.resource,
            "authorization_servers": [str(config.get_setting("PUBLIC_BASE"))],
            "scopes_supported": list(pr_route.scopes),
            "bearer_methods_supported": ["header"],
        }, {"Access-Control-Allow-Origin": "*"})
    mcp_route = config.resolve_attr("_resolve_mcp_route", routing._resolve_mcp_route)(path)
    if mcp_route is not None:
        if handler.command not in ("GET", "POST", "DELETE"):
            return security._send_json(handler, 405, {"error": "method_not_allowed"})
        return handler._proxy_mcp(parsed, mcp_route)
    security._send_json(handler, 404, {"error": "not_found"})


def _authorize_mcp_request(
    handler: Any,
    route: routing._McpRoute,
) -> Optional[bytes]:
    """Check bearer token, read body, and verify scope; return body bytes or None if rejected."""
    check_auth = config.resolve_attr("_check_mcp_auth", routing._check_mcp_auth)
    ok, who, scopes = check_auth(
        handler, expected_resource=route.resource, allowed_scopes=route.scopes
    )
    if not ok:
        public_base = str(config.get_setting("PUBLIC_BASE"))
        security._send_json(handler, 401, {
            "jsonrpc": "2.0",
            "id": None,
            "error": {
                "code": -32001,
                "message": (
                    "missing or invalid Bearer token. Use OAuth flow at "
                    f"{public_base}/.well-known/oauth-authorization-server"
                ),
            },
        }, {
            "WWW-Authenticate": f'Bearer resource_metadata="{route.metadata_url}"',
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Expose-Headers": "WWW-Authenticate, Mcp-Session-Id",
        })
        return None
    body, err = handler._body()
    if body is None:
        security._send_json(
            handler, err, {"error": "too_large" if err == 413 else "invalid_request"}
        )
        return None
    missing_scope = routing._mcp_scope_error(
        handler.command, body, scopes, headers=handler.headers,
        allowed_scopes=None if who == "master" else route.scopes,
    )
    if missing_scope:
        security._send_json(handler, 403, {
            "error": "insufficient_scope",
            "error_description": f"{missing_scope} scope is required for this operation",
        }, {
            "WWW-Authenticate": f'Bearer error="insufficient_scope", scope="{missing_scope}"',
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Expose-Headers": "WWW-Authenticate, Mcp-Session-Id",
        })
        return None
    return body


def proxy_mcp(
    handler: Any,
    parsed: urllib.parse.ParseResult,
    route: routing._McpRoute,
) -> None:
    """Authenticate, enforce scopes, and stream MCP HTTP/SSE requests to upstream bridge."""
    body = _authorize_mcp_request(handler, route)
    if body is None:
        return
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
        security._log(f"{handler.address_string()} upstream error: {e}")
        return security._send_json(handler, 502, {"error": "upstream unavailable"}, {
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Expose-Headers": "WWW-Authenticate, Mcp-Session-Id",
        })
    try:
        _stream_upstream_response(handler, resp)
    finally:
        conn.close()
