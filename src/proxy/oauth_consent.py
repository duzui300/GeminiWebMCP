"""OAuth2 consent page rendering, status polling, and owner approval submission.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import html as _htmlmod
import time
import urllib.parse
from typing import Any, Callable, Dict, List, Optional, Tuple

from common.net import ct_eq as _ct_eq

from . import config, consent_guard, origin as origin_mod, routing, security, store, target_binding


def _esc(val: Optional[str]) -> str:
    return _htmlmod.escape(val or "", quote=True)


def _lookup_client_for_authorize(
    client_id: str,
) -> Tuple[Optional[List[str]], str, str]:
    with store._lock:
        data = store._load_store_readonly()
        cli = data["clients"].get(client_id)
        if cli is None:
            return None, "", ""
        return (
            list(cli.get("redirect_uris", [])),
            (cli.get("secret") or "").strip(),
            (cli.get("name") or "").strip(),
        )


def _create_pending_request(
    *,
    client_id: str,
    cli_name: str,
    redirect_uri: str,
    trusted: bool,
    norm_scope: str,
    route: routing._McpRoute,
    challenge: str,
    method: str,
    state: str,
    csrf_hash: str = "",
    origin_host: str = "",
) -> str:
    new_id = config.resolve_attr("_new_id", store._new_id)
    request_id = new_id("mcp_req", 18)
    now = time.time()
    max_pending = int(config.get_setting("MAX_PENDING_REQUESTS"))
    with store._lock, store.store_file_lock():
        data = store._load_store()
        store._purge_expired(data)
        pending_map = data.setdefault("pending", {})
        if len(pending_map) >= max_pending:
            evictable = sorted(
                (v.get("created_at", 0), idx, k)
                for idx, (k, v) in enumerate(pending_map.items())
            )
            while len(pending_map) >= max_pending and evictable:
                _, _, old_req_id = evictable.pop(0)
                pending_map.pop(old_req_id, None)
        resolved_host = (origin_host or "").strip().lower().rstrip(".")
        if not resolved_host:
            resolved_host = (urllib.parse.urlsplit(route.resource).hostname or "").lower().rstrip(".")
        pend_rec: Dict[str, Any] = {
            "request_id": request_id,
            "client_id": client_id,
            "client_name": cli_name,
            "redirect_uri": redirect_uri,
            "redirect_host_trusted": trusted,
            "scope": norm_scope,
            "resource": route.resource,
            "origin_host": resolved_host,
            "code_challenge": challenge or None,
            "code_challenge_method": method,
            "state": state,
            "csrf_hash": csrf_hash,
            "created_at": now,
            "expires_at": now + config.PENDING_TTL,
            "status": "pending",
            "redirect_url": None,
        }
        target_binding.apply_target_binding(pend_rec, target_binding.target_binding_from_route(route))
        pending_map[request_id] = pend_rec
        store._save_store(data)
    return request_id


_CONSENT_HTML_TEMPLATE: str = (
    '<!doctype html><html lang="en"><head><meta charset="utf-8">\n'
    '<title>Approve MCP Access</title></head>'
    '<body style="font-family:sans-serif;max-width:560px;margin:40px auto">\n'
    "<h2>Approve MCP Access</h2>\n"
    "<p>Client {who} (self-declared name) is requesting access to MCP server "
    "<b>{server_id}</b> (<code>{target_path}</code>).</p>\n"
    '<p style="word-break:break-all">Target resource: <code>{resource}</code></p>\n'
    "<p>Requested scopes: <code>{norm_scope}</code></p>\n"
    '<p style="word-break:break-all">Redirect host: <b>{rhost}</b><br>'
    '<span style="font-size:0.85em;color:#555"><code>{redirect_uri}</code></span></p>\n'
    "{warn}\n"
    '<form method="post" action="/oauth/authorize">\n'
    "{auth_block}\n"
    '<input type="hidden" name="request_id" value="{request_id}">\n'
    '<input type="hidden" name="csrf_token" value="{csrf}">\n'
    '<input type="hidden" name="client_id" value="{client_id}">\n'
    '<input type="hidden" name="redirect_uri" value="{redirect_uri}">\n'
    '<input type="hidden" name="state" value="{state}">\n'
    '<input type="hidden" name="scope" value="{norm_scope}">\n'
    '<input type="hidden" name="code_challenge" value="{challenge}">\n'
    '<input type="hidden" name="code_challenge_method" value="{method}">\n'
    '<input type="hidden" name="resource" value="{resource}">\n'
    '<p><button type="submit" style="padding:8px 24px">Approve</button></p>\n'
    "</form></body></html>"
)


def _render_consent_page(
    *,
    cli_name: str,
    client_id: str,
    redirect_uri: str,
    state: str,
    norm_scope: str,
    challenge: str,
    method: str,
    route: routing._McpRoute,
    request_id: str,
    csrf: str,
    cookie_val: Optional[str],
    trusted: bool,
) -> bytes:
    who = (
        f"{_esc(cli_name)} (<code>{_esc(client_id)}</code>)"
        if cli_name
        else f"<code>{_esc(client_id)}</code>"
    )
    rhost = routing._redirect_host(redirect_uri)
    auth_block = (
        "<p>You are already signed in on this browser. Click below to approve.</p>"
        if cookie_val and trusted
        else (
            "<p>Enter this host's <code>owner_code</code> to approve access.</p>\n"
            '<p><input type="password" name="owner_code" placeholder="owner code" '
            'style="width:100%;padding:8px"></p>'
        )
    )
    warn = (
        ""
        if trusted
        else (
            '<p style="border:2px solid #c00;padding:8px;color:#900">'
            f"Warning: redirect host <b>{_esc(rhost)}</b> is not in "
            "<code>MCP_TRUSTED_REDIRECT_HOSTS</code>. "
            "Do not approve unless you expect this site to control your machine.</p>"
        )
    )
    target_path = "/mcp" if route.is_default else f"/mcp/{route.server_id}"
    return _CONSENT_HTML_TEMPLATE.format(
        who=who, server_id=_esc(route.server_id), target_path=_esc(target_path),
        resource=_esc(route.resource), norm_scope=_esc(norm_scope), rhost=_esc(rhost),
        redirect_uri=_esc(redirect_uri), warn=warn, auth_block=auth_block,
        request_id=_esc(request_id), csrf=_esc(csrf), client_id=_esc(client_id),
        state=_esc(state), challenge=_esc(challenge), method=_esc(method),
    ).encode("utf-8")


def _send_consent_html(handler: Any, page: bytes, redirect_uri: str) -> None:
    ru_parts = urllib.parse.urlsplit(redirect_uri)
    form_action = (
        f"'self' {ru_parts.scheme}://{ru_parts.netloc}"
        if ru_parts.scheme and ru_parts.netloc
        else "'self'"
    )
    handler.send_response(200)
    handler.send_header("Content-Type", "text/html; charset=utf-8")
    handler.send_header("Content-Length", str(len(page)))
    handler.send_header("Cache-Control", "no-store")
    handler.send_header(
        "Content-Security-Policy",
        f"default-src 'none'; style-src 'unsafe-inline'; form-action {form_action}; "
        "base-uri 'none'; frame-ancestors 'none'",
    )
    handler.send_header("X-Frame-Options", "DENY")
    handler.send_header("X-Content-Type-Options", "nosniff")
    handler.send_header("Referrer-Policy", "no-referrer")
    handler.end_headers()
    handler.wfile.write(page)


def handle_authorize_form(
    handler: Any,
    parsed: urllib.parse.ParseResult,
    req_origin: Optional[origin_mod._RequestOrigin] = None,
) -> None:
    """Validate GET /oauth/authorize parameters, create pending request, and render consent HTML."""
    resolved = req_origin if req_origin is not None else origin_mod._resolve_request_context(handler)
    if not security._valid_authorize_origin(handler, req_origin=resolved):
        return security._send_json(handler, 403, {"error": "forbidden_origin"})
    q = urllib.parse.parse_qs(parsed.query)
    client_id, redirect_uri = (q.get("client_id") or [""])[0], (q.get("redirect_uri") or [""])[0]
    state, raw_scope = (q.get("state") or [""])[0], (q.get("scope") or [""])[0]
    challenge, method = (q.get("code_challenge") or [""])[0], (q.get("code_challenge_method") or ["S256"])[0]
    rtype, resource = (q.get("response_type") or [""])[0], (q.get("resource") or [""])[0]
    if not consent_guard.validate_authorize_query_lengths(
        parsed.query, client_id=client_id, redirect_uri=redirect_uri, state=state,
        raw_scope=raw_scope, challenge=challenge, method=method, rtype=rtype, resource=resource,
    ):
        return security._send_json(handler, 400, {"error": "invalid_request"})
    if rtype != "code" or not client_id or not redirect_uri:
        return security._send_json(handler, 400, {"error": "invalid_request"})
    ok_rate, retry_after = security._check_authorize_rate(security._client_ip(handler))
    if not ok_rate:
        return security._send_json(
            handler, 429, {"error": "too_many_requests"}, {"Retry-After": str(retry_after)}
        )
    cli_redirects, cli_secret, cli_name = _lookup_client_for_authorize(client_id)
    if cli_redirects is None:
        return security._send_json(handler, 400, {"error": "invalid_client", "error_description": "client is not registered"})
    if redirect_uri not in cli_redirects:
        return security._send_json(handler, 400, {"error": "invalid_redirect_uri"})
    route = routing._resolve_target_resource(resource, origin=resolved)
    if route is None:
        return security._send_json(handler, 400, {"error": "invalid_target"})
    scope_input = raw_scope if "scope" in q else " ".join(route.scopes)
    norm_scope = routing._normalize_scope(scope_input, allowed_scopes=route.scopes)
    if norm_scope is None:
        return security._send_json(handler, 400, {"error": "invalid_scope"})
    if challenge and method != "S256":
        return security._send_json(handler, 400, {"error": "invalid_request", "error_description": "only S256 PKCE is supported"})
    if not cli_secret and (not challenge or (method or "S256") != "S256"):
        return security._send_json(handler, 400, {"error": "invalid_request", "error_description": "PKCE (S256) is required for public clients"})
    cookie_val = security._get_valid_owner_cookie(handler)
    trusted = routing._redirect_trusted(redirect_uri)
    csrf = security._csrf_token(cookie_val, client_id, redirect_uri, route.resource, norm_scope)
    request_id = _create_pending_request(
        client_id=client_id, cli_name=cli_name, redirect_uri=redirect_uri,
        trusted=trusted, norm_scope=norm_scope, route=route,
        challenge=challenge, method=method, state=state,
        csrf_hash=consent_guard.csrf_token_hash(csrf),
        origin_host=resolved.host if resolved is not None else "",
    )
    page = _render_consent_page(
        cli_name=cli_name, client_id=client_id, redirect_uri=redirect_uri,
        state=state, norm_scope=norm_scope, challenge=challenge, method=method,
        route=route, request_id=request_id, csrf=csrf, cookie_val=cookie_val, trusted=trusted,
    )
    _send_consent_html(handler, page, redirect_uri)


def handle_authorize_status(
    handler: Any,
    parsed: urllib.parse.ParseResult,
    req_origin: Optional[origin_mod._RequestOrigin] = None,
) -> None:
    """Handle GET /oauth/authorize/status?id=... polling for pending approvals."""
    resolved = req_origin if req_origin is not None else origin_mod._resolve_request_context(handler)
    if not security._valid_authorize_origin(handler, req_origin=resolved):
        return security._send_json(handler, 403, {"error": "forbidden_origin"})
    q = urllib.parse.parse_qs(parsed.query)
    req_id = (q.get("id") or [""])[0].strip()
    if not req_id:
        return security._send_json(handler, 400, {"error": "invalid_request"})
    with store._lock:
        data = store._load_store_readonly()
        rec = data.get("pending", {}).get(req_id)
        now = time.time()
        if rec is None or rec.get("expires_at", 0) < now:
            return security._send_json(handler, 200, {"status": "expired"})
        status = rec.get("status", "pending")
        if status == "approved" and rec.get("redirect_url"):
            return security._send_json(handler, 200, {
                "status": "approved",
                "redirect_url": rec["redirect_url"],
            })
        if status not in ("pending", "denied"):
            status = "expired"
        return security._send_json(handler, 200, {"status": status})


def _verify_owner_approval(
    handler: Any,
    g: Callable[[str], str],
    client_id: str,
    redirect_uri: str,
    resource: str,
    norm_scope: str,
    source_ip: str,
) -> Optional[bool]:
    """Verify either one-click cookie+CSRF or owner_code; return one_click bool, or None on error."""
    cookie_val = security._get_valid_owner_cookie(handler)
    one_click = bool(cookie_val) and routing._redirect_trusted(redirect_uri)
    if one_click:
        if not security._valid_csrf_token(
            g("csrf_token"), cookie_val, client_id, redirect_uri, resource, norm_scope
        ):
            security._send_json(handler, 403, {"error": "invalid_csrf"})
            return None
        return True
    limited, retry_after = security._auth_rate_limited(source_ip)
    if limited:
        security._log(f"{handler.address_string()} auth rate limited source_ip={source_ip}")
        security._send_json(
            handler, 429, {"error": "too_many_requests"}, {"Retry-After": str(retry_after)}
        )
        return None
    try:
        owner = store._read_secret(str(config.get_setting("OWNER_CODE_FILE")))
    except FileNotFoundError:
        owner = ""
    if bool(owner) and _ct_eq(g("owner_code"), owner):
        security._clear_auth_fails(source_ip)
        return False
    security._record_auth_fail(source_ip)
    security._log(f"{handler.address_string()} auth failure source_ip={source_ip}")
    delay = float(config.get_setting("AUTH_FAIL_DELAY"))
    if delay > 0:
        time.sleep(delay)
    security._send_json(handler, 403, {"error": "access_denied"})
    return None


def _send_authorize_redirect(handler: Any, dest: str) -> None:
    cookie_ttl = int(config.get_setting("OWNER_COOKIE_TTL"))
    handler.send_response(302)
    handler.send_header("Location", dest)
    handler.send_header("Cache-Control", "no-store")
    handler.send_header(
        "Set-Cookie",
        f"{config.OWNER_COOKIE_NAME}={security._owner_cookie_value()}; "
        f"Max-Age={cookie_ttl}; Path=/oauth; HttpOnly; Secure; SameSite=Lax",
    )
    handler.send_header("Content-Length", "0")
    handler.end_headers()


def _issue_approved_code(
    *,
    client_id: str,
    redirect_uri: str,
    state: str,
    request_id: str,
    challenge: str,
    method: str,
    norm_scope: str,
    route: routing._McpRoute,
    csrf_token: str = "",
    one_click: bool = False,
) -> Tuple[Optional[str], int, Optional[Dict[str, str]]]:
    new_id = config.resolve_attr("_new_id", store._new_id)
    with store._lock, store.store_file_lock():
        data = store._load_store()
        store._purge_expired(data)
        cli = data["clients"].get(client_id)
        if cli is None or redirect_uri not in cli.get("redirect_uris", []):
            return None, 400, {"error": "invalid_request"}
        if challenge and method != "S256":
            return None, 400, {"error": "invalid_request", "error_description": "only S256 PKCE is supported"}
        if not (cli.get("secret") or "").strip() and not challenge:
            return None, 400, {"error": "invalid_request", "error_description": "PKCE (S256) is required for public clients"}
        resolved_req_id, p_status, p_err = consent_guard.verify_pending_for_submit(
            data, request_id=request_id, csrf_token=csrf_token, one_click=one_click,
            client_id=client_id, redirect_uri=redirect_uri, challenge=challenge,
            method=method, norm_scope=norm_scope, route=route,
        )
        if p_err is not None:
            return None, p_status, p_err
        code = new_id("mcp_code", 24)
        code_rec: Dict[str, Any] = {
            "client_id": client_id, "redirect_uri": redirect_uri,
            "challenge": challenge or None, "method": method, "scope": norm_scope,
            "resource": route.resource, "exp": time.time() + config.CODE_TTL,
        }
        target_binding.apply_target_binding(code_rec, target_binding.target_binding_from_route(route))
        data["codes"][code] = code_rec
        dest = redirect_uri + ("&" if "?" in redirect_uri else "?") + urllib.parse.urlencode(
            {"code": code, "state": state} if state else {"code": code}
        )
        if resolved_req_id and resolved_req_id in data.get("pending", {}):
            data["pending"][resolved_req_id]["status"] = "approved"
            data["pending"][resolved_req_id]["redirect_url"] = dest
            data["pending"][resolved_req_id]["expires_at"] = max(
                float(data["pending"][resolved_req_id].get("expires_at", 0)),
                time.time() + config.CSRF_TTL,
            )
        store._save_store(data)
    return dest, 0, None


def handle_authorize_submit(
    handler: Any,
    req_origin: Optional[origin_mod._RequestOrigin] = None,
) -> None:
    """Handle POST /oauth/authorize approval submission and redirect with authorization code."""
    resolved = req_origin if req_origin is not None else origin_mod._resolve_request_context(handler)
    if not security._valid_authorize_origin(handler, req_origin=resolved):
        return security._send_json(handler, 403, {"error": "forbidden_origin"})
    raw, err = handler._body(max_bytes=int(config.get_setting("FORM_MAX_BYTES")))
    if raw is None:
        err_code = "too_large" if err == 413 else ("request_timeout" if err == 408 else "invalid_request")
        return security._send_json(handler, err, {"error": err_code})
    form = urllib.parse.parse_qs(raw.decode("utf-8", errors="replace"))
    g: Callable[[str], str] = lambda k: (form.get(k) or [""])[0]
    client_id, redirect_uri, state = g("client_id"), g("redirect_uri"), g("state")
    request_id = g("request_id").strip()
    challenge, method, resource = (
        g("code_challenge"), g("code_challenge_method") or "S256", g("resource")
    )
    route = routing._resolve_target_resource(resource, origin=resolved)
    if route is None and resolved is not None and resolved.is_loopback and resource:
        route = routing._resolve_target_resource(resource, origin=None)
    if route is None:
        return security._send_json(handler, 400, {"error": "invalid_target"})
    scope_input = g("scope") if "scope" in form else " ".join(route.scopes)
    norm_scope = routing._normalize_scope(scope_input, allowed_scopes=route.scopes)
    if norm_scope is None:
        return security._send_json(handler, 400, {"error": "invalid_scope"})
    source_ip = security._client_ip(handler)
    one_click = _verify_owner_approval(
        handler, g, client_id, redirect_uri, route.resource, norm_scope, source_ip
    )
    if one_click is None:
        return
    dest, err_status, err_payload = _issue_approved_code(
        client_id=client_id, redirect_uri=redirect_uri, state=state,
        request_id=request_id, challenge=challenge, method=method,
        norm_scope=norm_scope, route=route,
        csrf_token=g("csrf_token"), one_click=one_click,
    )
    if dest is None:
        return security._send_json(handler, err_status or 400, err_payload)
    security._log(
        f"{handler.address_string()} approved client={client_id} "
        f"redirect_host={routing._redirect_host(redirect_uri)} "
        f"via={'cookie' if one_click else 'owner_code'} source_ip={source_ip}"
    )
    _send_authorize_redirect(handler, dest)
