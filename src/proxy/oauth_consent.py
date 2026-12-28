"""OAuth2 consent page rendering, status polling, and owner approval submission.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import html as _htmlmod
import json
import time
import urllib.parse
from typing import Any, Callable, Dict, List, Optional, Tuple

from common.net import ct_eq as _ct_eq

from . import (
    config,
    consent_guard,
    oauth_approval,
    origin as origin_mod,
    routing,
    security,
    store,
    target_binding,
)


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
) -> Optional[str]:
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
                if not isinstance(v, dict) or v.get("status") != "approved"
            )
            while len(pending_map) >= max_pending and evictable:
                _, _, old_req_id = evictable.pop(0)
                pending_map.pop(old_req_id, None)
            if len(pending_map) >= max_pending:
                return None
        resolved_host = (origin_host or "").strip().lower().rstrip(".")
        if not resolved_host:
            resolved_host = (urllib.parse.urlsplit(route.resource).hostname or "").lower().rstrip(".")
        pend_rec: Dict[str, Any] = {
            "request_id": request_id, "client_id": client_id, "client_name": cli_name,
            "redirect_uri": redirect_uri, "redirect_host_trusted": trusted,
            "scope": norm_scope, "resource": route.resource, "origin_host": resolved_host,
            "code_challenge": challenge or None, "code_challenge_method": method,
            "state": state, "csrf_hash": csrf_hash, "created_at": now,
            "expires_at": now + config.PENDING_TTL, "status": "pending", "redirect_url": None,
        }
        target_binding.apply_target_binding(pend_rec, target_binding.target_binding_from_route(route))
        pending_map[request_id] = pend_rec
        store._save_store(data)
    return request_id


def _is_approved_code_active(data: Dict[str, Any], redirect_url: str, now: float) -> bool:
    code_q = urllib.parse.parse_qs(urllib.parse.urlsplit(redirect_url).query).get("code", [""])[0]
    if not code_q:
        return False
    code_rec = data.get("codes", {}).get(code_q)
    return isinstance(code_rec, dict) and float(code_rec.get("exp", 0)) >= now


def handle_authorize_status(
    handler: Any,
    parsed: urllib.parse.ParseResult,
    req_origin: Optional[origin_mod._RequestOrigin] = None,
) -> None:
    """Handle GET /oauth/authorize/status?id=... polling for pending approvals."""
    resolved = req_origin if req_origin is not None else origin_mod._resolve_request_context(handler)
    if not security._valid_authorize_origin(handler, req_origin=resolved):
        return security._send_json(handler, 403, {"error": "forbidden_origin"})
    ok_rate, retry_after = security._check_status_rate(security._client_ip(handler))
    if not ok_rate:
        return security._send_json(
            handler, 429, {"error": "too_many_requests"}, {"Retry-After": str(retry_after)}
        )
    q = urllib.parse.parse_qs(parsed.query)
    req_id = (q.get("id") or [""])[0].strip()
    if not req_id or len(req_id) > consent_guard._MAX_REQUEST_ID_LEN:
        return security._send_json(handler, 400, {"error": "invalid_request"})
    with store._lock:
        data = store._load_store_readonly()
        rec = data.get("pending", {}).get(req_id)
        now = time.time()
        if rec is None or rec.get("expires_at", 0) < now:
            return security._send_json(handler, 200, {"status": "expired"})
        status = rec.get("status", "pending")
        if status == "approved" and rec.get("redirect_url"):
            redir = str(rec["redirect_url"])
            if not _is_approved_code_active(data, redir, now):
                return security._send_json(handler, 200, {"status": "expired"})
            return security._send_json(handler, 200, {
                "status": "approved",
                "redirect_url": redir,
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
) -> Tuple[Optional[str], int, Optional[Dict[str, Any]]]:
    via = "browser_cookie" if one_click else "browser_owner_code"
    with store._lock, store.store_file_lock():
        data = store._load_store()
        store._purge_expired(data)
        resolved_req_id, p_status, p_err = consent_guard.verify_pending_for_submit(
            data, request_id=request_id, csrf_token=csrf_token, one_click=one_click,
            client_id=client_id, redirect_uri=redirect_uri, challenge=challenge,
            method=method, norm_scope=norm_scope, route=route, state=state,
            allow_approved=True,
        )
        if p_err is not None:
            return None, p_status, p_err
        rec_for_issue: Optional[Dict[str, Any]] = None
        if resolved_req_id:
            rec = data.get("pending", {}).get(resolved_req_id)
            if isinstance(rec, dict):
                if rec.get("status") == "approved" and rec.get("redirect_url"):
                    existing_url = str(rec["redirect_url"])
                    code_q = urllib.parse.parse_qs(
                        urllib.parse.urlsplit(existing_url).query
                    ).get("code", [""])[0]
                    code_rec = data.get("codes", {}).get(code_q)
                    if not isinstance(code_rec, dict) or float(code_rec.get("exp", 0)) < time.time():
                        return None, 400, {
                            "error": "invalid_request",
                            "error_description": "authorization code has expired",
                        }
                    return existing_url, 0, None
                rec_for_issue = rec
        issue_status, issue_payload, dest = oauth_approval.issue_code_for_pending(
            data, rec_for_issue, client_id=client_id, redirect_uri=redirect_uri,
            state=state, challenge=challenge, method=method, norm_scope=norm_scope,
            route=route, via=via,
        )
        if issue_status != 200:
            return None, issue_status, issue_payload
        if resolved_req_id and resolved_req_id in data.get("pending", {}):
            data["pending"][resolved_req_id]["expires_at"] = max(
                float(data["pending"][resolved_req_id].get("expires_at", 0)),
                time.time() + config.CSRF_TTL,
            )
        store._save_store(data)
    return dest, 0, None


def _check_submit_lengths(
    handler: Any,
    *,
    client_id: str,
    redirect_uri: str,
    state: str,
    raw_scope: str,
    challenge: str,
    method: str,
    resource: str,
    request_id: str,
) -> bool:
    violation = consent_guard.find_authorize_length_violation(
        client_id=client_id, redirect_uri=redirect_uri, state=state,
        raw_scope=raw_scope, challenge=challenge, method=method,
        resource=resource, request_id=request_id,
    )
    if violation is None:
        return True
    field_name, actual_len, max_cap = violation
    security._send_json(handler, 400, {
        "error": "invalid_request",
        "error_description": (
            f"authorization parameter '{field_name}' length ({actual_len}) "
            f"exceeds maximum cap of {max_cap} characters"
        ),
    })
    return False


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
    if not _check_submit_lengths(
        handler, client_id=client_id, redirect_uri=redirect_uri, state=state,
        raw_scope=g("scope"), challenge=challenge, method=method,
        resource=resource, request_id=request_id,
    ):
        return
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
