"""GET /oauth/authorize parameter validation, cached-client restore, and consent page entry.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import secrets
import urllib.parse
from typing import Any, Dict, List, Optional, Tuple

from . import (
    config,
    consent_guard,
    oauth_clients,
    oauth_page,
    origin as origin_mod,
    routing,
    security,
    store,
)
from .oauth_consent import _create_pending_request, _lookup_client_for_authorize


def _send_unregistered_client_error(
    handler: Any,
    resolved: Optional[origin_mod._RequestOrigin],
) -> None:
    base = resolved.base_url if resolved is not None else str(config.get_setting("PUBLIC_BASE"))
    security._send_json(handler, 400, {
        "error": "invalid_client",
        "error_description": "client is not registered; cached registration may have been lost",
        "hint": (
            "Remove and re-add the MCP connector so it re-runs Dynamic Client Registration "
            f"at {base}/oauth/register, or restart the client's registration flow."
        ),
        "reregister_required": True,
        "registration_endpoint": f"{base}/oauth/register",
    })


def _parse_authorize_params(
    handler: Any,
    parsed: urllib.parse.ParseResult,
    resolved: Optional[origin_mod._RequestOrigin],
) -> Optional[Dict[str, Any]]:
    """Validate GET authorize origin, query caps, response type, and rate before store work."""
    if not security._valid_authorize_origin(handler, req_origin=resolved):
        security._send_json(handler, 403, {"error": "forbidden_origin"})
        return None
    q = urllib.parse.parse_qs(parsed.query)
    client_id, redirect_uri = (q.get("client_id") or [""])[0], (q.get("redirect_uri") or [""])[0]
    state, raw_scope = (q.get("state") or [""])[0], (q.get("scope") or [""])[0]
    challenge, method = (
        (q.get("code_challenge") or [""])[0],
        (q.get("code_challenge_method") or ["S256"])[0],
    )
    rtype, resource = (q.get("response_type") or [""])[0], (q.get("resource") or [""])[0]
    if not consent_guard.validate_authorize_query_lengths(
        parsed.query, client_id=client_id, redirect_uri=redirect_uri, state=state,
        raw_scope=raw_scope, challenge=challenge, method=method, rtype=rtype, resource=resource,
    ):
        security._log(
            f"{handler.address_string()} authorize query rejected: length cap exceeded "
            f"query_len={len(parsed.query)} state_len={len(state)}"
        )
        security._send_json(handler, 400, {"error": "invalid_request"})
        return None
    if rtype != "code" or not client_id or not redirect_uri:
        security._send_json(handler, 400, {"error": "invalid_request"})
        return None
    ok_rate, retry_after = security._check_authorize_rate(security._client_ip(handler))
    if not ok_rate:
        security._send_json(
            handler, 429, {"error": "too_many_requests"}, {"Retry-After": str(retry_after)}
        )
        return None
    return {
        "client_id": client_id, "redirect_uri": redirect_uri, "state": state,
        "raw_scope": raw_scope, "has_scope": "scope" in q, "challenge": challenge,
        "method": method, "resource": resource,
    }


def _resolve_authorize_target(
    handler: Any,
    params: Dict[str, Any],
    resolved: Optional[origin_mod._RequestOrigin],
) -> Optional[Tuple[routing._McpRoute, str]]:
    """Resolve resource target and normalized scope for a GET authorize request."""
    route = routing._resolve_target_resource(params["resource"], origin=resolved)
    if route is None:
        security._send_json(handler, 400, {"error": "invalid_target"})
        return None
    scope_input = params["raw_scope"] if params["has_scope"] else " ".join(route.scopes)
    norm_scope = routing._normalize_scope(scope_input, allowed_scopes=route.scopes)
    if norm_scope is None:
        security._send_json(handler, 400, {"error": "invalid_scope"})
        return None
    if params["challenge"] and params["method"] != "S256":
        security._send_json(handler, 400, {
            "error": "invalid_request",
            "error_description": "only S256 PKCE is supported",
        })
        return None
    return route, norm_scope


def _restore_cached_client(
    handler: Any,
    resolved: Optional[origin_mod._RequestOrigin],
    client_id: str,
    redirect_uri: str,
    challenge: str,
    method: str,
) -> Optional[Tuple[List[str], str, str]]:
    """Restore a lost cached client registration when the request is PKCE-bound and valid."""
    can_restore = (
        oauth_clients.is_restorable_client_id(client_id)
        and routing._valid_redirect(redirect_uri)
        and bool(challenge)
        and (method or "S256") == "S256"
    )
    if not can_restore:
        _send_unregistered_client_error(handler, resolved)
        return None
    source_ip = security._client_ip(handler)
    ok_dcr, dcr_retry_after = security._check_dcr_rate(source_ip)
    if not ok_dcr:
        security._send_json(
            handler, 429, {"error": "too_many_requests"},
            {"Retry-After": str(dcr_retry_after)},
        )
        return None
    with store._lock, store.store_file_lock():
        data = store._load_store()
        store._purge_expired(data)
        restored = oauth_clients.restore_public_client(
            data, client_id, redirect_uri, int(config.get_setting("DCR_MAX_CLIENTS"))
        )
        if restored:
            store._save_store(data)
    if not restored:
        security._send_json(handler, 429, {
            "error": "too_many_requests",
            "error_description": "client registration limit reached",
        })
        return None
    security._log(
        f"{handler.address_string()} auto-restored cached client={client_id} "
        f"redirect_host={routing._redirect_host(redirect_uri)} source_ip={source_ip}"
    )
    return [redirect_uri], "", "Restored MCP client"


def handle_authorize_form(
    handler: Any,
    parsed: urllib.parse.ParseResult,
    req_origin: Optional[origin_mod._RequestOrigin] = None,
) -> None:
    """Validate GET /oauth/authorize parameters, create pending request, and render consent HTML."""
    resolved = req_origin if req_origin is not None else origin_mod._resolve_request_context(handler)
    params = _parse_authorize_params(handler, parsed, resolved)
    if params is None:
        return
    client_id = str(params["client_id"])
    redirect_uri = str(params["redirect_uri"])
    state = str(params["state"])
    challenge = str(params["challenge"])
    method = str(params["method"])
    cli_redirects, cli_secret, cli_name = _lookup_client_for_authorize(client_id)
    missing_client = cli_redirects is None
    if not missing_client and redirect_uri not in (cli_redirects or []):
        security._send_json(handler, 400, {"error": "invalid_redirect_uri"})
        return
    target = _resolve_authorize_target(handler, params, resolved)
    if target is None:
        return
    route, norm_scope = target
    if missing_client:
        restored = _restore_cached_client(
            handler, resolved, client_id, redirect_uri, challenge, method
        )
        if restored is None:
            return
        cli_redirects, cli_secret, cli_name = restored
    if redirect_uri not in (cli_redirects or []):
        security._send_json(handler, 400, {"error": "invalid_redirect_uri"})
        return
    if not cli_secret and (not challenge or (method or "S256") != "S256"):
        security._send_json(handler, 400, {
            "error": "invalid_request",
            "error_description": "PKCE (S256) is required for public clients",
        })
        return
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
    nonce = secrets.token_urlsafe(16)
    page = oauth_page.render_consent_page(
        cli_name=cli_name, client_id=client_id, redirect_uri=redirect_uri,
        state=state, norm_scope=norm_scope, challenge=challenge, method=method,
        route=route, request_id=request_id, csrf=csrf, cookie_val=cookie_val,
        trusted=trusted, nonce=nonce,
    )
    oauth_page.send_consent_html(handler, page, redirect_uri, nonce)

__all__ = ["handle_authorize_form"]
