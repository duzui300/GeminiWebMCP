"""GET /oauth/authorize parameter validation, cached-client restore, and consent page entry.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import secrets
import urllib.parse
from typing import Any, Dict, List, Optional, Tuple

from common.oauth_store import is_client_revoked
from common.types import ProxyHandlerProtocol

from . import (
    config,
    consent_guard,
    oauth_clients,
    oauth_page,
    origin as origin_mod,
    routing,
    runtime_state,
    security,
    store,
)
from .oauth_consent import _create_pending_request, _lookup_client_for_authorize


def _send_unregistered_client_error(
    handler: ProxyHandlerProtocol,
    resolved: Optional[origin_mod._RequestOrigin],
    *,
    description: str = "client is not registered; cached registration may have been lost",
) -> None:
    base = (
        resolved.base_url
        if resolved is not None
        else runtime_state.config_for(handler).public_base
    )
    security._send_json(handler, 400, {
        "error": "invalid_client",
        "error_description": description,
        "hint": (
            "Remove and re-add the MCP connector so it re-runs Dynamic Client Registration "
            f"at {base}/oauth/register, or restart the client's registration flow."
        ),
        "reregister_required": True,
        "registration_endpoint": f"{base}/oauth/register",
    })


def _is_non_navigation_fetch(handler: ProxyHandlerProtocol) -> bool:
    mode = (handler.headers.get("Sec-Fetch-Mode") or "").strip().lower()
    if mode and mode != "navigate":
        return True
    dest = (handler.headers.get("Sec-Fetch-Dest") or "").strip().lower()
    return bool(dest and dest != "document")


def _is_cross_site_get(
    handler: ProxyHandlerProtocol,
    resolved: Optional[origin_mod._RequestOrigin],
) -> bool:
    site = (handler.headers.get("Sec-Fetch-Site") or "").strip().lower()
    if site and site not in ("same-origin", "none"):
        return True
    referer = (handler.headers.get("Referer") or "").strip()
    if referer and resolved is not None:
        try:
            ref_u = urllib.parse.urlsplit(referer)
            ref_host = (ref_u.hostname or "").lower().rstrip(".")
        except ValueError:
            return True
        if ref_host and ref_host != resolved.host:
            return True
    return False


def _parse_authorize_params(
    handler: ProxyHandlerProtocol,
    parsed: urllib.parse.ParseResult,
    resolved: Optional[origin_mod._RequestOrigin],
) -> Optional[Dict[str, Any]]:
    """Validate GET authorize origin, query caps, response type, and rate before store work."""
    cfg = runtime_state.config_for(handler)
    limiter = runtime_state.rate_limiter_for(handler)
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
    violation = consent_guard.find_authorize_length_violation(
        parsed.query, client_id=client_id, redirect_uri=redirect_uri, state=state,
        raw_scope=raw_scope, challenge=challenge, method=method, rtype=rtype, resource=resource,
        cfg=cfg,
    )
    if violation is not None:
        field_name, actual_len, max_cap = violation
        security._log(
            f"{handler.address_string()} authorize query rejected: length cap exceeded "
            f"query_len={len(parsed.query)} state_len={len(state)}",
            log_buffer=runtime_state.log_buffer_for(handler),
        )
        security._send_json(handler, 400, {
            "error": "invalid_request",
            "error_description": (
                f"authorization parameter '{field_name}' length ({actual_len}) "
                f"exceeds maximum cap of {max_cap} characters"
            ),
        })
        return None
    if rtype != "code" or not client_id or not redirect_uri:
        security._send_json(handler, 400, {"error": "invalid_request"})
        return None
    ok_rate, retry_after = limiter.check_authorize_rate(security._client_ip(handler))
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
    handler: ProxyHandlerProtocol,
    params: Dict[str, Any],
    resolved: Optional[origin_mod._RequestOrigin],
) -> Optional[Tuple[routing._McpRoute, str]]:
    """Resolve resource target and normalized scope for a GET authorize request."""
    cfg = runtime_state.config_for(handler)
    route = routing._resolve_target_resource(params["resource"], origin=resolved, cfg=cfg)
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


def _try_restore_under_lock(
    client_id: str,
    redirect_uri: str,
    *,
    cfg: Optional[config.ProxyConfig] = None,
    oauth_store: Optional[store.OAuthStore] = None,
) -> Tuple[str, Optional[Tuple[List[str], str, str]]]:
    """Acquire store lock to restore client safely; returns (status, client_tuple)."""
    active = config.resolve_config(cfg)
    active_store = oauth_store if oauth_store is not None else store._DEFAULT_STORE
    with active_store.lock, active_store.file_lock():
        data = active_store.load()
        store._purge_expired(data)
        existing = data.get("clients", {}).get(client_id)
        if isinstance(existing, dict):
            return "existing", (
                list(existing.get("redirect_uris", [])),
                (existing.get("secret") or "").strip(),
                (existing.get("name") or "").strip(),
            )
        if is_client_revoked(data, client_id):
            return "revoked", None
        restored = oauth_clients.restore_public_client(
            data, client_id, redirect_uri, active.dcr_max_clients  # type: ignore[arg-type]
        )
        if not restored:
            return "full", None
        active_store.save(data)
    return "restored", ([redirect_uri], "", "Restored MCP client")


def _restore_cached_client(
    handler: ProxyHandlerProtocol, resolved: Optional[origin_mod._RequestOrigin],
    client_id: str, redirect_uri: str, challenge: str, method: str,
) -> Optional[Tuple[List[str], str, str]]:
    """Restore a lost cached client registration when safe, PKCE-bound, and non-revoked."""
    cfg = runtime_state.config_for(handler)
    limiter = runtime_state.rate_limiter_for(handler)
    oauth_store = runtime_state.store_for(handler)
    can_restore = (
        oauth_clients.is_restorable_client_id(client_id)
        and routing._valid_redirect(redirect_uri, cfg=cfg)
        and bool(challenge) and (method or "S256") == "S256"
    )
    if not can_restore or _is_non_navigation_fetch(handler):
        _send_unregistered_client_error(handler, resolved)
        return None
    if _is_cross_site_get(handler, resolved) and security._get_valid_owner_cookie(handler) is None:
        _send_unregistered_client_error(handler, resolved)
        return None
    with oauth_store.lock:
        if is_client_revoked(oauth_store.load_readonly(), client_id):
            _send_unregistered_client_error(handler, resolved, description="client was revoked; re-registration is required")
            return None
    source_ip = security._client_ip(handler)
    ok_dcr, dcr_retry_after = limiter.check_dcr_rate(source_ip)
    if not ok_dcr:
        security._send_json(handler, 429, {"error": "too_many_requests"}, {"Retry-After": str(dcr_retry_after)})
        return None
    outcome, client_info = _try_restore_under_lock(client_id, redirect_uri, cfg=cfg, oauth_store=oauth_store)
    if outcome == "revoked":
        _send_unregistered_client_error(handler, resolved, description="client was revoked; re-registration is required")
        return None
    if outcome == "full":
        retry_after = max(1, min(60, cfg.dcr_window))
        security._send_json(
            handler, 429,
            {"error": "too_many_requests", "error_description": f"client registration limit reached; retry after {retry_after} seconds"},
            {"Retry-After": str(retry_after)},
        )
        return None
    if outcome == "restored":
        security._log(
            f"{handler.address_string()} auto-restored cached client={client_id} "
            f"redirect_host={routing._redirect_host(redirect_uri)} source_ip={source_ip}",
            log_buffer=runtime_state.log_buffer_for(handler),
        )
    return client_info


def _render_pending_consent(
    handler: ProxyHandlerProtocol,
    resolved: Optional[origin_mod._RequestOrigin],
    *,
    client_id: str,
    cli_name: str,
    redirect_uri: str,
    state: str,
    norm_scope: str,
    challenge: str,
    method: str,
    route: routing._McpRoute,
) -> None:
    cfg = runtime_state.config_for(handler)
    oauth_store = runtime_state.store_for(handler)
    cookie_val = security._get_valid_owner_cookie(handler)
    trusted = routing._redirect_trusted(redirect_uri, cfg=cfg)
    csrf = security._csrf_token(
        cookie_val, client_id, redirect_uri, route.resource, norm_scope, cfg=cfg
    )
    request_id = _create_pending_request(
        client_id=client_id, cli_name=cli_name, redirect_uri=redirect_uri,
        trusted=trusted, norm_scope=norm_scope, route=route,
        challenge=challenge, method=method, state=state,
        csrf_hash=consent_guard.csrf_token_hash(csrf),
        origin_host=resolved.host if resolved is not None else "",
        cfg=cfg,
        oauth_store=oauth_store,
    )
    if request_id is None:
        retry_after = max(1, min(60, cfg.authorize_window))
        security._send_json(
            handler, 429, {
                "error": "too_many_requests",
                "error_description": f"pending authorization capacity reached; retry after {retry_after} seconds",
            },
            {"Retry-After": str(retry_after)},
        )
        return
    nonce = secrets.token_urlsafe(16)
    page = oauth_page.render_consent_page(
        cli_name=cli_name, client_id=client_id, redirect_uri=redirect_uri,
        state=state, norm_scope=norm_scope, challenge=challenge, method=method,
        route=route, request_id=request_id, csrf=csrf, cookie_val=cookie_val,
        trusted=trusted, nonce=nonce,
    )
    oauth_page.send_consent_html(handler, page, redirect_uri, nonce)


def handle_authorize_form(
    handler: ProxyHandlerProtocol,
    parsed: urllib.parse.ParseResult,
    req_origin: Optional[origin_mod._RequestOrigin] = None,
) -> None:
    """Validate GET /oauth/authorize parameters, create pending request, and render consent HTML."""
    resolved = req_origin if req_origin is not None else origin_mod._resolve_request_context(handler)
    params = _parse_authorize_params(handler, parsed, resolved)
    if params is None:
        return
    client_id, redirect_uri = str(params["client_id"]), str(params["redirect_uri"])
    state, challenge, method = str(params["state"]), str(params["challenge"]), str(params["method"])
    cli_redirects, cli_secret, cli_name = _lookup_client_for_authorize(
        client_id, oauth_store=runtime_state.store_for(handler)
    )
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
    _render_pending_consent(
        handler, resolved, client_id=client_id, cli_name=cli_name,
        redirect_uri=redirect_uri, state=state, norm_scope=norm_scope,
        challenge=challenge, method=method, route=route,
    )

__all__ = ["handle_authorize_form"]
