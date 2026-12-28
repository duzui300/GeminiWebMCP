"""OAuth2 Dynamic Client Registration, client authentication, and token grants.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import base64
import json
import secrets
import time
import urllib.parse
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from common.net import ct_eq as _ct_eq
from common.types import ProxyHandlerProtocol

from . import config, origin as origin_mod, routing, runtime_state, security, store, target_binding
from .oauth_authorize import handle_authorize_form
from .oauth_clients import evict_idle_clients as _evict_idle_clients
from .oauth_consent import (
    handle_authorize_status,
    handle_authorize_submit,
)


def _parse_dcr_payload(
    handler: ProxyHandlerProtocol,
    req_origin: Optional[origin_mod._RequestOrigin] = None,
) -> Optional[Tuple[Dict[str, Any], List[str], str]]:
    """Validate DCR headers, JSON body, redirect_uris, and auth method."""
    cfg = runtime_state.config_for(handler)
    if not security._valid_machine_origin(handler, req_origin=req_origin):
        security._send_json(handler, 403, {"error": "forbidden_origin"})
        return None
    ctype = (handler.headers.get("Content-Type") or "").split(";")[0].strip().lower()
    if ctype != "application/json":
        security._send_json(handler, 415, {"error": "unsupported_media_type"})
        return None
    raw, err = handler._body(max_bytes=cfg.form_max_bytes)
    if raw is None:
        err_code = "too_large" if err == 413 else ("request_timeout" if err == 408 else "invalid_request")
        security._send_json(handler, err, {"error": err_code})
        return None
    try:
        req = json.loads(raw.decode("utf-8") or "{}")
    except (ValueError, UnicodeDecodeError, RecursionError):
        security._send_json(handler, 400, {"error": "invalid_request"})
        return None
    if not isinstance(req, dict):
        security._send_json(handler, 400, {"error": "invalid_request"})
        return None
    redirect_uris = req.get("redirect_uris") or []
    max_uris = cfg.dcr_max_redirect_uris
    if not isinstance(redirect_uris, list) or not redirect_uris or len(redirect_uris) > max_uris:
        security._send_json(handler, 400, {"error": "invalid_redirect_uri"})
        return None
    for idx, u in enumerate(redirect_uris):
        if not routing._valid_redirect(u, cfg=cfg):
            security._send_json(handler, 400, {
                "error": "invalid_redirect_uri",
                "error_description": f"redirect_uris[{idx}] is invalid",
            })
            return None
    auth_method = req.get("token_endpoint_auth_method") or "client_secret_post"
    if auth_method not in ("client_secret_post", "client_secret_basic", "none"):
        security._send_json(handler, 400, {"error": "invalid_client_metadata"})
        return None
    return req, redirect_uris, auth_method


def handle_dcr(
    handler: ProxyHandlerProtocol,
    req_origin: Optional[origin_mod._RequestOrigin] = None,
) -> None:
    """Handle POST /oauth/register Dynamic Client Registration."""
    cfg = runtime_state.config_for(handler)
    limiter = runtime_state.rate_limiter_for(handler)
    oauth_store = runtime_state.store_for(handler)
    resolved = req_origin if req_origin is not None else origin_mod._resolve_request_context(handler)
    parsed = _parse_dcr_payload(handler, req_origin=resolved)
    if parsed is None:
        return
    req, redirect_uris, auth_method = parsed
    ok_rate, retry_after = limiter.check_dcr_rate(security._client_ip(handler))
    if not ok_rate:
        return security._send_json(
            handler, 429, {"error": "too_many_requests"}, {"Retry-After": str(retry_after)}
        )
    new_id = config.resolve_attr("_new_id", store._new_id)
    client_id = new_id("mcp_cli", 12)
    client_secret = "" if auth_method == "none" else secrets.token_urlsafe(32)
    max_clients = cfg.dcr_max_clients
    with oauth_store.lock, oauth_store.file_lock():
        data = oauth_store.load()
        store._purge_expired(data)
        if not _evict_idle_clients(data, max_clients):  # type: ignore[arg-type]
            limit_retry = max(1, min(60, cfg.dcr_window))
            return security._send_json(
                handler, 429, {
                    "error": "too_many_requests",
                    "error_description": f"client registration limit reached; retry after {limit_retry} seconds",
                },
                {"Retry-After": str(limit_retry)},
            )
        data["clients"][client_id] = {
            "secret": client_secret,
            "auth_method": auth_method,
            "redirect_uris": redirect_uris,
            "name": str(req.get("client_name", ""))[:120],
            "created": int(time.time()),
        }
        oauth_store.save(data)
    dcr_scopes = (
        list(resolved.scopes)
        if (resolved is not None and resolved.is_subdomain and resolved.scopes)
        else routing._all_supported_scopes(cfg=cfg)
    )
    resp: Dict[str, Any] = {
        "client_id": client_id,
        "redirect_uris": redirect_uris,
        "token_endpoint_auth_method": auth_method,
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "scope": " ".join(dcr_scopes),
    }
    if client_secret:
        resp["client_secret"] = client_secret
    security._send_json(handler, 201, resp)


def authenticate_client(
    handler: ProxyHandlerProtocol,
    form: Dict[str, List[str]],
) -> Tuple[str, bool]:
    """Return (client_id, authed_bool). Enforces registered token_endpoint_auth_method."""
    auth = handler.headers.get("Authorization", "")
    used_basic = auth.lower().startswith("basic ")
    cid = (form.get("client_id") or [""])[0]
    csec = (form.get("client_secret") or [""])[0]
    has_post_secret = bool(csec)
    if used_basic:
        try:
            dec = base64.b64decode(auth[6:].strip()).decode("utf-8")
            cid, _, csec = dec.partition(":")
            cid = urllib.parse.unquote_plus(cid)
            csec = urllib.parse.unquote_plus(csec)
        except (ValueError, UnicodeDecodeError):
            return "", False
    oauth_store = runtime_state.store_for(handler)
    with oauth_store.lock:
        data = oauth_store.load_readonly()
        cli = data["clients"].get(cid) if cid else None
        has_cli = cli is not None
        secret = cli.get("secret") if cli is not None else None
        auth_method = cli.get("auth_method") if cli is not None else None
    if not has_cli:
        return cid, False
    if auth_method == "client_secret_basic" and (not used_basic or has_post_secret):
        return cid, False
    if auth_method == "client_secret_post" and used_basic:
        return cid, False
    if auth_method == "none":
        if used_basic or csec:
            return cid, False
        return cid, True
    if secret:
        if not csec or not _ct_eq(csec, secret):
            return cid, False
        return cid, True
    return cid, True  # public client (PKCE-bound)


def issue_access_token(
    data: Dict[str, Any],
    client_id: str,
    scope: str,
    resource: Optional[str] = None,
    target: Optional[Mapping[str, Any]] = None,
    *,
    cfg: Optional[config.ProxyConfig] = None,
) -> str:
    """Issue a new access token, enforcing per-(client_id, resource) cap."""
    active = config.resolve_config(cfg)
    resource_url = active.resource_url
    canon_resource = resource_url if not resource else resource.rstrip("/")
    max_access = active.max_access_per_client
    if max_access > 0:
        existing = sorted(
            (v.get("exp", 0), idx, k)
            for idx, (k, v) in enumerate(data["access"].items())
            if v.get("client_id") == client_id
            and store._record_resource(v, default_resource=resource_url) == canon_resource
        )
        while len(existing) >= max_access:
            _, _, old_at = existing.pop(0)
            data["access"].pop(old_at, None)
    new_id = config.resolve_attr("_new_id", store._new_id)
    at = new_id("mcp_at", 32)
    now = time.time()
    access_ttl = active.access_ttl
    rec: Dict[str, Any] = {
        "client_id": client_id,
        "scope": scope,
        "resource": canon_resource,
        "exp": now + access_ttl,
        "created": now,
    }
    target_binding.apply_target_binding(rec, target)
    data["access"][at] = rec
    return at


def issue_refresh_token(
    data: Dict[str, Any],
    client_id: str,
    scope: str,
    resource: Optional[str] = None,
    target: Optional[Mapping[str, Any]] = None,
    *,
    cfg: Optional[config.ProxyConfig] = None,
) -> str:
    """Issue a new refresh token, enforcing per-(client_id, resource) cap."""
    active = config.resolve_config(cfg)
    resource_url = active.resource_url
    canon_resource = resource_url if not resource else resource.rstrip("/")
    max_refresh = active.max_refresh_per_client
    if max_refresh > 0:
        existing = sorted(
            (v.get("created", 0), idx, k)
            for idx, (k, v) in enumerate(data["refresh"].items())
            if v.get("client_id") == client_id
            and store._record_resource(v, default_resource=resource_url) == canon_resource
        )
        while len(existing) >= max_refresh:
            _, _, old_rt = existing.pop(0)
            data["refresh"].pop(old_rt, None)
    new_id = config.resolve_attr("_new_id", store._new_id)
    rt = new_id("mcp_rt", 32)
    refresh_ttl = active.refresh_ttl
    rec: Dict[str, Any] = {
        "client_id": client_id,
        "scope": scope,
        "resource": canon_resource,
        "exp": store._refresh_exp(refresh_ttl=refresh_ttl),
        "created": time.time(),
        "non_expiring": refresh_ttl == 0,
    }
    target_binding.apply_target_binding(rec, target)
    data["refresh"][rt] = rec
    return rt


def _parse_token_form(handler: ProxyHandlerProtocol, raw: bytes) -> Optional[Dict[str, List[str]]]:
    ctype = (handler.headers.get("Content-Type") or "").split(";")[0].strip().lower()
    if ctype != "application/json":
        return urllib.parse.parse_qs(raw.decode("utf-8", errors="replace"))
    try:
        j = json.loads(raw.decode("utf-8") or "{}")
    except (ValueError, UnicodeDecodeError, RecursionError):
        security._send_json(handler, 400, {"error": "invalid_request"})
        return None
    if not isinstance(j, dict):
        security._send_json(handler, 400, {"error": "invalid_request"})
        return None
    form: Dict[str, List[str]] = {}
    for k, v in j.items():
        if v is None:
            continue
        if isinstance(v, (dict, list)):
            security._send_json(handler, 400, {"error": "invalid_request"})
            return None
        form[k] = [str(v)]
    return form


def handle_token(
    handler: ProxyHandlerProtocol,
    req_origin: Optional[origin_mod._RequestOrigin] = None,
) -> None:
    """Handle POST /oauth/token for authorization_code and refresh_token grants."""
    cfg = runtime_state.config_for(handler)
    resolved = req_origin if req_origin is not None else origin_mod._resolve_request_context(handler)
    if not security._valid_machine_origin(handler, req_origin=resolved):
        return security._send_json(handler, 403, {"error": "forbidden_origin"})
    raw, err = handler._body(max_bytes=cfg.form_max_bytes)
    if raw is None:
        err_code = "too_large" if err == 413 else ("request_timeout" if err == 408 else "invalid_request")
        return security._send_json(handler, err, {"error": err_code})
    form = _parse_token_form(handler, raw)
    if form is None:
        return
    g: Callable[[str], str] = lambda k: (form.get(k) or [""])[0]
    grant = g("grant_type")
    if grant == "authorization_code":
        return handle_grant_code(handler, form, g, req_origin=resolved)
    if grant == "refresh_token":
        return handle_grant_refresh(handler, form, g, req_origin=resolved)
    return security._send_json(handler, 400, {"error": "unsupported_grant_type"})


def _scrub_pending_code(data: Dict[str, Any], code: str) -> None:
    """Clear plaintext authorization code from any matching pending record once consumed."""
    for rec in data.get("pending", {}).values():
        if not isinstance(rec, dict):
            continue
        redir = rec.get("redirect_url")
        if not isinstance(redir, str) or not redir:
            continue
        q_code = urllib.parse.parse_qs(urllib.parse.urlsplit(redir).query).get("code", [""])[0]
        if q_code == code:
            rec["redirect_url"] = None
            rec["status"] = "consumed"


def handle_grant_code(
    handler: ProxyHandlerProtocol, form: Dict[str, List[str]],
    g: Callable[[str], str], req_origin: Optional[origin_mod._RequestOrigin] = None,
) -> None:
    """Exchange an authorization_code for access and refresh tokens."""
    cfg = runtime_state.config_for(handler)
    oauth_store = runtime_state.store_for(handler)
    resolved = req_origin if req_origin is not None else origin_mod._resolve_request_context(handler)
    code, verifier, redirect_uri = g("code"), g("code_verifier"), g("redirect_uri")
    raw_resource = g("resource")
    cid, authed = authenticate_client(handler, form)
    if not code or not redirect_uri:
        return security._send_json(handler, 400, {"error": "invalid_request"})
    req_route = None
    if raw_resource:
        req_route = routing._resolve_target_resource(raw_resource, origin=resolved, cfg=cfg)
        if req_route is None:
            return security._send_json(handler, 400, {"error": "invalid_target"})
    with oauth_store.lock, oauth_store.file_lock():
        data = oauth_store.load()
        store._purge_expired(data)
        rec = data["codes"].get(code)
        if rec is None:
            return security._send_json(handler, 400, {"error": "invalid_grant"})
        if rec["client_id"] != cid or not authed:
            return security._send_json(handler, 400, {"error": "invalid_client"})
        if rec["redirect_uri"] != redirect_uri:
            return security._send_json(handler, 400, {"error": "invalid_grant"})
        bound_resource = store._record_resource(rec, default_resource=cfg.resource_url)
        if req_route is not None and req_route.resource != bound_resource:
            return security._send_json(handler, 400, {"error": "invalid_target"})
        target_route = routing._resolve_target_resource(bound_resource, origin=resolved, cfg=cfg)
        if target_route is None or not target_binding.record_matches_route(rec, target_route):
            return security._send_json(handler, 400, {"error": "invalid_target"})
        chal = rec.get("challenge")
        if chal:
            pkce_ok = False
            if (rec.get("method") or "S256") == "S256" and verifier:
                try:
                    pkce_ok = _ct_eq(routing._s256(verifier), chal)
                except (ValueError, UnicodeError):
                    pkce_ok = False
            if not pkce_ok:
                del data["codes"][code]
                _scrub_pending_code(data, code)  # type: ignore[arg-type]
                oauth_store.save(data)
                return security._send_json(handler, 400, {"error": "invalid_grant"})
        del data["codes"][code]
        _scrub_pending_code(data, code)  # type: ignore[arg-type]
        scope = rec.get("scope", " ".join(config.SCOPES))
        binding = target_binding.target_binding_from_record(rec) or target_binding.target_binding_from_route(target_route)
        at = issue_access_token(data, cid, scope, resource=bound_resource, target=binding, cfg=cfg)  # type: ignore[arg-type]
        rt = issue_refresh_token(data, cid, scope, resource=bound_resource, target=binding, cfg=cfg)  # type: ignore[arg-type]
        oauth_store.save(data)
    return security._send_json(handler, 200, {
        "access_token": at, "token_type": "Bearer",
        "expires_in": cfg.access_ttl,
        "refresh_token": rt, "scope": scope,
    })


def handle_grant_refresh(
    handler: ProxyHandlerProtocol,
    form: Dict[str, List[str]],
    g: Callable[[str], str],
    req_origin: Optional[origin_mod._RequestOrigin] = None,
) -> None:
    """Exchange a refresh_token for a new access token (and optionally rotate refresh token)."""
    cfg = runtime_state.config_for(handler)
    oauth_store = runtime_state.store_for(handler)
    resolved = req_origin if req_origin is not None else origin_mod._resolve_request_context(handler)
    rt = g("refresh_token")
    raw_resource = g("resource")
    cid, authed = authenticate_client(handler, form)
    if not rt:
        return security._send_json(handler, 400, {"error": "invalid_request"})
    if not authed:
        return security._send_json(handler, 400, {"error": "invalid_client"})
    req_route = None
    if raw_resource:
        req_route = routing._resolve_target_resource(raw_resource, origin=resolved, cfg=cfg)
        if req_route is None:
            return security._send_json(handler, 400, {"error": "invalid_target"})
    with oauth_store.lock, oauth_store.file_lock():
        data = oauth_store.load()
        store._purge_expired(data)
        rec = data["refresh"].get(rt)
        if rec is None or rec["client_id"] != cid:
            return security._send_json(handler, 400, {"error": "invalid_grant"})
        bound_resource = store._record_resource(rec, default_resource=cfg.resource_url)
        if req_route is not None and req_route.resource != bound_resource:
            return security._send_json(handler, 400, {"error": "invalid_target"})
        target_route = routing._resolve_target_resource(bound_resource, origin=resolved, cfg=cfg)
        if target_route is None or not target_binding.record_matches_route(rec, target_route):
            return security._send_json(handler, 400, {"error": "invalid_target"})
        allowed_scopes = target_route.scopes
        granted_scope = rec.get("scope", "")
        granted_set = routing._parse_scopes(granted_scope, allowed_scopes=allowed_scopes)
        if "scope" in form:
            norm_req = routing._normalize_scope(g("scope"), allowed_scopes=allowed_scopes)
            if norm_req is None or not set(norm_req.split(" ")).issubset(granted_set):
                return security._send_json(handler, 400, {"error": "invalid_scope"})
            scope = norm_req
        else:
            preserved = [t for t in granted_scope.split(" ") if t in granted_set]
            if not preserved:
                return security._send_json(handler, 400, {"error": "invalid_scope"})
            scope = " ".join(preserved)
        binding = target_binding.target_binding_from_record(rec) or target_binding.target_binding_from_route(target_route)
        at = issue_access_token(data, cid, scope, resource=bound_resource, target=binding, cfg=cfg)  # type: ignore[arg-type]
        if cfg.refresh_rotate:
            del data["refresh"][rt]
            rt = issue_refresh_token(data, cid, scope, resource=bound_resource, target=binding, cfg=cfg)  # type: ignore[arg-type]
        oauth_store.save(data)
    return security._send_json(handler, 200, {
        "access_token": at,
        "token_type": "Bearer",
        "expires_in": cfg.access_ttl,
        "refresh_token": rt,
        "scope": scope,
    })


__all__ = [
    "authenticate_client", "handle_authorize_form", "handle_authorize_status",
    "handle_authorize_submit", "handle_dcr", "handle_grant_code",
    "handle_grant_refresh", "handle_token", "issue_access_token", "issue_refresh_token",
]
