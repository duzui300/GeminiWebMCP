"""Loopback-only /internal/* admin API route dispatch and handlers.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import json
import os
import time
import urllib.parse
from typing import Any, Dict, List, Optional, Tuple

from common.envfile import bootstrap_runtime_env
from common.oauth_store import (
    revoke_all_tokens_in_store,
    revoke_client_in_store,
    revoke_token_by_id_in_store,
)
from common.types import OAuthStoreDict, ProxyHandlerProtocol

from . import config, oauth_approval, routing, runtime_state, security, store, target_binding


def _dispatch_internal_oauth(
    handler: ProxyHandlerProtocol,
    parts: List[str],
) -> bool:
    """Dispatch /internal/oauth/* routes; return True if matched."""
    if parts == ["internal", "oauth", "state"]:
        if handler.command != "GET":
            security._send_json(handler, 405, {"error": "method_not_allowed"})
        else:
            handle_internal_oauth_state(handler)
        return True
    if parts == ["internal", "oauth", "tokens", "revoke"]:
        if handler.command != "POST":
            security._send_json(handler, 405, {"error": "method_not_allowed"})
        else:
            handle_internal_oauth_tokens_revoke(handler)
        return True
    if len(parts) != 5 or parts[1] != "oauth":
        return False
    if parts[0] == "internal" and parts[2] == "pending" and parts[4] in ("approve", "deny"):
        if handler.command != "POST":
            security._send_json(handler, 405, {"error": "method_not_allowed"})
        elif parts[4] == "approve":
            handle_internal_oauth_pending_approve(handler, parts[3])
        else:
            handle_internal_oauth_pending_deny(handler, parts[3])
        return True
    if parts[0] == "internal" and parts[2] == "clients" and parts[4] == "revoke":
        if handler.command != "POST":
            security._send_json(handler, 405, {"error": "method_not_allowed"})
        else:
            handle_internal_oauth_client_revoke(handler, parts[3])
        return True
    return False


def handle_internal(handler: ProxyHandlerProtocol, parsed: urllib.parse.ParseResult) -> None:
    """Authenticate and dispatch /internal/* admin endpoints."""
    rejected = security._check_internal_admin_request(handler)
    if rejected is not None:
        return security._send_json(handler, rejected[0], rejected[1])
    parts = [urllib.parse.unquote(p) for p in parsed.path.split("/") if p]
    if parts == ["internal", "reload"]:
        if handler.command != "POST":
            return security._send_json(handler, 405, {"error": "method_not_allowed"})
        return handle_internal_reload(handler)
    if parts == ["internal", "logs"]:
        if handler.command != "GET":
            return security._send_json(handler, 405, {"error": "method_not_allowed"})
        return handle_internal_logs(handler, parsed)
    if _dispatch_internal_oauth(handler, parts):
        return None
    return security._send_json(handler, 404, {"error": "not_found"})


def handle_internal_reload(handler: ProxyHandlerProtocol) -> None:
    """Re-read the unified env file and hot-reload proxy configuration globals."""
    cfg = runtime_state.config_for(handler)
    conf_dir = cfg.conf_dir.strip()
    if not conf_dir:
        return security._send_json(handler, 400, {"error": "conf_dir_unset"})
    try:
        _, effective_env, _ = bootstrap_runtime_env(conf_dir, base_env=os.environ)
        rt = runtime_state.runtime_from_handler(handler)
        if rt is not None:
            reloaded = rt.reload_config(env=effective_env)
            pub_host = reloaded.public_host
            pub_base_domain = reloaded.public_base_domain
            agg_mode = reloaded.aggregate_mode
        else:
            values = config.reload_config(env=effective_env)
            pub_host = str(values.get("PUBLIC_HOST", ""))
            pub_base_domain = str(values.get("PUBLIC_BASE_DOMAIN", ""))
            agg_mode = str(values.get("AGGREGATE_MODE", ""))
    except (ValueError, OSError) as exc:
        return security._send_json(handler, 400, {"error": "reload_failed", "detail": str(exc)})
    security._log(
        f"{handler.address_string()} reloaded proxy config public_host={pub_host}",
        log_buffer=runtime_state.log_buffer_for(handler),
    )
    return security._send_json(handler, 200, {
        "ok": True,
        "reloaded": True,
        "public_host": pub_host,
        "public_base_domain": pub_base_domain,
        "aggregate_mode": agg_mode,
    })


def handle_internal_logs(handler: ProxyHandlerProtocol, parsed: urllib.parse.ParseResult) -> None:
    """Return cursor-paginated sanitized log ring entries."""
    q = urllib.parse.parse_qs(parsed.query)
    raw_after = (q.get("after") or ["0"])[0].strip()
    raw_limit = (q.get("limit") or ["100"])[0].strip()
    try:
        after = int(raw_after) if raw_after else 0
        limit = int(raw_limit) if raw_limit else 100
    except ValueError:
        return security._send_json(handler, 400, {"error": "invalid_request"})
    if after < 0 or limit < 1:
        return security._send_json(handler, 400, {"error": "invalid_request"})
    limit = min(limit, config.LOG_RING_MAX_ENTRIES)
    return security._send_json(
        handler,
        200,
        security._get_log_entries(
            after=after,
            limit=limit,
            log_buffer=runtime_state.log_buffer_for(handler),
        ),
    )


def handle_internal_oauth_state(handler: ProxyHandlerProtocol) -> None:
    """Return sanitized OAuth pending requests, clients, and active tokens."""
    cfg = runtime_state.config_for(handler)
    oauth_store = runtime_state.store_for(handler)
    with oauth_store.lock:
        data = oauth_store.load_readonly()
        state = store.build_sanitized_oauth_state(
            data,
            refresh_ttl=cfg.refresh_ttl,
            default_resource=cfg.resource_url,
        )
    return security._send_json(handler, 200, state)


def _approve_pending_record(
    data: OAuthStoreDict,
    request_id: str,
    *,
    cfg: Optional[config.ProxyConfig] = None,
) -> Tuple[int, Dict[str, Any], str, str]:
    """Validate and approve a pending record inside the store lock."""
    active = config.resolve_config(cfg)
    rec = data.get("pending", {}).get(request_id)
    if rec is None or rec.get("expires_at", 0) < time.time():
        return 404, {"error": "not_found", "error_description": "pending request not found or expired"}, "", ""
    if rec.get("status") != "pending":
        return 409, {"error": "invalid_state", "error_description": f"request already {rec.get('status')}"}, "", ""
    client_id = str(rec.get("client_id", ""))
    redirect_uri = str(rec.get("redirect_uri", ""))
    route = routing._resolve_target_resource(
        store._record_resource(rec, default_resource=active.resource_url), cfg=active
    )
    if route is None or not target_binding.record_matches_route(rec, route):
        return 400, {"error": "invalid_target"}, "", ""
    norm_scope = routing._normalize_scope(
        rec.get("scope", " ".join(route.scopes)), allowed_scopes=route.scopes
    )
    if norm_scope is None:
        return 400, {"error": "invalid_scope"}, "", ""
    challenge = str(rec.get("code_challenge") or "")
    method = str(rec.get("code_challenge_method") or "S256")
    status, payload, _redirect_url = oauth_approval.issue_code_for_pending(
        data,
        rec,
        client_id=client_id,
        redirect_uri=redirect_uri,
        state=str(rec.get("state") or ""),
        challenge=challenge,
        method=method,
        norm_scope=norm_scope,
        route=route,
        via="admin",
    )
    return status, payload, client_id, redirect_uri


def handle_internal_oauth_pending_approve(
    handler: ProxyHandlerProtocol,
    request_id: str,
) -> None:
    """Approve a pending OAuth authorization request from the admin backend."""
    cfg = runtime_state.config_for(handler)
    oauth_store = runtime_state.store_for(handler)
    with oauth_store.lock, oauth_store.file_lock():
        data = oauth_store.load()
        store._purge_expired(data)
        status, payload, client_id, redirect_uri = _approve_pending_record(
            data, request_id, cfg=cfg
        )
        if status != 200:
            return security._send_json(handler, status, payload)
        oauth_store.save(data)
    security._log(
        f"{handler.address_string()} approved client={client_id} "
        f"redirect_host={routing._redirect_host(redirect_uri)} "
        f"via=internal_admin request_id={request_id}",
        log_buffer=runtime_state.log_buffer_for(handler),
    )
    return security._send_json(handler, 200, payload)


def handle_internal_oauth_pending_deny(
    handler: ProxyHandlerProtocol,
    request_id: str,
) -> None:
    """Deny a pending OAuth authorization request."""
    oauth_store = runtime_state.store_for(handler)
    with oauth_store.lock, oauth_store.file_lock():
        data = oauth_store.load()
        store._purge_expired(data)
        rec = data.get("pending", {}).get(request_id)
        if rec is None or rec.get("expires_at", 0) < time.time():
            return security._send_json(handler, 404, {
                "error": "not_found",
                "error_description": "pending request not found or expired",
            })
        if rec.get("status") != "pending":
            return security._send_json(handler, 409, {
                "error": "invalid_state",
                "error_description": f"request already {rec.get('status')}",
            })
        rec["status"] = "denied"
        rec["redirect_url"] = None
        rec["expires_at"] = max(float(rec.get("expires_at", 0)), time.time() + config.CSRF_TTL)
        client_id = rec.get("client_id", "")
        oauth_store.save(data)
    security._log(
        f"{handler.address_string()} denied client={client_id} "
        f"via=internal_admin request_id={request_id}",
        log_buffer=runtime_state.log_buffer_for(handler),
    )
    return security._send_json(handler, 200, {"ok": True, "status": "denied"})


def handle_internal_oauth_client_revoke(
    handler: ProxyHandlerProtocol,
    client_id: str,
) -> None:
    """Revoke a registered OAuth client and cascade-delete its tokens/codes/pending."""
    oauth_store = runtime_state.store_for(handler)
    with oauth_store.lock, oauth_store.file_lock():
        data = oauth_store.load()
        store._purge_expired(data)
        counts = revoke_client_in_store(data, client_id)
        if counts is None:
            return security._send_json(handler, 404, {
                "error": "not_found",
                "error_description": "client not found",
            })
        oauth_store.save(data)
    security._log(
        f"{handler.address_string()} revoked client={client_id} via=internal_admin",
        log_buffer=runtime_state.log_buffer_for(handler),
    )
    return security._send_json(handler, 200, {
        "ok": True,
        "client_id": client_id,
        "revoked": counts,
    })


def handle_internal_oauth_tokens_revoke(handler: ProxyHandlerProtocol) -> None:
    """Revoke all tokens or a single token by hashed token_id."""
    cfg = runtime_state.config_for(handler)
    oauth_store = runtime_state.store_for(handler)
    log_buf = runtime_state.log_buffer_for(handler)
    raw, err = handler._body(max_bytes=cfg.form_max_bytes)
    if raw is None:
        err_code = "too_large" if err == 413 else ("request_timeout" if err == 408 else "invalid_request")
        return security._send_json(handler, err, {"error": err_code})
    try:
        req = json.loads(raw.decode("utf-8") or "{}")
    except (ValueError, UnicodeDecodeError, RecursionError):
        return security._send_json(handler, 400, {"error": "invalid_request"})
    if not isinstance(req, dict):
        return security._send_json(handler, 400, {"error": "invalid_request"})
    if req.get("all") is True:
        with oauth_store.lock, oauth_store.file_lock():
            data = oauth_store.load()
            counts = revoke_all_tokens_in_store(data)
            oauth_store.save(data)
        security._log(
            f"{handler.address_string()} revoked all tokens via=internal_admin "
            f"codes={counts['codes']} access={counts['access']} refresh={counts['refresh']}",
            log_buffer=log_buf,
        )
        return security._send_json(handler, 200, {
            "ok": True, "revoked_all": True, "revoked": counts,
        })
    target_id = req.get("token_id")
    if not isinstance(target_id, str) or not target_id.strip():
        return security._send_json(handler, 400, {"error": "invalid_request"})
    target_id = target_id.strip()
    with oauth_store.lock, oauth_store.file_lock():
        data = oauth_store.load()
        store._purge_expired(data)
        found_type = revoke_token_by_id_in_store(data, target_id)
        if found_type is None:
            return security._send_json(handler, 404, {
                "error": "not_found",
                "error_description": "token not found",
            })
        oauth_store.save(data)
    security._log(
        f"{handler.address_string()} revoked token_id={target_id} "
        f"type={found_type} via=internal_admin",
        log_buffer=log_buf,
    )
    return security._send_json(handler, 200, {
        "ok": True, "token_id": target_id, "type": found_type,
    })
