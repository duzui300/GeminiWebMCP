"""Loopback-only /internal/* admin API route dispatch and handlers.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import json
import time
import urllib.parse
from typing import Any, Dict, Tuple

from . import config, routing, security, store, target_binding


def handle_internal(handler: Any, parsed: urllib.parse.ParseResult) -> None:
    """Authenticate and dispatch /internal/* admin endpoints."""
    rejected = security._check_internal_admin_request(handler)
    if rejected is not None:
        return security._send_json(handler, rejected[0], rejected[1])
    parts = [urllib.parse.unquote(p) for p in parsed.path.split("/") if p]
    if parts == ["internal", "logs"]:
        if handler.command != "GET":
            return security._send_json(handler, 405, {"error": "method_not_allowed"})
        return handle_internal_logs(handler, parsed)
    if parts == ["internal", "oauth", "state"]:
        if handler.command != "GET":
            return security._send_json(handler, 405, {"error": "method_not_allowed"})
        return handle_internal_oauth_state(handler)
    if (
        len(parts) == 5
        and parts[0] == "internal"
        and parts[1] == "oauth"
        and parts[2] == "pending"
        and parts[4] in ("approve", "deny")
    ):
        if handler.command != "POST":
            return security._send_json(handler, 405, {"error": "method_not_allowed"})
        if parts[4] == "approve":
            return handle_internal_oauth_pending_approve(handler, parts[3])
        return handle_internal_oauth_pending_deny(handler, parts[3])
    if (
        len(parts) == 5
        and parts[0] == "internal"
        and parts[1] == "oauth"
        and parts[2] == "clients"
        and parts[4] == "revoke"
    ):
        if handler.command != "POST":
            return security._send_json(handler, 405, {"error": "method_not_allowed"})
        return handle_internal_oauth_client_revoke(handler, parts[3])
    if parts == ["internal", "oauth", "tokens", "revoke"]:
        if handler.command != "POST":
            return security._send_json(handler, 405, {"error": "method_not_allowed"})
        return handle_internal_oauth_tokens_revoke(handler)
    return security._send_json(handler, 404, {"error": "not_found"})


def handle_internal_logs(handler: Any, parsed: urllib.parse.ParseResult) -> None:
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
    return security._send_json(handler, 200, security._get_log_entries(after=after, limit=limit))


def handle_internal_oauth_state(handler: Any) -> None:
    """Return sanitized OAuth pending requests, clients, and active tokens."""
    with store._lock:
        data = store._load_store_readonly()
        state = store.build_sanitized_oauth_state(data)
    return security._send_json(handler, 200, state)


def _approve_pending_record(
    data: Dict[str, Any],
    request_id: str,
) -> Tuple[int, Dict[str, Any], str, str]:
    """Validate and approve a pending record inside the store lock."""
    rec = data.get("pending", {}).get(request_id)
    if rec is None or rec.get("expires_at", 0) < time.time():
        return 404, {"error": "not_found", "error_description": "pending request not found or expired"}, "", ""
    if rec.get("status") != "pending":
        return 409, {"error": "invalid_state", "error_description": f"request already {rec.get('status')}"}, "", ""
    client_id = rec.get("client_id", "")
    redirect_uri = rec.get("redirect_uri", "")
    cli = data["clients"].get(client_id)
    if cli is None or redirect_uri not in cli.get("redirect_uris", []):
        return 400, {"error": "invalid_client"}, "", ""
    route = routing._resolve_target_resource(store._record_resource(rec))
    if route is None or not target_binding.record_matches_route(rec, route):
        return 400, {"error": "invalid_target"}, "", ""
    challenge = rec.get("code_challenge")
    method = rec.get("code_challenge_method") or "S256"
    if (challenge and method != "S256") or (not (cli.get("secret") or "").strip() and not challenge):
        return 400, {"error": "invalid_request"}, "", ""
    norm_scope = routing._normalize_scope(
        rec.get("scope", " ".join(route.scopes)), allowed_scopes=route.scopes
    )
    if norm_scope is None:
        return 400, {"error": "invalid_scope"}, "", ""
    new_id = config.resolve_attr("_new_id", store._new_id)
    code = new_id("mcp_code", 24)
    code_rec: Dict[str, Any] = {
        "client_id": client_id, "redirect_uri": redirect_uri,
        "challenge": challenge or None, "method": method, "scope": norm_scope,
        "resource": route.resource, "exp": time.time() + config.CODE_TTL,
    }
    binding = target_binding.target_binding_from_record(rec) or target_binding.target_binding_from_route(route)
    target_binding.apply_target_binding(code_rec, binding)
    data["codes"][code] = code_rec
    state = rec.get("state") or ""
    q_params = {"code": code, "state": state} if state else {"code": code}
    redirect_url = (
        redirect_uri + ("&" if "?" in redirect_uri else "?") + urllib.parse.urlencode(q_params)
    )
    rec["status"] = "approved"
    rec["redirect_url"] = redirect_url
    return 200, {"ok": True, "status": "approved", "redirect_url": redirect_url}, client_id, redirect_uri


def handle_internal_oauth_pending_approve(handler: Any, request_id: str) -> None:
    """Approve a pending OAuth authorization request from the admin backend."""
    with store._lock, store.store_file_lock():
        data = store._load_store()
        store._purge_expired(data)
        status, payload, client_id, redirect_uri = _approve_pending_record(data, request_id)
        if status != 200:
            return security._send_json(handler, status, payload)
        store._save_store(data)
    security._log(
        f"{handler.address_string()} approved client={client_id} "
        f"redirect_host={routing._redirect_host(redirect_uri)} "
        f"via=internal_admin request_id={request_id}"
    )
    return security._send_json(handler, 200, payload)


def handle_internal_oauth_pending_deny(handler: Any, request_id: str) -> None:
    """Deny a pending OAuth authorization request."""
    with store._lock, store.store_file_lock():
        data = store._load_store()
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
        store._save_store(data)
    security._log(
        f"{handler.address_string()} denied client={client_id} "
        f"via=internal_admin request_id={request_id}"
    )
    return security._send_json(handler, 200, {"ok": True, "status": "denied"})


def handle_internal_oauth_client_revoke(handler: Any, client_id: str) -> None:
    """Revoke a registered OAuth client and cascade-delete its tokens/codes/pending."""
    with store._lock, store.store_file_lock():
        data = store._load_store()
        store._purge_expired(data)
        counts = store.revoke_client_in_store(data, client_id)
        if counts is None:
            return security._send_json(handler, 404, {
                "error": "not_found",
                "error_description": "client not found",
            })
        store._save_store(data)
    security._log(f"{handler.address_string()} revoked client={client_id} via=internal_admin")
    return security._send_json(handler, 200, {
        "ok": True,
        "client_id": client_id,
        "revoked": counts,
    })


def handle_internal_oauth_tokens_revoke(handler: Any) -> None:
    """Revoke all tokens or a single token by hashed token_id."""
    raw, err = handler._body(max_bytes=int(config.get_setting("FORM_MAX_BYTES")))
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
        with store._lock, store.store_file_lock():
            data = store._load_store()
            counts = store.revoke_all_tokens_in_store(data)
            store._save_store(data)
        security._log(
            f"{handler.address_string()} revoked all tokens via=internal_admin "
            f"codes={counts['codes']} access={counts['access']} refresh={counts['refresh']}"
        )
        return security._send_json(handler, 200, {
            "ok": True, "revoked_all": True, "revoked": counts,
        })
    target_id = req.get("token_id")
    if not isinstance(target_id, str) or not target_id.strip():
        return security._send_json(handler, 400, {"error": "invalid_request"})
    target_id = target_id.strip()
    with store._lock, store.store_file_lock():
        data = store._load_store()
        store._purge_expired(data)
        found_type = store.revoke_token_by_id_in_store(data, target_id)
        if found_type is None:
            return security._send_json(handler, 404, {
                "error": "not_found",
                "error_description": "token not found",
            })
        store._save_store(data)
    security._log(
        f"{handler.address_string()} revoked token_id={target_id} "
        f"type={found_type} via=internal_admin"
    )
    return security._send_json(handler, 200, {
        "ok": True, "token_id": target_id, "type": found_type,
    })
