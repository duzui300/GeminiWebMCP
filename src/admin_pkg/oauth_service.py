"""OAuth state inspection and revocation with live proxy and offline store.json fallback."""

from __future__ import annotations

import json
import urllib.parse
from typing import Any, Dict, Optional, Tuple

import server as proxy_server
from proxy import config as _proxy_config, store as _proxy_store
from common.types import ProxyCallerProtocol, SanitizedOAuthStateDict
from common.oauth_store import (
    build_sanitized_oauth_state as _common_build_sanitized_oauth_state,
    read_store_file_locked as read_offline_store_locked,
    record_resource,
    revoke_all_tokens_in_store,
    revoke_client_in_store,
    revoke_token_by_id_in_store,
    sanitize_client_records as _sanitize_client_records,
    sanitize_pending_records as _sanitize_pending_records,
    sanitize_token_records as _sanitize_token_records,
    token_id,
    token_preview,
    write_store_file_locked as write_offline_store_locked,
)

ProxyCaller = ProxyCallerProtocol


def build_sanitized_oauth_state_from_store(
    conf_dir: str,
    store_path: str,
    *,
    now: Optional[float] = None,
    refresh_ttl: Optional[int] = None,
) -> SanitizedOAuthStateDict:
    """Read store.json under store_file_lock and return sanitized OAuth state."""
    effective_refresh_ttl = (
        int(getattr(proxy_server, "REFRESH_TTL", _proxy_config.REFRESH_TTL))
        if refresh_ttl is None
        else int(refresh_ttl)
    )
    lock_fn = getattr(proxy_server, "store_file_lock", _proxy_store.store_file_lock)
    with lock_fn(conf_dir):
        data = read_offline_store_locked(store_path)
    state: SanitizedOAuthStateDict = _common_build_sanitized_oauth_state(
        data,
        now=now,
        refresh_ttl=effective_refresh_ttl,
    )
    state["source"] = "offline_store"
    return state


def _proxy_auth_error_response(status: int, data: Any) -> Tuple[int, Dict[str, Any]]:
    """Build structured 502 response when local Proxy rejects Admin's X-Bridge-Token."""
    upstream_detail = ""
    if isinstance(data, dict):
        raw_detail = data.get("detail") or data.get("error_description") or data.get("error")
        if isinstance(raw_detail, str):
            upstream_detail = raw_detail.strip()
    detail = (
        f"Proxy rejected internal authentication (HTTP {status}): {upstream_detail}"
        if upstream_detail
        else f"Proxy rejected internal authentication (HTTP {status})."
    )
    return 502, {
        "error": "proxy_auth_error",
        "upstream_status": int(status),
        "proxy_reachable": True,
        "detail": detail,
        "hint": (
            "Verify MCP_BRIDGE_TOKEN or bridge_token parity between Proxy, Bridge, and Admin "
            "(check Readiness & Doctor)."
        ),
    }


def get_oauth_state(
    *,
    conf_dir: str,
    store_path: str,
    proxy_caller: ProxyCaller,
) -> Tuple[int, Dict[str, Any]]:
    """Query live proxy for OAuth state, surfacing 401/403 auth errors and falling back offline."""
    status, data, err = proxy_caller("GET", "/internal/oauth/state")
    if err is None and status == 200 and isinstance(data, dict):
        return 200, {
            "pending": data.get("pending", []),
            "clients": data.get("clients", []),
            "tokens": data.get("tokens", []),
            "source": "proxy",
            "proxy_reachable": True,
        }
    if err is None and status in (401, 403):
        return _proxy_auth_error_response(status, data)
    try:
        offline = build_sanitized_oauth_state_from_store(conf_dir, store_path)
    except Exception as exc:
        return 500, {"error": "store_read_error", "detail": str(exc)}
    offline["proxy_reachable"] = False
    if err:
        offline["proxy_error"] = err
    elif status is not None:
        offline["proxy_error"] = f"HTTP {status}"
    return 200, dict(offline)


def _normalize_proxy_oauth_error(status: int, data: Any) -> Tuple[int, Dict[str, Any]]:
    """Preserve Proxy OAuth error_description as detail and attach OAuth-appropriate hints."""
    if not isinstance(data, dict):
        return status, {"error": "upstream_error"}
    payload = dict(data)
    if status >= 400:
        err_desc = payload.get("error_description")
        if (
            (not isinstance(payload.get("detail"), str) or not payload["detail"].strip())
            and isinstance(err_desc, str)
            and err_desc.strip()
        ):
            payload["detail"] = err_desc.strip()
        if (
            payload.get("error") == "invalid_target"
            and (not isinstance(payload.get("hint"), str) or not payload["hint"].strip())
        ):
            payload["hint"] = (
                "Verify the requested MCP server or virtual bundle exists and is enabled, then retry."
            )
    return status, payload


def pending_action(
    request_id: str,
    action: str,
    *,
    proxy_caller: ProxyCaller,
) -> Tuple[int, Dict[str, Any]]:
    """Approve or deny a pending OAuth authorization request via the live proxy."""
    safe_id = urllib.parse.quote(request_id, safe="")
    status, data, err = proxy_caller(
        "POST", f"/internal/oauth/pending/{safe_id}/{action}", body=b"{}"
    )
    if err is not None:
        return 503, {
            "error": "proxy_unreachable",
            "detail": f"Cannot {action} pending request while proxy is offline: {err}",
        }
    if status in (401, 403):
        return _proxy_auth_error_response(status, data)
    return _normalize_proxy_oauth_error(status or 502, data)


def revoke_client(
    client_id: str,
    *,
    conf_dir: str,
    store_path: str,
    proxy_caller: ProxyCaller,
) -> Tuple[int, Dict[str, Any]]:
    """Revoke a client via live proxy, falling back to cascading offline store deletion."""
    safe_id = urllib.parse.quote(client_id, safe="")
    status, data, err = proxy_caller(
        "POST", f"/internal/oauth/clients/{safe_id}/revoke", body=b"{}"
    )
    if err is None and status is not None:
        if status in (401, 403):
            return _proxy_auth_error_response(status, data)
        if status >= 400:
            return _normalize_proxy_oauth_error(status, data)
        payload = data if isinstance(data, dict) else {"ok": status == 200}
        if status == 200:
            payload["source"] = "proxy"
        return status, payload

    try:
        lock_fn = getattr(proxy_server, "store_file_lock", _proxy_store.store_file_lock)
        with lock_fn(conf_dir):
            store = read_offline_store_locked(store_path)
            counts = revoke_client_in_store(store, client_id)
            if counts is None:
                return 404, {"error": "not_found", "detail": "client not found"}
            write_offline_store_locked(store_path, store)
        return 200, {
            "ok": True,
            "client_id": client_id,
            "revoked": counts,
            "source": "offline_store",
        }
    except Exception as exc:
        return 500, {"error": "store_write_error", "detail": str(exc)}


def _revoke_tokens_offline(
    conf_dir: str,
    store_path: str,
    *,
    revoke_all: bool,
    token_id_str: Optional[str],
) -> Tuple[int, Dict[str, Any]]:
    lock_fn = getattr(proxy_server, "store_file_lock", _proxy_store.store_file_lock)
    with lock_fn(conf_dir):
        store = read_offline_store_locked(store_path)
        if revoke_all:
            counts = revoke_all_tokens_in_store(store)
            write_offline_store_locked(store_path, store)
            return 200, {
                "ok": True,
                "revoked_all": True,
                "revoked": counts,
                "source": "offline_store",
            }

        target_id = str(token_id_str).strip()
        found_type = revoke_token_by_id_in_store(store, target_id)
        if found_type is None:
            return 404, {"error": "not_found", "detail": "token not found"}
        write_offline_store_locked(store_path, store)
        return 200, {
            "ok": True,
            "token_id": target_id,
            "type": found_type,
            "source": "offline_store",
        }


def revoke_tokens(
    body: Any,
    *,
    conf_dir: str,
    store_path: str,
    proxy_caller: ProxyCaller,
) -> Tuple[int, Dict[str, Any]]:
    """Revoke one or all OAuth tokens via live proxy or offline store.json."""
    if not isinstance(body, dict):
        return 400, {"error": "invalid_request"}
    revoke_all = body.get("all") is True
    target_token_id = body.get("token_id")
    if not revoke_all and (not isinstance(target_token_id, str) or not target_token_id.strip()):
        return 400, {
            "error": "invalid_request",
            "detail": "Provide 'all': true or 'token_id'",
        }

    req_bytes = json.dumps(body).encode("utf-8")
    status, data, call_err = proxy_caller(
        "POST", "/internal/oauth/tokens/revoke", body=req_bytes
    )
    if call_err is None and status is not None:
        if status in (401, 403):
            return _proxy_auth_error_response(status, data)
        if status >= 400:
            return _normalize_proxy_oauth_error(status, data)
        payload = data if isinstance(data, dict) else {"ok": status == 200}
        if status == 200:
            payload["source"] = "proxy"
        return status, payload

    try:
        return _revoke_tokens_offline(
            conf_dir,
            store_path,
            revoke_all=revoke_all,
            token_id_str=target_token_id,
        )
    except Exception as exc:
        return 500, {"error": "store_write_error", "detail": str(exc)}


__all__ = [
    "ProxyCaller",
    "_sanitize_client_records",
    "_sanitize_pending_records",
    "_sanitize_token_records",
    "build_sanitized_oauth_state_from_store",
    "get_oauth_state",
    "pending_action",
    "read_offline_store_locked",
    "record_resource",
    "revoke_client",
    "revoke_tokens",
    "token_id",
    "token_preview",
    "write_offline_store_locked",
]
