"""OAuth state inspection and revocation with live proxy and offline store.json fallback."""

from __future__ import annotations

import hashlib
import json
import os
import time
import urllib.parse
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

import server as proxy_server
from common.files import (
    atomic_write_json as _common_atomic_write_json,
    write_secret_file as _write_file_0600,
)
from common.net import ct_eq

ProxyCaller = Callable[..., Tuple[Optional[int], Any, Optional[str]]]


def token_id(kind: str, raw_token: str) -> str:
    """Compute stable non-reversible identifier for an access or refresh token."""
    prefix = "at" if kind == "access" else "rt"
    digest = hashlib.sha256(str(raw_token).encode("utf-8")).hexdigest()[:24]
    return f"{prefix}_{digest}"


def token_preview(raw_token: str) -> str:
    """Return a masked display preview of a token without exposing its secret."""
    tok = str(raw_token or "")
    if len(tok) > 16:
        return f"{tok[:10]}...{tok[-4:]}"
    if len(tok) > 6:
        return f"{tok[:4]}..."
    return "***"


def record_resource(rec: Mapping[str, Any]) -> str:
    """Resolve canonical MCP resource label for a token or pending record."""
    res = rec.get("resource")
    if isinstance(res, str) and res.strip():
        return res.strip()
    sid = rec.get("server_id")
    if isinstance(sid, str) and sid.strip():
        return f"/mcp/{sid.strip()}"
    return "/mcp"


def read_offline_store_locked(store_path: str) -> Dict[str, Any]:
    """Read and validate store.json (caller must hold proxy_server.store_file_lock)."""
    if not os.path.exists(store_path):
        return {"clients": {}, "codes": {}, "access": {}, "refresh": {}, "pending": {}}
    with open(store_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict):
        raise ValueError("store.json root is not an object")
    for bucket in ("clients", "codes", "access", "refresh", "pending"):
        val = data.setdefault(bucket, {})
        if not isinstance(val, dict):
            raise ValueError(f"store.json bucket '{bucket}' is not an object")
    return data


def write_offline_store_locked(store_path: str, data: Mapping[str, Any]) -> None:
    """Atomically persist store.json with 0600 permissions (caller must hold store_file_lock)."""
    _common_atomic_write_json(
        store_path,
        data,
        retries=5,
        writer=_write_file_0600,
    )


def _sanitize_pending_records(pending_map: Mapping[str, Any], now: float) -> List[Dict[str, Any]]:
    pending_out: List[Dict[str, Any]] = []
    for req_id, rec in pending_map.items():
        if not isinstance(rec, dict):
            continue
        if rec.get("expires_at", 0) < now or rec.get("status") != "pending":
            continue
        pending_out.append({
            "request_id": req_id,
            "client_id": rec.get("client_id", ""),
            "client_name": rec.get("client_name", ""),
            "redirect_uri": rec.get("redirect_uri", ""),
            "redirect_host_trusted": bool(rec.get("redirect_host_trusted", False)),
            "scope": rec.get("scope", ""),
            "resource": record_resource(rec),
            "code_challenge_method": rec.get("code_challenge_method", "S256"),
            "created_at": rec.get("created_at", 0),
            "expires_at": rec.get("expires_at", 0),
            "status": rec.get("status", "pending"),
        })
    pending_out.sort(key=lambda item: item.get("created_at", 0), reverse=True)
    return pending_out


def _sanitize_client_records(clients_map: Mapping[str, Any]) -> List[Dict[str, Any]]:
    clients_out: List[Dict[str, Any]] = []
    for cid, cli in clients_map.items():
        if not isinstance(cli, dict):
            continue
        clients_out.append({
            "client_id": cid,
            "client_name": cli.get("name", ""),
            "auth_method": cli.get("auth_method", "client_secret_post"),
            "redirect_uris": list(cli.get("redirect_uris", [])),
            "has_secret": bool((cli.get("secret") or "").strip()),
            "created_at": cli.get("created", 0),
        })
    clients_out.sort(key=lambda item: item.get("created_at", 0), reverse=True)
    return clients_out


def _sanitize_token_records(
    access_map: Mapping[str, Any],
    refresh_map: Mapping[str, Any],
    now: float,
    *,
    refresh_ttl: Optional[int] = None,
) -> List[Dict[str, Any]]:
    effective_refresh_ttl = proxy_server.REFRESH_TTL if refresh_ttl is None else refresh_ttl
    tokens_out: List[Dict[str, Any]] = []
    for raw_tok, rec in access_map.items():
        if not isinstance(rec, dict):
            continue
        exp = rec.get("exp", 0)
        if exp < now:
            continue
        tokens_out.append({
            "token_id": token_id("access", raw_tok),
            "token_preview": token_preview(raw_tok),
            "type": "access",
            "client_id": rec.get("client_id", ""),
            "scope": rec.get("scope", ""),
            "resource": record_resource(rec),
            "created_at": rec.get("created", 0),
            "expires_at": exp,
            "non_expiring": False,
        })
    for raw_tok, rec in refresh_map.items():
        if not isinstance(rec, dict):
            continue
        exp = rec.get("exp", 0)
        is_non_expiring = (
            bool(rec.get("non_expiring"))
            or exp == 0
            or (effective_refresh_ttl == 0 and exp > now + 50 * 365 * 86400)
        )
        if not is_non_expiring and exp < now:
            continue
        tokens_out.append({
            "token_id": token_id("refresh", raw_tok),
            "token_preview": token_preview(raw_tok),
            "type": "refresh",
            "client_id": rec.get("client_id", ""),
            "scope": rec.get("scope", ""),
            "resource": record_resource(rec),
            "created_at": rec.get("created", 0),
            "expires_at": 0 if is_non_expiring else exp,
            "non_expiring": is_non_expiring,
        })
    tokens_out.sort(key=lambda item: item.get("created_at", 0), reverse=True)
    return tokens_out


def build_sanitized_oauth_state_from_store(
    conf_dir: str,
    store_path: str,
    *,
    now: Optional[float] = None,
    refresh_ttl: Optional[int] = None,
) -> Dict[str, Any]:
    """Read store.json under store_file_lock and return sanitized OAuth state."""
    current_ts = time.time() if now is None else float(now)
    with proxy_server.store_file_lock(conf_dir):
        data = read_offline_store_locked(store_path)
    return {
        "pending": _sanitize_pending_records(data.get("pending", {}), current_ts),
        "clients": _sanitize_client_records(data.get("clients", {})),
        "tokens": _sanitize_token_records(
            data.get("access", {}),
            data.get("refresh", {}),
            current_ts,
            refresh_ttl=refresh_ttl,
        ),
        "source": "offline_store",
    }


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
    return 200, offline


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
    return status or 502, data if isinstance(data, dict) else {"error": "upstream_error"}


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
        payload = data if isinstance(data, dict) else {"ok": status == 200}
        if status == 200:
            payload["source"] = "proxy"
        return status, payload

    try:
        with proxy_server.store_file_lock(conf_dir):
            store = read_offline_store_locked(store_path)
            if client_id not in store["clients"]:
                return 404, {"error": "not_found", "detail": "client not found"}
            del store["clients"][client_id]
            counts: Dict[str, int] = {}
            for bucket in ("codes", "access", "refresh", "pending"):
                bmap = store.setdefault(bucket, {})
                keys = [
                    k for k, v in bmap.items()
                    if isinstance(v, dict) and v.get("client_id") == client_id
                ]
                for k in keys:
                    del bmap[k]
                counts[bucket] = len(keys)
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
    with proxy_server.store_file_lock(conf_dir):
        store = read_offline_store_locked(store_path)
        if revoke_all:
            counts = {
                "codes": len(store.get("codes", {})),
                "access": len(store.get("access", {})),
                "refresh": len(store.get("refresh", {})),
            }
            store["codes"] = {}
            store["access"] = {}
            store["refresh"] = {}
            write_offline_store_locked(store_path, store)
            return 200, {
                "ok": True,
                "revoked_all": True,
                "revoked": counts,
                "source": "offline_store",
            }

        target_id = str(token_id_str).strip()
        found_type = None
        for kind in ("access", "refresh"):
            bmap = store.get(kind, {})
            match_key = None
            for raw_tok in bmap:
                if ct_eq(token_id(kind, raw_tok), target_id):
                    match_key = raw_tok
                    break
            if match_key is not None:
                del bmap[match_key]
                found_type = kind
                break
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
