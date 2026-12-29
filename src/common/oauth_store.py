"""Canonical OAuth store sanitization, validation, and revocation helpers.

Shared by both ``src/proxy/store.py`` (live proxy internal API) and
``src/admin_pkg/oauth_service.py`` (offline ``store.json`` fallback) so token
hashing, preview formatting, ``REFRESH_TTL == 0`` handling, and cascading
revocation stay strictly identical.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
from typing import Any, Dict, List, Mapping, Optional, Tuple, TypeVar

from .files import atomic_write_json, write_secret_file
from .net import ct_eq
from .types import (
    OAuthClientRecord,
    OAuthPendingRecord,
    OAuthStoreDict,
    OAuthTokenRecord,
    SanitizedClientDict,
    SanitizedOAuthStateDict,
    SanitizedPendingDict,
    SanitizedTokenDict,
)

STORE_BUCKETS: Tuple[str, ...] = ("clients", "codes", "access", "refresh", "pending")
MAX_REVOKED_CLIENTS: int = 1000
_RecordT = TypeVar("_RecordT", bound=Mapping[str, Any])


def token_id(kind: str, raw_token: Any) -> str:
    """Compute a stable non-reversible identifier for an access or refresh token."""
    prefix = "at" if kind == "access" else "rt"
    digest = hashlib.sha256(str(raw_token).encode("utf-8")).hexdigest()[:24]
    return f"{prefix}_{digest}"


def token_preview(raw_token: Any) -> str:
    """Return a masked display preview of a token without exposing its secret."""
    tok = str(raw_token or "")
    if len(tok) > 16:
        return f"{tok[:10]}...{tok[-4:]}"
    if len(tok) > 6:
        return f"{tok[:4]}..."
    return "***"


def record_resource(
    rec: Mapping[str, Any],
    *,
    default_resource: Optional[str] = None,
) -> str:
    """Resolve canonical MCP resource label for a token or pending record."""
    res = rec.get("resource")
    if isinstance(res, str) and res.strip():
        return res.strip()
    sid = rec.get("server_id")
    if isinstance(sid, str) and sid.strip():
        return f"/mcp/{sid.strip()}"
    if default_resource is not None:
        return default_resource
    return "/mcp"


def empty_store() -> OAuthStoreDict:
    """Return a fresh empty OAuth store dictionary."""
    return {
        "clients": {},
        "codes": {},
        "access": {},
        "refresh": {},
        "pending": {},
    }


def read_store_file_locked(store_path: str) -> OAuthStoreDict:
    """Read and validate ``store.json`` (caller must hold the store file lock)."""
    if not os.path.exists(store_path):
        return empty_store()
    with open(store_path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        raise ValueError("store.json root is not an object")
    for bucket in STORE_BUCKETS:
        val = data.setdefault(bucket, {})
        if not isinstance(val, dict):
            raise ValueError(f"store.json bucket '{bucket}' is not an object")
    if "revoked_clients" in data and not isinstance(data["revoked_clients"], dict):
        raise ValueError("store.json bucket 'revoked_clients' is not an object")
    store: OAuthStoreDict = {
        "clients": data["clients"],
        "codes": data["codes"],
        "access": data["access"],
        "refresh": data["refresh"],
        "pending": data["pending"],
    }
    if "revoked_clients" in data:
        store["revoked_clients"] = data["revoked_clients"]
    return store


def write_store_file_locked(store_path: str, data: Mapping[str, Any]) -> None:
    """Atomically persist ``store.json`` with 0600 permissions (caller holds lock)."""
    atomic_write_json(
        store_path,
        data,
        retries=5,
        writer=write_secret_file,
    )


def sanitize_pending_records(
    pending_map: Mapping[str, OAuthPendingRecord],
    now: float,
    *,
    default_resource: Optional[str] = None,
) -> List[SanitizedPendingDict]:
    """Return active, non-expired pending OAuth authorization requests."""
    pending_out: List[SanitizedPendingDict] = []
    for req_id, rec in pending_map.items():
        if not isinstance(rec, dict):
            continue
        if rec.get("expires_at", 0) < now or rec.get("status") != "pending":
            continue
        pending_out.append({
            "request_id": str(req_id),
            "client_id": str(rec.get("client_id", "")),
            "client_name": str(rec.get("client_name", "")),
            "redirect_uri": str(rec.get("redirect_uri", "")),
            "redirect_host_trusted": bool(rec.get("redirect_host_trusted", False)),
            "scope": str(rec.get("scope", "")),
            "resource": record_resource(rec, default_resource=default_resource),
            "code_challenge_method": str(rec.get("code_challenge_method", "S256")),
            "created_at": rec.get("created_at", 0),
            "expires_at": rec.get("expires_at", 0),
            "status": str(rec.get("status", "pending")),
        })
    pending_out.sort(key=lambda item: item.get("created_at", 0), reverse=True)
    return pending_out


def sanitize_client_records(clients_map: Mapping[str, OAuthClientRecord]) -> List[SanitizedClientDict]:
    """Return sanitized registered OAuth client summaries (never exposing secrets)."""
    clients_out: List[SanitizedClientDict] = []
    for cid, cli in clients_map.items():
        if not isinstance(cli, dict):
            continue
        clients_out.append({
            "client_id": str(cid),
            "client_name": str(cli.get("name", "")),
            "auth_method": str(cli.get("auth_method", "client_secret_post")),
            "redirect_uris": list(cli.get("redirect_uris", [])),
            "has_secret": bool((cli.get("secret") or "").strip()),
            "created_at": cli.get("created", 0),
        })
    clients_out.sort(key=lambda item: item.get("created_at", 0), reverse=True)
    return clients_out


def sanitize_token_records(
    access_map: Mapping[str, OAuthTokenRecord],
    refresh_map: Mapping[str, OAuthTokenRecord],
    now: float,
    *,
    refresh_ttl: int = 0,
    default_resource: Optional[str] = None,
) -> List[SanitizedTokenDict]:
    """Return active sanitized access & refresh token metadata with REFRESH_TTL == 0 guard."""
    tokens_out: List[SanitizedTokenDict] = []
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
            "client_id": str(rec.get("client_id", "")),
            "scope": str(rec.get("scope", "")),
            "resource": record_resource(rec, default_resource=default_resource),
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
            or (refresh_ttl == 0 and exp > now + 50 * 365 * 86400)
        )
        if not is_non_expiring and exp < now:
            continue
        tokens_out.append({
            "token_id": token_id("refresh", raw_tok),
            "token_preview": token_preview(raw_tok),
            "type": "refresh",
            "client_id": str(rec.get("client_id", "")),
            "scope": str(rec.get("scope", "")),
            "resource": record_resource(rec, default_resource=default_resource),
            "created_at": rec.get("created", 0),
            "expires_at": 0 if is_non_expiring else exp,
            "non_expiring": is_non_expiring,
        })
    tokens_out.sort(key=lambda item: item.get("created_at", 0), reverse=True)
    return tokens_out


def build_sanitized_oauth_state(
    data: Mapping[str, Any],
    *,
    now: Optional[float] = None,
    refresh_ttl: int = 0,
    default_resource: Optional[str] = None,
) -> SanitizedOAuthStateDict:
    """Build sanitized ``pending`` / ``clients`` / ``tokens`` snapshot from store data."""
    ts = time.time() if now is None else float(now)
    return {
        "pending": sanitize_pending_records(
            data.get("pending", {}),
            ts,
            default_resource=default_resource,
        ),
        "clients": sanitize_client_records(data.get("clients", {})),
        "tokens": sanitize_token_records(
            data.get("access", {}),
            data.get("refresh", {}),
            ts,
            refresh_ttl=refresh_ttl,
            default_resource=default_resource,
        ),
    }


def is_client_revoked(data: Mapping[str, Any], client_id: str) -> bool:
    """Return True if ``client_id`` has been explicitly revoked or invalidated."""
    if not client_id:
        return False
    revoked = data.get("revoked_clients")
    return isinstance(revoked, Mapping) and client_id in revoked


def record_client_revoked(
    data: OAuthStoreDict,
    client_id: str,
    *,
    now: Optional[float] = None,
) -> None:
    """Record ``client_id`` in bounded revocation history so auto-restore cannot resurrect it."""
    if not client_id:
        return
    revoked = data.get("revoked_clients")
    if not isinstance(revoked, dict):
        revoked = {}
        data["revoked_clients"] = revoked
    ts = int(time.time() if now is None else now)
    revoked[client_id] = ts
    if len(revoked) > MAX_REVOKED_CLIENTS:
        ordered = sorted(
            (int(v) if isinstance(v, (int, float)) else 0, idx, cid)
            for idx, (cid, v) in enumerate(revoked.items())
        )
        while len(revoked) > MAX_REVOKED_CLIENTS and ordered:
            _, _, old_cid = ordered.pop(0)
            revoked.pop(old_cid, None)


def _delete_client_records(bucket_map: Dict[str, _RecordT], client_id: str) -> int:
    keys = [
        k
        for k, v in bucket_map.items()
        if isinstance(v, dict) and v.get("client_id") == client_id
    ]
    for k in keys:
        del bucket_map[k]
    return len(keys)


def revoke_client_in_store(
    data: OAuthStoreDict,
    client_id: str,
) -> Optional[Dict[str, int]]:
    """Remove ``client_id``, record revocation history, and cascade-delete associated records."""
    clients = data.get("clients", {})
    if not isinstance(clients, dict) or client_id not in clients:
        return None
    del clients[client_id]
    record_client_revoked(data, client_id)
    return {
        "codes": _delete_client_records(data.setdefault("codes", {}), client_id),
        "access": _delete_client_records(data.setdefault("access", {}), client_id),
        "refresh": _delete_client_records(data.setdefault("refresh", {}), client_id),
        "pending": _delete_client_records(data.setdefault("pending", {}), client_id),
    }


def revoke_all_tokens_in_store(data: OAuthStoreDict) -> Dict[str, int]:
    """Clear all codes, access tokens, and refresh tokens from store data."""
    counts: Dict[str, int] = {
        "codes": len(data.get("codes", {})),
        "access": len(data.get("access", {})),
        "refresh": len(data.get("refresh", {})),
    }
    data["codes"] = {}
    data["access"] = {}
    data["refresh"] = {}
    return counts


def _pop_matching_token(
    kind: str,
    bucket_map: Optional[Dict[str, OAuthTokenRecord]],
    target_token_id: str,
) -> bool:
    if not isinstance(bucket_map, dict):
        return False
    for raw_tok in bucket_map:
        if ct_eq(token_id(kind, raw_tok), target_token_id):
            del bucket_map[raw_tok]
            return True
    return False


def revoke_token_by_id_in_store(data: OAuthStoreDict, target_token_id: str) -> Optional[str]:
    """Revoke a single access or refresh token by its hashed token_id; return kind or None."""
    if _pop_matching_token("access", data.get("access"), target_token_id):
        return "access"
    if _pop_matching_token("refresh", data.get("refresh"), target_token_id):
        return "refresh"
    return None


__all__ = [
    "MAX_REVOKED_CLIENTS",
    "STORE_BUCKETS",
    "build_sanitized_oauth_state",
    "empty_store",
    "is_client_revoked",
    "read_store_file_locked",
    "record_client_revoked",
    "record_resource",
    "revoke_all_tokens_in_store",
    "revoke_client_in_store",
    "revoke_token_by_id_in_store",
    "sanitize_client_records",
    "sanitize_pending_records",
    "sanitize_token_records",
    "token_id",
    "token_preview",
    "write_store_file_locked",
]
