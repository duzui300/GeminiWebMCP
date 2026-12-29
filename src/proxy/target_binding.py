"""Target identity binding and custom upstream path joining helpers.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import json
from typing import Any, Dict, Mapping, Optional, Sequence, Set, Tuple, TypeVar

from common.types import OAuthPendingRecord, OAuthTokenRecord

from . import config

_BindableRecordT = TypeVar("_BindableRecordT", OAuthTokenRecord, OAuthPendingRecord, Dict[str, Any])


def normalize_upstream_base(base_path: Optional[str]) -> str:
    """Normalize configured UPSTREAM_PATH to a clean leading-slash path without trailing slash."""
    raw = (base_path or "/mcp").strip() or "/mcp"
    if not raw.startswith("/"):
        raw = "/" + raw
    norm = raw.rstrip("/")
    return norm if norm else "/"


def join_upstream_path(base_path: Optional[str], *segments: str) -> str:
    """Join configured UPSTREAM_PATH with optional target ID segments."""
    base = normalize_upstream_base(base_path)
    cleaned = [s.strip("/") for s in segments if isinstance(s, str) and s.strip("/")]
    if not cleaned:
        return base
    if base == "/":
        return "/" + "/".join(cleaned)
    return base + "/" + "/".join(cleaned)


def target_binding_from_route(route: Any) -> Dict[str, Any]:
    """Extract canonical target binding fields from an _McpRoute."""
    server_id = str(getattr(route, "server_id", "") or "")
    target_kind = str(getattr(route, "target_kind", "server") or "server")
    raw_members = getattr(route, "target_members", None)
    if raw_members:
        members = sorted({str(m) for m in raw_members if isinstance(m, str) and m})
    elif target_kind == "server" and server_id:
        members = [server_id]
    else:
        members = []
    return {
        "server_id": server_id,
        "target_kind": target_kind,
        "target_members": members,
    }


def target_binding_from_record(rec: Any) -> Optional[Dict[str, Any]]:
    """Extract persisted target binding from a store record, or None for legacy records."""
    if not isinstance(rec, Mapping):
        return None
    has_kind = "target_kind" in rec and rec.get("target_kind") is not None
    has_sid = "server_id" in rec and rec.get("server_id") is not None
    has_members = "target_members" in rec and rec.get("target_members") is not None
    if not (has_kind or has_sid or has_members):
        return None
    out: Dict[str, Any] = {}
    if has_sid:
        out["server_id"] = str(rec["server_id"])
    if has_kind:
        out["target_kind"] = str(rec["target_kind"])
    if has_members:
        raw_m = rec["target_members"]
        if isinstance(raw_m, (list, tuple)):
            out["target_members"] = sorted({str(m) for m in raw_m if isinstance(m, str) and m})
        else:
            out["target_members"] = []
    return out


def apply_target_binding(
    record: _BindableRecordT,
    binding: Optional[Mapping[str, Any]],
) -> _BindableRecordT:
    """Copy target binding fields onto a store record dict and return it."""
    if not binding:
        return record
    if binding.get("server_id"):
        record["server_id"] = str(binding["server_id"])
    if binding.get("target_kind"):
        record["target_kind"] = str(binding["target_kind"])
    if "target_members" in binding and binding["target_members"] is not None:
        raw_m = binding["target_members"]
        if isinstance(raw_m, (list, tuple)):
            record["target_members"] = sorted({str(m) for m in raw_m if isinstance(m, str) and m})
    return record


def _route_members_tuple(route: Any) -> Tuple[str, ...]:
    raw_members = getattr(route, "target_members", None)
    if raw_members:
        return tuple(sorted({str(m) for m in raw_members if isinstance(m, str) and m}))
    sid = str(getattr(route, "server_id", "") or "")
    kind = str(getattr(route, "target_kind", "server") or "server")
    return (sid,) if (kind == "server" and sid) else ()


def record_matches_route(rec: Any, route: Any) -> bool:
    """Return True if a store record's bound target identity matches *route* without escalation."""
    binding = target_binding_from_record(rec)
    if binding is None:
        return True  # Backwards compatibility for pre-upgrade legacy records without target binding
    route_sid = str(getattr(route, "server_id", "") or "")
    route_kind = str(getattr(route, "target_kind", "server") or "server")
    if "server_id" in binding and binding["server_id"] != route_sid:
        return False
    if "target_kind" in binding and binding["target_kind"] != route_kind:
        return False
    if "target_members" in binding:
        approved = set(binding["target_members"])
        current = set(_route_members_tuple(route))
        if not current or not current.issubset(approved):
            return False
    return True


def _has_non_identity_encoding(headers: Any) -> bool:
    if headers is None:
        return False
    if hasattr(headers, "get_all"):
        ce_vals = headers.get_all("Content-Encoding") or []
    else:
        ce_vals = [
            v for k, v in headers.items()
            if isinstance(k, str) and k.lower() == "content-encoding"
        ]
    encodings = [
        tok.strip().lower()
        for hdr in ce_vals
        for tok in str(hdr).split(",")
        if tok.strip()
    ]
    return any(enc != "identity" for enc in encodings)


def _check_jsonrpc_read_only(body_bytes: bytes) -> Optional[str]:
    if not body_bytes:
        return None
    try:
        payload = json.loads(body_bytes.decode("utf-8-sig"))
    except (ValueError, UnicodeDecodeError, RecursionError):
        return "mcp:write"
    if isinstance(payload, dict):
        messages = [payload]
    elif isinstance(payload, list):
        messages = payload
    else:
        return "mcp:write"
    for msg in messages:
        if not isinstance(msg, dict):
            return "mcp:write"
        if "method" not in msg:
            continue
        rpc_method = msg["method"]
        if not isinstance(rpc_method, str) or rpc_method not in config.MCP_READ_ONLY_METHODS:
            return "mcp:write"
    return None


def _mcp_scope_error(
    method: str,
    body_bytes: bytes,
    scopes: Set[str],
    headers: Any = None,
    allowed_scopes: Optional[Sequence[str]] = None,
) -> Optional[str]:
    """Return required scope string if scopes are insufficient, else None."""
    default_set = {"mcp:read", "mcp:write"}
    if allowed_scopes is not None:
        custom_required = [s for s in allowed_scopes if s not in default_set]
        for req_custom in custom_required:
            if req_custom not in scopes:
                return req_custom
        if not (set(allowed_scopes) & default_set):
            return None
    if not scopes or not (scopes & default_set):
        return "mcp:read"
    if method in ("GET", "HEAD"):
        return None
    if method != "POST":
        return None if "mcp:write" in scopes else "mcp:write"
    if "mcp:write" in scopes:
        return None
    if _has_non_identity_encoding(headers):
        return "mcp:write"
    return _check_jsonrpc_read_only(body_bytes)
