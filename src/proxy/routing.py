"""MCP route resolution, protected resource metadata, scope checks, and bearer auth.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import time
import urllib.parse
from typing import Any, List, Optional, Sequence, Set, Tuple, Type

try:
    import registry as _registry_mod
except ImportError:
    try:
        from .. import registry as _registry_mod  # type: ignore[no-redef]
    except ImportError:
        _registry_mod = None  # type: ignore[assignment]

try:
    from common.net import ct_eq as _ct_eq
except ImportError:
    from ..common.net import ct_eq as _ct_eq  # type: ignore[no-redef]

from . import config, origin as origin_mod, store

_RegistryError: Type[Exception] = (
    _registry_mod.RegistryError if _registry_mod is not None else RuntimeError
)
_SERVER_ID_RE: re.Pattern[str] = (
    _registry_mod.SERVER_ID_RE
    if _registry_mod is not None
    else re.compile(r"\A[a-z0-9][a-z0-9_-]{0,63}\Z")
)
_RESERVED_SERVER_IDS: frozenset[str] = (
    _registry_mod.RESERVED_SERVER_IDS
    if _registry_mod is not None
    else frozenset({
        ".", "..", ".well-known", "well-known", "healthz", "oauth", "mcp",
        "approve", "register", "authorize", "token", "admin", "metrics", "status",
    })
)


_FallbackAuthConfig = origin_mod._FallbackAuthConfig
_FallbackServerSpec = origin_mod._FallbackServerSpec
_FallbackRegistrySnapshot = origin_mod._FallbackRegistrySnapshot


class _McpRoute:
    __slots__ = ("server_id", "is_default", "resource", "metadata_url", "upstream_path", "scopes")

    def __init__(
        self,
        server_id: str,
        is_default: bool,
        resource: str,
        metadata_url: str,
        upstream_path: str,
        scopes: Sequence[str],
    ) -> None:
        self.server_id: str = server_id
        self.is_default: bool = is_default
        self.resource: str = resource
        self.metadata_url: str = metadata_url
        self.upstream_path: str = upstream_path
        self.scopes: Tuple[str, ...] = tuple(scopes)


def _is_valid_server_id(server_id: Any) -> bool:
    if not isinstance(server_id, str) or not server_id:
        return False
    if server_id in _RESERVED_SERVER_IDS or server_id.lower() in _RESERVED_SERVER_IDS:
        return False
    return bool(_SERVER_ID_RE.match(server_id))


def _load_registry_readonly() -> Any:
    reg_mod = config.resolve_attr("_registry_mod", _registry_mod)
    if reg_mod is not None:
        return reg_mod.load_registry(path=str(config.get_setting("REGISTRY_FILE")))
    return _FallbackRegistrySnapshot()


def _resolve_primary_mcp_route(
    path: str,
    base_url: str,
    res_url: str,
) -> Tuple[Optional[_McpRoute], Optional[str]]:
    upstream_cfg = str(config.get_setting("UPSTREAM_PATH"))
    if path == "/mcp":
        snap = _load_registry_readonly()
        if origin_mod.is_aggregate_mode_active(snap):
            return _McpRoute(
                server_id="aggregate",
                is_default=True,
                resource=res_url,
                metadata_url=f"{base_url}/.well-known/oauth-protected-resource",
                upstream_path="/mcp",
                scopes=origin_mod.union_enabled_scopes(snap),
            ), None
        spec = snap.get_default_server()
        upstream_path = (
            upstream_cfg if (snap.synthetic or upstream_cfg != "/mcp") else f"/mcp/{spec.id}"
        )
        return _McpRoute(
            server_id=spec.id, is_default=True, resource=res_url,
            metadata_url=f"{base_url}/.well-known/oauth-protected-resource",
            upstream_path=upstream_path, scopes=spec.auth.scopes,
        ), None
    if path.startswith("/mcp/"):
        server_id = path[len("/mcp/"):]
        if not _is_valid_server_id(server_id):
            return None, "invalid_server_id"
        snap = _load_registry_readonly()
        spec = snap.get_server(server_id, enabled_only=False)
        if spec is not None:
            if not spec.enabled:
                return None, "disabled_server"
            return _McpRoute(
                server_id=spec.id, is_default=False, resource=f"{base_url}/mcp/{spec.id}",
                metadata_url=f"{base_url}/.well-known/oauth-protected-resource/mcp/{spec.id}",
                upstream_path=f"/mcp/{spec.id}", scopes=spec.auth.scopes,
            ), None
        b_scopes, b_reason = origin_mod.resolve_bundle(snap, server_id)
        if b_scopes is not None:
            return _McpRoute(
                server_id=server_id, is_default=False, resource=f"{base_url}/mcp/{server_id}",
                metadata_url=f"{base_url}/.well-known/oauth-protected-resource/mcp/{server_id}",
                upstream_path=f"/mcp/{server_id}", scopes=b_scopes,
            ), None
        return None, b_reason or "unknown_server"
    return None, None


def _resolve_mcp_route_with_reason(
    path: str,
    origin: Optional[origin_mod._RequestOrigin] = None,
) -> Tuple[Optional[_McpRoute], Optional[str]]:
    """Resolve /mcp or /mcp/<id> to (_McpRoute, None) or (None, failure_reason)."""
    if origin is not None and origin.is_subdomain:
        if path == "/mcp" and origin.server_id and origin.upstream_path:
            return _McpRoute(
                server_id=origin.server_id,
                is_default=True,
                resource=origin.default_resource,
                metadata_url=f"{origin.base_url}/.well-known/oauth-protected-resource",
                upstream_path=origin.upstream_path,
                scopes=origin.scopes or config.SCOPES,
            ), None
        if path.startswith("/mcp/"):
            return None, "cross_server_not_allowed"
        return None, None
    base_url = origin.base_url if origin is not None else str(config.get_setting("PUBLIC_BASE"))
    res_url = origin.default_resource if origin is not None else str(config.get_setting("RESOURCE_URL"))
    return _resolve_primary_mcp_route(path, base_url, res_url)


def _resolve_mcp_route(
    path: str,
    origin: Optional[origin_mod._RequestOrigin] = None,
) -> Optional[_McpRoute]:
    """Resolve /mcp or /mcp/<id> to an _McpRoute, or None if invalid/unknown/disabled."""
    route, _ = _resolve_mcp_route_with_reason(path, origin=origin)
    return route


def _call_route_resolver(
    path: str,
    origin: Optional[origin_mod._RequestOrigin] = None,
) -> Optional[_McpRoute]:
    resolver = config.resolve_attr("_resolve_mcp_route", _resolve_mcp_route)
    if origin is None:
        return resolver(path)
    try:
        return resolver(path, origin=origin)
    except TypeError:
        return resolver(path)


def _resolve_protected_resource_route(
    path: str,
    origin: Optional[origin_mod._RequestOrigin] = None,
) -> Optional[_McpRoute]:
    """Resolve RFC 9728 protected-resource metadata paths to an _McpRoute, or None."""
    if path in (
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-protected-resource/mcp",
    ):
        return _call_route_resolver("/mcp", origin=origin)
    prefix = "/.well-known/oauth-protected-resource/mcp/"
    if path.startswith(prefix):
        if origin is not None and origin.is_subdomain:
            return None
        server_id = path[len(prefix):]
        return _call_route_resolver(f"/mcp/{server_id}", origin=origin)
    return None


def _resolve_target_resource(
    raw_resource: Any,
    origin: Optional[origin_mod._RequestOrigin] = None,
) -> Optional[_McpRoute]:
    """Validate and normalize an RFC 8707 resource indicator to an _McpRoute, or None."""
    if raw_resource is None or raw_resource == "":
        return _call_route_resolver("/mcp", origin=origin)
    if not isinstance(raw_resource, str):
        return None
    cleaned = raw_resource.strip()
    if not cleaned:
        return _call_route_resolver("/mcp", origin=origin)
    try:
        u = urllib.parse.urlsplit(cleaned)
        _ = u.port
    except ValueError:
        return None
    if u.scheme.lower() != "https" or u.query or u.fragment or u.username is not None or u.password is not None:
        return None
    norm_path = u.path.rstrip("/")
    target_path = "/mcp" if norm_path in ("", "/mcp") else (norm_path if norm_path.startswith("/mcp/") else "")
    if not target_path:
        return None
    if origin is not None:
        if u.netloc.lower() != urllib.parse.urlsplit(origin.base_url).netloc.lower():
            return None
        return _call_route_resolver(target_path, origin=origin)
    if u.netloc.lower() == urllib.parse.urlsplit(str(config.get_setting("PUBLIC_BASE"))).netloc.lower():
        return _call_route_resolver(target_path)
    if u.port is None and u.hostname and target_path == "/mcp":
        sub_origin = origin_mod.resolve_subdomain_origin(u.hostname)
        if sub_origin is not None:
            return _call_route_resolver("/mcp", origin=sub_origin)
    return None


def _all_supported_scopes() -> List[str]:
    scopes = list(config.SCOPES)
    seen = set(scopes)
    try:
        snap = _load_registry_readonly()
        for spec in snap.list_enabled_servers():
            for s in spec.auth.scopes:
                if s not in seen:
                    seen.add(s)
                    scopes.append(s)
    except _RegistryError:
        pass
    return scopes


def _valid_redirect(uri: Any) -> bool:
    max_len = int(config.get_setting("DCR_MAX_REDIRECT_URI_LEN"))
    if not isinstance(uri, str) or not uri or len(uri) > max_len:
        return False
    if any(c in uri for c in ("#", "\\", ";", ",", "'", '"')):
        return False
    if any(c.isspace() or ord(c) < 0x20 or ord(c) == 0x7F for c in uri):
        return False
    try:
        u = urllib.parse.urlsplit(uri)
        _ = u.port
    except ValueError:
        return False
    if u.fragment or u.username is not None or u.password is not None:
        return False
    if u.scheme == "https" and u.hostname:
        return True
    if u.scheme == "http" and u.hostname in ("localhost", "127.0.0.1", "::1"):
        return True
    return False


def _normalize_scope(
    scope_str: Any,
    allowed_scopes: Optional[Sequence[str]] = None,
) -> Optional[str]:
    if not isinstance(scope_str, str) or not scope_str:
        return None
    if any(c in "\r\n\t\v\f" or ord(c) < 0x20 or ord(c) == 0x7F for c in scope_str):
        return None
    allowed = set(config.SCOPES) if allowed_scopes is None else set(allowed_scopes)
    tokens: List[str] = []
    seen: Set[str] = set()
    for t in scope_str.split(" "):
        if not t:
            continue
        if t not in allowed:
            return None
        if t not in seen:
            seen.add(t)
            tokens.append(t)
    if not tokens:
        return None
    return " ".join(tokens)


def _valid_scope(
    scope_str: Any,
    allowed_scopes: Optional[Sequence[str]] = None,
) -> bool:
    return _normalize_scope(scope_str, allowed_scopes=allowed_scopes) is not None


def _redirect_host(uri: str) -> str:
    try:
        return (urllib.parse.urlsplit(uri).hostname or "").lower()
    except ValueError:
        return ""


def _redirect_trusted(uri: str) -> bool:
    trusted: Set[str] = config.get_setting("TRUSTED_REDIRECT_HOSTS")
    return _redirect_host(uri) in trusted


def _s256(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii", errors="strict")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _bearer_from_headers(headers: Any) -> Optional[str]:
    auth = headers.get("Authorization", "")
    if not auth.lower().startswith("bearer "):
        return None
    return auth[7:].strip() or None


def _parse_scopes(
    scope_str: Any,
    allowed_scopes: Optional[Sequence[str]] = None,
) -> Set[str]:
    if not isinstance(scope_str, str):
        return set()
    allowed = set(config.SCOPES) if allowed_scopes is None else set(allowed_scopes)
    return {t for t in scope_str.split(" ") if t in allowed}


def _check_mcp_auth(
    handler: Any,
    expected_resource: Optional[str] = None,
    allowed_scopes: Optional[Sequence[str]] = None,
) -> Tuple[bool, Optional[str], Set[str], Optional[str]]:
    """Return (ok, client_id_or_master, scopes_set, failure_reason)."""
    token = _bearer_from_headers(handler.headers)
    if not token:
        return False, None, set(), "missing_token"
    target_resource = (
        str(config.get_setting("RESOURCE_URL"))
        if expected_resource is None
        else expected_resource.rstrip("/")
    )
    try:
        master = store._read_secret(str(config.get_setting("MASTER_BEARER_FILE")))
    except FileNotFoundError:
        master = ""
    if master and _ct_eq(token, master):
        master_scopes = set(config.SCOPES)
        if allowed_scopes:
            master_scopes |= set(allowed_scopes)
        return True, "master", master_scopes, None
    with store._lock:
        data = store._load_store_readonly()
        rec = data["access"].get(token)
        if rec is None:
            return False, None, set(), "invalid_token"
        if rec.get("exp", 0) < time.time():
            return False, None, set(), "token_expired"
        if store._record_resource(rec) != target_resource:
            return False, None, set(), "wrong_resource"
        return (
            True,
            rec.get("client_id", "?"),
            _parse_scopes(rec.get("scope", ""), allowed_scopes=allowed_scopes),
            None,
        )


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
    if allowed_scopes is not None:
        allowed_set = set(allowed_scopes)
        if not (allowed_set & {"mcp:read", "mcp:write"}):
            if not (scopes & allowed_set):
                return allowed_scopes[0] if allowed_scopes else "mcp:read"
            return None
    if not scopes or not (scopes & {"mcp:read", "mcp:write"}):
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
