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

from . import config, store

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


class _FallbackAuthConfig:
    __slots__ = ("scopes",)

    def __init__(self, scopes: Sequence[str]) -> None:
        self.scopes: Tuple[str, ...] = tuple(scopes)


class _FallbackServerSpec:
    __slots__ = ("id", "enabled", "auth", "synthetic")

    def __init__(self, server_id: str, scopes: Sequence[str]) -> None:
        self.id: str = server_id
        self.enabled: bool = True
        self.auth: _FallbackAuthConfig = _FallbackAuthConfig(scopes)
        self.synthetic: bool = True


class _FallbackRegistrySnapshot:
    """Single-server fallback snapshot used when registry.py is unavailable."""

    def __init__(self) -> None:
        self.default_server: str = "default"
        self.synthetic: bool = True
        self._default_spec: _FallbackServerSpec = _FallbackServerSpec("default", config.SCOPES)
        self.servers: dict[str, _FallbackServerSpec] = {"default": self._default_spec}

    def get_server(
        self,
        server_id: str,
        *,
        enabled_only: bool = False,
    ) -> Optional[_FallbackServerSpec]:
        spec = self.servers.get(server_id)
        if spec is None or (enabled_only and not spec.enabled):
            return None
        return spec

    def get_default_server(self) -> _FallbackServerSpec:
        return self._default_spec

    def list_enabled_servers(self) -> Tuple[_FallbackServerSpec, ...]:
        return (self._default_spec,)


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


def _resolve_mcp_route(path: str) -> Optional[_McpRoute]:
    """Resolve /mcp or /mcp/<id> to an _McpRoute, or None if invalid/unknown/disabled."""
    public_base = str(config.get_setting("PUBLIC_BASE"))
    resource_url = str(config.get_setting("RESOURCE_URL"))
    upstream_cfg = str(config.get_setting("UPSTREAM_PATH"))
    if path == "/mcp":
        snap = _load_registry_readonly()
        spec = snap.get_default_server()
        upstream_path = (
            upstream_cfg
            if (snap.synthetic or upstream_cfg != "/mcp")
            else f"/mcp/{spec.id}"
        )
        return _McpRoute(
            server_id=spec.id,
            is_default=True,
            resource=resource_url,
            metadata_url=f"{public_base}/.well-known/oauth-protected-resource",
            upstream_path=upstream_path,
            scopes=spec.auth.scopes,
        )
    if path.startswith("/mcp/"):
        server_id = path[len("/mcp/"):]
        if not _is_valid_server_id(server_id):
            return None
        snap = _load_registry_readonly()
        spec = snap.get_server(server_id, enabled_only=True)
        if spec is None:
            return None
        return _McpRoute(
            server_id=spec.id,
            is_default=False,
            resource=f"{public_base}/mcp/{spec.id}",
            metadata_url=f"{public_base}/.well-known/oauth-protected-resource/mcp/{spec.id}",
            upstream_path=f"/mcp/{spec.id}",
            scopes=spec.auth.scopes,
        )
    return None


def _resolve_protected_resource_route(path: str) -> Optional[_McpRoute]:
    """Resolve RFC 9728 protected-resource metadata paths to an _McpRoute, or None."""
    resolver = config.resolve_attr("_resolve_mcp_route", _resolve_mcp_route)
    if path in (
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-protected-resource/mcp",
    ):
        return resolver("/mcp")
    prefix = "/.well-known/oauth-protected-resource/mcp/"
    if path.startswith(prefix):
        server_id = path[len(prefix):]
        return resolver(f"/mcp/{server_id}")
    return None


def _resolve_target_resource(raw_resource: Any) -> Optional[_McpRoute]:
    """Validate and normalize an RFC 8707 resource indicator to an _McpRoute, or None."""
    resolver = config.resolve_attr("_resolve_mcp_route", _resolve_mcp_route)
    if raw_resource is None or raw_resource == "":
        return resolver("/mcp")
    if not isinstance(raw_resource, str):
        return None
    cleaned = raw_resource.strip()
    if not cleaned:
        return resolver("/mcp")
    try:
        u = urllib.parse.urlsplit(cleaned)
        _ = u.port
    except ValueError:
        return None
    if (
        u.scheme.lower() != "https"
        or u.query
        or u.fragment
        or u.username is not None
        or u.password is not None
    ):
        return None
    pub = urllib.parse.urlsplit(str(config.get_setting("PUBLIC_BASE")))
    if u.netloc.lower() != pub.netloc.lower():
        return None
    norm_path = u.path.rstrip("/")
    if norm_path in ("", "/mcp"):
        return resolver("/mcp")
    if norm_path.startswith("/mcp/"):
        return resolver(norm_path)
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
) -> Tuple[bool, Optional[str], Set[str]]:
    """Return (ok, client_id_or_master, scopes_set)."""
    token = _bearer_from_headers(handler.headers)
    if not token:
        return False, None, set()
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
        return True, "master", master_scopes
    with store._lock:
        data = store._load_store_readonly()
        rec = data["access"].get(token)
        if rec and rec.get("exp", 0) >= time.time():
            if store._record_resource(rec) != target_resource:
                return False, None, set()
            return (
                True,
                rec.get("client_id", "?"),
                _parse_scopes(rec.get("scope", ""), allowed_scopes=allowed_scopes),
            )
    return False, None, set()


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
