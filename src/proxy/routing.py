"""MCP route resolution, protected resource metadata, scope checks, and bearer auth.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import base64
import hashlib
import time
import urllib.parse
from typing import Any, List, Optional, Sequence, Set, Tuple, cast

from common.net import ct_eq as _ct_eq
from common.types import (
    AuthConfigLike,
    ProxyHandlerProtocol,
    RegistrySnapshotLike,
    ServerSpecLike,
)

from . import config, origin as origin_mod, registry_loader, runtime_state, store, target_binding
from .registry_loader import (
    _FallbackAuthConfig,
    _FallbackRegistrySnapshot,
    _FallbackServerSpec,
    _RESERVED_SERVER_IDS,
    _RegistryError,
    _SERVER_ID_RE,
    _is_valid_server_id,
    _load_registry_readonly,
    _registry_mod,
)


class _McpRoute:
    __slots__ = (
        "server_id", "is_default", "resource", "metadata_url",
        "upstream_path", "scopes", "target_kind", "target_members",
    )

    def __init__(
        self,
        server_id: str,
        is_default: bool,
        resource: str,
        metadata_url: str,
        upstream_path: str,
        scopes: Sequence[str],
        target_kind: str = "server",
        target_members: Optional[Sequence[str]] = None,
    ) -> None:
        self.server_id: str = server_id
        self.is_default: bool = is_default
        self.resource: str = resource
        self.metadata_url: str = metadata_url
        self.upstream_path: str = upstream_path
        self.scopes: Tuple[str, ...] = tuple(scopes)
        self.target_kind: str = target_kind
        if target_members is not None:
            self.target_members: Tuple[str, ...] = tuple(sorted(set(target_members)))
        elif target_kind == "server" and server_id:
            self.target_members = (server_id,)
        else:
            self.target_members = ()


def _call_load_registry(cfg: Optional[config.ProxyConfig]) -> RegistrySnapshotLike:
    if _load_registry_readonly is registry_loader._load_registry_readonly:
        return cast(RegistrySnapshotLike, _load_registry_readonly(cfg=cfg))
    return cast(RegistrySnapshotLike, _load_registry_readonly())


def _resolve_primary_mcp_route(
    path: str,
    base_url: str,
    res_url: str,
    *,
    cfg: Optional[config.ProxyConfig] = None,
) -> Tuple[Optional[_McpRoute], Optional[str]]:
    active = config.resolve_config(cfg)
    upstream_cfg = active.upstream_path or "/mcp"
    if path == "/mcp":
        snap: RegistrySnapshotLike = _call_load_registry(active)
        if origin_mod.is_aggregate_mode_active(snap, cfg=active):
            members = tuple(sorted(spec.id for spec in snap.list_enabled_servers()))
            return _McpRoute(
                server_id="aggregate", is_default=True, resource=res_url,
                metadata_url=f"{base_url}/.well-known/oauth-protected-resource",
                upstream_path=target_binding.join_upstream_path(upstream_cfg),
                scopes=origin_mod.union_enabled_scopes(snap),
                target_kind="aggregate", target_members=members,
            ), None
        spec: ServerSpecLike = snap.get_default_server()
        auth_cfg: AuthConfigLike = spec.auth
        up = (
            target_binding.join_upstream_path(upstream_cfg)
            if snap.synthetic
            else target_binding.join_upstream_path(upstream_cfg, spec.id)
        )
        return _McpRoute(
            server_id=spec.id, is_default=True, resource=res_url,
            metadata_url=f"{base_url}/.well-known/oauth-protected-resource",
            upstream_path=up, scopes=auth_cfg.scopes,
            target_kind="server", target_members=(spec.id,),
        ), None
    if path.startswith("/mcp/"):
        server_id = path[len("/mcp/"):]
        if not _is_valid_server_id(server_id):
            return None, "invalid_server_id"
        snap = _call_load_registry(active)
        found_spec: Optional[ServerSpecLike] = snap.get_server(server_id, enabled_only=False)
        if found_spec is not None:
            if not found_spec.enabled:
                return None, "disabled_server"
            return _McpRoute(
                server_id=found_spec.id, is_default=False, resource=f"{base_url}/mcp/{found_spec.id}",
                metadata_url=f"{base_url}/.well-known/oauth-protected-resource/mcp/{found_spec.id}",
                upstream_path=target_binding.join_upstream_path(upstream_cfg, found_spec.id),
                scopes=found_spec.auth.scopes, target_kind="server", target_members=(found_spec.id,),
            ), None
        b_scopes, b_members, b_reason = origin_mod.resolve_bundle_with_members(snap, server_id)
        if b_scopes is not None:
            return _McpRoute(
                server_id=server_id, is_default=False, resource=f"{base_url}/mcp/{server_id}",
                metadata_url=f"{base_url}/.well-known/oauth-protected-resource/mcp/{server_id}",
                upstream_path=target_binding.join_upstream_path(upstream_cfg, server_id),
                scopes=b_scopes, target_kind="bundle", target_members=b_members,
            ), None
        return None, b_reason or "unknown_server"
    return None, None


def _resolve_mcp_route_with_reason(
    path: str,
    origin: Optional[origin_mod._RequestOrigin] = None,
    *,
    cfg: Optional[config.ProxyConfig] = None,
) -> Tuple[Optional[_McpRoute], Optional[str]]:
    """Resolve /mcp or /mcp/<id> to (_McpRoute, None) or (None, failure_reason)."""
    if origin is not None and origin.is_subdomain:
        if path == "/mcp" and origin.server_id and origin.upstream_path:
            t_kind = "bundle" if origin.is_bundle else "server"
            t_members = origin.target_members if origin.target_members is not None else (origin.server_id,)
            return _McpRoute(
                server_id=origin.server_id, is_default=True,
                resource=origin.default_resource,
                metadata_url=f"{origin.base_url}/.well-known/oauth-protected-resource",
                upstream_path=origin.upstream_path,
                scopes=origin.scopes or config.SCOPES,
                target_kind=t_kind, target_members=t_members,
            ), None
        if path.startswith("/mcp/"):
            return None, "cross_server_not_allowed"
        return None, None
    active = config.resolve_config(cfg)
    base_url = origin.base_url if origin is not None else active.public_base
    res_url = origin.default_resource if origin is not None else active.resource_url
    return _resolve_primary_mcp_route(path, base_url, res_url, cfg=active)


def _resolve_mcp_route(
    path: str,
    origin: Optional[origin_mod._RequestOrigin] = None,
    *,
    cfg: Optional[config.ProxyConfig] = None,
) -> Optional[_McpRoute]:
    """Resolve /mcp or /mcp/<id> to an _McpRoute, or None if invalid/unknown/disabled."""
    route, _ = _resolve_mcp_route_with_reason(path, origin=origin, cfg=cfg)
    return route


def _call_route_resolver(
    path: str,
    origin: Optional[origin_mod._RequestOrigin] = None,
    *,
    cfg: Optional[config.ProxyConfig] = None,
) -> Optional[_McpRoute]:
    resolver = config.resolve_attr("_resolve_mcp_route", _resolve_mcp_route)
    if resolver is _resolve_mcp_route:
        return _resolve_mcp_route(path, origin=origin, cfg=cfg)
    if origin is None:
        return resolver(path)
    try:
        return resolver(path, origin=origin)
    except TypeError:
        return resolver(path)


def _resolve_protected_resource_route(
    path: str,
    origin: Optional[origin_mod._RequestOrigin] = None,
    *,
    cfg: Optional[config.ProxyConfig] = None,
) -> Optional[_McpRoute]:
    """Resolve RFC 9728 protected-resource metadata paths to an _McpRoute, or None."""
    if path in (
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-protected-resource/mcp",
    ):
        return _call_route_resolver("/mcp", origin=origin, cfg=cfg)
    prefix = "/.well-known/oauth-protected-resource/mcp/"
    if path.startswith(prefix):
        if origin is not None and origin.is_subdomain:
            return None
        server_id = path[len(prefix):]
        return _call_route_resolver(f"/mcp/{server_id}", origin=origin, cfg=cfg)
    return None


def _https_origin_matches(u: urllib.parse.SplitResult, base_url: str) -> bool:
    base_u = urllib.parse.urlsplit(base_url)
    req_host = (u.hostname or "").lower().rstrip(".")
    exp_host = (base_u.hostname or "").lower().rstrip(".")
    if not req_host or req_host != exp_host:
        return False
    req_port = u.port if u.port is not None else 443
    exp_port = base_u.port if base_u.port is not None else 443
    return req_port == exp_port


def _resolve_target_resource(
    raw_resource: Any,
    origin: Optional[origin_mod._RequestOrigin] = None,
    *,
    cfg: Optional[config.ProxyConfig] = None,
) -> Optional[_McpRoute]:
    """Validate and normalize an RFC 8707 resource indicator to an _McpRoute, or None."""
    if raw_resource is None or raw_resource == "":
        return _call_route_resolver("/mcp", origin=origin, cfg=cfg)
    if not isinstance(raw_resource, str):
        return None
    cleaned = raw_resource.strip()
    if not cleaned:
        return _call_route_resolver("/mcp", origin=origin, cfg=cfg)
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
        if not _https_origin_matches(u, origin.base_url):
            return None
        return _call_route_resolver(target_path, origin=origin, cfg=cfg)
    active = config.resolve_config(cfg)
    if _https_origin_matches(u, active.public_base):
        return _call_route_resolver(target_path, cfg=active)
    if (u.port is None or u.port == 443) and u.hostname and target_path == "/mcp":
        sub_host = u.hostname.lower().rstrip(".")
        if sub_host:
            sub_origin = origin_mod.resolve_subdomain_origin(sub_host, cfg=active)
            if sub_origin is not None:
                return _call_route_resolver("/mcp", origin=sub_origin, cfg=active)
    return None


def _all_supported_scopes(cfg: Optional[config.ProxyConfig] = None) -> List[str]:
    scopes = list(config.SCOPES)
    seen = set(scopes)
    try:
        snap = _call_load_registry(cfg)
        for spec in snap.list_enabled_servers():
            for s in spec.auth.scopes:
                if s not in seen:
                    seen.add(s)
                    scopes.append(s)
        bundles = getattr(snap, "bundles", None) or {}
        if isinstance(bundles, dict) or hasattr(bundles, "keys"):
            for bid in bundles:
                b_scopes, _ = origin_mod.resolve_bundle(snap, str(bid))
                for s in (b_scopes or ()):
                    if s not in seen:
                        seen.add(s)
                        scopes.append(s)
    except _RegistryError:
        pass
    return scopes


def _valid_redirect(uri: Any, *, cfg: Optional[config.ProxyConfig] = None) -> bool:
    max_len = config.resolve_config(cfg).dcr_max_redirect_uri_len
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


def _redirect_trusted(uri: str, *, cfg: Optional[config.ProxyConfig] = None) -> bool:
    return _redirect_host(uri) in config.resolve_config(cfg).trusted_redirect_hosts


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
    handler: ProxyHandlerProtocol,
    expected_resource: Optional[str] = None,
    allowed_scopes: Optional[Sequence[str]] = None,
    expected_route: Optional[_McpRoute] = None,
) -> Tuple[bool, Optional[str], Set[str], Optional[str]]:
    """Return (ok, client_id_or_master, scopes_set, failure_reason)."""
    token = _bearer_from_headers(handler.headers)
    if not token:
        return False, None, set(), "missing_token"
    cfg = runtime_state.config_for(handler)
    oauth_store = runtime_state.store_for(handler)
    target_resource = (
        cfg.resource_url
        if expected_resource is None
        else expected_resource.rstrip("/")
    )
    try:
        master = store._read_secret(cfg.master_bearer_file)
    except FileNotFoundError:
        master = ""
    if master and _ct_eq(token, master):
        master_scopes = set(config.SCOPES) | (set(allowed_scopes) if allowed_scopes else set())
        return True, "master", master_scopes, None
    with oauth_store.lock:
        data = oauth_store.load_readonly()
        rec = data["access"].get(token)
        if rec is None:
            return False, None, set(), "invalid_token"
        if rec.get("exp", 0) < time.time():
            return False, None, set(), "token_expired"
        if store._record_resource(rec, default_resource=cfg.resource_url) != target_resource:
            return False, None, set(), "wrong_resource"
        if expected_route is not None and not target_binding.record_matches_route(rec, expected_route):
            return False, None, set(), "wrong_resource"
        return (
            True, rec.get("client_id", "?"),
            _parse_scopes(rec.get("scope", ""), allowed_scopes=allowed_scopes), None,
        )


_has_non_identity_encoding = target_binding._has_non_identity_encoding
_check_jsonrpc_read_only = target_binding._check_jsonrpc_read_only
_mcp_scope_error = target_binding._mcp_scope_error
