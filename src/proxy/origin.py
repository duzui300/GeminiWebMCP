"""Per-host origin resolution, subdomain mapping, virtual bundles, and aggregate helpers.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

try:
    from common.net import (
        host_header_hostname as _host_header_hostname,
        is_loopback_host as _is_loopback_bind,
        parse_host_header as _parse_host_header,
    )
except ImportError:
    from ..common.net import (  # type: ignore[no-redef]
        host_header_hostname as _host_header_hostname,
        is_loopback_host as _is_loopback_bind,
        parse_host_header as _parse_host_header,
    )

from . import config

_DNS_LABEL_RE: re.Pattern[str] = re.compile(r"\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_AGGREGATE_OFF_VALUES: frozenset[str] = frozenset({"", "0", "false", "off", "default", "none"})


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
        self.servers: Dict[str, _FallbackServerSpec] = {"default": self._default_spec}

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


class _RequestOrigin:
    """Resolved canonical origin and optional bound subdomain target for an HTTP request."""

    __slots__ = (
        "host",
        "base_url",
        "default_resource",
        "is_subdomain",
        "is_loopback",
        "subdomain_label",
        "server_id",
        "is_bundle",
        "scopes",
        "upstream_path",
    )

    def __init__(
        self,
        *,
        host: str,
        base_url: str,
        default_resource: str,
        is_subdomain: bool = False,
        is_loopback: bool = False,
        subdomain_label: Optional[str] = None,
        server_id: Optional[str] = None,
        is_bundle: bool = False,
        scopes: Optional[Sequence[str]] = None,
        upstream_path: Optional[str] = None,
    ) -> None:
        self.host: str = host
        self.base_url: str = base_url
        self.default_resource: str = default_resource
        self.is_subdomain: bool = is_subdomain
        self.is_loopback: bool = is_loopback
        self.subdomain_label: Optional[str] = subdomain_label
        self.server_id: Optional[str] = server_id
        self.is_bundle: bool = is_bundle
        self.scopes: Optional[Tuple[str, ...]] = None if scopes is None else tuple(scopes)
        self.upstream_path: Optional[str] = upstream_path


def _bundle_attr(bundle: Any, name: str, default: Any = None) -> Any:
    if isinstance(bundle, Mapping):
        return bundle.get(name, default)
    return getattr(bundle, name, default)


def _bundle_member_ids(bundle: Any) -> List[str]:
    raw = (
        _bundle_attr(bundle, "servers", None)
        or _bundle_attr(bundle, "members", None)
        or _bundle_attr(bundle, "server_ids", None)
        or ()
    )
    return [str(s) for s in raw if isinstance(s, str) and s]


def _bundle_explicit_scopes(bundle: Any) -> Tuple[str, ...]:
    auth = _bundle_attr(bundle, "auth", None)
    raw = _bundle_attr(auth, "scopes", None) if auth is not None else None
    if not raw:
        raw = _bundle_attr(bundle, "scopes", None)
    if not raw:
        return ()
    return tuple(str(s) for s in raw if isinstance(s, str) and s)


def resolve_bundle(
    snap: Any,
    bundle_id: str,
) -> Tuple[Optional[Tuple[str, ...]], Optional[str]]:
    """Resolve an enabled bundle to (scopes, None) or (None, reason_or_none)."""
    bundles = getattr(snap, "bundles", None) or {}
    if not isinstance(bundles, Mapping) or bundle_id not in bundles:
        return None, None
    bundle = bundles[bundle_id]
    if not bool(_bundle_attr(bundle, "enabled", True)):
        return None, "disabled_server"
    enabled_members = []
    for sid in _bundle_member_ids(bundle):
        spec = snap.get_server(sid, enabled_only=True)
        if spec is not None:
            enabled_members.append(spec)
    if not enabled_members:
        return None, "disabled_server"
    explicit = _bundle_explicit_scopes(bundle)
    if explicit:
        return explicit, None
    scopes: List[str] = []
    seen: set[str] = set()
    for spec in enabled_members:
        for s in spec.auth.scopes:
            if s not in seen:
                seen.add(s)
                scopes.append(s)
    return tuple(scopes) or tuple(config.SCOPES), None


def is_aggregate_mode_active(snap: Any) -> bool:
    """Return True when aggregate /mcp mode is active and >=2 servers are enabled."""
    env_mode = str(config.get_setting("AGGREGATE_MODE") or "").strip().lower()
    if env_mode:
        active = env_mode not in _AGGREGATE_OFF_VALUES
    else:
        snap_mode = getattr(snap, "aggregate_mode", None)
        if isinstance(snap_mode, bool):
            active = snap_mode
        else:
            active = str(snap_mode or "").strip().lower() not in _AGGREGATE_OFF_VALUES
    if not active:
        return False
    return len(snap.list_enabled_servers()) >= 2


def union_enabled_scopes(snap: Any) -> Tuple[str, ...]:
    """Return ordered union of scopes across all enabled servers in snapshot."""
    scopes: List[str] = []
    seen: set[str] = set()
    for spec in snap.list_enabled_servers():
        for s in spec.auth.scopes:
            if s not in seen:
                seen.add(s)
                scopes.append(s)
    return tuple(scopes) or tuple(config.SCOPES)


def _match_subdomain_target(
    snap: Any,
    label: str,
    reserved_ids: frozenset[str],
) -> Optional[Tuple[str, bool, Tuple[str, ...]]]:
    """Map an RFC 1123 label to (target_id, is_bundle, scopes) for enabled server/bundle."""
    if label in reserved_ids or not _DNS_LABEL_RE.match(label):
        return None
    for spec in snap.list_enabled_servers():
        alias = getattr(spec, "host_alias", None)
        if isinstance(alias, str) and alias.strip().lower() == label:
            return spec.id, False, tuple(spec.auth.scopes)
        if isinstance(spec.id, str) and spec.id.lower() == label and _DNS_LABEL_RE.match(spec.id):
            return spec.id, False, tuple(spec.auth.scopes)
    bundles = getattr(snap, "bundles", None) or {}
    if isinstance(bundles, Mapping):
        for bid, bundle in bundles.items():
            alias = _bundle_attr(bundle, "host_alias", None)
            alias_match = isinstance(alias, str) and alias.strip().lower() == label
            id_match = isinstance(bid, str) and bid.lower() == label and _DNS_LABEL_RE.match(bid)
            if alias_match or id_match:
                scopes, _ = resolve_bundle(snap, str(bid))
                if scopes is not None:
                    return str(bid), True, scopes
    return None


def _parse_forwarded_host(raw_val: str) -> str:
    """Validate strict X-Forwarded-Host: no commas, ports, userinfo, or whitespace."""
    raw = raw_val.strip()
    if not raw or "," in raw or ":" in raw or "@" in raw or "/" in raw:
        return ""
    if any(c.isspace() for c in raw):
        return ""
    host, port = _parse_host_header(raw)
    if not host or port is not None:
        return ""
    return host


def _extract_effective_host(handler: Any) -> Tuple[str, bool]:
    """Return (effective_hostname, from_forwarded_host) or ('', False) if malformed."""
    hosts = handler.headers.get_all("Host") or []
    if len(hosts) != 1 or "," in hosts[0]:
        return "", False
    req_host, _ = _parse_host_header(hosts[0])
    if not req_host:
        return "", False
    peer = ""
    if getattr(handler, "client_address", None):
        peer = str(handler.client_address[0] or "").strip()
    trust_xfh = bool(config.get_setting("TRUST_FORWARDED_HOST"))
    xfh_vals = handler.headers.get_all("X-Forwarded-Host") or []
    if trust_xfh and _is_loopback_bind(peer) and xfh_vals:
        if len(xfh_vals) != 1:
            return "", False
        xfh_host = _parse_forwarded_host(xfh_vals[0])
        if not xfh_host:
            return "", False
        return xfh_host, True
    return req_host, False


def resolve_subdomain_origin(hostname: str) -> Optional[_RequestOrigin]:
    """Resolve <label>.<PUBLIC_BASE_DOMAIN> to a subdomain _RequestOrigin, or None."""
    from . import routing

    base_domain = str(config.get_setting("PUBLIC_BASE_DOMAIN") or "").strip().lower().rstrip(".")
    if not base_domain:
        return None
    norm = hostname.strip().lower().rstrip(".")
    suffix = "." + base_domain
    if not norm.endswith(suffix):
        return None
    label = norm[: -len(suffix)]
    if not label or "." in label or not _DNS_LABEL_RE.match(label):
        return None
    snap = routing._load_registry_readonly()
    matched = _match_subdomain_target(snap, label, routing._RESERVED_SERVER_IDS)
    if matched is None:
        return None
    target_id, is_bundle, scopes = matched
    full_host = f"{label}.{base_domain}"
    base_url = f"https://{full_host}"
    return _RequestOrigin(
        host=full_host,
        base_url=base_url,
        default_resource=f"{base_url}/mcp",
        is_subdomain=True,
        is_loopback=False,
        subdomain_label=label,
        server_id=target_id,
        is_bundle=is_bundle,
        scopes=scopes,
        upstream_path=f"/mcp/{target_id}",
    )


def _resolve_request_context(handler: Any) -> Optional[_RequestOrigin]:
    """Resolve canonical _RequestOrigin from Host (or trusted loopback X-Forwarded-Host)."""
    eff_host, from_xfh = _extract_effective_host(handler)
    if not eff_host:
        return None
    public_host = str(config.get_setting("PUBLIC_HOST"))
    pub_host = _host_header_hostname(public_host) or public_host.lower().rstrip(".")
    pub_base = str(config.get_setting("PUBLIC_BASE"))
    res_url = str(config.get_setting("RESOURCE_URL"))
    if eff_host == pub_host:
        return _RequestOrigin(
            host=pub_host,
            base_url=pub_base,
            default_resource=res_url,
            is_subdomain=False,
            is_loopback=False,
        )
    if not from_xfh and _is_loopback_bind(eff_host):
        return _RequestOrigin(
            host=pub_host,
            base_url=pub_base,
            default_resource=res_url,
            is_subdomain=False,
            is_loopback=True,
        )
    return resolve_subdomain_origin(eff_host)
