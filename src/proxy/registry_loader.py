"""Read-only registry loading and fallback snapshot shared by proxy.origin and proxy.routing.

Extracted to break the circular runtime import between ``proxy.origin`` and ``proxy.routing``.
Python 3.9+ standard library only.
"""
from __future__ import annotations

import re
import sys
from typing import Any, Dict, FrozenSet, Optional, Sequence, Tuple, Type

try:
    import registry as _registry_mod
except ImportError:
    _registry_mod = None  # type: ignore[assignment]

from . import config

_RegistryError: Type[Exception] = (
    _registry_mod.RegistryError if _registry_mod is not None else RuntimeError
)
_SERVER_ID_RE: re.Pattern[str] = (
    _registry_mod.SERVER_ID_RE
    if _registry_mod is not None
    else re.compile(r"\A[a-z0-9][a-z0-9_-]{0,63}\Z")
)
_RESERVED_SERVER_IDS: FrozenSet[str] = (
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


def _is_valid_server_id(server_id: Any) -> bool:
    if not isinstance(server_id, str) or not server_id:
        return False
    if server_id in _RESERVED_SERVER_IDS or server_id.lower() in _RESERVED_SERVER_IDS:
        return False
    return bool(_SERVER_ID_RE.match(server_id))


def _load_registry_readonly(cfg: Optional[config.ProxyConfig] = None) -> Any:
    reg_mod = config.resolve_attr("_registry_mod", _registry_mod)
    if reg_mod is not None:
        return reg_mod.load_registry(path=config.resolve_config(cfg).registry_file)
    return _FallbackRegistrySnapshot()


def load_registry_readonly(cfg: Optional[config.ProxyConfig] = None) -> Any:
    """Load registry snapshot, honoring any test monkeypatch on proxy.routing without importing it."""
    routing_mod = sys.modules.get("proxy.routing")
    if routing_mod is not None:
        override = getattr(routing_mod, "_load_registry_readonly", None)
        if callable(override) and override is not _load_registry_readonly:
            try:
                return override(cfg=cfg)
            except TypeError:
                return override()
    return _load_registry_readonly(cfg=cfg)


__all__ = [
    "_FallbackAuthConfig",
    "_FallbackRegistrySnapshot",
    "_FallbackServerSpec",
    "_RESERVED_SERVER_IDS",
    "_RegistryError",
    "_SERVER_ID_RE",
    "_is_valid_server_id",
    "_load_registry_readonly",
    "_registry_mod",
]
