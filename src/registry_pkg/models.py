"""Data models, constants, and exceptions for the multi-MCP server registry.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from common.types import (
    AuthConfigDict,
    BundleSpecDict,
    PoolConfigDict,
    RegistryDict,
    ServerSpecDict,
    ToolFilterDict,
)

SCHEMA_VERSION = 1
DEFAULT_SERVER_ID = "default"
DEFAULT_CONF_DIR = "~/.config/mcp-auth-proxy"
DEFAULT_REGISTRY_FILENAME = "mcp_servers.json"
DEFAULT_DC_VERSION = "0.3.6"
DEFAULT_POOL_SIZE = 8
DEFAULT_IDLE_TTL = 300.0
DEFAULT_POOL_ISOLATION = "shared"
POOL_ISOLATION_MODES = frozenset({"shared", "exclusive"})
DEFAULT_AGGREGATE_MODE = "auto"
AGGREGATE_MODES = frozenset({"auto", "default", "aggregated"})
DEFAULT_SCOPES: Tuple[str, ...] = ("mcp:read", "mcp:write")

# Match URL-safe slug IDs without allowing trailing newlines (\Z, not $).
SERVER_ID_RE = re.compile(r"\A[a-z0-9][a-z0-9_-]{0,63}\Z")
# Lowercase RFC 1123 DNS label (1-63 chars, alphanumeric start/end, internal hyphens allowed).
HOST_ALIAS_RE = re.compile(r"\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
# Tool name prefix: non-empty printable ASCII without whitespace or control chars.
TOOL_PREFIX_RE = re.compile(r"\A[\x21-\x7E]{1,64}\Z")
# RFC 6749 scope-token characters (visible ASCII excluding double-quote/backslash/space).
SCOPE_TOKEN_RE = re.compile(r"\A[\x21\x23-\x5B\x5D-\x7E]{1,128}\Z")

RESERVED_SERVER_IDS = frozenset({
    ".",
    "..",
    ".well-known",
    "well-known",
    "healthz",
    "oauth",
    "mcp",
    "approve",
    "register",
    "authorize",
    "token",
    "admin",
    "metrics",
    "status",
})

_ALLOWED_ROOT_KEYS = frozenset({
    "version",
    "default_server",
    "servers",
    "aggregate_mode",
    "bundles",
})
_ALLOWED_SERVER_KEYS = frozenset({
    "command",
    "args",
    "env",
    "cwd",
    "enabled",
    "description",
    "pool",
    "auth",
    "tools",
    "host_alias",
})
_ALLOWED_POOL_KEYS = frozenset({"pool_size", "idle_ttl", "isolation", "recycle_on_close"})
_ALLOWED_AUTH_KEYS = frozenset({"scopes"})
_ALLOWED_TOOLS_KEYS = frozenset({"allow", "deny", "prefix"})
_ALLOWED_BUNDLE_KEYS = frozenset({"servers", "description", "auth", "tools", "host_alias"})


class RegistryError(Exception):
    """Base error for MCP server registry operations."""


class RegistryCorruptError(RegistryError):
    """Raised when an existing registry file cannot be read or parsed as JSON."""


class RegistryValidationError(RegistryError):
    """Raised when registry data fails schema or field-level validation."""

    def __init__(self, message: str, errors: Sequence[str] = ()) -> None:
        self.errors: Tuple[str, ...] = tuple(errors) if errors else (message,)
        super().__init__(message)


@dataclass(frozen=True)
class PoolConfig:
    """Immutable worker-pool configuration for an MCP server."""

    pool_size: int = DEFAULT_POOL_SIZE
    idle_ttl: float = DEFAULT_IDLE_TTL
    isolation: str = DEFAULT_POOL_ISOLATION
    recycle_on_close: bool = False

    def to_dict(self) -> PoolConfigDict:
        data: PoolConfigDict = {
            "pool_size": self.pool_size,
            "idle_ttl": self.idle_ttl,
        }
        if self.isolation != DEFAULT_POOL_ISOLATION or self.recycle_on_close:
            data["isolation"] = self.isolation
            data["recycle_on_close"] = self.recycle_on_close
        return data


@dataclass(frozen=True)
class ToolFilterConfig:
    """Immutable per-server tool allow/deny glob filter and optional prefix."""

    allow: Tuple[str, ...] = ()
    deny: Tuple[str, ...] = ()
    prefix: Optional[str] = None

    def __post_init__(self) -> None:
        if not isinstance(self.allow, tuple):
            object.__setattr__(self, "allow", tuple(self.allow))
        if not isinstance(self.deny, tuple):
            object.__setattr__(self, "deny", tuple(self.deny))

    def to_dict(self) -> ToolFilterDict:
        data: ToolFilterDict = {}
        if self.allow:
            data["allow"] = list(self.allow)
        if self.deny:
            data["deny"] = list(self.deny)
        if self.prefix is not None:
            data["prefix"] = self.prefix
        return data


@dataclass(frozen=True)
class AuthConfig:
    """Immutable OAuth/authorization configuration for an MCP server."""

    scopes: Tuple[str, ...] = DEFAULT_SCOPES

    def to_dict(self) -> AuthConfigDict:
        return {
            "scopes": list(self.scopes),
        }


@dataclass(frozen=True)
class BundleSpec:
    """Immutable virtual bundle grouping multiple registered MCP servers."""

    id: str
    servers: Tuple[str, ...]
    description: str = ""
    auth: Optional[AuthConfig] = None
    tools: Mapping[str, ToolFilterConfig] = MappingProxyType({})
    host_alias: Optional[str] = None

    def __post_init__(self) -> None:
        if not isinstance(self.servers, tuple):
            object.__setattr__(self, "servers", tuple(self.servers))
        if not isinstance(self.tools, MappingProxyType):
            object.__setattr__(self, "tools", MappingProxyType(dict(self.tools)))

    def to_dict(self) -> BundleSpecDict:
        data: BundleSpecDict = {
            "servers": list(self.servers),
        }
        if self.description:
            data["description"] = self.description
        if self.auth is not None:
            data["auth"] = self.auth.to_dict()
        if self.tools:
            data["tools"] = {sid: cfg.to_dict() for sid, cfg in self.tools.items()}
        if self.host_alias is not None:
            data["host_alias"] = self.host_alias
        return data


@dataclass(frozen=True)
class ServerSpec:
    """Immutable specification for a single stdio MCP server."""

    id: str
    command: str
    args: Tuple[str, ...] = ()
    env: Mapping[str, str] = MappingProxyType({})
    cwd: Optional[str] = None
    enabled: bool = True
    description: str = ""
    pool: PoolConfig = PoolConfig()
    auth: AuthConfig = AuthConfig()
    tools: Optional[ToolFilterConfig] = None
    host_alias: Optional[str] = None
    synthetic: bool = False

    def __post_init__(self) -> None:
        # Ensure args and env are always immutable regardless of how constructed.
        if not isinstance(self.args, tuple):
            object.__setattr__(self, "args", tuple(self.args))
        if not isinstance(self.env, MappingProxyType):
            object.__setattr__(self, "env", MappingProxyType(dict(self.env)))

    @property
    def argv(self) -> Tuple[str, ...]:
        """Full command argv tuple (command followed by args)."""
        return (self.command,) + self.args

    def to_dict(self) -> ServerSpecDict:
        """Serialize to schema-compliant dict (caller must protect any env secrets)."""
        data: ServerSpecDict = {
            "command": self.command,
            "args": list(self.args),
            "env": dict(self.env),
            "cwd": self.cwd,
            "enabled": self.enabled,
            "description": self.description,
            "pool": self.pool.to_dict(),
            "auth": self.auth.to_dict(),
        }
        if self.tools is not None:
            data["tools"] = self.tools.to_dict()
        if self.host_alias is not None:
            data["host_alias"] = self.host_alias
        return data

    def __repr__(self) -> str:
        # Never expose raw env values in repr/logs.
        env_keys = tuple(sorted(self.env.keys()))
        return (
            f"ServerSpec(id={self.id!r}, command={self.command!r}, "
            f"args={self.args!r}, env_keys={env_keys!r}, cwd={self.cwd!r}, "
            f"enabled={self.enabled!r}, description={self.description!r}, "
            f"pool={self.pool!r}, auth={self.auth!r}, tools={self.tools!r}, "
            f"host_alias={self.host_alias!r}, synthetic={self.synthetic!r})"
        )


@dataclass(frozen=True)
class RegistrySnapshot:
    """Immutable parsed snapshot of the multi-MCP server registry."""

    version: int
    default_server: str
    servers: Mapping[str, ServerSpec]
    source_path: Optional[str] = None
    synthetic: bool = False
    aggregate_mode: Optional[str] = None
    bundles: Mapping[str, BundleSpec] = MappingProxyType({})

    def __post_init__(self) -> None:
        if not isinstance(self.servers, MappingProxyType):
            object.__setattr__(self, "servers", MappingProxyType(dict(self.servers)))
        if not isinstance(self.bundles, MappingProxyType):
            object.__setattr__(self, "bundles", MappingProxyType(dict(self.bundles)))

    def get_server(self, server_id: str, *, enabled_only: bool = False) -> Optional[ServerSpec]:
        """Return the ServerSpec for ``server_id``, or ``None`` if absent (or disabled)."""
        if not isinstance(server_id, str):
            return None
        spec = self.servers.get(server_id)
        if spec is None:
            return None
        if enabled_only and not spec.enabled:
            return None
        return spec

    def get_server_by_host_alias(
        self,
        alias: str,
        *,
        enabled_only: bool = False,
    ) -> Optional[ServerSpec]:
        """Return the ServerSpec matching ``host_alias``, or ``None``."""
        if not isinstance(alias, str) or not alias:
            return None
        needle = alias.lower()
        for spec in self.servers.values():
            if spec.host_alias == needle:
                if enabled_only and not spec.enabled:
                    continue
                return spec
        return None

    def get_bundle(self, bundle_id: str) -> Optional[BundleSpec]:
        """Return the BundleSpec for ``bundle_id``, or ``None`` if absent."""
        if not isinstance(bundle_id, str):
            return None
        return self.bundles.get(bundle_id)

    def get_bundle_by_host_alias(self, alias: str) -> Optional[BundleSpec]:
        """Return the BundleSpec matching ``host_alias``, or ``None``."""
        if not isinstance(alias, str) or not alias:
            return None
        needle = alias.lower()
        for bundle in self.bundles.values():
            if bundle.host_alias == needle:
                return bundle
        return None

    def list_bundles(self) -> Tuple[BundleSpec, ...]:
        """Return an immutable tuple of all registered BundleSpec entries."""
        return tuple(self.bundles.values())

    def get_bundle_scopes(self, bundle_id: str) -> Tuple[str, ...]:
        """Return explicit bundle scopes or deduplicated union of enabled member scopes."""
        bundle = self.get_bundle(bundle_id)
        if bundle is None:
            return ()
        if bundle.auth is not None:
            return bundle.auth.scopes
        scopes: List[str] = []
        seen = set()
        for sid in bundle.servers:
            spec = self.get_server(sid, enabled_only=True)
            if spec is None:
                continue
            for sc in spec.auth.scopes:
                if sc not in seen:
                    seen.add(sc)
                    scopes.append(sc)
        return tuple(scopes)

    def get_default_server(self) -> ServerSpec:
        """Return the enabled default ServerSpec."""
        return self.servers[self.default_server]

    def list_enabled_servers(self) -> Tuple[ServerSpec, ...]:
        """Return an immutable tuple of all enabled ServerSpec entries."""
        return tuple(spec for spec in self.servers.values() if spec.enabled)

    def list_servers(self) -> Tuple[ServerSpec, ...]:
        """Return an immutable tuple of all registered ServerSpec entries."""
        return tuple(self.servers.values())

    def to_dict(self) -> RegistryDict:
        """Serialize snapshot to the versioned JSON schema dict."""
        data: RegistryDict = {
            "version": self.version,
            "default_server": self.default_server,
            "servers": {
                server_id: spec.to_dict()
                for server_id, spec in self.servers.items()
            },
        }
        if self.aggregate_mode is not None:
            data["aggregate_mode"] = self.aggregate_mode
        if self.bundles:
            data["bundles"] = {
                bid: bundle.to_dict()
                for bid, bundle in self.bundles.items()
            }
        return data


@dataclass(frozen=True)
class ImportResult:
    """Summary of an ``mcpServers`` import operation (contains no env secrets)."""

    target_path: str
    mode: str
    imported_ids: Tuple[str, ...]
    renamed_ids: Mapping[str, str]
    default_server: str
    total_servers: int
    written: bool


