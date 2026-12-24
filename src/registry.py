#!/usr/bin/env python3
"""Shared multi-MCP server registry with validation, caching, and import CLI.

Stores validated stdio MCP server definitions in a single versioned JSON file
at ``<MCP_PROXY_CONF>/mcp_servers.json`` (overridable via ``MCP_REGISTRY_FILE``).
Both ``src/bridge.py`` and ``src/server.py`` can consume this module as a single
source of truth for server specifications, pool limits, and OAuth scopes.

When no registry file exists, synthesizes a backwards-compatible default server
entry from ``MCP_CHILD_CMD`` or the Desktop Commander fallback matching
``src/bridge.py``. When an explicit registry file exists but is corrupt or
schema-invalid, fails explicitly rather than silently falling back.

Stdlib only (Python 3.9+). No third-party dependencies.
"""

from __future__ import annotations

import argparse
import glob
import json
import math
import os
import re
import shlex
import shutil
import sys
import threading
import time
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

try:
    from common.child_cmd import (
        dc_package_version as _dc_package_version,
        find_cached_dc_entrypoint as _find_cached_dc_entrypoint,
        resolve_child_argv as _common_resolve_child_argv,
        split_child_cmd as _split_child_cmd,
        which_executable as _which_executable,
    )
    from common.env import (
        env_float as _env_float,
        env_int as _env_int,
        env_lookup as _env_lookup,
        resolve_conf_dir as _common_resolve_conf_dir,
    )
    from common.files import (
        atomic_write_json as _common_atomic_write_json,
        write_secret_file as _write_secret_file,
    )
except ImportError:
    from .common.child_cmd import (  # type: ignore[no-redef]
        dc_package_version as _dc_package_version,
        find_cached_dc_entrypoint as _find_cached_dc_entrypoint,
        resolve_child_argv as _common_resolve_child_argv,
        split_child_cmd as _split_child_cmd,
        which_executable as _which_executable,
    )
    from .common.env import (  # type: ignore[no-redef]
        env_float as _env_float,
        env_int as _env_int,
        env_lookup as _env_lookup,
        resolve_conf_dir as _common_resolve_conf_dir,
    )
    from .common.files import (  # type: ignore[no-redef]
        atomic_write_json as _common_atomic_write_json,
        write_secret_file as _write_secret_file,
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
_ALLOWED_BUNDLE_KEYS = frozenset({"servers", "description", "auth", "tools"})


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

    def to_dict(self) -> Dict[str, Any]:
        data: Dict[str, Any] = {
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

    def to_dict(self) -> Dict[str, Any]:
        data: Dict[str, Any] = {}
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

    def to_dict(self) -> Dict[str, Any]:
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

    def __post_init__(self) -> None:
        if not isinstance(self.servers, tuple):
            object.__setattr__(self, "servers", tuple(self.servers))
        if not isinstance(self.tools, MappingProxyType):
            object.__setattr__(self, "tools", MappingProxyType(dict(self.tools)))

    def to_dict(self) -> Dict[str, Any]:
        data: Dict[str, Any] = {
            "servers": list(self.servers),
        }
        if self.description:
            data["description"] = self.description
        if self.auth is not None:
            data["auth"] = self.auth.to_dict()
        if self.tools:
            data["tools"] = {sid: cfg.to_dict() for sid, cfg in self.tools.items()}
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

    def to_dict(self) -> Dict[str, Any]:
        """Serialize to schema-compliant dict (caller must protect any env secrets)."""
        data: Dict[str, Any] = {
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

    def to_dict(self) -> Dict[str, Any]:
        """Serialize snapshot to the versioned JSON schema dict."""
        data: Dict[str, Any] = {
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


def get_conf_dir(env: Optional[Mapping[str, str]] = None) -> str:
    """Resolve ``MCP_PROXY_CONF`` directory path."""
    return _common_resolve_conf_dir(env=env, default=DEFAULT_CONF_DIR)


def get_registry_path(
    path: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
) -> str:
    """Resolve the active registry JSON file path.

    Precedence:
      1. Explicit ``path`` argument
      2. ``MCP_REGISTRY_FILE`` environment variable
      3. ``<MCP_PROXY_CONF>/mcp_servers.json``
    """
    if path is not None and str(path).strip():
        return os.path.expanduser(str(path).strip())
    override = _env_lookup(env).get("MCP_REGISTRY_FILE", "").strip()
    if override:
        return os.path.expanduser(override)
    return os.path.join(get_conf_dir(env), DEFAULT_REGISTRY_FILENAME)


def _default_pool_config(env: Optional[Mapping[str, str]] = None) -> PoolConfig:
    pool_size = _env_int("MCP_CHILD_POOL_SIZE", DEFAULT_POOL_SIZE, minimum=1, env=env)
    idle_ttl = _env_float("MCP_CHILD_IDLE_TTL", DEFAULT_IDLE_TTL, minimum=0.0, env=env)
    return PoolConfig(pool_size=pool_size, idle_ttl=idle_ttl)


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_strict_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def validate_server_id(server_id: Any, *, field: str = "server_id") -> str:
    """Validate a server ID against reserved segments and the URL-safe slug pattern."""
    if not isinstance(server_id, str) or not server_id:
        raise RegistryValidationError(f"{field}: must be a non-empty string")
    if server_id in RESERVED_SERVER_IDS or server_id.lower() in RESERVED_SERVER_IDS:
        raise RegistryValidationError(
            f"{field}: {server_id!r} is a reserved path segment and cannot be used as a server ID"
        )
    if not SERVER_ID_RE.match(server_id):
        raise RegistryValidationError(
            f"{field}: {server_id!r} must match ^[a-z0-9][a-z0-9_-]{{0,63}}$"
        )
    return server_id


def normalize_server_id(raw_id: Any) -> str:
    """Normalize an external server name (e.g. from mcpServers) into a valid slug ID."""
    if not isinstance(raw_id, str) or not raw_id.strip():
        raise RegistryValidationError("server ID must be a non-empty string")
    cleaned = raw_id.strip().lower()
    if cleaned in RESERVED_SERVER_IDS:
        raise RegistryValidationError(
            f"server ID {raw_id!r} normalizes to reserved path segment {cleaned!r}"
        )
    # Replace runs of disallowed characters with a single hyphen.
    slug = re.sub(r"[^a-z0-9_-]+", "-", cleaned)
    slug = slug.strip("-_")
    # Collapse repeated hyphens produced by replacements.
    slug = re.sub(r"-{2,}", "-", slug)
    slug = slug[:64].rstrip("-_")
    if not slug:
        raise RegistryValidationError(
            f"server ID {raw_id!r} cannot be normalized into a valid slug"
        )
    return validate_server_id(slug, field=f"mcpServers[{raw_id!r}]")


def _validate_pool(raw_pool: Any, prefix: str, defaults: PoolConfig, errors: List[str]) -> PoolConfig:
    if raw_pool is None:
        return defaults
    if not isinstance(raw_pool, dict):
        errors.append(f"{prefix}.pool: must be an object, got {type(raw_pool).__name__}")
        return defaults

    unknown = sorted(set(raw_pool.keys()) - _ALLOWED_POOL_KEYS)
    for key in unknown:
        errors.append(f"{prefix}.pool.{key}: unknown field")

    pool_size = defaults.pool_size
    if "pool_size" in raw_pool and raw_pool["pool_size"] is not None:
        val = raw_pool["pool_size"]
        if not _is_strict_int(val) or val < 1:
            errors.append(f"{prefix}.pool.pool_size: must be an integer >= 1")
        else:
            pool_size = int(val)

    idle_ttl = defaults.idle_ttl
    if "idle_ttl" in raw_pool and raw_pool["idle_ttl"] is not None:
        val = raw_pool["idle_ttl"]
        if not _is_strict_number(val) or not math.isfinite(float(val)) or float(val) < 0.0:
            errors.append(f"{prefix}.pool.idle_ttl: must be a finite number >= 0")
        else:
            idle_ttl = float(val)

    isolation = defaults.isolation
    if "isolation" in raw_pool and raw_pool["isolation"] is not None:
        val = raw_pool["isolation"]
        if not isinstance(val, str) or val not in POOL_ISOLATION_MODES:
            errors.append(
                f"{prefix}.pool.isolation: must be one of {sorted(POOL_ISOLATION_MODES)}"
            )
        else:
            isolation = val

    default_recycle = True if isolation == "exclusive" else False
    recycle_on_close = default_recycle
    if "recycle_on_close" in raw_pool and raw_pool["recycle_on_close"] is not None:
        val = raw_pool["recycle_on_close"]
        if not isinstance(val, bool):
            errors.append(
                f"{prefix}.pool.recycle_on_close: must be a boolean, got {type(val).__name__}"
            )
        else:
            recycle_on_close = val

    return PoolConfig(
        pool_size=pool_size,
        idle_ttl=idle_ttl,
        isolation=isolation,
        recycle_on_close=recycle_on_close,
    )


def _validate_tools(
    raw_tools: Any,
    prefix: str,
    errors: List[str],
) -> Optional[ToolFilterConfig]:
    if raw_tools is None:
        return None
    if not isinstance(raw_tools, dict):
        errors.append(f"{prefix}: must be an object, got {type(raw_tools).__name__}")
        return None

    unknown = sorted(set(raw_tools.keys()) - _ALLOWED_TOOLS_KEYS)
    for key in unknown:
        errors.append(f"{prefix}.{key}: unknown field")

    allow_list: List[str] = []
    if "allow" in raw_tools and raw_tools["allow"] is not None:
        raw_allow = raw_tools["allow"]
        if not isinstance(raw_allow, list):
            errors.append(f"{prefix}.allow: must be a list of glob pattern strings")
        else:
            for idx, pat in enumerate(raw_allow):
                if not isinstance(pat, str) or not pat or "\x00" in pat:
                    errors.append(
                        f"{prefix}.allow[{idx}]: must be a non-empty string without NUL bytes"
                    )
                else:
                    allow_list.append(pat)

    deny_list: List[str] = []
    if "deny" in raw_tools and raw_tools["deny"] is not None:
        raw_deny = raw_tools["deny"]
        if not isinstance(raw_deny, list):
            errors.append(f"{prefix}.deny: must be a list of glob pattern strings")
        else:
            for idx, pat in enumerate(raw_deny):
                if not isinstance(pat, str) or not pat or "\x00" in pat:
                    errors.append(
                        f"{prefix}.deny[{idx}]: must be a non-empty string without NUL bytes"
                    )
                else:
                    deny_list.append(pat)

    tool_prefix: Optional[str] = None
    if "prefix" in raw_tools and raw_tools["prefix"] is not None:
        raw_pref = raw_tools["prefix"]
        if not isinstance(raw_pref, str) or not TOOL_PREFIX_RE.match(raw_pref):
            errors.append(
                f"{prefix}.prefix: must be a non-empty printable ASCII string (1-64 chars, no whitespace)"
            )
        else:
            tool_prefix = raw_pref

    return ToolFilterConfig(
        allow=tuple(allow_list),
        deny=tuple(deny_list),
        prefix=tool_prefix,
    )


def _validate_host_alias(raw_alias: Any, prefix: str, errors: List[str]) -> Optional[str]:
    if raw_alias is None:
        return None
    if not isinstance(raw_alias, str) or not HOST_ALIAS_RE.match(raw_alias):
        errors.append(
            f"{prefix}.host_alias: must be a lowercase RFC 1123 DNS label "
            "(^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$)"
        )
        return None
    if raw_alias in RESERVED_SERVER_IDS:
        errors.append(
            f"{prefix}.host_alias: {raw_alias!r} is a reserved identifier and cannot be used"
        )
        return None
    return raw_alias


def _validate_bundles(
    raw_bundles: Any,
    servers: Mapping[str, ServerSpec],
    errors: List[str],
) -> Dict[str, BundleSpec]:
    bundles: Dict[str, BundleSpec] = {}
    if raw_bundles is None:
        return bundles
    if not isinstance(raw_bundles, dict):
        errors.append(f"bundles: must be an object, got {type(raw_bundles).__name__}")
        return bundles

    for raw_bid, raw_bundle in raw_bundles.items():
        try:
            bid = validate_server_id(raw_bid, field=f"bundles[{raw_bid!r}]")
        except RegistryValidationError as exc:
            errors.extend(exc.errors)
            continue
        if bid in servers:
            errors.append(
                f"bundles.{bid}: bundle ID collides with existing server ID {bid!r}"
            )
            continue
        prefix = f"bundles.{bid}"
        if not isinstance(raw_bundle, dict):
            errors.append(f"{prefix}: must be an object, got {type(raw_bundle).__name__}")
            continue
        unknown = sorted(set(raw_bundle.keys()) - _ALLOWED_BUNDLE_KEYS)
        for key in unknown:
            errors.append(f"{prefix}.{key}: unknown field")

        raw_members = raw_bundle.get("servers")
        member_ids: List[str] = []
        seen_members = set()
        if not isinstance(raw_members, list) or len(raw_members) == 0:
            errors.append(f"{prefix}.servers: must be a non-empty list of registered server IDs")
        else:
            for idx, m in enumerate(raw_members):
                if not isinstance(m, str) or not m:
                    errors.append(f"{prefix}.servers[{idx}]: must be a non-empty server ID string")
                    continue
                if m not in servers:
                    errors.append(
                        f"{prefix}.servers[{idx}]: unknown server ID {m!r}"
                    )
                    continue
                if m not in seen_members:
                    seen_members.add(m)
                    member_ids.append(m)

        raw_desc = raw_bundle.get("description")
        if raw_desc is None:
            desc = ""
        elif not isinstance(raw_desc, str):
            errors.append(f"{prefix}.description: must be a string, got {type(raw_desc).__name__}")
            desc = ""
        else:
            desc = raw_desc

        auth_cfg: Optional[AuthConfig] = None
        if "auth" in raw_bundle and raw_bundle["auth"] is not None:
            auth_cfg = _validate_auth(raw_bundle["auth"], prefix, errors)

        bundle_tools: Dict[str, ToolFilterConfig] = {}
        raw_btools = raw_bundle.get("tools")
        if raw_btools is not None:
            if not isinstance(raw_btools, dict):
                errors.append(
                    f"{prefix}.tools: must be an object mapping member server IDs to tool filters"
                )
            else:
                for t_sid, t_raw in raw_btools.items():
                    if not isinstance(t_sid, str) or t_sid not in seen_members:
                        errors.append(
                            f"{prefix}.tools.{t_sid}: must reference a server in {prefix}.servers"
                        )
                        continue
                    tf = _validate_tools(t_raw, f"{prefix}.tools.{t_sid}", errors)
                    if tf is not None:
                        bundle_tools[t_sid] = tf

        bundles[bid] = BundleSpec(
            id=bid,
            servers=tuple(member_ids),
            description=desc,
            auth=auth_cfg,
            tools=MappingProxyType(bundle_tools),
        )
    return bundles


def _validate_auth(raw_auth: Any, prefix: str, errors: List[str]) -> AuthConfig:
    if raw_auth is None:
        return AuthConfig(scopes=DEFAULT_SCOPES)
    if not isinstance(raw_auth, dict):
        errors.append(f"{prefix}.auth: must be an object, got {type(raw_auth).__name__}")
        return AuthConfig(scopes=DEFAULT_SCOPES)

    unknown = sorted(set(raw_auth.keys()) - _ALLOWED_AUTH_KEYS)
    for key in unknown:
        errors.append(f"{prefix}.auth.{key}: unknown field")

    if "scopes" not in raw_auth or raw_auth["scopes"] is None:
        return AuthConfig(scopes=DEFAULT_SCOPES)

    raw_scopes = raw_auth["scopes"]
    if not isinstance(raw_scopes, list) or len(raw_scopes) == 0:
        errors.append(f"{prefix}.auth.scopes: must be a non-empty list of scope strings")
        return AuthConfig(scopes=DEFAULT_SCOPES)

    scopes: List[str] = []
    seen = set()
    for idx, item in enumerate(raw_scopes):
        if not isinstance(item, str) or not SCOPE_TOKEN_RE.match(item):
            errors.append(
                f"{prefix}.auth.scopes[{idx}]: must be a non-empty valid scope token string"
            )
            continue
        if item not in seen:
            seen.add(item)
            scopes.append(item)

    return AuthConfig(scopes=tuple(scopes) if scopes else DEFAULT_SCOPES)


def _validate_server_entry(
    server_id: str,
    raw: Any,
    defaults: PoolConfig,
    errors: List[str],
) -> Optional[ServerSpec]:
    prefix = f"servers.{server_id}"
    if not isinstance(raw, dict):
        errors.append(f"{prefix}: must be an object, got {type(raw).__name__}")
        return None

    unknown = sorted(set(raw.keys()) - _ALLOWED_SERVER_KEYS)
    for key in unknown:
        errors.append(f"{prefix}.{key}: unknown field")

    # command (required)
    raw_cmd = raw.get("command")
    if not isinstance(raw_cmd, str) or not raw_cmd.strip() or "\x00" in raw_cmd:
        errors.append(f"{prefix}.command: must be a non-empty string without NUL bytes")
        command = ""
    else:
        command = raw_cmd

    # args (optional list of strings)
    raw_args = raw.get("args")
    args_list: List[str] = []
    if raw_args is None:
        pass
    elif not isinstance(raw_args, list):
        errors.append(f"{prefix}.args: must be a list of strings, got {type(raw_args).__name__}")
    else:
        for idx, arg in enumerate(raw_args):
            if not isinstance(arg, str) or "\x00" in arg:
                errors.append(
                    f"{prefix}.args[{idx}]: must be a string without NUL bytes, "
                    f"got {type(arg).__name__}"
                )
            else:
                args_list.append(arg)

    # env (optional dict[str, str]; NEVER include raw values in error messages)
    raw_env = raw.get("env")
    env_dict: Dict[str, str] = {}
    if raw_env is None:
        pass
    elif not isinstance(raw_env, dict):
        errors.append(f"{prefix}.env: must be an object mapping strings to strings")
    else:
        for key, val in raw_env.items():
            if not isinstance(key, str) or not key or "=" in key or "\x00" in key:
                errors.append(
                    f"{prefix}.env: environment variable key must be a non-empty string "
                    "without '=' or NUL bytes"
                )
                continue
            if not isinstance(val, str):
                errors.append(
                    f"{prefix}.env.{key}: value must be a string, got {type(val).__name__}"
                )
                continue
            if "\x00" in val:
                errors.append(f"{prefix}.env.{key}: value must not contain NUL bytes")
                continue
            env_dict[key] = val

    # cwd (optional non-empty string or None)
    raw_cwd = raw.get("cwd")
    cwd: Optional[str] = None
    if raw_cwd is not None:
        if not isinstance(raw_cwd, str) or not raw_cwd.strip() or "\x00" in raw_cwd:
            errors.append(f"{prefix}.cwd: must be a non-empty path string without NUL bytes")
        else:
            cwd = raw_cwd

    # enabled (optional bool, default True)
    raw_enabled = raw.get("enabled", True)
    if not isinstance(raw_enabled, bool):
        errors.append(f"{prefix}.enabled: must be a boolean, got {type(raw_enabled).__name__}")
        enabled = True
    else:
        enabled = raw_enabled

    # description (optional str, default "")
    raw_desc = raw.get("description")
    if raw_desc is None:
        description = ""
    elif not isinstance(raw_desc, str):
        errors.append(
            f"{prefix}.description: must be a string, got {type(raw_desc).__name__}"
        )
        description = ""
    else:
        description = raw_desc

    pool = _validate_pool(raw.get("pool"), prefix, defaults, errors)
    auth = _validate_auth(raw.get("auth"), prefix, errors)
    tools = _validate_tools(raw.get("tools"), f"{prefix}.tools", errors)
    host_alias = _validate_host_alias(raw.get("host_alias"), prefix, errors)

    return ServerSpec(
        id=server_id,
        command=command,
        args=tuple(args_list),
        env=MappingProxyType(env_dict),
        cwd=cwd,
        enabled=enabled,
        description=description,
        pool=pool,
        auth=auth,
        tools=tools,
        host_alias=host_alias,
        synthetic=False,
    )


def validate_registry_data(
    data: Any,
    *,
    source_path: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
) -> RegistrySnapshot:
    """Validate raw parsed JSON registry data and return an immutable ``RegistrySnapshot``."""
    if not isinstance(data, dict):
        raise RegistryValidationError(
            f"registry root must be a JSON object, got {type(data).__name__}"
        )

    errors: List[str] = []
    defaults = _default_pool_config(env)

    unknown_root = sorted(set(data.keys()) - _ALLOWED_ROOT_KEYS)
    for key in unknown_root:
        errors.append(f"{key}: unknown root field")

    version = data.get("version")
    if not _is_strict_int(version):
        errors.append(f"version: must be integer {SCHEMA_VERSION}")
    elif version != SCHEMA_VERSION:
        errors.append(f"version: unsupported schema version {version} (expected {SCHEMA_VERSION})")

    raw_servers = data.get("servers")
    servers: Dict[str, ServerSpec] = {}
    if not isinstance(raw_servers, dict) or len(raw_servers) == 0:
        errors.append("servers: must be a non-empty object mapping server IDs to server specs")
    else:
        for raw_id, raw_spec in raw_servers.items():
            try:
                valid_id = validate_server_id(raw_id, field=f"servers[{raw_id!r}]")
            except RegistryValidationError as exc:
                errors.extend(exc.errors)
                continue
            spec = _validate_server_entry(valid_id, raw_spec, defaults, errors)
            if spec is not None:
                servers[valid_id] = spec

    default_server = data.get("default_server")
    if not isinstance(default_server, str) or not default_server:
        errors.append("default_server: must be a non-empty string naming an enabled server")
    elif servers:
        if default_server not in servers:
            errors.append(
                f"default_server: {default_server!r} does not match any configured server"
            )
        elif not servers[default_server].enabled:
            errors.append(
                f"default_server: {default_server!r} references a disabled server"
            )

    # Validate host_alias uniqueness across enabled servers.
    seen_aliases: Dict[str, str] = {}
    for sid, spec in servers.items():
        if spec.enabled and spec.host_alias is not None:
            if spec.host_alias in seen_aliases:
                errors.append(
                    f"servers.{sid}.host_alias: {spec.host_alias!r} duplicates "
                    f"host_alias already used by enabled server {seen_aliases[spec.host_alias]!r}"
                )
            else:
                seen_aliases[spec.host_alias] = sid

    # Optional root aggregate_mode
    aggregate_mode: Optional[str] = None
    if "aggregate_mode" in data and data["aggregate_mode"] is not None:
        raw_mode = data["aggregate_mode"]
        if not isinstance(raw_mode, str) or raw_mode not in AGGREGATE_MODES:
            errors.append(
                f"aggregate_mode: must be one of {sorted(AGGREGATE_MODES)}"
            )
        else:
            aggregate_mode = raw_mode

    # Optional root bundles
    bundles = _validate_bundles(data.get("bundles"), servers, errors)

    if errors:
        summary = "Invalid MCP server registry:\n  - " + "\n  - ".join(errors)
        raise RegistryValidationError(summary, errors=errors)

    return RegistrySnapshot(
        version=int(version),
        default_server=default_server,
        servers=MappingProxyType(servers),
        source_path=source_path,
        synthetic=False,
        aggregate_mode=aggregate_mode,
        bundles=MappingProxyType(bundles),
    )


# ---------------------------------------------------------------------------
# Backwards-compatible fallback resolution (shared via src/common/child_cmd.py)
# ---------------------------------------------------------------------------

def resolve_fallback_argv(env: Optional[Mapping[str, str]] = None) -> Tuple[str, ...]:
    """Resolve fallback stdio MCP command from MCP_CHILD_CMD or Desktop Commander."""
    try:
        argv = _common_resolve_child_argv(
            env=env,
            allow_unverified_npx_fallback=True,
            find_cached_fn=_find_cached_dc_entrypoint,
            which_fn=_which_executable,
        )
    except ValueError as exc:
        raise RegistryValidationError(str(exc)) from exc
    return tuple(argv)


def synthesize_default_snapshot(
    *,
    source_path: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
) -> RegistrySnapshot:
    """Synthesize a backwards-compatible single-server RegistrySnapshot."""
    argv = resolve_fallback_argv(env=env)
    pool = _default_pool_config(env=env)
    env_map = _env_lookup(env)
    if env_map.get("MCP_CHILD_CMD", "").strip():
        description = "Synthesized default MCP server from MCP_CHILD_CMD"
    else:
        description = "Synthesized default Desktop Commander MCP server"

    spec = ServerSpec(
        id=DEFAULT_SERVER_ID,
        command=argv[0],
        args=argv[1:],
        env=MappingProxyType({}),
        cwd=None,
        enabled=True,
        description=description,
        pool=pool,
        auth=AuthConfig(scopes=DEFAULT_SCOPES),
        synthetic=True,
    )
    return RegistrySnapshot(
        version=SCHEMA_VERSION,
        default_server=DEFAULT_SERVER_ID,
        servers=MappingProxyType({DEFAULT_SERVER_ID: spec}),
        source_path=source_path,
        synthetic=True,
    )


# ---------------------------------------------------------------------------
# Atomic 0600 file persistence (shared via src/common/files.py)
# ---------------------------------------------------------------------------

def _atomic_write_json(path: str, payload: Mapping[str, Any]) -> None:
    _common_atomic_write_json(
        path,
        payload,
        indent=2,
        trailing_newline=True,
        retries=5,
        writer=_write_secret_file,
    )


# ---------------------------------------------------------------------------
# Stat-signature cached registry loader
# ---------------------------------------------------------------------------

StatSignature = Tuple[int, int, int]


class ServerRegistry:
    """Thread-safe, stat-signature-cached multi-MCP server registry."""

    def __init__(
        self,
        path: Optional[str] = None,
        env: Optional[Mapping[str, str]] = None,
    ) -> None:
        self._explicit_path = path
        self._env = env
        self._lock = threading.RLock()
        self._cache_path: Optional[str] = None
        self._cache_sig: Optional[StatSignature] = None
        self._cache_pool_defaults: Optional[PoolConfig] = None
        self._cache_snapshot: Optional[RegistrySnapshot] = None

    @property
    def path(self) -> str:
        return get_registry_path(self._explicit_path, env=self._env)

    def invalidate_cache(self) -> None:
        with self._lock:
            self._cache_path = None
            self._cache_sig = None
            self._cache_pool_defaults = None
            self._cache_snapshot = None

    def load(self) -> RegistrySnapshot:
        """Load and return the current immutable ``RegistrySnapshot``.

        Caches parsed snapshots by ``(st_mtime_ns, st_size, st_ino)``.
        Synthesizes a backwards-compatible default server when no file exists.
        Raises ``RegistryCorruptError`` or ``RegistryValidationError`` when an
        existing file is unreadable, malformed JSON, or schema-invalid.
        """
        reg_path = self.path
        pool_defaults = _default_pool_config(env=self._env)

        with self._lock:
            try:
                st = os.stat(reg_path)
            except FileNotFoundError:
                self._cache_path = None
                self._cache_sig = None
                self._cache_pool_defaults = None
                self._cache_snapshot = None
                return synthesize_default_snapshot(source_path=reg_path, env=self._env)
            except OSError as exc:
                raise RegistryCorruptError(f"cannot stat registry file {reg_path!r}: {exc}") from exc

            sig: StatSignature = (st.st_mtime_ns, st.st_size, st.st_ino)
            if (
                self._cache_snapshot is not None
                and self._cache_path == reg_path
                and self._cache_sig == sig
                and self._cache_pool_defaults == pool_defaults
            ):
                return self._cache_snapshot

            try:
                with open(reg_path, "r", encoding="utf-8") as f:
                    raw_data = json.load(f)
            except FileNotFoundError:
                self._cache_path = None
                self._cache_sig = None
                self._cache_pool_defaults = None
                self._cache_snapshot = None
                return synthesize_default_snapshot(source_path=reg_path, env=self._env)
            except json.JSONDecodeError as exc:
                raise RegistryCorruptError(
                    f"corrupt registry JSON in {reg_path!r}: {exc}"
                ) from exc
            except OSError as exc:
                raise RegistryCorruptError(
                    f"failed to read registry file {reg_path!r}: {exc}"
                ) from exc

            if not isinstance(raw_data, dict):
                raise RegistryCorruptError(
                    f"corrupt registry JSON in {reg_path!r}: root is not a JSON object"
                )

            snapshot = validate_registry_data(
                raw_data,
                source_path=reg_path,
                env=self._env,
            )
            self._cache_path = reg_path
            self._cache_sig = sig
            self._cache_pool_defaults = pool_defaults
            self._cache_snapshot = snapshot
            return snapshot

    def save(self, data: Any) -> RegistrySnapshot:
        """Validate and atomically save registry data with 0600 permissions."""
        reg_path = self.path
        payload = data.to_dict() if isinstance(data, RegistrySnapshot) else data
        snapshot = validate_registry_data(payload, source_path=reg_path, env=self._env)
        pool_defaults = _default_pool_config(env=self._env)

        with self._lock:
            _atomic_write_json(reg_path, snapshot.to_dict())
            try:
                st = os.stat(reg_path)
                sig: Optional[StatSignature] = (st.st_mtime_ns, st.st_size, st.st_ino)
            except OSError:
                sig = None
            self._cache_path = reg_path
            self._cache_sig = sig
            self._cache_pool_defaults = pool_defaults
            self._cache_snapshot = snapshot
            return snapshot

    def get_server(self, server_id: str, *, enabled_only: bool = False) -> Optional[ServerSpec]:
        return self.load().get_server(server_id, enabled_only=enabled_only)

    def get_default_server(self) -> ServerSpec:
        return self.load().get_default_server()

    def list_enabled_servers(self) -> Tuple[ServerSpec, ...]:
        return self.load().list_enabled_servers()

    def list_servers(self) -> Tuple[ServerSpec, ...]:
        return self.load().list_servers()


# Module-level cached registries keyed by resolved file path.
_GLOBAL_LOCK = threading.RLock()
_GLOBAL_REGISTRIES: Dict[str, ServerRegistry] = {}


def _get_cached_registry(
    path: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
) -> ServerRegistry:
    if env is not None:
        # Custom env mappings bypass global cache to keep callers isolated.
        return ServerRegistry(path=path, env=env)
    resolved = get_registry_path(path)
    with _GLOBAL_LOCK:
        reg = _GLOBAL_REGISTRIES.get(resolved)
        if reg is None:
            reg = ServerRegistry(path=resolved)
            _GLOBAL_REGISTRIES[resolved] = reg
        return reg


def clear_cache() -> None:
    """Clear all module-level stat-signature registry caches."""
    with _GLOBAL_LOCK:
        for reg in _GLOBAL_REGISTRIES.values():
            reg.invalidate_cache()
        _GLOBAL_REGISTRIES.clear()


def load_registry(
    path: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
) -> RegistrySnapshot:
    """Load the cached immutable ``RegistrySnapshot`` for ``path``."""
    return _get_cached_registry(path=path, env=env).load()


def save_registry(
    data: Any,
    path: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
) -> RegistrySnapshot:
    """Validate and atomically write registry data with 0600 permissions."""
    return _get_cached_registry(path=path, env=env).save(data)


def get_server(
    server_id: str,
    path: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
    *,
    enabled_only: bool = False,
) -> Optional[ServerSpec]:
    """Look up a single ``ServerSpec`` by ID."""
    return load_registry(path=path, env=env).get_server(server_id, enabled_only=enabled_only)


def get_default_server(
    path: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
) -> ServerSpec:
    """Return the default enabled ``ServerSpec``."""
    return load_registry(path=path, env=env).get_default_server()


def list_enabled_servers(
    path: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
) -> Tuple[ServerSpec, ...]:
    """Return an immutable tuple of all enabled ``ServerSpec`` entries."""
    return load_registry(path=path, env=env).list_enabled_servers()


def list_servers(
    path: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
) -> Tuple[ServerSpec, ...]:
    """Return an immutable tuple of all registered ``ServerSpec`` entries."""
    return load_registry(path=path, env=env).list_servers()


# ---------------------------------------------------------------------------
# Claude Desktop / Cursor mcpServers importer
# ---------------------------------------------------------------------------

def parse_mcp_servers_config(
    data: Any,
    *,
    env: Optional[Mapping[str, str]] = None,
) -> Tuple[Dict[str, Dict[str, Any]], Dict[str, str]]:
    """Parse a standard ``{"mcpServers": {...}}`` object into validated server dicts.

    Returns ``(servers_dict, renamed_ids)`` where ``renamed_ids`` maps original
    raw keys to normalized slug IDs when normalization changed the key.
    """
    if not isinstance(data, dict):
        raise RegistryValidationError(
            f"mcpServers config root must be a JSON object, got {type(data).__name__}"
        )

    raw_mcp_servers = data.get("mcpServers")
    if not isinstance(raw_mcp_servers, dict) or len(raw_mcp_servers) == 0:
        raise RegistryValidationError(
            "mcpServers: must be a non-empty object mapping server names to configs"
        )

    errors: List[str] = []
    defaults = _default_pool_config(env=env)
    normalized_servers: Dict[str, Dict[str, Any]] = {}
    origin_by_slug: Dict[str, str] = {}
    renamed_ids: Dict[str, str] = {}

    for raw_id, raw_entry in raw_mcp_servers.items():
        try:
            slug = normalize_server_id(raw_id)
        except RegistryValidationError as exc:
            errors.extend(exc.errors)
            continue

        if slug in origin_by_slug:
            errors.append(
                f"mcpServers: ID collision between {origin_by_slug[slug]!r} and "
                f"{raw_id!r} (both normalize to {slug!r})"
            )
            continue
        origin_by_slug[slug] = raw_id
        if slug != raw_id:
            renamed_ids[raw_id] = slug

        if not isinstance(raw_entry, dict):
            errors.append(
                f"mcpServers.{raw_id}: must be an object, got {type(raw_entry).__name__}"
            )
            continue

        candidate: Dict[str, Any] = {}
        if "command" in raw_entry:
            candidate["command"] = raw_entry["command"]
        if "args" in raw_entry:
            candidate["args"] = raw_entry["args"]
        if "env" in raw_entry:
            candidate["env"] = raw_entry["env"]
        if "cwd" in raw_entry:
            candidate["cwd"] = raw_entry["cwd"]
        if "description" in raw_entry:
            candidate["description"] = raw_entry["description"]
        if "pool" in raw_entry:
            candidate["pool"] = raw_entry["pool"]
        if "auth" in raw_entry:
            candidate["auth"] = raw_entry["auth"]
        if "tools" in raw_entry:
            candidate["tools"] = raw_entry["tools"]
        if "host_alias" in raw_entry:
            candidate["host_alias"] = raw_entry["host_alias"]

        if "enabled" in raw_entry:
            candidate["enabled"] = raw_entry["enabled"]
        elif "disabled" in raw_entry:
            if isinstance(raw_entry["disabled"], bool):
                candidate["enabled"] = not raw_entry["disabled"]
            else:
                errors.append(
                    f"mcpServers.{raw_id}.disabled: must be a boolean, "
                    f"got {type(raw_entry['disabled']).__name__}"
                )
                continue

        spec = _validate_server_entry(slug, candidate, defaults, errors)
        if spec is not None:
            normalized_servers[slug] = spec.to_dict()

    if errors:
        summary = "Invalid mcpServers import config:\n  - " + "\n  - ".join(errors)
        raise RegistryValidationError(summary, errors=errors)

    return normalized_servers, renamed_ids


def import_mcp_servers(
    source_path: str,
    *,
    target_path: Optional[str] = None,
    mode: str = "merge",
    default_server: Optional[str] = None,
    dry_run: bool = False,
    env: Optional[Mapping[str, str]] = None,
) -> ImportResult:
    """Import a Claude Desktop / Cursor ``mcpServers`` JSON file into the registry."""
    if mode not in ("merge", "replace"):
        raise RegistryValidationError(f"mode: must be 'merge' or 'replace', got {mode!r}")

    src = os.path.expanduser(source_path)
    try:
        with open(src, "r", encoding="utf-8") as f:
            raw_source = json.load(f)
    except FileNotFoundError as exc:
        raise RegistryError(f"import source file not found: {src!r}") from exc
    except json.JSONDecodeError as exc:
        raise RegistryCorruptError(f"invalid JSON in import source {src!r}: {exc}") from exc
    except OSError as exc:
        raise RegistryError(f"failed to read import source {src!r}: {exc}") from exc

    imported_servers, renamed_ids = parse_mcp_servers_config(raw_source, env=env)
    resolved_target = get_registry_path(target_path, env=env)

    merged_servers: Dict[str, Dict[str, Any]] = {}
    existing_default: Optional[str] = None

    if mode == "merge" and os.path.exists(resolved_target):
        existing_snapshot = load_registry(path=resolved_target, env=env)
        for sid, spec in existing_snapshot.servers.items():
            merged_servers[sid] = spec.to_dict()
        existing_default = existing_snapshot.default_server

    for sid, spec_dict in imported_servers.items():
        merged_servers[sid] = spec_dict

    chosen_default: Optional[str] = None
    if default_server is not None:
        if default_server in merged_servers:
            chosen_default = default_server
        elif default_server in renamed_ids:
            chosen_default = renamed_ids[default_server]
        else:
            chosen_default = default_server
    elif (
        mode == "merge"
        and existing_default is not None
        and existing_default in merged_servers
        and merged_servers[existing_default].get("enabled", True)
    ):
        chosen_default = existing_default
    else:
        for sid in imported_servers:
            if merged_servers[sid].get("enabled", True):
                chosen_default = sid
                break
        if chosen_default is None:
            for sid, spec_dict in merged_servers.items():
                if spec_dict.get("enabled", True):
                    chosen_default = sid
                    break

    final_payload = {
        "version": SCHEMA_VERSION,
        "default_server": chosen_default or "",
        "servers": merged_servers,
    }

    # Always validate the final merged/replaced registry before writing.
    snapshot = validate_registry_data(final_payload, source_path=resolved_target, env=env)

    if not dry_run:
        snapshot = save_registry(snapshot, path=resolved_target, env=env)

    return ImportResult(
        target_path=resolved_target,
        mode=mode,
        imported_ids=tuple(imported_servers.keys()),
        renamed_ids=MappingProxyType(renamed_ids),
        default_server=snapshot.default_server,
        total_servers=len(snapshot.servers),
        written=not dry_run,
    )


# ---------------------------------------------------------------------------
# Preflight validation & client connection snippet builders (pure stdlib)
# ---------------------------------------------------------------------------

_MASKED_SECRET_PLACEHOLDERS = frozenset({"••••••••", "[MASKED]", "***", "<REDACTED>"})
_SECRET_ENV_KEY_RE = re.compile(
    r"(?:TOKEN|SECRET|API[_-]?KEY|PASSWORD|PASSWD|CREDENTIAL|AUTH|BEARER|PRIVATE[_-]?KEY|PAT)\Z|"
    r"(?:^|_)(?:TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|APIKEY|AUTH|PRIVATE_KEY|ACCESS_KEY|SECRET_KEY)(?:_|$)",
    re.IGNORECASE,
)
_SECRET_ENV_VALUE_RE = re.compile(
    r"\A(?:ghp_|gho_|ghu_|ghs_|github_pat_|sk-|sk_|xox[baprs]-|AIza[0-9A-Za-z_-]{10,}|"
    r"AKIA[0-9A-Z]{12,}|glpat-|npm_[A-Za-z0-9]{10,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})"
)


def _looks_like_plaintext_secret(key: str, value: str) -> bool:
    """Return True if an env key/value pair looks like a plaintext secret (never echoes value)."""
    if not isinstance(value, str):
        return False
    stripped = value.strip()
    if not stripped or stripped in _MASKED_SECRET_PLACEHOLDERS:
        return False
    # Ignore obvious env-var interpolation placeholders like ${TOKEN} or $TOKEN or <TOKEN>
    if (
        (stripped.startswith("${") and stripped.endswith("}"))
        or (stripped.startswith("<") and stripped.endswith(">"))
    ):
        return False
    if _SECRET_ENV_VALUE_RE.match(stripped):
        return True
    if isinstance(key, str) and _SECRET_ENV_KEY_RE.search(key):
        return len(stripped) >= 6
    return False


def preflight_server_spec(
    server_id: str,
    command: Optional[str],
    *,
    cwd: Optional[str] = None,
    env: Optional[Mapping[str, Any]] = None,
) -> List[Dict[str, Any]]:
    """Run non-blocking local preflight checks for a single server spec.

    Checks:
      1. ``command`` availability on PATH (or executable file if path-qualified).
      2. ``cwd`` directory existence when specified.
      3. Plaintext secret-like ``env`` values (never echoes raw secret values).
    """
    warnings: List[Dict[str, Any]] = []
    sid = str(server_id or "server")

    # 1. Command check
    if isinstance(command, str) and command.strip():
        cmd = command.strip()
        has_sep = ("/" in cmd) or ("\\" in cmd) or (os.sep in cmd)
        if has_sep:
            expanded_cmd = os.path.expanduser(cmd)
            if not (os.path.isfile(expanded_cmd) and os.access(expanded_cmd, os.X_OK)):
                warnings.append({
                    "field": "command",
                    "server_id": sid,
                    "code": "command_not_found",
                    "severity": "warning",
                    "message": f"{sid}: command {cmd!r} not found or not executable",
                })
        else:
            if shutil.which(cmd) is None:
                warnings.append({
                    "field": "command",
                    "server_id": sid,
                    "code": "command_not_found",
                    "severity": "warning",
                    "message": f"{sid}: command {cmd!r} not found on PATH",
                })

    # 2. Working directory check
    if isinstance(cwd, str) and cwd.strip():
        cwd_clean = cwd.strip()
        expanded_cwd = os.path.expanduser(cwd_clean)
        if not os.path.isdir(expanded_cwd):
            warnings.append({
                "field": "cwd",
                "server_id": sid,
                "code": "cwd_not_found",
                "severity": "warning",
                "message": f"{sid}: cwd {cwd_clean!r} does not exist",
            })

    # 3. Plaintext secret heuristic on env values (NEVER include raw value)
    if isinstance(env, Mapping):
        for key in sorted(env.keys()):
            val = env.get(key)
            if isinstance(key, str) and isinstance(val, str) and _looks_like_plaintext_secret(key, val):
                warnings.append({
                    "field": f"env.{key}",
                    "server_id": sid,
                    "code": "plaintext_secret",
                    "severity": "warning",
                    "message": f"{sid}: env.{key} looks like a plaintext secret (masked on save)",
                })

    return warnings


def preflight_servers_map(
    servers_map: Mapping[str, Mapping[str, Any]],
) -> List[Dict[str, Any]]:
    """Run ``preflight_server_spec`` across a mapping of server ID -> spec dict."""
    all_warnings: List[Dict[str, Any]] = []
    for sid, spec in servers_map.items():
        if not isinstance(spec, Mapping):
            continue
        all_warnings.extend(
            preflight_server_spec(
                str(sid),
                spec.get("command") if isinstance(spec.get("command"), str) else None,
                cwd=spec.get("cwd") if isinstance(spec.get("cwd"), str) else None,
                env=spec.get("env") if isinstance(spec.get("env"), Mapping) else None,
            )
        )
    return all_warnings


def build_client_snippets(
    spec: ServerSpec,
    *,
    public_host: str = "",
    proxy_port: int = 8020,
    is_default: bool = False,
    public_base_domain: str = "",
) -> Dict[str, Any]:
    """Generate copy-ready MCP client snippets for a ServerSpec without leaking secrets."""
    clean_host = str(public_host or "").strip().lower().rstrip(".")
    clean_base_domain = str(public_base_domain or "").strip().lower().rstrip(".")
    endpoint_path = f"/mcp/{spec.id}"
    local_url = f"http://127.0.0.1:{int(proxy_port)}{endpoint_path}"
    public_url = f"https://{clean_host}{endpoint_path}" if clean_host else ""
    aggregated_public_url = f"https://{clean_host}/mcp" if clean_host else ""
    aggregated_local_url = f"http://127.0.0.1:{int(proxy_port)}/mcp"

    sub_label = spec.host_alias or spec.id
    subdomain_url = (
        f"https://{sub_label}.{clean_base_domain}/mcp"
        if clean_base_domain and HOST_ALIAS_RE.match(sub_label)
        else ""
    )

    primary_url = subdomain_url or public_url or local_url
    public_host_configured = bool(clean_host or subdomain_url)

    # 1. Gemini Web & ChatGPT
    gemini_lines = [
        f"Connector URL: {primary_url}",
        f"Authentication: OAuth 2.1 (Dynamic Client Registration + PKCE)",
        f"Scopes: {' '.join(spec.auth.scopes)}",
    ]
    if aggregated_public_url:
        gemini_lines.append(
            f"Multi-MCP Aggregated URL (recommended for 2+ servers on Gemini Web): {aggregated_public_url}"
        )
    elif not public_host_configured:
        gemini_lines.append(
            f"Note: MCP_PUBLIC_HOST is not set; showing local URL ({local_url}). "
            "Expose port 8020 over HTTPS (e.g. Tailscale Funnel) for Gemini Web / ChatGPT."
        )
    gemini_snippet = "\n".join(gemini_lines)

    # 2. Claude Desktop (via mcp-remote)
    claude_cfg = {
        "mcpServers": {
            spec.id: {
                "command": "npx",
                "args": ["-y", "mcp-remote", primary_url],
            }
        }
    }
    claude_snippet = json.dumps(claude_cfg, indent=2)

    # 3. Cursor (Streamable HTTP + Bearer placeholder)
    cursor_cfg = {
        "mcpServers": {
            spec.id: {
                "url": primary_url,
                "headers": {
                    "Authorization": "Bearer <ACCESS_TOKEN>",
                },
            }
        }
    }
    cursor_snippet = json.dumps(cursor_cfg, indent=2)

    # 4. MCP Inspector CLI
    inspector_snippet = (
        f"npx @modelcontextprotocol/inspector --transport http "
        f"--server-url {shlex.quote(primary_url)}"
    )

    # 5. curl smoke test (initialize handshake)
    init_body = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "curl-smoke-test", "version": "1.0.0"},
            },
        },
        separators=(",", ":"),
    )
    curl_snippet = (
        f"curl -sS -X POST {shlex.quote(primary_url)} \\\n"
        f"  -H 'Content-Type: application/json' \\\n"
        f"  -H 'Accept: application/json, text/event-stream' \\\n"
        f"  -H 'Authorization: Bearer <ACCESS_TOKEN>' \\\n"
        f"  -d {shlex.quote(init_body)}"
    )

    clients = [
        {
            "id": "gemini_web",
            "label": "Gemini Web & ChatGPT",
            "language": "text",
            "snippet": gemini_snippet,
        },
        {
            "id": "claude_desktop",
            "label": "Claude Desktop",
            "language": "json",
            "snippet": claude_snippet,
        },
        {
            "id": "cursor",
            "label": "Cursor",
            "language": "json",
            "snippet": cursor_snippet,
        },
        {
            "id": "mcp_inspector",
            "label": "MCP Inspector",
            "language": "bash",
            "snippet": inspector_snippet,
        },
        {
            "id": "curl",
            "label": "curl Smoke Test",
            "language": "bash",
            "snippet": curl_snippet,
        },
    ]

    return {
        "server_id": spec.id,
        "is_default": bool(is_default),
        "public_host": clean_host,
        "public_base_domain": clean_base_domain,
        "public_host_configured": public_host_configured,
        "endpoint_path": endpoint_path,
        "local_url": local_url,
        "public_url": public_url,
        "subdomain_url": subdomain_url,
        "aggregated_url": aggregated_public_url or aggregated_local_url,
        "primary_url": primary_url,
        "cli_command": f"python3 src/registry.py snippets {spec.id}",
        "clients": clients,
        "snippets": {c["id"]: c["snippet"] for c in clients},
    }


_PUBLIC_ENV_KEYS = frozenset({
    "MCP_PUBLIC_HOST",
    "MCP_PUBLIC_BASE_DOMAIN",
    "MCP_PROXY_PORT",
})


def _read_public_env_defaults(env: Optional[Mapping[str, str]] = None) -> Dict[str, str]:
    """Read only non-secret public routing keys from ``<MCP_PROXY_CONF>/env`` if present."""
    env_path = os.path.join(get_conf_dir(env), "env")
    result: Dict[str, str] = {}
    if not os.path.isfile(env_path):
        return result
    try:
        with open(env_path, "r", encoding="utf-8", errors="replace") as fh:
            for raw_line in fh:
                line = raw_line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, val = line.split("=", 1)
                key = key.strip()
                if key.startswith("export "):
                    key = key[7:].strip()
                if key not in _PUBLIC_ENV_KEYS:
                    continue
                val = val.strip()
                if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
                    val = val[1:-1]
                result[key] = val.strip()
    except OSError:
        return {}
    return result


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="registry.py",
        description="Manage GeminiWebMCP multi-server registry (mcp_servers.json).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_import = sub.add_parser(
        "import",
        help="Import a standard Claude Desktop / Cursor mcpServers JSON file.",
    )
    p_import.add_argument("source", help="Path to source JSON file containing mcpServers.")
    p_import.add_argument(
        "-o",
        "--output",
        default=None,
        help="Target registry path (defaults to MCP_REGISTRY_FILE or <MCP_PROXY_CONF>/mcp_servers.json).",
    )
    p_import.add_argument(
        "--mode",
        choices=("merge", "replace"),
        default="merge",
        help="Merge into existing registry (default) or replace it completely.",
    )
    p_import.add_argument(
        "--default-server",
        default=None,
        help="Server ID to set as default_server.",
    )
    p_import.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate and preview import without writing to disk.",
    )

    p_validate = sub.add_parser(
        "validate",
        help="Validate an existing mcp_servers.json registry file.",
    )
    p_validate.add_argument(
        "-f",
        "--file",
        default=None,
        help="Registry file path (defaults to MCP_REGISTRY_FILE or <MCP_PROXY_CONF>/mcp_servers.json).",
    )

    p_list = sub.add_parser(
        "list",
        help="List registered MCP servers (never prints raw env values).",
    )
    p_list.add_argument(
        "-f",
        "--file",
        default=None,
        help="Registry file path (defaults to MCP_REGISTRY_FILE or <MCP_PROXY_CONF>/mcp_servers.json).",
    )
    p_list.add_argument(
        "--all",
        action="store_true",
        dest="include_disabled",
        help="Include disabled servers in output.",
    )

    p_snippets = sub.add_parser(
        "snippets",
        help="Print copy-ready MCP client connection snippets (never prints raw secrets).",
    )
    p_snippets.add_argument(
        "server_id",
        nargs="?",
        default=None,
        help="Server ID to generate snippets for (defaults to the registry default_server).",
    )
    p_snippets.add_argument(
        "-f",
        "--file",
        default=None,
        help="Registry file path (defaults to MCP_REGISTRY_FILE or <MCP_PROXY_CONF>/mcp_servers.json).",
    )
    p_snippets.add_argument(
        "--public-host",
        default=None,
        help="Public HTTPS hostname (defaults to MCP_PUBLIC_HOST env or <MCP_PROXY_CONF>/env).",
    )
    p_snippets.add_argument(
        "--public-base-domain",
        default=None,
        help="Public base domain for subdomain routing (defaults to MCP_PUBLIC_BASE_DOMAIN env or <MCP_PROXY_CONF>/env).",
    )
    p_snippets.add_argument(
        "--proxy-port",
        type=int,
        default=None,
        help="Local proxy port (defaults to MCP_PROXY_PORT env, <MCP_PROXY_CONF>/env, or 8020).",
    )
    p_snippets.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Output snippets payload as JSON.",
    )

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "import":
            result = import_mcp_servers(
                args.source,
                target_path=args.output,
                mode=args.mode,
                default_server=args.default_server,
                dry_run=args.dry_run,
            )
            action = "Validated (dry-run)" if not result.written else "Imported"
            print(
                f"{action} {len(result.imported_ids)} server(s) "
                f"[{result.mode}] -> {result.target_path}"
            )
            print(f"Default server: {result.default_server}")
            print(f"Total servers: {result.total_servers}")
            for sid in result.imported_ids:
                print(f"  - {sid}")
            if result.renamed_ids:
                print("Normalized server IDs:")
                for raw_id, slug in result.renamed_ids.items():
                    print(f"  - {raw_id!r} -> {slug!r}")
            return 0

        if args.command == "validate":
            reg_path = get_registry_path(args.file)
            if not os.path.exists(reg_path):
                print(f"Registry file not found: {reg_path}", file=sys.stderr)
                return 1
            snapshot = load_registry(path=reg_path)
            print(
                f"Valid registry ({reg_path}): version={snapshot.version}, "
                f"default_server={snapshot.default_server}, "
                f"servers={len(snapshot.servers)} "
                f"({len(snapshot.list_enabled_servers())} enabled)"
            )
            return 0

        if args.command == "list":
            snapshot = load_registry(path=args.file)
            specs = snapshot.list_servers() if args.include_disabled else snapshot.list_enabled_servers()
            source_label = "synthetic fallback" if snapshot.synthetic else str(snapshot.source_path)
            print(f"Registry: {source_label} (default: {snapshot.default_server})")
            for spec in specs:
                marker = "*" if spec.id == snapshot.default_server else " "
                status = "enabled" if spec.enabled else "disabled"
                env_count = len(spec.env)
                print(
                    f" {marker} {spec.id} [{status}] cmd={spec.command!r} "
                    f"args={len(spec.args)} env_keys={env_count} "
                    f"pool={spec.pool.pool_size}/{spec.pool.idle_ttl}s "
                    f"scopes={','.join(spec.auth.scopes)}"
                )
            return 0

        if args.command == "snippets":
            snapshot = load_registry(path=args.file)
            target_id = args.server_id if args.server_id is not None else snapshot.default_server
            spec = snapshot.get_server(target_id)
            if spec is None:
                available = ", ".join(sorted(snapshot.servers.keys()))
                print(
                    f"Error: Server {target_id!r} not found in registry (available: {available})",
                    file=sys.stderr,
                )
                return 1

            env_defaults = _read_public_env_defaults()
            if args.public_host is not None:
                public_host = args.public_host
            elif "MCP_PUBLIC_HOST" in os.environ:
                public_host = os.environ.get("MCP_PUBLIC_HOST", "")
            else:
                public_host = env_defaults.get("MCP_PUBLIC_HOST", "")

            if args.public_base_domain is not None:
                public_base_domain = args.public_base_domain
            elif "MCP_PUBLIC_BASE_DOMAIN" in os.environ:
                public_base_domain = os.environ.get("MCP_PUBLIC_BASE_DOMAIN", "")
            else:
                public_base_domain = env_defaults.get("MCP_PUBLIC_BASE_DOMAIN", "")

            if args.proxy_port is not None:
                if args.proxy_port < 1 or args.proxy_port > 65535:
                    print(
                        f"Error: --proxy-port must be between 1 and 65535, got {args.proxy_port}",
                        file=sys.stderr,
                    )
                    return 1
                proxy_port = args.proxy_port
            else:
                merged_port_env = dict(env_defaults)
                if "MCP_PROXY_PORT" in os.environ:
                    merged_port_env["MCP_PROXY_PORT"] = os.environ["MCP_PROXY_PORT"]
                proxy_port = _env_int(
                    "MCP_PROXY_PORT",
                    8020,
                    minimum=1,
                    maximum=65535,
                    env=merged_port_env,
                    on_invalid="default",
                )

            payload = build_client_snippets(
                spec,
                public_host=public_host,
                proxy_port=proxy_port,
                is_default=(spec.id == snapshot.default_server),
                public_base_domain=public_base_domain,
            )
            if args.as_json:
                print(json.dumps(payload, indent=2))
                return 0

            default_tag = " (default)" if payload["is_default"] else ""
            print(f"Client snippets for server: {spec.id}{default_tag}")
            print(f"Primary URL: {payload['primary_url']}")
            print(f"Aggregated URL: {payload['aggregated_url']}")
            for client in payload["clients"]:
                print(f"\n=== {client['label']} ===")
                print(client["snippet"])
            return 0

    except RegistryError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
