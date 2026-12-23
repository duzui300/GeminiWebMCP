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

SCHEMA_VERSION = 1
DEFAULT_SERVER_ID = "default"
DEFAULT_CONF_DIR = "~/.config/mcp-auth-proxy"
DEFAULT_REGISTRY_FILENAME = "mcp_servers.json"
DEFAULT_DC_VERSION = "0.3.6"
DEFAULT_POOL_SIZE = 8
DEFAULT_IDLE_TTL = 300.0
DEFAULT_SCOPES: Tuple[str, ...] = ("mcp:read", "mcp:write")

# Match URL-safe slug IDs without allowing trailing newlines (\Z, not $).
SERVER_ID_RE = re.compile(r"\A[a-z0-9][a-z0-9_-]{0,63}\Z")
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

_ALLOWED_ROOT_KEYS = frozenset({"version", "default_server", "servers"})
_ALLOWED_SERVER_KEYS = frozenset({
    "command",
    "args",
    "env",
    "cwd",
    "enabled",
    "description",
    "pool",
    "auth",
})
_ALLOWED_POOL_KEYS = frozenset({"pool_size", "idle_ttl"})
_ALLOWED_AUTH_KEYS = frozenset({"scopes"})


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

    def to_dict(self) -> Dict[str, Any]:
        return {
            "pool_size": self.pool_size,
            "idle_ttl": self.idle_ttl,
        }


@dataclass(frozen=True)
class AuthConfig:
    """Immutable OAuth/authorization configuration for an MCP server."""

    scopes: Tuple[str, ...] = DEFAULT_SCOPES

    def to_dict(self) -> Dict[str, Any]:
        return {
            "scopes": list(self.scopes),
        }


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
        return data

    def __repr__(self) -> str:
        # Never expose raw env values in repr/logs.
        env_keys = tuple(sorted(self.env.keys()))
        return (
            f"ServerSpec(id={self.id!r}, command={self.command!r}, "
            f"args={self.args!r}, env_keys={env_keys!r}, cwd={self.cwd!r}, "
            f"enabled={self.enabled!r}, description={self.description!r}, "
            f"pool={self.pool!r}, auth={self.auth!r}, synthetic={self.synthetic!r})"
        )


@dataclass(frozen=True)
class RegistrySnapshot:
    """Immutable parsed snapshot of the multi-MCP server registry."""

    version: int
    default_server: str
    servers: Mapping[str, ServerSpec]
    source_path: Optional[str] = None
    synthetic: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.servers, MappingProxyType):
            object.__setattr__(self, "servers", MappingProxyType(dict(self.servers)))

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
        return {
            "version": self.version,
            "default_server": self.default_server,
            "servers": {
                server_id: spec.to_dict()
                for server_id, spec in self.servers.items()
            },
        }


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


def _env_lookup(env: Optional[Mapping[str, str]] = None) -> Mapping[str, str]:
    return os.environ if env is None else env


def _env_int(
    name: str,
    default: int,
    *,
    minimum: Optional[int] = None,
    maximum: Optional[int] = None,
    env: Optional[Mapping[str, str]] = None,
) -> int:
    raw = _env_lookup(env).get(name)
    if raw is None or not str(raw).strip():
        val = int(default)
    else:
        try:
            val = int(str(raw).strip())
        except ValueError as exc:
            raise ValueError(f"Invalid integer for {name}: {raw!r}") from exc
    if minimum is not None and val < minimum:
        val = minimum
    if maximum is not None and val > maximum:
        val = maximum
    return val


def _env_float(
    name: str,
    default: float,
    *,
    minimum: Optional[float] = None,
    maximum: Optional[float] = None,
    env: Optional[Mapping[str, str]] = None,
) -> float:
    raw = _env_lookup(env).get(name)
    if raw is None or not str(raw).strip():
        val = float(default)
    else:
        try:
            val = float(str(raw).strip())
        except ValueError as exc:
            raise ValueError(f"Invalid float for {name}: {raw!r}") from exc
    if not math.isfinite(val):
        raise ValueError(f"Non-finite float for {name}: {raw!r}")
    if minimum is not None and val < minimum:
        val = minimum
    if maximum is not None and val > maximum:
        val = maximum
    return val


def get_conf_dir(env: Optional[Mapping[str, str]] = None) -> str:
    """Resolve ``MCP_PROXY_CONF`` directory path."""
    raw = _env_lookup(env).get("MCP_PROXY_CONF", "").strip()
    return os.path.expanduser(raw or DEFAULT_CONF_DIR)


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

    return PoolConfig(pool_size=pool_size, idle_ttl=idle_ttl)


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

    if errors:
        summary = "Invalid MCP server registry:\n  - " + "\n  - ".join(errors)
        raise RegistryValidationError(summary, errors=errors)

    return RegistrySnapshot(
        version=int(version),
        default_server=default_server,
        servers=MappingProxyType(servers),
        source_path=source_path,
        synthetic=False,
    )


# ---------------------------------------------------------------------------
# Backwards-compatible fallback resolution (matches src/bridge.py)
# ---------------------------------------------------------------------------

def _split_child_cmd(cmd_str: str) -> List[str]:
    """Split MCP_CHILD_CMD into argv safely on both Windows and POSIX."""
    if os.name == "nt":
        try:
            import ctypes
            from ctypes import wintypes

            shell32 = ctypes.windll.shell32
            kernel32 = ctypes.windll.kernel32
            shell32.CommandLineToArgvW.argtypes = [
                wintypes.LPCWSTR,
                ctypes.POINTER(ctypes.c_int),
            ]
            shell32.CommandLineToArgvW.restype = ctypes.POINTER(wintypes.LPWSTR)
            kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
            argc = ctypes.c_int(0)
            argv_p = shell32.CommandLineToArgvW(cmd_str, ctypes.byref(argc))
            if argv_p:
                try:
                    return [argv_p[i] for i in range(argc.value)]
                finally:
                    kernel32.LocalFree(argv_p)
        except Exception:
            pass
        parts = shlex.split(cmd_str, posix=False)
        return [
            p[1:-1] if len(p) >= 2 and p[0] == '"' and p[-1] == '"' else p
            for p in parts
        ]
    return shlex.split(cmd_str, posix=True)


def _which_executable(name: str) -> Optional[str]:
    """Locate a launchable executable/shim, preferring .cmd and skipping .ps1 on Windows."""
    if os.name == "nt":
        for candidate in (f"{name}.cmd", f"{name}.exe", name):
            found = shutil.which(candidate)
            if found and not found.lower().endswith(".ps1"):
                return found
        return None
    return shutil.which(name)


def _dc_package_version(entrypoint_path: str) -> str:
    pkg_path = os.path.join(os.path.dirname(os.path.dirname(entrypoint_path)), "package.json")
    try:
        with open(pkg_path, "r", encoding="utf-8") as f:
            ver = json.load(f).get("version")
            return str(ver).strip() if ver else ""
    except (OSError, ValueError):
        return ""


def _find_cached_dc_entrypoint(
    dc_version: str,
    env: Optional[Mapping[str, str]] = None,
) -> Optional[str]:
    """Locate cached @wonderwhy-er/desktop-commander dist/index.js matching dc_version."""
    env_map = _env_lookup(env)
    candidates: List[str] = []
    if os.name == "nt":
        local_app = env_map.get("LOCALAPPDATA", "")
        app_data = env_map.get("APPDATA", "")
        if app_data:
            candidates.append(
                os.path.join(
                    app_data,
                    "npm",
                    "node_modules",
                    "@wonderwhy-er",
                    "desktop-commander",
                    "dist",
                    "index.js",
                )
            )
        if local_app:
            candidates.extend(
                glob.glob(
                    os.path.join(
                        local_app,
                        "npm-cache",
                        "_npx",
                        "*",
                        "node_modules",
                        "@wonderwhy-er",
                        "desktop-commander",
                        "dist",
                        "index.js",
                    )
                )
            )
    else:
        home = os.path.expanduser("~")
        candidates.extend(
            glob.glob(
                os.path.join(
                    home,
                    ".npm",
                    "_npx",
                    "*",
                    "node_modules",
                    "@wonderwhy-er",
                    "desktop-commander",
                    "dist",
                    "index.js",
                )
            )
        )
        for prefix in ("/usr/local/lib", "/opt/homebrew/lib", os.path.join(home, ".local/lib")):
            candidates.append(
                os.path.join(
                    prefix,
                    "node_modules",
                    "@wonderwhy-er",
                    "desktop-commander",
                    "dist",
                    "index.js",
                )
            )
    existing = [
        p for p in candidates if os.path.isfile(p) and _dc_package_version(p) == dc_version
    ]
    if not existing:
        return None
    existing.sort(key=lambda p: os.path.getmtime(p), reverse=True)
    return existing[0]


def resolve_fallback_argv(env: Optional[Mapping[str, str]] = None) -> Tuple[str, ...]:
    """Resolve fallback stdio MCP command from MCP_CHILD_CMD or Desktop Commander."""
    env_map = _env_lookup(env)
    override = env_map.get("MCP_CHILD_CMD", "").strip()
    if override:
        parts = _split_child_cmd(override)
        if not parts:
            raise RegistryValidationError("MCP_CHILD_CMD parsed to an empty command")
        return tuple(parts)

    dc_version = env_map.get("MCP_DC_VERSION", DEFAULT_DC_VERSION).strip() or DEFAULT_DC_VERSION
    node_bin = shutil.which("node")
    dc_js = _find_cached_dc_entrypoint(dc_version, env=env_map)
    if node_bin and dc_js:
        return (node_bin, dc_js)

    npx_bin = _which_executable("npx")
    if npx_bin:
        return (npx_bin, "-y", f"@wonderwhy-er/desktop-commander@{dc_version}")

    dc_bin = _which_executable("desktop-commander")
    if dc_bin:
        return (dc_bin,)

    # Keep metadata-only consumers working even when node/npx is not on PATH.
    return ("npx", "-y", f"@wonderwhy-er/desktop-commander@{dc_version}")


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
# Atomic 0600 file persistence (matches src/server.py)
# ---------------------------------------------------------------------------

def _write_secret_file(path: str, text: str) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, mode=0o700, exist_ok=True)
        try:
            os.chmod(parent, 0o700)
        except OSError:
            pass
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
        f.flush()
        try:
            os.fsync(f.fileno())
        except OSError:
            pass
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _atomic_write_json(path: str, payload: Mapping[str, Any]) -> None:
    abs_path = os.path.abspath(path)
    tmp = f"{abs_path}.tmp.{os.getpid()}.{threading.get_ident()}"
    serialized = json.dumps(payload, indent=2) + "\n"
    _write_secret_file(tmp, serialized)
    last_exc: Optional[OSError] = None
    try:
        for attempt in range(3):
            try:
                os.replace(tmp, abs_path)
                break
            except OSError as exc:
                last_exc = exc
                if attempt < 2:
                    time.sleep(0.05)
        else:
            assert last_exc is not None
            raise last_exc
    except BaseException:
        try:
            if os.path.exists(tmp):
                os.unlink(tmp)
        except OSError:
            pass
        raise
    try:
        os.chmod(abs_path, 0o600)
    except OSError:
        pass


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

    except RegistryError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
