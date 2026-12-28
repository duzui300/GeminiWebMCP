"""Schema and field-level validators for mcp_servers.json.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import math
import re
from types import MappingProxyType
from typing import Any, Dict, List, Mapping, Optional, Tuple
import warnings

from common.env import env_float as _env_float, env_int as _env_int

from .models import (
    AGGREGATE_MODES, DEFAULT_IDLE_TTL,
    DEFAULT_POOL_SIZE, DEFAULT_SCOPES, HOST_ALIAS_RE, POOL_ISOLATION_MODES,
    RESERVED_SERVER_IDS, SCHEMA_VERSION, SCOPE_TOKEN_RE, SERVER_ID_RE, TOOL_PREFIX_RE,
    _ALLOWED_AUTH_KEYS, _ALLOWED_BUNDLE_KEYS, _ALLOWED_POOL_KEYS, _ALLOWED_ROOT_KEYS,
    _ALLOWED_SERVER_KEYS,
    _ALLOWED_TOOLS_KEYS,
    AuthConfig,
    BundleSpec,
    PoolConfig,
    RegistrySnapshot,
    RegistryValidationError,
    ServerSpec,
    ToolFilterConfig,
)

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
            errors.append(f"{prefix}.pool.isolation: must be one of {sorted(POOL_ISOLATION_MODES)}")
        else:
            isolation = val

    default_recycle = True if isolation == "exclusive" else False
    recycle_on_close = default_recycle
    if "recycle_on_close" in raw_pool and raw_pool["recycle_on_close"] is not None:
        val = raw_pool["recycle_on_close"]
        if not isinstance(val, bool):
            errors.append(f"{prefix}.pool.recycle_on_close: must be a boolean, got {type(val).__name__}")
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
                    errors.append(f"{prefix}.allow[{idx}]: must be a non-empty string without NUL bytes")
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
                    errors.append(f"{prefix}.deny[{idx}]: must be a non-empty string without NUL bytes")
                else:
                    deny_list.append(pat)

    tool_prefix: Optional[str] = None
    if "prefix" in raw_tools and raw_tools["prefix"] is not None:
        raw_pref = raw_tools["prefix"]
        if not isinstance(raw_pref, str) or not TOOL_PREFIX_RE.match(raw_pref):
            errors.append(f"{prefix}.prefix: must be a non-empty printable ASCII string (1-64 chars, no whitespace)")
        else:
            tool_prefix = raw_pref

    return ToolFilterConfig(
        allow=tuple(allow_list),
        deny=tuple(deny_list),
        prefix=tool_prefix,
    )


def validate_host_alias(raw_alias: Any, prefix: str, errors: List[str]) -> Optional[str]:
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

        host_alias = validate_host_alias(raw_bundle.get("host_alias"), prefix, errors)

        bundles[bid] = BundleSpec(
            id=bid,
            servers=tuple(member_ids),
            description=desc,
            auth=auth_cfg,
            tools=MappingProxyType(bundle_tools),
            host_alias=host_alias,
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
    host_alias = validate_host_alias(raw.get("host_alias"), prefix, errors)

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
            errors.append(f"default_server: {default_server!r} does not match any configured server")
        elif not servers[default_server].enabled:
            errors.append(f"default_server: {default_server!r} references a disabled server")

    # Optional root aggregate_mode
    aggregate_mode: Optional[str] = None
    if "aggregate_mode" in data and data["aggregate_mode"] is not None:
        raw_mode = data["aggregate_mode"]
        if not isinstance(raw_mode, str) or raw_mode not in AGGREGATE_MODES:
            errors.append(f"aggregate_mode: must be one of {sorted(AGGREGATE_MODES)}")
        else:
            aggregate_mode = raw_mode

    # Optional root bundles
    bundles = _validate_bundles(data.get("bundles"), servers, errors)

    # Validate host_alias uniqueness and non-shadowing across servers and bundles.
    seen_aliases: Dict[str, str] = {}
    for sid, spec in servers.items():
        if spec.host_alias is None:
            continue
        alias = spec.host_alias
        if alias in servers and alias != sid:
            errors.append(f"servers.{sid}.host_alias: {alias!r} shadows existing server ID {alias!r}")
        elif alias in bundles:
            errors.append(f"servers.{sid}.host_alias: {alias!r} shadows existing bundle ID {alias!r}")
        if spec.enabled:
            if alias in seen_aliases:
                errors.append(f"servers.{sid}.host_alias: {alias!r} duplicates host_alias already used by {seen_aliases[alias]}")
            else:
                seen_aliases[alias] = f"server {sid!r}"

    for bid, bundle in bundles.items():
        if bundle.host_alias is None:
            continue
        alias = bundle.host_alias
        if alias in servers:
            errors.append(f"bundles.{bid}.host_alias: {alias!r} shadows existing server ID {alias!r}")
        elif alias in bundles and alias != bid:
            errors.append(f"bundles.{bid}.host_alias: {alias!r} shadows existing bundle ID {alias!r}")
        if alias in seen_aliases:
            errors.append(f"bundles.{bid}.host_alias: {alias!r} duplicates host_alias already used by {seen_aliases[alias]}")
        else:
            seen_aliases[alias] = f"bundle {bid!r}"

    if errors:
        summary = "Invalid MCP server registry:\n  - " + "\n  - ".join(errors)
        raise RegistryValidationError(summary, errors=errors)

    sep = ((env or {}).get("MCP_TOOL_SEPARATOR") or "").strip() or "__"
    for warn_msg in detect_prefix_collisions(servers, bundles, separator=sep):
        warnings.warn(warn_msg, UserWarning, stacklevel=2)

    assert version is not None and default_server is not None
    return RegistrySnapshot(
        version=int(version),
        default_server=str(default_server),
        servers=MappingProxyType(servers),
        source_path=source_path,
        synthetic=False,
        aggregate_mode=aggregate_mode,
        bundles=MappingProxyType(bundles),
    )


def _check_prefix_pairs(pairs: List[Tuple[str, str]], scope: str, out: List[str]) -> None:
    for i in range(len(pairs)):
        s1, p1 = pairs[i]
        for j in range(i + 1, len(pairs)):
            s2, p2 = pairs[j]
            if p1 == p2:
                out.append(f"{scope}: colliding tool prefix {p1!r} shared by servers {s1!r} and {s2!r}")
            elif p1.startswith(p2) or p2.startswith(p1):
                out.append(f"{scope}: overlapping tool prefixes {p1!r} ({s1!r}) and {p2!r} ({s2!r})")


def detect_prefix_collisions(
    servers: Mapping[str, ServerSpec],
    bundles: Mapping[str, BundleSpec] = MappingProxyType({}),
    *,
    separator: str = "__",
) -> List[str]:
    """Detect exact colliding or overlapping effective tool prefixes across enabled servers and bundles."""
    found: List[str] = []
    enabled_pairs = [
        (sid, spec.tools.prefix if (spec.tools and spec.tools.prefix) else f"{sid}{separator}")
        for sid, spec in servers.items()
        if spec.enabled
    ]
    _check_prefix_pairs(enabled_pairs, "servers", found)
    for bid, bundle in bundles.items():
        b_pairs: List[Tuple[str, str]] = []
        for sid in bundle.servers:
            spec = servers.get(sid)
            if spec is None or not spec.enabled:
                continue
            ov = bundle.tools.get(sid)
            pref = (ov.prefix if (ov and ov.prefix) else None) or (
                spec.tools.prefix if (spec.tools and spec.tools.prefix) else f"{sid}{separator}"
            )
            b_pairs.append((sid, pref))
        _check_prefix_pairs(b_pairs, f"bundles.{bid}", found)
    return found


_validate_host_alias = validate_host_alias
