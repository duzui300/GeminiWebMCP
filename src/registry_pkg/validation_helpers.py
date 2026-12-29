"""Root field and cross-entity host_alias collision validation helpers for registry_pkg.

Python 3.9+ standard library only.
"""
from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional, Tuple

from .models import (
    AGGREGATE_MODES,
    SCHEMA_VERSION,
    BundleSpec,
    ServerSpec,
)

_ALLOWED_ROOT_KEYS = frozenset({"version", "default_server", "servers", "aggregate_mode", "bundles"})


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def validate_root_fields(
    data: Mapping[str, Any],
    errors: List[str],
) -> Tuple[Optional[int], Optional[str]]:
    """Validate root unknown keys, ``version``, and optional ``aggregate_mode``."""
    for key in sorted(set(data.keys()) - _ALLOWED_ROOT_KEYS):
        errors.append(f"{key}: unknown root field")

    version = data.get("version")
    valid_version: Optional[int] = None
    if not _is_strict_int(version):
        errors.append(f"version: must be integer {SCHEMA_VERSION}")
    elif version != SCHEMA_VERSION:
        errors.append(f"version: unsupported schema version {version} (expected {SCHEMA_VERSION})")
    else:
        valid_version = int(version)

    aggregate_mode: Optional[str] = None
    if "aggregate_mode" in data and data["aggregate_mode"] is not None:
        raw_mode = data["aggregate_mode"]
        if not isinstance(raw_mode, str) or raw_mode not in AGGREGATE_MODES:
            errors.append(f"aggregate_mode: must be one of {sorted(AGGREGATE_MODES)}")
        else:
            aggregate_mode = raw_mode

    return valid_version, aggregate_mode


def validate_default_server_ref(
    data: Mapping[str, Any],
    servers: Mapping[str, ServerSpec],
    errors: List[str],
) -> Optional[str]:
    """Validate root ``default_server`` against parsed ``servers``."""
    default_server = data.get("default_server")
    if not isinstance(default_server, str) or not default_server:
        errors.append("default_server: must be a non-empty string naming an enabled server")
        return None
    if servers:
        if default_server not in servers:
            errors.append(f"default_server: {default_server!r} does not match any configured server")
        elif not servers[default_server].enabled:
            errors.append(f"default_server: {default_server!r} references a disabled server")
    return default_server


def validate_host_alias_collisions(
    servers: Mapping[str, ServerSpec],
    bundles: Mapping[str, BundleSpec],
    errors: List[str],
) -> None:
    """Validate ``host_alias`` uniqueness and non-shadowing across servers and bundles."""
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
                errors.append(
                    f"servers.{sid}.host_alias: {alias!r} duplicates host_alias already used by {seen_aliases[alias]}"
                )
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
            errors.append(
                f"bundles.{bid}.host_alias: {alias!r} duplicates host_alias already used by {seen_aliases[alias]}"
            )
        else:
            seen_aliases[alias] = f"bundle {bid!r}"


def validate_server_args(raw_args: Any, prefix: str, errors: List[str]) -> List[str]:
    """Validate optional server ``args`` list of strings without NUL bytes."""
    args_list: List[str] = []
    if raw_args is None:
        return args_list
    if not isinstance(raw_args, list):
        errors.append(f"{prefix}.args: must be a list of strings, got {type(raw_args).__name__}")
        return args_list
    for idx, arg in enumerate(raw_args):
        if not isinstance(arg, str) or "\x00" in arg:
            errors.append(
                f"{prefix}.args[{idx}]: must be a string without NUL bytes, "
                f"got {type(arg).__name__}"
            )
        else:
            args_list.append(arg)
    return args_list


def validate_server_env(raw_env: Any, prefix: str, errors: List[str]) -> Dict[str, str]:
    """Validate optional server ``env`` dict without echoing raw secret values."""
    env_dict: Dict[str, str] = {}
    if raw_env is None:
        return env_dict
    if not isinstance(raw_env, dict):
        errors.append(f"{prefix}.env: must be an object mapping strings to strings")
        return env_dict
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
    return env_dict


def validate_bundle_members(
    raw_members: Any,
    servers: Mapping[str, ServerSpec],
    prefix: str,
    errors: List[str],
) -> List[str]:
    """Validate bundle ``servers`` list against known server IDs."""
    member_ids: List[str] = []
    seen_members = set()
    if not isinstance(raw_members, list) or len(raw_members) == 0:
        errors.append(f"{prefix}.servers: must be a non-empty list of registered server IDs")
        return member_ids
    for idx, member in enumerate(raw_members):
        if not isinstance(member, str) or not member:
            errors.append(f"{prefix}.servers[{idx}]: must be a non-empty server ID string")
            continue
        if member not in servers:
            errors.append(f"{prefix}.servers[{idx}]: unknown server ID {member!r}")
            continue
        if member not in seen_members:
            seen_members.add(member)
            member_ids.append(member)
    return member_ids


__all__ = [
    "validate_bundle_members",
    "validate_default_server_ref",
    "validate_host_alias_collisions",
    "validate_root_fields",
    "validate_server_args",
    "validate_server_env",
]
