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


__all__ = [
    "validate_default_server_ref",
    "validate_host_alias_collisions",
    "validate_root_fields",
]
