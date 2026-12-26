"""Shared aggregate mode resolution across proxy, bridge, doctor, registry, and admin.

Python 3.9+ standard library only. Must never import upward from service packages.
"""
from __future__ import annotations

from dataclasses import dataclass
import os
from typing import Any, FrozenSet, Mapping, Optional

AGGREGATE_OFF_VALUES: FrozenSet[str] = frozenset({
    "0",
    "false",
    "off",
    "no",
    "disabled",
    "default",
    "none",
})

AGGREGATE_VALID_MODES: FrozenSet[str] = frozenset({
    "auto",
    "default",
    "aggregated",
    "0",
    "1",
    "true",
    "false",
    "on",
    "off",
    "yes",
    "no",
    "disabled",
    "none",
})


@dataclass(frozen=True)
class AggregateModeResolution:
    """Resolved aggregate mode, its source, and whether aggregated /mcp is active."""

    effective_mode: str  # "auto" | "default" | "aggregated"
    source: str  # "env" | "registry" | "default"
    active: bool


def normalize_aggregate_mode_value(raw: Any) -> Optional[str]:
    """Normalize a raw aggregate mode value to 'auto', 'default', 'aggregated', or None."""
    if raw is None:
        return None
    if isinstance(raw, bool):
        return "auto" if raw else "default"
    norm = str(raw).strip().lower()
    if not norm:
        return None
    if norm in AGGREGATE_OFF_VALUES:
        return "default"
    if norm == "aggregated":
        return "aggregated"
    return "auto"


def resolve_aggregate_mode(
    registry_mode: Any = None,
    *,
    enabled_count: int = 0,
    env: Optional[Mapping[str, str]] = None,
    env_mode: Any = None,
) -> AggregateModeResolution:
    """Resolve effective aggregate mode, precedence source, and active flag.

    Precedence:
      1. ``env_mode`` (if provided and non-empty) or ``MCP_AGGREGATE_MODE`` from ``env`` / ``os.environ``
      2. ``registry_mode`` from ``mcp_servers.json``
      3. Default ``"auto"``
    """
    norm_env = normalize_aggregate_mode_value(env_mode)
    if norm_env is None and env_mode is None:
        src = os.environ if env is None else env
        norm_env = normalize_aggregate_mode_value(src.get("MCP_AGGREGATE_MODE"))

    if norm_env is not None:
        effective_mode = norm_env
        source = "env"
    else:
        norm_reg = normalize_aggregate_mode_value(registry_mode)
        if norm_reg is not None:
            effective_mode = norm_reg
            source = "registry"
        else:
            effective_mode = "auto"
            source = "default"

    count = max(0, int(enabled_count))
    if effective_mode == "default":
        active = False
    elif effective_mode == "aggregated":
        active = count >= 1
    else:
        active = count >= 2

    return AggregateModeResolution(
        effective_mode=effective_mode,
        source=source,
        active=active,
    )


__all__ = [
    "AGGREGATE_OFF_VALUES",
    "AGGREGATE_VALID_MODES",
    "AggregateModeResolution",
    "normalize_aggregate_mode_value",
    "resolve_aggregate_mode",
]
