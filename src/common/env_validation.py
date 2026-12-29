"""Shared environment variable validation, canonical formatting, and parity checks.

Python 3.9+ standard library only. Must never import upward from service packages.
"""
from __future__ import annotations

import math
from typing import Any, FrozenSet, Iterable, List, Mapping, Optional, Tuple

DEFAULT_BRIDGE_HOST = "127.0.0.1"
DEFAULT_BRIDGE_PORT = 8010
DEFAULT_PROXY_HOST = "127.0.0.1"
DEFAULT_PROXY_PORT = 8020
DEFAULT_ADMIN_HOST = "127.0.0.1"
DEFAULT_ADMIN_PORT = 8030
DEFAULT_RPC_TIMEOUT = 120.0
DEFAULT_UPSTREAM_TIMEOUT = 135.0

PORT_ENV_KEYS: FrozenSet[str] = frozenset({
    "MCP_PROXY_PORT",
    "MCP_BRIDGE_PORT",
    "MCP_ADMIN_PORT",
})
BOOL_ENV_KEYS: FrozenSet[str] = frozenset({
    "MCP_TRUST_FORWARDED_HOST",
    "MCP_ALLOW_REMOTE",
})
TIMEOUT_ENV_KEYS: FrozenSet[str] = frozenset({
    "MCP_UPSTREAM_TIMEOUT",
    "MCP_UPSTREAM_SSE_TIMEOUT",
})
EDITABLE_ENV_KEYS: Tuple[str, ...] = (
    "MCP_PROXY_PORT",
    "MCP_BRIDGE_PORT",
    "MCP_ADMIN_PORT",
    "MCP_TRUST_FORWARDED_HOST",
    "MCP_ALLOW_REMOTE",
    "MCP_UPSTREAM_TIMEOUT",
    "MCP_UPSTREAM_SSE_TIMEOUT",
)

_TRUE_LITERALS: FrozenSet[str] = frozenset({"1", "true", "yes", "on"})
_FALSE_LITERALS: FrozenSet[str] = frozenset({"0", "false", "no", "off"})
_CONTROL_CHARS: Tuple[str, ...] = ("\r", "\n", "\x00")


def has_env_control_chars(text: str) -> bool:
    """Return True if *text* contains carriage return, newline, or NUL bytes."""
    return any(ch in text for ch in _CONTROL_CHARS)


def ensure_no_control_chars(value: Any, *, label: str = "value") -> str:
    """Verify *value* is a string/scalar without CR, LF, or NUL characters."""
    text = str(value)
    if has_env_control_chars(text):
        raise ValueError(f"{label} must not contain newline, carriage return, or NUL characters")
    return text


def _is_scalar(raw: Any) -> bool:
    return isinstance(raw, (str, int, float, bool))


def parse_port_value(
    raw: Any,
    default: Optional[int] = None,
) -> Tuple[Optional[int], Optional[str]]:
    """Parse and validate a TCP port in 1..65535."""
    if raw is None:
        return (default, None) if default is not None else (None, "port is required")
    if isinstance(raw, bool) or not _is_scalar(raw) or isinstance(raw, float):
        return None, f"invalid integer port {raw!r}"
    raw_str = str(raw)
    if has_env_control_chars(raw_str):
        return None, "port must not contain newline, carriage return, or NUL characters"
    text = raw_str.strip()
    if not text:
        return (default, None) if default is not None else (None, "port is required")
    try:
        val = int(text)
    except ValueError:
        return None, f"invalid integer port {raw!r}"
    if val < 1 or val > 65535:
        return None, f"port {val} out of range 1..65535"
    return val, None


def parse_float_value(
    raw: Any,
    default: Optional[float] = None,
    *,
    minimum: Optional[float] = None,
) -> Tuple[Optional[float], Optional[str]]:
    """Parse and validate a finite float with optional lower bound."""
    if raw is None:
        return (default, None) if default is not None else (None, "number is required")
    if isinstance(raw, bool) or not _is_scalar(raw):
        return None, f"invalid number {raw!r}"
    raw_str = str(raw)
    if has_env_control_chars(raw_str):
        return None, "number must not contain newline, carriage return, or NUL characters"
    text = raw_str.strip()
    if not text:
        return (default, None) if default is not None else (None, "number is required")
    try:
        val = float(text)
    except ValueError:
        return None, f"invalid number {raw!r}"
    if not math.isfinite(val):
        return None, f"non-finite number {raw!r}"
    if minimum is not None and val < minimum:
        return None, f"must be >= {minimum:g}, got {val:g}"
    return val, None


def parse_bool_value(raw: Any) -> Tuple[Optional[bool], Optional[str]]:
    """Parse an explicit boolean literal or JSON bool."""
    if isinstance(raw, bool):
        return raw, None
    if isinstance(raw, int):
        if raw == 1:
            return True, None
        if raw == 0:
            return False, None
        return None, f"must be a boolean (1, 0, true, false, yes, no, on, off), got {raw!r}"
    if not isinstance(raw, str):
        return None, f"must be a boolean (1, 0, true, false, yes, no, on, off), got {raw!r}"
    if has_env_control_chars(raw):
        return None, "boolean must not contain newline, carriage return, or NUL characters"
    norm = raw.strip().lower()
    if norm in _TRUE_LITERALS:
        return True, None
    if norm in _FALSE_LITERALS:
        return False, None
    return None, f"must be a boolean (1, 0, true, false, yes, no, on, off), got {raw!r}"


def _format_canonical_float(val: float) -> str:
    if val == int(val) and abs(val) < 1e15:
        return str(int(val))
    return str(val)


def validate_editable_env_value(key: str, raw: Any) -> str:
    """Validate and canonically format a value for an editable env key."""
    if key not in EDITABLE_ENV_KEYS:
        raise ValueError(f"env key is not editable: {key}")
    if raw is None or not _is_scalar(raw):
        raise ValueError(f"{key} must be a scalar value")
    if isinstance(raw, str) and has_env_control_chars(raw):
        raise ValueError(f"{key} must not contain newline, carriage return, or NUL characters")
    if key in PORT_ENV_KEYS:
        port, err = parse_port_value(raw)
        if err or port is None:
            raise ValueError(f"{key}: {err}")
        return str(port)
    if key in BOOL_ENV_KEYS:
        flag, err = parse_bool_value(raw)
        if err or flag is None:
            raise ValueError(f"{key}: {err}")
        return "1" if flag else "0"
    if key in TIMEOUT_ENV_KEYS:
        num, err = parse_float_value(raw, minimum=1.0)
        if err or num is None:
            raise ValueError(f"{key}: {err}")
        return _format_canonical_float(num)
    raise ValueError(f"env key is not editable: {key}")


def normalize_bind_host(host: str) -> str:
    """Normalize a bind host string (lowercased, stripping IPv6 brackets)."""
    h = host.strip().lower()
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    return h


def bind_hosts_collide(host_a: str, host_b: str) -> bool:
    """Return True if two bind hosts would collide when bound on the same port."""
    a = normalize_bind_host(host_a)
    b = normalize_bind_host(host_b)
    if a == b:
        return True
    if {a, b} == {"127.0.0.1", "localhost"}:
        return True
    if "0.0.0.0" in (a, b):
        other = b if a == "0.0.0.0" else a
        return ":" not in other
    if "::" in (a, b):
        other = b if a == "::" else a
        return ":" in other or other == "localhost"
    return False


def check_candidate_env_parity(
    merged_env: Mapping[str, str],
    *,
    changed_keys: Iterable[str] = (),
    default_bridge_port: int = DEFAULT_BRIDGE_PORT,
    default_proxy_port: int = DEFAULT_PROXY_PORT,
    default_admin_port: int = DEFAULT_ADMIN_PORT,
) -> Optional[Tuple[str, str]]:
    """Validate cross-field port collision and timeout parity on a candidate env.

    Returns ``(field_name, error_detail)`` on violation, or ``None`` if consistent.
    """
    changed = set(changed_keys)
    bridge_host = merged_env.get("MCP_BRIDGE_HOST", "").strip() or DEFAULT_BRIDGE_HOST
    proxy_host = merged_env.get("MCP_PROXY_HOST", "").strip() or DEFAULT_PROXY_HOST
    admin_host = merged_env.get("MCP_ADMIN_HOST", "").strip() or DEFAULT_ADMIN_HOST

    bridge_port, b_err = parse_port_value(merged_env.get("MCP_BRIDGE_PORT"), default_bridge_port)
    proxy_port, p_err = parse_port_value(merged_env.get("MCP_PROXY_PORT"), default_proxy_port)
    admin_port, a_err = parse_port_value(merged_env.get("MCP_ADMIN_PORT"), default_admin_port)

    if b_err:
        return "MCP_BRIDGE_PORT", f"MCP_BRIDGE_PORT invalid: {b_err}"
    if p_err:
        return "MCP_PROXY_PORT", f"MCP_PROXY_PORT invalid: {p_err}"
    if a_err:
        return "MCP_ADMIN_PORT", f"MCP_ADMIN_PORT invalid: {a_err}"

    endpoints: List[Tuple[str, str, str, Optional[int]]] = [
        ("Bridge", "MCP_BRIDGE_PORT", bridge_host, bridge_port),
        ("Proxy", "MCP_PROXY_PORT", proxy_host, proxy_port),
        ("Admin", "MCP_ADMIN_PORT", admin_host, admin_port),
    ]
    for i in range(len(endpoints)):
        name_a, key_a, host_a, port_a = endpoints[i]
        if port_a is None:
            continue
        for j in range(i + 1, len(endpoints)):
            name_b, key_b, host_b, port_b = endpoints[j]
            if port_b is None:
                continue
            if port_a == port_b and bind_hosts_collide(host_a, host_b):
                field = key_b if key_b in changed else key_a
                detail = (
                    f"port collision on port {port_a}: {name_a} ({host_a}:{port_a}) "
                    f"conflicts with {name_b} ({host_b}:{port_b})"
                )
                return field, detail

    rpc_timeout, rpc_err = parse_float_value(merged_env.get("MCP_RPC_TIMEOUT"), DEFAULT_RPC_TIMEOUT)
    up_timeout, up_err = parse_float_value(
        merged_env.get("MCP_UPSTREAM_TIMEOUT"), DEFAULT_UPSTREAM_TIMEOUT, minimum=1.0
    )
    if up_err:
        return "MCP_UPSTREAM_TIMEOUT", f"MCP_UPSTREAM_TIMEOUT invalid: {up_err}"
    if not rpc_err and rpc_timeout is not None and up_timeout is not None:
        if up_timeout <= rpc_timeout:
            return (
                "MCP_UPSTREAM_TIMEOUT",
                f"MCP_UPSTREAM_TIMEOUT ({up_timeout:g}s) must be greater than "
                f"MCP_RPC_TIMEOUT ({rpc_timeout:g}s)",
            )
    return None


__all__ = [
    "BOOL_ENV_KEYS",
    "DEFAULT_ADMIN_HOST",
    "DEFAULT_ADMIN_PORT",
    "DEFAULT_BRIDGE_HOST",
    "DEFAULT_BRIDGE_PORT",
    "DEFAULT_PROXY_HOST",
    "DEFAULT_PROXY_PORT",
    "DEFAULT_RPC_TIMEOUT",
    "DEFAULT_UPSTREAM_TIMEOUT",
    "EDITABLE_ENV_KEYS",
    "PORT_ENV_KEYS",
    "TIMEOUT_ENV_KEYS",
    "bind_hosts_collide",
    "check_candidate_env_parity",
    "ensure_no_control_chars",
    "has_env_control_chars",
    "normalize_bind_host",
    "parse_bool_value",
    "parse_float_value",
    "parse_port_value",
    "validate_editable_env_value",
]
