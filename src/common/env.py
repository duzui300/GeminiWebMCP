"""Shared environment variable parsing and configuration directory helpers.

Python 3.9+ standard library only.
"""
from __future__ import annotations

from typing import Mapping, Optional, Sequence, Set, Tuple
import math
import os

DEFAULT_CONF_DIR = "~/.config/mcp-auth-proxy"
DEFAULT_PUBLIC_HOST = "mcp.example.com"
DEFAULT_TRUSTED_REDIRECT_HOSTS: Tuple[str, ...] = (
    "oauth-redirect.googleusercontent.com",
    "gemini.google.com",
    "chatgpt.com",
)
DEFAULT_TRUSTED_REDIRECT_HOSTS_CSV: str = ",".join(DEFAULT_TRUSTED_REDIRECT_HOSTS)


def parse_trusted_redirect_hosts(
    raw: Optional[str] = None,
    *,
    env: Optional[Mapping[str, str]] = None,
) -> Set[str]:
    """Parse comma-separated exact trusted OAuth redirect hostnames (lowercased)."""
    if raw is None:
        raw = env_lookup(env).get(
            "MCP_TRUSTED_REDIRECT_HOSTS", DEFAULT_TRUSTED_REDIRECT_HOSTS_CSV
        )
    return {h.strip().lower() for h in str(raw).split(",") if h.strip()}


def env_lookup(env: Optional[Mapping[str, str]] = None) -> Mapping[str, str]:
    """Return *env* if provided, otherwise ``os.environ``."""
    return os.environ if env is None else env


def env_int(
    name: str,
    default: int,
    minimum: Optional[int] = None,
    maximum: Optional[int] = None,
    *,
    env: Optional[Mapping[str, str]] = None,
    strict_bounds: bool = False,
    on_invalid: str = "raise",
) -> int:
    """Parse an integer environment variable with optional clamping or bounds checks."""
    raw = env_lookup(env).get(name)
    if raw is None or not str(raw).strip():
        if strict_bounds or on_invalid == "default":
            return int(default)
        val = int(default)
    else:
        try:
            val = int(str(raw).strip())
        except ValueError as exc:
            if on_invalid == "default":
                return int(default)
            raise ValueError(f"Invalid integer for {name}: {raw!r}") from exc
    if strict_bounds:
        if (minimum is not None and val < minimum) or (maximum is not None and val > maximum):
            raise ValueError(f"{name} must be between {minimum} and {maximum}, got {val}")
        return val
    if minimum is not None and val < minimum:
        val = minimum
    if maximum is not None and val > maximum:
        val = maximum
    return val


def env_float(
    name: str,
    default: float,
    minimum: Optional[float] = None,
    maximum: Optional[float] = None,
    *,
    env: Optional[Mapping[str, str]] = None,
) -> float:
    """Parse a finite float environment variable with optional min/max clamping."""
    raw = env_lookup(env).get(name)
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


def resolve_conf_dir(
    conf_dir: Optional[str] = None,
    *,
    env: Optional[Mapping[str, str]] = None,
    env_keys: Sequence[str] = ("MCP_PROXY_CONF",),
    default: str = DEFAULT_CONF_DIR,
) -> str:
    """Resolve the GeminiWebMCP configuration directory path."""
    if conf_dir is not None and str(conf_dir).strip():
        return os.path.expanduser(str(conf_dir).strip())
    env_map = env_lookup(env)
    for key in env_keys:
        val = str(env_map.get(key, "")).strip()
        if val:
            return os.path.expanduser(val)
    return os.path.expanduser(default)


_env_lookup = env_lookup
_env_int = env_int
_env_float = env_float
get_conf_dir = resolve_conf_dir

__all__ = [
    "DEFAULT_CONF_DIR",
    "DEFAULT_PUBLIC_HOST",
    "DEFAULT_TRUSTED_REDIRECT_HOSTS",
    "DEFAULT_TRUSTED_REDIRECT_HOSTS_CSV",
    "env_lookup",
    "env_int",
    "env_float",
    "parse_trusted_redirect_hosts",
    "resolve_conf_dir",
    "get_conf_dir",
    "_env_lookup",
    "_env_int",
    "_env_float",
]
