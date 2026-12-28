"""Shared read-only dotenv file parser and secret-safe env merger.

Python 3.9+ standard library only.
"""
from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Collection, Dict, FrozenSet, Mapping, Optional, Sequence, Set, Tuple
import os
import re

from .env import resolve_conf_dir as _resolve_conf_dir
from .files import read_single_line_file

# Non-secret GeminiWebMCP configuration keys that may be merged from <conf_dir>/env.
SAFE_ENV_FILE_KEYS: FrozenSet[str] = frozenset({
    "MCP_PUBLIC_HOST",
    "MCP_PUBLIC_BASE_DOMAIN",
    "MCP_AGGREGATE_MODE",
    "MCP_TRUST_FORWARDED_HOST",
    "MCP_BRIDGE_HOST",
    "MCP_BRIDGE_PORT",
    "MCP_BRIDGE_PATH",
    "MCP_BRIDGE_ALLOWED_HOSTS",
    "MCP_PROXY_HOST",
    "MCP_PROXY_PORT",
    "MCP_UPSTREAM_HOST",
    "MCP_UPSTREAM_PORT",
    "MCP_UPSTREAM_PATH",
    "MCP_UPSTREAM_TIMEOUT",
    "MCP_UPSTREAM_SSE_TIMEOUT",
    "MCP_RPC_TIMEOUT",
    "MCP_ADMIN_HOST",
    "MCP_ADMIN_PORT",
    "MCP_CHILD_CMD",
    "MCP_DC_VERSION",
    "MCP_REGISTRY_FILE",
    "MCP_BRIDGE_TOKEN_FILE",
    "MCP_ALLOW_REMOTE",
    "MCP_CLIENT_IP_HEADER",
    "MCP_LOG_FILE",
    "MCP_LOG_MAX_BYTES",
    "MCP_CHILD_POOL_SIZE",
    "MCP_CHILD_IDLE_TTL",
    "MCP_WORKER_ACTIVE_WINDOW",
    "MCP_INIT_TIMEOUT",
    "MCP_SESSION_TIMEOUT",
    "MCP_MAX_SESSIONS",
    "MCP_MAX_CONNECTIONS",
    "MCP_MAX_SSE_STREAMS",
    "MCP_SSE_KEEPALIVE",
    "MCP_CLIENT_TIMEOUT",
    "MCP_BRIDGE_CLIENT_TIMEOUT",
    "MCP_MAX_BODY_BYTES",
    "MCP_FORM_MAX_BYTES",
    "MCP_MAX_STDIO_LINE_BYTES",
    "MCP_MAX_BATCH_SIZE",
    "MCP_PROTOCOL_VERSION",
    "MCP_TOOL_SEPARATOR",
    "MCP_DISCOVERY_TIMEOUT",
    "MCP_PROXY_LOG",
    "MCP_PROXY_UNIT",
    "MCP_TRUSTED_REDIRECT_HOSTS",
    "MCP_ACCESS_TTL",
    "MCP_REFRESH_TTL",
    "MCP_REFRESH_ROTATE",
    "MCP_OWNER_COOKIE_TTL",
    "MCP_MAX_PENDING_REQUESTS",
    "MCP_MAX_ACCESS_PER_CLIENT",
    "MCP_MAX_REFRESH_PER_CLIENT",
    "MCP_AUTHORIZE_MAX_QUERY_LEN",
    "MCP_AUTHORIZE_MAX_STATE_LEN",
    "MCP_DCR_WINDOW",
    "MCP_DCR_MAX_PER_WINDOW",
    "MCP_DCR_GLOBAL_MAX_PER_WINDOW",
    "MCP_DCR_MAX_CLIENTS",
    "MCP_DCR_MAX_REDIRECT_URIS",
    "MCP_DCR_MAX_REDIRECT_URI_LEN",
    "MCP_AUTH_FAIL_MAX",
    "MCP_AUTH_FAIL_WINDOW",
    "MCP_AUTH_FAIL_DELAY",
})

_EXPORT_PREFIX_RE = re.compile(r"\Aexport[ \t]+")
_DOUBLE_QUOTE_UNESCAPE_RE = re.compile(r'\\(["\\])')
_TRIVIAL_NON_SECRET_VAL_RE = re.compile(r"\A(?:\d+(?:\.\d+)?|true|false|yes|no|on|off)\Z", re.IGNORECASE)


@dataclass(frozen=True)
class ParsedEnvFile:
    """Result of parsing a dotenv-style file without exposing secret values in ``values``."""

    path: str
    exists: bool
    values: Mapping[str, str]
    secret_keys_present: FrozenSet[str]
    secret_values: FrozenSet[str]


def _unquote_env_value(raw_val: str) -> str:
    """Unquote a dotenv value: literal single quotes, single-pass unescape for double quotes."""
    if len(raw_val) >= 2 and raw_val[0] == "'" and raw_val[-1] == "'":
        return raw_val[1:-1]
    if len(raw_val) >= 2 and raw_val[0] == '"' and raw_val[-1] == '"':
        inner = raw_val[1:-1]
        return _DOUBLE_QUOTE_UNESCAPE_RE.sub(r"\1", inner)
    return raw_val


def parse_env_file(
    path: str,
    *,
    safe_keys: Optional[Collection[str]] = None,
) -> ParsedEnvFile:
    """Read-only parse of a dotenv-style file.

    Supports comments, blank lines, optional ``export `` prefixes, literal
    single-quoted values, and double-quoted values with single-pass unescaping
    of ``\\"`` and ``\\\\``.

    Only keys in *safe_keys* (defaulting to :data:`SAFE_ENV_FILE_KEYS`) are
    placed into ``ParsedEnvFile.values``. Any other key with a non-empty value
    is recorded by name in ``secret_keys_present`` and by value in
    ``secret_values`` (for defensive redaction only).
    """
    allowed = SAFE_ENV_FILE_KEYS if safe_keys is None else frozenset(safe_keys)
    safe: Dict[str, str] = {}
    secret_keys: Set[str] = set()
    secret_vals: Set[str] = set()

    exists = os.path.isfile(path)
    if not exists:
        return ParsedEnvFile(
            path=path,
            exists=False,
            values=MappingProxyType(safe),
            secret_keys_present=frozenset(),
            secret_values=frozenset(),
        )

    try:
        with open(path, "r", encoding="utf-8") as fh:
            lines = fh.readlines()
    except OSError:
        return ParsedEnvFile(
            path=path,
            exists=True,
            values=MappingProxyType(safe),
            secret_keys_present=frozenset(),
            secret_values=frozenset(),
        )

    for raw_line in lines:
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if _EXPORT_PREFIX_RE.match(line):
            line = _EXPORT_PREFIX_RE.sub("", line, count=1).strip()
        if "=" not in line:
            continue
        key, raw_val = line.split("=", 1)
        key = key.strip()
        if not key:
            continue
        val = _unquote_env_value(raw_val.strip())
        if key in allowed:
            safe[key] = val
        elif val:
            secret_keys.add(key)
            if not _TRIVIAL_NON_SECRET_VAL_RE.match(val):
                secret_vals.add(val)

    return ParsedEnvFile(
        path=path,
        exists=True,
        values=MappingProxyType(safe),
        secret_keys_present=frozenset(secret_keys),
        secret_values=frozenset(secret_vals),
    )


def load_merged_env(
    conf_dir: str,
    *,
    base_env: Optional[Mapping[str, str]] = None,
    safe_keys: Optional[Collection[str]] = None,
    env_filename: str = "env",
) -> Tuple[Dict[str, str], ParsedEnvFile]:
    """Merge non-secret ``<conf_dir>/env`` values beneath explicit process env.

    Never mutates ``os.environ`` and never copies secret keys from the env file
    into the returned ``effective_env`` dict.
    """
    env_path = os.path.join(conf_dir, env_filename)
    parsed = parse_env_file(env_path, safe_keys=safe_keys)
    effective: Dict[str, str] = dict(parsed.values)
    src = os.environ if base_env is None else base_env
    for k, v in src.items():
        if isinstance(k, str) and isinstance(v, str):
            effective[k] = v
    return effective, parsed


def bootstrap_runtime_env(
    conf_dir: Optional[str] = None,
    *,
    base_env: Optional[Mapping[str, str]] = None,
    env_keys: Sequence[str] = ("MCP_PROXY_CONF",),
    bind_admin_key: bool = False,
    safe_keys: Optional[Collection[str]] = None,
    env_filename: str = "env",
) -> Tuple[str, Dict[str, str], ParsedEnvFile]:
    """Resolve ``conf_dir`` and merge safe ``<conf_dir>/env`` values beneath process env.

    Binds ``MCP_PROXY_CONF`` (and ``MCP_CONF_DIR`` when *bind_admin_key* is True)
    in the returned dict without mutating ``os.environ`` or copying secret keys.
    """
    src_env = os.environ if base_env is None else base_env
    resolved_conf_dir = _resolve_conf_dir(conf_dir, env=src_env, env_keys=env_keys)
    effective_env, parsed_env = load_merged_env(
        resolved_conf_dir,
        base_env=src_env,
        safe_keys=safe_keys,
        env_filename=env_filename,
    )
    effective_env["MCP_PROXY_CONF"] = resolved_conf_dir
    if bind_admin_key:
        effective_env["MCP_CONF_DIR"] = resolved_conf_dir
    return resolved_conf_dir, effective_env, parsed_env


def read_env_file_secret_value(path: str, key: str) -> str:
    """Read a specific key (including secret keys) from a dotenv file without mutating env."""
    if not key or not os.path.isfile(path):
        return ""
    parsed = parse_env_file(path, safe_keys=(key,))
    return str(parsed.values.get(key, "")).strip()


def resolve_public_host(
    conf_dir: str,
    *,
    explicit: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
    env_file_values: Optional[Mapping[str, str]] = None,
    prefer_file: bool = False,
    file_source_label: str = "public_host_file",
    default: str = "",
) -> Tuple[str, str]:
    """Resolve ``MCP_PUBLIC_HOST`` from explicit flag, process env, ``<conf_dir>/env``, and ``<conf_dir>/public_host``.

    Returns ``(host, source)``.
    """
    if explicit is not None and str(explicit).strip():
        return str(explicit).strip().lower().rstrip("."), "flag"
    src = os.environ if env is None else env
    raw_env = str(src.get("MCP_PUBLIC_HOST", "")).strip()
    if raw_env:
        return raw_env.lower().rstrip("."), "env"
    if prefer_file:
        raw_file = read_single_line_file(os.path.join(conf_dir, "public_host"))
        if raw_file:
            return raw_file.lower().rstrip("."), file_source_label
        if env_file_values is None:
            env_file_values = parse_env_file(os.path.join(conf_dir, "env")).values
        raw_ef = str(env_file_values.get("MCP_PUBLIC_HOST", "")).strip()
        if raw_ef:
            return raw_ef.lower().rstrip("."), "env_file"
    else:
        if env_file_values is None:
            env_file_values = parse_env_file(os.path.join(conf_dir, "env")).values
        raw_ef = str(env_file_values.get("MCP_PUBLIC_HOST", "")).strip()
        if raw_ef:
            return raw_ef.lower().rstrip("."), "env_file"
        raw_file = read_single_line_file(os.path.join(conf_dir, "public_host"))
        if raw_file:
            return raw_file.lower().rstrip("."), file_source_label
    return default, ("default" if default else "unset")


def resolve_public_base_domain(
    conf_dir: str,
    *,
    explicit: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
    env_file_values: Optional[Mapping[str, str]] = None,
    prefer_file: bool = False,
    file_source_label: str = "public_base_domain_file",
) -> Tuple[str, str]:
    """Resolve ``MCP_PUBLIC_BASE_DOMAIN`` from explicit flag, process env, ``<conf_dir>/env``, and ``<conf_dir>/public_base_domain``.

    Returns ``(domain, source)``.
    """
    if explicit is not None and str(explicit).strip():
        return str(explicit).strip().lower().rstrip("."), "flag"
    src = os.environ if env is None else env
    raw_env = str(src.get("MCP_PUBLIC_BASE_DOMAIN", "")).strip()
    if raw_env:
        return raw_env.lower().rstrip("."), "env"
    if prefer_file:
        raw_file = read_single_line_file(os.path.join(conf_dir, "public_base_domain"))
        if raw_file:
            return raw_file.lower().rstrip("."), file_source_label
        if env_file_values is None:
            env_file_values = parse_env_file(os.path.join(conf_dir, "env")).values
        raw_ef = str(env_file_values.get("MCP_PUBLIC_BASE_DOMAIN", "")).strip()
        if raw_ef:
            return raw_ef.lower().rstrip("."), "env_file"
    else:
        if env_file_values is None:
            env_file_values = parse_env_file(os.path.join(conf_dir, "env")).values
        raw_ef = str(env_file_values.get("MCP_PUBLIC_BASE_DOMAIN", "")).strip()
        if raw_ef:
            return raw_ef.lower().rstrip("."), "env_file"
        raw_file = read_single_line_file(os.path.join(conf_dir, "public_base_domain"))
        if raw_file:
            return raw_file.lower().rstrip("."), file_source_label
    return "", "unset"


__all__ = [
    "SAFE_ENV_FILE_KEYS",
    "ParsedEnvFile",
    "parse_env_file",
    "load_merged_env",
    "bootstrap_runtime_env",
    "read_env_file_secret_value",
    "resolve_public_host",
    "resolve_public_base_domain",
]
