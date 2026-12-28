"""Typed environment configuration and facade binding for the MCP auth proxy.

Python 3.9+ standard library only.
"""
from __future__ import annotations

from dataclasses import dataclass
import os
import re
import sys
from types import ModuleType
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Set, Tuple, TypeVar

from common.env import (
    DEFAULT_PUBLIC_HOST,
    env_float as _env_float,
    env_int as _env_int,
    parse_trusted_redirect_hosts as _parse_trusted_redirect_hosts,
    resolve_conf_dir as _common_resolve_conf_dir,
)
from common.envfile import (
    resolve_public_base_domain as _resolve_public_base_domain,
    resolve_public_host as _resolve_public_host,
)

_T = TypeVar("_T")
_SENTINEL: Any = object()

SCOPES: List[str] = ["mcp:read", "mcp:write"]
MCP_READ_ONLY_METHODS: FrozenSet[str] = frozenset({
    "initialize", "notifications/initialized", "ping", "tools/list",
    "resources/list", "resources/read", "resources/templates/list",
    "prompts/list", "prompts/get", "completion/complete",
})

CODE_TTL: int = 600
PENDING_TTL: int = CODE_TTL
CSRF_TTL: int = 900
OWNER_COOKIE_NAME: str = "mcp_owner"

HOP_BY_HOP: Set[str] = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailer", "transfer-encoding", "upgrade", "host", "content-length",
}
RESPONSE_HOP_BY_HOP: Set[str] = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailer", "transfer-encoding", "upgrade",
}

LOG_RING_MAX_ENTRIES: int = 500
LOG_RING_MAX_LINE_LEN: int = 2048
_HEX_CHUNK_RE: re.Pattern[bytes] = re.compile(rb"^[0-9a-fA-F]{1,8}$")
_RATE_MAX_BUCKETS: int = 1024
_TUNNEL_FORWARD_HEADERS: Tuple[str, ...] = ("X-Forwarded-Host", "X-Forwarded-For", "CF-Connecting-IP", "Forwarded")
_LOG_REDACT_TOKENS: Tuple[str, ...] = (
    "bearer", "basic ", "code=", "code%3d", "secret", "token=",
    "code_verifier=", "mcp_at_", "mcp_rt_", "mcp_code_",
)

# Runtime-reloaded configuration globals (populated by reload_config()).
LISTEN_HOST: str = "127.0.0.1"
LISTEN_PORT: int = 8020
UPSTREAM_HOST: str = "127.0.0.1"
UPSTREAM_PORT: int = 8010
UPSTREAM_PATH: str = "/mcp"
ALLOW_REMOTE: bool = False
LOG_FILE: str = ""
LOG_MAX_BYTES: int = 10 * 1024 * 1024

CONF_DIR: str = ""
MASTER_BEARER_FILE: str = ""
OWNER_CODE_FILE: str = ""
COOKIE_SECRET_FILE: str = ""
BRIDGE_TOKEN_FILE: str = ""
STORE_FILE: str = ""
REGISTRY_FILE: str = ""

PUBLIC_HOST: str = "mcp.example.com"
PUBLIC_BASE: str = "https://mcp.example.com"
RESOURCE_URL: str = "https://mcp.example.com/mcp"
PUBLIC_BASE_DOMAIN: str = ""
TRUST_FORWARDED_HOST: bool = False
AGGREGATE_MODE: str = ""

ACCESS_TTL: int = 30 * 86400
REFRESH_TTL: int = 0
REFRESH_ROTATE: bool = False
MAX_PENDING_REQUESTS: int = 100
TRUSTED_REDIRECT_HOSTS: Set[str] = set()
OWNER_COOKIE_TTL: int = 30 * 86400

AUTH_FAIL_WINDOW: int = 300
AUTH_FAIL_MAX: int = 5
AUTH_FAIL_GLOBAL_MAX: int = 20
AUTH_FAIL_DELAY: float = 0.0
AUTHORIZE_WINDOW: int = 60
AUTHORIZE_MAX_PER_WINDOW: int = 30
AUTHORIZE_GLOBAL_MAX_PER_WINDOW: int = 120
AUTHORIZE_STATUS_WINDOW: int = 60
AUTHORIZE_STATUS_MAX_PER_WINDOW: int = 120
AUTHORIZE_STATUS_GLOBAL_MAX_PER_WINDOW: int = 480
AUTHORIZE_MAX_QUERY_LEN: int = 16384
AUTHORIZE_MAX_STATE_LEN: int = 4096
DCR_WINDOW: int = 3600
DCR_MAX_PER_WINDOW: int = 30
DCR_GLOBAL_MAX_PER_WINDOW: int = 120
DCR_MAX_CLIENTS: int = 200
DCR_MAX_REDIRECT_URIS: int = 10
DCR_MAX_REDIRECT_URI_LEN: int = 2048
MAX_ACCESS_PER_CLIENT: int = 5
MAX_REFRESH_PER_CLIENT: int = 5
MAX_BODY_BYTES: int = 4 * 1024 * 1024
FORM_MAX_BYTES: int = 65536
MAX_CONNECTIONS: int = 64
CLIENT_IP_HEADER: str = ""
CLIENT_SOCKET_TIMEOUT: float = 30.0
BODY_READ_TIMEOUT: float = 30.0
UPSTREAM_TIMEOUT: float = 135.0
UPSTREAM_SSE_TIMEOUT: float = 600.0

CONFIG_NAMES: Tuple[str, ...] = (
    "LISTEN_HOST", "LISTEN_PORT", "UPSTREAM_HOST", "UPSTREAM_PORT",
    "UPSTREAM_PATH", "ALLOW_REMOTE", "LOG_FILE", "LOG_MAX_BYTES",
    "CONF_DIR", "MASTER_BEARER_FILE", "OWNER_CODE_FILE", "COOKIE_SECRET_FILE",
    "BRIDGE_TOKEN_FILE", "STORE_FILE", "REGISTRY_FILE",
    "PUBLIC_HOST", "PUBLIC_BASE", "RESOURCE_URL",
    "PUBLIC_BASE_DOMAIN", "TRUST_FORWARDED_HOST", "AGGREGATE_MODE",
    "SCOPES", "MCP_READ_ONLY_METHODS",
    "ACCESS_TTL", "REFRESH_TTL", "REFRESH_ROTATE",
    "CODE_TTL", "PENDING_TTL", "MAX_PENDING_REQUESTS", "CSRF_TTL",
    "TRUSTED_REDIRECT_HOSTS", "OWNER_COOKIE_NAME", "OWNER_COOKIE_TTL",
    "AUTH_FAIL_WINDOW", "AUTH_FAIL_MAX", "AUTH_FAIL_GLOBAL_MAX", "AUTH_FAIL_DELAY",
    "AUTHORIZE_WINDOW", "AUTHORIZE_MAX_PER_WINDOW", "AUTHORIZE_GLOBAL_MAX_PER_WINDOW",
    "AUTHORIZE_STATUS_WINDOW", "AUTHORIZE_STATUS_MAX_PER_WINDOW", "AUTHORIZE_STATUS_GLOBAL_MAX_PER_WINDOW",
    "AUTHORIZE_MAX_QUERY_LEN", "AUTHORIZE_MAX_STATE_LEN",
    "DCR_WINDOW", "DCR_MAX_PER_WINDOW", "DCR_GLOBAL_MAX_PER_WINDOW",
    "DCR_MAX_CLIENTS", "DCR_MAX_REDIRECT_URIS", "DCR_MAX_REDIRECT_URI_LEN",
    "MAX_ACCESS_PER_CLIENT", "MAX_REFRESH_PER_CLIENT",
    "MAX_BODY_BYTES", "FORM_MAX_BYTES", "MAX_CONNECTIONS",
    "CLIENT_IP_HEADER", "CLIENT_SOCKET_TIMEOUT", "BODY_READ_TIMEOUT",
    "UPSTREAM_TIMEOUT", "UPSTREAM_SSE_TIMEOUT",
    "HOP_BY_HOP", "RESPONSE_HOP_BY_HOP",
    "LOG_RING_MAX_ENTRIES", "LOG_RING_MAX_LINE_LEN",
    "_HEX_CHUNK_RE", "_RATE_MAX_BUCKETS", "_TUNNEL_FORWARD_HEADERS",
    "_LOG_REDACT_TOKENS",
)

_facade_mod: Optional[ModuleType] = None
_last_config_values: Dict[str, Any] = {}


def _parse_network_and_paths(env_map: Mapping[str, str]) -> Dict[str, Any]:
    """Parse network bind, upstream, logging, and file-path environment settings."""
    raw_up = env_map.get("MCP_UPSTREAM_PATH", "/mcp").strip() or "/mcp"
    upstream_path = raw_up if raw_up.startswith("/") else "/" + raw_up
    conf_dir = _common_resolve_conf_dir(env=env_map)
    bridge_tok_file = env_map.get("MCP_BRIDGE_TOKEN_FILE", "").strip() or os.path.join(conf_dir, "bridge_token")
    registry_file = os.path.expanduser(
        env_map.get("MCP_REGISTRY_FILE", "").strip() or os.path.join(conf_dir, "mcp_servers.json")
    )
    pub_host, _ = _resolve_public_host(conf_dir, env=env_map, env_file_values={}, prefer_file=True, default=DEFAULT_PUBLIC_HOST)
    pub_base = f"https://{pub_host}"
    pub_base_domain, _ = _resolve_public_base_domain(conf_dir, env=env_map, env_file_values={}, prefer_file=True)
    trust_xfh = env_map.get("MCP_TRUST_FORWARDED_HOST", "0").strip() == "1"
    agg_mode = env_map.get("MCP_AGGREGATE_MODE", "").strip().lower()
    return {
        "LISTEN_HOST": env_map.get("MCP_PROXY_HOST", "127.0.0.1").strip() or "127.0.0.1",
        "LISTEN_PORT": _env_int("MCP_PROXY_PORT", 8020, minimum=1, maximum=65535, env=env_map),
        "UPSTREAM_HOST": env_map.get("MCP_UPSTREAM_HOST", "127.0.0.1").strip() or "127.0.0.1",
        "UPSTREAM_PORT": _env_int("MCP_UPSTREAM_PORT", 8010, minimum=1, maximum=65535, env=env_map),
        "UPSTREAM_PATH": upstream_path,
        "ALLOW_REMOTE": env_map.get("MCP_ALLOW_REMOTE", "0") == "1",
        "LOG_FILE": env_map.get("MCP_LOG_FILE", "").strip(),
        "LOG_MAX_BYTES": _env_int("MCP_LOG_MAX_BYTES", 10 * 1024 * 1024, minimum=1024, env=env_map),
        "CONF_DIR": conf_dir,
        "MASTER_BEARER_FILE": os.path.join(conf_dir, "master_bearer"),
        "OWNER_CODE_FILE": os.path.join(conf_dir, "owner_code"),
        "COOKIE_SECRET_FILE": os.path.join(conf_dir, "cookie_secret"),
        "BRIDGE_TOKEN_FILE": bridge_tok_file,
        "STORE_FILE": os.path.join(conf_dir, "store.json"),
        "REGISTRY_FILE": registry_file,
        "PUBLIC_HOST": pub_host,
        "PUBLIC_BASE": pub_base,
        "RESOURCE_URL": f"{pub_base}/mcp",
        "PUBLIC_BASE_DOMAIN": pub_base_domain,
        "TRUST_FORWARDED_HOST": trust_xfh,
        "AGGREGATE_MODE": agg_mode,
    }


def _parse_oauth_and_limits(env_map: Mapping[str, str]) -> Dict[str, Any]:
    """Parse OAuth TTLs, trusted redirect hosts, rate limits, and body/timeout caps."""
    auth_fail_max = _env_int("MCP_AUTH_FAIL_MAX", 5, minimum=1, env=env_map)
    dcr_per = _env_int("MCP_DCR_MAX_PER_WINDOW", 30, minimum=1, env=env_map)
    client_timeout = _env_float("MCP_CLIENT_TIMEOUT", 30.0, minimum=0.0, env=env_map)
    trusted = _parse_trusted_redirect_hosts(env_map.get("MCP_TRUSTED_REDIRECT_HOSTS"))
    return {
        "ACCESS_TTL": _env_int("MCP_ACCESS_TTL", 30 * 86400, minimum=60, env=env_map),
        "REFRESH_TTL": _env_int("MCP_REFRESH_TTL", 0, minimum=0, env=env_map),
        "REFRESH_ROTATE": env_map.get("MCP_REFRESH_ROTATE", "0") == "1",
        "MAX_PENDING_REQUESTS": _env_int("MCP_MAX_PENDING_REQUESTS", 100, minimum=10, env=env_map),
        "TRUSTED_REDIRECT_HOSTS": trusted,
        "OWNER_COOKIE_TTL": _env_int("MCP_OWNER_COOKIE_TTL", 30 * 86400, minimum=60, env=env_map),
        "AUTH_FAIL_WINDOW": _env_int("MCP_AUTH_FAIL_WINDOW", 300, minimum=1, env=env_map),
        "AUTH_FAIL_MAX": auth_fail_max,
        "AUTH_FAIL_GLOBAL_MAX": max(auth_fail_max * 4, 20),
        "AUTH_FAIL_DELAY": _env_float("MCP_AUTH_FAIL_DELAY", 0.0, minimum=0.0, env=env_map),
        "AUTHORIZE_WINDOW": 60,
        "AUTHORIZE_MAX_PER_WINDOW": 30,
        "AUTHORIZE_GLOBAL_MAX_PER_WINDOW": 120,
        "AUTHORIZE_STATUS_WINDOW": 60,
        "AUTHORIZE_STATUS_MAX_PER_WINDOW": 120,
        "AUTHORIZE_STATUS_GLOBAL_MAX_PER_WINDOW": 480,
        "AUTHORIZE_MAX_QUERY_LEN": _env_int("MCP_AUTHORIZE_MAX_QUERY_LEN", 16384, minimum=1024, env=env_map),
        "AUTHORIZE_MAX_STATE_LEN": _env_int("MCP_AUTHORIZE_MAX_STATE_LEN", 4096, minimum=64, env=env_map),
        "DCR_WINDOW": _env_int("MCP_DCR_WINDOW", 3600, minimum=1, env=env_map),
        "DCR_MAX_PER_WINDOW": dcr_per,
        "DCR_GLOBAL_MAX_PER_WINDOW": _env_int("MCP_DCR_GLOBAL_MAX_PER_WINDOW", max(dcr_per * 4, 120), minimum=1, env=env_map),
        "DCR_MAX_CLIENTS": _env_int("MCP_DCR_MAX_CLIENTS", 200, minimum=1, env=env_map),
        "DCR_MAX_REDIRECT_URIS": _env_int("MCP_DCR_MAX_REDIRECT_URIS", 10, minimum=1, env=env_map),
        "DCR_MAX_REDIRECT_URI_LEN": _env_int("MCP_DCR_MAX_REDIRECT_URI_LEN", 2048, minimum=64, env=env_map),
        "MAX_ACCESS_PER_CLIENT": _env_int("MCP_MAX_ACCESS_PER_CLIENT", 5, minimum=1, env=env_map),
        "MAX_REFRESH_PER_CLIENT": _env_int("MCP_MAX_REFRESH_PER_CLIENT", 5, minimum=1, env=env_map),
        "MAX_BODY_BYTES": _env_int("MCP_MAX_BODY_BYTES", 4 * 1024 * 1024, minimum=1024, env=env_map),
        "FORM_MAX_BYTES": _env_int("MCP_FORM_MAX_BYTES", 65536, minimum=1024, env=env_map),
        "MAX_CONNECTIONS": _env_int("MCP_MAX_CONNECTIONS", 64, minimum=4, env=env_map),
        "CLIENT_IP_HEADER": env_map.get("MCP_CLIENT_IP_HEADER", "").strip(),
        "CLIENT_SOCKET_TIMEOUT": client_timeout,
        "BODY_READ_TIMEOUT": client_timeout,
        "UPSTREAM_TIMEOUT": _env_float("MCP_UPSTREAM_TIMEOUT", 135.0, minimum=1.0, env=env_map),
        "UPSTREAM_SSE_TIMEOUT": _env_float("MCP_UPSTREAM_SSE_TIMEOUT", 600.0, minimum=1.0, env=env_map),
    }


def reload_config(env: Optional[Mapping[str, str]] = None) -> Dict[str, Any]:
    """Re-parse environment variables into module globals and sync the bound facade."""
    env_map = os.environ if env is None else env
    values = _parse_network_and_paths(env_map)
    values.update(_parse_oauth_and_limits(env_map))
    mod = sys.modules[__name__]
    for name, val in values.items():
        setattr(mod, name, val)
        _last_config_values[name] = val
        if _facade_mod is not None:
            setattr(_facade_mod, name, val)
    return values


@dataclass(frozen=True)
class ProxyConfig:
    """Immutable typed snapshot of the current proxy runtime configuration."""

    listen_host: str
    listen_port: int
    upstream_host: str
    upstream_port: int
    upstream_path: str
    allow_remote: bool
    log_file: str
    log_max_bytes: int
    conf_dir: str
    master_bearer_file: str
    owner_code_file: str
    cookie_secret_file: str
    bridge_token_file: str
    store_file: str
    registry_file: str
    public_host: str
    public_base: str
    resource_url: str
    public_base_domain: str
    trust_forwarded_host: bool
    aggregate_mode: str
    access_ttl: int
    refresh_ttl: int
    refresh_rotate: bool
    max_pending_requests: int
    trusted_redirect_hosts: FrozenSet[str]
    owner_cookie_ttl: int
    auth_fail_window: int
    auth_fail_max: int
    auth_fail_global_max: int
    auth_fail_delay: float
    authorize_window: int
    authorize_max_per_window: int
    authorize_global_max_per_window: int
    authorize_status_window: int
    authorize_status_max_per_window: int
    authorize_status_global_max_per_window: int
    authorize_max_query_len: int
    authorize_max_state_len: int
    dcr_window: int
    dcr_max_per_window: int
    dcr_global_max_per_window: int
    dcr_max_clients: int
    dcr_max_redirect_uris: int
    dcr_max_redirect_uri_len: int
    max_access_per_client: int
    max_refresh_per_client: int
    max_body_bytes: int
    form_max_bytes: int
    max_connections: int
    client_ip_header: str
    client_socket_timeout: float
    body_read_timeout: float
    upstream_timeout: float
    upstream_sse_timeout: float

    @classmethod
    def _from_values(cls, values: Mapping[str, Any]) -> ProxyConfig:
        raw_trusted = values.get("TRUSTED_REDIRECT_HOSTS") or ()
        return cls(
            listen_host=str(values["LISTEN_HOST"]),
            listen_port=int(values["LISTEN_PORT"]),
            upstream_host=str(values["UPSTREAM_HOST"]),
            upstream_port=int(values["UPSTREAM_PORT"]),
            upstream_path=str(values["UPSTREAM_PATH"]),
            allow_remote=bool(values["ALLOW_REMOTE"]),
            log_file=str(values["LOG_FILE"]),
            log_max_bytes=int(values["LOG_MAX_BYTES"]),
            conf_dir=str(values["CONF_DIR"]),
            master_bearer_file=str(values["MASTER_BEARER_FILE"]),
            owner_code_file=str(values["OWNER_CODE_FILE"]),
            cookie_secret_file=str(values["COOKIE_SECRET_FILE"]),
            bridge_token_file=str(values["BRIDGE_TOKEN_FILE"]),
            store_file=str(values["STORE_FILE"]),
            registry_file=str(values["REGISTRY_FILE"]),
            public_host=str(values["PUBLIC_HOST"]),
            public_base=str(values["PUBLIC_BASE"]),
            resource_url=str(values["RESOURCE_URL"]),
            public_base_domain=str(values["PUBLIC_BASE_DOMAIN"]),
            trust_forwarded_host=bool(values["TRUST_FORWARDED_HOST"]),
            aggregate_mode=str(values["AGGREGATE_MODE"]),
            access_ttl=int(values["ACCESS_TTL"]),
            refresh_ttl=int(values["REFRESH_TTL"]),
            refresh_rotate=bool(values["REFRESH_ROTATE"]),
            max_pending_requests=int(values["MAX_PENDING_REQUESTS"]),
            trusted_redirect_hosts=frozenset(str(h) for h in raw_trusted),
            owner_cookie_ttl=int(values["OWNER_COOKIE_TTL"]),
            auth_fail_window=int(values["AUTH_FAIL_WINDOW"]),
            auth_fail_max=int(values["AUTH_FAIL_MAX"]),
            auth_fail_global_max=int(values["AUTH_FAIL_GLOBAL_MAX"]),
            auth_fail_delay=float(values["AUTH_FAIL_DELAY"]),
            authorize_window=int(values["AUTHORIZE_WINDOW"]),
            authorize_max_per_window=int(values["AUTHORIZE_MAX_PER_WINDOW"]),
            authorize_global_max_per_window=int(values["AUTHORIZE_GLOBAL_MAX_PER_WINDOW"]),
            authorize_status_window=int(values["AUTHORIZE_STATUS_WINDOW"]),
            authorize_status_max_per_window=int(values["AUTHORIZE_STATUS_MAX_PER_WINDOW"]),
            authorize_status_global_max_per_window=int(values["AUTHORIZE_STATUS_GLOBAL_MAX_PER_WINDOW"]),
            authorize_max_query_len=int(values["AUTHORIZE_MAX_QUERY_LEN"]),
            authorize_max_state_len=int(values["AUTHORIZE_MAX_STATE_LEN"]),
            dcr_window=int(values["DCR_WINDOW"]),
            dcr_max_per_window=int(values["DCR_MAX_PER_WINDOW"]),
            dcr_global_max_per_window=int(values["DCR_GLOBAL_MAX_PER_WINDOW"]),
            dcr_max_clients=int(values["DCR_MAX_CLIENTS"]),
            dcr_max_redirect_uris=int(values["DCR_MAX_REDIRECT_URIS"]),
            dcr_max_redirect_uri_len=int(values["DCR_MAX_REDIRECT_URI_LEN"]),
            max_access_per_client=int(values["MAX_ACCESS_PER_CLIENT"]),
            max_refresh_per_client=int(values["MAX_REFRESH_PER_CLIENT"]),
            max_body_bytes=int(values["MAX_BODY_BYTES"]),
            form_max_bytes=int(values["FORM_MAX_BYTES"]),
            max_connections=int(values["MAX_CONNECTIONS"]),
            client_ip_header=str(values["CLIENT_IP_HEADER"]),
            client_socket_timeout=float(values["CLIENT_SOCKET_TIMEOUT"]),
            body_read_timeout=float(values["BODY_READ_TIMEOUT"]),
            upstream_timeout=float(values["UPSTREAM_TIMEOUT"]),
            upstream_sse_timeout=float(values["UPSTREAM_SSE_TIMEOUT"]),
        )

    @classmethod
    def from_env(cls, env: Optional[Mapping[str, str]] = None) -> ProxyConfig:
        """Build an isolated ProxyConfig from ``env`` without mutating module globals."""
        env_map = os.environ if env is None else env
        values = _parse_network_and_paths(env_map)
        values.update(_parse_oauth_and_limits(env_map))
        return cls._from_values(values)


def get_config() -> ProxyConfig:
    """Return a typed ProxyConfig snapshot reflecting active settings (and facade patches)."""
    mod = sys.modules[__name__]
    values: Dict[str, Any] = {}
    for name in CONFIG_NAMES:
        val = get_setting(name)
        default_val = getattr(mod, name)
        if isinstance(default_val, (int, float)) and not isinstance(default_val, bool):
            try:
                (int if isinstance(default_val, int) else float)(val)
            except (TypeError, ValueError):
                val = default_val
        values[name] = val
    return ProxyConfig._from_values(values)


def resolve_config(cfg: Optional[ProxyConfig] = None) -> ProxyConfig:
    """Return ``cfg`` if provided, otherwise the active global ProxyConfig snapshot."""
    return cfg if cfg is not None else get_config()


def current_config() -> Dict[str, Any]:
    """Return a dict mapping every name in CONFIG_NAMES to its current value."""
    mod = sys.modules[__name__]
    return {name: getattr(mod, name) for name in CONFIG_NAMES}


def bind_facade(mod: Optional[ModuleType]) -> None:
    """Bind the compatibility facade module (src/server.py) for runtime patch resolution."""
    global _facade_mod
    _facade_mod = mod


def get_setting(name: str, default: Any = None) -> Any:
    """Read a config setting, respecting patches on either proxy.config or server facade."""
    mod = sys.modules[__name__]
    cfg_val = getattr(mod, name, default)
    baseline = _last_config_values.get(name, _SENTINEL)
    if baseline is not _SENTINEL and cfg_val != baseline:
        return cfg_val
    if _facade_mod is not None and hasattr(_facade_mod, name):
        return getattr(_facade_mod, name)
    return cfg_val


def resolve_attr(name: str, fallback: _T) -> _T:
    """Resolve a helper or state attribute from the bound facade if present, else fallback."""
    if _facade_mod is not None and hasattr(_facade_mod, name):
        return getattr(_facade_mod, name)  # type: ignore[no-any-return]
    return fallback


def sync_facade_attr(name: str, value: Any) -> None:
    """Mirror a mutable state attribute update onto the bound facade module if present."""
    if _facade_mod is not None:
        setattr(_facade_mod, name, value)


_CONFIG_LOAD_ERROR: Optional[str] = None
try:
    reload_config()
except ValueError as _exc:
    _CONFIG_LOAD_ERROR = str(_exc)
    reload_config(env={})
