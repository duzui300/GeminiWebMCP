"""Typed configuration, facade hook, secret/host helpers, and logging for bridge_pkg.

Python 3.9+ standard library only.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import os
import re
import time
from typing import Any, Callable, Dict, FrozenSet, List, Mapping, Optional, Sequence

try:
    import registry as mcp_registry
except ImportError:
    try:
        from .. import registry as mcp_registry  # type: ignore[no-redef]
    except ImportError:
        mcp_registry = None

try:
    from common.env import (
        env_float as _env_float,
        env_int as _env_int,
        resolve_conf_dir as _common_resolve_conf_dir,
    )
    from common.files import (
        ensure_secret_file as _common_ensure_secret_file,
        write_secret_file as _write_secret_file,
    )
    from common.logging import (
        LogRingBuffer,
        _RotatingLogStream,
        escape_control_chars as _escape_control_chars,
        redact_log_secrets as _redact_log_secrets,
        sanitize_log_message as _common_sanitize_log_message,
    )
    from common.net import (
        ct_eq as _ct_eq,
        is_loopback_host as _is_loopback_bind,
        is_loopback_host_header as _common_is_loopback_host_header,
        validate_bind_host as _common_validate_bind_host,
    )
except ImportError:
    from ..common.env import (  # type: ignore[no-redef]
        env_float as _env_float,
        env_int as _env_int,
        resolve_conf_dir as _common_resolve_conf_dir,
    )
    from ..common.files import (  # type: ignore[no-redef]
        ensure_secret_file as _common_ensure_secret_file,
        write_secret_file as _write_secret_file,
    )
    from ..common.logging import (  # type: ignore[no-redef]
        LogRingBuffer,
        _RotatingLogStream,
        escape_control_chars as _escape_control_chars,
        redact_log_secrets as _redact_log_secrets,
        sanitize_log_message as _common_sanitize_log_message,
    )
    from ..common.net import (  # type: ignore[no-redef]
        ct_eq as _ct_eq,
        is_loopback_host as _is_loopback_bind,
        is_loopback_host_header as _common_is_loopback_host_header,
        validate_bind_host as _common_validate_bind_host,
    )

LOG_RING_MAX_ENTRIES = 500
LOG_RING_MAX_CHARS = 2048
LOG_QUERY_MAX_LIMIT = 200

_FALLBACK_SERVER_ID_RE = re.compile(r"\A[a-z0-9][a-z0-9_-]{0,63}\Z")
_FALLBACK_RESERVED_SERVER_IDS: FrozenSet[str] = frozenset({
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


def _is_valid_server_id(server_id: Any) -> bool:
    """Return True iff server_id is a valid non-reserved URL-safe slug."""
    if not isinstance(server_id, str) or not server_id:
        return False
    if mcp_registry is not None:
        try:
            mcp_registry.validate_server_id(server_id)
            return True
        except mcp_registry.RegistryValidationError:
            return False
    if server_id in _FALLBACK_RESERVED_SERVER_IDS or server_id.lower() in _FALLBACK_RESERVED_SERVER_IDS:
        return False
    return bool(_FALLBACK_SERVER_ID_RE.match(server_id))


@dataclass(frozen=True)
class BridgeConfig:
    """Typed, immutable runtime configuration for the stdio-to-HTTP MCP bridge."""

    listen_host: str = "127.0.0.1"
    listen_port: int = 8010
    mcp_path: str = "/mcp"
    default_protocol_version: str = "2025-03-26"
    allow_remote: bool = False
    allowed_hosts: FrozenSet[str] = field(default_factory=frozenset)
    dc_version: str = "0.3.6"
    conf_dir: str = ""
    bridge_token_file: str = ""
    log_file: str = ""
    log_max_bytes: int = 10 * 1024 * 1024
    log_ring_max_entries: int = LOG_RING_MAX_ENTRIES
    log_ring_max_chars: int = LOG_RING_MAX_CHARS
    log_query_max_limit: int = LOG_QUERY_MAX_LIMIT
    child_pool_size: int = 8
    child_idle_ttl: float = 300.0
    worker_active_window: float = 60.0
    rpc_timeout: float = 120.0
    init_timeout: float = 60.0
    session_timeout: float = 1800.0
    max_sessions: int = 256
    max_connections: int = 64
    max_sse_streams: int = 16
    sse_keepalive: float = 25.0
    client_socket_timeout: float = 30.0
    max_body_bytes: int = 4 * 1024 * 1024
    max_stdio_line_bytes: int = 4 * 1024 * 1024
    max_batch_size: int = 64
    aggregate_mode: Optional[str] = None
    tool_separator: str = "__"
    discovery_timeout: float = 15.0

    @classmethod
    def from_env(cls, env: Optional[Mapping[str, str]] = None) -> BridgeConfig:
        """Load and validate a BridgeConfig from environment variables."""
        src = os.environ if env is None else env
        conf_dir = _common_resolve_conf_dir(env=src)
        token_file = src.get("MCP_BRIDGE_TOKEN_FILE", "").strip() or os.path.join(conf_dir, "bridge_token")
        allowed_hosts = frozenset(
            h.strip().lower().rstrip(".")
            for h in src.get("MCP_BRIDGE_ALLOWED_HOSTS", "").split(",")
            if h.strip()
        )
        max_connections = _env_int("MCP_MAX_CONNECTIONS", 64, minimum=4, env=src)
        max_sse_streams = _env_int(
            "MCP_MAX_SSE_STREAMS", 16, minimum=1, maximum=max(1, max_connections - 1), env=src
        )
        raw_agg = src.get("MCP_AGGREGATE_MODE", "").strip().lower()
        agg_mode = raw_agg if raw_agg in ("auto", "default", "aggregated") else None
        raw_sep = src.get("MCP_TOOL_SEPARATOR", "").strip()
        tool_sep = raw_sep if raw_sep else "__"
        return cls(
            listen_host=src.get("MCP_BRIDGE_HOST", "127.0.0.1").strip() or "127.0.0.1",
            listen_port=_env_int("MCP_BRIDGE_PORT", 8010, minimum=1, maximum=65535, env=src),
            mcp_path=src.get("MCP_BRIDGE_PATH", "/mcp").strip() or "/mcp",
            default_protocol_version=src.get("MCP_PROTOCOL_VERSION", "2025-03-26"),
            allow_remote=src.get("MCP_ALLOW_REMOTE", "0") == "1",
            allowed_hosts=allowed_hosts,
            dc_version=src.get("MCP_DC_VERSION", "0.3.6").strip() or "0.3.6",
            conf_dir=conf_dir,
            bridge_token_file=token_file,
            log_file=src.get("MCP_LOG_FILE", "").strip(),
            log_max_bytes=_env_int("MCP_LOG_MAX_BYTES", 10 * 1024 * 1024, minimum=1024, env=src),
            child_pool_size=_env_int("MCP_CHILD_POOL_SIZE", 8, minimum=1, env=src),
            child_idle_ttl=_env_float("MCP_CHILD_IDLE_TTL", 300.0, minimum=0.0, env=src),
            worker_active_window=_env_float("MCP_WORKER_ACTIVE_WINDOW", 60.0, minimum=1.0, env=src),
            rpc_timeout=_env_float("MCP_RPC_TIMEOUT", 120.0, minimum=1.0, env=src),
            init_timeout=_env_float("MCP_INIT_TIMEOUT", 60.0, minimum=1.0, env=src),
            session_timeout=_env_float("MCP_SESSION_TIMEOUT", 1800.0, minimum=1.0, env=src),
            max_sessions=_env_int("MCP_MAX_SESSIONS", 256, minimum=1, env=src),
            max_connections=max_connections,
            max_sse_streams=max_sse_streams,
            sse_keepalive=_env_float("MCP_SSE_KEEPALIVE", 25.0, minimum=1.0, env=src),
            client_socket_timeout=_env_float("MCP_BRIDGE_CLIENT_TIMEOUT", 30.0, minimum=0.0, env=src),
            max_body_bytes=_env_int("MCP_MAX_BODY_BYTES", 4 * 1024 * 1024, minimum=1024, env=src),
            max_stdio_line_bytes=_env_int("MCP_MAX_STDIO_LINE_BYTES", 4 * 1024 * 1024, minimum=1024, env=src),
            max_batch_size=_env_int("MCP_MAX_BATCH_SIZE", 64, minimum=1, env=src),
            aggregate_mode=agg_mode,
            tool_separator=tool_sep,
            discovery_timeout=_env_float("MCP_DISCOVERY_TIMEOUT", 15.0, minimum=0.5, env=src),
        )


_DEFAULT_CONFIG_ERROR: Optional[str] = None
try:
    _DEFAULT_CONFIG: BridgeConfig = BridgeConfig.from_env()
except ValueError as _exc:
    _DEFAULT_CONFIG_ERROR = str(_exc)
    _DEFAULT_CONFIG = BridgeConfig.from_env(env={})
_FACADE_MODULE: Optional[Any] = None

DEFAULT_LOG_BUFFER: LogRingBuffer = LogRingBuffer(
    max_entries=_DEFAULT_CONFIG.log_ring_max_entries,
    max_chars=_DEFAULT_CONFIG.log_ring_max_chars,
    service="bridge",
)


def register_facade(mod: Any) -> None:
    """Register the compatibility facade module (src/bridge.py) for runtime patch lookups."""
    global _FACADE_MODULE
    _FACADE_MODULE = mod


def get_default_config() -> BridgeConfig:
    """Return the process-default BridgeConfig loaded from environment variables."""
    return _DEFAULT_CONFIG


def get_facade_attr(name: str, default: Any) -> Any:
    """Read a live attribute from the registered facade module if present, else *default*."""
    if _FACADE_MODULE is not None and hasattr(_FACADE_MODULE, name):
        return getattr(_FACADE_MODULE, name)
    return default


def resolve_cfg_value(config: Optional[BridgeConfig], facade_name: str, field_name: str) -> Any:
    """Resolve a setting from an explicit *config*, or fall back to live facade / default."""
    if config is not None:
        return getattr(config, field_name)
    return get_facade_attr(facade_name, getattr(_DEFAULT_CONFIG, field_name))


def _validate_bind_host(
    host: str,
    allow_remote: Optional[bool] = None,
    *,
    config: Optional[BridgeConfig] = None,
) -> None:
    if allow_remote is None:
        allow = bool(resolve_cfg_value(config, "ALLOW_REMOTE", "allow_remote"))
    else:
        allow = bool(allow_remote)
    _common_validate_bind_host(host, allow_remote=allow, service_name="bridge", exc_cls=SystemExit)


def _is_loopback_host_header(
    host_header: Optional[str],
    expected_port: Optional[int] = None,
    *,
    config: Optional[BridgeConfig] = None,
) -> bool:
    allow_remote = bool(resolve_cfg_value(config, "ALLOW_REMOTE", "allow_remote"))
    allowed_hosts = resolve_cfg_value(config, "BRIDGE_ALLOWED_HOSTS", "allowed_hosts")
    return _common_is_loopback_host_header(
        host_header,
        expected_port=expected_port,
        allow_remote=allow_remote,
        allowed_hosts=allowed_hosts,
    )


def _ensure_secret_file(path: str, factory: Optional[Callable[[], str]] = None) -> str:
    """Atomically create a 0600 secret file with O_EXCL or read the winner's value."""
    val, _ = _common_ensure_secret_file(path, factory=factory, writer=_write_secret_file)
    return val


def _ensure_bridge_token(
    path: Optional[str] = None,
    *,
    config: Optional[BridgeConfig] = None,
    env: Optional[Mapping[str, str]] = None,
) -> str:
    src = os.environ if env is None else env
    env_tok = src.get("MCP_BRIDGE_TOKEN", "").strip()
    if env_tok:
        return env_tok
    tok_path = path or str(resolve_cfg_value(config, "BRIDGE_TOKEN_FILE", "bridge_token_file"))
    return _ensure_secret_file(tok_path)


def _sanitize_log_message(msg: Any, max_chars: int = LOG_RING_MAX_CHARS) -> str:
    """Redact secrets, escape control characters, and cap line length."""
    return _common_sanitize_log_message(msg, max_chars=max_chars)


def hash_session_id(sid: Optional[str]) -> str:
    """Return an 8-hex SHA-256 digest of *sid* for safe cross-log correlation."""
    if not isinstance(sid, str) or not sid:
        return "-"
    return hashlib.sha256(sid.encode("utf-8")).hexdigest()[:8]


def _truncate_log_token(value: Any, max_len: int = 96) -> str:
    """Return a whitespace-safe string truncated to *max_len* characters."""
    text = str(value).strip()
    if len(text) > max_len:
        return text[:max_len]
    return text


def summarize_jsonrpc_messages(
    messages: Sequence[Mapping[str, Any]],
    is_batch: bool = False,
) -> Dict[str, Any]:
    """Read-only JSON-RPC summary extracting method, tools/call name, and batch count.

    Never reads ``params.arguments`` to avoid leaking sensitive tool inputs.
    """
    method = "unknown"
    tool: Optional[str] = None
    if messages:
        first = messages[0]
        if isinstance(first, Mapping):
            raw_method = first.get("method")
            if isinstance(raw_method, str) and raw_method.strip():
                method = _truncate_log_token(raw_method, 96)
            elif "result" in first or "error" in first:
                method = "response"
            if method == "tools/call":
                params = first.get("params")
                if isinstance(params, Mapping):
                    raw_name = params.get("name")
                    if isinstance(raw_name, str) and raw_name.strip():
                        tool = _truncate_log_token(raw_name, 96)
    return {
        "method": method,
        "tool": tool,
        "batch": len(messages) if is_batch else None,
    }


def format_mcp_log_summary(
    target_id: str,
    *,
    event: Optional[str] = None,
    worker: Optional[Any] = None,
    sid: Optional[str] = None,
    method: Optional[str] = None,
    tool: Optional[str] = None,
    batch: Optional[int] = None,
    status: Optional[int] = None,
    rpc_err: Optional[Any] = None,
    ms: Optional[float] = None,
) -> str:
    """Format a concise redacted key=value MCP log summary line."""
    parts: List[str] = [f"mcp[{target_id}]"]
    if event:
        parts.append(f"event={event}")
    if worker is not None:
        parts.append(f"worker={worker}")
    parts.append(f"sid={hash_session_id(sid)}")
    if batch is not None:
        parts.append(f"batch={batch}")
    if method:
        parts.append(f"method={_truncate_log_token(method, 96)}")
    if tool:
        parts.append(f"tool={_truncate_log_token(tool, 96)}")
    if rpc_err is not None:
        parts.append(f"rpc_err={rpc_err}")
    elif status is not None:
        parts.append(f"status={status}")
    if ms is not None:
        parts.append(f"ms={ms:.1f}")
    return " ".join(parts)


def _log(msg: Any, level: str = "INFO", *, log_buffer: Optional[LogRingBuffer] = None) -> None:
    buf = log_buffer if log_buffer is not None else get_facade_attr("_LOG_BUFFER", DEFAULT_LOG_BUFFER)
    entry = buf.append(msg, level=level, service="bridge")
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    print(f"[bridge {ts}] {entry['message']}", flush=True)


__all__ = [
    "BridgeConfig",
    "DEFAULT_LOG_BUFFER",
    "LOG_QUERY_MAX_LIMIT",
    "LOG_RING_MAX_CHARS",
    "LOG_RING_MAX_ENTRIES",
    "LogRingBuffer",
    "_RotatingLogStream",
    "_ct_eq",
    "_ensure_bridge_token",
    "_ensure_secret_file",
    "_env_float",
    "_env_int",
    "_escape_control_chars",
    "_is_loopback_bind",
    "_is_loopback_host_header",
    "_is_valid_server_id",
    "_log",
    "_redact_log_secrets",
    "_sanitize_log_message",
    "_validate_bind_host",
    "_write_secret_file",
    "format_mcp_log_summary",
    "get_default_config",
    "get_facade_attr",
    "hash_session_id",
    "mcp_registry",
    "register_facade",
    "resolve_cfg_value",
    "summarize_jsonrpc_messages",
]
