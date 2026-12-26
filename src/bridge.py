#!/usr/bin/env python3
"""Bounded-pool stdio-to-Streamable-HTTP MCP bridge (compatibility facade & CLI).

Delegates all runtime subsystems to ``src/bridge_pkg/`` while preserving full
backwards compatibility for direct script execution (``python3 src/bridge.py``)
and legacy module-level imports/monkeypatches.

Stdlib only. No third-party dependencies.
"""
from __future__ import annotations

import os
import signal
import sys
import threading
from typing import Optional, Sequence, Set

try:
    from bridge_pkg import (
        AggregatedRouter, BridgeConfig, BridgeHandler, BridgeServer, BundlePoolConfig,
        DEFAULT_LOG_BUFFER, LOG_QUERY_MAX_LIMIT, LOG_RING_MAX_CHARS, LOG_RING_MAX_ENTRIES,
        LogRingBuffer, MCPChildPool, MCPChildWorker, MultiplexSessionManager, PoolCapacityError,
        PoolRegistry, RequestContext, RouteTarget, ServerPoolConfig, SessionManager, ToolFilter,
        _CHILD_ENV_STRIP_EXACT, _CHILD_ENV_STRIP_PREFIXES, _RotatingLogStream, _SSEStream,
        _close_proc_pipes, _ct_eq, _dc_package_version, _ensure_bridge_token, _ensure_secret_file,
        _env_float, _env_int, _escape_control_chars, _extract_configs_and_default,
        _find_cached_dc_entrypoint, _is_loopback_bind, _is_loopback_host_header,
        _is_stripped_child_env_key, _is_valid_server_id, _iter_bounded_lines, _kill_proc_tree,
        _log, _normalize_server_config, _redact_log_secrets, _sanitize_log_message,
        _sanitized_child_env, _split_child_cmd, _validate_bind_host, _which_executable,
        _write_secret_file, filter_tools_list_response, format_mcp_log_summary,
        get_default_config, hash_session_id, is_tool_allowed, mcp_registry, register_facade,
        resolve_child_cmd, rewrite_and_check_tool_call, summarize_jsonrpc_messages,
    )
    from bridge_pkg import cli as _cli
except ImportError:
    from .bridge_pkg import (  # type: ignore[no-redef]
        AggregatedRouter, BridgeConfig, BridgeHandler, BridgeServer, BundlePoolConfig,
        DEFAULT_LOG_BUFFER, LOG_QUERY_MAX_LIMIT, LOG_RING_MAX_CHARS, LOG_RING_MAX_ENTRIES,
        LogRingBuffer, MCPChildPool, MCPChildWorker, MultiplexSessionManager, PoolCapacityError,
        PoolRegistry, RequestContext, RouteTarget, ServerPoolConfig, SessionManager, ToolFilter,
        _CHILD_ENV_STRIP_EXACT, _CHILD_ENV_STRIP_PREFIXES, _RotatingLogStream, _SSEStream,
        _close_proc_pipes, _ct_eq, _dc_package_version, _ensure_bridge_token, _ensure_secret_file,
        _env_float, _env_int, _escape_control_chars, _extract_configs_and_default,
        _find_cached_dc_entrypoint, _is_loopback_bind, _is_loopback_host_header,
        _is_stripped_child_env_key, _is_valid_server_id, _iter_bounded_lines, _kill_proc_tree,
        _log, _normalize_server_config, _redact_log_secrets, _sanitize_log_message,
        _sanitized_child_env, _split_child_cmd, _validate_bind_host, _which_executable,
        _write_secret_file, filter_tools_list_response, format_mcp_log_summary,
        get_default_config, hash_session_id, is_tool_allowed, mcp_registry, register_facade,
        resolve_child_cmd, rewrite_and_check_tool_call, summarize_jsonrpc_messages,
    )
    from .bridge_pkg import cli as _cli  # type: ignore[no-redef]

_CONFIG: BridgeConfig = get_default_config()

LISTEN_HOST: str = _CONFIG.listen_host
LISTEN_PORT: int = _CONFIG.listen_port
MCP_PATH: str = _CONFIG.mcp_path
DEFAULT_PROTOCOL_VERSION: str = _CONFIG.default_protocol_version
ALLOW_REMOTE: bool = _CONFIG.allow_remote
BRIDGE_ALLOWED_HOSTS: Set[str] = set(_CONFIG.allowed_hosts)
DC_VERSION: str = _CONFIG.dc_version
CONF_DIR: str = _CONFIG.conf_dir
BRIDGE_TOKEN_FILE: str = _CONFIG.bridge_token_file
LOG_FILE: str = _CONFIG.log_file
LOG_MAX_BYTES: int = _CONFIG.log_max_bytes
CHILD_POOL_SIZE: int = _CONFIG.child_pool_size
CHILD_IDLE_TTL: float = _CONFIG.child_idle_ttl
WORKER_ACTIVE_WINDOW: float = _CONFIG.worker_active_window
RPC_TIMEOUT: float = _CONFIG.rpc_timeout
INIT_TIMEOUT: float = _CONFIG.init_timeout
SESSION_TIMEOUT: float = _CONFIG.session_timeout
MAX_SESSIONS: int = _CONFIG.max_sessions
MAX_CONNECTIONS: int = _CONFIG.max_connections
MAX_SSE_STREAMS: int = _CONFIG.max_sse_streams
SSE_KEEPALIVE: float = _CONFIG.sse_keepalive
CLIENT_SOCKET_TIMEOUT: float = _CONFIG.client_socket_timeout
MAX_BODY_BYTES: int = _CONFIG.max_body_bytes
MAX_STDIO_LINE_BYTES: int = _CONFIG.max_stdio_line_bytes
MAX_BATCH_SIZE: int = _CONFIG.max_batch_size

_LOG_BUFFER: LogRingBuffer = DEFAULT_LOG_BUFFER

register_facade(sys.modules[__name__])


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Run the stdio-to-Streamable-HTTP MCP bridge service."""
    args = _cli.build_parser().parse_args(argv)
    if args.check_config:
        return _cli.emit_check_config(as_json=bool(args.json), conf_dir=args.conf_dir)
    try:
        BridgeConfig.from_env()
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    _validate_bind_host(LISTEN_HOST)
    if LOG_FILE:
        log_fh = _RotatingLogStream(LOG_FILE, max_bytes=LOG_MAX_BYTES)
        sys.stdout = log_fh  # type: ignore[assignment]
        sys.stderr = log_fh  # type: ignore[assignment]
    bridge_token = _ensure_bridge_token()
    pool_registry = PoolRegistry.from_registry()
    srv = BridgeServer(
        (LISTEN_HOST, LISTEN_PORT),
        BridgeHandler,
        bridge_token=bridge_token,
        registry=pool_registry,
    )
    shutdown_event = threading.Event()
    shutdown_triggered = False

    def _shutdown_watcher() -> None:
        shutdown_event.wait()
        _log("shutting down bridge...")
        srv.shutdown()

    threading.Thread(target=_shutdown_watcher, daemon=True).start()

    def _shutdown(*_args: object) -> None:
        nonlocal shutdown_triggered
        if shutdown_triggered:
            return
        shutdown_triggered = True
        shutdown_event.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, _shutdown)
        except (ValueError, OSError):
            pass

    threading.Thread(target=pool_registry.prewarm_configured, daemon=True).start()
    _log(
        f"listening on {LISTEN_HOST}:{LISTEN_PORT}{MCP_PATH} "
        f"(default={pool_registry.default_server}, servers={len(pool_registry.server_ids())}, "
        f"pool_size={CHILD_POOL_SIZE}, idle_ttl={CHILD_IDLE_TTL:.0f}s)"
    )
    try:
        srv.serve_forever()
    finally:
        pool_registry.stop_all()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
