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

from bridge_pkg import (
    AggregatedRouter, BridgeConfig, BridgeHandler, BridgeServer, BundlePoolConfig,
    DEFAULT_LOG_BUFFER, LOG_QUERY_MAX_LIMIT, LOG_RING_MAX_CHARS, LOG_RING_MAX_ENTRIES,
    LogRingBuffer, MCPChildPool, MCPChildWorker, MultiplexSessionManager, PoolCapacityError,
    PoolRegistry, RequestContext, RotatingLogStream, RouteTarget, ServerPoolConfig, SessionManager, ToolFilter,
    _CHILD_ENV_STRIP_EXACT, _CHILD_ENV_STRIP_PREFIXES, _SSEStream,
    _close_proc_pipes, _ct_eq, _dc_package_version, _ensure_bridge_token, _ensure_secret_file,
    _env_float, _env_int, _escape_control_chars, _extract_configs_and_default,
    _find_cached_dc_entrypoint, _is_loopback_bind, _is_loopback_host_header,
    _is_stripped_child_env_key, _is_valid_server_id, _iter_bounded_lines, _kill_proc_tree,
    _log, _normalize_server_config, _redact_log_secrets, _sanitize_log_message,
    _sanitized_child_env, _split_child_cmd, _validate_bind_host, _which_executable,
    _write_secret_file, filter_tools_list_response, format_mcp_log_summary,
    get_default_config, hash_session_id, is_tool_allowed, mcp_registry, register_facade,
    resolve_child_cmd, rewrite_and_check_tool_call, set_default_config, summarize_jsonrpc_messages,
)
from bridge_pkg import cli as _cli
from common.cli import emit_startup_error as _emit_startup_error
from common.envfile import bootstrap_runtime_env as _bootstrap_runtime_env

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
_RotatingLogStream = RotatingLogStream

register_facade(sys.modules[__name__])


def _sync_facade_config(cfg: BridgeConfig) -> None:
    """Sync module-level facade attributes and package default config to *cfg*."""
    global _CONFIG, LISTEN_HOST, LISTEN_PORT, MCP_PATH, DEFAULT_PROTOCOL_VERSION
    global ALLOW_REMOTE, BRIDGE_ALLOWED_HOSTS, DC_VERSION, CONF_DIR, BRIDGE_TOKEN_FILE
    global LOG_FILE, LOG_MAX_BYTES, CHILD_POOL_SIZE, CHILD_IDLE_TTL, WORKER_ACTIVE_WINDOW
    global RPC_TIMEOUT, INIT_TIMEOUT, SESSION_TIMEOUT, MAX_SESSIONS, MAX_CONNECTIONS
    global MAX_SSE_STREAMS, SSE_KEEPALIVE, CLIENT_SOCKET_TIMEOUT, MAX_BODY_BYTES
    global MAX_STDIO_LINE_BYTES, MAX_BATCH_SIZE
    _CONFIG = cfg
    set_default_config(cfg)
    LISTEN_HOST = cfg.listen_host
    LISTEN_PORT = cfg.listen_port
    MCP_PATH = cfg.mcp_path
    DEFAULT_PROTOCOL_VERSION = cfg.default_protocol_version
    ALLOW_REMOTE = cfg.allow_remote
    BRIDGE_ALLOWED_HOSTS = set(cfg.allowed_hosts)
    DC_VERSION = cfg.dc_version
    CONF_DIR = cfg.conf_dir
    BRIDGE_TOKEN_FILE = cfg.bridge_token_file
    LOG_FILE = cfg.log_file
    LOG_MAX_BYTES = cfg.log_max_bytes
    CHILD_POOL_SIZE = cfg.child_pool_size
    CHILD_IDLE_TTL = cfg.child_idle_ttl
    WORKER_ACTIVE_WINDOW = cfg.worker_active_window
    RPC_TIMEOUT = cfg.rpc_timeout
    INIT_TIMEOUT = cfg.init_timeout
    SESSION_TIMEOUT = cfg.session_timeout
    MAX_SESSIONS = cfg.max_sessions
    MAX_CONNECTIONS = cfg.max_connections
    MAX_SSE_STREAMS = cfg.max_sse_streams
    SSE_KEEPALIVE = cfg.sse_keepalive
    CLIENT_SOCKET_TIMEOUT = cfg.client_socket_timeout
    MAX_BODY_BYTES = cfg.max_body_bytes
    MAX_STDIO_LINE_BYTES = cfg.max_stdio_line_bytes
    MAX_BATCH_SIZE = cfg.max_batch_size


def _run_server_loop(srv: BridgeServer, pool_registry: PoolRegistry, cfg: BridgeConfig) -> None:
    """Install signal handlers, prewarm pools, and serve until shutdown."""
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
        f"listening on {cfg.listen_host}:{cfg.listen_port}{cfg.mcp_path} "
        f"(default={pool_registry.default_server}, servers={len(pool_registry.server_ids())}, "
        f"pool_size={cfg.child_pool_size}, idle_ttl={cfg.child_idle_ttl:.0f}s)"
    )
    try:
        srv.serve_forever()
    finally:
        pool_registry.stop_all()


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Run the stdio-to-Streamable-HTTP MCP bridge service."""
    parser = _cli.build_parser()
    args = parser.parse_args(argv)
    if args.check_config:
        return _cli.emit_check_config(as_json=bool(args.json), conf_dir=args.conf_dir)
    _, effective_env, _ = _bootstrap_runtime_env(args.conf_dir)
    stage = "configuring bridge"
    srv: Optional[BridgeServer] = None
    pool_registry: Optional[PoolRegistry] = None
    try:
        _cli.validate_startup_ports(effective_env)
        cfg = BridgeConfig.from_env(env=effective_env)
        _sync_facade_config(cfg)
        _validate_bind_host(cfg.listen_host, allow_remote=cfg.allow_remote, config=cfg)
        stage = "initializing bridge secret"
        bridge_token = _ensure_bridge_token(config=cfg, env=effective_env)
        stage = "loading server registry"
        pool_registry = PoolRegistry.from_registry(env=effective_env, config=cfg)
        stage = "binding bridge server"
        srv = BridgeServer(
            (cfg.listen_host, cfg.listen_port),
            BridgeHandler,
            bridge_token=bridge_token,
            registry=pool_registry,
            config=cfg,
        )
        if cfg.log_file:
            stage = "opening bridge log file"
            log_fh = RotatingLogStream(cfg.log_file, max_bytes=cfg.log_max_bytes)
            sys.stdout = log_fh
            sys.stderr = log_fh
    except (ValueError, SystemExit, OSError) as exc:
        if srv is not None:
            try:
                srv.server_close()
            except OSError:
                pass
        if pool_registry is not None:
            pool_registry.stop_all()
        msg = f"Error {stage}: {exc}" if isinstance(exc, OSError) else str(exc)
        _emit_startup_error("bridge", msg, as_json=bool(args.json), prog=parser.prog)
        return 1
    _run_server_loop(srv, pool_registry, cfg)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
