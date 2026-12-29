"""Request security, MCP route parsing, and internal management endpoints for BridgeHandler.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import os
from typing import Optional, Tuple, Type
import urllib.parse

from common.envfile import bootstrap_runtime_env
from common.types import BridgeHandlerProtocol

from .config import (
    BridgeConfig,
    DEFAULT_LOG_BUFFER,
    _ct_eq,
    _is_loopback_host_header,
    _is_valid_server_id,
    _log,
    get_default_config,
    get_facade_attr,
    mcp_registry,
)


def check_request_security(
    handler: BridgeHandlerProtocol,
    *,
    require_token: bool = True,
) -> bool:
    """Enforce loopback Host, reject browser Origin, and verify X-Bridge-Token."""
    expected_port = handler.server.server_address[1]
    explicit = getattr(handler.server, "_explicit_config", None)
    hosts = handler.headers.get_all("Host") or []
    if len(hosts) != 1 or not _is_loopback_host_header(
        hosts[0], expected_port=expected_port, config=explicit
    ):
        handler._send_json(403, {"error": "forbidden_host"})
        return False
    origins = handler.headers.get_all("Origin") or []
    if any((o or "").strip() for o in origins) or len(origins) > 1:
        handler._send_json(403, {"error": "forbidden_origin"})
        return False
    if require_token:
        expected_tok = getattr(handler.server, "bridge_token", "")
        toks = handler.headers.get_all("X-Bridge-Token") or []
        if len(toks) != 1:
            handler._send_json(401, {"error": "unauthorized"})
            return False
        provided_tok = (toks[0] or "").strip()
        if not expected_tok or not _ct_eq(provided_tok, expected_tok):
            handler._send_json(401, {"error": "unauthorized"})
            return False
    return True


def resolve_mcp_route(
    path: str,
    mcp_path: Optional[str] = None,
    *,
    config: Optional[BridgeConfig] = None,
) -> Tuple[bool, Optional[str]]:
    """Parse MCP_PATH or MCP_PATH/<id> into (matched, server_id_or_None)."""
    if mcp_path is not None:
        raw_base = mcp_path
    elif config is not None:
        raw_base = config.mcp_path
    else:
        raw_base = get_default_config().mcp_path
    base = raw_base.rstrip("/") or "/mcp"
    if path == base:
        return True, None
    prefix = base + "/"
    if path.startswith(prefix):
        rest = path[len(prefix):]
        if not rest or "/" in rest or "%" in rest or not _is_valid_server_id(rest):
            return False, None
        return True, rest
    return False, None


def handle_healthz(handler: BridgeHandlerProtocol) -> None:
    if not check_request_security(handler, require_token=False):
        return
    handler._send_json(200, handler.server.registry.health_stats())


def handle_server_healthz(handler: BridgeHandlerProtocol, path: str) -> None:
    if not check_request_security(handler, require_token=False):
        return
    rest = path[len("/healthz/"):]
    if not rest or "/" in rest or "%" in rest or not _is_valid_server_id(rest):
        handler._send_json(404, {"error": "not_found"})
        return
    stats = handler.server.registry.server_health_stats(rest)
    if stats is None:
        handler._send_json(404, {"error": "not_found"})
        return
    handler._send_json(200, stats)


def handle_internal_logs(handler: BridgeHandlerProtocol, query: str) -> None:
    max_limit = int(handler._cfg("LOG_QUERY_MAX_LIMIT", "log_query_max_limit"))
    qs = urllib.parse.parse_qs(query, keep_blank_values=False)
    raw_after = (qs.get("after") or ["0"])[0]
    raw_limit = (qs.get("limit") or [str(max_limit)])[0]
    try:
        after = int(raw_after)
        limit = int(raw_limit)
    except ValueError:
        handler._send_json(400, {"error": "invalid_query"})
        return
    if after < 0 or limit <= 0:
        handler._send_json(400, {"error": "invalid_query"})
        return
    buf = getattr(handler.server, "log_buffer", None) or get_facade_attr(
        "_LOG_BUFFER", DEFAULT_LOG_BUFFER
    )
    handler._send_json(200, buf.query(after=after, limit=limit))


def handle_internal_reload(handler: BridgeHandlerProtocol) -> None:
    raw, err = handler._read_body()
    if raw is None:
        handler._send_json(err, {"error": "invalid_request_body"})
        return
    reload_err_types: Tuple[Type[BaseException], ...] = (ValueError, TypeError)
    if mcp_registry is not None:
        reload_err_types = (mcp_registry.RegistryError,) + reload_err_types
    try:
        conf_dir = str(handler.server.config.conf_dir or "")
        env_path = os.path.join(conf_dir, "env") if conf_dir else ""
        if env_path and os.path.exists(env_path):
            _, effective_env, _ = bootstrap_runtime_env(conf_dir, base_env=os.environ)
            fresh_cfg = BridgeConfig.from_env(env=effective_env)
            handler.server.config = fresh_cfg
            handler.server.registry.update_reload_context(env=effective_env, config=fresh_cfg)
        summary = handler.server.registry.reload()
    except reload_err_types as e:
        _log(f"registry reload failed: {e}", level="ERROR")
        handler._send_json(400, {"error": "reload_config_error", "detail": str(e)})
        return
    except Exception as e:
        _log(f"registry reload error: {e}", level="ERROR")
        handler._send_json(500, {"error": "reload_failed", "detail": str(e)})
        return
    servers = (
        summary["servers"]
        if isinstance(summary, dict)
        else list(handler.server.registry.server_ids())
    )
    default_server = (
        summary["default_server"]
        if isinstance(summary, dict)
        else handler.server.registry.default_server
    )
    _log(f"reloaded registry (default={default_server}, servers={len(servers)})")
    handler._send_json(
        200,
        {
            "ok": True,
            "servers": servers,
            "default_server": default_server,
        },
    )


__all__ = [
    "check_request_security",
    "handle_healthz",
    "handle_internal_logs",
    "handle_internal_reload",
    "handle_server_healthz",
    "resolve_mcp_route",
]
