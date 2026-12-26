"""CLI argument parsing and read-only config validation for src/bridge.py.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Dict, List, Mapping, Optional, Tuple

try:
    from common.cli import JsonArgumentParser
    from common.env import resolve_conf_dir as _common_resolve_conf_dir
    from common.envfile import load_merged_env as _load_merged_env
except ImportError:
    from ..common.cli import JsonArgumentParser  # type: ignore[no-redef]
    from ..common.env import resolve_conf_dir as _common_resolve_conf_dir  # type: ignore[no-redef]
    from ..common.envfile import load_merged_env as _load_merged_env  # type: ignore[no-redef]

from .config import BridgeConfig, _validate_bind_host, mcp_registry


def build_parser() -> argparse.ArgumentParser:
    """Build the stdlib argparse CLI parser for src/bridge.py."""
    parser = JsonArgumentParser(
        prog="bridge.py",
        description=(
            "Bounded-pool stdio-to-Streamable-HTTP MCP bridge. "
            "Configured via environment variables (MCP_BRIDGE_HOST, MCP_BRIDGE_PORT, "
            "MCP_BRIDGE_PATH, MCP_PROXY_CONF, MCP_REGISTRY_FILE, MCP_ALLOW_REMOTE, etc.)."
        ),
    )
    parser.add_argument(
        "--conf-dir",
        default=None,
        help="Override MCP_PROXY_CONF config directory (read-only for --check-config).",
    )
    parser.add_argument(
        "--check-config",
        action="store_true",
        help="Validate effective host, port, and paths read-only without creating files or binding sockets.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output (for use with --check-config).",
    )
    return parser


def _validate_port_env(errors: List[str], env: Mapping[str, str]) -> None:
    raw_port = env.get("MCP_BRIDGE_PORT", "").strip()
    if not raw_port:
        return
    try:
        p = int(raw_port)
        if p < 1 or p > 65535:
            errors.append(f"MCP_BRIDGE_PORT must be between 1 and 65535, got {p}")
    except ValueError:
        errors.append(f"Invalid integer for MCP_BRIDGE_PORT: {raw_port!r}")


def _build_bridge_config_dict(
    cfg: BridgeConfig,
    parsed_env: Any,
    reg_path: str,
    registry_exists: bool,
) -> Dict[str, Any]:
    return {
        "listen_host": cfg.listen_host,
        "listen_port": cfg.listen_port,
        "mcp_path": cfg.mcp_path,
        "allow_remote": cfg.allow_remote,
        "conf_dir": cfg.conf_dir,
        "conf_dir_exists": os.path.isdir(cfg.conf_dir),
        "env_file": parsed_env.path,
        "env_file_exists": parsed_env.exists,
        "bridge_token_file": cfg.bridge_token_file,
        "bridge_token_exists": os.path.isfile(cfg.bridge_token_file),
        "registry_file": reg_path,
        "registry_exists": registry_exists,
        "log_file": cfg.log_file,
        "child_pool_size": cfg.child_pool_size,
        "child_idle_ttl": cfg.child_idle_ttl,
        "aggregate_mode": cfg.aggregate_mode,
    }


def check_bridge_config(
    conf_dir: Optional[str] = None,
    *,
    env: Optional[Mapping[str, str]] = None,
) -> Tuple[bool, Dict[str, Any]]:
    """Validate bridge configuration read-only with zero side effects."""
    errors: List[str] = []
    base_env: Mapping[str, str] = os.environ if env is None else env
    resolved_conf_dir = _common_resolve_conf_dir(conf_dir, env=base_env)
    effective_env, parsed_env = _load_merged_env(resolved_conf_dir, base_env=base_env)
    if conf_dir is not None and str(conf_dir).strip():
        effective_env["MCP_PROXY_CONF"] = resolved_conf_dir

    _validate_port_env(errors, effective_env)
    cfg: Optional[BridgeConfig] = None
    try:
        cfg = BridgeConfig.from_env(env=effective_env)
    except ValueError as exc:
        if str(exc) not in errors:
            errors.append(str(exc))

    config_dict: Dict[str, Any] = {}
    if cfg is not None:
        try:
            _validate_bind_host(cfg.listen_host, allow_remote=cfg.allow_remote, config=cfg)
        except (SystemExit, ValueError) as exc:
            errors.append(str(exc))
        if os.path.exists(cfg.conf_dir) and not os.path.isdir(cfg.conf_dir):
            errors.append(f"conf_dir exists but is not a directory: {cfg.conf_dir}")
        reg_path = (
            mcp_registry.get_registry_path(env=effective_env)
            if mcp_registry is not None
            else os.path.join(cfg.conf_dir, "mcp_servers.json")
        )
        registry_exists = os.path.exists(reg_path)
        if registry_exists and mcp_registry is not None:
            try:
                mcp_registry.ServerRegistry(path=reg_path, env=effective_env).load()
            except mcp_registry.RegistryError as exc:
                errors.append(f"registry invalid ({reg_path}): {exc}")
        config_dict = _build_bridge_config_dict(cfg, parsed_env, reg_path, registry_exists)

    ok = len(errors) == 0
    return ok, {"ok": ok, "service": "bridge", "config": config_dict, "errors": errors}


def emit_check_config(as_json: bool, *, conf_dir: Optional[str] = None) -> int:
    """Run check_bridge_config and print human or JSON output."""
    ok, payload = check_bridge_config(conf_dir=conf_dir)
    if as_json:
        print(json.dumps(payload, indent=2))
    elif ok:
        cfg = payload["config"]
        print(
            f"Config OK (bridge): {cfg['listen_host']}:{cfg['listen_port']}{cfg['mcp_path']} "
            f"(conf_dir={cfg['conf_dir']}, pool_size={cfg['child_pool_size']})"
        )
    else:
        for err in payload["errors"]:
            print(f"Error: {err}", file=sys.stderr)
    return 0 if ok else 1
