"""CLI argument parsing and read-only config validation for src/server.py.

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

from . import config as _config, routing as _routing, security as _security


def build_parser() -> argparse.ArgumentParser:
    """Build the stdlib argparse CLI parser for src/server.py."""
    parser = JsonArgumentParser(
        prog="server.py",
        description=(
            "Self-issued OAuth 2.1 + Bearer auth proxy for GeminiWebMCP. "
            "Configured via environment variables (MCP_PROXY_HOST, MCP_PROXY_PORT, "
            "MCP_PUBLIC_HOST, MCP_PUBLIC_BASE_DOMAIN, MCP_UPSTREAM_HOST, MCP_UPSTREAM_PORT, "
            "MCP_PROXY_CONF, MCP_REGISTRY_FILE, MCP_ALLOW_REMOTE, etc.)."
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
        help="Validate effective host, port, upstream, and paths read-only without creating files or binding sockets.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output (for use with --check-config).",
    )
    return parser


def _validate_port_envs(errors: List[str], env: Mapping[str, str]) -> None:
    for port_key in ("MCP_PROXY_PORT", "MCP_UPSTREAM_PORT"):
        raw_port = env.get(port_key, "").strip()
        if not raw_port:
            continue
        try:
            p = int(raw_port)
            if p < 1 or p > 65535:
                errors.append(f"{port_key} must be between 1 and 65535, got {p}")
        except ValueError:
            errors.append(f"Invalid integer for {port_key}: {raw_port!r}")


def _validate_files(
    values: Dict[str, Any],
    errors: List[str],
    env: Mapping[str, str],
) -> Tuple[bool, bool]:
    conf_dir = str(values["CONF_DIR"])
    if os.path.exists(conf_dir) and not os.path.isdir(conf_dir):
        errors.append(f"conf_dir exists but is not a directory: {conf_dir}")
    reg_path = str(values["REGISTRY_FILE"])
    registry_exists = os.path.exists(reg_path)
    if registry_exists and _routing._registry_mod is not None:
        try:
            _routing._registry_mod.ServerRegistry(path=reg_path, env=env).load()
        except _routing._registry_mod.RegistryError as exc:
            errors.append(f"registry invalid ({reg_path}): {exc}")
    store_path = str(values["STORE_FILE"])
    store_exists = os.path.exists(store_path)
    if store_exists:
        try:
            with open(store_path, "r", encoding="utf-8") as fh:
                store_obj = json.load(fh)
            if not isinstance(store_obj, dict):
                errors.append(f"store.json root must be a JSON object ({store_path})")
        except (ValueError, OSError) as exc:
            errors.append(f"store.json unreadable or invalid JSON ({store_path}): {exc}")
    return registry_exists, store_exists


def check_proxy_config(
    conf_dir: Optional[str] = None,
    *,
    env: Optional[Mapping[str, str]] = None,
) -> Tuple[bool, Dict[str, Any]]:
    """Validate proxy configuration read-only with zero side effects."""
    errors: List[str] = []
    base_env: Mapping[str, str] = os.environ if env is None else env
    resolved_conf_dir = _common_resolve_conf_dir(conf_dir, env=base_env)
    effective_env, parsed_env = _load_merged_env(resolved_conf_dir, base_env=base_env)
    if conf_dir is not None and str(conf_dir).strip():
        effective_env["MCP_PROXY_CONF"] = resolved_conf_dir

    _validate_port_envs(errors, effective_env)
    values: Optional[Dict[str, Any]] = None
    try:
        values = _config._parse_network_and_paths(effective_env)
        values.update(_config._parse_oauth_and_limits(effective_env))
    except ValueError as exc:
        if str(exc) not in errors:
            errors.append(str(exc))

    config_dict: Dict[str, Any] = {}
    if values is not None:
        listen_host = str(values["LISTEN_HOST"])
        allow_remote = bool(values["ALLOW_REMOTE"])
        try:
            _security._validate_bind_host(listen_host, allow_remote=allow_remote)
        except (SystemExit, ValueError) as exc:
            errors.append(str(exc))
        registry_exists, store_exists = _validate_files(values, errors, effective_env)
        config_dict = {
            "listen_host": listen_host,
            "listen_port": int(values["LISTEN_PORT"]),
            "upstream_host": str(values["UPSTREAM_HOST"]),
            "upstream_port": int(values["UPSTREAM_PORT"]),
            "upstream_path": str(values["UPSTREAM_PATH"]),
            "allow_remote": allow_remote,
            "public_host": str(values["PUBLIC_HOST"]),
            "public_base": str(values["PUBLIC_BASE"]),
            "public_base_domain": str(values["PUBLIC_BASE_DOMAIN"]),
            "trust_forwarded_host": bool(values["TRUST_FORWARDED_HOST"]),
            "aggregate_mode": str(values["AGGREGATE_MODE"]),
            "conf_dir": str(values["CONF_DIR"]),
            "conf_dir_exists": os.path.isdir(str(values["CONF_DIR"])),
            "env_file": parsed_env.path,
            "env_file_exists": parsed_env.exists,
            "registry_file": str(values["REGISTRY_FILE"]),
            "registry_exists": registry_exists,
            "store_file": str(values["STORE_FILE"]),
            "store_exists": store_exists,
            "log_file": str(values["LOG_FILE"]),
        }

    ok = len(errors) == 0
    return ok, {"ok": ok, "service": "proxy", "config": config_dict, "errors": errors}


def emit_check_config(as_json: bool, *, conf_dir: Optional[str] = None) -> int:
    """Run check_proxy_config and print human or JSON output."""
    ok, payload = check_proxy_config(conf_dir=conf_dir)
    if as_json:
        print(json.dumps(payload, indent=2))
    elif ok:
        cfg = payload["config"]
        print(
            f"Config OK (proxy): {cfg['listen_host']}:{cfg['listen_port']} -> "
            f"{cfg['upstream_host']}:{cfg['upstream_port']}{cfg['upstream_path']} "
            f"(public_host={cfg['public_host']}, conf_dir={cfg['conf_dir']})"
        )
    else:
        for err in payload["errors"]:
            print(f"Error: {err}", file=sys.stderr)
    return 0 if ok else 1
