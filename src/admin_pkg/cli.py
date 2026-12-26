"""CLI argument parsing, --check-config validation, and main() for Astrolabe Admin.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

try:
    import registry as mcp_registry
except ImportError:
    mcp_registry = None  # type: ignore[assignment]

from common.cli import JsonArgumentParser
from common.env import env_int as _common_env_int
from common.envfile import load_merged_env as _load_merged_env
from common.logging import DEFAULT_LOG_MAX_BYTES, _RotatingLogStream

from .config import (
    AdminServer,
    DEFAULT_ADMIN_HOST,
    DEFAULT_ADMIN_PORT,
    DEFAULT_BRIDGE_PORT,
    DEFAULT_PROXY_PORT,
    _env_int,
    _format_host_for_header,
    resolve_admin_config,
    resolve_conf_dir,
    validate_bind_host,
)


def _build_parser() -> argparse.ArgumentParser:
    parser = JsonArgumentParser(
        prog="admin.py",
        description="Astrolabe standalone localhost-only Admin GUI for GeminiWebMCP.",
    )
    parser.add_argument(
        "--host",
        default=None,
        help="Bind host (strictly loopback only; default MCP_ADMIN_HOST or 127.0.0.1).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=None,
        help="Bind port (default MCP_ADMIN_PORT or 8030).",
    )
    parser.add_argument(
        "--conf-dir",
        default=None,
        help="Config directory containing owner_code, cookie_secret, bridge_token, store.json, mcp_servers.json.",
    )
    parser.add_argument(
        "--check-config",
        action="store_true",
        help="Validate effective host, port, and config directory read-only without starting the server.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output (for use with --check-config).",
    )
    return parser


def _check_admin_config(
    host: Optional[str],
    port_arg: Optional[int],
    conf_dir_arg: Optional[str],
    *,
    env: Optional[Mapping[str, str]] = None,
) -> Tuple[bool, Dict[str, Any]]:
    """Validate admin server configuration read-only with zero side effects."""
    errors: List[str] = []
    base_env: Mapping[str, str] = os.environ if env is None else env
    resolved_conf = resolve_conf_dir(conf_dir_arg, env=base_env)
    effective_env, parsed_env = _load_merged_env(resolved_conf, base_env=base_env)

    raw_host = (
        host.strip()
        if host is not None and str(host).strip()
        else effective_env.get("MCP_ADMIN_HOST", "").strip()
    )
    effective_host = raw_host or DEFAULT_ADMIN_HOST
    try:
        effective_host = validate_bind_host(effective_host)
    except ValueError as exc:
        errors.append(str(exc))

    effective_port: Optional[int] = None
    if port_arg is not None:
        if port_arg < 1 or port_arg > 65535:
            errors.append(f"--port must be between 1 and 65535, got {port_arg}")
        else:
            effective_port = int(port_arg)
    else:
        try:
            effective_port = _env_int("MCP_ADMIN_PORT", DEFAULT_ADMIN_PORT, env=effective_env)
        except ValueError as exc:
            errors.append(str(exc))

    bridge_port: Optional[int] = None
    try:
        default_bp = _env_int("MCP_UPSTREAM_PORT", DEFAULT_BRIDGE_PORT, env=effective_env)
        bridge_port = _env_int("MCP_BRIDGE_PORT", default_bp, env=effective_env)
    except ValueError as exc:
        errors.append(str(exc))

    proxy_port: Optional[int] = None
    try:
        proxy_port = _env_int("MCP_PROXY_PORT", DEFAULT_PROXY_PORT, env=effective_env)
    except ValueError as exc:
        errors.append(str(exc))

    cfg = resolve_admin_config(
        conf_dir=resolved_conf,
        bridge_port=bridge_port if bridge_port is not None else DEFAULT_BRIDGE_PORT,
        proxy_port=proxy_port if proxy_port is not None else DEFAULT_PROXY_PORT,
        env=effective_env,
    )

    conf_exists = os.path.exists(cfg.conf_dir)
    if conf_exists and not os.path.isdir(cfg.conf_dir):
        errors.append(f"config path exists but is not a directory: {cfg.conf_dir}")

    registry_exists = os.path.exists(cfg.registry_path)
    if registry_exists and mcp_registry is not None:
        try:
            mcp_registry.ServerRegistry(path=cfg.registry_path, env=effective_env).load()
        except mcp_registry.RegistryError as exc:
            errors.append(f"registry invalid ({cfg.registry_path}): {exc}")

    store_exists = os.path.exists(cfg.store_file)
    if store_exists:
        try:
            with open(cfg.store_file, "r", encoding="utf-8") as fh:
                store_obj = json.load(fh)
            if not isinstance(store_obj, dict):
                errors.append(f"store.json root must be a JSON object ({cfg.store_file})")
        except (ValueError, OSError) as exc:
            errors.append(f"store.json unreadable or invalid JSON ({cfg.store_file}): {exc}")

    ok = len(errors) == 0
    payload: Dict[str, Any] = {
        "ok": ok,
        "service": "admin",
        "config": {
            "host": effective_host,
            "port": effective_port,
            "bridge_port": bridge_port,
            "proxy_port": proxy_port,
            "conf_dir": cfg.conf_dir,
            "conf_dir_exists": conf_exists,
            "env_file": parsed_env.path,
            "env_file_exists": parsed_env.exists,
            "registry_path": cfg.registry_path,
            "registry_exists": registry_exists,
            "store_file": cfg.store_file,
            "store_exists": store_exists,
            "bridge_token_file": cfg.bridge_token_file,
        },
        "errors": errors,
    }
    return ok, payload


def _emit_startup_error(message: str, *, as_json: bool, prog: str) -> None:
    if as_json:
        print(
            json.dumps(
                {
                    "ok": False,
                    "service": "admin",
                    "error": message,
                    "errors": [message],
                    "prog": prog,
                },
                indent=2,
            )
        )
    else:
        print(f"Error: {message}", file=sys.stderr)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.check_config:
        ok, payload = _check_admin_config(args.host, args.port, args.conf_dir)
        if args.json:
            print(json.dumps(payload, indent=2))
        elif ok:
            cfg = payload["config"]
            print(
                f"Config OK (admin): host={cfg['host']} port={cfg['port']} "
                f"conf_dir={cfg['conf_dir']} bridge_port={cfg['bridge_port']} proxy_port={cfg['proxy_port']}"
            )
        else:
            for err in payload["errors"]:
                print(f"Error: {err}", file=sys.stderr)
        return 0 if ok else 1

    log_file = os.environ.get("MCP_LOG_FILE", "").strip()
    log_fh: Optional[_RotatingLogStream] = None
    orig_stdout = sys.stdout
    orig_stderr = sys.stderr

    try:
        if log_file:
            log_max_bytes = _common_env_int(
                "MCP_LOG_MAX_BYTES",
                DEFAULT_LOG_MAX_BYTES,
                minimum=1024,
                on_invalid="default",
            )
            log_fh = _RotatingLogStream(os.path.expanduser(log_file), max_bytes=log_max_bytes)
            sys.stdout = log_fh  # type: ignore[assignment]
            sys.stderr = log_fh  # type: ignore[assignment]

        effective_host = (
            args.host.strip()
            if args.host is not None and str(args.host).strip()
            else os.environ.get("MCP_ADMIN_HOST", "").strip() or DEFAULT_ADMIN_HOST
        )
        try:
            effective_port = (
                args.port
                if args.port is not None
                else _env_int("MCP_ADMIN_PORT", DEFAULT_ADMIN_PORT)
            )
            if effective_port < 0 or effective_port > 65535:
                raise ValueError(f"--port must be between 0 and 65535, got {effective_port}")
            validate_bind_host(effective_host)
            httpd = AdminServer(
                (effective_host, effective_port),
                conf_dir=args.conf_dir,
            )
        except ValueError as exc:
            _emit_startup_error(str(exc), as_json=bool(args.json), prog=parser.prog)
            return 2
        except OSError as exc:
            _emit_startup_error(
                f"Error binding admin server: {exc}",
                as_json=bool(args.json),
                prog=parser.prog,
            )
            return 1

        formatted_bind = _format_host_for_header(httpd.bind_host)
        print(
            f"Astrolabe Local Admin GUI listening on http://{formatted_bind}:{httpd.bound_port} "
            f"(bridge=127.0.0.1:{httpd.bridge_port}, proxy=127.0.0.1:{httpd.proxy_port})",
            flush=True,
        )
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            httpd.server_close()
        return 0
    finally:
        if log_fh is not None:
            sys.stdout = orig_stdout
            sys.stderr = orig_stderr
            log_fh.close()


__all__ = [
    "_build_parser",
    "_check_admin_config",
    "_emit_startup_error",
    "main",
]
