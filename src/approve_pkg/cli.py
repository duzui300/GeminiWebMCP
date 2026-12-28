"""CLI parser, environment resolution, and output emission for ``approve_latest``.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from typing import Any, Dict, Optional, Sequence

from common.cli import JsonArgumentParser
from common.env import (
    DEFAULT_TRUSTED_REDIRECT_HOSTS_CSV as _DEFAULT_TRUSTED_HOSTS,
    resolve_conf_dir as _common_resolve_conf_dir,
)
from common.envfile import load_merged_env as _load_merged_env
from common.net import is_loopback_host as _is_loopback_host

from .http_replay import replay_approve_post
from .log_parser import (
    CONF,
    LOG_FILE,
    UNIT,
    _TRUSTED_HOSTS,
    _facade_attr,
    _load_log_text,
    extract_latest_authorize_params,
)
from .target_host import _format_http_host, _lookup_pending_record, _resolve_target_host

_INITIAL_BASE: str = f"http://127.0.0.1:{os.environ.get('MCP_PROXY_PORT', '8020')}"
BASE: str = _INITIAL_BASE


def _build_parser() -> argparse.ArgumentParser:
    parser = JsonArgumentParser(
        prog="approve_latest.py",
        description="Approve the latest pending OAuth authorize request server-side.",
    )
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON output.")
    parser.add_argument(
        "--conf-dir",
        default=None,
        help="Config directory containing owner_code, env, and proxy.log (default: MCP_PROXY_CONF or ~/.config/mcp-auth-proxy).",
    )
    parser.add_argument(
        "--log-file",
        default=None,
        help="Path to proxy log file (default: MCP_PROXY_LOG, journalctl, or <conf-dir>/proxy.log).",
    )
    parser.add_argument(
        "--host",
        default=None,
        help="Local auth proxy loopback host (default: MCP_PROXY_HOST or 127.0.0.1).",
    )
    parser.add_argument(
        "--port",
        default=None,
        help="Local auth proxy port (default: MCP_PROXY_PORT or 8020).",
    )
    parser.add_argument(
        "--unit",
        default=None,
        help="Systemd user unit name for journalctl lookup (default: MCP_PROXY_UNIT or gemini-web-mcp-proxy).",
    )
    parser.add_argument(
        "--target-host",
        default=None,
        help="Optional target OAuth Host header override for subdomain approvals (e.g. sub.mcp.example.com).",
    )
    return parser


def _parse_port_value(raw: Any, label: str = "--port") -> int:
    try:
        port = int(str(raw).strip())
    except (TypeError, ValueError):
        raise ValueError(f"invalid integer for {label}: {raw!r}")
    if port < 1 or port > 65535:
        raise ValueError(f"{label} must be between 1 and 65535, got {port}")
    return port


def _emit_result(
    as_json: bool,
    *,
    ok: bool,
    client_id: Optional[str] = None,
    status: Optional[int] = None,
    location: Optional[str] = None,
    error: Optional[str] = None,
    body_preview: Optional[str] = None,
    unexpected_status: bool = False,
) -> int:
    if as_json:
        print(json.dumps({
            "ok": bool(ok),
            "client_id": client_id,
            "status": status,
            "location": location,
            "error": error,
        }, indent=2))
    else:
        if client_id is not None:
            print("client_id:", client_id)
        if unexpected_status and status is not None:
            print("UNEXPECTED STATUS", status)
        elif status is not None:
            print("status:", status)
        if location:
            print("LOCATION:", location)
        if body_preview:
            print("body:", body_preview)
        if error:
            print(f"Error: {error}", file=sys.stderr)
    return 0 if ok else 1


def _resolve_base_url(
    args: argparse.Namespace,
    effective_env: Dict[str, str],
) -> str:
    raw_host = (
        args.host.strip()
        if args.host is not None and str(args.host).strip()
        else effective_env.get("MCP_PROXY_HOST", "").strip()
    )
    raw_port = (
        args.port
        if args.port is not None
        else effective_env.get("MCP_PROXY_PORT", "").strip()
    )
    active_base = str(_facade_attr("BASE", BASE))
    if not raw_host and not raw_port and active_base != _INITIAL_BASE:
        return active_base
    host = raw_host or "127.0.0.1"
    if not _is_loopback_host(host):
        label = "--host" if args.host is not None else "MCP_PROXY_HOST"
        raise ValueError(
            f"Refusing non-loopback {label} {host!r}; auth proxy must be loopback (127.0.0.1 / ::1 / localhost)."
        )
    port_label = "--port" if args.port is not None else "MCP_PROXY_PORT"
    port = _parse_port_value(raw_port, port_label) if raw_port else 8020
    return f"http://{_format_http_host(host)}:{port}"


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.conf_dir is not None:
        conf_dir = os.path.expanduser(args.conf_dir)
    elif os.environ.get("MCP_PROXY_CONF", "").strip():
        conf_dir = _common_resolve_conf_dir(None)
    else:
        conf_dir = str(_facade_attr("CONF", CONF))

    try:
        effective_env, _parsed_env = _load_merged_env(conf_dir)
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        return _emit_result(args.json, ok=False, error=f"failed to load env file: {exc}")

    active_log_file = str(_facade_attr("LOG_FILE", LOG_FILE))
    if args.log_file is not None:
        log_file = args.log_file
    elif active_log_file:
        log_file = active_log_file
    else:
        log_file = effective_env.get("MCP_PROXY_LOG", "").strip()

    active_unit = str(_facade_attr("UNIT", UNIT))
    unit = args.unit if args.unit is not None else (effective_env.get("MCP_PROXY_UNIT", "").strip() or active_unit)

    raw_trusted = effective_env.get("MCP_TRUSTED_REDIRECT_HOSTS", "").strip()
    raw_default_trusted = _facade_attr("_TRUSTED_HOSTS", _TRUSTED_HOSTS)
    default_trusted = raw_default_trusted if isinstance(raw_default_trusted, (set, frozenset, list, tuple)) else _TRUSTED_HOSTS
    trusted_hosts = (
        {h.strip().lower() for h in raw_trusted.split(",") if h.strip()}
        if raw_trusted
        else default_trusted
    )

    try:
        base_url = _resolve_base_url(args, effective_env)
    except ValueError as exc:
        return _emit_result(args.json, ok=False, error=str(exc))

    try:
        out = _load_log_text(log_file=log_file, conf_dir=conf_dir, unit=unit)
    except SystemExit as exc:
        msg = str(exc) if exc.code not in (None, 0) else "failed to load proxy log"
        return _emit_result(args.json, ok=False, error=msg)
    except (FileNotFoundError, OSError, UnicodeDecodeError, subprocess.SubprocessError) as exc:
        return _emit_result(args.json, ok=False, error=f"failed to read proxy log: {exc}")

    params = extract_latest_authorize_params(out, trusted_hosts=trusted_hosts)
    if not params:
        return _emit_result(
            args.json,
            ok=False,
            error="no trusted-client HTTP 200 authorize GET found in log",
        )
    client_id = params.get("client_id")

    owner_code_path = os.path.join(conf_dir, "owner_code")
    try:
        with open(owner_code_path, "r", encoding="utf-8") as f:
            owner_code = f.read().strip()
    except (FileNotFoundError, OSError, UnicodeDecodeError) as exc:
        return _emit_result(
            args.json,
            ok=False,
            client_id=client_id,
            error=f"failed to read owner_code ({owner_code_path}): {exc}",
        )
    if not owner_code:
        return _emit_result(
            args.json,
            ok=False,
            client_id=client_id,
            error=f"owner_code file is empty ({owner_code_path})",
        )

    pending_request_id, pending_origin_host = _lookup_pending_record(conf_dir, params)
    try:
        target_host = _resolve_target_host(
            params,
            target_host_override=args.target_host,
            conf_dir=None,
        ) or pending_origin_host
    except ValueError as exc:
        return _emit_result(args.json, ok=False, client_id=client_id, error=str(exc))

    post_params = dict(params)
    if pending_request_id and not post_params.get("request_id"):
        post_params["request_id"] = pending_request_id
    post_params["owner_code"] = owner_code

    ok, status_code, location, error, body_preview, unexpected = replay_approve_post(
        base_url=base_url,
        post_params=post_params,
        target_host=target_host,
    )
    return _emit_result(
        args.json,
        ok=ok,
        client_id=client_id,
        status=status_code,
        location=location,
        error=error,
        body_preview=body_preview,
        unexpected_status=unexpected,
    )
