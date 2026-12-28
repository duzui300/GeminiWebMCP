"""Command-line interface for src/doctor.py.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Dict, Optional, Sequence

from common.cli import JsonArgumentParser

from .runner import format_human_report, run_diagnostics


def _emit_cli_error(exc: Exception, *, as_json: bool) -> int:
    msg = str(exc) or exc.__class__.__name__
    if as_json:
        payload: Dict[str, Any] = {
            "ok": False,
            "error": msg,
            "errors": [msg],
            "summary": {"total": 0, "pass": 0, "warn": 0, "fail": 1, "skip": 0},
            "checks": [],
        }
        print(json.dumps(payload, indent=2))
    else:
        print(f"Error: {msg}", file=sys.stderr)
    return 1


def _build_parser() -> argparse.ArgumentParser:
    parser = JsonArgumentParser(
        prog="doctor.py",
        description="Read-only cross-OS diagnostic CLI for GeminiWebMCP.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output.",
    )
    parser.add_argument(
        "--local-only",
        action="store_true",
        help="Skip remote/public HTTPS and Tailscale Funnel reachability checks.",
    )
    parser.add_argument(
        "--conf-dir",
        default=None,
        help="Override MCP_PROXY_CONF config directory (default: env MCP_PROXY_CONF or ~/.config/mcp-auth-proxy).",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        report = run_diagnostics(
            conf_dir=args.conf_dir,
            local_only=args.local_only,
        )
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        return _emit_cli_error(exc, as_json=bool(args.json))
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(format_human_report(report))
    return 0 if report["ok"] else 1

