"""Command-line interface for src/doctor.py.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import argparse
import json
from typing import Optional, Sequence

from common.cli import JsonArgumentParser

from .runner import format_human_report, run_diagnostics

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
    report = run_diagnostics(
        conf_dir=args.conf_dir,
        local_only=args.local_only,
    )
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(format_human_report(report))
    return 0 if report["ok"] else 1

