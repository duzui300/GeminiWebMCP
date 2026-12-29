"""Argument parser construction for src/registry.py CLI.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import argparse

from common.cli import JsonArgumentParser


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = JsonArgumentParser(
        prog="registry.py",
        description="Manage GeminiWebMCP multi-server registry (mcp_servers.json).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        default=False,
        help="Emit machine-readable JSON output.",
    )
    parser.add_argument(
        "--conf-dir",
        default=None,
        help="Config directory containing mcp_servers.json and env.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_import = sub.add_parser(
        "import",
        help="Import a standard Claude Desktop / Cursor mcpServers JSON file.",
    )
    p_import.add_argument("source", help="Path to source JSON file containing mcpServers.")
    p_import.add_argument(
        "-o",
        "--output",
        default=None,
        help="Target registry path (defaults to --conf-dir, MCP_REGISTRY_FILE, or <MCP_PROXY_CONF>/mcp_servers.json).",
    )
    p_import.add_argument(
        "--conf-dir",
        default=argparse.SUPPRESS,
        help="Config directory containing mcp_servers.json (overridden by -o/--output).",
    )
    p_import.add_argument(
        "--mode",
        choices=("merge", "replace"),
        default="merge",
        help="Merge into existing registry (default) or replace it completely.",
    )
    p_import.add_argument(
        "--default-server",
        default=None,
        help="Server ID to set as default_server.",
    )
    p_import.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate and preview import without writing to disk.",
    )
    p_import.add_argument(
        "--json",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Emit machine-readable JSON output.",
    )

    p_validate = sub.add_parser(
        "validate",
        help="Validate an existing mcp_servers.json registry file.",
    )
    p_validate.add_argument(
        "-f",
        "--file",
        default=None,
        help="Registry file path (defaults to --conf-dir, MCP_REGISTRY_FILE, or <MCP_PROXY_CONF>/mcp_servers.json).",
    )
    p_validate.add_argument(
        "--conf-dir",
        default=argparse.SUPPRESS,
        help="Config directory containing mcp_servers.json (overridden by -f/--file).",
    )
    p_validate.add_argument(
        "--json",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Emit machine-readable JSON output.",
    )

    p_list = sub.add_parser(
        "list",
        help="List registered MCP servers (never prints raw env values).",
    )
    p_list.add_argument(
        "-f",
        "--file",
        default=None,
        help="Registry file path (defaults to --conf-dir, MCP_REGISTRY_FILE, or <MCP_PROXY_CONF>/mcp_servers.json).",
    )
    p_list.add_argument(
        "--conf-dir",
        default=argparse.SUPPRESS,
        help="Config directory containing mcp_servers.json (overridden by -f/--file).",
    )
    p_list.add_argument(
        "--all",
        action="store_true",
        dest="include_disabled",
        help="Include disabled servers in output.",
    )
    p_list.add_argument(
        "--json",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Emit machine-readable JSON output (never includes raw env values).",
    )

    p_snippets = sub.add_parser(
        "snippets",
        help="Generate copy-ready client connection snippets and curl smoke tests (never leaks secrets).",
    )
    p_snippets.add_argument(
        "server_id",
        nargs="?",
        default=None,
        help=(
            "Optional server ID, bundle ID, or 'aggregated'. "
            "Omit to emit snippets for all enabled servers, aggregated /mcp, and bundles."
        ),
    )
    p_snippets.add_argument(
        "-f",
        "--file",
        default=None,
        help="Registry file path (defaults to --conf-dir, MCP_REGISTRY_FILE, or <MCP_PROXY_CONF>/mcp_servers.json).",
    )
    p_snippets.add_argument(
        "--conf-dir",
        default=argparse.SUPPRESS,
        help="Config directory for resolving mcp_servers.json, public_host, public_base_domain, and env.",
    )
    p_snippets.add_argument(
        "--client",
        default=None,
        help="Filter to one client (gemini_web|claude_desktop|cursor|mcp_inspector|curl; aliases: gemini, chatgpt, claude, inspector).",
    )
    p_snippets.add_argument(
        "--host",
        "--public-host",
        dest="host",
        default=None,
        help="Override MCP_PUBLIC_HOST for generated URLs.",
    )
    p_snippets.add_argument(
        "--base-domain",
        "--public-base-domain",
        dest="base_domain",
        default=None,
        help="Override MCP_PUBLIC_BASE_DOMAIN for subdomain URLs.",
    )
    p_snippets.add_argument(
        "--port",
        "--proxy-port",
        dest="port",
        default=None,
        help="Override MCP_PROXY_PORT for local URLs (default: env or 8020).",
    )
    p_snippets.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format: 'text' (default) or 'json'.",
    )
    p_snippets.add_argument(
        "--json",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Alias for --format json.",
    )

    return parser
