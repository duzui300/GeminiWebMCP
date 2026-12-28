"""Command-line interface for src/registry.py (list, validate, import, snippets).

Python 3.9+ standard library only.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Dict, List, Optional, Sequence, Tuple

from common.aggregate import resolve_aggregate_mode as _resolve_aggregate_mode
from common.cli import JsonArgumentParser
from common.envfile import bootstrap_runtime_env as _bootstrap_runtime_env

from .importers import import_mcp_servers
from .models import (
    DEFAULT_AGGREGATE_MODE,
    DEFAULT_SCOPES,
    BundleSpec,
    RegistryError,
    RegistrySnapshot,
    RegistryValidationError,
    ServerSpec,
)
from .persistence import get_registry_path, load_registry
from .snippets import (
    _format_snippet_target_text,
    build_aggregated_snippets,
    build_bundle_snippets,
    build_client_snippets,
    normalize_snippet_client,
    resolve_snippet_endpoint_settings,
)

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


def _emit_cli_error(command: str, exc: Exception, *, as_json: bool, extra: Optional[Dict[str, Any]] = None) -> int:
    errors_list = (
        list(exc.errors)
        if isinstance(exc, RegistryValidationError) and getattr(exc, "errors", None)
        else [str(exc)]
    )
    if as_json:
        payload: Dict[str, Any] = {
            "ok": False,
            "command": command,
            "error": str(exc),
            "errors": errors_list,
        }
        if extra:
            payload.update(extra)
        print(json.dumps(payload, indent=2))
    else:
        print(f"Error: {exc}", file=sys.stderr)
    return 1


def _serialize_spec_for_cli_json(spec: ServerSpec, *, default_server: str) -> Dict[str, Any]:
    """Serialize ServerSpec for CLI JSON without ever including raw env values."""
    env_keys = sorted(spec.env.keys())
    return {
        "id": spec.id,
        "enabled": bool(spec.enabled),
        "is_default": spec.id == default_server,
        "command": spec.command,
        "args": list(spec.args),
        "cwd": spec.cwd,
        "description": spec.description,
        "host_alias": spec.host_alias,
        "env_keys": env_keys,
        "env_count": len(env_keys),
        "pool": spec.pool.to_dict(),
        "scopes": list(spec.auth.scopes),
        "tools": spec.tools.to_dict() if spec.tools is not None else None,
        "include_tools": list(spec.tools.allow) if spec.tools is not None else [],
        "exclude_tools": list(spec.tools.deny) if spec.tools is not None else [],
        "synthetic": bool(spec.synthetic),
    }


def _effective_bundle_scopes(bundle: BundleSpec, snapshot: RegistrySnapshot) -> List[str]:
    """Compute effective OAuth scopes for a bundle (explicit or inherited from enabled members)."""
    if bundle.auth is not None and bundle.auth.scopes:
        return list(bundle.auth.scopes)
    scopes: List[str] = []
    seen: set[str] = set()
    for sid in bundle.servers:
        sp = snapshot.get_server(sid, enabled_only=True)
        if sp is not None:
            for sc in sp.auth.scopes:
                if sc not in seen:
                    seen.add(sc)
                    scopes.append(sc)
    return scopes if scopes else list(DEFAULT_SCOPES)


def _serialize_bundle_for_cli_json(bundle: BundleSpec, snapshot: RegistrySnapshot) -> Dict[str, Any]:
    """Serialize BundleSpec for CLI JSON with host_alias, tool filters, and effective scopes."""
    return {
        "id": bundle.id,
        "servers": list(bundle.servers),
        "description": bundle.description,
        "host_alias": bundle.host_alias,
        "scopes": _effective_bundle_scopes(bundle, snapshot),
        "tools": {sid: cfg.to_dict() for sid, cfg in bundle.tools.items()},
        "include_tools": {sid: list(cfg.allow) for sid, cfg in bundle.tools.items() if cfg.allow},
        "exclude_tools": {sid: list(cfg.deny) for sid, cfg in bundle.tools.items() if cfg.deny},
    }


def _load_cli_env(
    conf_dir: Optional[str],
    explicit_path: Optional[str] = None,
) -> Tuple[str, Dict[str, str], str]:
    """Load merged env from ``<conf-dir>/env`` and resolve the effective registry file path."""
    resolved_conf, effective_env, parsed_env = _bootstrap_runtime_env(conf_dir)
    if explicit_path is not None and str(explicit_path).strip():
        reg_path = get_registry_path(explicit_path, env=effective_env)
    elif conf_dir is not None and str(conf_dir).strip():
        env_file_reg = parsed_env.values.get("MCP_REGISTRY_FILE", "").strip()
        if env_file_reg:
            reg_path = os.path.expanduser(env_file_reg)
        else:
            reg_path = get_registry_path(None, env=effective_env, conf_dir=resolved_conf)
    else:
        reg_path = get_registry_path(None, env=effective_env)
    return resolved_conf, effective_env, reg_path


def _handle_snippets_cli(args: argparse.Namespace, *, as_json: bool) -> int:
    canonical_client = normalize_snippet_client(args.client)
    resolved_conf, effective_env, reg_path = _load_cli_env(args.conf_dir, args.file)
    endpoint = resolve_snippet_endpoint_settings(
        host=args.host,
        port=args.port,
        base_domain=args.base_domain,
        conf_dir=resolved_conf,
        env=effective_env,
    )
    snapshot = load_registry(path=reg_path, env=effective_env)

    pub_host = endpoint["public_host"]
    pub_base_domain = endpoint["public_base_domain"]
    proxy_port = endpoint["proxy_port"]
    enabled_specs = snapshot.list_enabled_servers()
    agg = _resolve_aggregate_mode(
        snapshot.aggregate_mode,
        enabled_count=len(enabled_specs),
        env=effective_env,
    )

    targets: List[Dict[str, Any]] = []
    req_id = args.server_id
    if req_id is not None and req_id != "all":
        if req_id in ("aggregated", "aggregate", "mcp"):
            targets.append(
                build_aggregated_snippets(
                    snapshot,
                    public_host=pub_host,
                    proxy_port=proxy_port,
                    public_base_domain=pub_base_domain,
                    client=canonical_client,
                    env=effective_env,
                )
            )
        else:
            spec = snapshot.get_server(req_id, enabled_only=False)
            if spec is not None:
                targets.append(
                    build_client_snippets(
                        spec,
                        public_host=pub_host,
                        proxy_port=proxy_port,
                        is_default=(spec.id == snapshot.default_server),
                        public_base_domain=pub_base_domain,
                        client=canonical_client,
                        aggregate_active=agg.active,
                    )
                )
            elif req_id in snapshot.bundles:
                targets.append(
                    build_bundle_snippets(
                        snapshot.bundles[req_id],
                        snapshot=snapshot,
                        public_host=pub_host,
                        proxy_port=proxy_port,
                        public_base_domain=pub_base_domain,
                        client=canonical_client,
                    )
                )
            else:
                available_ids = sorted(set(snapshot.servers.keys()) | set(snapshot.bundles.keys()))
                available = ", ".join(available_ids)
                raise RegistryError(
                    f"Unknown server or bundle ID: {req_id!r} (available: {available})"
                )
    else:
        if agg.active:
            targets.append(
                build_aggregated_snippets(
                    snapshot,
                    public_host=pub_host,
                    proxy_port=proxy_port,
                    public_base_domain=pub_base_domain,
                    client=canonical_client,
                    env=effective_env,
                )
            )
        for spec in enabled_specs:
            targets.append(
                build_client_snippets(
                    spec,
                    public_host=pub_host,
                    proxy_port=proxy_port,
                    is_default=(spec.id == snapshot.default_server),
                    public_base_domain=pub_base_domain,
                    client=canonical_client,
                    aggregate_active=agg.active,
                )
            )
        for bundle in snapshot.list_bundles():
            targets.append(
                build_bundle_snippets(
                    bundle,
                    snapshot=snapshot,
                    public_host=pub_host,
                    proxy_port=proxy_port,
                    public_base_domain=pub_base_domain,
                    client=canonical_client,
                )
            )

    if as_json:
        payload: Dict[str, Any] = {
            "ok": True,
            "command": "snippets",
            "public_host": pub_host,
            "public_host_source": endpoint["public_host_source"],
            "public_host_configured": bool(pub_host or pub_base_domain),
            "public_base_domain": pub_base_domain,
            "proxy_port": proxy_port,
            "client_filter": canonical_client,
            "targets": targets,
        }
        if len(targets) == 1:
            single_target = targets[0]
            for key, val in single_target.items():
                if key not in payload:
                    payload[key] = val
            payload["target"] = single_target
        print(json.dumps(payload, indent=2))
    else:
        print("\n\n".join(_format_snippet_target_text(t) for t in targets))
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)
    as_json = bool(getattr(args, "json", False)) or getattr(args, "format", "text") == "json"

    try:
        if args.command == "import":
            _resolved_conf, effective_env, target_path = _load_cli_env(args.conf_dir, args.output)
            result = import_mcp_servers(
                args.source,
                target_path=target_path,
                mode=args.mode,
                default_server=args.default_server,
                dry_run=args.dry_run,
                env=effective_env,
            )
            if as_json:
                print(json.dumps({
                    "ok": True,
                    "command": "import",
                    "mode": result.mode,
                    "written": result.written,
                    "dry_run": not result.written,
                    "target_path": result.target_path,
                    "default_server": result.default_server,
                    "total_servers": result.total_servers,
                    "imported_ids": list(result.imported_ids),
                    "renamed_ids": dict(result.renamed_ids),
                }, indent=2))
                return 0
            action = "Validated (dry-run)" if not result.written else "Imported"
            print(
                f"{action} {len(result.imported_ids)} server(s) "
                f"[{result.mode}] -> {result.target_path}"
            )
            print(f"Default server: {result.default_server}")
            print(f"Total servers: {result.total_servers}")
            for sid in result.imported_ids:
                print(f"  - {sid}")
            if result.renamed_ids:
                print("Normalized server IDs:")
                for raw_id, slug in result.renamed_ids.items():
                    print(f"  - {raw_id!r} -> {slug!r}")
            return 0

        if args.command == "validate":
            _resolved_conf, effective_env, reg_path = _load_cli_env(args.conf_dir, args.file)
            if not os.path.exists(reg_path):
                msg = f"Registry file not found: {reg_path}"
                if as_json:
                    print(json.dumps({
                        "ok": False,
                        "command": "validate",
                        "valid": False,
                        "path": reg_path,
                        "error": msg,
                        "errors": [msg],
                    }, indent=2))
                else:
                    print(msg, file=sys.stderr)
                return 1
            snapshot = load_registry(path=reg_path, env=effective_env)
            if as_json:
                print(json.dumps({
                    "ok": True,
                    "command": "validate",
                    "valid": True,
                    "path": reg_path,
                    "version": snapshot.version,
                    "default_server": snapshot.default_server,
                    "aggregate_mode": snapshot.aggregate_mode or DEFAULT_AGGREGATE_MODE,
                    "total_servers": len(snapshot.servers),
                    "enabled_servers": len(snapshot.list_enabled_servers()),
                    "bundles": len(snapshot.bundles),
                }, indent=2))
                return 0
            print(
                f"Valid registry ({reg_path}): version={snapshot.version}, "
                f"default_server={snapshot.default_server}, "
                f"servers={len(snapshot.servers)} "
                f"({len(snapshot.list_enabled_servers())} enabled)"
            )
            return 0

        if args.command == "list":
            _resolved_conf, effective_env, reg_path = _load_cli_env(args.conf_dir, args.file)
            snapshot = load_registry(path=reg_path, env=effective_env)
            specs = snapshot.list_servers() if args.include_disabled else snapshot.list_enabled_servers()
            source_label = "synthetic fallback" if snapshot.synthetic else str(snapshot.source_path)
            if as_json:
                print(json.dumps({
                    "ok": True,
                    "command": "list",
                    "source": source_label,
                    "synthetic": bool(snapshot.synthetic),
                    "default_server": snapshot.default_server,
                    "aggregate_mode": snapshot.aggregate_mode or DEFAULT_AGGREGATE_MODE,
                    "total_servers": len(snapshot.servers),
                    "enabled_servers": len(snapshot.list_enabled_servers()),
                    "servers": [
                        _serialize_spec_for_cli_json(spec, default_server=snapshot.default_server)
                        for spec in specs
                    ],
                    "bundles": [
                        _serialize_bundle_for_cli_json(b, snapshot)
                        for b in snapshot.list_bundles()
                    ],
                }, indent=2))
                return 0
            print(f"Registry: {source_label} (default: {snapshot.default_server})")
            for spec in specs:
                marker = "*" if spec.id == snapshot.default_server else " "
                status = "enabled" if spec.enabled else "disabled"
                env_count = len(spec.env)
                print(
                    f" {marker} {spec.id} [{status}] cmd={spec.command!r} "
                    f"args={len(spec.args)} env_keys={env_count} "
                    f"pool={spec.pool.pool_size}/{spec.pool.idle_ttl}s "
                    f"scopes={','.join(spec.auth.scopes)}"
                )
            bundles = snapshot.list_bundles()
            if bundles:
                print("Bundles:")
                for b in bundles:
                    eff_scopes = _effective_bundle_scopes(b, snapshot)
                    alias_part = f" host_alias={b.host_alias}" if b.host_alias else ""
                    print(
                        f"   {b.id} [bundle] servers={','.join(b.servers)}"
                        f"{alias_part} scopes={','.join(eff_scopes)}"
                    )
            return 0

        if args.command == "snippets":
            return _handle_snippets_cli(args, as_json=as_json)

    except (RegistryError, OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        extra = {"valid": False} if args.command == "validate" else None
        return _emit_cli_error(args.command, exc, as_json=as_json, extra=extra)

    return 0
