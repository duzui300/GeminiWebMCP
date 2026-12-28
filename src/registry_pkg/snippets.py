"""Client connection snippet builders for servers, virtual bundles, and aggregated /mcp.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import json
import os
import shlex
from typing import Any, Dict, List, Mapping, Optional, Sequence

from common.aggregate import resolve_aggregate_mode as _resolve_aggregate_mode
from common.env import (
    env_lookup as _env_lookup,
    resolve_conf_dir as _common_resolve_conf_dir,
)
from common.envfile import (
    parse_env_file as _common_parse_env_file,
    resolve_public_base_domain as _common_resolve_public_base_domain,
    resolve_public_host as _common_resolve_public_host,
)
from common.files import read_single_line_file as _read_single_line_file

from .models import (
    DEFAULT_SCOPES,
    DEFAULT_AGGREGATE_MODE,
    DEFAULT_CONF_DIR,
    HOST_ALIAS_RE,
    BundleSpec,
    RegistrySnapshot,
    RegistryValidationError,
    ServerSpec,
)

_SNIPPET_CLIENT_ALIASES: Dict[str, str] = {
    "gemini": "gemini_web",
    "gemini_web": "gemini_web",
    "gemini-web": "gemini_web",
    "chatgpt": "gemini_web",
    "claude": "claude_desktop",
    "claude_desktop": "claude_desktop",
    "claude-desktop": "claude_desktop",
    "cursor": "cursor",
    "inspector": "mcp_inspector",
    "mcp_inspector": "mcp_inspector",
    "mcp-inspector": "mcp_inspector",
    "curl": "curl",
}

_SAFE_SNIPPET_ENV_KEYS = frozenset({
    "MCP_PUBLIC_HOST",
    "MCP_PUBLIC_BASE_DOMAIN",
    "MCP_PROXY_PORT",
})


def _read_safe_env_file_keys(path: str, allowed_keys: Sequence[str] = ()) -> Dict[str, str]:
    """Read only explicitly allowlisted non-secret keys from a dotenv-style file."""
    allowed = tuple(allowed_keys) if allowed_keys else tuple(_SAFE_SNIPPET_ENV_KEYS)
    return dict(_common_parse_env_file(path, safe_keys=allowed).values)


def normalize_snippet_client(client: Optional[str]) -> Optional[str]:
    """Normalize a CLI --client filter value to a canonical client ID."""
    if client is None or not str(client).strip():
        return None
    raw = str(client).strip().lower()
    canonical = _SNIPPET_CLIENT_ALIASES.get(raw)
    if canonical is None:
        valid = ", ".join(sorted(set(_SNIPPET_CLIENT_ALIASES.values())))
        raise RegistryValidationError(
            f"Unknown --client value {client!r}. Choose one of: {valid} "
            "(aliases: gemini, chatgpt, claude, inspector)."
        )
    return canonical


def resolve_snippet_endpoint_settings(
    *,
    host: Optional[str] = None,
    port: Optional[Any] = None,
    base_domain: Optional[str] = None,
    conf_dir: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
) -> Dict[str, Any]:
    """Resolve public_host, public_base_domain, and proxy_port read-only without reading secrets."""
    env_map = _env_lookup(env)
    resolved_conf = _common_resolve_conf_dir(conf_dir, env=env_map, default=DEFAULT_CONF_DIR)
    env_file_vals = _read_safe_env_file_keys(os.path.join(resolved_conf, "env"))

    public_host, public_host_source = _common_resolve_public_host(
        resolved_conf,
        explicit=host,
        env=env_map,
        env_file_values=env_file_vals,
        prefer_file=True,
        file_source_label="public_host_file",
    )
    public_base_domain, _ = _common_resolve_public_base_domain(
        resolved_conf,
        explicit=base_domain,
        env=env_map,
        env_file_values=env_file_vals,
        prefer_file=True,
        file_source_label="public_base_domain_file",
    )

    raw_port: Any = None
    port_label = "MCP_PROXY_PORT"
    if port is not None and str(port).strip() != "":
        raw_port = port
        port_label = "--port / --proxy-port"
    elif str(env_map.get("MCP_PROXY_PORT", "")).strip():
        raw_port = env_map["MCP_PROXY_PORT"]
        port_label = "MCP_PROXY_PORT"
    elif env_file_vals.get("MCP_PROXY_PORT", "").strip():
        raw_port = env_file_vals["MCP_PROXY_PORT"]
        port_label = "MCP_PROXY_PORT (env file)"

    if raw_port is None:
        proxy_port = 8020
    else:
        try:
            proxy_port = int(str(raw_port).strip())
        except (TypeError, ValueError) as exc:
            raise RegistryValidationError(
                f"Invalid integer for {port_label}: {raw_port!r}"
            ) from exc
        if proxy_port < 1 or proxy_port > 65535:
            raise RegistryValidationError(
                f"{port_label} must be between 1 and 65535, got {proxy_port}"
            )

    return {
        "public_host": public_host,
        "public_host_source": public_host_source,
        "public_base_domain": public_base_domain,
        "proxy_port": proxy_port,
        "conf_dir": resolved_conf,
    }


def _build_endpoint_clients(
    *,
    entry_name: str,
    primary_url: str,
    local_url: str,
    scopes: Sequence[str],
    public_host_configured: bool,
    proxy_port: int,
    aggregated_public_url: str = "",
    extra_gemini_note: str = "",
) -> List[Dict[str, str]]:
    """Pure-stdlib builder for copy-ready MCP client snippets (never leaks secrets)."""
    gemini_lines = [
        f"Connector URL: {primary_url}",
        "Authentication: OAuth 2.1 (Dynamic Client Registration + PKCE)",
        f"Scopes: {' '.join(scopes) if scopes else ' '.join(DEFAULT_SCOPES)}",
    ]
    if extra_gemini_note:
        gemini_lines.append(extra_gemini_note)
    elif aggregated_public_url:
        gemini_lines.append(
            f"Multi-MCP Aggregated URL (recommended for 2+ servers on Gemini Web): {aggregated_public_url}"
        )
    if not public_host_configured:
        gemini_lines.append(
            f"Note: MCP_PUBLIC_HOST is not set; showing local URL ({local_url}). "
            f"Expose port {int(proxy_port)} over HTTPS (e.g. Tailscale Funnel) for Gemini Web / ChatGPT."
        )
    gemini_snippet = "\n".join(gemini_lines)

    claude_cfg = {
        "mcpServers": {
            entry_name: {
                "command": "npx",
                "args": ["-y", "mcp-remote", primary_url],
            }
        }
    }
    claude_snippet = json.dumps(claude_cfg, indent=2)

    cursor_cfg = {
        "mcpServers": {
            entry_name: {
                "url": primary_url,
                "headers": {
                    "Authorization": "Bearer <ACCESS_TOKEN>",
                },
            }
        }
    }
    cursor_snippet = json.dumps(cursor_cfg, indent=2)

    inspector_snippet = (
        f"npx @modelcontextprotocol/inspector --transport http "
        f"--server-url {shlex.quote(primary_url)}"
    )

    init_body = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "curl-smoke-test", "version": "1.0.0"},
            },
        },
        separators=(",", ":"),
    )
    curl_snippet = (
        f"curl -sS -X POST {shlex.quote(primary_url)} \\\n"
        f"  -H 'Content-Type: application/json' \\\n"
        f"  -H 'Accept: application/json, text/event-stream' \\\n"
        f"  -H 'Authorization: Bearer <ACCESS_TOKEN>' \\\n"
        f"  -d {shlex.quote(init_body)}"
    )

    return [
        {
            "id": "gemini_web",
            "label": "Gemini Web & ChatGPT",
            "language": "text",
            "snippet": gemini_snippet,
        },
        {
            "id": "claude_desktop",
            "label": "Claude Desktop",
            "language": "json",
            "snippet": claude_snippet,
        },
        {
            "id": "cursor",
            "label": "Cursor",
            "language": "json",
            "snippet": cursor_snippet,
        },
        {
            "id": "mcp_inspector",
            "label": "MCP Inspector",
            "language": "bash",
            "snippet": inspector_snippet,
        },
        {
            "id": "curl",
            "label": "curl Smoke Test",
            "language": "bash",
            "snippet": curl_snippet,
        },
    ]


def _filter_clients(
    clients: List[Dict[str, str]],
    client_filter: Optional[str] = None,
) -> List[Dict[str, str]]:
    canonical = normalize_snippet_client(client_filter)
    if canonical is None:
        return clients
    return [c for c in clients if c["id"] == canonical]


def build_client_snippets(
    spec: ServerSpec,
    *,
    public_host: str = "",
    proxy_port: int = 8020,
    is_default: bool = False,
    public_base_domain: str = "",
    client: Optional[str] = None,
    aggregate_active: Optional[bool] = None,
) -> Dict[str, Any]:
    """Generate copy-ready MCP client snippets for a ServerSpec without leaking secrets."""
    clean_host = str(public_host or "").strip().lower().rstrip(".")
    clean_base_domain = str(public_base_domain or "").strip().lower().rstrip(".")
    endpoint_path = f"/mcp/{spec.id}"
    local_url = f"http://127.0.0.1:{int(proxy_port)}{endpoint_path}"
    public_url = f"https://{clean_host}{endpoint_path}" if clean_host else ""
    show_agg = aggregate_active is not False
    aggregated_public_url = f"https://{clean_host}/mcp" if (clean_host and show_agg) else ""
    aggregated_local_url = f"http://127.0.0.1:{int(proxy_port)}/mcp" if show_agg else ""

    sub_label = spec.host_alias or spec.id
    subdomain_url = (
        f"https://{sub_label}.{clean_base_domain}/mcp"
        if clean_base_domain and HOST_ALIAS_RE.match(sub_label)
        else ""
    )

    primary_url = subdomain_url or public_url or local_url
    public_host_configured = bool(clean_host or subdomain_url)
    warning: Optional[str] = (
        None
        if spec.enabled
        else (
            f"Server '{spec.id}' is currently disabled and will return "
            "HTTP 404 or 503 until it is enabled."
        )
    )
    extra_note = f"Warning: {warning}" if warning else ""

    clients = _filter_clients(
        _build_endpoint_clients(
            entry_name=spec.id,
            primary_url=primary_url,
            local_url=local_url,
            scopes=spec.auth.scopes,
            public_host_configured=public_host_configured,
            proxy_port=proxy_port,
            aggregated_public_url=aggregated_public_url,
            extra_gemini_note=extra_note,
        ),
        client_filter=client,
    )

    return {
        "kind": "server",
        "server_id": spec.id,
        "enabled": bool(spec.enabled),
        "is_default": bool(is_default),
        "warning": warning,
        "public_host": clean_host,
        "public_base_domain": clean_base_domain,
        "public_host_configured": public_host_configured,
        "endpoint_path": endpoint_path,
        "local_url": local_url,
        "public_url": public_url,
        "subdomain_url": subdomain_url,
        "aggregated_url": (aggregated_public_url or aggregated_local_url) if show_agg else "",
        "primary_url": primary_url,
        "cli_command": f"python3 src/registry.py snippets {spec.id}",
        "clients": clients,
        "snippets": {c["id"]: c["snippet"] for c in clients},
    }


def build_bundle_snippets(
    bundle: BundleSpec,
    *,
    snapshot: Optional[RegistrySnapshot] = None,
    public_host: str = "",
    proxy_port: int = 8020,
    public_base_domain: str = "",
    client: Optional[str] = None,
) -> Dict[str, Any]:
    """Generate copy-ready MCP client snippets for a virtual BundleSpec."""
    clean_host = str(public_host or "").strip().lower().rstrip(".")
    clean_base_domain = str(public_base_domain or "").strip().lower().rstrip(".")
    endpoint_path = f"/mcp/{bundle.id}"
    local_url = f"http://127.0.0.1:{int(proxy_port)}{endpoint_path}"
    public_url = f"https://{clean_host}{endpoint_path}" if clean_host else ""
    sub_label = bundle.host_alias or bundle.id
    subdomain_url = (
        f"https://{sub_label}.{clean_base_domain}/mcp"
        if clean_base_domain and HOST_ALIAS_RE.match(sub_label)
        else ""
    )
    primary_url = subdomain_url or public_url or local_url
    public_host_configured = bool(clean_host or subdomain_url)

    scopes: List[str] = []
    if bundle.auth is not None and bundle.auth.scopes:
        scopes = list(bundle.auth.scopes)
    elif snapshot is not None:
        seen = set()
        for sid in bundle.servers:
            sp = snapshot.get_server(sid, enabled_only=True)
            if sp is not None:
                for sc in sp.auth.scopes:
                    if sc not in seen:
                        seen.add(sc)
                        scopes.append(sc)
    if not scopes:
        scopes = list(DEFAULT_SCOPES)

    has_enabled_member = True
    if snapshot is not None:
        has_enabled_member = any(
            snapshot.get_server(sid, enabled_only=True) is not None
            for sid in bundle.servers
        )
    warning: Optional[str] = (
        None
        if has_enabled_member
        else (
            f"Virtual bundle '{bundle.id}' has no enabled member servers and will return "
            "HTTP 404 or 503 until a member server is enabled."
        )
    )
    extra_note = f"Virtual bundle combining servers: {', '.join(bundle.servers)}"
    if warning:
        extra_note = f"{extra_note}\nWarning: {warning}"

    clients = _filter_clients(
        _build_endpoint_clients(
            entry_name=bundle.id,
            primary_url=primary_url,
            local_url=local_url,
            scopes=scopes,
            public_host_configured=public_host_configured,
            proxy_port=proxy_port,
            extra_gemini_note=extra_note,
        ),
        client_filter=client,
    )

    return {
        "kind": "bundle",
        "server_id": bundle.id,
        "bundle_id": bundle.id,
        "host_alias": bundle.host_alias,
        "members": list(bundle.servers),
        "has_enabled_member": has_enabled_member,
        "warning": warning,
        "public_host": clean_host,
        "public_base_domain": clean_base_domain,
        "public_host_configured": public_host_configured,
        "endpoint_path": endpoint_path,
        "local_url": local_url,
        "public_url": public_url,
        "subdomain_url": subdomain_url,
        "primary_url": primary_url,
        "cli_command": f"python3 src/registry.py snippets {bundle.id}",
        "clients": clients,
        "snippets": {c["id"]: c["snippet"] for c in clients},
    }


def build_aggregated_snippets(
    snapshot: RegistrySnapshot,
    *,
    public_host: str = "",
    proxy_port: int = 8020,
    public_base_domain: str = "",
    client: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
) -> Dict[str, Any]:
    """Generate copy-ready MCP client snippets for the aggregated /mcp endpoint."""
    clean_host = str(public_host or "").strip().lower().rstrip(".")
    clean_base_domain = str(public_base_domain or "").strip().lower().rstrip(".")
    endpoint_path = "/mcp"
    local_url = f"http://127.0.0.1:{int(proxy_port)}/mcp"
    public_url = f"https://{clean_host}/mcp" if clean_host else ""
    primary_url = public_url or local_url
    public_host_configured = bool(clean_host)

    enabled = snapshot.list_enabled_servers()
    agg = _resolve_aggregate_mode(
        snapshot.aggregate_mode,
        enabled_count=len(enabled),
        env=env,
    )
    scopes: List[str] = []
    seen = set()
    for sp in enabled:
        for sc in sp.auth.scopes:
            if sc not in seen:
                seen.add(sc)
                scopes.append(sc)
    if not scopes:
        scopes = list(DEFAULT_SCOPES)

    member_ids = [sp.id for sp in enabled]
    warning: Optional[str] = (
        None
        if agg.active
        else (
            f"Aggregated /mcp is currently inactive (effective_aggregate_mode={agg.effective_mode!r}, "
            f"source={agg.source!r}, enabled_servers={len(member_ids)})."
        )
    )
    extra_note = (
        f"Aggregated /mcp endpoint combining {len(member_ids)} enabled server(s): "
        + ", ".join(member_ids)
    )
    if warning:
        extra_note = f"{extra_note}\nWarning: {warning}"

    clients = _filter_clients(
        _build_endpoint_clients(
            entry_name="gemini-web-mcp",
            primary_url=primary_url,
            local_url=local_url,
            scopes=scopes,
            public_host_configured=public_host_configured,
            proxy_port=proxy_port,
            extra_gemini_note=extra_note,
        ),
        client_filter=client,
    )

    return {
        "kind": "aggregated",
        "server_id": "aggregated",
        "members": member_ids,
        "aggregate_mode": snapshot.aggregate_mode or DEFAULT_AGGREGATE_MODE,
        "effective_aggregate_mode": agg.effective_mode,
        "aggregate_mode_source": agg.source,
        "aggregate_active": agg.active,
        "warning": warning,
        "public_host": clean_host,
        "public_base_domain": clean_base_domain,
        "public_host_configured": public_host_configured,
        "endpoint_path": endpoint_path,
        "local_url": local_url,
        "public_url": public_url,
        "subdomain_url": "",
        "primary_url": primary_url,
        "cli_command": "python3 src/registry.py snippets aggregated",
        "clients": clients,
        "snippets": {c["id"]: c["snippet"] for c in clients},
    }


def _format_snippet_target_text(target: Mapping[str, Any]) -> str:
    kind = target.get("kind", "server")
    tid = target.get("server_id", "")
    lines: List[str] = []
    if kind == "server":
        default_tag = " (default)" if target.get("is_default") else ""
        lines.append(f"Client snippets for server: {tid}{default_tag}")
    else:
        lines.append(f"=== [{kind}] {tid} ===")
    lines.append(f"Primary URL: {target.get('primary_url', '')}")
    if target.get("aggregated_url"):
        lines.append(f"Aggregated URL: {target['aggregated_url']}")
    if target.get("subdomain_url"):
        lines.append(f"Subdomain URL: {target['subdomain_url']}")
    if target.get("public_url"):
        lines.append(f"Public URL: {target['public_url']}")
    lines.append(f"Local URL: {target.get('local_url', '')}")
    if not target.get("public_host_configured"):
        lines.append("Notice: MCP_PUBLIC_HOST is unset; using local fallback URL.")
    if target.get("warning"):
        lines.append(f"Warning: {target['warning']}")
    for client_item in target.get("clients", []):
        lines.append("")
        lines.append(f"--- {client_item['label']} ({client_item['id']}) ---")
        lines.append(client_item["snippet"])
    return "\n".join(lines)

