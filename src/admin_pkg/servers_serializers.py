"""Serialization, validation error parsing, and bridge reload helpers for admin servers."""

from __future__ import annotations

import re
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

import registry as mcp_registry
from common.types import ApiErrorItem

MASKED_ENV_PLACEHOLDER = "••••••••"
ACCEPTED_MASKED_PLACEHOLDERS = frozenset({MASKED_ENV_PLACEHOLDER, "[MASKED]", "***"})

BridgeCaller = Callable[..., Tuple[Optional[int], Any, Optional[str]]]

_ERR_SERVER_FIELD_RE = re.compile(r"^(?:servers|mcpServers)\.([^.:]+)\.([^:]+):\s*(.*)$")
_ERR_SERVER_BRACKET_RE = re.compile(r"^(?:servers|mcpServers)\['([^']+)'\]\.?([^:]*):\s*(.*)$")
_ERR_BUNDLE_FIELD_RE = re.compile(r"^bundles\.([^.:]+)\.?([^:]*):\s*(.*)$")
_ERR_SIMPLE_FIELD_RE = re.compile(r"^([a-zA-Z0-9_.\[\]'-]+):\s*(.*)$")


def load_registry_snapshot(
    registry_path: str,
    *,
    env: Optional[Mapping[str, str]] = None,
) -> mcp_registry.RegistrySnapshot:
    """Load the current MCP server registry snapshot from disk."""
    return mcp_registry.load_registry(path=registry_path, env=env)


def parse_validation_errors(
    exc_or_messages: Any,
    *,
    default_server_id: Optional[str] = None,
    default_field: str = "registry",
    default_code: str = "validation_error",
) -> List[Dict[str, Any]]:
    """Convert RegistryValidationError or error strings into structured error dicts."""
    if isinstance(exc_or_messages, mcp_registry.RegistryValidationError):
        raw_messages: Sequence[str] = exc_or_messages.errors
    elif isinstance(exc_or_messages, Exception):
        raw_messages = (str(exc_or_messages),)
    elif isinstance(exc_or_messages, str):
        raw_messages = (exc_or_messages,)
    elif isinstance(exc_or_messages, Sequence):
        raw_messages = [str(m) for m in exc_or_messages if str(m).strip()]
    else:
        raw_messages = ()

    structured: List[ApiErrorItem] = []
    for raw in raw_messages:
        msg = str(raw).strip()
        if not msg:
            continue
        field = default_field
        server_id = default_server_id
        code = default_code

        m = _ERR_SERVER_FIELD_RE.match(msg)
        if m:
            server_id = m.group(1)
            field = m.group(2).strip()
        else:
            m2 = _ERR_SERVER_BRACKET_RE.match(msg)
            if m2:
                server_id = m2.group(1)
                field = m2.group(2).strip() or "id"
            else:
                m3 = _ERR_BUNDLE_FIELD_RE.match(msg)
                if m3:
                    server_id = m3.group(1)
                    field = m3.group(2).strip() or "id"
                else:
                    m4 = _ERR_SIMPLE_FIELD_RE.match(msg)
                    if m4:
                        field = m4.group(1).strip()

        lower_msg = msg.lower()
        if "reserved" in lower_msg:
            code = "reserved_id"
        elif "must match" in lower_msg or "rfc 1123" in lower_msg:
            code = "invalid_format"
        elif "duplicate" in lower_msg or "collides" in lower_msg or "collision" in lower_msg:
            code = "duplicate_value"
        elif "unknown field" in lower_msg:
            code = "unknown_field"
        elif "must be" in lower_msg:
            code = "invalid_value"

        structured.append({
            "field": field,
            "server_id": server_id,
            "code": code,
            "message": msg,
        })
    return [dict(item) for item in structured]


def _make_error_item(
    field: str,
    message: str,
    *,
    server_id: Optional[str] = None,
    code: str = "validation_error",
) -> Dict[str, Any]:
    return {
        "field": field,
        "server_id": server_id,
        "code": code,
        "message": message,
    }


def _compute_subdomain_url(label: str, public_base_domain: str) -> str:
    base = str(public_base_domain or "").strip().lower().rstrip(".")
    if not base or not label:
        return ""
    if not mcp_registry.HOST_ALIAS_RE.match(label):
        return ""
    return f"https://{label}.{base}/mcp"


def serialize_server_spec(
    spec: mcp_registry.ServerSpec,
    *,
    default_server: str,
    proxy_port: int,
    public_host: str,
    public_base_domain: str = "",
) -> Dict[str, Any]:
    """Serialize a ServerSpec for API responses with all env values masked."""
    endpoint_path = f"/mcp/{spec.id}"
    local_url = f"http://127.0.0.1:{proxy_port}{endpoint_path}"
    public_url = f"https://{public_host}{endpoint_path}" if public_host else ""
    sub_label = spec.host_alias or spec.id
    subdomain_url = _compute_subdomain_url(sub_label, public_base_domain)
    env_masked = [
        {
            "key": k,
            "masked": True,
            "has_value": True,
            "placeholder": MASKED_ENV_PLACEHOLDER,
        }
        for k in sorted(spec.env.keys())
    ]
    tools_dict = spec.tools.to_dict() if spec.tools is not None else {}
    return {
        "id": spec.id,
        "command": spec.command,
        "args": list(spec.args),
        "cwd": spec.cwd,
        "enabled": spec.enabled,
        "description": spec.description,
        "pool_size": spec.pool.pool_size,
        "idle_ttl": spec.pool.idle_ttl,
        "isolation": spec.pool.isolation,
        "session_isolation": spec.pool.isolation,
        "recycle_on_close": spec.pool.recycle_on_close,
        "host_alias": spec.host_alias,
        "subdomain_url": subdomain_url,
        "tools": tools_dict,
        "include_tools": list(spec.tools.allow) if spec.tools is not None else [],
        "exclude_tools": list(spec.tools.deny) if spec.tools is not None else [],
        "tool_prefix": spec.tools.prefix if spec.tools is not None else None,
        "scopes": list(spec.auth.scopes),
        "is_default": spec.id == default_server,
        "synthetic": spec.synthetic,
        "endpoint_path": endpoint_path,
        "local_url": local_url,
        "public_url": public_url,
        "env_keys": [item["key"] for item in env_masked],
        "env_masked": env_masked,
        "env": {item["key"]: MASKED_ENV_PLACEHOLDER for item in env_masked},
    }


def serialize_bundle_spec(
    bundle: mcp_registry.BundleSpec,
    *,
    proxy_port: int,
    public_host: str,
    public_base_domain: str = "",
    enabled_server_ids: Optional[Iterable[str]] = None,
) -> Dict[str, Any]:
    """Serialize a BundleSpec for API responses."""
    endpoint_path = f"/mcp/{bundle.id}"
    local_url = f"http://127.0.0.1:{proxy_port}{endpoint_path}"
    public_url = f"https://{public_host}{endpoint_path}" if public_host else ""
    sub_label = bundle.host_alias or bundle.id
    subdomain_url = _compute_subdomain_url(sub_label, public_base_domain)
    if enabled_server_ids is not None:
        enabled_set = set(enabled_server_ids)
        has_enabled_member = any(sid in enabled_set for sid in bundle.servers)
    else:
        has_enabled_member = True
    return {
        "id": bundle.id,
        "servers": list(bundle.servers),
        "description": bundle.description,
        "host_alias": bundle.host_alias,
        "has_enabled_member": has_enabled_member,
        "scopes": list(bundle.auth.scopes) if bundle.auth is not None else [],
        "tools": {sid: cfg.to_dict() for sid, cfg in bundle.tools.items()},
        "endpoint_path": endpoint_path,
        "local_url": local_url,
        "public_url": public_url,
        "subdomain_url": subdomain_url,
    }


def _registry_error_response(exc: Exception) -> Tuple[int, Dict[str, Any]]:
    """Return a structured HTTP 500 JSON payload when mcp_servers.json is corrupt or unreadable."""
    return 500, {
        "error": "registry_error",
        "detail": str(exc),
        "hint": (
            "Fix mcp_servers.json on disk or use Replace-mode Import "
            "(POST /api/servers/import with mode='replace') to overwrite the corrupt registry."
        ),
    }




def _build_registry_payload(
    snap: Optional[mcp_registry.RegistrySnapshot],
    *,
    servers_map: Mapping[str, Mapping[str, Any]],
    default_server: str,
    bundles_map: Optional[Mapping[str, Mapping[str, Any]]] = None,
    aggregate_mode: Optional[str] = None,
) -> Dict[str, Any]:
    payload: Dict[str, Any] = {
        "version": mcp_registry.SCHEMA_VERSION,
        "default_server": default_server,
        "servers": dict(servers_map),
    }
    effective_agg = aggregate_mode if aggregate_mode is not None else (snap.aggregate_mode if snap else None)
    if effective_agg is not None:
        payload["aggregate_mode"] = effective_agg
    effective_bundles: Dict[str, Mapping[str, Any]]
    if bundles_map is not None:
        effective_bundles = dict(bundles_map)
    elif snap is not None and snap.bundles:
        effective_bundles = {bid: b.to_dict() for bid, b in snap.bundles.items()}
    else:
        effective_bundles = {}
    if effective_bundles:
        payload["bundles"] = effective_bundles
    return payload


def trigger_bridge_reload(bridge_caller: BridgeCaller) -> Dict[str, Any]:
    """Trigger a hot reload on the local Bridge via POST /internal/reload."""
    status, data, err = bridge_caller("POST", "/internal/reload", body=b"{}")
    if err is not None:
        return {
            "reloaded": False,
            "bridge_reachable": False,
            "error": f"Bridge unreachable: {err}",
        }
    if status == 200 and isinstance(data, dict):
        return {
            "reloaded": True,
            "bridge_reachable": True,
            "status": 200,
            "servers": data.get("servers", []),
            "default_server": data.get("default_server"),
        }
    if status in (401, 403):
        return {
            "reloaded": False,
            "bridge_reachable": True,
            "status": status,
            "upstream_status": status,
            "error": "bridge_auth_error",
            "detail": f"Local Bridge rejected internal authentication (HTTP {status}).",
            "hint": "Verify MCP_BRIDGE_TOKEN or bridge_token parity between Bridge and Admin (check Readiness & Doctor).",
            "retryable": False,
        }
    if status is not None and 400 <= status < 500:
        return {
            "reloaded": False,
            "bridge_reachable": True,
            "status": status,
            "upstream_status": status,
            "error": "bridge_reload_config_error",
            "detail": "Local Bridge rejected the registry configuration during reload.",
            "hint": "Validate mcp_servers.json (e.g. python3 src/registry.py validate) and fix configuration errors before retrying.",
            "retryable": False,
        }
    return {
        "reloaded": False,
        "bridge_reachable": True,
        "status": status,
        "upstream_status": status,
        "error": "bridge_reload_failed",
        "detail": f"Local Bridge failed to reload configuration (HTTP {status}).",
        "hint": "Check Bridge logs in Workers & Wire Log and retry.",
        "retryable": True,
    }




__all__ = [
    "ACCEPTED_MASKED_PLACEHOLDERS",
    "BridgeCaller",
    "MASKED_ENV_PLACEHOLDER",
    "_build_registry_payload",
    "_compute_subdomain_url",
    "_make_error_item",
    "_registry_error_response",
    "load_registry_snapshot",
    "parse_validation_errors",
    "serialize_bundle_spec",
    "serialize_server_spec",
    "trigger_bridge_reload",
]
