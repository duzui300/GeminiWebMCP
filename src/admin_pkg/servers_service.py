"""MCP server registry CRUD, preflight validation, and compatibility facade."""

from __future__ import annotations

import threading
from typing import Any, Dict, List, Mapping, Optional, Tuple

import registry as mcp_registry
from common.types import ApiErrorItem
from common.aggregate import resolve_aggregate_mode as _resolve_aggregate_mode

from .bundles_service import (
    _extract_bundle_payload,
    create_bundle,
    delete_bundle,
    get_aggregated_snippets,
    get_bundle_snippets,
    get_server_snippets,
    list_bundles,
    reload_servers,
    update_bundle,
)
from .servers_import import (
    _compute_import_diff,
    _diff_server_fields,
    _resolve_import_default,
    import_servers,
)
from .servers_payload import (
    _merge_env_entries,
    _parse_pattern_list,
    _parse_pool_config,
    _parse_tools_config,
    extract_server_payload,
    extract_server_payload_detailed,
)
from .servers_serializers import (
    ACCEPTED_MASKED_PLACEHOLDERS,
    BridgeCaller,
    MASKED_ENV_PLACEHOLDER,
    _build_registry_payload,
    _compute_subdomain_url,
    _make_error_item,
    _registry_error_response,
    load_registry_snapshot,
    parse_validation_errors,
    serialize_bundle_spec,
    serialize_server_spec,
    trigger_bridge_reload,
)

def list_servers(
    registry_path: str,
    *,
    proxy_port: int,
    public_host: str,
    public_base_domain: str = "",
    env: Optional[Mapping[str, str]] = None,
) -> Tuple[int, Dict[str, Any]]:
    """List all configured MCP servers, bundles, and Gemini Web connect metadata."""
    try:
        snap = load_registry_snapshot(registry_path, env=env)
    except mcp_registry.RegistryError as exc:
        return 500, {"error": "registry_error", "detail": str(exc)}
    servers = [
        serialize_server_spec(
            spec,
            default_server=snap.default_server,
            proxy_port=proxy_port,
            public_host=public_host,
            public_base_domain=public_base_domain,
        )
        for spec in snap.list_servers()
    ]
    enabled_ids = [sp.id for sp in snap.list_enabled_servers()]
    bundles = [
        serialize_bundle_spec(
            bundle,
            proxy_port=proxy_port,
            public_host=public_host,
            public_base_domain=public_base_domain,
            enabled_server_ids=enabled_ids,
        )
        for bundle in snap.list_bundles()
    ]
    clean_host = str(public_host or "").strip().lower().rstrip(".")
    clean_base = str(public_base_domain or "").strip().lower().rstrip(".")
    enabled_count = len(snap.list_enabled_servers())
    agg = _resolve_aggregate_mode(snap.aggregate_mode, enabled_count=enabled_count, env=env)
    return 200, {
        "default_server": snap.default_server,
        "synthetic": snap.synthetic,
        "registry_path": snap.source_path,
        "public_host": clean_host,
        "public_base_domain": clean_base,
        "aggregate_mode": snap.aggregate_mode or mcp_registry.DEFAULT_AGGREGATE_MODE,
        "effective_aggregate_mode": agg.effective_mode,
        "aggregate_mode_source": agg.source,
        "aggregate_active": agg.active,
        "aggregated_endpoint_path": "/mcp",
        "aggregated_local_url": f"http://127.0.0.1:{proxy_port}/mcp",
        "aggregated_public_url": f"https://{clean_host}/mcp" if clean_host else "",
        "enabled_count": enabled_count,
        "servers": servers,
        "bundles": bundles,
    }


def _extract_preflight_env(body: Mapping[str, Any]) -> Dict[str, Any]:
    """Extract non-masked env values from a request body for preflight validation."""
    if isinstance(body.get("env_entries"), list):
        out: Dict[str, Any] = {}
        for entry in body["env_entries"]:
            if not isinstance(entry, dict):
                continue
            k = str(entry.get("key") or "").strip()
            v = entry.get("value")
            if k and isinstance(v, str) and not entry.get("keep"):
                out[k] = v
        return out
    if isinstance(body.get("env"), dict):
        return {str(k): v for k, v in body["env"].items() if isinstance(v, str)}
    return {}


def _validate_candidate_in_registry(
    body: Mapping[str, Any],
    snap: Optional[mcp_registry.RegistrySnapshot],
    server_id: str,
    spec_dict: Mapping[str, Any],
    registry_path: str,
    errors: List[ApiErrorItem],
) -> None:
    servers_map: Dict[str, Mapping[str, Any]] = (
        {sid: sp.to_dict() for sid, sp in snap.servers.items()} if snap else {}
    )
    servers_map[server_id] = spec_dict
    default_server = snap.default_server if snap else server_id
    if body.get("is_default") is True and spec_dict.get("enabled", True):
        default_server = server_id
    elif default_server not in servers_map:
        default_server = server_id
    payload = _build_registry_payload(snap, servers_map=servers_map, default_server=default_server)
    try:
        mcp_registry.validate_registry_data(payload, source_path=registry_path)
    except mcp_registry.RegistryValidationError as exc:
        errors.extend(parse_validation_errors(exc, default_server_id=server_id))


def _run_server_preflight(
    body: Mapping[str, Any], server_id: Optional[str], raw_id: Any
) -> List[Dict[str, Any]]:
    raw_cmd = body.get("command") if isinstance(body.get("command"), str) else None
    raw_cwd = body.get("cwd") if isinstance(body.get("cwd"), str) else None
    return mcp_registry.preflight_server_spec(
        server_id or str(raw_id or "server"),
        raw_cmd,
        cwd=raw_cwd,
        env=_extract_preflight_env(body),
    )


def validate_server(
    body: Any,
    *,
    registry_path: str,
    registry_lock: threading.RLock,
    env: Optional[Mapping[str, str]] = None,
) -> Tuple[int, Dict[str, Any]]:
    """Run schema + preflight checks for a single server payload without writing to disk."""
    if not isinstance(body, dict):
        err = _make_error_item("body", "Request body must be a JSON object", code="invalid_request")
        return 400, {"ok": False, "valid": False, "error": "invalid_request", "detail": err["message"], "errors": [err], "warnings": []}

    raw_id = body.get("id")
    is_edit = bool(body.get("is_edit", False))
    errors: List[ApiErrorItem] = []
    server_id: Optional[str] = None
    try:
        server_id = mcp_registry.validate_server_id(raw_id, field="id")
    except mcp_registry.RegistryValidationError as exc:
        errors.extend(parse_validation_errors(exc, default_field="id"))

    with registry_lock:
        try:
            snap = load_registry_snapshot(registry_path, env=env)
        except mcp_registry.RegistryError:
            snap = None

    existing_spec = snap.servers.get(server_id) if (snap is not None and server_id) else None
    existing_env = dict(existing_spec.env) if existing_spec is not None else {}
    if existing_spec is not None and not is_edit and snap is not None and not snap.synthetic:
        errors.append(
            _make_error_item("id", f"Server '{server_id}' already exists", server_id=server_id, code="already_exists")
        )

    spec_dict, payload_errs = extract_server_payload_detailed(
        body,
        existing_env=existing_env if is_edit else None,
        existing_spec=existing_spec if is_edit else None,
        server_id=server_id,
    )
    errors.extend(payload_errs)
    warnings = _run_server_preflight(body, server_id, raw_id)

    if not errors and spec_dict is not None and server_id is not None:
        _validate_candidate_in_registry(body, snap, server_id, spec_dict, registry_path, errors)

    valid = len(errors) == 0
    return 200, {
        "ok": valid,
        "valid": valid,
        "errors": errors,
        "warnings": warnings,
        "detail": errors[0]["message"] if errors else "",
    }


def create_server(
    body: Any,
    *,
    registry_path: str,
    registry_lock: threading.RLock,
    proxy_port: int,
    public_host: str,
    public_base_domain: str = "",
    bridge_caller: BridgeCaller,
    env: Optional[Mapping[str, str]] = None,
) -> Tuple[int, Dict[str, Any]]:
    """Create a new MCP server entry and trigger Bridge reload."""
    if not isinstance(body, dict):
        return 400, {"error": "invalid_request", "errors": [_make_error_item("body", "Invalid JSON object", code="invalid_request")]}
    try:
        server_id = mcp_registry.validate_server_id(body.get("id"), field="id")
    except mcp_registry.RegistryValidationError as exc:
        errs = parse_validation_errors(exc, default_field="id")
        return 400, {"error": "validation_error", "detail": str(exc), "errors": errs}

    spec_dict, parse_errs = extract_server_payload_detailed(body, server_id=server_id)
    if parse_errs or spec_dict is None:
        detail = parse_errs[0]["message"] if parse_errs else "Validation failed"
        return 400, {"error": "validation_error", "detail": detail, "errors": parse_errs}

    with registry_lock:
        try:
            snap = load_registry_snapshot(registry_path, env=env)
        except mcp_registry.RegistryError as exc:
            return _registry_error_response(exc)
        servers_map: Dict[str, Mapping[str, Any]] = {sid: sp.to_dict() for sid, sp in snap.servers.items()}
        if server_id in servers_map and not snap.synthetic:
            msg = f"Server '{server_id}' already exists"
            return 409, {
                "error": "already_exists",
                "detail": msg,
                "errors": [_make_error_item("id", msg, server_id=server_id, code="already_exists")],
            }
        servers_map[server_id] = spec_dict
        default_server = snap.default_server
        if body.get("is_default") is True and spec_dict.get("enabled", True):
            default_server = server_id
        elif default_server not in servers_map:
            default_server = server_id

        payload = _build_registry_payload(
            snap,
            servers_map=servers_map,
            default_server=default_server,
        )
        try:
            saved = mcp_registry.save_registry(payload, path=registry_path)
        except mcp_registry.RegistryError as exc:
            errs = parse_validation_errors(exc, default_server_id=server_id)
            return 400, {"error": "validation_error", "detail": str(exc), "errors": errs}

    reload_info = trigger_bridge_reload(bridge_caller)
    created_spec = saved.servers[server_id]
    warnings = mcp_registry.preflight_server_spec(
        created_spec.id, created_spec.command, cwd=created_spec.cwd, env=created_spec.env
    )
    return 201, {
        "ok": True,
        "server": serialize_server_spec(
            created_spec,
            default_server=saved.default_server,
            proxy_port=proxy_port,
            public_host=public_host,
            public_base_domain=public_base_domain,
        ),
        "default_server": saved.default_server,
        "warnings": warnings,
        "reload": reload_info,
    }


def update_server(
    server_id: str,
    body: Any,
    *,
    registry_path: str,
    registry_lock: threading.RLock,
    proxy_port: int,
    public_host: str,
    public_base_domain: str = "",
    bridge_caller: BridgeCaller,
    env: Optional[Mapping[str, str]] = None,
) -> Tuple[int, Dict[str, Any]]:
    """Update an existing MCP server entry while preserving masked env vars."""
    try:
        server_id = mcp_registry.validate_server_id(server_id, field="id")
    except mcp_registry.RegistryValidationError as exc:
        errs = parse_validation_errors(exc, default_field="id")
        return 400, {"error": "validation_error", "detail": str(exc), "errors": errs}
    if not isinstance(body, dict):
        return 400, {"error": "invalid_request", "errors": [_make_error_item("body", "Invalid JSON object", code="invalid_request")]}

    with registry_lock:
        try:
            snap = load_registry_snapshot(registry_path, env=env)
        except mcp_registry.RegistryError as exc:
            return _registry_error_response(exc)
        if server_id not in snap.servers:
            return 404, {"error": "not_found", "detail": f"Server '{server_id}' not found"}
        existing_spec = snap.servers[server_id]
        spec_dict, parse_errs = extract_server_payload_detailed(
            body,
            existing_env=existing_spec.env,
            existing_spec=existing_spec,
            server_id=server_id,
        )
        if parse_errs or spec_dict is None:
            detail = parse_errs[0]["message"] if parse_errs else "Validation failed"
            return 400, {"error": "validation_error", "detail": detail, "errors": parse_errs}

        servers_map: Dict[str, Mapping[str, Any]] = {sid: sp.to_dict() for sid, sp in snap.servers.items()}
        servers_map[server_id] = spec_dict
        default_server = server_id if body.get("is_default") is True else snap.default_server
        payload = _build_registry_payload(
            snap,
            servers_map=servers_map,
            default_server=default_server,
        )
        try:
            saved = mcp_registry.save_registry(payload, path=registry_path)
        except mcp_registry.RegistryError as exc:
            errs = parse_validation_errors(exc, default_server_id=server_id)
            return 400, {"error": "validation_error", "detail": str(exc), "errors": errs}

    reload_info = trigger_bridge_reload(bridge_caller)
    updated_spec = saved.servers[server_id]
    warnings = mcp_registry.preflight_server_spec(
        updated_spec.id, updated_spec.command, cwd=updated_spec.cwd, env=updated_spec.env
    )
    return 200, {
        "ok": True,
        "server": serialize_server_spec(
            updated_spec,
            default_server=saved.default_server,
            proxy_port=proxy_port,
            public_host=public_host,
            public_base_domain=public_base_domain,
        ),
        "default_server": saved.default_server,
        "warnings": warnings,
        "reload": reload_info,
    }


def delete_server(
    server_id: str,
    *,
    registry_path: str,
    registry_lock: threading.RLock,
    bridge_caller: BridgeCaller,
    env: Optional[Mapping[str, str]] = None,
) -> Tuple[int, Dict[str, Any]]:
    """Delete an MCP server entry if at least one enabled server remains."""
    with registry_lock:
        try:
            snap = load_registry_snapshot(registry_path, env=env)
        except mcp_registry.RegistryError as exc:
            return _registry_error_response(exc)
        if server_id not in snap.servers:
            return 404, {"error": "not_found"}
        if len(snap.servers) <= 1:
            return 400, {
                "error": "cannot_delete_last_server",
                "detail": "At least one MCP server must remain configured.",
            }
        servers_map = {
            sid: sp.to_dict() for sid, sp in snap.servers.items() if sid != server_id
        }
        default_server = snap.default_server
        if default_server == server_id:
            enabled_candidates = [
                sid for sid, sp in servers_map.items() if sp.get("enabled", True)
            ]
            if not enabled_candidates:
                return 400, {
                    "error": "no_enabled_default",
                    "detail": "Cannot delete the only enabled server.",
                }
            default_server = enabled_candidates[0]

        # Clean up bundle references to the deleted server (dropping bundles left empty)
        cleaned_bundles: Dict[str, Mapping[str, Any]] = {}
        for bid, bundle in snap.bundles.items():
            remaining = [m for m in bundle.servers if m != server_id]
            if not remaining:
                continue
            b_dict = bundle.to_dict()
            b_dict["servers"] = remaining
            if "tools" in b_dict and server_id in b_dict["tools"]:
                b_dict["tools"] = {k: v for k, v in b_dict["tools"].items() if k != server_id}
                if not b_dict["tools"]:
                    b_dict.pop("tools", None)
            cleaned_bundles[bid] = b_dict

        payload = _build_registry_payload(
            snap,
            servers_map=servers_map,
            default_server=default_server,
            bundles_map=cleaned_bundles,
        )
        try:
            saved = mcp_registry.save_registry(payload, path=registry_path)
        except mcp_registry.RegistryError as exc:
            errs = parse_validation_errors(exc, default_server_id=server_id)
            return 400, {"error": "validation_error", "detail": str(exc), "errors": errs}

    reload_info = trigger_bridge_reload(bridge_caller)
    return 200, {
        "ok": True,
        "deleted": server_id,
        "default_server": saved.default_server,
        "reload": reload_info,
    }




__all__ = [
    "ACCEPTED_MASKED_PLACEHOLDERS",
    "BridgeCaller",
    "MASKED_ENV_PLACEHOLDER",
    "_build_registry_payload",
    "_compute_import_diff",
    "_compute_subdomain_url",
    "_diff_server_fields",
    "_extract_bundle_payload",
    "_make_error_item",
    "_merge_env_entries",
    "_parse_pattern_list",
    "_parse_pool_config",
    "_parse_tools_config",
    "_registry_error_response",
    "_resolve_import_default",
    "create_bundle",
    "create_server",
    "delete_bundle",
    "delete_server",
    "extract_server_payload",
    "extract_server_payload_detailed",
    "get_aggregated_snippets",
    "get_bundle_snippets",
    "get_server_snippets",
    "import_servers",
    "list_bundles",
    "list_servers",
    "load_registry_snapshot",
    "parse_validation_errors",
    "reload_servers",
    "serialize_bundle_spec",
    "serialize_server_spec",
    "trigger_bridge_reload",
    "update_bundle",
    "update_server",
    "validate_server",
]
