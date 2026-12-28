"""Virtual bundle CRUD, client snippets, and bridge reload endpoints for admin API."""

from __future__ import annotations

import threading
from typing import Mapping, Any, Dict, List, Optional, Tuple

import registry as mcp_registry
from common.types import ApiErrorItem
from common.aggregate import resolve_aggregate_mode as _resolve_aggregate_mode

from .servers_serializers import (
    BridgeCaller,
    _build_registry_payload,
    _make_error_item,
    _registry_error_response,
    load_registry_snapshot,
    parse_validation_errors,
    serialize_bundle_spec,
    trigger_bridge_reload,
)

def get_server_snippets(
    server_id: str,
    *,
    registry_path: str,
    proxy_port: int,
    public_host: str,
    public_base_domain: str = "",
    env: Optional[Mapping[str, str]] = None,
) -> Tuple[int, Dict[str, Any]]:
    """Return copy-ready client connection snippets for a registered server ID."""
    try:
        snap = load_registry_snapshot(registry_path, env=env)
    except mcp_registry.RegistryError as exc:
        return 500, {"error": "registry_error", "detail": str(exc)}
    spec = snap.get_server(server_id)
    if spec is None:
        return 404, {"error": "not_found", "detail": f"Server '{server_id}' not found"}
    agg = _resolve_aggregate_mode(
        snap.aggregate_mode,
        enabled_count=len(snap.list_enabled_servers()),
        env=env,
    )
    snippets = mcp_registry.build_client_snippets(
        spec,
        public_host=public_host,
        proxy_port=proxy_port,
        is_default=(spec.id == snap.default_server),
        public_base_domain=public_base_domain,
        aggregate_active=agg.active,
    )
    snippets["effective_aggregate_mode"] = agg.effective_mode
    snippets["aggregate_mode_source"] = agg.source
    snippets["aggregate_active"] = agg.active
    return 200, snippets


def get_aggregated_snippets(
    *,
    registry_path: str,
    proxy_port: int,
    public_host: str,
    public_base_domain: str = "",
    env: Optional[Mapping[str, str]] = None,
) -> Tuple[int, Dict[str, Any]]:
    """Return copy-ready client connection snippets for the aggregated /mcp endpoint."""
    try:
        snap = load_registry_snapshot(registry_path, env=env)
    except mcp_registry.RegistryError as exc:
        return 500, {"error": "registry_error", "detail": str(exc)}
    snippets = mcp_registry.build_aggregated_snippets(
        snap,
        public_host=public_host,
        proxy_port=proxy_port,
        public_base_domain=public_base_domain,
        env=env,
    )
    return 200, snippets


def get_bundle_snippets(
    bundle_id: str,
    *,
    registry_path: str,
    proxy_port: int,
    public_host: str,
    public_base_domain: str = "",
    env: Optional[Mapping[str, str]] = None,
) -> Tuple[int, Dict[str, Any]]:
    """Return copy-ready client connection snippets for a configured virtual bundle ID."""
    try:
        snap = load_registry_snapshot(registry_path, env=env)
    except mcp_registry.RegistryError as exc:
        return 500, {"error": "registry_error", "detail": str(exc)}
    bundle = snap.get_bundle(bundle_id)
    if bundle is None:
        return 404, {"error": "not_found", "detail": f"Bundle '{bundle_id}' not found"}
    snippets = mcp_registry.build_bundle_snippets(
        bundle,
        snapshot=snap,
        public_host=public_host,
        proxy_port=proxy_port,
        public_base_domain=public_base_domain,
    )
    return 200, snippets


# ---------------------------------------------------------------------------
# Virtual Bundles CRUD
# ---------------------------------------------------------------------------

def list_bundles(
    registry_path: str,
    *,
    proxy_port: int,
    public_host: str,
    public_base_domain: str = "",
    env: Optional[Mapping[str, str]] = None,
) -> Tuple[int, Dict[str, Any]]:
    """List all configured virtual bundles."""
    try:
        snap = load_registry_snapshot(registry_path, env=env)
    except mcp_registry.RegistryError as exc:
        return 500, {"error": "registry_error", "detail": str(exc)}
    enabled_ids = [sp.id for sp in snap.list_enabled_servers()]
    agg = _resolve_aggregate_mode(snap.aggregate_mode, enabled_count=len(enabled_ids), env=env)
    bundles = [
        serialize_bundle_spec(
            b,
            proxy_port=proxy_port,
            public_host=public_host,
            public_base_domain=public_base_domain,
            enabled_server_ids=enabled_ids,
        )
        for b in snap.list_bundles()
    ]
    return 200, {
        "bundles": bundles,
        "aggregate_mode": snap.aggregate_mode or mcp_registry.DEFAULT_AGGREGATE_MODE,
        "effective_aggregate_mode": agg.effective_mode,
        "aggregate_mode_source": agg.source,
        "aggregate_active": agg.active,
    }


def _parse_bundle_members(
    body: Mapping[str, Any],
    existing_bundle: Optional[mcp_registry.BundleSpec],
    bundle_id: str,
    errors: List[ApiErrorItem],
) -> List[str]:
    if "servers" not in body and existing_bundle is not None:
        return list(existing_bundle.servers)
    raw_servers = body.get("servers")
    if not isinstance(raw_servers, list) or not raw_servers:
        errors.append(_make_error_item("servers", "Select at least one member server", server_id=bundle_id))
        return []
    members = [str(s).strip() for s in raw_servers if isinstance(s, str) and s.strip()]
    if not members:
        errors.append(_make_error_item("servers", "Select at least one member server", server_id=bundle_id))
    return members


def _parse_bundle_description(
    body: Mapping[str, Any],
    existing_bundle: Optional[mcp_registry.BundleSpec],
    bundle_id: str,
    errors: List[ApiErrorItem],
) -> str:
    if "description" not in body:
        return existing_bundle.description if existing_bundle is not None else ""
    desc = body.get("description", "")
    if desc is None:
        return ""
    if not isinstance(desc, str):
        errors.append(_make_error_item("description", "description must be a string", server_id=bundle_id))
        return ""
    return desc


def _parse_bundle_host_alias(
    body: Mapping[str, Any],
    existing_bundle: Optional[mcp_registry.BundleSpec],
    bundle_id: str,
    errors: List[ApiErrorItem],
) -> Optional[str]:
    if "host_alias" not in body:
        return existing_bundle.host_alias if existing_bundle is not None else None
    raw_alias = body.get("host_alias")
    if raw_alias is None:
        return None
    if not isinstance(raw_alias, str):
        errors.append(_make_error_item("host_alias", "host_alias must be a string", server_id=bundle_id))
        return None
    cleaned = raw_alias.strip().lower()
    return cleaned if cleaned else None


def _attach_bundle_auth_and_tools(
    body: Mapping[str, Any],
    existing_bundle: Optional[mcp_registry.BundleSpec],
    members: List[str],
    b_dict: Dict[str, Any],
) -> None:
    if "scopes" in body or "auth" in body:
        if isinstance(body.get("scopes"), list) and body["scopes"]:
            b_dict["auth"] = {"scopes": body["scopes"]}
        elif isinstance(body.get("auth"), dict):
            b_dict["auth"] = body["auth"]
    elif existing_bundle is not None and existing_bundle.auth is not None:
        b_dict["auth"] = existing_bundle.auth.to_dict()

    if "tools" in body:
        if isinstance(body.get("tools"), dict) and body["tools"]:
            b_dict["tools"] = body["tools"]
    elif existing_bundle is not None and existing_bundle.tools:
        preserved_tools = {
            sid: cfg.to_dict()
            for sid, cfg in existing_bundle.tools.items()
            if sid in members
        }
        if preserved_tools:
            b_dict["tools"] = preserved_tools


def _extract_bundle_payload(
    body: Mapping[str, Any],
    *,
    bundle_id: str,
    existing_bundle: Optional[mcp_registry.BundleSpec] = None,
) -> Tuple[Optional[Dict[str, Any]], List[ApiErrorItem]]:
    errors: List[ApiErrorItem] = []
    members = _parse_bundle_members(body, existing_bundle, bundle_id, errors)
    desc = _parse_bundle_description(body, existing_bundle, bundle_id, errors)
    host_alias = _parse_bundle_host_alias(body, existing_bundle, bundle_id, errors)
    if errors:
        return None, errors

    b_dict: Dict[str, Any] = {"servers": members}
    if desc.strip():
        b_dict["description"] = desc.strip()
    if host_alias is not None:
        b_dict["host_alias"] = host_alias
    _attach_bundle_auth_and_tools(body, existing_bundle, members, b_dict)
    return b_dict, []


def create_bundle(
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
    """Create a new virtual bundle in mcp_servers.json and trigger Bridge reload."""
    if not isinstance(body, dict):
        return 400, {"error": "invalid_request", "errors": [_make_error_item("body", "Invalid JSON object")]}
    try:
        bundle_id = mcp_registry.validate_server_id(body.get("id"), field="id")
    except mcp_registry.RegistryValidationError as exc:
        errs = parse_validation_errors(exc, default_field="id")
        return 400, {"error": "validation_error", "detail": str(exc), "errors": errs}

    b_dict, b_errs = _extract_bundle_payload(body, bundle_id=bundle_id)
    if b_errs or b_dict is None:
        return 400, {"error": "validation_error", "detail": b_errs[0]["message"], "errors": b_errs}

    with registry_lock:
        try:
            snap = load_registry_snapshot(registry_path, env=env)
        except mcp_registry.RegistryError as exc:
            return _registry_error_response(exc)
        if bundle_id in snap.servers:
            msg = f"Bundle ID '{bundle_id}' collides with an existing server ID"
            return 409, {"error": "already_exists", "detail": msg, "errors": [_make_error_item("id", msg, server_id=bundle_id, code="duplicate_value")]}
        if bundle_id in snap.bundles:
            msg = f"Bundle '{bundle_id}' already exists"
            return 409, {"error": "already_exists", "detail": msg, "errors": [_make_error_item("id", msg, server_id=bundle_id, code="already_exists")]}

        servers_map: Dict[str, Mapping[str, Any]] = {sid: sp.to_dict() for sid, sp in snap.servers.items()}
        bundles_map: Dict[str, Mapping[str, Any]] = {bid: b.to_dict() for bid, b in snap.bundles.items()}
        bundles_map[bundle_id] = b_dict
        payload = _build_registry_payload(
            snap,
            servers_map=servers_map,
            default_server=snap.default_server,
            bundles_map=bundles_map,
        )
        try:
            saved = mcp_registry.save_registry(payload, path=registry_path)
        except mcp_registry.RegistryError as exc:
            errs = parse_validation_errors(exc, default_server_id=bundle_id)
            return 400, {"error": "validation_error", "detail": str(exc), "errors": errs}

    reload_info = trigger_bridge_reload(bridge_caller)
    enabled_ids = [sp.id for sp in saved.list_enabled_servers()]
    return 201, {
        "ok": True,
        "bundle": serialize_bundle_spec(
            saved.bundles[bundle_id],
            proxy_port=proxy_port,
            public_host=public_host,
            public_base_domain=public_base_domain,
            enabled_server_ids=enabled_ids,
        ),
        "reload": reload_info,
    }


def update_bundle(
    bundle_id: str,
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
    """Update an existing virtual bundle in mcp_servers.json and trigger Bridge reload."""
    try:
        bundle_id = mcp_registry.validate_server_id(bundle_id, field="id")
    except mcp_registry.RegistryValidationError as exc:
        errs = parse_validation_errors(exc, default_field="id")
        return 400, {"error": "validation_error", "detail": str(exc), "errors": errs}
    if not isinstance(body, dict):
        return 400, {"error": "invalid_request", "errors": [_make_error_item("body", "Invalid JSON object")]}

    with registry_lock:
        try:
            snap = load_registry_snapshot(registry_path, env=env)
        except mcp_registry.RegistryError as exc:
            return _registry_error_response(exc)
        if bundle_id not in snap.bundles:
            return 404, {"error": "not_found", "detail": f"Bundle '{bundle_id}' not found"}
        existing_bundle = snap.bundles[bundle_id]
        b_dict, b_errs = _extract_bundle_payload(
            body,
            bundle_id=bundle_id,
            existing_bundle=existing_bundle,
        )
        if b_errs or b_dict is None:
            return 400, {"error": "validation_error", "detail": b_errs[0]["message"], "errors": b_errs}
        servers_map: Dict[str, Mapping[str, Any]] = {sid: sp.to_dict() for sid, sp in snap.servers.items()}
        bundles_map: Dict[str, Mapping[str, Any]] = {bid: b.to_dict() for bid, b in snap.bundles.items()}
        bundles_map[bundle_id] = b_dict
        payload = _build_registry_payload(
            snap,
            servers_map=servers_map,
            default_server=snap.default_server,
            bundles_map=bundles_map,
        )
        try:
            saved = mcp_registry.save_registry(payload, path=registry_path)
        except mcp_registry.RegistryError as exc:
            errs = parse_validation_errors(exc, default_server_id=bundle_id)
            return 400, {"error": "validation_error", "detail": str(exc), "errors": errs}

    reload_info = trigger_bridge_reload(bridge_caller)
    enabled_ids = [sp.id for sp in saved.list_enabled_servers()]
    return 200, {
        "ok": True,
        "bundle": serialize_bundle_spec(
            saved.bundles[bundle_id],
            proxy_port=proxy_port,
            public_host=public_host,
            public_base_domain=public_base_domain,
            enabled_server_ids=enabled_ids,
        ),
        "reload": reload_info,
    }


def delete_bundle(
    bundle_id: str,
    *,
    registry_path: str,
    registry_lock: threading.RLock,
    bridge_caller: BridgeCaller,
    env: Optional[Mapping[str, str]] = None,
) -> Tuple[int, Dict[str, Any]]:
    """Delete a virtual bundle from mcp_servers.json and trigger Bridge reload."""
    with registry_lock:
        try:
            snap = load_registry_snapshot(registry_path, env=env)
        except mcp_registry.RegistryError as exc:
            return _registry_error_response(exc)
        if bundle_id not in snap.bundles:
            return 404, {"error": "not_found", "detail": f"Bundle '{bundle_id}' not found"}
        servers_map = {sid: sp.to_dict() for sid, sp in snap.servers.items()}
        bundles_map = {bid: b.to_dict() for bid, b in snap.bundles.items() if bid != bundle_id}
        payload = _build_registry_payload(
            snap,
            servers_map=servers_map,
            default_server=snap.default_server,
            bundles_map=bundles_map,
        )
        try:
            mcp_registry.save_registry(payload, path=registry_path)
        except mcp_registry.RegistryError as exc:
            errs = parse_validation_errors(exc, default_server_id=bundle_id)
            return 400, {"error": "validation_error", "detail": str(exc), "errors": errs}

    reload_info = trigger_bridge_reload(bridge_caller)
    return 200, {
        "ok": True,
        "deleted": bundle_id,
        "reload": reload_info,
    }


def reload_servers(bridge_caller: BridgeCaller) -> Tuple[int, Dict[str, Any]]:
    """Trigger manual Bridge reload and return appropriate HTTP status."""
    reload_info = trigger_bridge_reload(bridge_caller)
    if reload_info.get("reloaded"):
        return 200, reload_info
    if not reload_info.get("bridge_reachable"):
        return 503, {
            "reloaded": False,
            "bridge_reachable": False,
            "error": "bridge_unreachable",
            "detail": "Local MCP Bridge is unreachable.",
            "hint": "Ensure src/bridge.py is running on the configured bridge port and retry.",
            "retryable": True,
        }
    return 502, reload_info


__all__ = [
    "_extract_bundle_payload",
    "create_bundle",
    "delete_bundle",
    "get_aggregated_snippets",
    "get_bundle_snippets",
    "get_server_snippets",
    "list_bundles",
    "reload_servers",
    "update_bundle",
]
