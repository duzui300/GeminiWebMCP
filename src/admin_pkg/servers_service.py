"""MCP server registry CRUD, masked env preservation, bulk import, and bridge reload."""

from __future__ import annotations

import json
import os
import threading
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

import registry as mcp_registry

MASKED_ENV_PLACEHOLDER = "••••••••"
ACCEPTED_MASKED_PLACEHOLDERS = frozenset({MASKED_ENV_PLACEHOLDER, "[MASKED]", "***"})

BridgeCaller = Callable[..., Tuple[Optional[int], Any, Optional[str]]]


def load_registry_snapshot(registry_path: str) -> mcp_registry.RegistrySnapshot:
    """Load the current MCP server registry snapshot from disk."""
    return mcp_registry.load_registry(path=registry_path)


def serialize_server_spec(
    spec: mcp_registry.ServerSpec,
    *,
    default_server: str,
    proxy_port: int,
    public_host: str,
) -> Dict[str, Any]:
    """Serialize a ServerSpec for API responses with all env values masked."""
    endpoint_path = f"/mcp/{spec.id}"
    local_url = f"http://127.0.0.1:{proxy_port}{endpoint_path}"
    public_url = f"https://{public_host}{endpoint_path}" if public_host else ""
    env_masked = [
        {
            "key": k,
            "masked": True,
            "has_value": True,
            "placeholder": MASKED_ENV_PLACEHOLDER,
        }
        for k in sorted(spec.env.keys())
    ]
    return {
        "id": spec.id,
        "command": spec.command,
        "args": list(spec.args),
        "cwd": spec.cwd,
        "enabled": spec.enabled,
        "description": spec.description,
        "pool_size": spec.pool.pool_size,
        "idle_ttl": spec.pool.idle_ttl,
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


def _parse_pool_config(body: Mapping[str, Any]) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Extract and validate pool_size and idle_ttl fields."""
    pool_size = body.get("pool_size")
    idle_ttl = body.get("idle_ttl")
    if isinstance(body.get("pool"), dict):
        pool_size = body["pool"].get("pool_size", pool_size)
        idle_ttl = body["pool"].get("idle_ttl", idle_ttl)

    pool_obj: Dict[str, Any] = {}
    if pool_size is not None and str(pool_size).strip() != "":
        try:
            pool_obj["pool_size"] = int(pool_size)
        except (TypeError, ValueError):
            return None, "pool_size must be an integer >= 1"
    if idle_ttl is not None and str(idle_ttl).strip() != "":
        try:
            pool_obj["idle_ttl"] = float(idle_ttl)
        except (TypeError, ValueError):
            return None, "idle_ttl must be a number >= 0"
    return pool_obj, None


def _merge_env_entries(
    body: Mapping[str, Any],
    prev_env: Mapping[str, str],
) -> Tuple[Optional[Dict[str, str]], Optional[str]]:
    """Merge env variables, preserving unchanged masked secrets when updating."""
    new_env: Dict[str, str] = {}
    if "env_entries" in body and isinstance(body["env_entries"], list):
        for entry in body["env_entries"]:
            if not isinstance(entry, dict):
                continue
            k = str(entry.get("key") or "").strip()
            if not k:
                continue
            keep = bool(entry.get("keep", False))
            val = entry.get("value")
            if (keep or val in ACCEPTED_MASKED_PLACEHOLDERS) and k in prev_env:
                new_env[k] = prev_env[k]
            elif isinstance(val, str):
                new_env[k] = val
            else:
                new_env[k] = ""
        return new_env, None

    if "env" not in body:
        return dict(prev_env), None

    raw_env = body["env"]
    if raw_env is None:
        return {}, None
    if not isinstance(raw_env, dict):
        return None, "env must be an object mapping strings to strings"
    for k, v in raw_env.items():
        if not isinstance(k, str) or not k.strip():
            continue
        if isinstance(v, dict):
            if (v.get("keep") or v.get("masked")) and k in prev_env:
                new_env[k] = prev_env[k]
            elif isinstance(v.get("value"), str):
                new_env[k] = v["value"]
        elif isinstance(v, str):
            if v in ACCEPTED_MASKED_PLACEHOLDERS and k in prev_env:
                new_env[k] = prev_env[k]
            else:
                new_env[k] = v
        else:
            return None, f"env.{k} value must be a string"
    return new_env, None


def extract_server_payload(
    body: Mapping[str, Any],
    *,
    existing_env: Optional[Mapping[str, str]] = None,
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Validate and normalize a server create/update payload."""
    command = body.get("command")
    if not isinstance(command, str) or not command.strip():
        return None, "command must be a non-empty string"

    raw_args = body.get("args", [])
    if isinstance(raw_args, str):
        args_list = [a for a in raw_args.splitlines() if a.strip()]
    elif isinstance(raw_args, list):
        args_list = [str(a) for a in raw_args]
    else:
        return None, "args must be a list of strings"

    cwd_val = body.get("cwd")
    if isinstance(cwd_val, str):
        cwd_val = cwd_val.strip() or None
    elif cwd_val is not None:
        return None, "cwd must be a string or null"

    enabled = body.get("enabled", True)
    if not isinstance(enabled, bool):
        return None, "enabled must be a boolean"

    description = body.get("description", "")
    if not isinstance(description, str):
        return None, "description must be a string"

    pool_obj, pool_err = _parse_pool_config(body)
    if pool_err is not None or pool_obj is None:
        return None, pool_err

    new_env, env_err = _merge_env_entries(body, dict(existing_env or {}))
    if env_err is not None or new_env is None:
        return None, env_err

    spec_dict: Dict[str, Any] = {
        "command": command.strip(),
        "args": args_list,
        "env": new_env,
        "cwd": cwd_val,
        "enabled": enabled,
        "description": description,
    }
    if pool_obj:
        spec_dict["pool"] = pool_obj
    if isinstance(body.get("scopes"), list) and body["scopes"]:
        spec_dict["auth"] = {"scopes": body["scopes"]}
    elif isinstance(body.get("auth"), dict):
        spec_dict["auth"] = body["auth"]
    return spec_dict, None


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
    return {
        "reloaded": False,
        "bridge_reachable": True,
        "status": status,
        "error": data.get("error") if isinstance(data, dict) else f"HTTP {status}",
    }


def list_servers(
    registry_path: str,
    *,
    proxy_port: int,
    public_host: str,
) -> Tuple[int, Dict[str, Any]]:
    """List all configured MCP servers with masked env values."""
    try:
        snap = load_registry_snapshot(registry_path)
    except mcp_registry.RegistryError as exc:
        return 500, {"error": "registry_error", "detail": str(exc)}
    servers = [
        serialize_server_spec(
            spec,
            default_server=snap.default_server,
            proxy_port=proxy_port,
            public_host=public_host,
        )
        for spec in snap.list_servers()
    ]
    return 200, {
        "default_server": snap.default_server,
        "synthetic": snap.synthetic,
        "registry_path": snap.source_path,
        "servers": servers,
    }


def create_server(
    body: Any,
    *,
    registry_path: str,
    registry_lock: threading.RLock,
    proxy_port: int,
    public_host: str,
    bridge_caller: BridgeCaller,
) -> Tuple[int, Dict[str, Any]]:
    """Create a new MCP server entry and trigger Bridge reload."""
    if not isinstance(body, dict):
        return 400, {"error": "invalid_request"}
    try:
        server_id = mcp_registry.validate_server_id(body.get("id"), field="id")
    except mcp_registry.RegistryValidationError as exc:
        return 400, {"error": "validation_error", "detail": str(exc)}

    spec_dict, parse_err = extract_server_payload(body)
    if parse_err is not None or spec_dict is None:
        return 400, {"error": "validation_error", "detail": parse_err}

    with registry_lock:
        snap = load_registry_snapshot(registry_path)
        servers_map = {sid: sp.to_dict() for sid, sp in snap.servers.items()}
        if server_id in servers_map and not snap.synthetic:
            return 409, {
                "error": "already_exists",
                "detail": f"Server '{server_id}' already exists",
            }
        servers_map[server_id] = spec_dict
        default_server = snap.default_server
        if body.get("is_default") is True and spec_dict.get("enabled", True):
            default_server = server_id
        elif default_server not in servers_map:
            default_server = server_id

        payload = {
            "version": mcp_registry.SCHEMA_VERSION,
            "default_server": default_server,
            "servers": servers_map,
        }
        try:
            saved = mcp_registry.save_registry(payload, path=registry_path)
        except mcp_registry.RegistryError as exc:
            return 400, {"error": "validation_error", "detail": str(exc)}

    reload_info = trigger_bridge_reload(bridge_caller)
    created_spec = saved.servers[server_id]
    return 201, {
        "ok": True,
        "server": serialize_server_spec(
            created_spec,
            default_server=saved.default_server,
            proxy_port=proxy_port,
            public_host=public_host,
        ),
        "default_server": saved.default_server,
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
    bridge_caller: BridgeCaller,
) -> Tuple[int, Dict[str, Any]]:
    """Update an existing MCP server entry while preserving masked env vars."""
    try:
        server_id = mcp_registry.validate_server_id(server_id, field="id")
    except mcp_registry.RegistryValidationError as exc:
        return 400, {"error": "validation_error", "detail": str(exc)}
    if not isinstance(body, dict):
        return 400, {"error": "invalid_request"}

    with registry_lock:
        snap = load_registry_snapshot(registry_path)
        if server_id not in snap.servers:
            return 404, {"error": "not_found", "detail": f"Server '{server_id}' not found"}
        existing_spec = snap.servers[server_id]
        spec_dict, parse_err = extract_server_payload(body, existing_env=existing_spec.env)
        if parse_err is not None or spec_dict is None:
            return 400, {"error": "validation_error", "detail": parse_err}

        servers_map = {sid: sp.to_dict() for sid, sp in snap.servers.items()}
        servers_map[server_id] = spec_dict
        default_server = server_id if body.get("is_default") is True else snap.default_server
        payload = {
            "version": mcp_registry.SCHEMA_VERSION,
            "default_server": default_server,
            "servers": servers_map,
        }
        try:
            saved = mcp_registry.save_registry(payload, path=registry_path)
        except mcp_registry.RegistryError as exc:
            return 400, {"error": "validation_error", "detail": str(exc)}

    reload_info = trigger_bridge_reload(bridge_caller)
    updated_spec = saved.servers[server_id]
    return 200, {
        "ok": True,
        "server": serialize_server_spec(
            updated_spec,
            default_server=saved.default_server,
            proxy_port=proxy_port,
            public_host=public_host,
        ),
        "default_server": saved.default_server,
        "reload": reload_info,
    }


def delete_server(
    server_id: str,
    *,
    registry_path: str,
    registry_lock: threading.RLock,
    bridge_caller: BridgeCaller,
) -> Tuple[int, Dict[str, Any]]:
    """Delete an MCP server entry if at least one enabled server remains."""
    with registry_lock:
        snap = load_registry_snapshot(registry_path)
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

        payload = {
            "version": mcp_registry.SCHEMA_VERSION,
            "default_server": default_server,
            "servers": servers_map,
        }
        try:
            saved = mcp_registry.save_registry(payload, path=registry_path)
        except mcp_registry.RegistryError as exc:
            return 400, {"error": "validation_error", "detail": str(exc)}

    reload_info = trigger_bridge_reload(bridge_caller)
    return 200, {
        "ok": True,
        "deleted": server_id,
        "default_server": saved.default_server,
        "reload": reload_info,
    }


def _resolve_import_default(
    body: Mapping[str, Any],
    mode: str,
    existing_default: Optional[str],
    merged_servers: Mapping[str, Dict[str, Any]],
) -> str:
    chosen_default = body.get("default_server")
    if chosen_default and chosen_default in merged_servers:
        return str(chosen_default)
    if (
        mode == "merge"
        and existing_default
        and existing_default in merged_servers
        and merged_servers[existing_default].get("enabled", True)
    ):
        return existing_default
    enabled_ids = [sid for sid, sp in merged_servers.items() if sp.get("enabled", True)]
    return enabled_ids[0] if enabled_ids else next(iter(merged_servers))


def _apply_import_locked(
    body: Mapping[str, Any],
    mode: str,
    dry_run: bool,
    imported_servers: Mapping[str, Dict[str, Any]],
    registry_path: str,
) -> Tuple[Optional[mcp_registry.RegistrySnapshot], List[str], Optional[str]]:
    merged_servers: Dict[str, Dict[str, Any]] = {}
    existing_default: Optional[str] = None
    conflicts: List[str] = []

    if os.path.exists(registry_path):
        existing_snap = load_registry_snapshot(registry_path)
        existing_default = existing_snap.default_server
        conflicts = [sid for sid in imported_servers if sid in existing_snap.servers]
        if mode == "merge":
            for sid, sp in existing_snap.servers.items():
                merged_servers[sid] = sp.to_dict()

    merged_servers.update(imported_servers)
    default_server = _resolve_import_default(body, mode, existing_default, merged_servers)
    final_payload = {
        "version": mcp_registry.SCHEMA_VERSION,
        "default_server": default_server,
        "servers": merged_servers,
    }
    try:
        snapshot = mcp_registry.validate_registry_data(final_payload, source_path=registry_path)
        if not dry_run:
            snapshot = mcp_registry.save_registry(snapshot, path=registry_path)
        return snapshot, conflicts, None
    except mcp_registry.RegistryError as exc:
        return None, conflicts, str(exc)


def import_servers(
    body: Any,
    *,
    registry_path: str,
    registry_lock: threading.RLock,
    bridge_caller: BridgeCaller,
) -> Tuple[int, Dict[str, Any]]:
    """Bulk-import mcpServers JSON with merge/replace and dry-run support."""
    if not isinstance(body, dict):
        return 400, {"error": "invalid_request"}
    mode = str(body.get("mode", "merge")).strip().lower()
    if mode not in ("merge", "replace"):
        return 400, {"error": "invalid_mode", "detail": "mode must be 'merge' or 'replace'"}
    dry_run = bool(body.get("dry_run", False))

    raw_config = body.get("config") if "config" in body else body
    if isinstance(raw_config, str):
        try:
            raw_config = json.loads(raw_config)
        except ValueError as exc:
            return 400, {"error": "invalid_json", "detail": str(exc)}

    try:
        imported_servers, renamed_ids = mcp_registry.parse_mcp_servers_config(raw_config)
    except mcp_registry.RegistryError as exc:
        return 400, {"error": "validation_error", "detail": str(exc)}

    with registry_lock:
        snapshot, conflicts, save_err = _apply_import_locked(
            body, mode, dry_run, imported_servers, registry_path
        )
    if save_err is not None or snapshot is None:
        return 400, {"error": "validation_error", "detail": save_err}

    reload_info = None if dry_run else trigger_bridge_reload(bridge_caller)
    return 200, {
        "ok": True,
        "dry_run": dry_run,
        "mode": mode,
        "imported_ids": list(imported_servers.keys()),
        "renamed_ids": renamed_ids,
        "conflicts": conflicts,
        "default_server": snapshot.default_server,
        "total_servers": len(snapshot.servers),
        "reload": reload_info,
    }


def reload_servers(bridge_caller: BridgeCaller) -> Tuple[int, Dict[str, Any]]:
    """Trigger manual Bridge reload and return appropriate HTTP status."""
    reload_info = trigger_bridge_reload(bridge_caller)
    if reload_info.get("reloaded"):
        status = 200
    elif not reload_info.get("bridge_reachable"):
        status = 503
    else:
        status = 502
    return status, reload_info
