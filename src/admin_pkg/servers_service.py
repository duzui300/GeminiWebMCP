"""MCP server registry CRUD, preflight validation, diffs, bundles, snippets, and bridge reload."""

from __future__ import annotations

import json
import os
import re
import threading
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

import registry as mcp_registry

MASKED_ENV_PLACEHOLDER = "••••••••"
ACCEPTED_MASKED_PLACEHOLDERS = frozenset({MASKED_ENV_PLACEHOLDER, "[MASKED]", "***"})

BridgeCaller = Callable[..., Tuple[Optional[int], Any, Optional[str]]]

_ERR_SERVER_FIELD_RE = re.compile(r"^(?:servers|mcpServers)\.([^.:]+)\.([^:]+):\s*(.*)$")
_ERR_SERVER_BRACKET_RE = re.compile(r"^(?:servers|mcpServers)\['([^']+)'\]\.?([^:]*):\s*(.*)$")
_ERR_BUNDLE_FIELD_RE = re.compile(r"^bundles\.([^.:]+)\.?([^:]*):\s*(.*)$")
_ERR_SIMPLE_FIELD_RE = re.compile(r"^([a-zA-Z0-9_.\[\]'-]+):\s*(.*)$")


def load_registry_snapshot(registry_path: str) -> mcp_registry.RegistrySnapshot:
    """Load the current MCP server registry snapshot from disk."""
    return mcp_registry.load_registry(path=registry_path)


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

    structured: List[Dict[str, Any]] = []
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
    return structured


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
) -> Dict[str, Any]:
    """Serialize a BundleSpec for API responses."""
    endpoint_path = f"/mcp/{bundle.id}"
    local_url = f"http://127.0.0.1:{proxy_port}{endpoint_path}"
    public_url = f"https://{public_host}{endpoint_path}" if public_host else ""
    subdomain_url = _compute_subdomain_url(bundle.id, public_base_domain)
    return {
        "id": bundle.id,
        "servers": list(bundle.servers),
        "description": bundle.description,
        "scopes": list(bundle.auth.scopes) if bundle.auth is not None else [],
        "tools": {sid: cfg.to_dict() for sid, cfg in bundle.tools.items()},
        "endpoint_path": endpoint_path,
        "local_url": local_url,
        "public_url": public_url,
        "subdomain_url": subdomain_url,
    }


def _parse_pool_config(
    body: Mapping[str, Any],
    *,
    server_id: Optional[str] = None,
) -> Tuple[Optional[Dict[str, Any]], List[Dict[str, Any]]]:
    """Extract and validate pool_size, idle_ttl, isolation, and recycle_on_close fields."""
    errors: List[Dict[str, Any]] = []
    pool_size = body.get("pool_size")
    idle_ttl = body.get("idle_ttl")
    isolation = body.get("session_isolation") if "session_isolation" in body else body.get("isolation")
    recycle_on_close = body.get("recycle_on_close")

    if isinstance(body.get("pool"), dict):
        raw_pool = body["pool"]
        pool_size = raw_pool.get("pool_size", pool_size)
        idle_ttl = raw_pool.get("idle_ttl", idle_ttl)
        if "isolation" in raw_pool:
            isolation = raw_pool.get("isolation")
        elif "session_isolation" in raw_pool:
            isolation = raw_pool.get("session_isolation")
        if "recycle_on_close" in raw_pool:
            recycle_on_close = raw_pool.get("recycle_on_close")

    pool_obj: Dict[str, Any] = {}
    if pool_size is not None and str(pool_size).strip() != "":
        if isinstance(pool_size, bool):
            errors.append(_make_error_item("pool_size", "pool_size must be an integer >= 1", server_id=server_id))
        else:
            try:
                ps_int = int(pool_size)
                if ps_int < 1:
                    errors.append(_make_error_item("pool_size", "pool_size must be an integer >= 1", server_id=server_id))
                else:
                    pool_obj["pool_size"] = ps_int
            except (TypeError, ValueError):
                errors.append(_make_error_item("pool_size", "pool_size must be an integer >= 1", server_id=server_id))

    if idle_ttl is not None and str(idle_ttl).strip() != "":
        if isinstance(idle_ttl, bool):
            errors.append(_make_error_item("idle_ttl", "idle_ttl must be a number >= 0", server_id=server_id))
        else:
            try:
                ttl_float = float(idle_ttl)
                if ttl_float < 0.0:
                    errors.append(_make_error_item("idle_ttl", "idle_ttl must be a number >= 0", server_id=server_id))
                else:
                    pool_obj["idle_ttl"] = ttl_float
            except (TypeError, ValueError):
                errors.append(_make_error_item("idle_ttl", "idle_ttl must be a number >= 0", server_id=server_id))

    if isolation is not None and str(isolation).strip() != "":
        iso_str = str(isolation).strip().lower()
        if iso_str not in mcp_registry.POOL_ISOLATION_MODES:
            errors.append(
                _make_error_item(
                    "session_isolation",
                    f"session_isolation must be one of {sorted(mcp_registry.POOL_ISOLATION_MODES)}",
                    server_id=server_id,
                )
            )
        else:
            pool_obj["isolation"] = iso_str

    if recycle_on_close is not None:
        if not isinstance(recycle_on_close, bool):
            errors.append(
                _make_error_item(
                    "recycle_on_close",
                    "recycle_on_close must be a boolean",
                    server_id=server_id,
                )
            )
        else:
            pool_obj["recycle_on_close"] = recycle_on_close

    if errors:
        return None, errors
    return pool_obj, []


def _parse_pattern_list(raw: Any, field: str, server_id: Optional[str]) -> Tuple[Optional[List[str]], Optional[Dict[str, Any]]]:
    if raw is None:
        return [], None
    if isinstance(raw, str):
        parts = [p.strip() for p in re.split(r"[\n,]+", raw) if p.strip()]
        return parts, None
    if isinstance(raw, list):
        out: List[str] = []
        for item in raw:
            if not isinstance(item, str) or not item.strip() or "\x00" in item:
                return None, _make_error_item(field, f"{field} must be a list of non-empty pattern strings", server_id=server_id)
            out.append(item.strip())
        return out, None
    return None, _make_error_item(field, f"{field} must be a list of pattern strings", server_id=server_id)


def _parse_tools_config(
    body: Mapping[str, Any],
    *,
    server_id: Optional[str] = None,
) -> Tuple[Optional[Dict[str, Any]], List[Dict[str, Any]]]:
    errors: List[Dict[str, Any]] = []
    raw_tools = body.get("tools")
    if raw_tools is not None and not isinstance(raw_tools, dict):
        return None, [_make_error_item("tools", "tools must be an object", server_id=server_id)]

    tools_dict = raw_tools if isinstance(raw_tools, dict) else {}

    raw_allow = body.get("include_tools") if "include_tools" in body else tools_dict.get("allow")
    raw_deny = body.get("exclude_tools") if "exclude_tools" in body else tools_dict.get("deny")
    raw_prefix = body.get("tool_prefix") if "tool_prefix" in body else tools_dict.get("prefix")

    allow_list, allow_err = _parse_pattern_list(raw_allow, "include_tools", server_id)
    if allow_err:
        errors.append(allow_err)

    deny_list, deny_err = _parse_pattern_list(raw_deny, "exclude_tools", server_id)
    if deny_err:
        errors.append(deny_err)

    prefix_val: Optional[str] = None
    if raw_prefix is not None:
        if not isinstance(raw_prefix, str):
            errors.append(_make_error_item("tool_prefix", "tool_prefix must be a string", server_id=server_id))
        else:
            stripped = raw_prefix.strip()
            if stripped:
                if not mcp_registry.TOOL_PREFIX_RE.match(stripped):
                    errors.append(
                        _make_error_item(
                            "tool_prefix",
                            "tool_prefix must be 1-64 printable ASCII characters with no whitespace",
                            server_id=server_id,
                            code="invalid_format",
                        )
                    )
                else:
                    prefix_val = stripped

    if errors:
        return None, errors

    result: Dict[str, Any] = {}
    if allow_list:
        result["allow"] = allow_list
    if deny_list:
        result["deny"] = deny_list
    if prefix_val is not None:
        result["prefix"] = prefix_val
    return (result if result else None), []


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


def extract_server_payload_detailed(
    body: Mapping[str, Any],
    *,
    existing_env: Optional[Mapping[str, str]] = None,
    server_id: Optional[str] = None,
) -> Tuple[Optional[Dict[str, Any]], List[Dict[str, Any]]]:
    """Validate and normalize a server create/update payload, returning structured errors."""
    errors: List[Dict[str, Any]] = []

    command = body.get("command")
    if not isinstance(command, str) or not command.strip():
        errors.append(_make_error_item("command", "command must be a non-empty string", server_id=server_id))
        cmd_clean = ""
    else:
        cmd_clean = command.strip()

    raw_args = body.get("args", [])
    args_list: List[str] = []
    if isinstance(raw_args, str):
        args_list = [a for a in raw_args.splitlines() if a.strip()]
    elif isinstance(raw_args, list):
        args_list = [str(a) for a in raw_args]
    else:
        errors.append(_make_error_item("args", "args must be a list of strings", server_id=server_id))

    cwd_val = body.get("cwd")
    if isinstance(cwd_val, str):
        cwd_val = cwd_val.strip() or None
    elif cwd_val is not None:
        errors.append(_make_error_item("cwd", "cwd must be a string or null", server_id=server_id))
        cwd_val = None

    enabled = body.get("enabled", True)
    if not isinstance(enabled, bool):
        errors.append(_make_error_item("enabled", "enabled must be a boolean", server_id=server_id))
        enabled = True

    description = body.get("description", "")
    if not isinstance(description, str):
        errors.append(_make_error_item("description", "description must be a string", server_id=server_id))
        description = ""

    host_alias_raw = body.get("host_alias")
    host_alias: Optional[str] = None
    if host_alias_raw is not None:
        if not isinstance(host_alias_raw, str):
            errors.append(_make_error_item("host_alias", "host_alias must be a string or null", server_id=server_id))
        else:
            stripped_alias = host_alias_raw.strip().lower()
            if stripped_alias:
                if not mcp_registry.HOST_ALIAS_RE.match(stripped_alias):
                    errors.append(
                        _make_error_item(
                            "host_alias",
                            "host_alias must be a lowercase RFC 1123 DNS label (e.g. 'github' or 'dev-tools')",
                            server_id=server_id,
                            code="invalid_format",
                        )
                    )
                elif stripped_alias in mcp_registry.RESERVED_SERVER_IDS:
                    errors.append(
                        _make_error_item(
                            "host_alias",
                            f"host_alias '{stripped_alias}' is a reserved identifier",
                            server_id=server_id,
                            code="reserved_id",
                        )
                    )
                else:
                    host_alias = stripped_alias

    pool_obj, pool_errs = _parse_pool_config(body, server_id=server_id)
    errors.extend(pool_errs)

    tools_obj, tools_errs = _parse_tools_config(body, server_id=server_id)
    errors.extend(tools_errs)

    new_env, env_err = _merge_env_entries(body, dict(existing_env or {}))
    if env_err is not None or new_env is None:
        errors.append(_make_error_item("env", env_err or "invalid env", server_id=server_id))
        new_env = {}

    if errors:
        return None, errors

    spec_dict: Dict[str, Any] = {
        "command": cmd_clean,
        "args": args_list,
        "env": new_env,
        "cwd": cwd_val,
        "enabled": enabled,
        "description": description,
    }
    if pool_obj:
        spec_dict["pool"] = pool_obj
    if tools_obj:
        spec_dict["tools"] = tools_obj
    if host_alias is not None:
        spec_dict["host_alias"] = host_alias
    if isinstance(body.get("scopes"), list) and body["scopes"]:
        spec_dict["auth"] = {"scopes": body["scopes"]}
    elif isinstance(body.get("auth"), dict):
        spec_dict["auth"] = body["auth"]
    return spec_dict, []


def extract_server_payload(
    body: Mapping[str, Any],
    *,
    existing_env: Optional[Mapping[str, str]] = None,
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Validate and normalize a server create/update payload (backwards-compatible wrapper)."""
    spec_dict, errs = extract_server_payload_detailed(body, existing_env=existing_env)
    if errs:
        return None, errs[0]["message"]
    return spec_dict, None


def _build_registry_payload(
    snap: Optional[mcp_registry.RegistrySnapshot],
    *,
    servers_map: Mapping[str, Dict[str, Any]],
    default_server: str,
    bundles_map: Optional[Mapping[str, Dict[str, Any]]] = None,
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
    public_base_domain: str = "",
) -> Tuple[int, Dict[str, Any]]:
    """List all configured MCP servers, bundles, and Gemini Web connect metadata."""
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
            public_base_domain=public_base_domain,
        )
        for spec in snap.list_servers()
    ]
    bundles = [
        serialize_bundle_spec(
            bundle,
            proxy_port=proxy_port,
            public_host=public_host,
            public_base_domain=public_base_domain,
        )
        for bundle in snap.list_bundles()
    ]
    clean_host = str(public_host or "").strip().lower().rstrip(".")
    clean_base = str(public_base_domain or "").strip().lower().rstrip(".")
    enabled_count = len(snap.list_enabled_servers())
    return 200, {
        "default_server": snap.default_server,
        "synthetic": snap.synthetic,
        "registry_path": snap.source_path,
        "public_host": clean_host,
        "public_base_domain": clean_base,
        "aggregate_mode": snap.aggregate_mode or mcp_registry.DEFAULT_AGGREGATE_MODE,
        "aggregated_endpoint_path": "/mcp",
        "aggregated_local_url": f"http://127.0.0.1:{proxy_port}/mcp",
        "aggregated_public_url": f"https://{clean_host}/mcp" if clean_host else "",
        "enabled_count": enabled_count,
        "servers": servers,
        "bundles": bundles,
    }


def validate_server(
    body: Any,
    *,
    registry_path: str,
    registry_lock: threading.RLock,
) -> Tuple[int, Dict[str, Any]]:
    """Run schema + preflight checks for a single server payload without writing to disk."""
    if not isinstance(body, dict):
        err = _make_error_item("body", "Request body must be a JSON object", code="invalid_request")
        return 400, {"ok": False, "valid": False, "error": "invalid_request", "detail": err["message"], "errors": [err], "warnings": []}

    raw_id = body.get("id")
    is_edit = bool(body.get("is_edit", False))
    errors: List[Dict[str, Any]] = []
    server_id: Optional[str] = None
    try:
        server_id = mcp_registry.validate_server_id(raw_id, field="id")
    except mcp_registry.RegistryValidationError as exc:
        errors.extend(parse_validation_errors(exc, default_field="id"))

    with registry_lock:
        try:
            snap = load_registry_snapshot(registry_path)
        except mcp_registry.RegistryError:
            snap = None

    existing_env: Dict[str, str] = {}
    if snap is not None and server_id and server_id in snap.servers:
        existing_env = dict(snap.servers[server_id].env)
        if not is_edit and not snap.synthetic:
            errors.append(
                _make_error_item(
                    "id",
                    f"Server '{server_id}' already exists",
                    server_id=server_id,
                    code="already_exists",
                )
            )

    spec_dict, payload_errs = extract_server_payload_detailed(
        body,
        existing_env=existing_env if is_edit else None,
        server_id=server_id,
    )
    errors.extend(payload_errs)

    # Run preflight checks on command/cwd/env (even if some schema fields failed)
    raw_cmd = body.get("command") if isinstance(body.get("command"), str) else None
    raw_cwd = body.get("cwd") if isinstance(body.get("cwd"), str) else None
    preflight_env: Dict[str, Any] = {}
    if isinstance(body.get("env_entries"), list):
        for entry in body["env_entries"]:
            if isinstance(entry, dict):
                k = str(entry.get("key") or "").strip()
                v = entry.get("value")
                if k and isinstance(v, str) and not entry.get("keep"):
                    preflight_env[k] = v
    elif isinstance(body.get("env"), dict):
        preflight_env = {str(k): v for k, v in body["env"].items() if isinstance(v, str)}

    warnings = mcp_registry.preflight_server_spec(
        server_id or str(raw_id or "server"),
        raw_cmd,
        cwd=raw_cwd,
        env=preflight_env,
    )

    # Run full registry schema validation in memory if basic checks passed
    if not errors and spec_dict is not None and server_id is not None:
        servers_map = {sid: sp.to_dict() for sid, sp in snap.servers.items()} if snap else {}
        servers_map[server_id] = spec_dict
        default_server = snap.default_server if snap else server_id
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
            mcp_registry.validate_registry_data(payload, source_path=registry_path)
        except mcp_registry.RegistryValidationError as exc:
            errors.extend(parse_validation_errors(exc, default_server_id=server_id))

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
        snap = load_registry_snapshot(registry_path)
        servers_map = {sid: sp.to_dict() for sid, sp in snap.servers.items()}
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
        snap = load_registry_snapshot(registry_path)
        if server_id not in snap.servers:
            return 404, {"error": "not_found", "detail": f"Server '{server_id}' not found"}
        existing_spec = snap.servers[server_id]
        spec_dict, parse_errs = extract_server_payload_detailed(
            body, existing_env=existing_spec.env, server_id=server_id
        )
        if parse_errs or spec_dict is None:
            detail = parse_errs[0]["message"] if parse_errs else "Validation failed"
            return 400, {"error": "validation_error", "detail": detail, "errors": parse_errs}

        servers_map = {sid: sp.to_dict() for sid, sp in snap.servers.items()}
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

        # Clean up bundle references to the deleted server (dropping bundles left empty)
        cleaned_bundles: Dict[str, Dict[str, Any]] = {}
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


def _diff_server_fields(old_dict: Mapping[str, Any], new_dict: Mapping[str, Any]) -> List[str]:
    """Return sorted list of changed top-level field names (never exposes raw env values)."""
    keys = sorted(set(old_dict.keys()) | set(new_dict.keys()))
    changed: List[str] = []
    for k in keys:
        if old_dict.get(k) != new_dict.get(k):
            changed.append(k)
    return changed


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


def _compute_import_diff(
    existing_servers: Mapping[str, Dict[str, Any]],
    imported_servers: Mapping[str, Dict[str, Any]],
    merged_servers: Mapping[str, Dict[str, Any]],
) -> Tuple[List[str], List[Dict[str, Any]], List[str], List[str], List[str]]:
    added: List[str] = []
    overwritten: List[Dict[str, Any]] = []
    unchanged: List[str] = []
    conflicts: List[str] = []

    for sid, new_spec in imported_servers.items():
        if sid not in existing_servers:
            added.append(sid)
        else:
            conflicts.append(sid)
            changed = _diff_server_fields(existing_servers[sid], new_spec)
            if changed:
                overwritten.append({"id": sid, "changed_fields": changed})
            else:
                unchanged.append(sid)

    removed = [sid for sid in existing_servers if sid not in merged_servers]
    return added, overwritten, removed, unchanged, conflicts


def import_servers(
    body: Any,
    *,
    registry_path: str,
    registry_lock: threading.RLock,
    bridge_caller: BridgeCaller,
) -> Tuple[int, Dict[str, Any]]:
    """Bulk-import mcpServers JSON with preflight warnings, diffs, and replace guard."""
    if not isinstance(body, dict):
        err = _make_error_item("body", "Request body must be a JSON object", code="invalid_request")
        return 400, {"error": "invalid_request", "detail": err["message"], "errors": [err]}
    mode = str(body.get("mode", "merge")).strip().lower()
    if mode not in ("merge", "replace"):
        err = _make_error_item("mode", "mode must be 'merge' or 'replace'", code="invalid_mode")
        return 400, {"error": "invalid_mode", "detail": err["message"], "errors": [err]}
    dry_run = bool(body.get("dry_run", False))
    confirm_replace = body.get("confirm_replace") is True

    raw_config = body.get("config") if "config" in body else body
    if isinstance(raw_config, str):
        try:
            raw_config = json.loads(raw_config)
        except ValueError as exc:
            err = _make_error_item("config", f"Invalid JSON: {exc}", code="invalid_json")
            return 400, {"error": "invalid_json", "detail": str(exc), "errors": [err]}

    try:
        imported_servers, renamed_ids = mcp_registry.parse_mcp_servers_config(raw_config)
    except mcp_registry.RegistryError as exc:
        errs = parse_validation_errors(exc, default_field="mcpServers")
        return 400, {"error": "validation_error", "detail": str(exc), "errors": errs}

    warnings = mcp_registry.preflight_servers_map(imported_servers)

    with registry_lock:
        existing_snap: Optional[mcp_registry.RegistrySnapshot] = None
        existing_servers: Dict[str, Dict[str, Any]] = {}
        existing_default: Optional[str] = None
        merged_servers: Dict[str, Dict[str, Any]] = {}

        if os.path.exists(registry_path):
            existing_snap = load_registry_snapshot(registry_path)
            existing_default = existing_snap.default_server
            for sid, sp in existing_snap.servers.items():
                existing_servers[sid] = sp.to_dict()
            if mode == "merge":
                merged_servers.update(existing_servers)

        merged_servers.update(imported_servers)
        added, overwritten, removed, unchanged, conflicts = _compute_import_diff(
            existing_servers, imported_servers, merged_servers
        )
        default_server = _resolve_import_default(body, mode, existing_default, merged_servers)
        default_server_change = (
            {"from": existing_default, "to": default_server}
            if existing_default is not None and existing_default != default_server
            else None
        )

        # Preserve bundles whose members all remain in merged_servers
        preserved_bundles: Dict[str, Dict[str, Any]] = {}
        if existing_snap is not None and existing_snap.bundles:
            for bid, bundle in existing_snap.bundles.items():
                if all(m in merged_servers for m in bundle.servers) and bid not in merged_servers:
                    preserved_bundles[bid] = bundle.to_dict()

        final_payload = _build_registry_payload(
            existing_snap,
            servers_map=merged_servers,
            default_server=default_server,
            bundles_map=preserved_bundles,
        )
        try:
            snapshot = mcp_registry.validate_registry_data(final_payload, source_path=registry_path)
        except mcp_registry.RegistryError as exc:
            errs = parse_validation_errors(exc, default_field="mcpServers")
            return 400, {"error": "validation_error", "detail": str(exc), "errors": errs}

        # Enforce server-side replace confirmation guard
        if mode == "replace" and not dry_run and removed and not confirm_replace:
            return 409, {
                "error": "confirmation_required",
                "detail": (
                    f"Replacing the registry will remove {len(removed)} existing server(s): "
                    f"{', '.join(removed)}. Pass confirm_replace: true to confirm."
                ),
                "removed": removed,
                "added": added,
                "overwritten": overwritten,
                "unchanged": unchanged,
                "renamed_ids": renamed_ids,
                "warnings": warnings,
                "default_server_change": default_server_change,
            }

        if not dry_run:
            try:
                snapshot = mcp_registry.save_registry(snapshot, path=registry_path)
            except mcp_registry.RegistryError as exc:
                errs = parse_validation_errors(exc, default_field="mcpServers")
                return 400, {"error": "validation_error", "detail": str(exc), "errors": errs}

    reload_info = None if dry_run else trigger_bridge_reload(bridge_caller)
    return 200, {
        "ok": True,
        "dry_run": dry_run,
        "mode": mode,
        "imported_ids": list(imported_servers.keys()),
        "renamed_ids": renamed_ids,
        "conflicts": conflicts,
        "added": added,
        "overwritten": overwritten,
        "removed": removed,
        "unchanged": unchanged,
        "warnings": warnings,
        "default_server": snapshot.default_server,
        "default_server_change": default_server_change,
        "total_servers": len(snapshot.servers),
        "reload": reload_info,
    }


def get_server_snippets(
    server_id: str,
    *,
    registry_path: str,
    proxy_port: int,
    public_host: str,
    public_base_domain: str = "",
) -> Tuple[int, Dict[str, Any]]:
    """Return copy-ready client connection snippets for a registered server ID."""
    try:
        snap = load_registry_snapshot(registry_path)
    except mcp_registry.RegistryError as exc:
        return 500, {"error": "registry_error", "detail": str(exc)}
    spec = snap.get_server(server_id)
    if spec is None:
        return 404, {"error": "not_found", "detail": f"Server '{server_id}' not found"}
    snippets = mcp_registry.build_client_snippets(
        spec,
        public_host=public_host,
        proxy_port=proxy_port,
        is_default=(spec.id == snap.default_server),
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
) -> Tuple[int, Dict[str, Any]]:
    """List all configured virtual bundles."""
    try:
        snap = load_registry_snapshot(registry_path)
    except mcp_registry.RegistryError as exc:
        return 500, {"error": "registry_error", "detail": str(exc)}
    bundles = [
        serialize_bundle_spec(
            b,
            proxy_port=proxy_port,
            public_host=public_host,
            public_base_domain=public_base_domain,
        )
        for b in snap.list_bundles()
    ]
    return 200, {"bundles": bundles}


def _extract_bundle_payload(
    body: Mapping[str, Any],
    *,
    bundle_id: str,
) -> Tuple[Optional[Dict[str, Any]], List[Dict[str, Any]]]:
    errors: List[Dict[str, Any]] = []
    raw_servers = body.get("servers")
    if not isinstance(raw_servers, list) or len(raw_servers) == 0:
        errors.append(
            _make_error_item("servers", "Select at least one member server", server_id=bundle_id)
        )
        members: List[str] = []
    else:
        members = [str(s).strip() for s in raw_servers if isinstance(s, str) and s.strip()]
        if not members:
            errors.append(
                _make_error_item("servers", "Select at least one member server", server_id=bundle_id)
            )

    desc = body.get("description", "")
    if desc is None:
        desc = ""
    elif not isinstance(desc, str):
        errors.append(_make_error_item("description", "description must be a string", server_id=bundle_id))
        desc = ""

    if errors:
        return None, errors

    b_dict: Dict[str, Any] = {"servers": members}
    if desc.strip():
        b_dict["description"] = desc.strip()
    if isinstance(body.get("scopes"), list) and body["scopes"]:
        b_dict["auth"] = {"scopes": body["scopes"]}
    elif isinstance(body.get("auth"), dict):
        b_dict["auth"] = body["auth"]
    if isinstance(body.get("tools"), dict) and body["tools"]:
        b_dict["tools"] = body["tools"]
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
        snap = load_registry_snapshot(registry_path)
        if bundle_id in snap.servers:
            msg = f"Bundle ID '{bundle_id}' collides with an existing server ID"
            return 409, {"error": "already_exists", "detail": msg, "errors": [_make_error_item("id", msg, server_id=bundle_id, code="duplicate_value")]}
        if bundle_id in snap.bundles:
            msg = f"Bundle '{bundle_id}' already exists"
            return 409, {"error": "already_exists", "detail": msg, "errors": [_make_error_item("id", msg, server_id=bundle_id, code="already_exists")]}

        servers_map = {sid: sp.to_dict() for sid, sp in snap.servers.items()}
        bundles_map = {bid: b.to_dict() for bid, b in snap.bundles.items()}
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
    return 201, {
        "ok": True,
        "bundle": serialize_bundle_spec(
            saved.bundles[bundle_id],
            proxy_port=proxy_port,
            public_host=public_host,
            public_base_domain=public_base_domain,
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
) -> Tuple[int, Dict[str, Any]]:
    """Update an existing virtual bundle in mcp_servers.json and trigger Bridge reload."""
    try:
        bundle_id = mcp_registry.validate_server_id(bundle_id, field="id")
    except mcp_registry.RegistryValidationError as exc:
        errs = parse_validation_errors(exc, default_field="id")
        return 400, {"error": "validation_error", "detail": str(exc), "errors": errs}
    if not isinstance(body, dict):
        return 400, {"error": "invalid_request", "errors": [_make_error_item("body", "Invalid JSON object")]}

    b_dict, b_errs = _extract_bundle_payload(body, bundle_id=bundle_id)
    if b_errs or b_dict is None:
        return 400, {"error": "validation_error", "detail": b_errs[0]["message"], "errors": b_errs}

    with registry_lock:
        snap = load_registry_snapshot(registry_path)
        if bundle_id not in snap.bundles:
            return 404, {"error": "not_found", "detail": f"Bundle '{bundle_id}' not found"}
        servers_map = {sid: sp.to_dict() for sid, sp in snap.servers.items()}
        bundles_map = {bid: b.to_dict() for bid, b in snap.bundles.items()}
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
    return 200, {
        "ok": True,
        "bundle": serialize_bundle_spec(
            saved.bundles[bundle_id],
            proxy_port=proxy_port,
            public_host=public_host,
            public_base_domain=public_base_domain,
        ),
        "reload": reload_info,
    }


def delete_bundle(
    bundle_id: str,
    *,
    registry_path: str,
    registry_lock: threading.RLock,
    bridge_caller: BridgeCaller,
) -> Tuple[int, Dict[str, Any]]:
    """Delete a virtual bundle from mcp_servers.json and trigger Bridge reload."""
    with registry_lock:
        snap = load_registry_snapshot(registry_path)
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
        status = 200
    elif not reload_info.get("bridge_reachable"):
        status = 503
    else:
        status = 502
    return status, reload_info
