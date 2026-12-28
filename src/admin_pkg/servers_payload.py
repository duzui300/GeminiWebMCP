"""Server payload parsing and validation helpers for admin servers API."""

from __future__ import annotations

import re
from typing import Any, Dict, List, Mapping, Optional, Tuple

import registry as mcp_registry
from common.types import ApiErrorItem

from .servers_serializers import (
    ACCEPTED_MASKED_PLACEHOLDERS,
    _make_error_item,
)

def _parse_pool_size_field(
    raw: Any, *, server_id: Optional[str], errors: List[ApiErrorItem]
) -> Optional[int]:
    if raw is None or str(raw).strip() == "":
        return None
    if isinstance(raw, bool):
        errors.append(_make_error_item("pool_size", "pool_size must be an integer >= 1", server_id=server_id))
        return None
    try:
        val = int(raw)
    except (TypeError, ValueError):
        errors.append(_make_error_item("pool_size", "pool_size must be an integer >= 1", server_id=server_id))
        return None
    if val < 1:
        errors.append(_make_error_item("pool_size", "pool_size must be an integer >= 1", server_id=server_id))
        return None
    return val


def _parse_idle_ttl_field(
    raw: Any, *, server_id: Optional[str], errors: List[ApiErrorItem]
) -> Optional[float]:
    if raw is None or str(raw).strip() == "":
        return None
    if isinstance(raw, bool):
        errors.append(_make_error_item("idle_ttl", "idle_ttl must be a number >= 0", server_id=server_id))
        return None
    try:
        val = float(raw)
    except (TypeError, ValueError):
        errors.append(_make_error_item("idle_ttl", "idle_ttl must be a number >= 0", server_id=server_id))
        return None
    if val < 0.0:
        errors.append(_make_error_item("idle_ttl", "idle_ttl must be a number >= 0", server_id=server_id))
        return None
    return val


def _parse_isolation_field(
    raw: Any, *, server_id: Optional[str], errors: List[ApiErrorItem]
) -> Optional[str]:
    if raw is None or str(raw).strip() == "":
        return None
    iso_str = str(raw).strip().lower()
    if iso_str not in mcp_registry.POOL_ISOLATION_MODES:
        errors.append(
            _make_error_item(
                "session_isolation",
                f"session_isolation must be one of {sorted(mcp_registry.POOL_ISOLATION_MODES)}",
                server_id=server_id,
            )
        )
        return None
    return iso_str


def _parse_recycle_field(
    raw: Any, *, server_id: Optional[str], errors: List[ApiErrorItem]
) -> Optional[bool]:
    if raw is None:
        return None
    if not isinstance(raw, bool):
        errors.append(_make_error_item("recycle_on_close", "recycle_on_close must be a boolean", server_id=server_id))
        return None
    return raw


def _extract_raw_pool_inputs(body: Mapping[str, Any]) -> Tuple[Dict[str, bool], Dict[str, Any]]:
    raw_pool_val = body.get("pool")
    raw_pool: Dict[str, Any] = raw_pool_val if isinstance(raw_pool_val, dict) else {}
    present = {
        "pool_size": "pool_size" in body or "pool_size" in raw_pool,
        "idle_ttl": "idle_ttl" in body or "idle_ttl" in raw_pool,
        "isolation": any(k in body or k in raw_pool for k in ("session_isolation", "isolation")),
        "recycle_on_close": "recycle_on_close" in body or "recycle_on_close" in raw_pool,
    }
    values: Dict[str, Any] = {
        "pool_size": raw_pool.get("pool_size", body.get("pool_size")),
        "idle_ttl": raw_pool.get("idle_ttl", body.get("idle_ttl")),
        "isolation": body.get("session_isolation") if "session_isolation" in body else body.get("isolation"),
        "recycle_on_close": raw_pool.get("recycle_on_close", body.get("recycle_on_close")),
    }
    if "isolation" in raw_pool:
        values["isolation"] = raw_pool.get("isolation")
    elif "session_isolation" in raw_pool:
        values["isolation"] = raw_pool.get("session_isolation")
    return present, values


def _parse_pool_config(
    body: Mapping[str, Any],
    *,
    server_id: Optional[str] = None,
    existing_pool: Optional[mcp_registry.PoolConfig] = None,
) -> Tuple[Optional[Dict[str, Any]], List[ApiErrorItem]]:
    """Extract and validate pool_size, idle_ttl, isolation, and recycle_on_close fields."""
    errors: List[ApiErrorItem] = []
    present, raw = _extract_raw_pool_inputs(body)
    pool_obj: Dict[str, Any] = {}

    if present["pool_size"]:
        ps = _parse_pool_size_field(raw["pool_size"], server_id=server_id, errors=errors)
        if ps is not None:
            pool_obj["pool_size"] = ps
    elif existing_pool is not None:
        pool_obj["pool_size"] = existing_pool.pool_size

    if present["idle_ttl"]:
        ttl = _parse_idle_ttl_field(raw["idle_ttl"], server_id=server_id, errors=errors)
        if ttl is not None:
            pool_obj["idle_ttl"] = ttl
    elif existing_pool is not None:
        pool_obj["idle_ttl"] = existing_pool.idle_ttl

    if present["isolation"]:
        iso = _parse_isolation_field(raw["isolation"], server_id=server_id, errors=errors)
        if iso is not None:
            pool_obj["isolation"] = iso
    elif existing_pool is not None:
        pool_obj["isolation"] = existing_pool.isolation

    if present["recycle_on_close"]:
        rec = _parse_recycle_field(raw["recycle_on_close"], server_id=server_id, errors=errors)
        if rec is not None:
            pool_obj["recycle_on_close"] = rec
    elif existing_pool is not None:
        pool_obj["recycle_on_close"] = existing_pool.recycle_on_close

    if errors:
        return None, errors
    return pool_obj, []


def _parse_pattern_list(raw: Any, field: str, server_id: Optional[str]) -> Tuple[Optional[List[str]], Optional[ApiErrorItem]]:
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


def _resolve_tool_pattern_field(
    body: Mapping[str, Any],
    tools_dict: Mapping[str, Any],
    *,
    body_key: str,
    tools_key: str,
    has_tools_obj: bool,
    existing_vals: Optional[List[str]],
    server_id: Optional[str],
    errors: List[ApiErrorItem],
) -> List[str]:
    if body_key in body or tools_key in tools_dict:
        raw = body.get(body_key) if body_key in body else tools_dict.get(tools_key)
        parsed, err = _parse_pattern_list(raw, body_key, server_id)
        if err:
            errors.append(err)
            return []
        return parsed or []
    if not has_tools_obj and existing_vals is not None:
        return list(existing_vals)
    return []


def _parse_tool_prefix_field(
    raw_prefix: Any, *, server_id: Optional[str], errors: List[ApiErrorItem]
) -> Optional[str]:
    if raw_prefix is None:
        return None
    if not isinstance(raw_prefix, str):
        errors.append(_make_error_item("tool_prefix", "tool_prefix must be a string", server_id=server_id))
        return None
    stripped = raw_prefix.strip()
    if not stripped:
        return None
    if not mcp_registry.TOOL_PREFIX_RE.match(stripped):
        errors.append(
            _make_error_item(
                "tool_prefix",
                "tool_prefix must be 1-64 printable ASCII characters with no whitespace",
                server_id=server_id,
                code="invalid_format",
            )
        )
        return None
    return stripped


def _has_any_tools_input(body: Mapping[str, Any], tools_dict: Mapping[str, Any]) -> bool:
    if "tools" in body:
        return True
    for k in ("include_tools", "exclude_tools", "tool_prefix"):
        if k in body:
            return True
    for k in ("allow", "deny", "prefix"):
        if k in tools_dict:
            return True
    return False


def _parse_tools_config(
    body: Mapping[str, Any],
    *,
    server_id: Optional[str] = None,
    existing_tools: Optional[mcp_registry.ToolFilterConfig] = None,
) -> Tuple[Optional[Dict[str, Any]], List[ApiErrorItem]]:
    errors: List[ApiErrorItem] = []
    has_tools_obj = "tools" in body
    raw_tools = body.get("tools")
    if raw_tools is not None and not isinstance(raw_tools, dict):
        return None, [_make_error_item("tools", "tools must be an object", server_id=server_id)]

    tools_dict: Dict[str, Any] = raw_tools if isinstance(raw_tools, dict) else {}
    if not _has_any_tools_input(body, tools_dict):
        if existing_tools is not None:
            preserved: Dict[str, Any] = dict(existing_tools.to_dict())
            return (preserved if preserved else None), []
        return None, []

    existing_allow = list(existing_tools.allow) if existing_tools is not None else None
    existing_deny = list(existing_tools.deny) if existing_tools is not None else None
    allow_list = _resolve_tool_pattern_field(
        body, tools_dict, body_key="include_tools", tools_key="allow",
        has_tools_obj=has_tools_obj, existing_vals=existing_allow, server_id=server_id, errors=errors,
    )
    deny_list = _resolve_tool_pattern_field(
        body, tools_dict, body_key="exclude_tools", tools_key="deny",
        has_tools_obj=has_tools_obj, existing_vals=existing_deny, server_id=server_id, errors=errors,
    )
    prefix_val: Optional[str] = None
    if "tool_prefix" in body or "prefix" in tools_dict:
        raw_prefix = body.get("tool_prefix") if "tool_prefix" in body else tools_dict.get("prefix")
        prefix_val = _parse_tool_prefix_field(raw_prefix, server_id=server_id, errors=errors)
    elif not has_tools_obj and existing_tools is not None:
        prefix_val = existing_tools.prefix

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


def _resolve_preserved_env_secret(
    key: str, orig_key: str, prev_env: Mapping[str, str]
) -> Tuple[Optional[str], Optional[str]]:
    """Resolve a masked/kept env value from ``prev_env``, guarding unknown keys."""
    lookup_key = orig_key or key
    if lookup_key in prev_env:
        return prev_env[lookup_key], None
    return None, f"Cannot preserve masked secret for unknown env key '{lookup_key}'; provide a new value."


def _merge_env_entry_list(
    entries: List[Any], prev_env: Mapping[str, str]
) -> Tuple[Optional[Dict[str, str]], Optional[str]]:
    new_env: Dict[str, str] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        k = str(entry.get("key") or "").strip()
        if not k:
            continue
        val = entry.get("value")
        wants_keep = bool(entry.get("keep", False)) or (
            isinstance(val, str) and val in ACCEPTED_MASKED_PLACEHOLDERS
        )
        if wants_keep:
            orig_key = str(entry.get("original_key") or entry.get("prev_key") or "").strip()
            resolved, err = _resolve_preserved_env_secret(k, orig_key, prev_env)
            if err is not None or resolved is None:
                return None, err
            new_env[k] = resolved
        else:
            new_env[k] = val if isinstance(val, str) else ""
    return new_env, None


def _merge_env_dict_value(
    key: str, val: Any, prev_env: Mapping[str, str]
) -> Tuple[Optional[str], Optional[str]]:
    if isinstance(val, dict):
        val_field = val.get("value")
        wants_keep = bool(val.get("keep") or val.get("masked")) or (
            isinstance(val_field, str) and val_field in ACCEPTED_MASKED_PLACEHOLDERS
        )
        if wants_keep:
            orig_key = str(val.get("original_key") or val.get("prev_key") or "").strip()
            return _resolve_preserved_env_secret(key, orig_key, prev_env)
        if isinstance(val_field, str):
            return val_field, None
        return None, f"env.{key} value must be a string"
    if isinstance(val, str):
        if val in ACCEPTED_MASKED_PLACEHOLDERS:
            return _resolve_preserved_env_secret(key, "", prev_env)
        return val, None
    return None, f"env.{key} value must be a string"


def _merge_env_entries(
    body: Mapping[str, Any],
    prev_env: Mapping[str, str],
) -> Tuple[Optional[Dict[str, str]], Optional[str]]:
    """Merge env variables, preserving unchanged masked secrets and guarding key renames."""
    if "env_entries" in body and isinstance(body["env_entries"], list):
        return _merge_env_entry_list(body["env_entries"], prev_env)
    if "env" not in body:
        return dict(prev_env), None

    raw_env = body["env"]
    if raw_env is None:
        return {}, None
    if not isinstance(raw_env, dict):
        return None, "env must be an object mapping strings to strings"
    new_env: Dict[str, str] = {}
    for raw_k, v in raw_env.items():
        if not isinstance(raw_k, str) or not raw_k.strip():
            continue
        k = raw_k.strip()
        resolved, err = _merge_env_dict_value(k, v, prev_env)
        if err is not None or resolved is None:
            return None, err
        new_env[k] = resolved
    return new_env, None


def _parse_command_field(
    body: Mapping[str, Any],
    existing_spec: Optional[mcp_registry.ServerSpec],
    server_id: Optional[str],
    errors: List[ApiErrorItem],
) -> str:
    if "command" in body or existing_spec is None:
        command = body.get("command")
        if not isinstance(command, str) or not command.strip():
            errors.append(_make_error_item("command", "command must be a non-empty string", server_id=server_id))
            return ""
        return command.strip()
    return existing_spec.command


def _parse_args_field(
    body: Mapping[str, Any],
    existing_spec: Optional[mcp_registry.ServerSpec],
    server_id: Optional[str],
    errors: List[ApiErrorItem],
) -> List[str]:
    if "args" not in body:
        return list(existing_spec.args) if existing_spec is not None else []
    raw_args = body.get("args", [])
    if isinstance(raw_args, str):
        return [a for a in raw_args.splitlines() if a.strip()]
    if isinstance(raw_args, list):
        return [str(a) for a in raw_args]
    errors.append(_make_error_item("args", "args must be a list of strings", server_id=server_id))
    return []


def _parse_cwd_field(
    body: Mapping[str, Any],
    existing_spec: Optional[mcp_registry.ServerSpec],
    server_id: Optional[str],
    errors: List[ApiErrorItem],
) -> Optional[str]:
    if "cwd" not in body:
        return existing_spec.cwd if existing_spec is not None else None
    cwd_val = body.get("cwd")
    if isinstance(cwd_val, str):
        return cwd_val.strip() or None
    if cwd_val is not None:
        errors.append(_make_error_item("cwd", "cwd must be a string or null", server_id=server_id))
    return None


def _parse_host_alias_field(
    body: Mapping[str, Any],
    existing_spec: Optional[mcp_registry.ServerSpec],
    server_id: Optional[str],
    errors: List[ApiErrorItem],
) -> Optional[str]:
    if "host_alias" not in body:
        return existing_spec.host_alias if existing_spec is not None else None
    host_alias_raw = body.get("host_alias")
    if host_alias_raw is None:
        return None
    if not isinstance(host_alias_raw, str):
        errors.append(_make_error_item("host_alias", "host_alias must be a string or null", server_id=server_id))
        return None
    stripped_alias = host_alias_raw.strip().lower()
    if not stripped_alias:
        return None
    alias_errs: List[str] = []
    validated = mcp_registry.validate_host_alias(stripped_alias, "server", alias_errs)
    if alias_errs:
        err_msg = alias_errs[0].split(": ", 1)[-1]
        code = "reserved_id" if "reserved" in err_msg else "invalid_format"
        errors.append(_make_error_item("host_alias", f"host_alias {err_msg}", server_id=server_id, code=code))
        return None
    return validated


def _resolve_server_auth(
    body: Mapping[str, Any], existing_spec: Optional[mcp_registry.ServerSpec]
) -> Optional[Dict[str, Any]]:
    if "scopes" in body or "auth" in body:
        if isinstance(body.get("scopes"), list) and body["scopes"]:
            return {"scopes": body["scopes"]}
        if isinstance(body.get("auth"), dict):
            return dict(body["auth"])
        return None
    if existing_spec is not None:
        return dict(existing_spec.auth.to_dict())
    return None


def extract_server_payload_detailed(
    body: Mapping[str, Any],
    *,
    existing_env: Optional[Mapping[str, str]] = None,
    existing_spec: Optional[mcp_registry.ServerSpec] = None,
    server_id: Optional[str] = None,
) -> Tuple[Optional[Dict[str, Any]], List[ApiErrorItem]]:
    """Validate and normalize a server create/update payload, preserving omitted fields on edit."""
    errors: List[ApiErrorItem] = []
    cmd_clean = _parse_command_field(body, existing_spec, server_id, errors)
    args_list = _parse_args_field(body, existing_spec, server_id, errors)
    cwd_val = _parse_cwd_field(body, existing_spec, server_id, errors)

    if "enabled" in body:
        enabled = body.get("enabled", True)
        if not isinstance(enabled, bool):
            errors.append(_make_error_item("enabled", "enabled must be a boolean", server_id=server_id))
            enabled = True
    else:
        enabled = existing_spec.enabled if existing_spec is not None else True

    if "description" in body:
        description = body.get("description", "")
        if not isinstance(description, str):
            errors.append(_make_error_item("description", "description must be a string", server_id=server_id))
            description = ""
    else:
        description = existing_spec.description if existing_spec is not None else ""

    host_alias = _parse_host_alias_field(body, existing_spec, server_id, errors)
    pool_obj, pool_errs = _parse_pool_config(
        body, server_id=server_id, existing_pool=existing_spec.pool if existing_spec is not None else None
    )
    errors.extend(pool_errs)
    tools_obj, tools_errs = _parse_tools_config(
        body, server_id=server_id, existing_tools=existing_spec.tools if existing_spec is not None else None
    )
    errors.extend(tools_errs)

    base_env = (
        dict(existing_env) if existing_env is not None
        else (dict(existing_spec.env) if existing_spec is not None else {})
    )
    new_env, env_err = _merge_env_entries(body, base_env)
    if env_err is not None or new_env is None:
        errors.append(_make_error_item("env", env_err or "invalid env", server_id=server_id))
        new_env = {}

    if errors:
        return None, errors

    spec_dict: Dict[str, Any] = {
        "command": cmd_clean, "args": args_list, "env": new_env,
        "cwd": cwd_val, "enabled": enabled, "description": description,
    }
    if pool_obj:
        spec_dict["pool"] = pool_obj
    if tools_obj:
        spec_dict["tools"] = tools_obj
    if host_alias is not None:
        spec_dict["host_alias"] = host_alias
    auth_dict = _resolve_server_auth(body, existing_spec)
    if auth_dict is not None:
        spec_dict["auth"] = auth_dict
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




__all__ = [
    "_merge_env_entries",
    "_parse_pattern_list",
    "_parse_pool_config",
    "_parse_tools_config",
    "extract_server_payload",
    "extract_server_payload_detailed",
]
