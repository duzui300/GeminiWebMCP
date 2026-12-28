"""Server payload parsing and validation helpers for admin servers API."""

from __future__ import annotations

import re
from typing import Any, Dict, List, Mapping, Optional, Tuple

import registry as mcp_registry

from .servers_serializers import (
    ACCEPTED_MASKED_PLACEHOLDERS,
    _make_error_item,
)

def _parse_pool_config(
    body: Mapping[str, Any],
    *,
    server_id: Optional[str] = None,
    existing_pool: Optional[mcp_registry.PoolConfig] = None,
) -> Tuple[Optional[Dict[str, Any]], List[Dict[str, Any]]]:
    """Extract and validate pool_size, idle_ttl, isolation, and recycle_on_close fields."""
    errors: List[Dict[str, Any]] = []
    raw_pool_val = body.get("pool")
    raw_pool: Dict[str, Any] = raw_pool_val if isinstance(raw_pool_val, dict) else {}

    has_pool_size = "pool_size" in body or "pool_size" in raw_pool
    has_idle_ttl = "idle_ttl" in body or "idle_ttl" in raw_pool
    has_isolation = (
        "session_isolation" in body
        or "isolation" in body
        or "isolation" in raw_pool
        or "session_isolation" in raw_pool
    )
    has_recycle = "recycle_on_close" in body or "recycle_on_close" in raw_pool

    pool_size = body.get("pool_size")
    idle_ttl = body.get("idle_ttl")
    isolation = body.get("session_isolation") if "session_isolation" in body else body.get("isolation")
    recycle_on_close = body.get("recycle_on_close")

    if raw_pool:
        pool_size = raw_pool.get("pool_size", pool_size)
        idle_ttl = raw_pool.get("idle_ttl", idle_ttl)
        if "isolation" in raw_pool:
            isolation = raw_pool.get("isolation")
        elif "session_isolation" in raw_pool:
            isolation = raw_pool.get("session_isolation")
        if "recycle_on_close" in raw_pool:
            recycle_on_close = raw_pool.get("recycle_on_close")

    pool_obj: Dict[str, Any] = {}
    if has_pool_size:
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
    elif existing_pool is not None:
        pool_obj["pool_size"] = existing_pool.pool_size

    if has_idle_ttl:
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
    elif existing_pool is not None:
        pool_obj["idle_ttl"] = existing_pool.idle_ttl

    if has_isolation:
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
    elif existing_pool is not None:
        pool_obj["isolation"] = existing_pool.isolation

    if has_recycle:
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
    elif existing_pool is not None:
        pool_obj["recycle_on_close"] = existing_pool.recycle_on_close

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
    existing_tools: Optional[mcp_registry.ToolFilterConfig] = None,
) -> Tuple[Optional[Dict[str, Any]], List[Dict[str, Any]]]:
    errors: List[Dict[str, Any]] = []
    has_tools_obj = "tools" in body
    raw_tools = body.get("tools")
    if raw_tools is not None and not isinstance(raw_tools, dict):
        return None, [_make_error_item("tools", "tools must be an object", server_id=server_id)]

    tools_dict = raw_tools if isinstance(raw_tools, dict) else {}

    has_allow = "include_tools" in body or "allow" in tools_dict
    has_deny = "exclude_tools" in body or "deny" in tools_dict
    has_prefix = "tool_prefix" in body or "prefix" in tools_dict

    # If the caller omitted all tool fields entirely, preserve existing_tools verbatim.
    if not has_tools_obj and not has_allow and not has_deny and not has_prefix:
        if existing_tools is not None:
            preserved: Dict[str, Any] = dict(existing_tools.to_dict())
            return (preserved if preserved else None), []
        return None, []

    if has_allow:
        raw_allow = body.get("include_tools") if "include_tools" in body else tools_dict.get("allow")
        allow_list, allow_err = _parse_pattern_list(raw_allow, "include_tools", server_id)
        if allow_err:
            errors.append(allow_err)
    elif not has_tools_obj and existing_tools is not None:
        allow_list = list(existing_tools.allow)
    else:
        allow_list = []

    if has_deny:
        raw_deny = body.get("exclude_tools") if "exclude_tools" in body else tools_dict.get("deny")
        deny_list, deny_err = _parse_pattern_list(raw_deny, "exclude_tools", server_id)
        if deny_err:
            errors.append(deny_err)
    elif not has_tools_obj and existing_tools is not None:
        deny_list = list(existing_tools.deny)
    else:
        deny_list = []

    prefix_val: Optional[str] = None
    if has_prefix:
        raw_prefix = body.get("tool_prefix") if "tool_prefix" in body else tools_dict.get("prefix")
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


def _merge_env_entries(
    body: Mapping[str, Any],
    prev_env: Mapping[str, str],
) -> Tuple[Optional[Dict[str, str]], Optional[str]]:
    """Merge env variables, preserving unchanged masked secrets and guarding key renames."""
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
            is_masked_sentinel = isinstance(val, str) and val in ACCEPTED_MASKED_PLACEHOLDERS
            orig_key = str(entry.get("original_key") or entry.get("prev_key") or "").strip()

            if keep or is_masked_sentinel:
                if orig_key:
                    if orig_key in prev_env:
                        new_env[k] = prev_env[orig_key]
                    else:
                        return (
                            None,
                            f"Cannot preserve masked secret for unknown env key '{orig_key}'; provide a new value.",
                        )
                elif k in prev_env:
                    new_env[k] = prev_env[k]
                else:
                    return (
                        None,
                        f"Cannot preserve masked secret for unknown env key '{k}'; provide a new value.",
                    )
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
    for raw_k, v in raw_env.items():
        if not isinstance(raw_k, str) or not raw_k.strip():
            continue
        k = raw_k.strip()
        if isinstance(v, dict):
            orig_key = str(v.get("original_key") or v.get("prev_key") or "").strip()
            val_field = v.get("value")
            wants_keep = bool(v.get("keep") or v.get("masked")) or (
                isinstance(val_field, str) and val_field in ACCEPTED_MASKED_PLACEHOLDERS
            )
            if wants_keep:
                if orig_key:
                    if orig_key in prev_env:
                        new_env[k] = prev_env[orig_key]
                    else:
                        return (
                            None,
                            f"Cannot preserve masked secret for unknown env key '{orig_key}'; provide a new value.",
                        )
                elif k in prev_env:
                    new_env[k] = prev_env[k]
                else:
                    return (
                        None,
                        f"Cannot preserve masked secret for unknown env key '{k}'; provide a new value.",
                    )
            elif isinstance(val_field, str):
                new_env[k] = val_field
            else:
                return None, f"env.{k} value must be a string"
        elif isinstance(v, str):
            if v in ACCEPTED_MASKED_PLACEHOLDERS:
                if k in prev_env:
                    new_env[k] = prev_env[k]
                else:
                    return (
                        None,
                        f"Cannot preserve masked secret for unknown env key '{k}'; provide a new value.",
                    )
            else:
                new_env[k] = v
        else:
            return None, f"env.{k} value must be a string"
    return new_env, None


def extract_server_payload_detailed(
    body: Mapping[str, Any],
    *,
    existing_env: Optional[Mapping[str, str]] = None,
    existing_spec: Optional[mcp_registry.ServerSpec] = None,
    server_id: Optional[str] = None,
) -> Tuple[Optional[Dict[str, Any]], List[Dict[str, Any]]]:
    """Validate and normalize a server create/update payload, preserving omitted fields on edit."""
    errors: List[Dict[str, Any]] = []

    if "command" in body or existing_spec is None:
        command = body.get("command")
        if not isinstance(command, str) or not command.strip():
            errors.append(_make_error_item("command", "command must be a non-empty string", server_id=server_id))
            cmd_clean = ""
        else:
            cmd_clean = command.strip()
    else:
        cmd_clean = existing_spec.command

    if "args" in body:
        raw_args = body.get("args", [])
        args_list: List[str] = []
        if isinstance(raw_args, str):
            args_list = [a for a in raw_args.splitlines() if a.strip()]
        elif isinstance(raw_args, list):
            args_list = [str(a) for a in raw_args]
        else:
            errors.append(_make_error_item("args", "args must be a list of strings", server_id=server_id))
    elif existing_spec is not None:
        args_list = list(existing_spec.args)
    else:
        args_list = []

    if "cwd" in body:
        cwd_val = body.get("cwd")
        if isinstance(cwd_val, str):
            cwd_val = cwd_val.strip() or None
        elif cwd_val is not None:
            errors.append(_make_error_item("cwd", "cwd must be a string or null", server_id=server_id))
            cwd_val = None
    elif existing_spec is not None:
        cwd_val = existing_spec.cwd
    else:
        cwd_val = None

    if "enabled" in body:
        enabled = body.get("enabled", True)
        if not isinstance(enabled, bool):
            errors.append(_make_error_item("enabled", "enabled must be a boolean", server_id=server_id))
            enabled = True
    elif existing_spec is not None:
        enabled = existing_spec.enabled
    else:
        enabled = True

    if "description" in body:
        description = body.get("description", "")
        if not isinstance(description, str):
            errors.append(_make_error_item("description", "description must be a string", server_id=server_id))
            description = ""
    elif existing_spec is not None:
        description = existing_spec.description
    else:
        description = ""

    host_alias: Optional[str] = None
    if "host_alias" in body:
        host_alias_raw = body.get("host_alias")
        if host_alias_raw is not None:
            if not isinstance(host_alias_raw, str):
                errors.append(_make_error_item("host_alias", "host_alias must be a string or null", server_id=server_id))
            else:
                stripped_alias = host_alias_raw.strip().lower()
                if stripped_alias:
                    alias_errs: List[str] = []
                    validated = mcp_registry.validate_host_alias(stripped_alias, "server", alias_errs)
                    if alias_errs:
                        err_msg = alias_errs[0].split(": ", 1)[-1]
                        code = "reserved_id" if "reserved" in err_msg else "invalid_format"
                        errors.append(
                            _make_error_item(
                                "host_alias",
                                f"host_alias {err_msg}",
                                server_id=server_id,
                                code=code,
                            )
                        )
                    else:
                        host_alias = validated
    elif existing_spec is not None:
        host_alias = existing_spec.host_alias

    pool_obj, pool_errs = _parse_pool_config(
        body,
        server_id=server_id,
        existing_pool=existing_spec.pool if existing_spec is not None else None,
    )
    errors.extend(pool_errs)

    tools_obj, tools_errs = _parse_tools_config(
        body,
        server_id=server_id,
        existing_tools=existing_spec.tools if existing_spec is not None else None,
    )
    errors.extend(tools_errs)

    base_env = (
        dict(existing_env)
        if existing_env is not None
        else (dict(existing_spec.env) if existing_spec is not None else {})
    )
    new_env, env_err = _merge_env_entries(body, base_env)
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
    if "scopes" in body or "auth" in body:
        if isinstance(body.get("scopes"), list) and body["scopes"]:
            spec_dict["auth"] = {"scopes": body["scopes"]}
        elif isinstance(body.get("auth"), dict):
            spec_dict["auth"] = body["auth"]
    elif existing_spec is not None:
        spec_dict["auth"] = existing_spec.auth.to_dict()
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
