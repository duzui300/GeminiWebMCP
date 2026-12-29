"""Unified settings read/write and cross-service hot reload for Admin."""

from __future__ import annotations

import os
import threading
import time
from typing import Any, Callable, Dict, Mapping, Optional, Tuple

import registry as mcp_registry
from common.aggregate import resolve_aggregate_mode as _resolve_aggregate_mode
from common.config_source import (
    detect_tailscale_host,
    is_placeholder_public_host,
    normalize_public_host,
    resolve_live_public_base_domain,
    resolve_live_public_host,
    write_env_updates,
    write_public_host_settings,
)
from common.env_validation import (
    EDITABLE_ENV_KEYS as _EDITABLE_ENV_KEYS,
    check_candidate_env_parity,
    validate_editable_env_value,
)
from common.envfile import SAFE_ENV_FILE_KEYS, load_merged_env, parse_env_file
from common.files import read_single_line_file

from .servers_serializers import BridgeCaller, _build_registry_payload, load_registry_snapshot

ProxyCaller = BridgeCaller
_VALID_AGGREGATE_MODES = frozenset({"auto", "default", "aggregated"})


def _strip_env_file_defaults(
    env: Optional[Mapping[str, str]],
    conf_dir: str,
    *,
    process_env: Optional[Mapping[str, str]] = None,
) -> Optional[Mapping[str, str]]:
    """Separate explicit process-env overrides from values loaded from <conf_dir>/env."""
    if process_env is not None:
        return process_env
    if env is None:
        return None
    parsed = parse_env_file(os.path.join(conf_dir, "env"))
    if not parsed.values:
        return env
    return {
        k: v
        for k, v in env.items()
        if not (k in parsed.values and parsed.values[k] == v and os.environ.get(k) != v)
    }


def _aggregate_state(
    registry_path: str,
    *,
    env: Optional[Mapping[str, str]] = None,
) -> Tuple[str, str, str, int]:
    """Return configured mode, effective mode, source, and enabled count."""
    try:
        snap = load_registry_snapshot(registry_path, env=env)
    except Exception:
        return "auto", "auto", "default", 0
    enabled = len(snap.list_enabled_servers())
    configured = snap.aggregate_mode or "auto"
    agg = _resolve_aggregate_mode(snap.aggregate_mode, enabled_count=enabled, env=env)
    return configured, agg.effective_mode, agg.source, enabled


def _resolve_with_fallback(
    conf_dir: str,
    name: str,
    fallback: str,
    *,
    env: Optional[Mapping[str, str]] = None,
) -> Tuple[str, str]:
    live_host, source = resolve_live_public_host(conf_dir, base_env=env)
    live_domain, domain_source = resolve_live_public_base_domain(conf_dir, base_env=env)
    if name == "host":
        if live_host and not is_placeholder_public_host(live_host):
            return live_host, source
        clean_fallback = str(fallback or "").strip().lower().rstrip(".")
        return (clean_fallback, "runtime_override" if clean_fallback else source)
    if live_domain:
        return live_domain, domain_source
    return str(fallback or "").strip().lower().rstrip("."), ("runtime_override" if fallback else source)


def get_settings(
    *,
    conf_dir: str,
    registry_path: str,
    bridge_port: int,
    proxy_port: int,
    admin_port: int = 8030,
    public_host_fallback: str = "",
    public_base_domain_fallback: str = "",
    detect_fn: Optional[Callable[..., str]] = None,
    include_detect: bool = False,
    env: Optional[Mapping[str, str]] = None,
    process_env: Optional[Mapping[str, str]] = None,
) -> Tuple[int, Dict[str, Any]]:
    """Return sanitized effective settings from the unified config source."""
    effective_process_env = _strip_env_file_defaults(env, conf_dir, process_env=process_env)
    public_host, host_source = _resolve_with_fallback(
        conf_dir, "host", public_host_fallback, env=effective_process_env
    )
    base_domain, base_source = _resolve_with_fallback(
        conf_dir, "domain", public_base_domain_fallback, env=effective_process_env
    )
    effective_agg_env: Mapping[str, str]
    if env is not None:
        effective_agg_env = env
    else:
        effective_agg_env, _ = load_merged_env(conf_dir, base_env=effective_process_env)
    configured_mode, effective_mode, mode_source, enabled_count = _aggregate_state(
        registry_path, env=effective_agg_env
    )
    env_path = os.path.join(conf_dir, "env")
    parsed_env = parse_env_file(env_path)
    env_values = {
        key: str(parsed_env.values.get(key, ""))
        for key in _EDITABLE_ENV_KEYS
        if key in SAFE_ENV_FILE_KEYS and key in parsed_env.values
    }
    detected_host = ""
    if include_detect:
        runner = detect_fn or detect_tailscale_host
        try:
            detected_host = str(runner() or "")
        except Exception:
            detected_host = ""
    return 200, {
        "ok": True,
        "config_dir": conf_dir,
        "env_file": env_path,
        "env_file_exists": parsed_env.exists,
        "registry_path": registry_path,
        "public_host": public_host,
        "public_host_source": host_source,
        "public_base_domain": base_domain,
        "public_base_domain_source": base_source,
        "public_host_configured": bool(public_host and not is_placeholder_public_host(public_host)),
        "detected_public_host": detected_host,
        "aggregate_mode": configured_mode,
        "effective_aggregate_mode": effective_mode,
        "aggregate_mode_source": mode_source,
        "enabled_count": enabled_count,
        "ports": {
            "bridge": int(bridge_port),
            "proxy": int(proxy_port),
            "admin": int(admin_port),
        },
        "env_values": env_values,
        "values": {
            "public_host": public_host,
            "public_base_domain": base_domain,
            "aggregate_mode": configured_mode,
        },
    }


def _update_aggregate_mode(
    mode: str,
    *,
    conf_dir: str,
    registry_path: str,
    registry_lock: threading.RLock,
    env: Optional[Mapping[str, str]] = None,
) -> Tuple[Optional[str], bool]:
    """Persist aggregate_mode in mcp_servers.json or conf/env fallback for synthetic registries."""
    if mode not in _VALID_AGGREGATE_MODES:
        return "aggregate_mode must be one of: auto, default, aggregated", False
    with registry_lock:
        try:
            snap = load_registry_snapshot(registry_path, env=env)
        except mcp_registry.RegistryError as exc:
            return f"registry error: {exc}", False
        if snap.synthetic:
            if mode == "auto":
                parsed_env = parse_env_file(os.path.join(conf_dir, "env"))
                if parsed_env.exists and "MCP_AGGREGATE_MODE" in parsed_env.values:
                    try:
                        write_env_updates(conf_dir, {}, remove_keys=("MCP_AGGREGATE_MODE",))
                    except (OSError, ValueError) as exc:
                        return f"config write error: {exc}", True
                return None, True
            try:
                write_env_updates(conf_dir, {"MCP_AGGREGATE_MODE": mode})
            except (OSError, ValueError) as exc:
                return f"config write error: {exc}", True
            return None, True
        payload = _build_registry_payload(
            snap,
            servers_map={sid: sp.to_dict() for sid, sp in snap.servers.items()},
            default_server=snap.default_server,
            aggregate_mode=mode,
        )
        try:
            validated = mcp_registry.validate_registry_data(payload, source_path=registry_path)
            mcp_registry.save_registry(validated, path=registry_path)
        except mcp_registry.RegistryError as exc:
            return f"registry validation failed: {exc}", False
    return None, False


def _call_reload(caller: BridgeCaller, label: str) -> Dict[str, Any]:
    status, data, err = caller("POST", "/internal/reload", body=b"{}")
    if err is not None:
        return {"reloaded": False, "reachable": False, "error": f"{label} unreachable: {err}"}
    if status == 200:
        return {"reloaded": True, "reachable": True, "status": 200}
    err_code: Any = data.get("error") if isinstance(data, dict) else f"HTTP {status}"
    result: Dict[str, Any] = {
        "reloaded": False,
        "reachable": True,
        "status": status,
        "error": str(err_code or f"HTTP {status}"),
    }
    if isinstance(data, dict):
        raw_detail = data.get("detail")
        if not isinstance(raw_detail, str) or not raw_detail.strip():
            raw_detail = data.get("error_description")
        if isinstance(raw_detail, str) and raw_detail.strip():
            result["detail"] = raw_detail.strip()
    return result


def _validate_env_updates(
    env_updates: Any,
    *,
    conf_dir: str,
    effective_process_env: Optional[Mapping[str, str]],
    bridge_port: int,
    proxy_port: int,
    admin_port: int,
) -> Tuple[Optional[Dict[str, str]], Optional[Tuple[int, Dict[str, Any]]]]:
    if env_updates is None:
        return {}, None
    if not isinstance(env_updates, dict):
        return None, (400, {"error": "invalid_request", "detail": "env must be an object", "field": "env"})
    env_to_write: Dict[str, str] = {}
    for key, val in env_updates.items():
        if not isinstance(key, str) or key not in _EDITABLE_ENV_KEYS or key not in SAFE_ENV_FILE_KEYS:
            return None, (
                400,
                {"error": "invalid_request", "detail": f"env key is not editable: {key}", "field": str(key)},
            )
        try:
            env_to_write[key] = validate_editable_env_value(key, val)
        except ValueError as exc:
            return None, (400, {"error": "validation_error", "detail": str(exc), "field": key})
    if env_to_write:
        merged, _ = load_merged_env(conf_dir, base_env=effective_process_env)
        candidate = dict(merged)
        candidate.update(env_to_write)
        parity_err = check_candidate_env_parity(
            candidate,
            changed_keys=env_to_write.keys(),
            default_bridge_port=bridge_port,
            default_proxy_port=proxy_port,
            default_admin_port=admin_port,
        )
        if parity_err is not None:
            field, detail = parity_err
            return None, (400, {"error": "validation_error", "detail": detail, "field": field})
    return env_to_write, None


def _parse_and_validate_settings_body(
    body: Any,
    *,
    conf_dir: str,
    effective_process_env: Optional[Mapping[str, str]],
    bridge_port: int,
    proxy_port: int,
    admin_port: int,
    detect_fn: Optional[Callable[..., str]],
) -> Tuple[Optional[Tuple[Optional[str], Optional[str], Optional[str], Dict[str, str]]], Optional[Tuple[int, Dict[str, Any]]]]:
    if not isinstance(body, dict):
        return None, (400, {"error": "invalid_request", "detail": "Request body must be a JSON object"})
    allowed = {"public_host", "public_base_domain", "aggregate_mode", "auto_detect_host", "env"}
    unknown = sorted(set(body.keys()) - allowed)
    if unknown:
        return None, (
            400,
            {"error": "invalid_request", "detail": f"Unsupported setting key(s): {', '.join(unknown)}"},
        )
    host: Optional[str] = None
    base_domain: Optional[str] = None
    mode: Optional[str] = None
    if "public_host" in body:
        try:
            host = normalize_public_host(body.get("public_host"))
        except ValueError as exc:
            return None, (400, {"error": "validation_error", "detail": str(exc), "field": "public_host"})
    if "public_base_domain" in body:
        try:
            base_domain = normalize_public_host(body.get("public_base_domain"))
        except ValueError as exc:
            return None, (
                400,
                {"error": "validation_error", "detail": str(exc), "field": "public_base_domain"},
            )
    if body.get("auto_detect_host") is True:
        runner = detect_fn or detect_tailscale_host
        detected = str(runner() or "")
        if not detected:
            return None, (
                400,
                {
                    "error": "detected_host_unavailable",
                    "detail": "Tailscale hostname was not detected. Enter the public HTTPS hostname manually.",
                },
            )
        host = detected
    if "aggregate_mode" in body:
        raw_mode = body.get("aggregate_mode")
        if raw_mode is not None and not isinstance(raw_mode, str):
            return None, (
                400,
                {
                    "error": "validation_error",
                    "detail": "aggregate_mode must be one of: auto, default, aggregated",
                    "field": "aggregate_mode",
                },
            )
        mode = str(raw_mode or "").strip().lower()
        if mode not in _VALID_AGGREGATE_MODES:
            return None, (
                400,
                {
                    "error": "validation_error",
                    "detail": "aggregate_mode must be one of: auto, default, aggregated",
                    "field": "aggregate_mode",
                },
            )
    env_to_write, env_err = _validate_env_updates(
        body.get("env"),
        conf_dir=conf_dir,
        effective_process_env=effective_process_env,
        bridge_port=bridge_port,
        proxy_port=proxy_port,
        admin_port=admin_port,
    )
    if env_err is not None or env_to_write is None:
        return None, env_err
    return (host, base_domain, mode, env_to_write), None


def trigger_stack_reload(
    bridge_caller: BridgeCaller,
    proxy_caller: ProxyCaller,
) -> Dict[str, Any]:
    """Hot-reload both Bridge and Proxy after config or registry writes."""
    bridge_result = _call_reload(bridge_caller, "bridge")
    proxy_result = _call_reload(proxy_caller, "proxy")
    return {"bridge": bridge_result, "proxy": proxy_result}


def update_settings(
    body: Any,
    *,
    conf_dir: str,
    registry_path: str,
    registry_lock: threading.RLock,
    bridge_port: int,
    proxy_port: int,
    admin_port: int = 8030,
    bridge_caller: BridgeCaller,
    proxy_caller: ProxyCaller,
    detect_fn: Optional[Callable[..., str]] = None,
    env: Optional[Mapping[str, str]] = None,
    process_env: Optional[Mapping[str, str]] = None,
) -> Tuple[int, Dict[str, Any]]:
    """Validate and apply settings changes from the GUI, then hot-reload services."""
    effective_process_env = _strip_env_file_defaults(env, conf_dir, process_env=process_env)
    parsed, err_resp = _parse_and_validate_settings_body(
        body,
        conf_dir=conf_dir,
        effective_process_env=effective_process_env,
        bridge_port=bridge_port,
        proxy_port=proxy_port,
        admin_port=admin_port,
        detect_fn=detect_fn,
    )
    if err_resp is not None or parsed is None:
        return err_resp or (400, {"error": "invalid_request", "detail": "Invalid settings payload"})
    host, base_domain, mode, env_to_write = parsed

    used_env_fallback = False
    if mode is not None:
        err, used_env_fallback = _update_aggregate_mode(
            mode, conf_dir=conf_dir, registry_path=registry_path, registry_lock=registry_lock, env=env
        )
        if err:
            if err.startswith("config write error:"):
                return 500, {"error": "config_write_error", "detail": err}
            status = 400 if "must be one of" in err else 409
            return status, {"error": "validation_error", "detail": err, "field": "aggregate_mode"}

    if host is not None or base_domain is not None:
        try:
            write_public_host_settings(
                conf_dir, public_host=host, public_base_domain=base_domain
            )
        except (OSError, ValueError) as exc:
            return 500, {"error": "config_write_error", "detail": str(exc)}
    if env_to_write:
        try:
            write_env_updates(conf_dir, env_to_write)
        except (OSError, ValueError) as exc:
            return 500, {"error": "config_write_error", "detail": str(exc)}
    if mode is not None and not used_env_fallback and parse_env_file(os.path.join(conf_dir, "env")).exists:
        try:
            write_env_updates(conf_dir, {}, remove_keys=("MCP_AGGREGATE_MODE",))
        except OSError:
            pass

    reload_info = trigger_stack_reload(bridge_caller, proxy_caller)
    post_env, _ = load_merged_env(conf_dir, base_env=effective_process_env)
    status, payload = get_settings(
        conf_dir=conf_dir,
        registry_path=registry_path,
        bridge_port=bridge_port,
        proxy_port=proxy_port,
        admin_port=admin_port,
        detect_fn=detect_fn,
        include_detect=False,
        env=post_env,
        process_env=effective_process_env,
    )
    payload["reload"] = reload_info
    payload["updated_at"] = int(time.time())
    return status, payload


def auto_configure_public_host(
    *,
    conf_dir: str,
    registry_path: str,
    registry_lock: threading.RLock,
    bridge_port: int,
    proxy_port: int,
    admin_port: int = 8030,
    bridge_caller: BridgeCaller,
    proxy_caller: ProxyCaller,
    detect_fn: Optional[Callable[..., str]] = None,
    env: Optional[Mapping[str, str]] = None,
    process_env: Optional[Mapping[str, str]] = None,
) -> Tuple[int, Dict[str, Any]]:
    """Detect the Tailscale hostname, persist it, and hot-reload services."""
    runner = detect_fn or detect_tailscale_host
    detected = str(runner() or "")
    if not detected:
        return 400, {
            "error": "detected_host_unavailable",
            "detail": "Tailscale hostname was not detected. Enter the public HTTPS hostname in Advanced settings.",
        }
    return update_settings(
        {"public_host": detected},
        conf_dir=conf_dir,
        registry_path=registry_path,
        registry_lock=registry_lock,
        bridge_port=bridge_port,
        proxy_port=proxy_port,
        admin_port=admin_port,
        bridge_caller=bridge_caller,
        proxy_caller=proxy_caller,
        detect_fn=detect_fn,
        env=env,
        process_env=process_env,
    )


def read_env_snapshot(conf_dir: str) -> Dict[str, Any]:
    """Return read-only env metadata for diagnostics without secret values."""
    parsed = parse_env_file(os.path.join(conf_dir, "env"))
    legacy_host = read_single_line_file(os.path.join(conf_dir, "public_host"))
    return {
        "env_path": parsed.path,
        "exists": parsed.exists,
        "safe_key_count": len(parsed.values),
        "legacy_public_host_present": bool(legacy_host),
    }


__all__ = [
    "auto_configure_public_host",
    "get_settings",
    "read_env_snapshot",
    "trigger_stack_reload",
    "update_settings",
]
