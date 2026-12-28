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
from common.envfile import SAFE_ENV_FILE_KEYS, load_merged_env, parse_env_file
from common.files import read_single_line_file

from .servers_serializers import BridgeCaller, _build_registry_payload, load_registry_snapshot

ProxyCaller = BridgeCaller
_VALID_AGGREGATE_MODES = frozenset({"auto", "default", "aggregated"})
_EDITABLE_ENV_KEYS = (
    "MCP_PROXY_PORT",
    "MCP_BRIDGE_PORT",
    "MCP_ADMIN_PORT",
    "MCP_TRUST_FORWARDED_HOST",
    "MCP_ALLOW_REMOTE",
    "MCP_UPSTREAM_TIMEOUT",
    "MCP_UPSTREAM_SSE_TIMEOUT",
)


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
    configured_mode, effective_mode, mode_source, enabled_count = _aggregate_state(
        registry_path, env=env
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
    registry_path: str,
    registry_lock: threading.RLock,
    env: Optional[Mapping[str, str]] = None,
) -> Optional[str]:
    """Persist aggregate_mode in mcp_servers.json; return error detail on failure."""
    if mode not in _VALID_AGGREGATE_MODES:
        return "aggregate_mode must be one of: auto, default, aggregated"
    with registry_lock:
        try:
            snap = load_registry_snapshot(registry_path, env=env)
        except mcp_registry.RegistryError as exc:
            return f"registry error: {exc}"
        if snap.synthetic:
            return "mcp_servers.json is not initialized; add a server first"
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
            return f"registry validation failed: {exc}"
    return None


def _call_reload(caller: BridgeCaller, label: str) -> Dict[str, Any]:
    status, data, err = caller("POST", "/internal/reload", body=b"{}")
    if err is not None:
        return {"reloaded": False, "reachable": False, "error": f"{label} unreachable: {err}"}
    if status == 200:
        return {"reloaded": True, "reachable": True, "status": 200}
    detail: Any = data.get("error") if isinstance(data, dict) else f"HTTP {status}"
    return {"reloaded": False, "reachable": True, "status": status, "error": str(detail)}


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
    if not isinstance(body, dict):
        return 400, {"error": "invalid_request", "detail": "Request body must be a JSON object"}
    effective_process_env = _strip_env_file_defaults(env, conf_dir, process_env=process_env)
    allowed = {"public_host", "public_base_domain", "aggregate_mode", "auto_detect_host", "env"}
    unknown = sorted(set(body.keys()) - allowed)
    if unknown:
        return 400, {
            "error": "invalid_request",
            "detail": f"Unsupported setting key(s): {', '.join(unknown)}",
        }
    host: Optional[str] = None
    base_domain: Optional[str] = None
    mode: Optional[str] = None
    if "public_host" in body:
        try:
            host = normalize_public_host(body.get("public_host"))
        except ValueError as exc:
            return 400, {"error": "validation_error", "detail": str(exc), "field": "public_host"}
    if "public_base_domain" in body:
        try:
            base_domain = normalize_public_host(body.get("public_base_domain"))
        except ValueError as exc:
            return 400, {
                "error": "validation_error",
                "detail": str(exc),
                "field": "public_base_domain",
            }
    if body.get("auto_detect_host") is True:
        runner = detect_fn or detect_tailscale_host
        detected = str(runner() or "")
        if not detected:
            return 400, {
                "error": "detected_host_unavailable",
                "detail": "Tailscale hostname was not detected. Enter the public HTTPS hostname manually.",
            }
        host = detected
    if "aggregate_mode" in body:
        mode = str(body.get("aggregate_mode") or "").strip().lower()
    env_updates = body.get("env")
    env_to_write: Dict[str, str] = {}
    if env_updates is not None:
        if not isinstance(env_updates, dict):
            return 400, {"error": "invalid_request", "detail": "env must be an object"}
        for key, val in env_updates.items():
            if key not in _EDITABLE_ENV_KEYS or key not in SAFE_ENV_FILE_KEYS:
                return 400, {"error": "invalid_request", "detail": f"env key is not editable: {key}"}
            env_to_write[str(key)] = str(val).strip()

    if mode is not None:
        err = _update_aggregate_mode(
            mode, registry_path=registry_path, registry_lock=registry_lock, env=env
        )
        if err:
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
    if mode is not None and parse_env_file(os.path.join(conf_dir, "env")).exists:
        try:
            write_env_updates(conf_dir, {}, remove_keys=("MCP_AGGREGATE_MODE",))
        except OSError:
            pass

    reload_info = trigger_stack_reload(bridge_caller, proxy_caller)
    post_env: Optional[Mapping[str, str]]
    if env is None and process_env is None:
        post_env = None
    else:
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
