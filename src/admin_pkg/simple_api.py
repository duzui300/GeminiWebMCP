"""Simple-mode Admin API handlers: home, unified settings, health check, quick-add."""

from __future__ import annotations

import urllib.parse
from typing import Any, Callable, Dict, Tuple

from . import health_check_service, home_service, settings_service

CallFn = Callable[..., Tuple[Any, Any, Any]]


def _base_kwargs(server: Any, bridge_call: CallFn, proxy_call: CallFn) -> Dict[str, Any]:
    return {
        "conf_dir": server.conf_dir,
        "registry_path": server.registry_path,
        "registry_lock": server._registry_lock,
        "bridge_port": server.bridge_port,
        "proxy_port": server.proxy_port,
        "admin_port": server.bound_port,
        "bridge_caller": bridge_call,
        "proxy_caller": proxy_call,
    }


def handle_home(server: Any, bridge_call: CallFn, proxy_call: CallFn) -> Tuple[int, Dict[str, Any]]:
    return home_service.get_home(
        conf_dir=server.conf_dir,
        registry_path=server.registry_path,
        proxy_port=server.proxy_port,
        public_host=server.get_public_host(),
        public_base_domain=server.get_public_base_domain(),
        bridge_caller=bridge_call,
        proxy_caller=proxy_call,
        probe_cache=server._probe_cache,
        detect_fn=server.detect_public_host_cached,
        env=server._runtime_env(),
    )


def handle_settings(
    server: Any, query: str, bridge_call: CallFn, proxy_call: CallFn,
) -> Tuple[int, Dict[str, Any]]:
    qs = urllib.parse.parse_qs(query or "")
    detect = (qs.get("detect") or [""])[0].strip().lower() in ("1", "true", "yes")
    return settings_service.get_settings(
        conf_dir=server.conf_dir,
        registry_path=server.registry_path,
        bridge_port=server.bridge_port,
        proxy_port=server.proxy_port,
        admin_port=server.bound_port,
        public_host_fallback=server.get_public_host(),
        public_base_domain_fallback=server.get_public_base_domain(),
        detect_fn=server.detect_public_host_cached,
        include_detect=detect,
        env=server._runtime_env(),
        process_env=server._process_env(),
    )


def handle_settings_update(
    server: Any, body: Any, bridge_call: CallFn, proxy_call: CallFn,
) -> Tuple[int, Dict[str, Any]]:
    kwargs = _base_kwargs(server, bridge_call, proxy_call)
    result = settings_service.update_settings(
        body,
        conf_dir=kwargs["conf_dir"],
        registry_path=kwargs["registry_path"],
        registry_lock=kwargs["registry_lock"],
        bridge_port=kwargs["bridge_port"],
        proxy_port=kwargs["proxy_port"],
        admin_port=kwargs["admin_port"],
        bridge_caller=kwargs["bridge_caller"],
        proxy_caller=kwargs["proxy_caller"],
        detect_fn=server.detect_public_host_cached,
        env=server._runtime_env(),
        process_env=server._process_env(),
    )
    if result[0] < 300:
        server._probe_cache.clear()
    return result


def handle_health_check(
    server: Any, bridge_call: CallFn, proxy_call: CallFn,
) -> Tuple[int, Dict[str, Any]]:
    return health_check_service.run_health_check(
        conf_dir=server.conf_dir,
        registry_path=server.registry_path,
        bridge_port=server.bridge_port,
        proxy_port=server.proxy_port,
        public_host=server.get_public_host(),
        public_base_domain=server.get_public_base_domain(),
        bridge_caller=bridge_call,
        proxy_caller=proxy_call,
        bridge_token=server.get_bridge_token(),
        master_bearer=server.get_master_bearer(),
        known_secrets=server.get_known_secrets(),
        probe_cache=server._probe_cache,
        detect_fn=server.detect_public_host_cached,
        env=server._runtime_env(),
    )


def handle_health_repair(
    server: Any, body: Any, bridge_call: CallFn, proxy_call: CallFn,
) -> Tuple[int, Dict[str, Any]]:
    kwargs = _base_kwargs(server, bridge_call, proxy_call)
    result = health_check_service.repair_health(
        body,
        conf_dir=kwargs["conf_dir"],
        registry_path=kwargs["registry_path"],
        registry_lock=kwargs["registry_lock"],
        bridge_port=kwargs["bridge_port"],
        proxy_port=kwargs["proxy_port"],
        admin_port=kwargs["admin_port"],
        bridge_caller=kwargs["bridge_caller"],
        proxy_caller=kwargs["proxy_caller"],
        detect_fn=lambda: server.detect_public_host_cached(force=True),
        env=server._runtime_env(),
        process_env=server._process_env(),
    )
    if result[0] < 300:
        server._probe_cache.clear()
    return result


def handle_quick_add(
    server: Any, body: Any, bridge_call: CallFn, proxy_call: CallFn,
) -> Tuple[int, Dict[str, Any]]:
    result = home_service.quick_add_tool(
        body,
        registry_path=server.registry_path,
        registry_lock=server._registry_lock,
        proxy_port=server.proxy_port,
        public_host=server.get_public_host(),
        public_base_domain=server.get_public_base_domain(),
        bridge_caller=bridge_call,
        env=server._runtime_env(),
    )
    if result[0] < 300:
        server._probe_cache.clear()
    return result


__all__ = [
    "handle_health_check",
    "handle_health_repair",
    "handle_home",
    "handle_quick_add",
    "handle_settings",
    "handle_settings_update",
]
