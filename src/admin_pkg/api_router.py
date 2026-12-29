"""Admin API route dispatching and domain service adapters.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import urllib.parse
from typing import Any, Callable, Dict, Optional, Protocol, Sequence, Tuple

from . import (
    diagnostics_service,
    logs_service,
    mcp_tester,
    oauth_service,
    servers_service,
    simple_api,
)


class _AdminHandlerProtocol(Protocol):
    command: str
    server: Any

    def _send_json(
        self,
        status: int,
        payload: Any,
        extra_headers: Optional[Sequence[Tuple[str, str]]] = None,
    ) -> None: ...

    def _read_json_body(self) -> Tuple[Optional[Any], Optional[Tuple[int, str]]]: ...

    def _bridge_call(self, method: str, path: str, **kwargs: Any) -> Tuple[Optional[int], Any, Optional[str]]: ...

    def _proxy_call(self, method: str, path: str, **kwargs: Any) -> Tuple[Optional[int], Any, Optional[str]]: ...


def _route_method(handler: _AdminHandlerProtocol, expected: str, action: Callable[[], Tuple[int, Any]]) -> None:
    if handler.command != expected:
        return handler._send_json(405, {"error": "method_not_allowed"})
    if handler.command in ("POST", "PUT", "PATCH", "DELETE"):
        _, err = handler._read_json_body()
        if err is not None:
            return handler._send_json(err[0], {"error": err[1]})
    status, payload = action()
    handler._send_json(status, payload)


def _route_with_body(handler: _AdminHandlerProtocol, action: Callable[[Any], Tuple[int, Any]]) -> None:
    body, err = handler._read_json_body()
    if err is not None:
        return handler._send_json(err[0], {"error": err[1]})
    status, payload = action(body)
    handler._send_json(status, payload)


def _handle_overview(handler: _AdminHandlerProtocol) -> Tuple[int, Dict[str, Any]]:
    srv = handler.server
    return logs_service.get_overview(
        bind_host=srv.bind_host,
        bound_port=srv.bound_port,
        bridge_port=srv.bridge_port,
        proxy_port=srv.proxy_port,
        public_host=srv.get_public_host(),
        public_base_domain=srv.get_public_base_domain(),
        conf_dir=srv.conf_dir,
        store_path=srv.store_path(),
        registry_path=srv.registry_path,
        bridge_caller=handler._bridge_call,
        proxy_caller=handler._proxy_call,
        env=srv._runtime_env(),
    )


def _handle_diagnostics(handler: _AdminHandlerProtocol, query: str) -> Tuple[int, Dict[str, Any]]:
    srv = handler.server
    return diagnostics_service.get_diagnostics(
        query,
        bind_host=srv.bind_host,
        bound_port=srv.bound_port,
        bridge_port=srv.bridge_port,
        proxy_port=srv.proxy_port,
        conf_dir=srv.conf_dir,
        registry_path=srv.registry_path,
        bridge_token_file=srv.bridge_token_file,
        public_host=srv.get_public_host(),
        public_base_domain=srv.get_public_base_domain(),
        known_secrets=srv.get_known_secrets(),
        cache_store=srv._diagnostics_cache,
        cache_lock=srv._diagnostics_lock,
        base_env=srv._runtime_env(),
    )


def _handle_logs(handler: _AdminHandlerProtocol, query: str) -> Tuple[int, Dict[str, Any]]:
    return logs_service.get_logs(
        query,
        known_secrets=handler.server.get_known_secrets(),
        bridge_caller=handler._bridge_call,
        proxy_caller=handler._proxy_call,
    )


def _handle_home(handler: _AdminHandlerProtocol) -> Tuple[int, Dict[str, Any]]:
    return simple_api.handle_home(handler.server, handler._bridge_call, handler._proxy_call)


def _handle_settings(handler: _AdminHandlerProtocol, query: str) -> Tuple[int, Dict[str, Any]]:
    return simple_api.handle_settings(handler.server, query, handler._bridge_call, handler._proxy_call)


def _handle_settings_update(handler: _AdminHandlerProtocol, body: Any) -> Tuple[int, Dict[str, Any]]:
    return simple_api.handle_settings_update(
        handler.server, body, handler._bridge_call, handler._proxy_call
    )


def _handle_health_check(handler: _AdminHandlerProtocol) -> Tuple[int, Dict[str, Any]]:
    return simple_api.handle_health_check(handler.server, handler._bridge_call, handler._proxy_call)


def _handle_health_repair(handler: _AdminHandlerProtocol, body: Any) -> Tuple[int, Dict[str, Any]]:
    return simple_api.handle_health_repair(
        handler.server, body, handler._bridge_call, handler._proxy_call
    )


def _handle_quick_add(handler: _AdminHandlerProtocol, body: Any) -> Tuple[int, Dict[str, Any]]:
    return simple_api.handle_quick_add(
        handler.server, body, handler._bridge_call, handler._proxy_call
    )


def _handle_mcp_test(handler: _AdminHandlerProtocol, body: Any) -> Tuple[int, Any]:
    srv = handler.server
    return mcp_tester.run_mcp_test(
        body,
        bridge_port=srv.bridge_port,
        proxy_port=srv.proxy_port,
        bridge_token=srv.get_bridge_token(),
        master_bearer=srv.get_master_bearer(),
        known_secrets=srv.get_known_secrets(),
    )


def _server_kwargs(handler: _AdminHandlerProtocol) -> Dict[str, Any]:
    srv = handler.server
    return {
        "registry_path": srv.registry_path,
        "registry_lock": srv._registry_lock,
        "proxy_port": srv.proxy_port,
        "public_host": srv.get_public_host(),
        "public_base_domain": srv.get_public_base_domain(),
        "bridge_caller": handler._bridge_call,
        "env": srv._runtime_env(),
    }


def _dispatch_simple_routes(
    handler: _AdminHandlerProtocol,
    parts: Sequence[str],
    query: str,
) -> bool:
    if parts == ["api", "home"]:
        _route_method(handler, "GET", lambda: _handle_home(handler))
        return True
    if parts == ["api", "settings"]:
        if handler.command == "GET":
            handler._send_json(*_handle_settings(handler, query))
        elif handler.command == "POST":
            _route_with_body(handler, lambda b: _handle_settings_update(handler, b))
        else:
            handler._send_json(405, {"error": "method_not_allowed"})
        return True
    if parts == ["api", "health-check"]:
        _route_method(handler, "GET", lambda: _handle_health_check(handler))
        return True
    if parts == ["api", "health-check", "repair"]:
        if handler.command != "POST":
            handler._send_json(405, {"error": "method_not_allowed"})
        else:
            _route_with_body(handler, lambda b: _handle_health_repair(handler, b))
        return True
    return False


def _dispatch_ops_routes(
    handler: _AdminHandlerProtocol,
    parts: Sequence[str],
    query: str,
) -> bool:
    if parts == ["api", "overview"]:
        _route_method(handler, "GET", lambda: _handle_overview(handler))
        return True
    if parts == ["api", "diagnostics"]:
        _route_method(handler, "GET", lambda: _handle_diagnostics(handler, query))
        return True
    if parts == ["api", "logs"]:
        _route_method(handler, "GET", lambda: _handle_logs(handler, query))
        return True
    if parts == ["api", "aggregated", "snippets"]:
        if handler.command != "GET":
            handler._send_json(405, {"error": "method_not_allowed"})
        else:
            srv = handler.server
            handler._send_json(*servers_service.get_aggregated_snippets(
                registry_path=srv.registry_path,
                proxy_port=srv.proxy_port,
                public_host=srv.get_public_host(),
                public_base_domain=srv.get_public_base_domain(),
                env=srv._runtime_env(),
            ))
        return True
    if parts == ["api", "mcp-test", "run"]:
        if handler.command != "POST":
            handler._send_json(405, {"error": "method_not_allowed"})
        else:
            _route_with_body(handler, lambda b: _handle_mcp_test(handler, b))
        return True
    return False


def _dispatch_servers(handler: _AdminHandlerProtocol, parts: Sequence[str]) -> None:
    srv = handler.server
    env = srv._runtime_env()
    if parts == ["api", "servers"]:
        if handler.command == "GET":
            return handler._send_json(*servers_service.list_servers(
                srv.registry_path,
                proxy_port=srv.proxy_port,
                public_host=srv.get_public_host(),
                public_base_domain=srv.get_public_base_domain(),
                env=env,
            ))
        if handler.command == "POST":
            return _route_with_body(
                handler,
                lambda b: servers_service.create_server(b, **_server_kwargs(handler)),
            )
        return handler._send_json(405, {"error": "method_not_allowed"})
    if handler.command == "POST" and parts == ["api", "servers", "quick-add"]:
        return _route_with_body(handler, lambda b: _handle_quick_add(handler, b))
    if handler.command == "POST" and parts == ["api", "servers", "validate"]:
        return _route_with_body(handler, lambda b: servers_service.validate_server(
            b,
            registry_path=srv.registry_path,
            registry_lock=srv._registry_lock,
            env=env,
        ))
    if handler.command == "POST" and parts == ["api", "servers", "import"]:
        return _route_with_body(handler, lambda b: servers_service.import_servers(
            b,
            registry_path=srv.registry_path,
            registry_lock=srv._registry_lock,
            bridge_caller=handler._bridge_call,
            env=env,
        ))
    if handler.command == "POST" and parts == ["api", "servers", "reload"]:
        return _route_method(handler, "POST", lambda: servers_service.reload_servers(handler._bridge_call))
    if len(parts) == 4 and parts[3] == "snippets":
        if handler.command != "GET":
            return handler._send_json(405, {"error": "method_not_allowed"})
        return handler._send_json(*servers_service.get_server_snippets(
            parts[2],
            registry_path=srv.registry_path,
            proxy_port=srv.proxy_port,
            public_host=srv.get_public_host(),
            public_base_domain=srv.get_public_base_domain(),
            env=env,
        ))
    if len(parts) == 3:
        sid = parts[2]
        if handler.command == "PUT":
            return _route_with_body(
                handler,
                lambda b: servers_service.update_server(sid, b, **_server_kwargs(handler)),
            )
        if handler.command == "DELETE":
            return handler._send_json(*servers_service.delete_server(
                sid,
                registry_path=srv.registry_path,
                registry_lock=srv._registry_lock,
                bridge_caller=handler._bridge_call,
                env=env,
            ))
        return handler._send_json(405, {"error": "method_not_allowed"})
    handler._send_json(404, {"error": "not_found"})


def _dispatch_bundles(handler: _AdminHandlerProtocol, parts: Sequence[str]) -> None:
    srv = handler.server
    env = srv._runtime_env()
    if parts == ["api", "bundles"]:
        if handler.command == "GET":
            return handler._send_json(*servers_service.list_bundles(
                srv.registry_path,
                proxy_port=srv.proxy_port,
                public_host=srv.get_public_host(),
                public_base_domain=srv.get_public_base_domain(),
                env=env,
            ))
        if handler.command == "POST":
            return _route_with_body(
                handler,
                lambda b: servers_service.create_bundle(b, **_server_kwargs(handler)),
            )
        return handler._send_json(405, {"error": "method_not_allowed"})
    if len(parts) == 4 and parts[3] == "snippets":
        if handler.command != "GET":
            return handler._send_json(405, {"error": "method_not_allowed"})
        return handler._send_json(*servers_service.get_bundle_snippets(
            parts[2],
            registry_path=srv.registry_path,
            proxy_port=srv.proxy_port,
            public_host=srv.get_public_host(),
            public_base_domain=srv.get_public_base_domain(),
            env=env,
        ))
    if len(parts) == 3:
        bid = parts[2]
        if handler.command == "PUT":
            return _route_with_body(
                handler,
                lambda b: servers_service.update_bundle(bid, b, **_server_kwargs(handler)),
            )
        if handler.command == "DELETE":
            return handler._send_json(*servers_service.delete_bundle(
                bid,
                registry_path=srv.registry_path,
                registry_lock=srv._registry_lock,
                bridge_caller=handler._bridge_call,
                env=env,
            ))
        return handler._send_json(405, {"error": "method_not_allowed"})
    handler._send_json(404, {"error": "not_found"})


def _dispatch_oauth(handler: _AdminHandlerProtocol, parts: Sequence[str]) -> None:
    srv = handler.server
    if parts == ["api", "oauth", "state"]:
        return _route_method(handler, "GET", lambda: oauth_service.get_oauth_state(
            conf_dir=srv.conf_dir,
            store_path=srv.store_path(),
            proxy_caller=handler._proxy_call,
        ))
    if len(parts) == 5 and parts[2] == "pending" and parts[4] in ("approve", "deny"):
        return _route_method(handler, "POST", lambda: oauth_service.pending_action(
            parts[3], parts[4], proxy_caller=handler._proxy_call,
        ))
    if len(parts) == 5 and parts[2] == "clients" and parts[4] == "revoke":
        return _route_method(handler, "POST", lambda: oauth_service.revoke_client(
            parts[3],
            conf_dir=srv.conf_dir,
            store_path=srv.store_path(),
            proxy_caller=handler._proxy_call,
        ))
    if parts == ["api", "oauth", "tokens", "revoke"]:
        if handler.command != "POST":
            return handler._send_json(405, {"error": "method_not_allowed"})
        return _route_with_body(handler, lambda b: oauth_service.revoke_tokens(
            b,
            conf_dir=srv.conf_dir,
            store_path=srv.store_path(),
            proxy_caller=handler._proxy_call,
        ))
    handler._send_json(404, {"error": "not_found"})


def _dispatch_api(handler: _AdminHandlerProtocol, parsed: urllib.parse.ParseResult) -> None:
    """Dispatch authenticated /api/* endpoints to domain routers."""
    parts = [urllib.parse.unquote(p) for p in parsed.path.split("/") if p]
    if _dispatch_simple_routes(handler, parts, parsed.query):
        return None
    if _dispatch_ops_routes(handler, parts, parsed.query):
        return None
    if parts[:2] == ["api", "servers"]:
        return _dispatch_servers(handler, parts)
    if parts[:2] == ["api", "bundles"]:
        return _dispatch_bundles(handler, parts)
    if parts[:2] == ["api", "oauth"]:
        return _dispatch_oauth(handler, parts)
    handler._send_json(404, {"error": "not_found"})


__all__ = [
    "_dispatch_api",
    "_dispatch_bundles",
    "_dispatch_oauth",
    "_dispatch_servers",
]
