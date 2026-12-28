"""AggregatedRouter and backwards-compatible multiplex re-exports.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import threading
from typing import Any, Dict, Mapping, Optional, Tuple, Union

from common.types import JsonRpcMessageDict

from .config import BridgeConfig, resolve_cfg_value
from .multiplex_discovery import (
    fanout_list,
    handle_completion_complete,
    handle_prompts_get,
    handle_prompts_list,
    handle_resource_by_uri,
    handle_resources_list,
    handle_tools_call,
    handle_tools_list,
)
from .multiplex_routing import InFlightTracker
from .multiplex_sessions import MultiplexSessionManager, _ForwardingSSEQueue
from .tool_filters import (
    BundlePoolConfig,
    RouteTarget,
    ToolFilter,
    filter_tools_list_response,
    is_tool_allowed,
    merge_tool_filters,
    normalize_bundle_config,
    normalize_tool_filter,
    rewrite_and_check_tool_call,
)
from .worker import RequestContext, extract_progress_token
from .worker_proc import extract_cancel_request_id


class AggregatedRouter:
    """Fans out MCP discovery and routes namespaced tool/prompt/resource calls."""

    def __init__(
        self,
        registry: Any,
        sessions: MultiplexSessionManager,
        *,
        config: Optional[BridgeConfig] = None,
    ) -> None:
        self._registry = registry
        self._sessions = sessions
        self._config = config
        self._bind_locks_guard = threading.Lock()
        self._bind_locks: Dict[Tuple[str, str], Tuple[threading.Lock, int]] = {}
        self._in_flight = InFlightTracker()

    def _effective_filter(self, route: RouteTarget, server_id: str) -> Optional[ToolFilter]:
        server_filt: Optional[ToolFilter] = self._registry.server_tool_filter(server_id)
        if route.bundle is not None:
            override = route.bundle.tool_override_for(server_id)
            if override is not None:
                return merge_tool_filters(server_filt, override)
        return server_filt

    def _effective_tool_prefix(self, route: RouteTarget, server_id: str) -> str:
        filt = self._effective_filter(route, server_id)
        if filt is not None and filt.prefix:
            return filt.prefix
        sep = self._registry.tool_separator()
        return f"{server_id}{sep}"

    def _acquire_bind_lock(self, key: Tuple[str, str]) -> threading.Lock:
        with self._bind_locks_guard:
            entry = self._bind_locks.get(key)
            if entry is None:
                lk = threading.Lock()
                self._bind_locks[key] = (lk, 1)
            else:
                lk, refs = entry
                self._bind_locks[key] = (lk, refs + 1)
        lk.acquire()
        return lk

    def _release_bind_lock(self, key: Tuple[str, str], lk: threading.Lock) -> None:
        try:
            lk.release()
        finally:
            with self._bind_locks_guard:
                entry = self._bind_locks.get(key)
                if entry is not None:
                    cur_lk, refs = entry
                    if cur_lk is lk:
                        if refs <= 1:
                            self._bind_locks.pop(key, None)
                        else:
                            self._bind_locks[key] = (cur_lk, refs - 1)

    def _discovery_timeout(self) -> float:
        rpc_t = float(resolve_cfg_value(self._config, "RPC_TIMEOUT", "rpc_timeout"))
        disc_t = float(resolve_cfg_value(self._config, "DISCOVERY_TIMEOUT", "discovery_timeout"))
        return min(rpc_t, disc_t)

    def _ensure_child(self, virtual_sid: str, server_id: str) -> Optional[Tuple[Any, str]]:
        entry = self._registry.get_or_create(server_id)
        if entry is None:
            return None
        pool, child_sessions = entry
        binding = self._sessions.get_child_binding(virtual_sid, server_id)
        if binding is not None:
            child_sid, _ = binding
            touched_wid = child_sessions.touch_worker(child_sid)
            if touched_wid is not None:
                return pool.worker(touched_wid), child_sid
        key = (virtual_sid, server_id)
        lk = self._acquire_bind_lock(key)
        try:
            return self._ensure_child_locked(virtual_sid, server_id, pool, child_sessions)
        finally:
            self._release_bind_lock(key, lk)

    def _ensure_child_locked(
        self,
        virtual_sid: str,
        server_id: str,
        pool: Any,
        child_sessions: Any,
    ) -> Optional[Tuple[Any, str]]:
        binding = self._sessions.get_child_binding(virtual_sid, server_id)
        if binding is not None:
            child_sid, _ = binding
            touched_wid = child_sessions.touch_worker(child_sid)
            if touched_wid is not None:
                return pool.worker(touched_wid), child_sid
            self._sessions.clear_child_binding(virtual_sid, server_id)
        client_params = self._sessions.get_client_params(virtual_sid)
        child_sid, _ = pool.initialize_session(client_params)
        worker_id = child_sessions.touch_worker(child_sid)
        if worker_id is None:
            child_sessions.delete(child_sid)
            return None
        worker = pool.worker(worker_id)
        proxy = _ForwardingSSEQueue(self._sessions, virtual_sid)
        child_sessions.add_sse_queue(child_sid, proxy)
        if not self._sessions.set_child_binding(
            virtual_sid, server_id, child_sid, worker_id, proxy, worker=worker
        ):
            child_sessions.remove_sse_queue(child_sid, proxy)
            child_sessions.delete(child_sid)
            return None
        return worker, child_sid

    def initialize(
        self,
        route: RouteTarget,
        init_params: Optional[Dict[str, Any]],
    ) -> Tuple[str, Dict[str, Any]]:
        default_proto = str(
            resolve_cfg_value(self._config, "DEFAULT_PROTOCOL_VERSION", "default_protocol_version")
        )
        proto = (init_params or {}).get("protocolVersion") or default_proto
        sid = self._sessions.create(route.target_id, init_params, registry=self._registry)
        init_result: Dict[str, Any] = {
            "protocolVersion": proto,
            "capabilities": {
                "tools": {"listChanged": True},
                "resources": {"listChanged": True},
                "prompts": {"listChanged": True},
            },
            "serverInfo": {
                "name": "gemini-web-mcp-bridge",
                "version": "1.0.0",
            },
        }
        return sid, init_result

    def _fanout_list(
        self,
        route: RouteTarget,
        sid: str,
        msg: Mapping[str, Any],
        client_id: Optional[str],
    ) -> Dict[str, Dict[str, Any]]:
        return fanout_list(
            route,
            sid,
            msg,
            client_id,
            timeout=self._discovery_timeout(),
            ensure_child=self._ensure_child,
            in_flight=self._in_flight,
        )

    def _dispatch_to_server(
        self,
        srv_id: str,
        virtual_sid: str,
        msg: Union[JsonRpcMessageDict, Mapping[str, Any]],
        client_id: Optional[str],
    ) -> JsonRpcMessageDict:
        try:
            child = self._ensure_child(virtual_sid, srv_id)
            if child is None:
                return {
                    "jsonrpc": "2.0",
                    "id": msg.get("id"),
                    "error": {"code": -32002, "message": f"Target server {srv_id!r} unavailable"},
                }
            worker, child_sid = child
            ctx = RequestContext(
                server_id=srv_id,
                session_id=child_sid,
                client_id=client_id,
                orig_req_id=msg.get("id"),
                orig_progress_token=extract_progress_token(msg),
            )
            req_key = self._in_flight.register(virtual_sid, msg.get("id"), srv_id, child_sid, worker)
            try:
                resp: JsonRpcMessageDict = worker.request(msg, context=ctx)
                return resp
            finally:
                self._in_flight.unregister(req_key, srv_id, child_sid, worker)
        except Exception as e:
            return {
                "jsonrpc": "2.0",
                "id": msg.get("id"),
                "error": {"code": -32002, "message": str(e)},
            }

    def _dispatch_notification(
        self,
        route: RouteTarget,
        sid: str,
        msg: Mapping[str, Any],
        client_id: Optional[str],
    ) -> None:
        method = msg.get("method")
        if not isinstance(method, str) or not method or method == "notifications/initialized":
            return
        if method == "notifications/cancelled":
            req_id = extract_cancel_request_id(msg)
            for srv_id, child_sid, worker in self._in_flight.lookup(sid, req_id):
                ctx = RequestContext(server_id=srv_id, session_id=child_sid, client_id=client_id)
                worker.notify(msg, context=ctx)
            return
        for srv_id in route.server_ids:
            binding = self._sessions.get_child_binding(sid, srv_id)
            if binding is not None:
                entry = self._registry.get_existing(srv_id)
                if entry is not None:
                    ctx = RequestContext(server_id=srv_id, session_id=binding[0], client_id=client_id)
                    entry[0].worker(binding[1]).notify(msg, context=ctx)

    def _dispatch_method(
        self,
        method: str,
        route: RouteTarget,
        sid: str,
        msg: Union[JsonRpcMessageDict, Mapping[str, Any]],
        client_id: Optional[str],
    ) -> JsonRpcMessageDict:
        if method == "tools/list":
            return handle_tools_list(
                route, sid, msg, client_id, sessions=self._sessions,
                effective_filter=self._effective_filter, effective_prefix=self._effective_tool_prefix,
                fanout=self._fanout_list,
            )
        if method == "tools/call":
            return handle_tools_call(
                route, sid, msg, client_id, sessions=self._sessions,
                effective_filter=self._effective_filter, effective_prefix=self._effective_tool_prefix,
                dispatch_to_server=self._dispatch_to_server,
            )
        if method in ("resources/list", "resources/templates/list"):
            key = "resources" if method == "resources/list" else "resourceTemplates"
            return handle_resources_list(route, sid, msg, client_id, key=key, sessions=self._sessions, fanout=self._fanout_list)
        if method in ("resources/read", "resources/subscribe", "resources/unsubscribe"):
            return handle_resource_by_uri(
                route, sid, msg, client_id, sessions=self._sessions,
                fanout=self._fanout_list, dispatch_to_server=self._dispatch_to_server,
            )
        if method == "prompts/list":
            return handle_prompts_list(
                route, sid, msg, client_id, sessions=self._sessions,
                sep=self._registry.tool_separator(), fanout=self._fanout_list,
            )
        if method == "prompts/get":
            return handle_prompts_get(
                route, sid, msg, client_id, sessions=self._sessions,
                sep=self._registry.tool_separator(), dispatch_to_server=self._dispatch_to_server,
            )
        if method == "completion/complete":
            return handle_completion_complete(
                route, sid, msg, client_id, sessions=self._sessions, sep=self._registry.tool_separator(),
                fanout=self._fanout_list, dispatch_to_server=self._dispatch_to_server,
            )
        fallback = self._registry.default_server
        target_srv = fallback if fallback in route.server_ids else route.server_ids[0]
        return self._dispatch_to_server(target_srv, sid, msg, client_id)

    def dispatch_one(
        self,
        route: RouteTarget,
        sid: str,
        msg: Union[JsonRpcMessageDict, Mapping[str, Any]],
        client_id: Optional[str] = None,
    ) -> Optional[JsonRpcMessageDict]:
        """Dispatch a single JSON-RPC message on an aggregated or bundle route."""
        method = msg.get("method")
        if "id" not in msg:
            self._dispatch_notification(route, sid, msg, client_id)
            return None
        if method is None and ("result" in msg or "error" in msg):
            return None
        if not isinstance(method, str) or not method:
            return {"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -32600, "message": "Invalid Request"}}
        if method == "ping":
            return {"jsonrpc": "2.0", "id": msg["id"], "result": {}}
        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": msg["id"],
                "error": {
                    "code": -32600,
                    "message": "Invalid Request: initialize cannot be batched or called on an existing session",
                    "data": {
                        "reason": "invalid_initialize",
                        "hint": "Send a standalone initialize request without Mcp-Session-Id to start a new session.",
                        "retryable": False,
                    },
                },
            }
        return self._dispatch_method(method, route, sid, msg, client_id)


__all__ = [
    "AggregatedRouter",
    "BundlePoolConfig",
    "MultiplexSessionManager",
    "RouteTarget",
    "ToolFilter",
    "filter_tools_list_response",
    "is_tool_allowed",
    "merge_tool_filters",
    "normalize_bundle_config",
    "normalize_tool_filter",
    "rewrite_and_check_tool_call",
]
