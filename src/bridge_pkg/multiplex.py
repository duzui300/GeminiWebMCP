"""AggregatedRouter and backwards-compatible multiplex re-exports.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import concurrent.futures
import threading
import time
from typing import Set, Any, Dict, List, Optional, Tuple

from .config import BridgeConfig, _log, resolve_cfg_value
from .multiplex_pagination import MAX_DISCOVERY_PAGES, fetch_paginated_list
from .multiplex_sessions import MultiplexSessionManager, _ForwardingSSEQueue
from .worker import RequestContext, extract_progress_token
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
        default_proto = str(resolve_cfg_value(self._config, "DEFAULT_PROTOCOL_VERSION", "default_protocol_version"))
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

    def _fetch_server_pages(
        self, route: RouteTarget, sid: str, srv_id: str, msg: Dict[str, Any],
        client_id: Optional[str], deadline: float,
    ) -> Optional[Dict[str, Any]]:
        child = self._ensure_child(sid, srv_id)
        if child is None:
            return None
        worker, child_sid = child
        ctx = RequestContext(
            server_id=srv_id, session_id=child_sid, client_id=client_id,
            orig_req_id=msg.get("id"), orig_progress_token=extract_progress_token(msg),
        )
        return fetch_paginated_list(
            worker=worker, ctx=ctx, msg=msg, deadline=deadline,
            target_id=route.target_id, srv_id=srv_id, log_fn=_log, max_pages=MAX_DISCOVERY_PAGES,
        )

    def _fanout_list(
        self,
        route: RouteTarget,
        sid: str,
        msg: Dict[str, Any],
        client_id: Optional[str],
    ) -> Dict[str, Dict[str, Any]]:
        timeout = self._discovery_timeout()
        deadline = time.monotonic() + timeout
        results: Dict[str, Dict[str, Any]] = {}
        server_ids = route.server_ids
        if not server_ids:
            return results

        def _query_one(srv_id: str) -> Tuple[str, Optional[Dict[str, Any]]]:
            try:
                return srv_id, self._fetch_server_pages(route, sid, srv_id, msg, client_id, deadline)
            except Exception as e:
                _log(f"mcp[{route.target_id}] fanout {msg.get('method')} failed on {srv_id}: {e}", level="WARNING")
                return srv_id, None

        max_workers = max(1, min(len(server_ids), 8))
        pool = concurrent.futures.ThreadPoolExecutor(max_workers=max_workers)
        try:
            futs = {pool.submit(_query_one, s): s for s in server_ids}
            wait_sec = max(0.1, deadline - time.monotonic()) + 0.5
            done, not_done = concurrent.futures.wait(futs.keys(), timeout=wait_sec)
            for fut in done:
                srv_id, resp = fut.result()
                if isinstance(resp, dict) and "result" in resp:
                    results[srv_id] = resp
            for fut in not_done:
                fut.cancel()
                _log(
                    f"mcp[{route.target_id}] fanout {msg.get('method')} timed out on {futs[fut]}",
                    level="WARNING",
                )
        finally:
            pool.shutdown(wait=False)
        return results

    def _warn_prefix_collisions(self, route: RouteTarget) -> None:
        by_prefix: Dict[str, List[str]] = {}
        for srv_id in route.server_ids:
            pref = self._effective_tool_prefix(route, srv_id)
            by_prefix.setdefault(pref, []).append(srv_id)
        for pref, members in by_prefix.items():
            if len(members) > 1:
                _log(
                    f"mcp[{route.target_id}] tool prefix collision {pref!r} shared by {members}",
                    level="WARNING",
                )

    def _handle_tools_list(
        self,
        route: RouteTarget,
        sid: str,
        msg: Dict[str, Any],
        client_id: Optional[str],
    ) -> Dict[str, Any]:
        self._warn_prefix_collisions(route)
        per_srv = self._fanout_list(route, sid, msg, client_id)
        merged_tools: List[Any] = []
        seen_names: Set[str] = set()
        owners: Dict[str, Tuple[str, str]] = {}
        ambiguous_names: Set[str] = set()
        for srv_id in route.server_ids:
            resp = per_srv.get(srv_id)
            if resp is None:
                continue
            filt = self._effective_filter(route, srv_id)
            prefix = self._effective_tool_prefix(route, srv_id)
            filtered = filter_tools_list_response(resp, filt, default_prefix=prefix)
            tools = (filtered.get("result") or {}).get("tools") or []
            for item in tools:
                if isinstance(item, dict) and isinstance(item.get("name"), str):
                    exposed = item["name"]
                    upstream = exposed[len(prefix):] if exposed.startswith(prefix) else exposed
                    if exposed in owners and owners[exposed][0] != srv_id:
                        ambiguous_names.add(exposed)
                    elif exposed not in owners:
                        owners[exposed] = (srv_id, upstream)
                    if exposed in seen_names:
                        continue
                    seen_names.add(exposed)
                merged_tools.append(item)
        for dup in ambiguous_names:
            owners.pop(dup, None)
        self._sessions.record_tool_owners(sid, owners)
        return {"jsonrpc": "2.0", "id": msg["id"], "result": {"tools": merged_tools}}

    def _resolve_tool_owner(
        self,
        route: RouteTarget,
        tool_name: str,
        *,
        sid: Optional[str] = None,
    ) -> Tuple[Optional[Tuple[str, str, Optional[ToolFilter]]], Optional[str]]:
        if sid is not None:
            recorded = self._sessions.lookup_tool_owner(sid, tool_name)
            if recorded is not None and recorded[0] in route.server_ids:
                r_srv, r_up = recorded
                return (r_srv, r_up, self._effective_filter(route, r_srv)), None
        candidates: List[Tuple[int, str, str, Optional[ToolFilter]]] = []
        for srv_id in route.server_ids:
            prefix = self._effective_tool_prefix(route, srv_id)
            if tool_name.startswith(prefix) and len(tool_name) > len(prefix):
                filt = self._effective_filter(route, srv_id)
                candidates.append((len(prefix), srv_id, tool_name[len(prefix):], filt))
        if not candidates:
            return None, None
        candidates.sort(key=lambda item: item[0], reverse=True)
        top_len = candidates[0][0]
        tied = [c for c in candidates if c[0] == top_len]
        if len(tied) > 1:
            allowed_tied = [c for c in tied if is_tool_allowed(c[2], c[3])]
            if len(allowed_tied) == 1:
                _, srv_id, upstream_name, filt = allowed_tied[0]
                return (srv_id, upstream_name, filt), None
            return None, f"Ambiguous tool prefix collision for {tool_name!r}"
        _, srv_id, upstream_name, filt = tied[0]
        return (srv_id, upstream_name, filt), None

    def _handle_tools_call(
        self,
        route: RouteTarget,
        sid: str,
        msg: Dict[str, Any],
        client_id: Optional[str],
    ) -> Dict[str, Any]:
        params = msg.get("params")
        raw_name = params.get("name") if isinstance(params, dict) else None
        if not isinstance(raw_name, str) or not raw_name:
            return {
                "jsonrpc": "2.0",
                "id": msg["id"],
                "error": {"code": -32602, "message": "Invalid params: missing tool name"},
            }
        owner, err_msg = self._resolve_tool_owner(route, raw_name, sid=sid)
        if owner is None:
            return {
                "jsonrpc": "2.0",
                "id": msg["id"],
                "error": {"code": -32602, "message": err_msg or f"Unknown or unpermitted tool {raw_name!r}"},
            }
        srv_id, upstream_name, filt = owner
        if not is_tool_allowed(upstream_name, filt):
            return {
                "jsonrpc": "2.0",
                "id": msg["id"],
                "error": {"code": -32602, "message": f"Tool {raw_name!r} is not permitted"},
            }
        new_params = dict(params) if isinstance(params, dict) else {}
        new_params["name"] = upstream_name
        sub_msg = dict(msg)
        sub_msg["params"] = new_params
        return self._dispatch_to_server(srv_id, sid, sub_msg, client_id)

    def _handle_resources_list(
        self,
        route: RouteTarget,
        sid: str,
        msg: Dict[str, Any],
        client_id: Optional[str],
        *,
        key: str,
    ) -> Dict[str, Any]:
        per_srv = self._fanout_list(route, sid, msg, client_id)
        merged: List[Any] = []
        for srv_id in route.server_ids:
            resp = per_srv.get(srv_id)
            if resp is None:
                continue
            items = (resp.get("result") or {}).get(key) or []
            if key == "resourceTemplates":
                tpls = [
                    it["uriTemplate"]
                    for it in items
                    if isinstance(it, dict) and isinstance(it.get("uriTemplate"), str)
                ]
                if tpls:
                    self._sessions.record_resource_templates(sid, tpls, srv_id)
            else:
                uris = [it["uri"] for it in items if isinstance(it, dict) and isinstance(it.get("uri"), str)]
                if uris:
                    self._sessions.record_resource_routes(sid, uris, srv_id)
            merged.extend(items)
        return {"jsonrpc": "2.0", "id": msg["id"], "result": {key: merged}}

    def _lookup_resource_owner(self, route: RouteTarget, sid: str, uri: str) -> Optional[str]:
        srv_id = self._sessions.lookup_resource_route(sid, uri)
        if srv_id is not None and srv_id in route.server_ids:
            return srv_id
        return self._sessions.lookup_resource_template_route(
            sid, uri, allowed_servers=route.server_ids
        )

    def _handle_resources_read(
        self,
        route: RouteTarget,
        sid: str,
        msg: Dict[str, Any],
        client_id: Optional[str],
    ) -> Dict[str, Any]:
        params = msg.get("params")
        uri = params.get("uri") if isinstance(params, dict) else None
        if not isinstance(uri, str) or not uri:
            return {
                "jsonrpc": "2.0",
                "id": msg["id"],
                "error": {"code": -32602, "message": "Invalid params: missing resource uri"},
            }
        srv_id = self._lookup_resource_owner(route, sid, uri)
        if srv_id is None:
            self._handle_resources_list(
                route,
                sid,
                {"jsonrpc": "2.0", "id": "res-discover", "method": "resources/list", "params": {}},
                client_id,
                key="resources",
            )
            srv_id = self._lookup_resource_owner(route, sid, uri)
        if srv_id is None:
            self._handle_resources_list(
                route,
                sid,
                {"jsonrpc": "2.0", "id": "res-tpl-discover", "method": "resources/templates/list", "params": {}},
                client_id,
                key="resourceTemplates",
            )
            srv_id = self._lookup_resource_owner(route, sid, uri)
        if srv_id is None:
            return {
                "jsonrpc": "2.0",
                "id": msg["id"],
                "error": {"code": -32602, "message": f"Unknown resource uri {uri!r}"},
            }
        return self._dispatch_to_server(srv_id, sid, msg, client_id)

    def _handle_prompts_list(
        self,
        route: RouteTarget,
        sid: str,
        msg: Dict[str, Any],
        client_id: Optional[str],
    ) -> Dict[str, Any]:
        sep = self._registry.tool_separator()
        per_srv = self._fanout_list(route, sid, msg, client_id)
        merged: List[Any] = []
        seen_names: Set[str] = set()
        owners: Dict[str, Tuple[str, str]] = {}
        ambiguous_names: Set[str] = set()
        for srv_id in route.server_ids:
            resp = per_srv.get(srv_id)
            if resp is None:
                continue
            for item in (resp.get("result") or {}).get("prompts") or []:
                if isinstance(item, dict) and isinstance(item.get("name"), str):
                    orig_name = item["name"]
                    exposed = f"{srv_id}{sep}{orig_name}"
                    if exposed in owners and owners[exposed][0] != srv_id:
                        ambiguous_names.add(exposed)
                    elif exposed not in owners:
                        owners[exposed] = (srv_id, orig_name)
                    if exposed in seen_names:
                        continue
                    seen_names.add(exposed)
                    out_item = dict(item)
                    out_item["name"] = exposed
                    merged.append(out_item)
        for dup in ambiguous_names:
            owners.pop(dup, None)
        self._sessions.record_prompt_owners(sid, owners)
        return {"jsonrpc": "2.0", "id": msg["id"], "result": {"prompts": merged}}

    def _handle_prompts_get(
        self,
        route: RouteTarget,
        sid: str,
        msg: Dict[str, Any],
        client_id: Optional[str],
    ) -> Dict[str, Any]:
        sep = self._registry.tool_separator()
        params = msg.get("params")
        raw_name = params.get("name") if isinstance(params, dict) else None
        if not isinstance(raw_name, str) or not raw_name:
            return {
                "jsonrpc": "2.0",
                "id": msg["id"],
                "error": {"code": -32602, "message": "Invalid params: missing prompt name"},
            }
        recorded = self._sessions.lookup_prompt_owner(sid, raw_name)
        if recorded is not None and recorded[0] in route.server_ids:
            srv_id, orig_name = recorded
        else:
            candidates: List[Tuple[int, str, str]] = [
                (len(f"{s}{sep}"), s, raw_name[len(f"{s}{sep}"):])
                for s in route.server_ids
                if raw_name.startswith(f"{s}{sep}") and len(raw_name) > len(f"{s}{sep}")
            ]
            if not candidates:
                return {"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -32602, "message": f"Unknown prompt {raw_name!r}"}}
            candidates.sort(key=lambda item: item[0], reverse=True)
            _, srv_id, orig_name = candidates[0]
        new_params = dict(params) if isinstance(params, dict) else {}
        new_params["name"] = orig_name
        sub_msg = dict(msg)
        sub_msg["params"] = new_params
        return self._dispatch_to_server(srv_id, sid, sub_msg, client_id)

    def _dispatch_to_server(
        self,
        srv_id: str,
        virtual_sid: str,
        msg: Dict[str, Any],
        client_id: Optional[str],
    ) -> Dict[str, Any]:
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
            resp: Dict[str, Any] = worker.request(msg, context=ctx)
            return resp
        except Exception as e:
            return {
                "jsonrpc": "2.0",
                "id": msg.get("id"),
                "error": {"code": -32002, "message": str(e)},
            }

    def dispatch_one(
        self,
        route: RouteTarget,
        sid: str,
        msg: Dict[str, Any],
        client_id: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """Dispatch a single JSON-RPC message on an aggregated or bundle route."""
        method = msg.get("method")
        if "id" not in msg:
            if isinstance(method, str) and method and method != "notifications/initialized":
                for srv_id in route.server_ids:
                    binding = self._sessions.get_child_binding(sid, srv_id)
                    if binding is not None:
                        entry = self._registry.get_existing(srv_id)
                        if entry is not None:
                            ctx = RequestContext(server_id=srv_id, session_id=binding[0], client_id=client_id)
                            entry[0].worker(binding[1]).notify(msg, context=ctx)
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
        if method == "tools/list":
            return self._handle_tools_list(route, sid, msg, client_id)
        if method == "tools/call":
            return self._handle_tools_call(route, sid, msg, client_id)
        if method == "resources/list":
            return self._handle_resources_list(route, sid, msg, client_id, key="resources")
        if method == "resources/templates/list":
            return self._handle_resources_list(route, sid, msg, client_id, key="resourceTemplates")
        if method == "resources/read":
            return self._handle_resources_read(route, sid, msg, client_id)
        if method == "prompts/list":
            return self._handle_prompts_list(route, sid, msg, client_id)
        if method == "prompts/get":
            return self._handle_prompts_get(route, sid, msg, client_id)
        # Forward non-multiplexed / custom methods to default_server (or first member).
        fallback = self._registry.default_server
        target_srv = fallback if fallback in route.server_ids else route.server_ids[0]
        return self._dispatch_to_server(target_srv, sid, msg, client_id)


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
