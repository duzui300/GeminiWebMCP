"""Tool filtering, virtual bundles, and aggregated /mcp multiplexing.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import concurrent.futures
from dataclasses import dataclass
import fnmatch
import threading
import time
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple
import uuid

from .config import BridgeConfig, _log, resolve_cfg_value
from .sessions import QueueLike, SessionManager, _SSEStream
from .worker import RequestContext, extract_progress_token


@dataclass(frozen=True)
class ToolFilter:
    """Immutable glob allow/deny tool filter and optional name prefix."""

    allow: Tuple[str, ...] = ()
    deny: Tuple[str, ...] = ()
    prefix: Optional[str] = None


def normalize_tool_filter(raw: Any) -> Optional[ToolFilter]:
    """Normalize a registry ToolFilterConfig, ToolFilter, or dict into ToolFilter."""
    if raw is None:
        return None
    if isinstance(raw, ToolFilter):
        return raw
    if isinstance(raw, Mapping):
        allow = tuple(str(p) for p in (raw.get("allow") or ()))
        deny = tuple(str(p) for p in (raw.get("deny") or ()))
        prefix = raw.get("prefix")
        return ToolFilter(allow=allow, deny=deny, prefix=str(prefix) if prefix else None)
    if hasattr(raw, "allow") and hasattr(raw, "deny"):
        prefix = getattr(raw, "prefix", None)
        return ToolFilter(
            allow=tuple(raw.allow),
            deny=tuple(raw.deny),
            prefix=str(prefix) if prefix else None,
        )
    return None


def is_tool_allowed(tool_name: str, filt: Optional[ToolFilter]) -> bool:
    """Return True iff *tool_name* passes *filt* (allow then deny; deny always wins)."""
    if filt is None:
        return True
    if filt.allow and not any(fnmatch.fnmatchcase(tool_name, pat) for pat in filt.allow):
        return False
    if filt.deny and any(fnmatch.fnmatchcase(tool_name, pat) for pat in filt.deny):
        return False
    return True


def filter_tools_list_response(
    resp: Dict[str, Any],
    filt: Optional[ToolFilter],
    *,
    default_prefix: Optional[str] = None,
) -> Dict[str, Any]:
    """Apply *filt* and prefix to a JSON-RPC ``tools/list`` response without mutating input."""
    result = resp.get("result")
    if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
        return resp
    eff_prefix = (filt.prefix if (filt is not None and filt.prefix) else None) or default_prefix
    if filt is None and not eff_prefix:
        return resp
    filtered_tools: List[Any] = []
    for item in result["tools"]:
        if not isinstance(item, dict):
            continue
        name = item.get("name")
        if not isinstance(name, str) or not name:
            continue
        if not is_tool_allowed(name, filt):
            continue
        out_item = dict(item)
        if eff_prefix:
            out_item["name"] = f"{eff_prefix}{name}"
        filtered_tools.append(out_item)
    new_result = dict(result)
    new_result["tools"] = filtered_tools
    new_resp = dict(resp)
    new_resp["result"] = new_result
    return new_resp


def rewrite_and_check_tool_call(
    msg: Dict[str, Any],
    filt: Optional[ToolFilter],
) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
    """Validate and strip prefix for a direct-route ``tools/call`` request."""
    if filt is None:
        return msg, None
    params = msg.get("params")
    if not isinstance(params, dict):
        return msg, None
    raw_name = params.get("name")
    if not isinstance(raw_name, str) or not raw_name:
        return msg, None
    upstream_name = raw_name
    if filt.prefix:
        if not raw_name.startswith(filt.prefix):
            return None, {
                "jsonrpc": "2.0",
                "id": msg.get("id"),
                "error": {"code": -32602, "message": f"Tool {raw_name!r} is not permitted"},
            }
        upstream_name = raw_name[len(filt.prefix):]
    if not upstream_name or not is_tool_allowed(upstream_name, filt):
        return None, {
            "jsonrpc": "2.0",
            "id": msg.get("id"),
            "error": {"code": -32602, "message": f"Tool {raw_name!r} is not permitted"},
        }
    if upstream_name == raw_name:
        return msg, None
    new_params = dict(params)
    new_params["name"] = upstream_name
    new_msg = dict(msg)
    new_msg["params"] = new_params
    return new_msg, None


@dataclass(frozen=True)
class BundlePoolConfig:
    """Immutable bridge runtime representation of a virtual bundle."""

    id: str
    servers: Tuple[str, ...]
    description: str = ""
    tools: Tuple[Tuple[str, ToolFilter], ...] = ()

    def tool_override_for(self, server_id: str) -> Optional[ToolFilter]:
        for sid, filt in self.tools:
            if sid == server_id:
                return filt
        return None


def normalize_bundle_config(bundle_id: str, raw: Any) -> BundlePoolConfig:
    """Normalize a registry BundleSpec, BundlePoolConfig, or dict into BundlePoolConfig."""
    if isinstance(raw, BundlePoolConfig):
        return raw
    if isinstance(raw, Mapping):
        servers = tuple(str(s) for s in (raw.get("servers") or ()))
        desc = str(raw.get("description", "") or "")
        raw_tools = raw.get("tools") or {}
    else:
        servers = tuple(getattr(raw, "servers", ()))
        desc = str(getattr(raw, "description", "") or "")
        raw_tools = getattr(raw, "tools", {}) or {}
    tool_items: List[Tuple[str, ToolFilter]] = []
    if isinstance(raw_tools, Mapping):
        for sid, tf_raw in raw_tools.items():
            tf = normalize_tool_filter(tf_raw)
            if tf is not None:
                tool_items.append((str(sid), tf))
    return BundlePoolConfig(
        id=bundle_id,
        servers=servers,
        description=desc,
        tools=tuple(tool_items),
    )


@dataclass(frozen=True)
class RouteTarget:
    """Resolved MCP route target: direct server, aggregated /mcp, or virtual bundle."""

    kind: str  # "server" | "aggregate" | "bundle" | "bundle_empty"
    target_id: str
    server_ids: Tuple[str, ...]
    bundle: Optional[BundlePoolConfig] = None


class _ForwardingSSEQueue(_SSEStream):
    """Lightweight queue attached to a child session that forwards notifications to a virtual session."""

    def __init__(self, manager: MultiplexSessionManager, virtual_sid: str) -> None:
        super().__init__(maxsize=1)
        self._manager = manager
        self._virtual_sid = virtual_sid

    def put(self, item: Any) -> bool:
        if item is not None:
            self._manager.deliver_to_session(self._virtual_sid, item)
        return True

    def close(self) -> None:
        with self._lock:
            self._closed = True


class MultiplexSessionManager:
    """Manages virtual aggregated/bundle MCP sessions mapped to child server bindings."""

    def __init__(
        self,
        ttl: Optional[float] = None,
        max_sessions: Optional[int] = None,
        *,
        config: Optional[BridgeConfig] = None,
    ) -> None:
        self._config = config
        self._lock = threading.Lock()
        self._sessions: Dict[str, Dict[str, Any]] = {}
        self._ttl: float = (
            float(resolve_cfg_value(config, "SESSION_TIMEOUT", "session_timeout"))
            if ttl is None
            else float(ttl)
        )
        self._max_sessions: int = (
            int(resolve_cfg_value(config, "MAX_SESSIONS", "max_sessions"))
            if max_sessions is None
            else int(max_sessions)
        )

    def _evict_locked(self, now: float) -> Tuple[List[QueueLike], List[Dict[str, Any]]]:
        queues_to_close: List[QueueLike] = []
        evicted: List[Dict[str, Any]] = []
        expired = [
            sid for sid, s in self._sessions.items()
            if (now - s["last_used"] > self._ttl) and not s["queues"]
        ]
        for sid in expired:
            s = self._sessions.pop(sid, None)
            if s is not None:
                evicted.append(s)
        while len(self._sessions) >= self._max_sessions:
            victim = min(
                self._sessions.items(),
                key=lambda kv: (1 if kv[1]["queues"] else 0, kv[1]["last_used"]),
            )[0]
            s = self._sessions.pop(victim, None)
            if s is not None:
                queues_to_close.extend(list(s["queues"]))
                evicted.append(s)
        return queues_to_close, evicted

    @staticmethod
    def _teardown_bindings(sessions_list: List[Dict[str, Any]], registry: Any) -> None:
        if registry is None:
            return
        for s in sessions_list:
            bindings: Dict[str, Tuple[str, int]] = s.get("child_bindings") or {}
            proxies: Dict[str, _ForwardingSSEQueue] = s.get("child_proxies") or {}
            for srv_id, (child_sid, _) in list(bindings.items()):
                entry = registry.get_existing(srv_id)
                if entry is None:
                    continue
                _, child_sessions = entry
                proxy = proxies.get(srv_id)
                if proxy is not None:
                    child_sessions.remove_sse_queue(child_sid, proxy)
                child_sessions.delete(child_sid)

    def create(
        self,
        route_key: str,
        client_params: Optional[Dict[str, Any]],
        registry: Any = None,
    ) -> str:
        now = time.monotonic()
        sid = str(uuid.uuid4())
        with self._lock:
            queues, evicted = self._evict_locked(now)
            self._sessions[sid] = {
                "route_key": route_key,
                "client_params": dict(client_params) if isinstance(client_params, dict) else None,
                "child_bindings": {},
                "child_proxies": {},
                "resource_routes": {},
                "queues": [],
                "created": now,
                "last_used": now,
            }
        for q in queues:
            SessionManager._push_sentinel(q)
        self._teardown_bindings(evicted, registry)
        return sid

    def touch(self, sid: str, route_key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            s = self._sessions.get(sid)
            if s is None or s["route_key"] != route_key:
                return False
            s["last_used"] = now
            return True

    def get_client_params(self, sid: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            s = self._sessions.get(sid)
            if s is None or s["client_params"] is None:
                return None
            return dict(s["client_params"])

    def get_child_binding(self, sid: str, server_id: str) -> Optional[Tuple[str, int]]:
        with self._lock:
            s = self._sessions.get(sid)
            if s is None:
                return None
            return s["child_bindings"].get(server_id)

    def set_child_binding(
        self,
        sid: str,
        server_id: str,
        child_sid: str,
        worker_id: int,
        proxy: _ForwardingSSEQueue,
    ) -> bool:
        with self._lock:
            s = self._sessions.get(sid)
            if s is None:
                return False
            s["child_bindings"][server_id] = (child_sid, worker_id)
            s["child_proxies"][server_id] = proxy
            return True

    def record_resource_routes(self, sid: str, uris: Iterable[str], server_id: str) -> None:
        with self._lock:
            s = self._sessions.get(sid)
            if s is None:
                return
            for uri in uris:
                s["resource_routes"][uri] = server_id

    def lookup_resource_route(self, sid: str, uri: str) -> Optional[str]:
        with self._lock:
            s = self._sessions.get(sid)
            if s is None:
                return None
            return s["resource_routes"].get(uri)

    def add_sse_queue(self, sid: str, route_key: str, q: QueueLike) -> bool:
        evicted: Optional[QueueLike] = None
        with self._lock:
            s = self._sessions.get(sid)
            if s is None or s["route_key"] != route_key:
                return False
            s["last_used"] = time.monotonic()
            if len(s["queues"]) >= 4:
                evicted = s["queues"].pop(0)
            s["queues"].append(q)
        if evicted is not None:
            SessionManager._push_sentinel(evicted)
        return True

    def remove_sse_queue(self, sid: str, q: QueueLike) -> None:
        with self._lock:
            s = self._sessions.get(sid)
            if s and q in s["queues"]:
                s["queues"].remove(q)
                s["last_used"] = time.monotonic()

    def deliver_to_session(self, sid: str, msg_obj: Any) -> None:
        with self._lock:
            s = self._sessions.get(sid)
            if s is None:
                return
            queues = list(s["queues"])
        SessionManager._enqueue_to_queues(queues, msg_obj)

    def delete(self, sid: str, route_key: str, registry: Any = None) -> bool:
        with self._lock:
            s = self._sessions.get(sid)
            if s is None or s["route_key"] != route_key:
                return False
            self._sessions.pop(sid, None)
            queues = list(s["queues"])
        for q in queues:
            SessionManager._push_sentinel(q)
        self._teardown_bindings([s], registry)
        return True

    def cleanup_servers(self, server_ids: Sequence[str], registry: Any = None) -> None:
        """Detach and close child bindings for servers stopped/restarted during reload."""
        if not server_ids:
            return
        targets = set(server_ids)
        detached: List[Tuple[str, str, Optional[_ForwardingSSEQueue]]] = []
        with self._lock:
            for s in self._sessions.values():
                for srv_id in list(s["child_bindings"].keys()):
                    if srv_id in targets:
                        child_sid, _ = s["child_bindings"].pop(srv_id)
                        proxy = s["child_proxies"].pop(srv_id, None)
                        detached.append((srv_id, child_sid, proxy))
                s["resource_routes"] = {
                    u: sid for u, sid in s["resource_routes"].items() if sid not in targets
                }
        if registry is None:
            return
        for srv_id, child_sid, proxy in detached:
            entry = registry.get_existing(srv_id)
            if entry is None:
                continue
            _, child_sessions = entry
            if proxy is not None:
                child_sessions.remove_sse_queue(child_sid, proxy)
            child_sessions.delete(child_sid)

    def close_all(self, registry: Any = None) -> None:
        with self._lock:
            all_sessions = list(self._sessions.values())
            all_queues = [q for s in all_sessions for q in s["queues"]]
            self._sessions.clear()
        for q in all_queues:
            SessionManager._push_sentinel(q)
        self._teardown_bindings(all_sessions, registry)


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

    def _effective_filter(self, route: RouteTarget, server_id: str) -> Optional[ToolFilter]:
        if route.bundle is not None:
            override = route.bundle.tool_override_for(server_id)
            if override is not None:
                return override
        return self._registry.server_tool_filter(server_id)

    def _effective_tool_prefix(self, route: RouteTarget, server_id: str) -> str:
        filt = self._effective_filter(route, server_id)
        if filt is not None and filt.prefix:
            return filt.prefix
        sep = self._registry.tool_separator()
        return f"{server_id}{sep}"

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
            child_sid, worker_id = binding
            touched_wid = child_sessions.touch_worker(child_sid)
            if touched_wid is not None:
                return pool.worker(touched_wid), child_sid
        client_params = self._sessions.get_client_params(virtual_sid)
        child_sid, _ = pool.initialize_session(client_params)
        worker_id = child_sessions.touch_worker(child_sid)
        if worker_id is None:
            return None
        proxy = _ForwardingSSEQueue(self._sessions, virtual_sid)
        child_sessions.add_sse_queue(child_sid, proxy)
        if not self._sessions.set_child_binding(virtual_sid, server_id, child_sid, worker_id, proxy):
            child_sessions.remove_sse_queue(child_sid, proxy)
            child_sessions.delete(child_sid)
            return None
        return pool.worker(worker_id), child_sid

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

    def _fanout_list(
        self,
        route: RouteTarget,
        sid: str,
        msg: Dict[str, Any],
        client_id: Optional[str],
    ) -> Dict[str, Dict[str, Any]]:
        timeout = self._discovery_timeout()
        results: Dict[str, Dict[str, Any]] = {}
        server_ids = route.server_ids
        if not server_ids:
            return results

        def _query_one(srv_id: str) -> Tuple[str, Optional[Dict[str, Any]]]:
            try:
                child = self._ensure_child(sid, srv_id)
                if child is None:
                    return srv_id, None
                worker, child_sid = child
                ctx = RequestContext(
                    server_id=srv_id,
                    session_id=child_sid,
                    client_id=client_id,
                    orig_req_id=msg.get("id"),
                    orig_progress_token=extract_progress_token(msg),
                )
                return srv_id, worker.request(msg, timeout=timeout, context=ctx)
            except Exception as e:
                _log(f"mcp[{route.target_id}] fanout {msg.get('method')} failed on {srv_id}: {e}", level="WARNING")
                return srv_id, None

        max_workers = max(1, min(len(server_ids), 8))
        pool = concurrent.futures.ThreadPoolExecutor(max_workers=max_workers)
        try:
            futs = {pool.submit(_query_one, s): s for s in server_ids}
            done, not_done = concurrent.futures.wait(futs.keys(), timeout=timeout + 0.5)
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

    def _handle_tools_list(
        self,
        route: RouteTarget,
        sid: str,
        msg: Dict[str, Any],
        client_id: Optional[str],
    ) -> Dict[str, Any]:
        per_srv = self._fanout_list(route, sid, msg, client_id)
        merged_tools: List[Any] = []
        for srv_id in route.server_ids:
            resp = per_srv.get(srv_id)
            if resp is None:
                continue
            filt = self._effective_filter(route, srv_id)
            prefix = self._effective_tool_prefix(route, srv_id)
            filtered = filter_tools_list_response(resp, filt, default_prefix=prefix)
            tools = (filtered.get("result") or {}).get("tools") or []
            merged_tools.extend(tools)
        return {"jsonrpc": "2.0", "id": msg["id"], "result": {"tools": merged_tools}}

    def _resolve_tool_owner(
        self,
        route: RouteTarget,
        tool_name: str,
    ) -> Optional[Tuple[str, str, Optional[ToolFilter]]]:
        candidates: List[Tuple[int, str, str, Optional[ToolFilter]]] = []
        for srv_id in route.server_ids:
            prefix = self._effective_tool_prefix(route, srv_id)
            if tool_name.startswith(prefix) and len(tool_name) > len(prefix):
                filt = self._effective_filter(route, srv_id)
                candidates.append((len(prefix), srv_id, tool_name[len(prefix):], filt))
        if not candidates:
            return None
        candidates.sort(key=lambda item: item[0], reverse=True)
        _, srv_id, upstream_name, filt = candidates[0]
        return srv_id, upstream_name, filt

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
        owner = self._resolve_tool_owner(route, raw_name)
        if owner is None:
            return {
                "jsonrpc": "2.0",
                "id": msg["id"],
                "error": {"code": -32602, "message": f"Unknown or unpermitted tool {raw_name!r}"},
            }
        srv_id, upstream_name, filt = owner
        if not is_tool_allowed(upstream_name, filt):
            return {
                "jsonrpc": "2.0",
                "id": msg["id"],
                "error": {"code": -32602, "message": f"Tool {raw_name!r} is not permitted"},
            }
        new_params = dict(params)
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
            uris = [it["uri"] for it in items if isinstance(it, dict) and isinstance(it.get("uri"), str)]
            if uris:
                self._sessions.record_resource_routes(sid, uris, srv_id)
            merged.extend(items)
        return {"jsonrpc": "2.0", "id": msg["id"], "result": {key: merged}}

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
        srv_id = self._sessions.lookup_resource_route(sid, uri)
        if srv_id is None or srv_id not in route.server_ids:
            self._handle_resources_list(
                route,
                sid,
                {"jsonrpc": "2.0", "id": "res-discover", "method": "resources/list", "params": {}},
                client_id,
                key="resources",
            )
            srv_id = self._sessions.lookup_resource_route(sid, uri)
        if srv_id is None or srv_id not in route.server_ids:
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
        for srv_id in route.server_ids:
            resp = per_srv.get(srv_id)
            if resp is None:
                continue
            for item in (resp.get("result") or {}).get("prompts") or []:
                if isinstance(item, dict) and isinstance(item.get("name"), str):
                    out_item = dict(item)
                    out_item["name"] = f"{srv_id}{sep}{item['name']}"
                    merged.append(out_item)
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
        owner: Optional[Tuple[str, str]] = None
        for srv_id in route.server_ids:
            pref = f"{srv_id}{sep}"
            if raw_name.startswith(pref) and len(raw_name) > len(pref):
                owner = (srv_id, raw_name[len(pref):])
                break
        if owner is None:
            return {
                "jsonrpc": "2.0",
                "id": msg["id"],
                "error": {"code": -32602, "message": f"Unknown prompt {raw_name!r}"},
            }
        srv_id, orig_name = owner
        new_params = dict(params)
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
            return worker.request(msg, context=ctx)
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
            _, init_res = self.initialize(route, msg.get("params") if isinstance(msg.get("params"), dict) else None)
            return {"jsonrpc": "2.0", "id": msg["id"], "result": init_res}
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
    "normalize_bundle_config",
    "normalize_tool_filter",
    "rewrite_and_check_tool_call",
]
