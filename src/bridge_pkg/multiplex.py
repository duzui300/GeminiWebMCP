"""Tool filtering, virtual bundles, and aggregated /mcp multiplexing.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import concurrent.futures
from dataclasses import dataclass
import fnmatch
import re
import threading
import time
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple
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
    required_allow: Tuple[str, ...] = ()


def merge_tool_filters(
    base: Optional[ToolFilter],
    override: Optional[ToolFilter],
) -> Optional[ToolFilter]:
    """Merge server-level *base* filter with bundle *override* (bundle can only restrict)."""
    if base is None:
        return override
    if override is None:
        return base
    merged_deny = tuple(dict.fromkeys(base.deny + override.deny))
    merged_prefix = override.prefix if override.prefix is not None else base.prefix
    if base.allow and override.allow:
        merged_req = tuple(dict.fromkeys(base.required_allow + base.allow))
        merged_allow = override.allow
    elif base.allow:
        merged_req = base.required_allow
        merged_allow = base.allow
    else:
        merged_req = base.required_allow
        merged_allow = override.allow
    return ToolFilter(
        allow=merged_allow,
        deny=merged_deny,
        prefix=merged_prefix,
        required_allow=merged_req,
    )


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
    if filt.required_allow and not any(fnmatch.fnmatchcase(tool_name, pat) for pat in filt.required_allow):
        return False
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


_URI_TEMPLATE_EXPR_RE = re.compile(r"\{([+#./;?&]?)[^{}]+\}")


def _compile_uri_template(uri_template: str) -> Optional[Tuple[re.Pattern[str], int]]:
    """Compile an RFC 6570 URI template into (regex, literal_specificity)."""
    if not isinstance(uri_template, str) or not uri_template or "{" not in uri_template:
        return None
    parts: List[str] = ["\\A"]
    literal_len = 0
    pos = 0
    for m in _URI_TEMPLATE_EXPR_RE.finditer(uri_template):
        lit = uri_template[pos:m.start()]
        if lit:
            parts.append(re.escape(lit))
            literal_len += len(lit)
        op = m.group(1)
        if op == "+":
            parts.append("[^?#]+")
        elif op == "#":
            parts.append("#.*")
        elif op == "/":
            parts.append("(?:/[^/?#]+)+")
        elif op in ("?", "&"):
            parts.append("(?:[?&][^#]*)?")
        elif op == ".":
            parts.append("(?:\\.[^/?#]+)+")
        else:
            parts.append("[^/?#]+")
        pos = m.end()
    tail = uri_template[pos:]
    if tail:
        parts.append(re.escape(tail))
        literal_len += len(tail)
    parts.append("\\Z")
    try:
        return re.compile("".join(parts)), literal_len
    except re.error:
        return None


class _ForwardingSSEQueue(_SSEStream):
    """Lightweight queue attached to a child session that forwards notifications to a virtual session."""

    def __init__(self, manager: MultiplexSessionManager, virtual_sid: str) -> None:
        super().__init__(maxsize=1)
        self._manager = manager
        self._virtual_sid = virtual_sid

    @property
    def blocks_eviction(self) -> bool:
        """Only protect the child session from TTL eviction while the virtual session has open SSE."""
        return self._manager.has_active_sse(self._virtual_sid)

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
    def _teardown_bindings(
        sessions_list: List[Dict[str, Any]],
        registry: Any,
        stopped_entries: Optional[Mapping[str, Any]] = None,
    ) -> None:
        for s in sessions_list:
            stream_workers: Dict[str, Any] = s.get("stream_workers") or {}
            for worker in list(stream_workers.values()):
                try:
                    worker.end_stream()
                except Exception:
                    pass
            stream_workers.clear()
            if registry is None and not stopped_entries:
                continue
            bindings: Dict[str, Tuple[str, int]] = s.get("child_bindings") or {}
            proxies: Dict[str, _ForwardingSSEQueue] = s.get("child_proxies") or {}
            for srv_id, (child_sid, _) in list(bindings.items()):
                entry = stopped_entries.get(srv_id) if stopped_entries else None
                if entry is None and registry is not None:
                    entry = registry.get_existing(srv_id)
                if entry is None:
                    continue
                _, child_sessions = entry
                proxy = proxies.get(srv_id)
                if proxy is not None:
                    child_sessions.remove_sse_queue(child_sid, proxy)
                child_sessions.delete(child_sid)

    def has_active_sse(self, sid: str) -> bool:
        with self._lock:
            s = self._sessions.get(sid)
            return bool(s and s["queues"])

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
                "stream_workers": {},
                "resource_routes": {},
                "resource_templates": [],
                "tool_owners": {},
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

    def clear_child_binding(self, sid: str, server_id: str) -> None:
        worker_to_end: Any = None
        with self._lock:
            s = self._sessions.get(sid)
            if s is None:
                return
            s["child_bindings"].pop(server_id, None)
            s["child_proxies"].pop(server_id, None)
            worker_to_end = s["stream_workers"].pop(server_id, None)
        if worker_to_end is not None:
            try:
                worker_to_end.end_stream()
            except Exception:
                pass

    def set_child_binding(
        self,
        sid: str,
        server_id: str,
        child_sid: str,
        worker_id: int,
        proxy: _ForwardingSSEQueue,
        *,
        worker: Any = None,
    ) -> bool:
        need_begin = False
        with self._lock:
            s = self._sessions.get(sid)
            if s is None or server_id in s["child_bindings"]:
                return False
            s["child_bindings"][server_id] = (child_sid, worker_id)
            s["child_proxies"][server_id] = proxy
            if s["queues"] and worker is not None:
                s["stream_workers"][server_id] = worker
                need_begin = True
        if need_begin and worker is not None:
            worker.begin_stream()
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

    def record_resource_templates(self, sid: str, templates: Iterable[str], server_id: str) -> None:
        compiled: List[Tuple[str, str, re.Pattern[str], int]] = []
        for tpl in templates:
            res = _compile_uri_template(tpl)
            if res is not None:
                compiled.append((server_id, tpl, res[0], res[1]))
        if not compiled:
            return
        with self._lock:
            s = self._sessions.get(sid)
            if s is None:
                return
            existing = [t for t in s["resource_templates"] if t[0] != server_id]
            existing.extend(compiled)
            s["resource_templates"] = existing

    def lookup_resource_template_route(
        self,
        sid: str,
        uri: str,
        *,
        allowed_servers: Optional[Sequence[str]] = None,
    ) -> Optional[str]:
        allowed = set(allowed_servers) if allowed_servers is not None else None
        with self._lock:
            s = self._sessions.get(sid)
            if s is None:
                return None
            templates = list(s["resource_templates"])
        best: Optional[Tuple[int, str]] = None
        for srv_id, _, pat, lit_len in templates:
            if allowed is not None and srv_id not in allowed:
                continue
            if pat.match(uri):
                if best is None or lit_len > best[0]:
                    best = (lit_len, srv_id)
        return best[1] if best is not None else None

    def record_tool_owners(
        self,
        sid: str,
        owners: Mapping[str, Tuple[str, str]],
    ) -> None:
        with self._lock:
            s = self._sessions.get(sid)
            if s is None:
                return
            s["tool_owners"] = dict(owners)

    def lookup_tool_owner(self, sid: str, tool_name: str) -> Optional[Tuple[str, str]]:
        with self._lock:
            s = self._sessions.get(sid)
            if s is None:
                return None
            return s["tool_owners"].get(tool_name)

    def add_sse_queue(
        self,
        sid: str,
        route_key: str,
        q: QueueLike,
        *,
        registry: Any = None,
    ) -> bool:
        evicted: Optional[QueueLike] = None
        bound_snapshot: List[Tuple[str, int]] = []
        with self._lock:
            s = self._sessions.get(sid)
            if s is None or s["route_key"] != route_key:
                return False
            was_empty = len(s["queues"]) == 0
            s["last_used"] = time.monotonic()
            if len(s["queues"]) >= 4:
                evicted = s["queues"].pop(0)
            s["queues"].append(q)
            if was_empty and registry is not None:
                bound_snapshot = [(srv_id, wid) for srv_id, (_, wid) in s["child_bindings"].items()]
        if evicted is not None:
            SessionManager._push_sentinel(evicted)
        if bound_snapshot and registry is not None:
            self._attach_stream_workers(sid, bound_snapshot, registry)
        return True

    def _attach_stream_workers(
        self,
        sid: str,
        bound_snapshot: List[Tuple[str, int]],
        registry: Any,
    ) -> None:
        to_begin: List[Any] = []
        for srv_id, wid in bound_snapshot:
            entry = registry.get_existing(srv_id)
            if entry is None:
                continue
            worker = entry[0].worker(wid)
            with self._lock:
                s = self._sessions.get(sid)
                if s is None or not s["queues"]:
                    break
                if srv_id not in s["stream_workers"]:
                    s["stream_workers"][srv_id] = worker
                    to_begin.append(worker)
        for w in to_begin:
            w.begin_stream()

    def remove_sse_queue(self, sid: str, q: QueueLike) -> None:
        workers_to_end: List[Any] = []
        with self._lock:
            s = self._sessions.get(sid)
            if s and q in s["queues"]:
                s["queues"].remove(q)
                s["last_used"] = time.monotonic()
                if not s["queues"] and s["stream_workers"]:
                    workers_to_end = list(s["stream_workers"].values())
                    s["stream_workers"].clear()
        for w in workers_to_end:
            try:
                w.end_stream()
            except Exception:
                pass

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

    def cleanup_servers(
        self,
        server_ids: Sequence[str],
        registry: Any = None,
        *,
        stopped_entries: Optional[Mapping[str, Any]] = None,
    ) -> None:
        """Detach and close child bindings for servers stopped/restarted during reload."""
        if not server_ids:
            return
        targets = set(server_ids)
        detached: List[Tuple[str, str, Optional[_ForwardingSSEQueue], Any]] = []
        with self._lock:
            for s in self._sessions.values():
                self._detach_session_servers_locked(s, targets, detached)
        self._finalize_detached(detached, registry, stopped_entries)

    @staticmethod
    def _detach_session_servers_locked(
        s: Dict[str, Any],
        targets: Set[str],
        detached: List[Tuple[str, str, Optional[_ForwardingSSEQueue], Any]],
    ) -> None:
        for srv_id in list(s["child_bindings"].keys()):
            if srv_id in targets:
                child_sid, _ = s["child_bindings"].pop(srv_id)
                proxy = s["child_proxies"].pop(srv_id, None)
                worker = s["stream_workers"].pop(srv_id, None)
                detached.append((srv_id, child_sid, proxy, worker))
        s["resource_routes"] = {
            u: sid for u, sid in s["resource_routes"].items() if sid not in targets
        }
        s["resource_templates"] = [
            t for t in s["resource_templates"] if t[0] not in targets
        ]
        s["tool_owners"] = {
            name: pair for name, pair in s["tool_owners"].items() if pair[0] not in targets
        }

    @staticmethod
    def _finalize_detached(
        detached: List[Tuple[str, str, Optional[_ForwardingSSEQueue], Any]],
        registry: Any,
        stopped_entries: Optional[Mapping[str, Any]] = None,
    ) -> None:
        for srv_id, child_sid, proxy, worker in detached:
            if worker is not None:
                try:
                    worker.end_stream()
                except Exception:
                    pass
            entry = stopped_entries.get(srv_id) if stopped_entries else None
            if entry is None and registry is not None:
                entry = registry.get_existing(srv_id)
            if entry is None:
                continue
            _, child_sessions = entry
            if proxy is not None:
                child_sessions.remove_sse_queue(child_sid, proxy)
            child_sessions.delete(child_sid)

    def reconcile_reload(
        self,
        *,
        removed_servers: Sequence[str],
        active_bundles: Mapping[str, BundlePoolConfig],
        enabled_servers: Set[str],
        registry: Any = None,
        stopped_entries: Optional[Mapping[str, Any]] = None,
    ) -> None:
        """Invalidate stale child bindings and removed bundle sessions after reload."""
        removed_set = set(removed_servers)
        detached: List[Tuple[str, str, Optional[_ForwardingSSEQueue], Any]] = []
        closed_sessions: List[Dict[str, Any]] = []
        closed_queues: List[QueueLike] = []
        with self._lock:
            for sid in list(self._sessions.keys()):
                s = self._sessions[sid]
                rkey = s["route_key"]
                if rkey != "__aggregate__" and rkey not in active_bundles:
                    self._sessions.pop(sid, None)
                    closed_sessions.append(s)
                    closed_queues.extend(list(s["queues"]))
                    continue
                allowed = (
                    enabled_servers
                    if rkey == "__aggregate__"
                    else (set(active_bundles[rkey].servers) & enabled_servers)
                )
                stale = (set(s["child_bindings"].keys()) - allowed) | removed_set
                stale |= ({srv for srv in s["resource_routes"].values()} - allowed)
                if stale:
                    self._detach_session_servers_locked(s, stale, detached)
        for q in closed_queues:
            SessionManager._push_sentinel(q)
        self._teardown_bindings(closed_sessions, registry, stopped_entries=stopped_entries)
        self._finalize_detached(detached, registry, stopped_entries)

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
        self._bind_locks_guard = threading.Lock()
        self._bind_locks: Dict[Tuple[str, str], Tuple[threading.Lock, int]] = {}

    def _effective_filter(self, route: RouteTarget, server_id: str) -> Optional[ToolFilter]:
        server_filt = self._registry.server_tool_filter(server_id)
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
                    else:
                        owners[exposed] = (srv_id, upstream)
            merged_tools.extend(tools)
        for dup in ambiguous_names:
            owners.pop(dup, None)
        if owners:
            self._sessions.record_tool_owners(sid, owners)
        return {"jsonrpc": "2.0", "id": msg["id"], "result": {"tools": merged_tools}}

    def _resolve_tool_owner(
        self,
        route: RouteTarget,
        tool_name: str,
        *,
        sid: Optional[str] = None,
    ) -> Tuple[Optional[Tuple[str, str, Optional[ToolFilter]]], Optional[str]]:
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
            if sid is not None:
                recorded = self._sessions.lookup_tool_owner(sid, tool_name)
                if recorded is not None and recorded[0] in route.server_ids:
                    r_srv, r_up = recorded
                    return (r_srv, r_up, self._effective_filter(route, r_srv)), None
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
        candidates: List[Tuple[int, str, str]] = []
        for srv_id in route.server_ids:
            pref = f"{srv_id}{sep}"
            if raw_name.startswith(pref) and len(raw_name) > len(pref):
                candidates.append((len(pref), srv_id, raw_name[len(pref):]))
        if not candidates:
            return {
                "jsonrpc": "2.0",
                "id": msg["id"],
                "error": {"code": -32602, "message": f"Unknown prompt {raw_name!r}"},
            }
        candidates.sort(key=lambda item: item[0], reverse=True)
        _, srv_id, orig_name = candidates[0]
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
