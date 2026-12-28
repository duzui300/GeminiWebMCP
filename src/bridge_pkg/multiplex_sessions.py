"""Virtual multiplex session tracking and SSE event forwarding for aggregated/bundle routes.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import re
import threading
import time
import uuid
from typing import Mapping, Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from .config import BridgeConfig, resolve_cfg_value
from .sessions import SessionManager, _SSEStream
from .tool_filters import BundlePoolConfig, _compile_uri_template

QueueLike = Any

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

    @staticmethod
    def _end_worker_stream_safe(worker: Any) -> None:
        if worker is not None:
            try:
                worker.end_stream()
            except Exception:
                pass

    @classmethod
    def _end_session_streams_locked(cls, s: Dict[str, Any]) -> None:
        stream_workers: Dict[str, Any] = s.get("stream_workers") or {}
        for worker in list(stream_workers.values()):
            cls._end_worker_stream_safe(worker)
        stream_workers.clear()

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
                self._end_session_streams_locked(s)
                evicted.append(s)
        while len(self._sessions) >= self._max_sessions:
            victim = min(
                self._sessions.items(),
                key=lambda kv: (1 if kv[1]["queues"] else 0, kv[1]["last_used"]),
            )[0]
            s = self._sessions.pop(victim, None)
            if s is not None:
                self._end_session_streams_locked(s)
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
                "child_workers": {},
                "stream_workers": {},
                "resource_routes": {},
                "resource_templates": [],
                "tool_owners": {},
                "prompt_owners": {},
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
            bindings: Dict[str, Tuple[str, int]] = s["child_bindings"]
            return bindings.get(server_id)

    def clear_child_binding(self, sid: str, server_id: str) -> None:
        with self._lock:
            s = self._sessions.get(sid)
            if s is None:
                return
            s["child_bindings"].pop(server_id, None)
            s["child_proxies"].pop(server_id, None)
            s["child_workers"].pop(server_id, None)
            worker_to_end = s["stream_workers"].pop(server_id, None)
            self._end_worker_stream_safe(worker_to_end)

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
        with self._lock:
            s = self._sessions.get(sid)
            if s is None or server_id in s["child_bindings"]:
                return False
            s["child_bindings"][server_id] = (child_sid, worker_id)
            s["child_proxies"][server_id] = proxy
            if worker is not None:
                s["child_workers"][server_id] = worker
            if s["queues"] and worker is not None:
                prev_worker = s["stream_workers"].get(server_id)
                if prev_worker is not worker:
                    self._end_worker_stream_safe(prev_worker)
                    s["stream_workers"][server_id] = worker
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
            routes: Dict[str, str] = s["resource_routes"]
            return routes.get(uri)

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
            templates: List[Tuple[str, str, re.Pattern[str], int]] = list(s["resource_templates"])
        best: Optional[Tuple[int, str]] = None
        for srv_id, tpl, pat, lit_len in templates:
            if allowed is not None and srv_id not in allowed:
                continue
            if tpl == uri:
                return srv_id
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
            owners: Dict[str, Tuple[str, str]] = s["tool_owners"]
            return owners.get(tool_name)

    def record_prompt_owners(
        self,
        sid: str,
        owners: Mapping[str, Tuple[str, str]],
    ) -> None:
        with self._lock:
            s = self._sessions.get(sid)
            if s is None:
                return
            s["prompt_owners"] = dict(owners)

    def lookup_prompt_owner(self, sid: str, prompt_name: str) -> Optional[Tuple[str, str]]:
        with self._lock:
            s = self._sessions.get(sid)
            if s is None:
                return None
            owners: Dict[str, Tuple[str, str]] = s["prompt_owners"]
            return owners.get(prompt_name)

    def add_sse_queue(
        self,
        sid: str,
        route_key: str,
        q: QueueLike,
        *,
        registry: Any = None,
    ) -> bool:
        evicted: Optional[QueueLike] = None
        bound_snapshot: List[Tuple[str, str, int]] = []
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
                bound_snapshot = [
                    (srv_id, child_sid, wid)
                    for srv_id, (child_sid, wid) in s["child_bindings"].items()
                ]
        if evicted is not None:
            SessionManager._push_sentinel(evicted)
        if bound_snapshot and registry is not None:
            self._attach_stream_workers(sid, bound_snapshot, registry)
        return True

    def _attach_stream_workers(
        self,
        sid: str,
        bound_snapshot: List[Tuple[str, str, int]],
        registry: Any,
    ) -> None:
        for srv_id, child_sid, wid in bound_snapshot:
            entry = registry.get_existing(srv_id)
            if entry is None:
                continue
            worker = entry[0].worker(wid)
            with self._lock:
                s = self._sessions.get(sid)
                if s is None or not s["queues"]:
                    break
                if s["child_bindings"].get(srv_id) != (child_sid, wid):
                    continue
                recorded_worker = s["child_workers"].get(srv_id)
                if recorded_worker is not None and recorded_worker is not worker:
                    continue
                prev_worker = s["stream_workers"].get(srv_id)
                if prev_worker is worker:
                    continue
                self._end_worker_stream_safe(prev_worker)
                s["stream_workers"][srv_id] = worker
                worker.begin_stream()

    def remove_sse_queue(self, sid: str, q: QueueLike) -> None:
        with self._lock:
            s = self._sessions.get(sid)
            if s and q in s["queues"]:
                s["queues"].remove(q)
                s["last_used"] = time.monotonic()
                if not s["queues"] and s["stream_workers"]:
                    self._end_session_streams_locked(s)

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
            self._end_session_streams_locked(s)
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

    @classmethod
    def _detach_session_servers_locked(
        cls,
        s: Dict[str, Any],
        targets: Set[str],
        detached: List[Tuple[str, str, Optional[_ForwardingSSEQueue], Any]],
    ) -> None:
        for srv_id in list(s["child_bindings"].keys()):
            if srv_id in targets:
                child_sid, _ = s["child_bindings"].pop(srv_id)
                proxy = s["child_proxies"].pop(srv_id, None)
                s["child_workers"].pop(srv_id, None)
                worker = s["stream_workers"].pop(srv_id, None)
                cls._end_worker_stream_safe(worker)
                detached.append((srv_id, child_sid, proxy, None))
        s["resource_routes"] = {u: sid for u, sid in s["resource_routes"].items() if sid not in targets}
        s["resource_templates"] = [t for t in s["resource_templates"] if t[0] not in targets]
        s["tool_owners"] = {name: pair for name, pair in s["tool_owners"].items() if pair[0] not in targets}
        s["prompt_owners"] = {name: pair for name, pair in s["prompt_owners"].items() if pair[0] not in targets}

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

    @staticmethod
    def _build_list_changed_notifs(
        *,
        struct_changed: bool,
        tools_changed: bool,
    ) -> List[Dict[str, Any]]:
        if struct_changed:
            return [
                {"jsonrpc": "2.0", "method": "notifications/tools/list_changed"},
                {"jsonrpc": "2.0", "method": "notifications/resources/list_changed"},
                {"jsonrpc": "2.0", "method": "notifications/prompts/list_changed"},
            ]
        if tools_changed:
            return [{"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}]
        return []

    def _reconcile_one_session_locked(
        self,
        sid: str,
        s: Dict[str, Any],
        *,
        removed_set: Set[str],
        active_bundles: Mapping[str, BundlePoolConfig],
        enabled_servers: Set[str],
        aggregate_active: bool,
        inv_servers: Set[str],
        inv_bundles: Set[str],
        chg_servers: Set[str],
        tf_servers: Set[str],
        chg_bundles: Set[str],
        tf_bundles: Set[str],
        detached: List[Tuple[str, str, Optional[_ForwardingSSEQueue], Any]],
        closed_sessions: List[Dict[str, Any]],
        closed_queues: List[QueueLike],
        notifs_to_send: List[Tuple[List[QueueLike], List[Dict[str, Any]]]],
    ) -> None:
        rkey = s["route_key"]
        if rkey == "__aggregate__":
            allowed = enabled_servers if aggregate_active else set()
        elif rkey in active_bundles:
            allowed = set(active_bundles[rkey].servers) & enabled_servers
        else:
            allowed = set()
        if not allowed:
            self._sessions.pop(sid, None)
            self._end_session_streams_locked(s)
            closed_sessions.append(s)
            closed_queues.extend(list(s["queues"]))
            return
        stale = (set(s["child_bindings"].keys()) - allowed) | removed_set
        stale |= {srv for srv in s["resource_routes"].values()} - allowed
        stale |= {t[0] for t in s["resource_templates"]} - allowed
        if stale:
            self._detach_session_servers_locked(s, stale, detached)
        legacy_mode = not (chg_servers or tf_servers or chg_bundles or tf_bundles)
        struct_changed = (
            bool(stale)
            or (rkey in chg_bundles)
            or bool(chg_servers & allowed)
            or (rkey == "__aggregate__" and bool(chg_servers | removed_set))
            or (legacy_mode and ((rkey in inv_bundles) or bool(inv_servers & allowed)))
        )
        tools_changed = (rkey in tf_bundles) or bool(tf_servers & allowed)
        if struct_changed or tools_changed or (rkey in inv_bundles) or bool(inv_servers & allowed):
            s["tool_owners"].clear()
            s["prompt_owners"].clear()
        notifs = self._build_list_changed_notifs(struct_changed=struct_changed, tools_changed=tools_changed)
        if notifs and s["queues"]:
            notifs_to_send.append((list(s["queues"]), notifs))

    def reconcile_reload(
        self,
        *,
        removed_servers: Sequence[str],
        active_bundles: Mapping[str, BundlePoolConfig],
        enabled_servers: Set[str],
        registry: Any = None,
        stopped_entries: Optional[Mapping[str, Any]] = None,
        invalidated_servers: Sequence[str] = (),
        invalidated_bundles: Sequence[str] = (),
        aggregate_active: bool = True,
        changed_servers: Sequence[str] = (),
        tool_filter_servers: Sequence[str] = (),
        changed_bundles: Sequence[str] = (),
        tool_filter_bundles: Sequence[str] = (),
    ) -> None:
        """Invalidate stale bindings/caches, tear down inactive routes, and push list_changed notifications."""
        detached: List[Tuple[str, str, Optional[_ForwardingSSEQueue], Any]] = []
        closed_sessions: List[Dict[str, Any]] = []
        closed_queues: List[QueueLike] = []
        notifs_to_send: List[Tuple[List[QueueLike], List[Dict[str, Any]]]] = []
        with self._lock:
            for sid in list(self._sessions.keys()):
                self._reconcile_one_session_locked(
                    sid, self._sessions[sid],
                    removed_set=set(removed_servers), active_bundles=active_bundles,
                    enabled_servers=enabled_servers, aggregate_active=aggregate_active,
                    inv_servers=set(invalidated_servers), inv_bundles=set(invalidated_bundles),
                    chg_servers=set(changed_servers), tf_servers=set(tool_filter_servers),
                    chg_bundles=set(changed_bundles), tf_bundles=set(tool_filter_bundles),
                    detached=detached, closed_sessions=closed_sessions,
                    closed_queues=closed_queues, notifs_to_send=notifs_to_send,
                )
        for q in closed_queues:
            SessionManager._push_sentinel(q)
        self._teardown_bindings(closed_sessions, registry, stopped_entries=stopped_entries)
        self._finalize_detached(detached, registry, stopped_entries)
        for queues, notifs in notifs_to_send:
            for notif in notifs:
                SessionManager._enqueue_to_queues(queues, notif)

    def close_all(self, registry: Any = None) -> None:
        with self._lock:
            all_sessions = list(self._sessions.values())
            for s in all_sessions:
                self._end_session_streams_locked(s)
            all_queues = [q for s in all_sessions for q in s["queues"]]
            self._sessions.clear()
        for q in all_queues:
            SessionManager._push_sentinel(q)
        self._teardown_bindings(all_sessions, registry)


