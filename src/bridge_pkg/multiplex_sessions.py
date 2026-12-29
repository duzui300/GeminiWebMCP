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
from .multiplex_reconcile import (
    DetachedBinding,
    QueueLike,
    ReloadReconcileContext,
    ReloadReconcileOutputs,
    apply_reconcile_outputs,
    attach_stream_workers,
    detach_session_servers_locked,
    end_session_streams_locked,
    end_worker_stream_safe,
    evict_sessions_locked,
    finalize_detached,
    reconcile_one_session_locked,
    teardown_bindings,
)
from .sessions import SessionManager, _SSEStream
from .tool_filters import BundlePoolConfig, _compile_uri_template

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
            queues, evicted = evict_sessions_locked(
                self._sessions, now, self._ttl, self._max_sessions
            )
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
        teardown_bindings(evicted, registry)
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
            end_worker_stream_safe(worker_to_end)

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
                    end_worker_stream_safe(prev_worker)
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
            attach_stream_workers(self._lock, self._sessions, sid, bound_snapshot, registry)
        return True

    def remove_sse_queue(self, sid: str, q: QueueLike) -> None:
        with self._lock:
            s = self._sessions.get(sid)
            if s and q in s["queues"]:
                s["queues"].remove(q)
                s["last_used"] = time.monotonic()
                if not s["queues"] and s["stream_workers"]:
                    end_session_streams_locked(s)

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
            end_session_streams_locked(s)
            queues = list(s["queues"])
        for q in queues:
            SessionManager._push_sentinel(q)
        teardown_bindings([s], registry)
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
        detached: List[DetachedBinding] = []
        with self._lock:
            for s in self._sessions.values():
                detach_session_servers_locked(s, targets, detached)
        finalize_detached(detached, registry, stopped_entries)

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
        ctx = ReloadReconcileContext(
            removed_set=frozenset(removed_servers),
            active_bundles=active_bundles,
            enabled_servers=frozenset(enabled_servers),
            aggregate_active=aggregate_active,
            inv_servers=frozenset(invalidated_servers),
            inv_bundles=frozenset(invalidated_bundles),
            chg_servers=frozenset(changed_servers),
            tf_servers=frozenset(tool_filter_servers),
            chg_bundles=frozenset(changed_bundles),
            tf_bundles=frozenset(tool_filter_bundles),
        )
        outputs = ReloadReconcileOutputs()
        with self._lock:
            for sid in list(self._sessions.keys()):
                reconcile_one_session_locked(self._sessions, sid, self._sessions[sid], ctx, outputs)
        apply_reconcile_outputs(outputs, registry, stopped_entries=stopped_entries)

    def close_all(self, registry: Any = None) -> None:
        with self._lock:
            all_sessions = list(self._sessions.values())
            for s in all_sessions:
                end_session_streams_locked(s)
            all_queues = [q for s in all_sessions for q in s["queues"]]
            self._sessions.clear()
        for q in all_queues:
            SessionManager._push_sentinel(q)
        teardown_bindings(all_sessions, registry)


