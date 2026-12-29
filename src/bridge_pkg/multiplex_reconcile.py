"""Hot-reload reconciliation and child-binding teardown helpers for multiplex sessions.

Python 3.9+ standard library only.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Set, Tuple

from .sessions import SessionManager
from .tool_filters import BundlePoolConfig

QueueLike = Any
DetachedBinding = Tuple[str, str, Optional[Any], Any]


@dataclass(frozen=True)
class ReloadReconcileContext:
    """Immutable snapshot of reload state used to reconcile virtual multiplex sessions."""

    removed_set: FrozenSet[str]
    active_bundles: Mapping[str, BundlePoolConfig]
    enabled_servers: FrozenSet[str]
    aggregate_active: bool
    inv_servers: FrozenSet[str]
    inv_bundles: FrozenSet[str]
    chg_servers: FrozenSet[str]
    tf_servers: FrozenSet[str]
    chg_bundles: FrozenSet[str]
    tf_bundles: FrozenSet[str]


@dataclass
class ReloadReconcileOutputs:
    """Deferred side effects collected under the session lock and applied outside it."""

    detached: List[DetachedBinding] = field(default_factory=list)
    closed_sessions: List[Dict[str, Any]] = field(default_factory=list)
    closed_queues: List[QueueLike] = field(default_factory=list)
    notifs_to_send: List[Tuple[List[QueueLike], List[Dict[str, Any]]]] = field(default_factory=list)


def end_worker_stream_safe(worker: Any) -> None:
    if worker is not None:
        try:
            worker.end_stream()
        except Exception:
            pass


def end_session_streams_locked(session: Dict[str, Any]) -> None:
    stream_workers: Dict[str, Any] = session.get("stream_workers") or {}
    for worker in list(stream_workers.values()):
        end_worker_stream_safe(worker)
    stream_workers.clear()


def evict_sessions_locked(
    sessions: Dict[str, Dict[str, Any]],
    now: float,
    ttl: float,
    max_sessions: int,
) -> Tuple[List[QueueLike], List[Dict[str, Any]]]:
    """Evict expired and LRU virtual sessions while holding the manager lock."""
    queues_to_close: List[QueueLike] = []
    evicted: List[Dict[str, Any]] = []
    expired = [
        sid for sid, s in sessions.items()
        if (now - s["last_used"] > ttl) and not s["queues"]
    ]
    for sid in expired:
        s = sessions.pop(sid, None)
        if s is not None:
            end_session_streams_locked(s)
            evicted.append(s)
    while len(sessions) >= max_sessions:
        victim = min(
            sessions.items(),
            key=lambda kv: (1 if kv[1]["queues"] else 0, kv[1]["last_used"]),
        )[0]
        s = sessions.pop(victim, None)
        if s is not None:
            end_session_streams_locked(s)
            queues_to_close.extend(list(s["queues"]))
            evicted.append(s)
    return queues_to_close, evicted


def attach_stream_workers(
    lock: Any,
    sessions: Dict[str, Dict[str, Any]],
    sid: str,
    bound_snapshot: List[Tuple[str, str, int]],
    registry: Any,
) -> None:
    """Attach active SSE stream workers for a virtual session's bound children."""
    for srv_id, child_sid, wid in bound_snapshot:
        entry = registry.get_existing(srv_id)
        if entry is None:
            continue
        worker = entry[0].worker(wid)
        with lock:
            s = sessions.get(sid)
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
            end_worker_stream_safe(prev_worker)
            s["stream_workers"][srv_id] = worker
            worker.begin_stream()


def teardown_bindings(
    sessions_list: List[Dict[str, Any]],
    registry: Any,
    stopped_entries: Optional[Mapping[str, Any]] = None,
) -> None:
    for session in sessions_list:
        end_session_streams_locked(session)
        if registry is None and not stopped_entries:
            continue
        bindings: Dict[str, Tuple[str, int]] = session.get("child_bindings") or {}
        proxies: Dict[str, Any] = session.get("child_proxies") or {}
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


def detach_session_servers_locked(
    session: Dict[str, Any],
    targets: Set[str],
    detached: List[DetachedBinding],
) -> None:
    for srv_id in list(session["child_bindings"].keys()):
        if srv_id in targets:
            child_sid, _ = session["child_bindings"].pop(srv_id)
            proxy = session["child_proxies"].pop(srv_id, None)
            session["child_workers"].pop(srv_id, None)
            worker = session["stream_workers"].pop(srv_id, None)
            end_worker_stream_safe(worker)
            detached.append((srv_id, child_sid, proxy, None))
    session["resource_routes"] = {
        u: sid for u, sid in session["resource_routes"].items() if sid not in targets
    }
    session["resource_templates"] = [
        t for t in session["resource_templates"] if t[0] not in targets
    ]
    session["tool_owners"] = {
        name: pair for name, pair in session["tool_owners"].items() if pair[0] not in targets
    }
    session["prompt_owners"] = {
        name: pair for name, pair in session["prompt_owners"].items() if pair[0] not in targets
    }


def finalize_detached(
    detached: List[DetachedBinding],
    registry: Any,
    stopped_entries: Optional[Mapping[str, Any]] = None,
) -> None:
    for srv_id, child_sid, proxy, worker in detached:
        end_worker_stream_safe(worker)
        entry = stopped_entries.get(srv_id) if stopped_entries else None
        if entry is None and registry is not None:
            entry = registry.get_existing(srv_id)
        if entry is None:
            continue
        _, child_sessions = entry
        if proxy is not None:
            child_sessions.remove_sse_queue(child_sid, proxy)
        child_sessions.delete(child_sid)


def build_list_changed_notifs(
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


def _allowed_servers_for_route(
    route_key: str,
    ctx: ReloadReconcileContext,
) -> Set[str]:
    if route_key == "__aggregate__":
        return set(ctx.enabled_servers) if ctx.aggregate_active else set()
    if route_key in ctx.active_bundles:
        return set(ctx.active_bundles[route_key].servers) & set(ctx.enabled_servers)
    return set()


def _collect_stale_servers(
    session: Dict[str, Any],
    allowed: Set[str],
    removed_set: FrozenSet[str],
) -> Set[str]:
    stale = (set(session["child_bindings"].keys()) - allowed) | set(removed_set)
    stale |= {srv for srv in session["resource_routes"].values()} - allowed
    stale |= {t[0] for t in session["resource_templates"]} - allowed
    return stale


def _compute_change_flags(
    route_key: str,
    allowed: Set[str],
    stale: Set[str],
    ctx: ReloadReconcileContext,
) -> Tuple[bool, bool, bool]:
    """Return (struct_changed, tools_changed, invalidate_caches) for a virtual session."""
    legacy_mode = not (ctx.chg_servers or ctx.tf_servers or ctx.chg_bundles or ctx.tf_bundles)
    inv_hit = (route_key in ctx.inv_bundles) or bool(ctx.inv_servers & allowed)
    agg_changed = route_key == "__aggregate__" and bool(ctx.chg_servers | ctx.removed_set)
    struct_changed = (
        bool(stale)
        or (route_key in ctx.chg_bundles)
        or bool(ctx.chg_servers & allowed)
        or agg_changed
        or (legacy_mode and inv_hit)
    )
    tools_changed = (route_key in ctx.tf_bundles) or bool(ctx.tf_servers & allowed)
    invalidate_caches = struct_changed or tools_changed or inv_hit
    return struct_changed, tools_changed, invalidate_caches


def reconcile_one_session_locked(
    sessions: Dict[str, Dict[str, Any]],
    sid: str,
    session: Dict[str, Any],
    ctx: ReloadReconcileContext,
    outputs: ReloadReconcileOutputs,
) -> None:
    """Reconcile a single virtual session against reload state while holding the manager lock."""
    route_key = session["route_key"]
    allowed = _allowed_servers_for_route(route_key, ctx)
    if not allowed:
        sessions.pop(sid, None)
        end_session_streams_locked(session)
        outputs.closed_sessions.append(session)
        outputs.closed_queues.extend(list(session["queues"]))
        return
    stale = _collect_stale_servers(session, allowed, ctx.removed_set)
    if stale:
        detach_session_servers_locked(session, stale, outputs.detached)
    struct_changed, tools_changed, invalidate_caches = _compute_change_flags(
        route_key, allowed, stale, ctx
    )
    if invalidate_caches:
        session["tool_owners"].clear()
        session["prompt_owners"].clear()
    notifs = build_list_changed_notifs(
        struct_changed=struct_changed,
        tools_changed=tools_changed,
    )
    if notifs and session["queues"]:
        outputs.notifs_to_send.append((list(session["queues"]), notifs))


def apply_reconcile_outputs(
    outputs: ReloadReconcileOutputs,
    registry: Any,
    stopped_entries: Optional[Mapping[str, Any]] = None,
) -> None:
    """Execute deferred sentinel pushes, teardowns, and SSE notifications in exact order."""
    for q in outputs.closed_queues:
        SessionManager._push_sentinel(q)
    teardown_bindings(outputs.closed_sessions, registry, stopped_entries=stopped_entries)
    finalize_detached(outputs.detached, registry, stopped_entries)
    for queues, notifs in outputs.notifs_to_send:
        for notif in notifs:
            SessionManager._enqueue_to_queues(queues, notif)


__all__ = [
    "DetachedBinding",
    "QueueLike",
    "ReloadReconcileContext",
    "ReloadReconcileOutputs",
    "apply_reconcile_outputs",
    "attach_stream_workers",
    "build_list_changed_notifs",
    "detach_session_servers_locked",
    "end_session_streams_locked",
    "end_worker_stream_safe",
    "evict_sessions_locked",
    "finalize_detached",
    "reconcile_one_session_locked",
    "teardown_bindings",
]
