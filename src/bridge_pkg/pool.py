"""Bounded worker pool (MCPChildPool) and re-exports for bridge_pkg.pool.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import threading
import time
import uuid
from typing import Tuple, Any, Callable, Dict, List, Mapping, Optional, Sequence

from .config import BridgeConfig, _log, resolve_cfg_value
from .pool_config import (
    PoolCapacityError,
    ServerPoolConfig,
    _extract_bundles_and_mode,
    _extract_configs_and_default,
    _normalize_dict_server_config,
    _normalize_server_config,
    _normalize_spec_server_config,
)
from .sessions import SessionManager
from .stdio_transport import resolve_child_cmd
from .worker import MCPChildWorker

class MCPChildPool:
    """Bounded on-demand pool of MCPChildWorker slots with idle reaping."""

    def __init__(
        self,
        sessions: SessionManager,
        pool_size: Optional[int] = None,
        idle_ttl: Optional[float] = None,
        active_window: Optional[float] = None,
        cmd_resolver: Callable[[], Sequence[str]] = resolve_child_cmd,
        *,
        mcp_id: str = "default",
        env: Optional[Mapping[str, str]] = None,
        cwd: Optional[str] = None,
        rpc_timeout: Optional[float] = None,
        init_timeout: Optional[float] = None,
        reap_slot0: bool = False,
        isolation: str = "shared",
        recycle_on_close: Optional[bool] = None,
        config: Optional[BridgeConfig] = None,
    ) -> None:
        self.mcp_id = mcp_id
        self._sessions = sessions
        self._config = config
        self._isolation = isolation if isolation in ("shared", "exclusive") else "shared"
        self._recycle_on_close = (
            (self._isolation == "exclusive") if recycle_on_close is None else bool(recycle_on_close)
        )
        eff_pool_size = resolve_cfg_value(config, "CHILD_POOL_SIZE", "child_pool_size") if pool_size is None else pool_size
        eff_idle_ttl = resolve_cfg_value(config, "CHILD_IDLE_TTL", "child_idle_ttl") if idle_ttl is None else idle_ttl
        eff_active_window = resolve_cfg_value(config, "WORKER_ACTIVE_WINDOW", "worker_active_window") if active_window is None else active_window
        self._pool_size = max(1, int(eff_pool_size))
        self._idle_ttl = max(0.0, float(eff_idle_ttl))
        self._active_window = max(1.0, float(eff_active_window))
        self._reap_slot0 = bool(reap_slot0)
        self._pool_lock = threading.Lock()
        self._leased_slots: Dict[int, str] = {}
        self._session_leases: Dict[str, int] = {}
        self._workers: List[MCPChildWorker] = [
            MCPChildWorker(
                i, sessions, cmd_resolver=cmd_resolver, mcp_id=mcp_id, env=env, cwd=cwd,
                rpc_timeout=rpc_timeout, init_timeout=init_timeout, isolation=self._isolation, config=config,
            )
            for i in range(self._pool_size)
        ]
        self._sessions.set_on_close(self.on_session_closed)
        self._stop_event = threading.Event()
        self._reaper_thread: Optional[threading.Thread] = None
        if self._idle_ttl > 0 and (self._reap_slot0 or self._pool_size > 1):
            self._reaper_thread = threading.Thread(target=self._reaper_loop, daemon=True)
            self._reaper_thread.start()

    def _reaper_loop(self) -> None:
        interval = min(30.0, max(0.05, self._idle_ttl / 4.0))
        while not self._stop_event.wait(interval):
            try:
                self._sessions.evict_expired()
            except Exception:
                pass
            targets = self._workers if self._reap_slot0 else self._workers[1:]
            for w in targets:
                if self._stop_event.is_set():
                    break
                with self._pool_lock:
                    if w.slot_id in self._leased_slots:
                        continue
                if w.is_alive():
                    try:
                        w.reap_if_idle(self._idle_ttl)
                    except Exception as e:
                        _log(f"mcp[{self.mcp_id}] worker[{w.slot_id}] reap error: {e}")

    def prewarm(self) -> None:
        self._workers[0].ensure_ready()

    def worker(self, worker_id: int) -> MCPChildWorker:
        if 0 <= worker_id < len(self._workers):
            return self._workers[worker_id]
        return self._workers[0]

    def _initialize_exclusive_session(
        self,
        client_params: Optional[Dict[str, Any]],
    ) -> Tuple[str, Dict[str, Any]]:
        marker = f"__init__:{uuid.uuid4().hex}"
        with self._pool_lock:
            free = [w for w in self._workers if w.slot_id not in self._leased_slots]
            if not free:
                raise PoolCapacityError()
            worker = min(free, key=lambda w: (0 if w.is_alive() else 1, w.slot_id))
            self._leased_slots[worker.slot_id] = marker
            worker.begin_init()
        try:
            _, init_result = worker.ensure_ready(client_params)
            sid = self._sessions.create(worker_id=worker.slot_id)
            with self._pool_lock:
                self._leased_slots[worker.slot_id] = sid
                self._session_leases[sid] = worker.slot_id
            worker.set_leased_session(sid)
            return sid, init_result
        except Exception:
            with self._pool_lock:
                if self._leased_slots.get(worker.slot_id) == marker:
                    self._leased_slots.pop(worker.slot_id, None)
            raise
        finally:
            worker.end_init()

    def on_session_closed(self, sid: str, worker_id: int) -> None:
        """Release exclusive lease and recycle worker child process outside locks."""
        worker_to_recycle: Optional[MCPChildWorker] = None
        recycling_slot: Optional[int] = None
        recycling_marker = f"__recycling__:{sid}"
        with self._pool_lock:
            leased_slot = self._session_leases.pop(sid, None)
            if leased_slot is not None and self._leased_slots.get(leased_slot) == sid:
                worker = self.worker(leased_slot)
                worker.set_leased_session(None)
                if self._recycle_on_close:
                    self._leased_slots[leased_slot] = recycling_marker
                    worker_to_recycle = worker
                    recycling_slot = leased_slot
                else:
                    self._leased_slots.pop(leased_slot, None)
            elif self._isolation == "shared" and self._recycle_on_close:
                candidate = self.worker(worker_id)
                if self._sessions.worker_session_count(worker_id) == 0 and candidate.load() == 0:
                    worker_to_recycle = candidate
        if worker_to_recycle is not None:
            try:
                worker_to_recycle.recycle()
            finally:
                if recycling_slot is not None:
                    with self._pool_lock:
                        if self._leased_slots.get(recycling_slot) == recycling_marker:
                            self._leased_slots.pop(recycling_slot, None)

    def initialize_session(
        self,
        client_params: Optional[Dict[str, Any]] = None,
    ) -> Tuple[str, Dict[str, Any]]:
        self._sessions.evict_expired()
        if self._isolation == "exclusive":
            return self._initialize_exclusive_session(client_params)
        with self._pool_lock:
            recent = self._sessions.recent_worker_counts(self._active_window)
            worker = min(
                self._workers,
                key=lambda w: (
                    w.load(),
                    recent.get(w.slot_id, 0),
                    0 if w.is_alive() else 1,
                    w.last_rpc_at(),
                    w.slot_id,
                ),
            )
            worker.begin_init()
        try:
            _, init_result = worker.ensure_ready(client_params)
            sid = self._sessions.create(worker_id=worker.slot_id)
            return sid, init_result
        finally:
            worker.end_init()

    def stats(self) -> Dict[str, Any]:
        workers = [w.stats() for w in self._workers]
        primary = workers[0]
        sessions = self._sessions.snapshot()
        return {
            "ok": True,
            "mcp_id": self.mcp_id,
            "child_pid": primary["pid"],
            "child_alive": primary["alive"],
            "initialized": primary["initialized"],
            "pool_size": self._pool_size,
            "alive_workers": sum(1 for w in workers if w["alive"]),
            "in_flight": sum(w["in_flight"] for w in workers),
            "active_sessions": len(sessions),
            "total_requests": sum(w["total_requests"] for w in workers),
            "restarts": sum(w["restarts"] for w in workers),
            "reaps": sum(w["reaps"] for w in workers),
            "workers": workers,
            "sessions": sessions,
        }

    def stop(self) -> None:
        self._stop_event.set()
        for w in self._workers:
            w.stop()




from .pool_registry import PoolRegistry  # noqa: E402

__all__ = [
    "MCPChildPool",
    "PoolCapacityError",
    "PoolRegistry",
    "ServerPoolConfig",
    "_extract_bundles_and_mode",
    "_extract_configs_and_default",
    "_normalize_dict_server_config",
    "_normalize_server_config",
    "_normalize_spec_server_config",
]
