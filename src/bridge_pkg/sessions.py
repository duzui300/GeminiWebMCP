"""In-memory virtual MCP session tracking and bounded SSE stream queues.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import queue
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, Union
import uuid

from .config import BridgeConfig, resolve_cfg_value


class _SSEStream:
    """Thread-safe bounded SSE queue with an atomic close flag."""

    def __init__(self, maxsize: int = 64) -> None:
        self._q: queue.Queue[Any] = queue.Queue(maxsize=maxsize)
        self._lock = threading.Lock()
        self._closed = False

    def put(self, item: Any) -> bool:
        with self._lock:
            if self._closed:
                return False
            try:
                self._q.put_nowait(item)
            except queue.Full:
                try:
                    self._q.get_nowait()
                except queue.Empty:
                    pass
                try:
                    self._q.put_nowait(item)
                except queue.Full:
                    return False
            return True

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            try:
                self._q.put_nowait(None)
            except queue.Full:
                try:
                    self._q.get_nowait()
                except queue.Empty:
                    pass
                try:
                    self._q.put_nowait(None)
                except queue.Full:
                    pass

    def get(self, timeout: float) -> Any:
        if self._closed and self._q.empty():
            return None
        try:
            item = self._q.get(timeout=timeout)
        except queue.Empty:
            if self._closed:
                return None
            raise
        return item


QueueLike = Union[_SSEStream, "queue.Queue[Any]"]


class SessionManager:
    """Lightweight in-memory virtual sessions (no OS process per session)."""

    def __init__(
        self,
        ttl: Optional[float] = None,
        max_sessions: Optional[int] = None,
        mcp_id: str = "default",
        *,
        config: Optional[BridgeConfig] = None,
        on_close: Optional[Callable[[str, int], None]] = None,
    ) -> None:
        self.mcp_id = mcp_id
        self._config = config
        self._on_close = on_close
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

    def set_on_close(self, callback: Optional[Callable[[str, int], None]]) -> None:
        """Register or clear a hook invoked outside ``_lock`` when a session closes."""
        with self._lock:
            self._on_close = callback

    @staticmethod
    def _has_active_sse_queues(queues: Sequence[QueueLike]) -> bool:
        return any(bool(getattr(q, "blocks_eviction", True)) for q in queues)

    def _evict_locked(
        self,
        now: float,
        *,
        enforce_max: bool = True,
    ) -> Tuple[List[QueueLike], List[Tuple[str, int]]]:
        queues_to_close: List[QueueLike] = []
        closed_sessions: List[Tuple[str, int]] = []
        expired = [
            sid for sid, s in self._sessions.items()
            if (now - s["last_used"] > self._ttl) and not self._has_active_sse_queues(s["queues"])
        ]
        for sid in expired:
            s = self._sessions.pop(sid, None)
            if s is not None:
                closed_sessions.append((sid, int(s["worker_id"])))
        while enforce_max and len(self._sessions) >= self._max_sessions:
            # Prefer evicting sessions without active SSE streams, oldest first.
            victim = min(
                self._sessions.items(),
                key=lambda kv: (1 if self._has_active_sse_queues(kv[1]["queues"]) else 0, kv[1]["last_used"]),
            )[0]
            s = self._sessions.pop(victim, None)
            if s:
                closed_sessions.append((victim, int(s["worker_id"])))
                queues_to_close.extend(list(s["queues"]))
        return queues_to_close, closed_sessions

    def _finalize_closed(
        self,
        queues: List[QueueLike],
        closed_sessions: List[Tuple[str, int]],
        cb: Optional[Callable[[str, int], None]],
    ) -> None:
        for q in queues:
            self._push_sentinel(q)
        if cb is not None:
            for sid, wid in closed_sessions:
                try:
                    cb(sid, wid)
                except Exception:
                    pass

    def evict_expired(self) -> int:
        """Evict TTL-expired sessions and run close hooks outside ``_lock``."""
        now = time.monotonic()
        with self._lock:
            queues, closed = self._evict_locked(now, enforce_max=False)
            cb = self._on_close
        self._finalize_closed(queues, closed, cb)
        return len(closed)

    @staticmethod
    def _push_sentinel(q: QueueLike) -> None:
        if isinstance(q, _SSEStream):
            q.close()
            return
        try:
            q.put_nowait(None)
        except queue.Full:
            try:
                q.get_nowait()
            except queue.Empty:
                pass
            try:
                q.put_nowait(None)
            except queue.Full:
                pass

    def create(self, worker_id: int = 0) -> str:
        now = time.monotonic()
        sid = str(uuid.uuid4())
        with self._lock:
            queues, closed = self._evict_locked(now, enforce_max=True)
            cb = self._on_close
            self._sessions[sid] = {
                "created": now,
                "last_used": now,
                "queues": [],
                "worker_id": worker_id,
            }
        self._finalize_closed(queues, closed, cb)
        return sid

    def touch(self, sid: str) -> bool:
        return self.touch_worker(sid) is not None

    def touch_worker(self, sid: str) -> Optional[int]:
        now = time.monotonic()
        with self._lock:
            s = self._sessions.get(sid)
            if s is None:
                return None
            s["last_used"] = now
            return int(s["worker_id"])

    def recent_worker_counts(self, window: Optional[float] = None) -> Dict[int, int]:
        eff_window = (
            float(resolve_cfg_value(self._config, "WORKER_ACTIVE_WINDOW", "worker_active_window"))
            if window is None
            else float(window)
        )
        now = time.monotonic()
        counts: Dict[int, int] = {}
        with self._lock:
            for s in self._sessions.values():
                if self._has_active_sse_queues(s["queues"]) or (now - s["last_used"]) <= eff_window:
                    wid = int(s["worker_id"])
                    counts[wid] = counts.get(wid, 0) + 1
        return counts

    def worker_session_count(self, worker_id: int) -> int:
        """Return the number of active sessions currently attached to *worker_id*."""
        with self._lock:
            return sum(1 for s in self._sessions.values() if int(s["worker_id"]) == worker_id)

    def delete(self, sid: str) -> bool:
        with self._lock:
            s = self._sessions.pop(sid, None)
            if s is None:
                return False
            queues = list(s["queues"])
            wid = int(s["worker_id"])
            cb = self._on_close
        self._finalize_closed(queues, [(sid, wid)], cb)
        return True

    def add_sse_queue(self, sid: str, q: QueueLike) -> bool:
        evicted: Optional[QueueLike] = None
        with self._lock:
            s = self._sessions.get(sid)
            if s is None:
                return False
            s["last_used"] = time.monotonic()
            if len(s["queues"]) >= 4:
                evicted = s["queues"].pop(0)
            s["queues"].append(q)
        if evicted is not None:
            self._push_sentinel(evicted)
        return True

    def remove_sse_queue(self, sid: str, q: QueueLike) -> None:
        with self._lock:
            s = self._sessions.get(sid)
            if s and q in s["queues"]:
                s["queues"].remove(q)
                s["last_used"] = time.monotonic()

    @staticmethod
    def _enqueue_to_queues(queues: List[QueueLike], msg_obj: Any) -> None:
        for q in queues:
            if isinstance(q, _SSEStream):
                q.put(msg_obj)
                continue
            try:
                q.put_nowait(msg_obj)
            except queue.Full:
                try:
                    q.get_nowait()
                except queue.Empty:
                    pass
                try:
                    q.put_nowait(msg_obj)
                except queue.Full:
                    pass

    def send_to_session(self, sid: str, msg_obj: Any) -> bool:
        """Deliver *msg_obj* only to SSE queues belonging to *sid*."""
        with self._lock:
            s = self._sessions.get(sid)
            if s is None:
                return False
            queues = list(s["queues"])
        self._enqueue_to_queues(queues, msg_obj)
        return True

    def broadcast(self, msg_obj: Any, worker_id: Optional[int] = None) -> None:
        with self._lock:
            all_queues: List[QueueLike] = [
                q
                for s in self._sessions.values()
                if worker_id is None or s["worker_id"] == worker_id
                for q in s["queues"]
            ]
        self._enqueue_to_queues(all_queues, msg_obj)

    def close_all(self) -> None:
        with self._lock:
            all_queues: List[QueueLike] = [q for s in self._sessions.values() for q in s["queues"]]
            closed_sessions: List[Tuple[str, int]] = [
                (sid, int(s["worker_id"])) for sid, s in self._sessions.items()
            ]
            cb = self._on_close
            self._sessions.clear()
        self._finalize_closed(all_queues, closed_sessions, cb)

    def count(self) -> int:
        with self._lock:
            return len(self._sessions)

    @staticmethod
    def _mask_session_id(sid: Any) -> str:
        if not isinstance(sid, str) or len(sid) <= 4:
            return "..."
        if len(sid) <= 12:
            return f"{sid[:2]}...{sid[-2:]}"
        return f"{sid[:6]}...{sid[-4:]}"

    def snapshot(self) -> List[Dict[str, Any]]:
        now = time.monotonic()
        with self._lock:
            items = [
                {
                    "session_id": self._mask_session_id(sid),
                    "worker_id": s["worker_id"],
                    "age_s": round(max(0.0, now - s["created"]), 3),
                    "idle_s": round(max(0.0, now - s["last_used"]), 3),
                    "sse_queues": len(s["queues"]),
                }
                for sid, s in self._sessions.items()
            ]
        return items


__all__ = ["SessionManager", "_SSEStream"]
