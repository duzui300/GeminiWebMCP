"""Pending JSON-RPC tracking, progress-token remapping, and notification transport for MCPChildWorker.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import secrets
import subprocess
import threading
import time
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple, Union

from common.types import JsonRpcMessageDict

from .sessions import SessionManager
from .worker_proc import (
    PendingEntry,
    RequestContext,
    build_remapped_cancel,
    build_server_request_reply,
    extract_cancel_request_id,
    fail_pending_entries,
    make_request_id_key,
    prepare_outgoing_rpc,
)


class WorkerTransport:
    """Coordinates pending RPC maps, progress tokens, notifications, and RPC send/wait.

    Shares ``pending_lock`` and ``proc_states`` owned by ``MCPChildWorker`` so lock
    ordering (``_lifecycle_lock`` -> ``_pending_lock`` -> ``_stdin_lock``) is preserved.
    """

    def __init__(
        self,
        *,
        slot_id: int,
        isolation: str,
        sessions: SessionManager,
        pending_lock: threading.Lock,
        proc_states: Dict[subprocess.Popen[bytes], Dict[str, Any]],
        leased_session_getter: Callable[[], Optional[str]],
        write_line: Callable[[subprocess.Popen[bytes], Dict[str, Any], Optional[float]], None],
        on_rpc_registered: Callable[[bool], None],
        on_rpc_finished: Callable[[bool], None],
    ) -> None:
        self._slot_id = slot_id
        self._isolation = isolation
        self._sessions = sessions
        self._pending_lock = pending_lock
        self._proc_states = proc_states
        self._leased_session_getter = leased_session_getter
        self._write_line = write_line
        self._on_rpc_registered = on_rpc_registered
        self._on_rpc_finished = on_rpc_finished
        self._next_id = 1

    def pop_pending(self, proc: subprocess.Popen[bytes], iid: int) -> Optional[PendingEntry]:
        with self._pending_lock:
            state = self._proc_states.get(proc)
            if state is None:
                return None
            pending: Dict[int, PendingEntry] = state["pending"]
            entry = pending.pop(iid, None)
            if entry is not None and entry[3] is not None:
                state["progress_tokens"].pop(entry[3], None)
            req_key = state["iid_to_req_key"].pop(iid, None)
            if req_key is not None and state["client_requests"].get(req_key) == iid:
                state["client_requests"].pop(req_key, None)
            return entry

    def fail_proc_pending(self, proc: subprocess.Popen[bytes], reason: str) -> None:
        with self._pending_lock:
            state = self._proc_states.pop(proc, None)
            if state is None:
                return
            state["closed"] = True
            items = list(state["pending"].values())
            for k in ("pending", "progress_tokens", "client_requests", "iid_to_req_key"):
                state[k].clear()
        fail_pending_entries(items, reason)

    def fail_all_pending(self, reason: str) -> None:
        with self._pending_lock:
            states = list(self._proc_states.values())
            self._proc_states.clear()
            items: List[PendingEntry] = []
            for state in states:
                state["closed"] = True
                items.extend(state["pending"].values())
                for k in ("pending", "progress_tokens", "client_requests", "iid_to_req_key"):
                    state[k].clear()
        fail_pending_entries(items, reason)

    def route_child_notification(self, proc: subprocess.Popen[bytes], msg: Dict[str, Any]) -> None:
        method = msg.get("method")
        if method == "notifications/progress":
            params = msg.get("params")
            token = params.get("progressToken") if isinstance(params, dict) else None
            if token is None:
                return
            with self._pending_lock:
                state = self._proc_states.get(proc)
                mapping = state["progress_tokens"].get(token) if state is not None else None
            if mapping is None:
                # Drop unmatched or expired progress tokens rather than broadcasting.
                return
            session_id, orig_token = mapping
            if not session_id:
                return
            assert isinstance(params, dict)
            restored_params = dict(params)
            restored_params["progressToken"] = orig_token
            restored_msg = dict(msg)
            restored_msg["params"] = restored_params
            self._sessions.send_to_session(session_id, restored_msg)
            return
        if method == "notifications/message" and self._isolation == "exclusive":
            leased_sid = self._leased_session_getter()
            if leased_sid:
                self._sessions.send_to_session(leased_sid, msg)
            return
        self._sessions.broadcast(msg, worker_id=self._slot_id)

    def handle_stdout_message(self, proc: subprocess.Popen[bytes], msg: Dict[str, Any]) -> None:
        if "id" in msg and ("result" in msg or "error" in msg):
            entry = self.pop_pending(proc, msg["id"])
            if entry is not None:
                ev, box, orig_id, _ = entry
                msg["id"] = orig_id
                box["resp"] = msg
                ev.set()
            return
        if "id" in msg and "method" in msg:
            # Server-initiated request (e.g. ping): answer directly so child never stalls.
            try:
                self._write_line(proc, build_server_request_reply(msg), None)
            except (OSError, ValueError):
                pass
            return
        self.route_child_notification(proc, msg)

    def prepare_outgoing_rpc(
        self,
        msg: Mapping[str, Any],
        iid: int,
        context: Optional[RequestContext],
    ) -> Tuple[Dict[str, Any], Optional[str], Any]:
        return prepare_outgoing_rpc(dict(msg), iid, self._slot_id, context, secrets.token_hex(6))

    def register_pending_rpc(
        self,
        proc: subprocess.Popen[bytes],
        msg: Mapping[str, Any],
        ev: threading.Event,
        box: Dict[str, Any],
        track_in_flight: bool,
        context: Optional[RequestContext],
    ) -> Optional[Tuple[int, Dict[str, Any]]]:
        orig_id = msg.get("id")
        session_id = context.session_id if context is not None else None
        with self._pending_lock:
            state = self._proc_states.get(proc)
            if state is None or state["closed"]:
                return None
            iid = self._next_id
            self._next_id += 1
            out_msg, remapped_pt, orig_pt = self.prepare_outgoing_rpc(msg, iid, context)
            state["pending"][iid] = (ev, box, orig_id, remapped_pt)
            if remapped_pt is not None:
                state["progress_tokens"][remapped_pt] = (session_id, orig_pt)
            client_id = (
                context.orig_req_id
                if (context is not None and context.orig_req_id is not None)
                else orig_id
            )
            req_key = make_request_id_key(session_id, client_id)
            if req_key is not None:
                state["client_requests"][req_key] = iid
                state["iid_to_req_key"][iid] = req_key
            self._on_rpc_registered(track_in_flight)
            return iid, out_msg

    def send_rpc_to(
        self,
        proc: subprocess.Popen[bytes],
        msg: Union[JsonRpcMessageDict, Mapping[str, Any]],
        timeout: float,
        track_in_flight: bool = True,
        context: Optional[RequestContext] = None,
    ) -> JsonRpcMessageDict:
        orig_id = msg.get("id")
        ev = threading.Event()
        box: Dict[str, Any] = {}
        reg = self.register_pending_rpc(proc, msg, ev, box, track_in_flight, context)
        if reg is None:
            return {
                "jsonrpc": "2.0",
                "id": orig_id,
                "error": {"code": -32002, "message": "MCP child process exited"},
            }
        iid, out_msg = reg
        try:
            try:
                self._write_line(proc, out_msg, timeout)
            except TimeoutError as e:
                self.pop_pending(proc, iid)
                return {
                    "jsonrpc": "2.0",
                    "id": orig_id,
                    "error": {"code": -32003, "message": str(e)},
                }
            except (OSError, ValueError) as e:
                self.pop_pending(proc, iid)
                if ev.is_set() and "resp" in box:
                    resp: JsonRpcMessageDict = box["resp"]
                    return resp
                raise RuntimeError(f"failed writing to child: {e}") from e
            if not ev.wait(timeout):
                self.pop_pending(proc, iid)
                return {
                    "jsonrpc": "2.0",
                    "id": orig_id,
                    "error": {"code": -32003, "message": f"MCP request timed out after {timeout}s"},
                }
            final_resp: JsonRpcMessageDict = box["resp"]
            return final_resp
        finally:
            with self._pending_lock:
                self._on_rpc_finished(track_in_flight)

    def remap_cancel_notification(
        self,
        proc: subprocess.Popen[bytes],
        msg: Mapping[str, Any],
        context: Optional[RequestContext],
    ) -> Optional[Dict[str, Any]]:
        """Remap client requestId for ``notifications/cancelled`` under ``_pending_lock``."""
        session_id = context.session_id if context is not None else None
        req_key = make_request_id_key(session_id, extract_cancel_request_id(msg))
        state = self._proc_states.get(proc)
        if req_key is None or state is None:
            return None
        internal_id = state["client_requests"].get(req_key)
        if internal_id is None:
            return None
        return build_remapped_cancel(msg, internal_id)


__all__ = ["WorkerTransport"]
