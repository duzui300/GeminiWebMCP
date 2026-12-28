"""Stdio MCP child worker supervision and JSON-RPC ID multiplexing.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import subprocess
import threading
import time
from typing import Any, Callable, Dict, Mapping, Optional, Sequence, Tuple, Union

from common.types import JsonRpcMessageDict, WorkerStatsDict

from .config import BridgeConfig, _log, resolve_cfg_value
from .sessions import SessionManager
from .stdio_transport import _kill_proc_tree, resolve_child_cmd
from .worker_proc import (
    PendingEntry,
    RequestContext,
    build_initialize_params,
    cleanup_exited_proc,
    extract_progress_token,
    format_worker_stats,
    kill_stalled_proc,
    run_stderr_loop,
    run_stdout_loop,
    spawn_subprocess,
    warn_protocol_mismatch,
    write_proc_line,
)
from .worker_transport import WorkerTransport


class MCPChildWorker:
    """Manages one stdio MCP child slot and multiplexes JSON-RPC IDs."""

    def __init__(
        self,
        slot_id: int,
        sessions: SessionManager,
        cmd_resolver: Callable[[], Sequence[str]] = resolve_child_cmd,
        *,
        mcp_id: str = "default",
        env: Optional[Mapping[str, str]] = None,
        cwd: Optional[str] = None,
        rpc_timeout: Optional[float] = None,
        init_timeout: Optional[float] = None,
        isolation: str = "shared",
        config: Optional[BridgeConfig] = None,
    ) -> None:
        self.mcp_id = mcp_id
        self.slot_id = slot_id
        self._sessions = sessions
        self._cmd_resolver = cmd_resolver
        self._config = config
        self._isolation = isolation
        self._leased_session_id: Optional[str] = None
        self._env: Optional[Dict[str, str]] = dict(env) if env else None
        self._cwd = cwd
        self._rpc_timeout: Optional[float] = float(rpc_timeout) if rpc_timeout is not None else None
        self._init_timeout: Optional[float] = float(init_timeout) if init_timeout is not None else None
        self._lifecycle_lock = threading.Lock()
        self._stdin_lock = threading.Lock()
        self._pending_lock = threading.Lock()
        self._proc: Optional[subprocess.Popen[bytes]] = None
        self._init_result: Optional[Dict[str, Any]] = None
        self._proc_states: Dict[subprocess.Popen[bytes], Dict[str, Any]] = {}
        self._total_requests = 0
        self._restarts = 0
        self._reaps = 0
        self._in_flight = 0
        self._pending_inits = 0
        self._active_streams = 0
        self._last_rpc_at = 0.0
        self._stopping = False
        self._transport = WorkerTransport(
            slot_id=slot_id,
            isolation=isolation,
            sessions=sessions,
            pending_lock=self._pending_lock,
            proc_states=self._proc_states,
            leased_session_getter=self.leased_session_id,
            write_line=self._write_line,
            on_rpc_registered=self._on_rpc_registered,
            on_rpc_finished=self._on_rpc_finished,
        )

    def _on_rpc_registered(self, track_in_flight: bool) -> None:
        self._total_requests += 1
        if track_in_flight:
            self._in_flight += 1
        self._last_rpc_at = time.monotonic()

    def _on_rpc_finished(self, track_in_flight: bool) -> None:
        if track_in_flight:
            self._in_flight = max(0, self._in_flight - 1)
        self._last_rpc_at = time.monotonic()

    def set_leased_session(self, session_id: Optional[str]) -> None:
        """Record or clear the single active leased session ID (used for exclusive isolation)."""
        with self._pending_lock:
            self._leased_session_id = session_id

    def leased_session_id(self) -> Optional[str]:
        """Return the currently leased session ID for this worker slot, if any."""
        with self._pending_lock:
            return self._leased_session_id

    @property
    def _log_prefix(self) -> str:
        return f"mcp[{self.mcp_id}] worker[{self.slot_id}]"

    def _cfg(self, facade_name: str, field_name: str) -> Any:
        return resolve_cfg_value(self._config, facade_name, field_name)

    def _effective_rpc_timeout(self) -> float:
        if self._rpc_timeout is not None:
            return self._rpc_timeout
        return float(self._cfg("RPC_TIMEOUT", "rpc_timeout"))

    def _effective_init_timeout(self) -> float:
        if self._init_timeout is not None:
            return self._init_timeout
        return float(self._cfg("INIT_TIMEOUT", "init_timeout"))

    def is_alive(self) -> bool:
        with self._pending_lock:
            proc = self._proc
        return proc is not None and proc.poll() is None

    def load(self) -> int:
        with self._pending_lock:
            return self._in_flight + self._pending_inits

    def last_rpc_at(self) -> float:
        with self._pending_lock:
            return self._last_rpc_at

    def begin_init(self) -> None:
        with self._pending_lock:
            self._pending_inits += 1
            self._last_rpc_at = time.monotonic()

    def end_init(self) -> None:
        with self._pending_lock:
            self._pending_inits = max(0, self._pending_inits - 1)
            self._last_rpc_at = time.monotonic()

    def begin_stream(self) -> None:
        with self._pending_lock:
            self._active_streams += 1

    def end_stream(self) -> None:
        with self._pending_lock:
            self._active_streams = max(0, self._active_streams - 1)

    def stats(self) -> WorkerStatsDict:
        now = time.monotonic()
        with self._pending_lock:
            proc = self._proc
            init_result = self._init_result
            in_flight = self._in_flight
            total_requests = self._total_requests
            restarts = self._restarts
            reaps = self._reaps
            active_streams = self._active_streams
            pending_inits = self._pending_inits
            last_rpc_at = self._last_rpc_at
        return format_worker_stats(
            self.slot_id, proc, init_result,
            now=now, in_flight=in_flight, active_streams=active_streams,
            pending_inits=pending_inits, last_rpc_at=last_rpc_at,
            total_requests=total_requests, restarts=restarts, reaps=reaps,
        )

    def _clear_proc_if_current(self, proc: subprocess.Popen[bytes]) -> None:
        if self._proc is proc:
            self._proc = None
            self._init_result = None

    def _kill_stalled_proc(self, proc: subprocess.Popen[bytes], reason: str) -> None:
        kill_stalled_proc(
            proc, pending_lock=self._pending_lock, proc_states=self._proc_states,
            clear_if_current=self._clear_proc_if_current,
            fail_proc_pending=self._transport.fail_proc_pending, reason=reason,
        )

    def _write_line(
        self, proc: subprocess.Popen[bytes], obj: Dict[str, Any], timeout: Optional[float] = None,
    ) -> None:
        eff_timeout = self._effective_rpc_timeout() if timeout is None else float(timeout)
        max_body = int(self._cfg("MAX_BODY_BYTES", "max_body_bytes"))
        write_proc_line(
            proc, obj, stdin_lock=self._stdin_lock, timeout=eff_timeout,
            max_body=max_body, on_timeout=self._kill_stalled_proc,
        )

    def _cleanup_exited_proc(
        self, proc: subprocess.Popen[bytes], fail_reason: Optional[str]
    ) -> None:
        cleanup_exited_proc(
            proc, fail_reason, log_prefix=self._log_prefix, pending_lock=self._pending_lock,
            clear_if_current=self._clear_proc_if_current,
            fail_proc_pending=self._transport.fail_proc_pending,
        )

    def _stdout_loop(self, proc: subprocess.Popen[bytes]) -> None:
        max_line_bytes = int(self._cfg("MAX_STDIO_LINE_BYTES", "max_stdio_line_bytes"))
        run_stdout_loop(
            proc, log_prefix=self._log_prefix, max_line_bytes=max_line_bytes,
            on_message=self._transport.handle_stdout_message, on_cleanup=self._cleanup_exited_proc,
        )

    def _stderr_loop(self, proc: subprocess.Popen[bytes]) -> None:
        max_line_bytes = int(self._cfg("MAX_STDIO_LINE_BYTES", "max_stdio_line_bytes"))
        run_stderr_loop(proc, log_prefix=self._log_prefix, max_line_bytes=max_line_bytes)

    def _warn_protocol_mismatch(
        self,
        client_params: Optional[Dict[str, Any]],
        init_result: Optional[Dict[str, Any]],
    ) -> None:
        warn_protocol_mismatch(self._log_prefix, client_params, init_result)

    def _get_ready_proc(
        self,
        client_params: Optional[Dict[str, Any]],
    ) -> Tuple[Optional[subprocess.Popen[bytes]], Optional[Dict[str, Any]]]:
        with self._pending_lock:
            if self._stopping:
                raise RuntimeError("bridge is shutting down")
            proc = self._proc
            init_result = self._init_result
        if proc is not None and proc.poll() is None and init_result is not None:
            self._warn_protocol_mismatch(client_params, init_result)
            return proc, init_result
        return proc, None

    def _spawn_child_proc(self) -> subprocess.Popen[bytes]:
        proc = spawn_subprocess(
            log_prefix=self._log_prefix,
            cmd_resolver=self._cmd_resolver,
            config=self._config,
            extra_env=self._env,
            cwd=self._cwd,
        )
        stopping = False
        with self._pending_lock:
            if self._stopping:
                stopping = True
            else:
                self._proc_states[proc] = {
                    "closed": False,
                    "pending": {},
                    "progress_tokens": {},
                    "client_requests": {},
                    "iid_to_req_key": {},
                }
                self._proc = proc
                self._init_result = None
                self._last_rpc_at = time.monotonic()
        if stopping:
            _kill_proc_tree(proc)
            raise RuntimeError("bridge is shutting down")
        threading.Thread(target=self._stdout_loop, args=(proc,), daemon=True).start()
        threading.Thread(target=self._stderr_loop, args=(proc,), daemon=True).start()
        return proc

    def _initialize_child_proc(
        self,
        proc: subprocess.Popen[bytes],
        client_params: Optional[Dict[str, Any]],
    ) -> Dict[str, Any]:
        default_proto = str(self._cfg("DEFAULT_PROTOCOL_VERSION", "default_protocol_version"))
        init_params = build_initialize_params(client_params, default_proto)
        try:
            resp = self._transport.send_rpc_to(
                proc,
                {"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": init_params},
                timeout=self._effective_init_timeout(),
            )
            raw_result = resp.get("result")
            if self._stopping or not isinstance(raw_result, dict):
                raise RuntimeError(
                    "bridge is shutting down"
                    if self._stopping
                    else f"child initialize failed: {resp}"
                )
            init_res: Dict[str, Any] = raw_result
            self._write_line(proc, {"jsonrpc": "2.0", "method": "notifications/initialized"})
            with self._pending_lock:
                if self._stopping:
                    raise RuntimeError("bridge is shutting down")
                if self._proc is not proc or proc.poll() is not None:
                    raise RuntimeError("child exited during initialize")
                self._init_result = init_res
                self._last_rpc_at = time.monotonic()
        except Exception:
            _kill_proc_tree(proc)
            self._transport.fail_proc_pending(proc, "child initialize failed")
            with self._pending_lock:
                self._clear_proc_if_current(proc)
            raise
        self._warn_protocol_mismatch(client_params, init_res)
        info = init_res.get("serverInfo") or {}
        _log(
            f"{self._log_prefix} ready (pid={proc.pid}, "
            f"server={info.get('name')} {info.get('version')})"
        )
        return init_res

    def ensure_ready(
        self,
        client_params: Optional[Dict[str, Any]] = None,
    ) -> Tuple[subprocess.Popen[bytes], Dict[str, Any]]:
        if client_params is not None and not isinstance(client_params, dict):
            raise ValueError("initialize params must be an object")
        proc, init_result = self._get_ready_proc(client_params)
        if proc is not None and init_result is not None:
            return proc, init_result
        with self._lifecycle_lock:
            proc, init_result = self._get_ready_proc(client_params)
            if proc is not None and init_result is not None:
                return proc, init_result
            if proc is not None:
                _kill_proc_tree(proc)
                self._transport.fail_proc_pending(proc, "MCP child restarted")
                with self._pending_lock:
                    if self._proc is proc:
                        self._proc = None
                        self._init_result = None
                self._restarts += 1
            proc = self._spawn_child_proc()
            init_res = self._initialize_child_proc(proc, client_params)
            return proc, init_res

    def request(
        self,
        msg: Union[JsonRpcMessageDict, Mapping[str, Any]],
        timeout: Optional[float] = None,
        *,
        context: Optional[RequestContext] = None,
    ) -> JsonRpcMessageDict:
        effective_timeout = self._effective_rpc_timeout() if timeout is None else timeout
        with self._pending_lock:
            self._in_flight += 1
            self._last_rpc_at = time.monotonic()
        try:
            proc, _ = self.ensure_ready()
            return self._transport.send_rpc_to(
                proc,
                msg,
                timeout=effective_timeout,
                track_in_flight=False,
                context=context,
            )
        finally:
            with self._pending_lock:
                self._in_flight = max(0, self._in_flight - 1)
                self._last_rpc_at = time.monotonic()

    def notify(
        self,
        msg: Union[JsonRpcMessageDict, Mapping[str, Any]],
        *,
        context: Optional[RequestContext] = None,
    ) -> None:
        out_msg: Dict[str, Any] = dict(msg)
        with self._pending_lock:
            proc = self._proc
            if proc is None or proc.poll() is not None:
                return
            if msg.get("method") == "notifications/cancelled":
                remapped = self._transport.remap_cancel_notification(proc, msg, context)
                if remapped is None:
                    return
                out_msg = remapped
        try:
            self._write_line(proc, out_msg)
        except (OSError, TimeoutError, ValueError):
            pass

    def recycle(self, reason: str = "MCP worker recycled on session close") -> bool:
        """Terminate and clear the child process so the next session gets a fresh PID."""
        proc_to_kill: Optional[subprocess.Popen[bytes]] = None
        with self._lifecycle_lock:
            with self._pending_lock:
                if self._proc is None:
                    return False
                proc_to_kill = self._proc
                self._proc = None
                self._init_result = None
                self._reaps += 1
        self._transport.fail_proc_pending(proc_to_kill, reason)
        _kill_proc_tree(proc_to_kill)
        _log(f"{self._log_prefix} recycled child (pid={proc_to_kill.pid})")
        return True

    def reap_if_idle(self, idle_ttl: float) -> bool:
        """Stop this worker if idle beyond idle_ttl with zero in-flight requests."""
        proc_to_kill: Optional[subprocess.Popen[bytes]] = None
        idle_sec = 0.0
        with self._lifecycle_lock:
            with self._pending_lock:
                if self._stopping or self._proc is None:
                    return False
                if self._leased_session_id is not None:
                    return False
                if self._in_flight > 0 or self._pending_inits > 0 or self._active_streams > 0:
                    return False
                now = time.monotonic()
                idle_sec = now - self._last_rpc_at
                if idle_sec < idle_ttl:
                    return False
                proc_to_kill = self._proc
                self._proc = None
                self._init_result = None
            self._reaps += 1
        self._transport.fail_proc_pending(proc_to_kill, "MCP worker reaped after idle TTL")
        _kill_proc_tree(proc_to_kill)
        _log(f"{self._log_prefix} reaped after {idle_sec:.1f}s idle (pid={proc_to_kill.pid})")
        return True

    def stop(self) -> None:
        with self._pending_lock:
            self._stopping = True
            proc = self._proc
            self._proc = None
            self._init_result = None
        self._transport.fail_all_pending("bridge shutting down")
        _kill_proc_tree(proc)
        with self._lifecycle_lock:
            with self._pending_lock:
                stray = self._proc
                self._proc = None
                self._init_result = None
            self._transport.fail_all_pending("bridge shutting down")
            if stray is not None and stray is not proc:
                _kill_proc_tree(stray)


__all__ = ["MCPChildWorker", "PendingEntry", "RequestContext", "extract_progress_token"]
