"""Stdio MCP child worker supervision and JSON-RPC ID multiplexing.

Python 3.9+ standard library only.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import os
import secrets
import subprocess
import threading
import time
from typing import Any, Callable, Dict, Mapping, Optional, Sequence, Tuple

from .config import BridgeConfig, _log, resolve_cfg_value
from .sessions import SessionManager
from .stdio_transport import (
    _close_proc_pipes,
    _expand_user_path,
    _iter_bounded_lines,
    _kill_proc_tree,
    _prepare_child_argv,
    _sanitized_child_env,
    resolve_child_cmd,
)

try:
    from common.logging import redact_cli_argv as _redact_cli_argv
except ImportError:
    from ..common.logging import redact_cli_argv as _redact_cli_argv  # type: ignore[no-redef]

PendingEntry = Tuple[threading.Event, Dict[str, Any], Any, Optional[str]]


@dataclass(frozen=True)
class RequestContext:
    """Immutable per-request routing and correlation context across the bridge."""

    server_id: str
    session_id: Optional[str] = None
    client_id: Optional[str] = None
    orig_req_id: Any = None
    remapped_req_id: Optional[int] = None
    orig_progress_token: Any = None
    remapped_progress_token: Optional[str] = None


def extract_progress_token(msg: Mapping[str, Any]) -> Any:
    """Extract ``params._meta.progressToken`` from a JSON-RPC message if present."""
    params = msg.get("params")
    if not isinstance(params, Mapping):
        return None
    meta = params.get("_meta")
    if not isinstance(meta, Mapping):
        return None
    return meta.get("progressToken")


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
        self._next_id = 1
        self._total_requests = 0
        self._restarts = 0
        self._reaps = 0
        self._in_flight = 0
        self._pending_inits = 0
        self._active_streams = 0
        self._last_rpc_at = 0.0
        self._stopping = False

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

    def stats(self) -> Dict[str, Any]:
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
        alive = proc is not None and proc.poll() is None
        initialized = alive and (init_result is not None)
        server_info = None
        protocol_version = None
        if initialized and isinstance(init_result, dict):
            raw_info = init_result.get("serverInfo")
            if isinstance(raw_info, dict):
                server_info = dict(raw_info)
            raw_proto = init_result.get("protocolVersion")
            if isinstance(raw_proto, str):
                protocol_version = raw_proto
        last_rpc_age_s = round(max(0.0, now - last_rpc_at), 3) if last_rpc_at > 0.0 else None
        return {
            "slot": self.slot_id,
            "pid": proc.pid if alive and proc is not None else None,
            "alive": alive,
            "initialized": initialized,
            "in_flight": in_flight,
            "active_streams": active_streams,
            "pending_inits": pending_inits,
            "last_rpc_age_s": last_rpc_age_s,
            "server_info": server_info,
            "protocol_version": protocol_version,
            "total_requests": total_requests,
            "restarts": restarts,
            "reaps": reaps,
        }

    def _pop_pending(self, proc: subprocess.Popen[bytes], iid: int) -> Optional[PendingEntry]:
        with self._pending_lock:
            state = self._proc_states.get(proc)
            if state is None:
                return None
            entry = state["pending"].pop(iid, None)
            if entry is not None and entry[3] is not None:
                state["progress_tokens"].pop(entry[3], None)
            return entry

    def _fail_proc_pending(self, proc: subprocess.Popen[bytes], reason: str) -> None:
        with self._pending_lock:
            state = self._proc_states.pop(proc, None)
            if state is None:
                return
            state["closed"] = True
            items = list(state["pending"].values())
            state["pending"].clear()
            state["progress_tokens"].clear()
        for ev, box, orig_id, _ in items:
            box["resp"] = {
                "jsonrpc": "2.0",
                "id": orig_id,
                "error": {"code": -32002, "message": reason},
            }
            ev.set()

    def _fail_all_pending(self, reason: str) -> None:
        with self._pending_lock:
            states = list(self._proc_states.values())
            self._proc_states.clear()
            items: list[PendingEntry] = []
            for state in states:
                state["closed"] = True
                items.extend(state["pending"].values())
                state["pending"].clear()
                state["progress_tokens"].clear()
        for ev, box, orig_id, _ in items:
            box["resp"] = {
                "jsonrpc": "2.0",
                "id": orig_id,
                "error": {"code": -32002, "message": reason},
            }
            ev.set()

    def _kill_stalled_proc(self, proc: subprocess.Popen[bytes], reason: str) -> None:
        with self._pending_lock:
            if self._proc is proc:
                self._proc = None
                self._init_result = None
            self._restarts += 1
        _log(f"{self._log_prefix} killing stalled child (pid={proc.pid}): {reason}")
        self._fail_proc_pending(proc, reason)
        _kill_proc_tree(proc)

    def _write_line(
        self,
        proc: subprocess.Popen[bytes],
        obj: Dict[str, Any],
        timeout: Optional[float] = None,
    ) -> None:
        eff_timeout = self._effective_rpc_timeout() if timeout is None else timeout
        raw = (json.dumps(obj, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")
        max_body = int(self._cfg("MAX_BODY_BYTES", "max_body_bytes"))
        if len(raw) > max_body:
            raise ValueError(f"JSON-RPC payload exceeds limit ({len(raw)} > {max_body} bytes)")
        wait_s = max(0.05, float(eff_timeout))
        if not self._stdin_lock.acquire(timeout=wait_s):
            self._kill_stalled_proc(proc, f"child stdin lock timed out after {eff_timeout}s")
            raise TimeoutError(f"child stdin lock timed out after {eff_timeout}s")
        try:
            if proc.stdin is None or proc.poll() is not None:
                raise BrokenPipeError("child stdin closed")
            err_box: list[Exception] = []
            done = threading.Event()

            def _do_write() -> None:
                try:
                    assert proc.stdin is not None
                    proc.stdin.write(raw)
                    try:
                        proc.stdin.flush()
                    except ValueError:
                        # Child may exit and _stdout_loop may close pipes right after write().
                        if proc.poll() is None:
                            raise
                except Exception as exc:
                    err_box.append(exc)
                finally:
                    done.set()

            threading.Thread(target=_do_write, daemon=True).start()
            if not done.wait(wait_s):
                self._kill_stalled_proc(proc, f"child stdin write timed out after {eff_timeout}s")
                raise TimeoutError(f"child stdin write timed out after {eff_timeout}s")
            if err_box:
                raise err_box[0]
        finally:
            self._stdin_lock.release()

    def _route_child_notification(self, proc: subprocess.Popen[bytes], msg: Dict[str, Any]) -> None:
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
            restored_params = dict(params)
            restored_params["progressToken"] = orig_token
            restored_msg = dict(msg)
            restored_msg["params"] = restored_params
            self._sessions.send_to_session(session_id, restored_msg)
            return
        if method == "notifications/message" and self._isolation == "exclusive":
            leased_sid = self.leased_session_id()
            if leased_sid:
                self._sessions.send_to_session(leased_sid, msg)
            return
        self._sessions.broadcast(msg, worker_id=self.slot_id)

    def _handle_stdout_message(self, proc: subprocess.Popen[bytes], msg: Dict[str, Any]) -> None:
        if "id" in msg and ("result" in msg or "error" in msg):
            entry = self._pop_pending(proc, msg["id"])
            if entry is not None:
                ev, box, orig_id, _ = entry
                msg["id"] = orig_id
                box["resp"] = msg
                ev.set()
            return
        if "id" in msg and "method" in msg:
            # Server-initiated request (e.g. ping): answer directly so child never stalls.
            method = msg.get("method")
            reply: Dict[str, Any]
            if method == "ping":
                reply = {"jsonrpc": "2.0", "id": msg["id"], "result": {}}
            else:
                reply = {
                    "jsonrpc": "2.0",
                    "id": msg["id"],
                    "error": {"code": -32601, "message": f"method not supported by bridge: {method}"},
                }
            try:
                self._write_line(proc, reply)
            except (OSError, ValueError):
                pass
            return
        self._route_child_notification(proc, msg)

    def _cleanup_exited_proc(
        self,
        proc: subprocess.Popen[bytes],
        fail_reason: Optional[str],
    ) -> None:
        if fail_reason is not None and proc.poll() is None:
            _kill_proc_tree(proc)
        try:
            proc.wait(timeout=1)
        except Exception:
            pass
        if proc.poll() is None:
            _kill_proc_tree(proc)
        rc = proc.poll()
        _log(f"{self._log_prefix} child process exited (pid={proc.pid}, rc={rc})")
        self._fail_proc_pending(proc, fail_reason or f"MCP child process exited (rc={rc})")
        _close_proc_pipes(proc)
        with self._pending_lock:
            if self._proc is proc:
                self._proc = None
                self._init_result = None

    def _stdout_loop(self, proc: subprocess.Popen[bytes]) -> None:
        fail_reason: Optional[str] = None
        max_line_bytes = int(self._cfg("MAX_STDIO_LINE_BYTES", "max_stdio_line_bytes"))
        try:
            for raw_line, oversized in _iter_bounded_lines(proc.stdout, max_line_bytes):
                if oversized:
                    fail_reason = f"MCP child stdout line exceeded {max_line_bytes} bytes"
                    _log(f"{self._log_prefix} {fail_reason}; terminating child (pid={proc.pid})")
                    break
                line = raw_line.decode("utf-8", errors="replace").strip()
                if not line:
                    continue
                if not line.startswith("{"):
                    _log(f"{self._log_prefix} child stdout (non-json): {line[:200]}")
                    continue
                try:
                    msg = json.loads(line)
                except ValueError:
                    _log(f"{self._log_prefix} child stdout (bad json): {line[:200]}")
                    continue
                if isinstance(msg, dict):
                    self._handle_stdout_message(proc, msg)
        except Exception as e:
            _log(f"{self._log_prefix} stdout reader error: {e}")
        finally:
            self._cleanup_exited_proc(proc, fail_reason)

    def _stderr_loop(self, proc: subprocess.Popen[bytes]) -> None:
        try:
            max_line_bytes = int(self._cfg("MAX_STDIO_LINE_BYTES", "max_stdio_line_bytes"))
            stderr_limit = min(65536, max_line_bytes)
            for raw_line, oversized in _iter_bounded_lines(proc.stderr, stderr_limit):
                line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
                if line:
                    suffix = " [truncated]" if oversized else ""
                    _log(f"{self._log_prefix} child stderr: {line[:300]}{suffix}", level="WARNING")
        except Exception:
            pass

    def _prepare_outgoing_rpc(
        self,
        msg: Dict[str, Any],
        iid: int,
        context: Optional[RequestContext],
    ) -> Tuple[Dict[str, Any], Optional[str], Any]:
        out_msg = dict(msg)
        out_msg["id"] = iid
        orig_pt = extract_progress_token(msg)
        if orig_pt is None and context is not None:
            orig_pt = context.orig_progress_token
        if orig_pt is None:
            return out_msg, None, None
        remapped_pt = f"pt-{self.slot_id}-{iid}-{secrets.token_hex(6)}"
        params = dict(msg.get("params") or {})
        meta = dict(params.get("_meta") or {})
        meta["progressToken"] = remapped_pt
        params["_meta"] = meta
        out_msg["params"] = params
        return out_msg, remapped_pt, orig_pt

    def _send_rpc_to(
        self,
        proc: subprocess.Popen[bytes],
        msg: Dict[str, Any],
        timeout: float,
        track_in_flight: bool = True,
        context: Optional[RequestContext] = None,
    ) -> Dict[str, Any]:
        orig_id = msg.get("id")
        ev = threading.Event()
        box: Dict[str, Any] = {}
        session_id = context.session_id if context is not None else None
        with self._pending_lock:
            state = self._proc_states.get(proc)
            if state is None or state["closed"]:
                return {
                    "jsonrpc": "2.0",
                    "id": orig_id,
                    "error": {"code": -32002, "message": "MCP child process exited"},
                }
            iid = self._next_id
            self._next_id += 1
            out_msg, remapped_pt, orig_pt = self._prepare_outgoing_rpc(msg, iid, context)
            state["pending"][iid] = (ev, box, orig_id, remapped_pt)
            if remapped_pt is not None:
                state["progress_tokens"][remapped_pt] = (session_id, orig_pt)
            self._total_requests += 1
            if track_in_flight:
                self._in_flight += 1
            self._last_rpc_at = time.monotonic()
        try:
            try:
                self._write_line(proc, out_msg, timeout=timeout)
            except TimeoutError as e:
                self._pop_pending(proc, iid)
                return {
                    "jsonrpc": "2.0",
                    "id": orig_id,
                    "error": {"code": -32003, "message": str(e)},
                }
            except (OSError, ValueError) as e:
                self._pop_pending(proc, iid)
                if ev.is_set() and "resp" in box:
                    return box["resp"]
                raise RuntimeError(f"failed writing to child: {e}") from e
            if not ev.wait(timeout):
                self._pop_pending(proc, iid)
                return {
                    "jsonrpc": "2.0",
                    "id": orig_id,
                    "error": {"code": -32003, "message": f"MCP request timed out after {timeout}s"},
                }
            return box["resp"]
        finally:
            with self._pending_lock:
                if track_in_flight:
                    self._in_flight = max(0, self._in_flight - 1)
                self._last_rpc_at = time.monotonic()

    def _warn_protocol_mismatch(
        self,
        client_params: Optional[Dict[str, Any]],
        init_result: Optional[Dict[str, Any]],
    ) -> None:
        if not isinstance(client_params, dict) or not isinstance(init_result, dict):
            return
        requested = client_params.get("protocolVersion")
        cached = init_result.get("protocolVersion")
        if isinstance(requested, str) and isinstance(cached, str) and requested != cached:
            _log(
                f"{self._log_prefix} protocolVersion mismatch: "
                f"requested={requested!r} cached={cached!r}"
            )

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
        if self._cmd_resolver is resolve_child_cmd and self._config is not None:
            cmd = list(resolve_child_cmd(config=self._config))
        else:
            cmd = list(self._cmd_resolver())
        cmd = _prepare_child_argv(cmd)
        _log(f"{self._log_prefix} starting MCP child: {_redact_cli_argv(cmd)}")
        popen_kw: Dict[str, Any] = dict(
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
            env=_sanitized_child_env(extra_env=self._env),
        )
        if self._cwd is not None:
            popen_kw["cwd"] = _expand_user_path(self._cwd)
        if os.name == "nt":
            popen_kw["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        else:
            popen_kw["start_new_session"] = True
        proc: subprocess.Popen[bytes] = subprocess.Popen(cmd, **popen_kw)
        stopping = False
        with self._pending_lock:
            if self._stopping:
                stopping = True
            else:
                self._proc_states[proc] = {"closed": False, "pending": {}, "progress_tokens": {}}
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
        init_params = {
            "protocolVersion": (client_params or {}).get("protocolVersion") or default_proto,
            "capabilities": (client_params or {}).get("capabilities") or {},
            "clientInfo": {"name": "gemini-web-mcp-bridge", "version": "1.0.0"},
        }
        try:
            resp = self._send_rpc_to(
                proc,
                {"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": init_params},
                timeout=self._effective_init_timeout(),
            )
            if self._stopping or "result" not in resp:
                raise RuntimeError(
                    "bridge is shutting down" if self._stopping else f"child initialize failed: {resp}"
                )
            self._write_line(proc, {"jsonrpc": "2.0", "method": "notifications/initialized"})
            with self._pending_lock:
                if self._stopping:
                    raise RuntimeError("bridge is shutting down")
                if self._proc is not proc or proc.poll() is not None:
                    raise RuntimeError("child exited during initialize")
                self._init_result = resp["result"]
                self._last_rpc_at = time.monotonic()
                init_res = self._init_result
        except Exception:
            _kill_proc_tree(proc)
            self._fail_proc_pending(proc, "child initialize failed")
            with self._pending_lock:
                if self._proc is proc:
                    self._proc = None
                    self._init_result = None
            raise
        self._warn_protocol_mismatch(client_params, init_res)
        info = init_res.get("serverInfo") or {}
        _log(f"{self._log_prefix} ready (pid={proc.pid}, server={info.get('name')} {info.get('version')})")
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
                self._fail_proc_pending(proc, "MCP child restarted")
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
        msg: Dict[str, Any],
        timeout: Optional[float] = None,
        *,
        context: Optional[RequestContext] = None,
    ) -> Dict[str, Any]:
        effective_timeout = self._effective_rpc_timeout() if timeout is None else timeout
        with self._pending_lock:
            self._in_flight += 1
            self._last_rpc_at = time.monotonic()
        try:
            proc, _ = self.ensure_ready()
            return self._send_rpc_to(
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
        msg: Dict[str, Any],
        *,
        context: Optional[RequestContext] = None,
    ) -> None:
        _ = context
        with self._pending_lock:
            proc = self._proc
        if proc is None or proc.poll() is not None:
            return
        try:
            self._write_line(proc, msg)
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
        self._fail_proc_pending(proc_to_kill, reason)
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
        self._fail_proc_pending(proc_to_kill, "MCP worker reaped after idle TTL")
        _kill_proc_tree(proc_to_kill)
        _log(f"{self._log_prefix} reaped after {idle_sec:.1f}s idle (pid={proc_to_kill.pid})")
        return True

    def stop(self) -> None:
        with self._pending_lock:
            self._stopping = True
            proc = self._proc
            self._proc = None
            self._init_result = None
        self._fail_all_pending("bridge shutting down")
        _kill_proc_tree(proc)
        with self._lifecycle_lock:
            with self._pending_lock:
                stray = self._proc
                self._proc = None
                self._init_result = None
            self._fail_all_pending("bridge shutting down")
            if stray is not None and stray is not proc:
                _kill_proc_tree(stray)


__all__ = ["MCPChildWorker", "RequestContext", "extract_progress_token"]
