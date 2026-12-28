"""Subprocess lifecycle, spawn, handshake, and request context helpers for MCPChildWorker.

Python 3.9+ standard library only.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import os
import subprocess
import threading
from typing import Any, Callable, Dict, Mapping, Optional, Sequence, Tuple

from common.logging import redact_cli_argv as _redact_cli_argv
from common.types import WorkerStatsDict

from .config import BridgeConfig, _log
from .stdio_transport import (
    _close_proc_pipes,
    _expand_user_path,
    _iter_bounded_lines,
    _kill_proc_tree,
    _prepare_child_argv,
    _sanitized_child_env,
    resolve_child_cmd,
)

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


def make_request_id_key(
    session_id: Optional[str],
    req_id: Any,
) -> Optional[Tuple[str, type, Any]]:
    """Build a collision-free lookup key for an in-flight ``(session_id, request_id)``."""
    if not session_id:
        return None
    if isinstance(req_id, bool) or not isinstance(req_id, (int, str)):
        return None
    return (session_id, type(req_id), req_id)


def extract_cancel_request_id(msg: Mapping[str, Any]) -> Any:
    """Extract ``params.requestId`` from a ``notifications/cancelled`` message."""
    params = msg.get("params")
    if not isinstance(params, Mapping):
        return None
    return params.get("requestId")


def build_remapped_cancel(msg: Mapping[str, Any], internal_id: int) -> Dict[str, Any]:
    """Return a copy of a ``notifications/cancelled`` message with remapped ``requestId``."""
    params = msg.get("params")
    new_params = dict(params) if isinstance(params, Mapping) else {}
    new_params["requestId"] = internal_id
    out = dict(msg)
    out["params"] = new_params
    return out


def warn_protocol_mismatch(
    log_prefix: str,
    client_params: Optional[Dict[str, Any]],
    init_result: Optional[Dict[str, Any]],
) -> None:
    """Log a warning if the client requested a different MCP protocolVersion than cached."""
    if not isinstance(client_params, dict) or not isinstance(init_result, dict):
        return
    requested = client_params.get("protocolVersion")
    cached = init_result.get("protocolVersion")
    if isinstance(requested, str) and isinstance(cached, str) and requested != cached:
        _log(
            f"{log_prefix} protocolVersion mismatch: "
            f"requested={requested!r} cached={cached!r}"
        )


def spawn_subprocess(
    *,
    log_prefix: str,
    cmd_resolver: Callable[[], Sequence[str]],
    config: Optional[BridgeConfig],
    extra_env: Optional[Mapping[str, str]],
    cwd: Optional[str],
) -> subprocess.Popen[bytes]:
    """Resolve child command, sanitize environment, and start the stdio subprocess."""
    if cmd_resolver is resolve_child_cmd and config is not None:
        cmd = list(resolve_child_cmd(config=config))
    else:
        cmd = list(cmd_resolver())
    cmd = _prepare_child_argv(cmd)
    _log(f"{log_prefix} starting MCP child: {_redact_cli_argv(cmd)}")
    popen_kw: Dict[str, Any] = dict(
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        bufsize=0,
        env=_sanitized_child_env(extra_env=extra_env),
    )
    if cwd is not None:
        popen_kw["cwd"] = _expand_user_path(cwd)
    if os.name == "nt":
        popen_kw["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    else:
        popen_kw["start_new_session"] = True
    return subprocess.Popen(cmd, **popen_kw)


def build_initialize_params(
    client_params: Optional[Dict[str, Any]],
    default_protocol_version: str,
) -> Dict[str, Any]:
    """Build JSON-RPC ``initialize`` request params for a freshly spawned child."""
    return {
        "protocolVersion": (client_params or {}).get("protocolVersion") or default_protocol_version,
        "capabilities": (client_params or {}).get("capabilities") or {},
        "clientInfo": {"name": "gemini-web-mcp-bridge", "version": "1.0.0"},
    }


def kill_stalled_proc(
    proc: subprocess.Popen[bytes],
    *,
    pending_lock: threading.Lock,
    proc_states: Dict[subprocess.Popen[bytes], Dict[str, Any]],
    clear_if_current: Callable[[subprocess.Popen[bytes]], None],
    fail_proc_pending: Callable[[subprocess.Popen[bytes], str], None],
    reason: str,
) -> None:
    """Terminate a stalled child process and fail its pending RPCs."""
    with pending_lock:
        clear_if_current(proc)
        state = proc_states.get(proc)
        if state is not None:
            state["closed"] = True
    _kill_proc_tree(proc)
    fail_proc_pending(proc, reason)


def write_proc_line(
    proc: subprocess.Popen[bytes],
    msg: Dict[str, Any],
    *,
    stdin_lock: threading.Lock,
    timeout: float,
    max_body: int,
    on_timeout: Callable[[subprocess.Popen[bytes], str], None],
) -> None:
    """Write a JSON-RPC line to child stdin under a bounded-timeout lock."""
    raw = (json.dumps(msg, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")
    if len(raw) > max_body:
        raise ValueError(f"JSON-RPC payload exceeds limit ({len(raw)} > {max_body} bytes)")
    wait_s = max(0.05, float(timeout))
    if not stdin_lock.acquire(timeout=wait_s):
        on_timeout(proc, f"child stdin lock timed out after {timeout}s")
        raise TimeoutError(f"child stdin lock timed out after {timeout}s")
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
                    if proc.poll() is None:
                        raise
            except Exception as exc:
                err_box.append(exc)
            finally:
                done.set()

        threading.Thread(target=_do_write, daemon=True).start()
        if not done.wait(wait_s):
            on_timeout(proc, f"child stdin write timed out after {timeout}s")
            raise TimeoutError(f"child stdin write timed out after {timeout}s")
        if err_box:
            raise err_box[0]
    finally:
        stdin_lock.release()


def cleanup_exited_proc(
    proc: subprocess.Popen[bytes],
    fail_reason: Optional[str],
    *,
    log_prefix: str,
    pending_lock: threading.Lock,
    clear_if_current: Callable[[subprocess.Popen[bytes]], None],
    fail_proc_pending: Callable[[subprocess.Popen[bytes], str], None],
) -> None:
    """Reap an exited or failed child process, close pipes, and fail pending RPCs."""
    if fail_reason is not None and proc.poll() is None:
        _kill_proc_tree(proc)
    try:
        proc.wait(timeout=1)
    except Exception:
        pass
    if proc.poll() is None:
        _kill_proc_tree(proc)
    rc = proc.poll()
    _log(f"{log_prefix} child process exited (pid={proc.pid}, rc={rc})")
    fail_proc_pending(proc, fail_reason or f"MCP child process exited (rc={rc})")
    _close_proc_pipes(proc)
    with pending_lock:
        clear_if_current(proc)


def run_stdout_loop(
    proc: subprocess.Popen[bytes],
    *,
    log_prefix: str,
    max_line_bytes: int,
    on_message: Callable[[subprocess.Popen[bytes], Dict[str, Any]], None],
    on_cleanup: Callable[[subprocess.Popen[bytes], Optional[str]], None],
) -> None:
    """Read bounded JSON-RPC lines from child stdout until exit or oversize frame."""
    fail_reason: Optional[str] = None
    try:
        for raw_line, oversized in _iter_bounded_lines(proc.stdout, max_line_bytes):
            if oversized:
                fail_reason = f"MCP child stdout line exceeded {max_line_bytes} bytes"
                _log(f"{log_prefix} {fail_reason}; terminating child (pid={proc.pid})")
                break
            line = raw_line.decode("utf-8", errors="replace").strip()
            if not line:
                continue
            if not line.startswith("{"):
                _log(f"{log_prefix} child stdout (non-json): {line[:200]}")
                continue
            try:
                msg = json.loads(line)
            except ValueError:
                _log(f"{log_prefix} child stdout (bad json): {line[:200]}")
                continue
            if isinstance(msg, dict):
                on_message(proc, msg)
    except Exception as exc:
        _log(f"{log_prefix} stdout reader error: {exc}")
    finally:
        on_cleanup(proc, fail_reason)


def run_stderr_loop(
    proc: subprocess.Popen[bytes],
    *,
    log_prefix: str,
    max_line_bytes: int,
) -> None:
    """Read bounded diagnostic lines from child stderr and log as warnings."""
    try:
        stderr_limit = min(65536, max_line_bytes)
        for raw_line, oversized in _iter_bounded_lines(proc.stderr, stderr_limit):
            line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
            if line:
                suffix = " [truncated]" if oversized else ""
                _log(f"{log_prefix} child stderr: {line[:300]}{suffix}", level="WARNING")
    except Exception:
        pass


def build_server_request_reply(msg: Dict[str, Any]) -> Dict[str, Any]:
    """Build a JSON-RPC reply for a child-initiated request (e.g. ping)."""
    method = msg.get("method")
    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg["id"], "result": {}}
    return {
        "jsonrpc": "2.0",
        "id": msg["id"],
        "error": {"code": -32601, "message": f"method not supported by bridge: {method}"},
    }


def prepare_outgoing_rpc(
    msg: Dict[str, Any],
    iid: int,
    slot_id: int,
    context: Optional[RequestContext],
    token_hex: str,
) -> Tuple[Dict[str, Any], Optional[str], Any]:
    """Rewrite JSON-RPC id and remap progressToken for an outgoing child call."""
    out_msg = dict(msg)
    out_msg["id"] = iid
    orig_pt = extract_progress_token(msg)
    if orig_pt is None and context is not None:
        orig_pt = context.orig_progress_token
    if orig_pt is None:
        return out_msg, None, None
    remapped_pt = f"pt-{slot_id}-{iid}-{token_hex}"
    params = dict(msg.get("params") or {})
    meta = dict(params.get("_meta") or {})
    meta["progressToken"] = remapped_pt
    params["_meta"] = meta
    out_msg["params"] = params
    return out_msg, remapped_pt, orig_pt


def fail_pending_entries(items: Sequence[PendingEntry], reason: str) -> None:
    """Resolve every pending RPC entry with a -32002 error response."""
    for ev, box, orig_id, _ in items:
        box["resp"] = {"jsonrpc": "2.0", "id": orig_id, "error": {"code": -32002, "message": reason}}
        ev.set()


def format_worker_stats(
    slot_id: int,
    proc: Optional[subprocess.Popen[bytes]],
    init_result: Optional[Dict[str, Any]],
    *,
    now: float,
    in_flight: int,
    active_streams: int,
    pending_inits: int,
    last_rpc_at: float,
    total_requests: int,
    restarts: int,
    reaps: int,
) -> WorkerStatsDict:
    """Build the JSON-serializable stats dictionary for a worker slot."""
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
        "slot": slot_id,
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


__all__ = [
    "PendingEntry",
    "RequestContext",
    "build_initialize_params",
    "build_remapped_cancel",
    "build_server_request_reply",
    "cleanup_exited_proc",
    "extract_cancel_request_id",
    "extract_progress_token",
    "format_worker_stats",
    "kill_stalled_proc",
    "make_request_id_key",
    "prepare_outgoing_rpc",
    "run_stderr_loop",
    "run_stdout_loop",
    "spawn_subprocess",
    "warn_protocol_mismatch",
    "write_proc_line",
]
