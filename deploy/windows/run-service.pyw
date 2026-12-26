"""Windowless Windows Scheduled Task launcher for GeminiWebMCP services.

Replaces the legacy wscript.exe/run-hidden.vbs -> powershell.exe chain with a
direct pythonw.exe entry point bound to a Win32 Job Object
(JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE).

The child process is created with CREATE_SUSPENDED | CREATE_NO_WINDOW,
assigned to the Job Object before its main thread runs, and then resumed.
Because the launcher itself is NOT assigned to the Job Object:
  1. When Stop-ScheduledTask terminates this launcher, Windows closes the job
     handle and atomically kills python.exe plus every descendant worker
     (including node.exe) with zero console flash and zero orphaned processes.
  2. When the child exits or crashes with a non-zero exit code, CloseHandle
     only cleans up child descendants while this launcher propagates the exact
     non-zero exit code so Task Scheduler RestartCount triggers reliably.
"""

import ctypes
from ctypes import wintypes
import datetime
import os
import re
import subprocess
import sys

JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS = 9
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
CREATE_SUSPENDED = 0x00000004
CREATE_UNICODE_ENVIRONMENT = 0x00000400
CREATE_NO_WINDOW = 0x08000000
STARTF_USESTDHANDLES = 0x00000100
INFINITE = 0xFFFFFFFF


class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", wintypes.DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", wintypes.DWORD),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", wintypes.DWORD),
        ("SchedulingClass", wintypes.DWORD),
    ]


class _IO_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_uint64),
        ("WriteOperationCount", ctypes.c_uint64),
        ("OtherOperationCount", ctypes.c_uint64),
        ("ReadTransferCount", ctypes.c_uint64),
        ("WriteTransferCount", ctypes.c_uint64),
        ("OtherTransferCount", ctypes.c_uint64),
    ]


class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ("IoInfo", _IO_COUNTERS),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


class _STARTUPINFOW(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("lpReserved", wintypes.LPWSTR),
        ("lpDesktop", wintypes.LPWSTR),
        ("lpTitle", wintypes.LPWSTR),
        ("dwX", wintypes.DWORD),
        ("dwY", wintypes.DWORD),
        ("dwXSize", wintypes.DWORD),
        ("dwYSize", wintypes.DWORD),
        ("dwXCountChars", wintypes.DWORD),
        ("dwYCountChars", wintypes.DWORD),
        ("dwFillAttribute", wintypes.DWORD),
        ("dwFlags", wintypes.DWORD),
        ("wShowWindow", wintypes.WORD),
        ("cbReserved2", wintypes.WORD),
        ("lpReserved2", ctypes.POINTER(ctypes.c_byte)),
        ("hStdInput", wintypes.HANDLE),
        ("hStdOutput", wintypes.HANDLE),
        ("hStdError", wintypes.HANDLE),
    ]


class _PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("hProcess", wintypes.HANDLE),
        ("hThread", wintypes.HANDLE),
        ("dwProcessId", wintypes.DWORD),
        ("dwThreadId", wintypes.DWORD),
    ]


def _setup_kernel32():
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    k32.CreateJobObjectW.restype = wintypes.HANDLE
    k32.SetInformationJobObject.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
    ]
    k32.SetInformationJobObject.restype = wintypes.BOOL
    k32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    k32.AssignProcessToJobObject.restype = wintypes.BOOL
    k32.CreateProcessW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.LPWSTR,
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.BOOL,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.LPCWSTR,
        ctypes.POINTER(_STARTUPINFOW),
        ctypes.POINTER(_PROCESS_INFORMATION),
    ]
    k32.CreateProcessW.restype = wintypes.BOOL
    k32.ResumeThread.argtypes = [wintypes.HANDLE]
    k32.ResumeThread.restype = wintypes.DWORD
    k32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    k32.WaitForSingleObject.restype = wintypes.DWORD
    k32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    k32.GetExitCodeProcess.restype = wintypes.BOOL
    k32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
    k32.TerminateProcess.restype = wintypes.BOOL
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.CloseHandle.restype = wintypes.BOOL
    return k32


def _create_kill_on_close_job(k32):
    job = k32.CreateJobObjectW(None, None)
    if not job:
        return None
    info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
    info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    ok = k32.SetInformationJobObject(
        job,
        JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
        ctypes.byref(info),
        ctypes.sizeof(info),
    )
    if not ok:
        k32.CloseHandle(job)
        return None
    return job


def _build_env_block(env):
    """Build a sorted, case-unique UTF-16LE environment block for CreateProcessW."""
    deduped = {k.upper(): (k, v) for k, v in env.items()}
    items = [f"{deduped[k][0]}={deduped[k][1]}" for k in sorted(deduped)]
    raw = ("\0".join(items) + "\0\0").encode("utf-16-le")
    return ctypes.create_string_buffer(raw, len(raw))


def _append_log(log_path, message):
    if not log_path:
        return
    try:
        os.makedirs(os.path.dirname(os.path.abspath(log_path)), exist_ok=True)
        ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with open(log_path, "a", encoding="utf-8") as fh:
            fh.write(f"[launcher {ts}] {message}\n")
    except OSError:
        pass


def _load_env_file(env_path):
    """Safely parse KEY=VALUE pairs from an env file without executing it."""
    loaded = {}
    if not env_path or not os.path.isfile(env_path):
        return loaded
    try:
        with open(env_path, "r", encoding="utf-8") as fh:
            for raw in fh:
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                if line.startswith("export "):
                    line = line[7:].lstrip()
                if "=" not in line:
                    continue
                k, v = line.split("=", 1)
                k = k.strip()
                if not k:
                    continue
                v = v.strip()
                if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
                    quote = v[0]
                    v = v[1:-1]
                    if quote == '"':
                        v = re.sub(r'\\(["\\])', r'\1', v)
                loaded[k] = v
    except OSError:
        pass
    return loaded


def _parse_args(argv):
    if len(argv) < 2 or argv[1] not in ("bridge", "proxy", "admin"):
        raise SystemExit("Usage: run-service.pyw <bridge|proxy|admin> [--env KEY=VALUE ...]")
    service = argv[1]
    overrides = {}
    i = 2
    while i < len(argv):
        if argv[i] == "--env" and i + 1 < len(argv) and "=" in argv[i + 1]:
            k, v = argv[i + 1].split("=", 1)
            k = k.strip()
            if not k:
                raise SystemExit("Invalid --env argument: key cannot be empty")
            overrides[k] = v
            i += 2
        else:
            raise SystemExit(f"Unsupported argument: {argv[i]}")
    return service, overrides


def _build_env(service, overrides):
    env = os.environ.copy()
    env.update(overrides)

    conf_dir = (env.get("MCP_PROXY_CONF") or "").strip() or os.path.join(
        os.path.expanduser("~"), ".config", "mcp-auth-proxy"
    )
    os.makedirs(conf_dir, exist_ok=True)

    # Load <MCP_PROXY_CONF>/env using setdefault so explicit --env and process env win.
    for k, v in _load_env_file(os.path.join(conf_dir, "env")).items():
        env.setdefault(k, v)

    env["PYTHONUNBUFFERED"] = "1"
    env["PYTHONUTF8"] = "1"

    if service == "bridge":
        env["MCP_PROXY_CONF"] = conf_dir
        env.setdefault("MCP_BRIDGE_HOST", "127.0.0.1")
        env.setdefault("MCP_BRIDGE_PORT", "8010")
        env.setdefault("MCP_CHILD_POOL_SIZE", "8")
        env.setdefault("MCP_CHILD_IDLE_TTL", "300")
        env.setdefault("MCP_LOG_FILE", os.path.join(conf_dir, "bridge.log"))
        script_name = "bridge.py"
    elif service == "admin":
        env["MCP_PROXY_CONF"] = conf_dir
        env.setdefault("MCP_ADMIN_HOST", "127.0.0.1")
        env.setdefault("MCP_ADMIN_PORT", "8030")
        env.setdefault("MCP_BRIDGE_PORT", "8010")
        env.setdefault("MCP_PROXY_PORT", "8020")
        env.setdefault("MCP_LOG_FILE", os.path.join(conf_dir, "admin.log"))
        script_name = "admin.py"
    else:
        host_file = os.path.join(conf_dir, "public_host")
        pub = (env.get("MCP_PUBLIC_HOST") or "").strip()
        if not pub and os.path.isfile(host_file):
            with open(host_file, "r", encoding="utf-8") as fh:
                pub = fh.read().strip()
        if not pub:
            raise SystemExit(
                f"MCP_PUBLIC_HOST is not set and {host_file} is missing or empty."
            )
        env["MCP_PUBLIC_HOST"] = pub
        env["MCP_PROXY_CONF"] = conf_dir
        env.setdefault("MCP_PROXY_PORT", "8020")
        if not (env.get("MCP_UPSTREAM_PORT") or "").strip():
            env["MCP_UPSTREAM_PORT"] = (env.get("MCP_BRIDGE_PORT") or "").strip() or "8010"
        env.setdefault("MCP_LOG_FILE", os.path.join(conf_dir, "proxy.log"))
        script_name = "server.py"

    return env, script_name


def _resolve_python_exe():
    candidate = os.path.join(os.path.dirname(sys.executable), "python.exe")
    if os.path.isfile(candidate):
        return candidate
    return sys.executable


def _get_last_error():
    fn = getattr(ctypes, "get_last_error", None)
    return fn() if callable(fn) else 0


def _run_in_job(cmd, env, cwd=None, log_path=None):
    """Run cmd in a KILL_ON_JOB_CLOSE Win32 Job Object and return its exit code.

    Fails closed if the Job Object cannot be created or the suspended child
    cannot be assigned to it, terminating the child and raising OSError.
    """
    k32 = _setup_kernel32()
    job = _create_kill_on_close_job(k32)
    if not job:
        err = _get_last_error()
        _append_log(log_path, f"error: CreateJobObjectW/SetInformationJobObject failed (winerr={err})")
        raise OSError(f"CreateJobObjectW/SetInformationJobObject failed (winerr={err})")

    cmdline = subprocess.list2cmdline(cmd)
    cmd_buf = ctypes.create_unicode_buffer(cmdline)
    env_buf = _build_env_block(env)

    si = _STARTUPINFOW()
    si.cb = ctypes.sizeof(si)
    pi = _PROCESS_INFORMATION()

    flags = CREATE_NO_WINDOW | CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT
    ok = k32.CreateProcessW(
        None,
        cmd_buf,
        None,
        None,
        False,
        flags,
        ctypes.byref(env_buf),
        cwd,
        ctypes.byref(si),
        ctypes.byref(pi),
    )
    if not ok:
        err = _get_last_error()
        k32.CloseHandle(job)
        raise OSError(f"CreateProcessW failed (winerr={err}) for: {cmdline}")

    try:
        if not k32.AssignProcessToJobObject(job, pi.hProcess):
            err = _get_last_error()
            _append_log(log_path, f"error: AssignProcessToJobObject failed (winerr={err}); terminating child")
            k32.TerminateProcess(pi.hProcess, 1)
            raise OSError(f"AssignProcessToJobObject failed (winerr={err})")
        if k32.ResumeThread(pi.hThread) == 0xFFFFFFFF:
            err = _get_last_error()
            k32.TerminateProcess(pi.hProcess, 1)
            raise OSError(f"ResumeThread failed (winerr={err})")
        k32.WaitForSingleObject(pi.hProcess, INFINITE)
        exit_code = wintypes.DWORD(1)
        if not k32.GetExitCodeProcess(pi.hProcess, ctypes.byref(exit_code)):
            return 1
        return int(exit_code.value)
    finally:
        k32.CloseHandle(pi.hThread)
        k32.CloseHandle(pi.hProcess)
        k32.CloseHandle(job)


def main(argv=None):
    args = sys.argv if argv is None else argv
    log_path = None
    try:
        if sys.version_info < (3, 9):
            raise SystemExit("Python 3.9+ is required to run GeminiWebMCP services.")
        service, overrides = _parse_args(args)
        env, script_name = _build_env(service, overrides)
        log_path = env.get("MCP_LOG_FILE")
        service_dir = os.path.dirname(os.path.abspath(__file__))
        target_script = os.path.join(service_dir, script_name)
        py_exe = _resolve_python_exe()
        rc = _run_in_job([py_exe, target_script], env, cwd=service_dir, log_path=log_path)
        if rc != 0:
            _append_log(log_path, f"{script_name} exited with code {rc}")
        return rc
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 1
        if isinstance(exc.code, str):
            fallback_log = log_path or os.path.join(
                os.path.expanduser("~"), ".config", "mcp-auth-proxy", "launcher.log"
            )
            _append_log(fallback_log, exc.code)
        return code
    except Exception as exc:
        fallback_log = log_path or os.path.join(
            os.path.expanduser("~"), ".config", "mcp-auth-proxy", "launcher.log"
        )
        _append_log(fallback_log, f"launcher error: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
