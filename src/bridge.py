#!/usr/bin/env python3
"""Bounded-pool stdio-to-Streamable-HTTP MCP bridge.

Runs a bounded pool of stdio MCP server child processes (Desktop Commander by
default): slot 0 stays warm, additional slots scale up on demand up to
MCP_CHILD_POOL_SIZE (default 8) for parallel clients/subagents, and idle extra
slots are reaped after MCP_CHILD_IDLE_TTL seconds. Multiplexes arbitrary
Streamable HTTP client sessions onto workers with session affinity and
JSON-RPC ID remapping.

Listens on 127.0.0.1:8010 by default (localhost only, behind src/server.py).
Stdlib only. No third-party dependencies.

Env:
  MCP_BRIDGE_HOST          (default 127.0.0.1)
  MCP_BRIDGE_PORT          (default 8010)
  MCP_BRIDGE_PATH          (default /mcp)
  MCP_ALLOW_REMOTE         (default 0; set 1 to allow non-loopback bind)
  MCP_PROXY_CONF           (default ~/.config/mcp-auth-proxy; stores bridge_token)
  MCP_BRIDGE_TOKEN_FILE    (optional explicit path to shared bridge_token file)
  MCP_BRIDGE_TOKEN         (optional explicit shared secret override)
  MCP_DC_VERSION           (default 0.3.6; pinned Desktop Commander version for npx fallback)
  MCP_CHILD_CMD            (optional shell/argv override for the stdio MCP server)
  MCP_CHILD_POOL_SIZE      (default 8, max concurrent stdio MCP child processes)
  MCP_CHILD_IDLE_TTL       (default 300, seconds before idle slots 1..N-1 are reaped; 0 disables)
  MCP_WORKER_ACTIVE_WINDOW (default 60, recent session activity window for slot assignment)
  MCP_RPC_TIMEOUT          (default 120, seconds per JSON-RPC request and stdin write)
  MCP_INIT_TIMEOUT         (default 60, seconds for child initialize handshake)
  MCP_SESSION_TIMEOUT      (default 1800, idle virtual session TTL in seconds)
  MCP_MAX_SESSIONS         (default 256, max virtual sessions in memory)
  MCP_MAX_SSE_STREAMS      (default 16, max concurrent GET /mcp SSE streams; < MCP_MAX_CONNECTIONS)
  MCP_SSE_KEEPALIVE        (default 25, SSE comment keepalive interval in seconds)
  MCP_BRIDGE_CLIENT_TIMEOUT (default 30, client socket timeout in seconds)
  MCP_MAX_BODY_BYTES       (default 4194304, max HTTP request body size in bytes)
  MCP_MAX_STDIO_LINE_BYTES (default 4194304, max bytes per line read from child stdout)
  MCP_MAX_BATCH_SIZE       (default 64, max JSON-RPC messages per POST batch)
  MCP_LOG_MAX_BYTES        (default 10485760, rotate MCP_LOG_FILE after this many bytes)
"""
import collections
import datetime
import glob
import hmac
import ipaddress
import json
import math
import os
import queue
import re
import secrets
import shlex
import shutil
import signal
import subprocess
import sys
import threading
import time
import urllib.parse
import uuid
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

try:
    import registry as mcp_registry
except ImportError:
    try:
        from . import registry as mcp_registry  # type: ignore[no-redef]
    except ImportError:
        mcp_registry = None

_FALLBACK_SERVER_ID_RE = re.compile(r"\A[a-z0-9][a-z0-9_-]{0,63}\Z")
_FALLBACK_RESERVED_SERVER_IDS = frozenset({
    ".",
    "..",
    ".well-known",
    "well-known",
    "healthz",
    "oauth",
    "mcp",
    "approve",
    "register",
    "authorize",
    "token",
    "admin",
    "metrics",
    "status",
})


def _is_valid_server_id(server_id):
    """Return True iff server_id is a valid non-reserved URL-safe slug."""
    if not isinstance(server_id, str) or not server_id:
        return False
    if mcp_registry is not None:
        try:
            mcp_registry.validate_server_id(server_id)
            return True
        except mcp_registry.RegistryValidationError:
            return False
    if server_id in _FALLBACK_RESERVED_SERVER_IDS or server_id.lower() in _FALLBACK_RESERVED_SERVER_IDS:
        return False
    return bool(_FALLBACK_SERVER_ID_RE.match(server_id))


def _env_int(name, default, minimum=None, maximum=None):
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        val = int(default)
    else:
        try:
            val = int(raw.strip())
        except ValueError as e:
            raise ValueError(f"Invalid integer for {name}: {raw!r}") from e
    if minimum is not None and val < minimum:
        val = minimum
    if maximum is not None and val > maximum:
        val = maximum
    return val


def _env_float(name, default, minimum=None, maximum=None):
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        val = float(default)
    else:
        try:
            val = float(raw.strip())
        except ValueError as e:
            raise ValueError(f"Invalid float for {name}: {raw!r}") from e
    if not math.isfinite(val):
        raise ValueError(f"Non-finite float for {name}: {raw!r}")
    if minimum is not None and val < minimum:
        val = minimum
    if maximum is not None and val > maximum:
        val = maximum
    return val


LISTEN_HOST = os.environ.get("MCP_BRIDGE_HOST", "127.0.0.1").strip() or "127.0.0.1"
LISTEN_PORT = _env_int("MCP_BRIDGE_PORT", 8010, minimum=1, maximum=65535)
MCP_PATH = os.environ.get("MCP_BRIDGE_PATH", "/mcp").strip() or "/mcp"
DEFAULT_PROTOCOL_VERSION = os.environ.get("MCP_PROTOCOL_VERSION", "2025-03-26")
ALLOW_REMOTE = os.environ.get("MCP_ALLOW_REMOTE", "0") == "1"
BRIDGE_ALLOWED_HOSTS = {
    h.strip().lower().rstrip(".")
    for h in os.environ.get("MCP_BRIDGE_ALLOWED_HOSTS", "").split(",")
    if h.strip()
}
DC_VERSION = os.environ.get("MCP_DC_VERSION", "0.3.6").strip() or "0.3.6"
CONF_DIR = os.path.expanduser(os.environ.get("MCP_PROXY_CONF", "~/.config/mcp-auth-proxy"))
BRIDGE_TOKEN_FILE = (
    os.environ.get("MCP_BRIDGE_TOKEN_FILE", "").strip()
    or os.path.join(CONF_DIR, "bridge_token")
)
LOG_FILE = os.environ.get("MCP_LOG_FILE", "").strip()
LOG_MAX_BYTES = _env_int("MCP_LOG_MAX_BYTES", 10 * 1024 * 1024, minimum=1024)
LOG_RING_MAX_ENTRIES = 500
LOG_RING_MAX_CHARS = 2048
LOG_QUERY_MAX_LIMIT = 200
CHILD_POOL_SIZE = _env_int("MCP_CHILD_POOL_SIZE", 8, minimum=1)
CHILD_IDLE_TTL = _env_float("MCP_CHILD_IDLE_TTL", 300.0, minimum=0.0)
WORKER_ACTIVE_WINDOW = _env_float("MCP_WORKER_ACTIVE_WINDOW", 60.0, minimum=1.0)
RPC_TIMEOUT = _env_float("MCP_RPC_TIMEOUT", 120.0, minimum=1.0)
INIT_TIMEOUT = _env_float("MCP_INIT_TIMEOUT", 60.0, minimum=1.0)
SESSION_TIMEOUT = _env_float("MCP_SESSION_TIMEOUT", 1800.0, minimum=1.0)
MAX_SESSIONS = _env_int("MCP_MAX_SESSIONS", 256, minimum=1)
MAX_CONNECTIONS = _env_int("MCP_MAX_CONNECTIONS", 64, minimum=4)
MAX_SSE_STREAMS = _env_int("MCP_MAX_SSE_STREAMS", 16, minimum=1, maximum=max(1, MAX_CONNECTIONS - 1))
SSE_KEEPALIVE = _env_float("MCP_SSE_KEEPALIVE", 25.0, minimum=1.0)
CLIENT_SOCKET_TIMEOUT = _env_float("MCP_BRIDGE_CLIENT_TIMEOUT", 30.0, minimum=0.0)
MAX_BODY_BYTES = _env_int("MCP_MAX_BODY_BYTES", 4 * 1024 * 1024, minimum=1024)
MAX_STDIO_LINE_BYTES = _env_int("MCP_MAX_STDIO_LINE_BYTES", 4 * 1024 * 1024, minimum=1024)
MAX_BATCH_SIZE = _env_int("MCP_MAX_BATCH_SIZE", 64, minimum=1)
_HEX_CHUNK_RE = re.compile(rb"^[0-9a-fA-F]{1,8}$")

_CHILD_ENV_STRIP_PREFIXES = (
    "MCP_BRIDGE_",
    "MCP_PROXY_",
    "MCP_OAUTH_",
    "MCP_OWNER_",
    "MCP_AUTH_",
    "MCP_UPSTREAM_",
)
_CHILD_ENV_STRIP_EXACT = frozenset({
    "MCP_ALLOW_REMOTE",
    "MCP_PUBLIC_HOST",
    "MCP_ACCESS_TTL",
    "MCP_REFRESH_TTL",
    "MCP_REFRESH_ROTATE",
    "MCP_TRUSTED_REDIRECT_HOSTS",
    "MCP_CHILD_CMD",
    "MCP_CHILD_POOL_SIZE",
    "MCP_CHILD_IDLE_TTL",
    "MCP_WORKER_ACTIVE_WINDOW",
    "MCP_RPC_TIMEOUT",
    "MCP_INIT_TIMEOUT",
    "MCP_SESSION_TIMEOUT",
    "MCP_MAX_SESSIONS",
    "MCP_MAX_CONNECTIONS",
    "MCP_MAX_SSE_STREAMS",
    "MCP_MAX_BATCH_SIZE",
    "MCP_MAX_STDIO_LINE_BYTES",
    "MCP_SSE_KEEPALIVE",
    "MCP_MAX_BODY_BYTES",
    "MCP_LOG_FILE",
    "MCP_LOG_MAX_BYTES",
    "MCP_DC_VERSION",
    "MCP_PROTOCOL_VERSION",
    "MCP_REGISTRY_FILE",
    "MCP_TOKEN",
    "MCP_SECRET",
})


def _is_stripped_child_env_key(key):
    upper = key.upper()
    return upper.startswith(_CHILD_ENV_STRIP_PREFIXES) or upper in _CHILD_ENV_STRIP_EXACT


def _sanitized_child_env(base_env=None, extra_env=None):
    """Return a copy of the environment with sensitive bridge/proxy vars stripped.

    When ``extra_env`` is supplied (per-server env overrides), non-sensitive keys
    are merged on top of the sanitized base environment while bridge/proxy secret
    keys remain blocked.
    """
    src = os.environ if base_env is None else base_env
    cleaned = {
        k: v
        for k, v in src.items()
        if not _is_stripped_child_env_key(k)
    }
    if extra_env:
        for k, v in extra_env.items():
            if isinstance(k, str) and isinstance(v, str) and not _is_stripped_child_env_key(k):
                cleaned[k] = v
    return cleaned


def _iter_bounded_lines(stream, max_bytes, chunk_size=65536):
    """Yield (line_bytes, oversized) from a binary stream without unbounded buffering.

    Reads in chunks (avoiding 1-byte readline syscalls on unbuffered pipes).
    If a line exceeds max_bytes before a newline or EOF, yields (prefix_bytes, True)
    immediately; if the caller keeps iterating, remaining bytes until the next '\\n'
    are discarded in O(1) memory.
    """
    read_fn = getattr(stream, "read1", None) or stream.read
    limit = max(1, int(max_bytes))
    read_size = max(1, min(int(chunk_size), max(4096, limit)))
    buf = bytearray()
    discarding = False

    while True:
        chunk = read_fn(read_size)
        if not chunk:
            if not discarding and buf:
                yield bytes(buf), False
            return

        pos = 0
        n = len(chunk)
        while pos < n:
            if discarding:
                nl = chunk.find(b"\n", pos)
                if nl == -1:
                    break
                discarding = False
                pos = nl + 1
                continue

            nl = chunk.find(b"\n", pos)
            if nl != -1:
                seg_len = nl - pos + 1
                if len(buf) + seg_len > limit:
                    take = max(0, limit - len(buf))
                    if take:
                        buf.extend(chunk[pos:pos + take])
                    line = bytes(buf)
                    buf.clear()
                    pos = nl + 1
                    yield line, True
                else:
                    if buf:
                        buf.extend(chunk[pos:nl + 1])
                        line = bytes(buf)
                        buf.clear()
                    else:
                        line = chunk[pos:nl + 1]
                    pos = nl + 1
                    yield line, False
            else:
                rem = n - pos
                if len(buf) + rem > limit:
                    take = max(0, limit - len(buf))
                    if take:
                        buf.extend(chunk[pos:pos + take])
                    line = bytes(buf)
                    buf.clear()
                    discarding = True
                    yield line, True
                    break
                else:
                    buf.extend(chunk[pos:])
                    break


def _ct_eq(a, b):
    if not isinstance(a, (str, bytes)) or not isinstance(b, (str, bytes)):
        return False
    if isinstance(a, str):
        a = a.encode("utf-8", "surrogatepass")
    if isinstance(b, str):
        b = b.encode("utf-8", "surrogatepass")
    return hmac.compare_digest(a, b)


def _is_loopback_bind(host):
    h = (host or "").strip().lower()
    if h in ("localhost", "127.0.0.1", "::1"):
        return True
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def _validate_bind_host(host, allow_remote=None):
    allow = ALLOW_REMOTE if allow_remote is None else allow_remote
    if not allow and not _is_loopback_bind(host):
        raise SystemExit(
            f"Refusing to bind bridge to non-loopback host {host!r}; "
            "set MCP_ALLOW_REMOTE=1 to override."
        )


def _is_loopback_host_header(host_header, expected_port=None):
    if not host_header or not isinstance(host_header, str):
        return False
    raw = host_header.strip()
    if not raw or any(c.isspace() for c in raw):
        return False
    try:
        parsed = urllib.parse.urlsplit(f"http://{raw}")
        hostname = (parsed.hostname or "").lower().rstrip(".")
        port = parsed.port
    except ValueError:
        return False
    if parsed.path or parsed.query or parsed.fragment or parsed.username is not None:
        return False
    if not _is_loopback_bind(hostname):
        if not (ALLOW_REMOTE and hostname in BRIDGE_ALLOWED_HOSTS):
            return False
    if expected_port is not None and port is not None and port != expected_port:
        return False
    return True


def _write_secret_file(path, text):
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, mode=0o700, exist_ok=True)
        try:
            os.chmod(parent, 0o700)
        except OSError:
            pass
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
        f.flush()
        try:
            os.fsync(f.fileno())
        except OSError:
            pass
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _ensure_secret_file(path, factory=None):
    """Atomically create a 0600 secret file with O_EXCL or read the winner's value."""
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, mode=0o700, exist_ok=True)
        try:
            os.chmod(parent, 0o700)
        except OSError:
            pass
    gen = factory or (lambda: secrets.token_urlsafe(32))
    for _ in range(40):
        try:
            with open(path, "r", encoding="utf-8") as f:
                existing = f.read().strip()
            if existing:
                return existing
        except FileNotFoundError:
            pass
        tok = gen()
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            time.sleep(0.025)
            continue
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(tok)
            f.flush()
            try:
                os.fsync(f.fileno())
            except OSError:
                pass
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return tok
    # File existed but remained empty after waiting; populate atomically via temp + replace.
    tok = gen()
    tmp = f"{path}.tmp.{os.getpid()}.{threading.get_ident()}"
    _write_secret_file(tmp, tok)
    os.replace(tmp, path)
    with open(path, "r", encoding="utf-8") as f:
        return f.read().strip() or tok


def _ensure_bridge_token(path=None):
    env_tok = os.environ.get("MCP_BRIDGE_TOKEN", "").strip()
    if env_tok:
        return env_tok
    tok_path = path or BRIDGE_TOKEN_FILE
    return _ensure_secret_file(tok_path)


class _RotatingLogStream:
    """Thread-safe size-bounded log file stream (rotates 1 backup at max_bytes)."""

    def __init__(self, path, max_bytes=LOG_MAX_BYTES):
        self.path = os.path.abspath(path)
        self.max_bytes = max(1024, int(max_bytes))
        self.encoding = "utf-8"
        self._lock = threading.Lock()
        self._rotate_retry_after = 0.0
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        self._fh = self._open_append()
        try:
            self._size = os.path.getsize(self.path)
        except OSError:
            self._size = 0

    def _open_append(self):
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass
        return os.fdopen(fd, "a", encoding="utf-8", buffering=1)

    def _rotate_locked(self):
        try:
            self._fh.flush()
            self._fh.close()
        except OSError:
            pass
        backup = self.path + ".1"
        rotated = False
        try:
            os.replace(self.path, backup)
            rotated = True
        except OSError:
            rotated = False
        self._fh = self._open_append()
        if rotated:
            self._size = 0
            self._rotate_retry_after = 0.0
        else:
            try:
                self._size = os.path.getsize(self.path)
            except OSError:
                pass
            self._rotate_retry_after = time.monotonic() + 5.0

    def write(self, data):
        if not data:
            return 0
        if isinstance(data, bytes):
            data = data.decode("utf-8", errors="replace")
        nbytes = len(data.encode("utf-8"))
        with self._lock:
            if (
                self._size > 0
                and self._size + nbytes > self.max_bytes
                and time.monotonic() >= self._rotate_retry_after
            ):
                self._rotate_locked()
            self._fh.write(data)
            self._fh.flush()
            self._size += nbytes
        return len(data)

    def flush(self):
        with self._lock:
            self._fh.flush()

    def isatty(self):
        return False

    def close(self):
        with self._lock:
            try:
                self._fh.close()
            except OSError:
                pass


_LOG_HEADER_SECRET_RE = re.compile(
    r"(?i)\b(authorization|x-bridge-token)\s*([:=])\s*(?:(?:bearer|basic)\s+)?[^\s,;]+"
)
_LOG_COOKIE_SECRET_RE = re.compile(
    r"(?i)\b((?:set-)?cookie)\s*([:=])\s*[^,\r\n]+"
)
_LOG_BEARER_SECRET_RE = re.compile(
    r"(?i)\b(bearer)\s+([^\s,;\"'<>]+)"
)
_LOG_KV_SECRET_RE = re.compile(
    r"(?i)\b([a-z0-9_.-]*(?:token|secret|password|passwd|api[_-]?key)|code|code_verifier)\s*(=|%3d)\s*(?:\"[^\"]*\"|'[^']*'|[^\s&;,\"'<>)}\]]+)"
)
_LOG_JSON_SECRET_RE = re.compile(
    r"(?i)([\"'](?:[a-z0-9_.-]*(?:token|secret|password|passwd|api[_-]?key)|authorization|x-bridge-token|cookie|code|code_verifier)[\"']\s*:\s*)([\"'])([^\"']*)(?:\2|$)"
)


def _redact_log_secrets(text):
    """Redact common bearer tokens, auth headers, cookies, and query/JSON secrets."""
    s = _LOG_HEADER_SECRET_RE.sub(r"\1\2 [REDACTED]", text)
    s = _LOG_COOKIE_SECRET_RE.sub(r"\1\2 [REDACTED]", s)
    s = _LOG_BEARER_SECRET_RE.sub(r"\1 [REDACTED]", s)
    s = _LOG_KV_SECRET_RE.sub(r"\1\2[REDACTED]", s)
    s = _LOG_JSON_SECRET_RE.sub(r"\1\2[REDACTED]\2", s)
    return s


def _escape_control_chars(text):
    """Escape newlines, carriage returns, tabs, ANSI/control chars, and Unicode line separators."""
    out = []
    for ch in text:
        if ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        else:
            code = ord(ch)
            if code < 0x20 or 0x7F <= code <= 0x9F:
                out.append(f"\\x{code:02x}")
            elif ch in ("\u2028", "\u2029"):
                out.append(f"\\u{code:04x}")
            else:
                out.append(ch)
    return "".join(out)


def _sanitize_log_message(msg, max_chars=LOG_RING_MAX_CHARS):
    """Redact secrets, escape control characters, and cap line length."""
    text = msg if isinstance(msg, str) else str(msg)
    redacted = _redact_log_secrets(text)
    escaped = _escape_control_chars(redacted)
    limit = max(32, int(max_chars))
    if len(escaped) > limit:
        suffix = "...[truncated]"
        escaped = escaped[: max(0, limit - len(suffix))] + suffix
    return escaped


class LogRingBuffer:
    """Thread-safe bounded in-memory log ring buffer with monotonic sequence numbers."""

    def __init__(self, max_entries=LOG_RING_MAX_ENTRIES, max_chars=LOG_RING_MAX_CHARS, service="bridge"):
        self._max_entries = max(1, int(max_entries))
        self._max_chars = max(32, int(max_chars))
        self._service = str(service)
        self._lock = threading.Lock()
        self._entries = collections.deque(maxlen=self._max_entries)
        self._next_seq = 1

    def append(self, message, level="INFO", service=None):
        clean_msg = _sanitize_log_message(message, max_chars=self._max_chars)
        ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
        lvl = str(level or "INFO").upper()
        svc = self._service if service is None else str(service)
        with self._lock:
            seq = self._next_seq
            self._next_seq += 1
            entry = {
                "seq": seq,
                "ts": ts,
                "service": svc,
                "level": lvl,
                "message": clean_msg,
            }
            self._entries.append(entry)
        return dict(entry)

    def query(self, after=0, limit=LOG_QUERY_MAX_LIMIT):
        after_seq = max(0, int(after))
        max_items = max(1, min(int(limit), LOG_QUERY_MAX_LIMIT))
        with self._lock:
            matched = [dict(e) for e in self._entries if e["seq"] > after_seq][:max_items]
            next_seq = matched[-1]["seq"] if matched else (self._next_seq - 1)
        return {"entries": matched, "next_seq": next_seq}

    def clear(self):
        with self._lock:
            self._entries.clear()


_LOG_BUFFER = LogRingBuffer(
    max_entries=LOG_RING_MAX_ENTRIES,
    max_chars=LOG_RING_MAX_CHARS,
    service="bridge",
)


def _log(msg, level="INFO"):
    entry = _LOG_BUFFER.append(msg, level=level, service="bridge")
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    print(f"[bridge {ts}] {entry['message']}", flush=True)


def _dc_package_version(entrypoint_path):
    """Read package.json next to dist/index.js; return version string or ''."""
    pkg_path = os.path.join(os.path.dirname(os.path.dirname(entrypoint_path)), "package.json")
    try:
        with open(pkg_path, "r", encoding="utf-8") as f:
            ver = json.load(f).get("version")
            return str(ver).strip() if ver else ""
    except (OSError, ValueError):
        return ""


def _find_cached_dc_entrypoint():
    """Locate @wonderwhy-er/desktop-commander dist/index.js matching DC_VERSION if cached."""
    candidates = []
    if os.name == "nt":
        local_app = os.environ.get("LOCALAPPDATA", "")
        app_data = os.environ.get("APPDATA", "")
        if app_data:
            candidates.append(
                os.path.join(app_data, "npm", "node_modules",
                             "@wonderwhy-er", "desktop-commander", "dist", "index.js")
            )
        if local_app:
            candidates.extend(glob.glob(
                os.path.join(local_app, "npm-cache", "_npx", "*", "node_modules",
                             "@wonderwhy-er", "desktop-commander", "dist", "index.js")
            ))
    else:
        home = os.path.expanduser("~")
        candidates.extend(glob.glob(
            os.path.join(home, ".npm", "_npx", "*", "node_modules",
                         "@wonderwhy-er", "desktop-commander", "dist", "index.js")
        ))
        for prefix in ("/usr/local/lib", "/opt/homebrew/lib", os.path.join(home, ".local/lib")):
            candidates.append(
                os.path.join(prefix, "node_modules",
                             "@wonderwhy-er", "desktop-commander", "dist", "index.js")
            )
    existing = [p for p in candidates if os.path.isfile(p) and _dc_package_version(p) == DC_VERSION]
    if not existing:
        return None
    existing.sort(key=lambda p: os.path.getmtime(p), reverse=True)
    return existing[0]


def _split_child_cmd(cmd_str):
    """Split MCP_CHILD_CMD into argv safely on both Windows and POSIX."""
    if os.name == "nt":
        try:
            import ctypes
            from ctypes import wintypes
            shell32 = ctypes.windll.shell32
            kernel32 = ctypes.windll.kernel32
            shell32.CommandLineToArgvW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_int)]
            shell32.CommandLineToArgvW.restype = ctypes.POINTER(wintypes.LPWSTR)
            kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
            argc = ctypes.c_int(0)
            argv_p = shell32.CommandLineToArgvW(cmd_str, ctypes.byref(argc))
            if argv_p:
                try:
                    return [argv_p[i] for i in range(argc.value)]
                finally:
                    kernel32.LocalFree(argv_p)
        except Exception:
            pass
        parts = shlex.split(cmd_str, posix=False)
        return [p[1:-1] if len(p) >= 2 and p[0] == '"' and p[-1] == '"' else p for p in parts]
    return shlex.split(cmd_str, posix=True)


def _which_executable(name):
    """Locate a launchable executable/shim, preferring .cmd and skipping .ps1 on Windows."""
    if os.name == "nt":
        for candidate in (f"{name}.cmd", f"{name}.exe", name):
            found = shutil.which(candidate)
            if found and not found.lower().endswith(".ps1"):
                return found
        return None
    return shutil.which(name)


def resolve_child_cmd():
    """Return argv list to launch the single stdio MCP server process."""
    override = os.environ.get("MCP_CHILD_CMD", "").strip()
    if override:
        return _split_child_cmd(override)
    node_bin = shutil.which("node")
    dc_js = _find_cached_dc_entrypoint()
    if node_bin and dc_js:
        return [node_bin, dc_js]
    npx_bin = _which_executable("npx")
    if npx_bin:
        return [npx_bin, "-y", f"@wonderwhy-er/desktop-commander@{DC_VERSION}"]
    dc_bin = _which_executable("desktop-commander")
    if dc_bin:
        return [dc_bin]
    raise RuntimeError("Neither node/desktop-commander nor npx was found in PATH")


def _close_proc_pipes(proc):
    if proc is None:
        return
    for stream in (proc.stdin, proc.stdout, proc.stderr):
        if stream is not None:
            try:
                stream.close()
            except Exception:
                pass


def _kill_proc_tree(proc):
    if proc is None:
        return
    pid = proc.pid
    try:
        if proc.poll() is None:
            if os.name == "nt":
                subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(pid)],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=5,
                )
            else:
                try:
                    os.killpg(os.getpgid(pid), signal.SIGTERM)
                except OSError:
                    proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(os.getpgid(pid), signal.SIGKILL)
                    except OSError:
                        proc.kill()
            try:
                proc.wait(timeout=3)
            except Exception:
                pass
    except Exception:
        try:
            proc.kill()
            proc.wait(timeout=2)
        except Exception:
            pass
    finally:
        _close_proc_pipes(proc)


class _SSEStream:
    """Thread-safe bounded SSE queue with an atomic close flag."""

    def __init__(self, maxsize=64):
        self._q = queue.Queue(maxsize=maxsize)
        self._lock = threading.Lock()
        self._closed = False

    def put(self, item):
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

    def close(self):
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

    def get(self, timeout):
        if self._closed and self._q.empty():
            return None
        try:
            item = self._q.get(timeout=timeout)
        except queue.Empty:
            if self._closed:
                return None
            raise
        return item


class SessionManager:
    """Lightweight in-memory virtual sessions (no OS process per session)."""

    def __init__(self, ttl=SESSION_TIMEOUT, max_sessions=MAX_SESSIONS, mcp_id="default"):
        self.mcp_id = mcp_id
        self._lock = threading.Lock()
        self._sessions = {}
        self._ttl = ttl
        self._max_sessions = max_sessions

    def _evict_locked(self, now):
        expired = [
            sid for sid, s in self._sessions.items()
            if (now - s["last_used"] > self._ttl) and not s["queues"]
        ]
        for sid in expired:
            self._sessions.pop(sid, None)
        while len(self._sessions) >= self._max_sessions:
            # Prefer evicting sessions without active SSE streams, oldest first.
            victim = min(
                self._sessions.items(),
                key=lambda kv: (1 if kv[1]["queues"] else 0, kv[1]["last_used"]),
            )[0]
            s = self._sessions.pop(victim, None)
            if s:
                for q in list(s["queues"]):
                    self._push_sentinel(q)

    @staticmethod
    def _push_sentinel(q):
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

    def create(self, worker_id=0):
        now = time.monotonic()
        sid = str(uuid.uuid4())
        with self._lock:
            self._evict_locked(now)
            self._sessions[sid] = {
                "created": now,
                "last_used": now,
                "queues": [],
                "worker_id": worker_id,
            }
        return sid

    def touch(self, sid):
        return self.touch_worker(sid) is not None

    def touch_worker(self, sid):
        now = time.monotonic()
        with self._lock:
            s = self._sessions.get(sid)
            if s is None:
                return None
            s["last_used"] = now
            return s["worker_id"]

    def recent_worker_counts(self, window=WORKER_ACTIVE_WINDOW):
        now = time.monotonic()
        counts = {}
        with self._lock:
            for s in self._sessions.values():
                if s["queues"] or (now - s["last_used"]) <= window:
                    wid = s["worker_id"]
                    counts[wid] = counts.get(wid, 0) + 1
        return counts

    def delete(self, sid):
        with self._lock:
            s = self._sessions.pop(sid, None)
            if s is None:
                return False
            queues = list(s["queues"])
        for q in queues:
            self._push_sentinel(q)
        return True

    def add_sse_queue(self, sid, q):
        evicted = None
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

    def remove_sse_queue(self, sid, q):
        with self._lock:
            s = self._sessions.get(sid)
            if s and q in s["queues"]:
                s["queues"].remove(q)
                s["last_used"] = time.monotonic()

    def broadcast(self, msg_obj, worker_id=None):
        with self._lock:
            all_queues = [
                q
                for s in self._sessions.values()
                if worker_id is None or s["worker_id"] == worker_id
                for q in s["queues"]
            ]
        for q in all_queues:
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

    def close_all(self):
        with self._lock:
            all_queues = [q for s in self._sessions.values() for q in s["queues"]]
            self._sessions.clear()
        for q in all_queues:
            self._push_sentinel(q)

    def count(self):
        with self._lock:
            return len(self._sessions)

    @staticmethod
    def _mask_session_id(sid):
        if not isinstance(sid, str) or len(sid) <= 4:
            return "..."
        if len(sid) <= 12:
            return f"{sid[:2]}...{sid[-2:]}"
        return f"{sid[:6]}...{sid[-4:]}"

    def snapshot(self):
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


class MCPChildWorker:
    """Manages one stdio MCP child slot and multiplexes JSON-RPC IDs."""

    def __init__(
        self,
        slot_id,
        sessions,
        cmd_resolver=resolve_child_cmd,
        *,
        mcp_id="default",
        env=None,
        cwd=None,
        rpc_timeout=None,
        init_timeout=None,
    ):
        self.mcp_id = mcp_id
        self.slot_id = slot_id
        self._sessions = sessions
        self._cmd_resolver = cmd_resolver
        self._env = dict(env) if env else None
        self._cwd = cwd
        self._rpc_timeout = float(rpc_timeout) if rpc_timeout is not None else None
        self._init_timeout = float(init_timeout) if init_timeout is not None else None
        self._lifecycle_lock = threading.Lock()
        self._stdin_lock = threading.Lock()
        self._pending_lock = threading.Lock()
        self._proc = None
        self._init_result = None
        self._proc_states = {}  # proc -> {"closed": bool, "pending": {iid: (ev, box, orig_id)}}
        self._next_id = 1
        self._total_requests = 0
        self._restarts = 0
        self._reaps = 0
        self._in_flight = 0
        self._pending_inits = 0
        self._active_streams = 0
        self._last_rpc_at = 0.0
        self._stopping = False

    @property
    def _log_prefix(self):
        return f"mcp[{self.mcp_id}] worker[{self.slot_id}]"

    def _effective_rpc_timeout(self):
        return RPC_TIMEOUT if self._rpc_timeout is None else self._rpc_timeout

    def _effective_init_timeout(self):
        return INIT_TIMEOUT if self._init_timeout is None else self._init_timeout

    def is_alive(self):
        with self._pending_lock:
            proc = self._proc
        return proc is not None and proc.poll() is None

    def load(self):
        with self._pending_lock:
            return self._in_flight + self._pending_inits

    def last_rpc_at(self):
        with self._pending_lock:
            return self._last_rpc_at

    def begin_init(self):
        with self._pending_lock:
            self._pending_inits += 1
            self._last_rpc_at = time.monotonic()

    def end_init(self):
        with self._pending_lock:
            self._pending_inits = max(0, self._pending_inits - 1)
            self._last_rpc_at = time.monotonic()

    def begin_stream(self):
        with self._pending_lock:
            self._active_streams += 1

    def end_stream(self):
        with self._pending_lock:
            self._active_streams = max(0, self._active_streams - 1)

    def stats(self):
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
            "pid": proc.pid if alive else None,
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

    def _fail_proc_pending(self, proc, reason):
        with self._pending_lock:
            state = self._proc_states.pop(proc, None)
            if state is None:
                return
            state["closed"] = True
            items = list(state["pending"].values())
            state["pending"].clear()
        for ev, box, orig_id in items:
            box["resp"] = {
                "jsonrpc": "2.0",
                "id": orig_id,
                "error": {"code": -32002, "message": reason},
            }
            ev.set()

    def _fail_all_pending(self, reason):
        with self._pending_lock:
            states = list(self._proc_states.values())
            self._proc_states.clear()
            items = []
            for state in states:
                state["closed"] = True
                items.extend(state["pending"].values())
                state["pending"].clear()
        for ev, box, orig_id in items:
            box["resp"] = {
                "jsonrpc": "2.0",
                "id": orig_id,
                "error": {"code": -32002, "message": reason},
            }
            ev.set()

    def _kill_stalled_proc(self, proc, reason):
        with self._pending_lock:
            if self._proc is proc:
                self._proc = None
                self._init_result = None
            self._restarts += 1
        _log(f"{self._log_prefix} killing stalled child (pid={proc.pid}): {reason}")
        self._fail_proc_pending(proc, reason)
        _kill_proc_tree(proc)

    def _write_line(self, proc, obj, timeout=None):
        if timeout is None:
            timeout = self._effective_rpc_timeout()
        raw = (json.dumps(obj, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")
        if len(raw) > MAX_BODY_BYTES:
            raise ValueError(f"JSON-RPC payload exceeds limit ({len(raw)} > {MAX_BODY_BYTES} bytes)")
        wait_s = max(0.05, float(timeout))
        if not self._stdin_lock.acquire(timeout=wait_s):
            self._kill_stalled_proc(proc, f"child stdin lock timed out after {timeout}s")
            raise TimeoutError(f"child stdin lock timed out after {timeout}s")
        try:
            if proc.stdin is None or proc.poll() is not None:
                raise BrokenPipeError("child stdin closed")
            err_box = []
            done = threading.Event()

            def _do_write():
                try:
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

            writer = threading.Thread(target=_do_write, daemon=True)
            writer.start()
            if not done.wait(wait_s):
                self._kill_stalled_proc(proc, f"child stdin write timed out after {timeout}s")
                raise TimeoutError(f"child stdin write timed out after {timeout}s")
            if err_box:
                raise err_box[0]
        finally:
            self._stdin_lock.release()

    def _stdout_loop(self, proc):
        fail_reason = None
        try:
            for raw_line, oversized in _iter_bounded_lines(proc.stdout, MAX_STDIO_LINE_BYTES):
                if oversized:
                    fail_reason = f"MCP child stdout line exceeded {MAX_STDIO_LINE_BYTES} bytes"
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
                if not isinstance(msg, dict):
                    continue
                if "id" in msg and ("result" in msg or "error" in msg):
                    iid = msg["id"]
                    with self._pending_lock:
                        state = self._proc_states.get(proc)
                        entry = state["pending"].pop(iid, None) if state else None
                    if entry is not None:
                        ev, box, orig_id = entry
                        msg["id"] = orig_id
                        box["resp"] = msg
                        ev.set()
                elif "id" in msg and "method" in msg:
                    # Server-initiated request (e.g. ping): answer directly so child never stalls.
                    method = msg.get("method")
                    if method == "ping":
                        try:
                            self._write_line(proc, {"jsonrpc": "2.0", "id": msg["id"], "result": {}})
                        except (OSError, ValueError):
                            pass
                    else:
                        try:
                            self._write_line(proc, {
                                "jsonrpc": "2.0",
                                "id": msg["id"],
                                "error": {"code": -32601, "message": f"method not supported by bridge: {method}"},
                            })
                        except (OSError, ValueError):
                            pass
                else:
                    # Notification from child (e.g. notifications/message)
                    self._sessions.broadcast(msg, worker_id=self.slot_id)
        except Exception as e:
            _log(f"{self._log_prefix} stdout reader error: {e}")
        finally:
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

    def _stderr_loop(self, proc):
        try:
            stderr_limit = min(65536, MAX_STDIO_LINE_BYTES)
            for raw_line, oversized in _iter_bounded_lines(proc.stderr, stderr_limit):
                line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
                if line:
                    suffix = " [truncated]" if oversized else ""
                    _log(f"{self._log_prefix} child stderr: {line[:300]}{suffix}", level="WARNING")
        except Exception:
            pass

    def _send_rpc_to(self, proc, msg, timeout, track_in_flight=True):
        orig_id = msg.get("id")
        ev = threading.Event()
        box = {}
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
            state["pending"][iid] = (ev, box, orig_id)
            self._total_requests += 1
            if track_in_flight:
                self._in_flight += 1
            self._last_rpc_at = time.monotonic()
        out_msg = dict(msg)
        out_msg["id"] = iid
        try:
            try:
                self._write_line(proc, out_msg, timeout=timeout)
            except TimeoutError as e:
                with self._pending_lock:
                    state = self._proc_states.get(proc)
                    if state:
                        state["pending"].pop(iid, None)
                return {
                    "jsonrpc": "2.0",
                    "id": orig_id,
                    "error": {"code": -32003, "message": str(e)},
                }
            except (OSError, ValueError) as e:
                with self._pending_lock:
                    state = self._proc_states.get(proc)
                    if state:
                        state["pending"].pop(iid, None)
                if ev.is_set() and "resp" in box:
                    return box["resp"]
                raise RuntimeError(f"failed writing to child: {e}") from e
            if not ev.wait(timeout):
                with self._pending_lock:
                    state = self._proc_states.get(proc)
                    if state:
                        state["pending"].pop(iid, None)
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

    def _warn_protocol_mismatch(self, client_params, init_result):
        if not isinstance(client_params, dict) or not isinstance(init_result, dict):
            return
        requested = client_params.get("protocolVersion")
        cached = init_result.get("protocolVersion")
        if isinstance(requested, str) and isinstance(cached, str) and requested != cached:
            _log(f"{self._log_prefix} protocolVersion mismatch: "
                 f"requested={requested!r} cached={cached!r}")

    def ensure_ready(self, client_params=None):
        if client_params is not None and not isinstance(client_params, dict):
            raise ValueError("initialize params must be an object")
        with self._pending_lock:
            if self._stopping:
                raise RuntimeError("bridge is shutting down")
            proc = self._proc
            init_result = self._init_result
        if proc is not None and proc.poll() is None and init_result is not None:
            self._warn_protocol_mismatch(client_params, init_result)
            return proc, init_result
        with self._lifecycle_lock:
            with self._pending_lock:
                if self._stopping:
                    raise RuntimeError("bridge is shutting down")
                proc = self._proc
                init_result = self._init_result
            if proc is not None and proc.poll() is None and init_result is not None:
                self._warn_protocol_mismatch(client_params, init_result)
                return proc, init_result
            if proc is not None:
                _kill_proc_tree(proc)
                self._fail_proc_pending(proc, "MCP child restarted")
                with self._pending_lock:
                    if self._proc is proc:
                        self._proc = None
                        self._init_result = None
                self._restarts += 1
            cmd = list(self._cmd_resolver())
            _log(f"{self._log_prefix} starting MCP child: {' '.join(cmd)}")
            popen_kw = dict(
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                bufsize=0,
                env=_sanitized_child_env(extra_env=self._env),
            )
            if self._cwd is not None:
                popen_kw["cwd"] = self._cwd
            if os.name == "nt":
                popen_kw["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            else:
                popen_kw["start_new_session"] = True
            proc = subprocess.Popen(cmd, **popen_kw)
            stopping = False
            with self._pending_lock:
                if self._stopping:
                    stopping = True
                else:
                    self._proc_states[proc] = {"closed": False, "pending": {}}
                    self._proc = proc
                    self._init_result = None
                    self._last_rpc_at = time.monotonic()
            if stopping:
                _kill_proc_tree(proc)
                raise RuntimeError("bridge is shutting down")
            threading.Thread(target=self._stdout_loop, args=(proc,), daemon=True).start()
            threading.Thread(target=self._stderr_loop, args=(proc,), daemon=True).start()

            init_params = {
                "protocolVersion": (client_params or {}).get("protocolVersion") or DEFAULT_PROTOCOL_VERSION,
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
            return proc, init_res

    def request(self, msg, timeout=None):
        effective_timeout = self._effective_rpc_timeout() if timeout is None else timeout
        with self._pending_lock:
            self._in_flight += 1
            self._last_rpc_at = time.monotonic()
        try:
            proc, _ = self.ensure_ready()
            return self._send_rpc_to(proc, msg, timeout=effective_timeout, track_in_flight=False)
        finally:
            with self._pending_lock:
                self._in_flight = max(0, self._in_flight - 1)
                self._last_rpc_at = time.monotonic()

    def notify(self, msg):
        with self._pending_lock:
            proc = self._proc
        if proc is None or proc.poll() is not None:
            return
        try:
            self._write_line(proc, msg)
        except (OSError, TimeoutError, ValueError):
            pass

    def reap_if_idle(self, idle_ttl):
        """Stop this worker if idle beyond idle_ttl with zero in-flight requests."""
        proc_to_kill = None
        idle_sec = 0.0
        with self._lifecycle_lock:
            with self._pending_lock:
                if self._stopping or self._proc is None:
                    return False
                if self._in_flight > 0 or self._pending_inits > 0:
                    return False
                if self._active_streams > 0:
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

    def stop(self):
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


class MCPChildPool:
    """Bounded on-demand pool of MCPChildWorker slots with idle reaping."""

    def __init__(
        self,
        sessions,
        pool_size=CHILD_POOL_SIZE,
        idle_ttl=CHILD_IDLE_TTL,
        active_window=WORKER_ACTIVE_WINDOW,
        cmd_resolver=resolve_child_cmd,
        *,
        mcp_id="default",
        env=None,
        cwd=None,
        rpc_timeout=None,
        init_timeout=None,
        reap_slot0=False,
    ):
        self.mcp_id = mcp_id
        self._sessions = sessions
        self._pool_size = max(1, int(pool_size))
        self._idle_ttl = max(0.0, float(idle_ttl))
        self._active_window = max(1.0, float(active_window))
        self._reap_slot0 = bool(reap_slot0)
        self._pool_lock = threading.Lock()
        self._workers = [
            MCPChildWorker(
                i,
                sessions,
                cmd_resolver=cmd_resolver,
                mcp_id=mcp_id,
                env=env,
                cwd=cwd,
                rpc_timeout=rpc_timeout,
                init_timeout=init_timeout,
            )
            for i in range(self._pool_size)
        ]
        self._stop_event = threading.Event()
        self._reaper_thread = None
        if self._idle_ttl > 0 and (self._reap_slot0 or self._pool_size > 1):
            self._reaper_thread = threading.Thread(target=self._reaper_loop, daemon=True)
            self._reaper_thread.start()

    def _reaper_loop(self):
        interval = min(30.0, max(0.05, self._idle_ttl / 4.0))
        while not self._stop_event.wait(interval):
            targets = self._workers if self._reap_slot0 else self._workers[1:]
            for w in targets:
                if self._stop_event.is_set():
                    break
                if w.is_alive():
                    try:
                        w.reap_if_idle(self._idle_ttl)
                    except Exception as e:
                        _log(f"mcp[{self.mcp_id}] worker[{w.slot_id}] reap error: {e}")

    def prewarm(self):
        self._workers[0].ensure_ready()

    def worker(self, worker_id):
        if 0 <= worker_id < len(self._workers):
            return self._workers[worker_id]
        return self._workers[0]

    def initialize_session(self, client_params=None):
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

    def stats(self):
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

    def stop(self):
        self._stop_event.set()
        for w in self._workers:
            w.stop()


@dataclass(frozen=True)
class ServerPoolConfig:
    """Immutable bridge runtime configuration for a single MCP server."""

    id: str
    command: tuple = ()
    cmd_resolver: object = None
    env: tuple = ()
    cwd: object = None
    enabled: bool = True
    description: str = ""
    pool_size: int = CHILD_POOL_SIZE
    idle_ttl: float = CHILD_IDLE_TTL
    rpc_timeout: object = None
    init_timeout: object = None
    prewarm: bool = False
    synthetic: bool = False

    def make_cmd_resolver(self):
        if self.cmd_resolver is not None:
            return self.cmd_resolver
        argv = list(self.command)
        return lambda: list(argv)

    def runtime_signature(self):
        return (
            self.command,
            self.cmd_resolver,
            self.env,
            self.cwd,
            self.pool_size,
            self.idle_ttl,
            self.rpc_timeout,
            self.init_timeout,
            self.prewarm,
        )

    def __repr__(self):
        env_keys = tuple(k for k, _ in self.env)
        return (
            f"ServerPoolConfig(id={self.id!r}, command={self.command!r}, "
            f"env_keys={env_keys!r}, cwd={self.cwd!r}, enabled={self.enabled!r}, "
            f"pool_size={self.pool_size!r}, idle_ttl={self.idle_ttl!r}, "
            f"rpc_timeout={self.rpc_timeout!r}, init_timeout={self.init_timeout!r}, "
            f"prewarm={self.prewarm!r})"
        )


def _normalize_server_config(server_id, raw):
    """Normalize a ServerSpec, ServerPoolConfig, or dict into a ServerPoolConfig."""
    if not _is_valid_server_id(server_id):
        raise ValueError(f"Invalid server_id: {server_id!r}")

    if isinstance(raw, ServerPoolConfig):
        if raw.id == server_id:
            return raw
        return ServerPoolConfig(
            id=server_id,
            command=raw.command,
            cmd_resolver=raw.cmd_resolver,
            env=raw.env,
            cwd=raw.cwd,
            enabled=raw.enabled,
            description=raw.description,
            pool_size=raw.pool_size,
            idle_ttl=raw.idle_ttl,
            rpc_timeout=raw.rpc_timeout,
            init_timeout=raw.init_timeout,
            prewarm=raw.prewarm,
            synthetic=raw.synthetic,
        )

    if isinstance(raw, dict):
        cmd_resolver = raw.get("cmd_resolver")
        raw_cmd = raw.get("command")
        raw_args = raw.get("args") or ()
        if cmd_resolver is not None:
            command = ()
        elif isinstance(raw_cmd, (list, tuple)):
            command = tuple(str(x) for x in raw_cmd) + tuple(str(x) for x in raw_args)
        elif isinstance(raw_cmd, str) and raw_cmd.strip():
            command = (raw_cmd,) + tuple(str(x) for x in raw_args)
        else:
            raise ValueError(f"Server {server_id!r} requires 'command' or 'cmd_resolver'")

        raw_env = raw.get("env") or {}
        if not isinstance(raw_env, dict):
            raise ValueError(f"Server {server_id!r} env must be a dict")
        env_items = tuple(sorted((str(k), str(v)) for k, v in raw_env.items()))

        pool_cfg = raw.get("pool") if isinstance(raw.get("pool"), dict) else {}
        pool_size = raw.get("pool_size", pool_cfg.get("pool_size", CHILD_POOL_SIZE))
        idle_ttl = raw.get("idle_ttl", pool_cfg.get("idle_ttl", CHILD_IDLE_TTL))
        rpc_timeout = raw.get("rpc_timeout", pool_cfg.get("rpc_timeout"))
        init_timeout = raw.get("init_timeout", pool_cfg.get("init_timeout"))
        synthetic = bool(raw.get("synthetic", False))
        prewarm = bool(raw.get("prewarm", synthetic))
        return ServerPoolConfig(
            id=server_id,
            command=command,
            cmd_resolver=cmd_resolver,
            env=env_items,
            cwd=raw.get("cwd"),
            enabled=bool(raw.get("enabled", True)),
            description=str(raw.get("description", "") or ""),
            pool_size=max(1, int(pool_size)),
            idle_ttl=max(0.0, float(idle_ttl)),
            rpc_timeout=float(rpc_timeout) if rpc_timeout is not None else None,
            init_timeout=float(init_timeout) if init_timeout is not None else None,
            prewarm=prewarm,
            synthetic=synthetic,
        )

    # Duck-type src/registry.py ServerSpec
    if hasattr(raw, "command") and hasattr(raw, "args") and hasattr(raw, "pool"):
        argv = tuple(getattr(raw, "argv", (raw.command,) + tuple(raw.args)))
        env_map = getattr(raw, "env", None) or {}
        env_items = tuple(sorted((str(k), str(v)) for k, v in env_map.items()))
        synthetic = bool(getattr(raw, "synthetic", False))
        prewarm = bool(getattr(raw, "prewarm", synthetic))
        rpc_timeout = getattr(raw, "rpc_timeout", None)
        init_timeout = getattr(raw, "init_timeout", None)
        return ServerPoolConfig(
            id=server_id,
            command=argv,
            cmd_resolver=None,
            env=env_items,
            cwd=getattr(raw, "cwd", None),
            enabled=bool(getattr(raw, "enabled", True)),
            description=str(getattr(raw, "description", "") or ""),
            pool_size=max(1, int(raw.pool.pool_size)),
            idle_ttl=max(0.0, float(raw.pool.idle_ttl)),
            rpc_timeout=float(rpc_timeout) if rpc_timeout is not None else None,
            init_timeout=float(init_timeout) if init_timeout is not None else None,
            prewarm=prewarm,
            synthetic=synthetic,
        )

    raise TypeError(f"Unsupported server config type for {server_id!r}: {type(raw).__name__}")


def _extract_configs_and_default(configs, default_server=None):
    """Normalize RegistrySnapshot or Mapping into ({id: ServerPoolConfig}, default_id)."""
    if hasattr(configs, "servers") and hasattr(configs, "default_server"):
        raw_servers = configs.servers
        inferred_default = configs.default_server
    elif isinstance(configs, dict):
        raw_servers = configs
        inferred_default = default_server
    else:
        raise TypeError(f"Unsupported configs type: {type(configs).__name__}")

    normalized = {}
    for sid, raw in raw_servers.items():
        normalized[sid] = _normalize_server_config(sid, raw)

    chosen_default = default_server if default_server is not None else inferred_default
    if chosen_default is not None:
        if not _is_valid_server_id(chosen_default):
            raise ValueError(f"Invalid default_server: {chosen_default!r}")
    else:
        for sid, cfg in normalized.items():
            if cfg.enabled:
                chosen_default = sid
                break

    return normalized, chosen_default


class PoolRegistry:
    """Thread-safe lazy registry mapping server_id -> (MCPChildPool, SessionManager)."""

    def __init__(
        self,
        configs=None,
        default_server=None,
        *,
        session_timeout=SESSION_TIMEOUT,
        max_sessions=MAX_SESSIONS,
        active_window=WORKER_ACTIVE_WINDOW,
        registry_path=None,
        registry_env=None,
    ):
        self._lock = threading.Lock()
        self._session_timeout = session_timeout
        self._max_sessions = max_sessions
        self._active_window = active_window
        self._registry_path = registry_path
        self._registry_env = registry_env
        self._configs = {}
        self._default_server = None
        self._entries = {}  # server_id -> (MCPChildPool, SessionManager)
        self._stopped = False

        if configs is not None:
            normalized, chosen_default = _extract_configs_and_default(configs, default_server)
            self._configs = normalized
            self._default_server = chosen_default

    @classmethod
    def from_snapshot(cls, snapshot, **kwargs):
        return cls(configs=snapshot, **kwargs)

    @classmethod
    def from_registry(cls, path=None, env=None, **kwargs):
        if mcp_registry is not None:
            snapshot = mcp_registry.load_registry(path=path, env=env)
            return cls(configs=snapshot, registry_path=path, registry_env=env, **kwargs)
        default_cfg = ServerPoolConfig(
            id="default",
            command=(),
            cmd_resolver=resolve_child_cmd,
            pool_size=CHILD_POOL_SIZE,
            idle_ttl=CHILD_IDLE_TTL,
            prewarm=True,
            synthetic=True,
        )
        return cls(configs={"default": default_cfg}, default_server="default", **kwargs)

    @classmethod
    def from_single_pool(cls, sessions, pool, server_id="default"):
        cfg = ServerPoolConfig(
            id=server_id,
            command=(),
            cmd_resolver=resolve_child_cmd,
            pool_size=getattr(pool, "_pool_size", CHILD_POOL_SIZE),
            idle_ttl=getattr(pool, "_idle_ttl", CHILD_IDLE_TTL),
            prewarm=not getattr(pool, "_reap_slot0", False),
            synthetic=True,
        )
        reg = cls(configs={server_id: cfg}, default_server=server_id)
        reg._entries[server_id] = (pool, sessions)
        return reg

    @property
    def default_server(self):
        with self._lock:
            return self._default_server

    def server_ids(self):
        with self._lock:
            return tuple(self._configs.keys())

    def resolve_id(self, server_id=None):
        """Resolve an optional server_id (None -> default) if registered and enabled, else None."""
        with self._lock:
            sid = self._default_server if server_id is None else server_id
            if not sid or not _is_valid_server_id(sid):
                return None
            cfg = self._configs.get(sid)
            if cfg is None or not cfg.enabled:
                return None
            return sid

    def get_existing(self, server_id=None):
        """Return (pool, sessions) if already instantiated, without triggering lazy creation."""
        with self._lock:
            sid = self._default_server if server_id is None else server_id
            if not sid or not _is_valid_server_id(sid):
                return None
            cfg = self._configs.get(sid)
            if cfg is None or not cfg.enabled:
                return None
            return self._entries.get(sid)

    def get_or_create(self, server_id=None):
        """Return (pool, sessions) for an enabled server, lazily creating the pool on first use."""
        with self._lock:
            if self._stopped:
                return None
            sid = self._default_server if server_id is None else server_id
            if not sid or not _is_valid_server_id(sid):
                return None
            cfg = self._configs.get(sid)
            if cfg is None or not cfg.enabled:
                return None
            entry = self._entries.get(sid)
            if entry is None:
                sessions = SessionManager(
                    ttl=self._session_timeout,
                    max_sessions=self._max_sessions,
                    mcp_id=sid,
                )
                pool = MCPChildPool(
                    sessions,
                    pool_size=cfg.pool_size,
                    idle_ttl=cfg.idle_ttl,
                    active_window=self._active_window,
                    cmd_resolver=cfg.make_cmd_resolver(),
                    mcp_id=sid,
                    env=dict(cfg.env),
                    cwd=cfg.cwd,
                    rpc_timeout=cfg.rpc_timeout,
                    init_timeout=cfg.init_timeout,
                    reap_slot0=not cfg.prewarm,
                )
                entry = (pool, sessions)
                self._entries[sid] = entry
            return entry

    def prewarm_configured(self):
        """Prewarm slot 0 only for enabled servers explicitly configured with prewarm=True."""
        with self._lock:
            to_prewarm = [
                sid for sid, cfg in self._configs.items()
                if cfg.enabled and cfg.prewarm
            ]
        for sid in to_prewarm:
            entry = self.get_or_create(sid)
            if entry is None:
                continue
            pool, _ = entry
            try:
                pool.prewarm()
            except Exception as e:
                _log(f"mcp[{sid}] prewarm failed (will retry on first initialize): {e}")

    @staticmethod
    def _format_server_health(cfg, entry):
        if entry is None:
            return {
                "ok": True,
                "mcp_id": cfg.id,
                "enabled": cfg.enabled,
                "instantiated": False,
                "state": "disabled" if not cfg.enabled else "idle",
                "child_pid": None,
                "child_alive": False,
                "initialized": False,
                "pool_size": cfg.pool_size,
                "alive_workers": 0,
                "in_flight": 0,
                "active_sessions": 0,
                "total_requests": 0,
                "restarts": 0,
                "reaps": 0,
                "workers": [],
                "sessions": [],
            }
        pool, _ = entry
        st = pool.stats()
        st["enabled"] = cfg.enabled
        st["instantiated"] = True
        if not cfg.enabled:
            st["state"] = "disabled"
        elif st["initialized"]:
            st["state"] = "ready"
        elif st["alive_workers"] > 0:
            st["state"] = "running"
        else:
            st["state"] = "idle"
        return st

    def server_health_stats(self, server_id):
        """Return health stats for a single configured server_id, or None if unknown/malformed."""
        if not _is_valid_server_id(server_id):
            return None
        with self._lock:
            cfg = self._configs.get(server_id)
            if cfg is None:
                return None
            entry = self._entries.get(server_id)
        return self._format_server_health(cfg, entry)

    def health_stats(self):
        """Return /healthz payload preserving legacy default fields plus a per-server map."""
        with self._lock:
            default_id = self._default_server
            snapshot_items = [
                (sid, cfg, self._entries.get(sid))
                for sid, cfg in self._configs.items()
            ]

        servers = {}
        default_stats = None
        for sid, cfg, entry in snapshot_items:
            st = self._format_server_health(cfg, entry)
            servers[sid] = st
            if sid == default_id:
                default_stats = st

        if default_stats is not None:
            result = dict(default_stats)
        else:
            result = {
                "ok": True,
                "child_pid": None,
                "child_alive": False,
                "initialized": False,
                "pool_size": 0,
                "alive_workers": 0,
                "in_flight": 0,
                "active_sessions": 0,
                "total_requests": 0,
                "restarts": 0,
                "reaps": 0,
                "workers": [],
                "sessions": [],
            }
        result["default_server"] = default_id
        result["servers"] = servers
        return result

    def reload(self, configs=None, default_server=None):
        """Atomically update server configs, stopping removed/modified pools and keeping unchanged ones."""
        if configs is None:
            if mcp_registry is None:
                raise RuntimeError("Cannot reload from disk without registry module")
            if hasattr(mcp_registry, "clear_cache"):
                mcp_registry.clear_cache()
            configs = mcp_registry.load_registry(path=self._registry_path, env=self._registry_env)

        new_configs, new_default = _extract_configs_and_default(configs, default_server)
        to_stop = []

        with self._lock:
            if default_server is None and not hasattr(configs, "default_server"):
                if self._default_server in new_configs and new_configs[self._default_server].enabled:
                    new_default = self._default_server

            for sid in list(self._entries.keys()):
                old_cfg = self._configs.get(sid)
                new_cfg = new_configs.get(sid)
                if (
                    new_cfg is None
                    or not new_cfg.enabled
                    or old_cfg is None
                    or old_cfg.runtime_signature() != new_cfg.runtime_signature()
                ):
                    to_stop.append((sid, self._entries.pop(sid)))

            self._configs = new_configs
            self._default_server = new_default
            server_ids = list(new_configs.keys())

        for sid, (pool, sessions) in to_stop:
            _log(f"mcp[{sid}] stopping pool on registry reload")
            try:
                sessions.close_all()
            finally:
                pool.stop()

        return {"servers": server_ids, "default_server": new_default}

    def stop_all(self):
        """Cleanly close all sessions and stop all active worker pools."""
        with self._lock:
            self._stopped = True
            entries = list(self._entries.items())
            self._entries.clear()
        for _, (pool, sessions) in entries:
            try:
                sessions.close_all()
            finally:
                pool.stop()


class BridgeServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address,
        handler_cls,
        sessions=None,
        pool=None,
        bridge_token=None,
        max_connections=None,
        max_sse_streams=None,
        registry=None,
        log_buffer=None,
    ):
        if registry is not None:
            self.registry = registry
            default_entry = registry.get_existing(None)
            self.pool = default_entry[0] if default_entry else pool
            self.sessions = default_entry[1] if default_entry else sessions
        else:
            if sessions is None or pool is None:
                raise ValueError("BridgeServer requires either registry or (sessions, pool)")
            self.sessions = sessions
            self.pool = pool
            self.registry = PoolRegistry.from_single_pool(sessions, pool)
        self.log_buffer = _LOG_BUFFER if log_buffer is None else log_buffer
        self.bridge_token = _ensure_bridge_token() if bridge_token is None else bridge_token
        cap = MAX_CONNECTIONS if max_connections is None else max(1, int(max_connections))
        self._conn_sem = threading.BoundedSemaphore(cap)
        sse_limit = max(1, cap - 1)
        sse_cap = (
            min(MAX_SSE_STREAMS, sse_limit)
            if max_sse_streams is None
            else min(max(1, int(max_sse_streams)), sse_limit)
        )
        self._max_sse_streams = sse_cap
        self._sse_sem = threading.BoundedSemaphore(sse_cap)
        super().__init__(server_address, handler_cls)

    def process_request(self, request, client_address):
        if not self._conn_sem.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._conn_sem.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._conn_sem.release()


class BridgeHandler(BaseHTTPRequestHandler):
    server_version = "BoundedPoolMCPBridge/1.2"
    sys_version = ""

    def setup(self):
        super().setup()
        if CLIENT_SOCKET_TIMEOUT > 0:
            self.connection.settimeout(CLIENT_SOCKET_TIMEOUT)

    def _check_request_security(self, require_token=True):
        """Enforce loopback Host, reject browser Origin, and verify X-Bridge-Token."""
        expected_port = self.server.server_address[1]
        hosts = self.headers.get_all("Host") or []
        if len(hosts) != 1 or not _is_loopback_host_header(hosts[0], expected_port=expected_port):
            self._send_json(403, {"error": "forbidden_host"})
            return False
        origins = self.headers.get_all("Origin") or []
        if any((o or "").strip() for o in origins) or len(origins) > 1:
            self._send_json(403, {"error": "forbidden_origin"})
            return False
        if require_token:
            expected_tok = getattr(self.server, "bridge_token", "")
            toks = self.headers.get_all("X-Bridge-Token") or []
            if len(toks) != 1:
                self._send_json(401, {"error": "unauthorized"})
                return False
            provided_tok = (toks[0] or "").strip()
            if not expected_tok or not _ct_eq(provided_tok, expected_tok):
                self._send_json(401, {"error": "unauthorized"})
                return False
        return True

    def log_message(self, format, *args):
        # Keep bridge logs concise; avoid noisy per-request dumps.
        pass

    def _send_json(self, status, obj, extra_headers=None):
        body = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        if status >= 400:
            self.close_connection = True
        self.end_headers()
        self.wfile.write(body)

    @staticmethod
    def _accept_wants_sse(accept_header):
        """Parse RFC 9110 Accept quality weights; return True iff SSE is preferred over JSON."""
        if not accept_header:
            return False
        q_sse = None
        q_json = None
        q_any = None
        for item in accept_header.split(","):
            parts = [p.strip().lower() for p in item.split(";") if p.strip()]
            if not parts:
                continue
            media = parts[0]
            q = 1.0
            for param in parts[1:]:
                if param.startswith("q="):
                    try:
                        q = max(0.0, min(1.0, float(param[2:])))
                    except ValueError:
                        q = 0.0
                    break
            if media == "text/event-stream":
                q_sse = q if q_sse is None else max(q_sse, q)
            elif media == "application/json":
                q_json = q if q_json is None else max(q_json, q)
            elif media in ("*/*", "application/*"):
                q_any = q if q_any is None else max(q_any, q)
        if not q_sse:
            return False
        best_json = max(q_json or 0.0, q_any or 0.0)
        return best_json == 0.0 or q_sse > best_json

    def _send_mcp_payload(self, obj, extra_headers=None):
        want_sse = self._accept_wants_sse(self.headers.get("Accept") or "")
        if not want_sse:
            return self._send_json(200, obj, extra_headers=extra_headers)
        raw = f"event: message\ndata: {json.dumps(obj, separators=(',', ':'), ensure_ascii=False)}\n\n".encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-cache")
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def _read_body(self):
        te_vals = self.headers.get_all("Transfer-Encoding") or []
        cl_vals = self.headers.get_all("Content-Length") or []
        if te_vals and cl_vals:
            return None, 400
        if te_vals:
            tokens = [t.strip().lower() for v in te_vals for t in v.split(",") if t.strip()]
            if tokens != ["chunked"]:
                return None, 400
            out = bytearray()
            for _ in range(4096):
                line = self.rfile.readline(4096)
                if not line or not line.endswith(b"\r\n"):
                    return None, 400
                size_tok = line[:-2].split(b";", 1)[0].strip()
                if not _HEX_CHUNK_RE.match(size_tok):
                    return None, 400
                size = int(size_tok, 16)
                if size == 0:
                    for _ in range(64):
                        tr = self.rfile.readline(4096)
                        if tr == b"\r\n":
                            return bytes(out), 0
                        if not tr or not tr.endswith(b"\r\n"):
                            return None, 400
                    return None, 400
                if len(out) + size > MAX_BODY_BYTES:
                    return None, 413
                chunk = self.rfile.read(size)
                if len(chunk) != size or self.rfile.read(2) != b"\r\n":
                    return None, 400
                out += chunk
            return None, 400
        if len(cl_vals) > 1:
            return None, 400
        if cl_vals:
            raw_cl = cl_vals[0].strip()
            if not (raw_cl.isascii() and raw_cl.isdigit()) or len(raw_cl) > 16:
                return None, 400
            length = int(raw_cl)
            if length > MAX_BODY_BYTES:
                return None, 413
            if length == 0:
                return b"", 0
            data = self.rfile.read(length)
            if len(data) != length:
                return None, 400
            return data, 0
        return b"", 0

    def do_OPTIONS(self):
        if not self._check_request_security(require_token=False):
            return
        self.send_response(204)
        self.send_header("Content-Length", "0")
        self.end_headers()

    @staticmethod
    def _resolve_mcp_route(path):
        """Parse MCP_PATH or MCP_PATH/<id> into (matched, server_id_or_None)."""
        base = MCP_PATH.rstrip("/") or "/mcp"
        if path == base:
            return True, None
        prefix = base + "/"
        if path.startswith(prefix):
            rest = path[len(prefix):]
            if not rest or "/" in rest or "%" in rest or not _is_valid_server_id(rest):
                return False, None
            return True, rest
        return False, None

    def do_GET(self):
        try:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
        except ValueError:
            return self._send_json(400, {"error": "invalid_request"})
        if path == "/healthz":
            if not self._check_request_security(require_token=False):
                return
            return self._send_json(200, self.server.registry.health_stats())
        if path.startswith("/healthz/"):
            if not self._check_request_security(require_token=False):
                return
            rest = path[len("/healthz/"):]
            if not rest or "/" in rest or "%" in rest or not _is_valid_server_id(rest):
                return self._send_json(404, {"error": "not_found"})
            stats = self.server.registry.server_health_stats(rest)
            if stats is None:
                return self._send_json(404, {"error": "not_found"})
            return self._send_json(200, stats)
        if not self._check_request_security(require_token=True):
            return
        if path == "/internal/logs":
            qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=False)
            raw_after = (qs.get("after") or ["0"])[0]
            raw_limit = (qs.get("limit") or [str(LOG_QUERY_MAX_LIMIT)])[0]
            try:
                after = int(raw_after)
                limit = int(raw_limit)
            except ValueError:
                return self._send_json(400, {"error": "invalid_query"})
            if after < 0 or limit <= 0:
                return self._send_json(400, {"error": "invalid_query"})
            buf = getattr(self.server, "log_buffer", _LOG_BUFFER)
            return self._send_json(200, buf.query(after=after, limit=limit))
        if path.startswith("/internal/"):
            return self._send_json(404, {"error": "not_found"})
        matched, route_server_id = self._resolve_mcp_route(path)
        if not matched:
            return self._send_json(404, {"error": "not_found"})
        target_id = self.server.registry.resolve_id(route_server_id)
        if target_id is None:
            return self._send_json(404, {"error": "not_found"})
        sid = (self.headers.get("Mcp-Session-Id") or "").strip()
        if not sid:
            return self._send_json(400, {
                "jsonrpc": "2.0", "id": None,
                "error": {"code": -32000, "message": "Missing Mcp-Session-Id header"},
            })
        entry = self.server.registry.get_existing(target_id)
        if entry is None:
            return self._send_json(404, {
                "jsonrpc": "2.0", "id": None,
                "error": {"code": -32001, "message": "Session not found"},
            })
        pool, sessions = entry
        worker_id = sessions.touch_worker(sid)
        if worker_id is None:
            return self._send_json(404, {
                "jsonrpc": "2.0", "id": None,
                "error": {"code": -32001, "message": "Session not found"},
            })
        if not self.server._sse_sem.acquire(blocking=False):
            return self._send_json(
                503,
                {
                    "jsonrpc": "2.0", "id": None,
                    "error": {"code": -32004, "message": "Too many concurrent SSE streams"},
                },
                extra_headers={"Retry-After": "5"},
            )
        worker = pool.worker(worker_id)
        q = _SSEStream(maxsize=64)
        stream_started = False
        try:
            worker.begin_stream()
            stream_started = True
            if not sessions.add_sse_queue(sid, q):
                return self._send_json(404, {
                    "jsonrpc": "2.0", "id": None,
                    "error": {"code": -32001, "message": "Session not found"},
                })
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "close")
            self.send_header("Mcp-Session-Id", sid)
            self.end_headers()
            self.close_connection = True
            self.wfile.write(b": connected\n\n")
            self.wfile.flush()
            while True:
                try:
                    item = q.get(timeout=SSE_KEEPALIVE)
                except queue.Empty:
                    self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
                    continue
                if item is None:
                    break
                payload = f"event: message\ndata: {json.dumps(item, separators=(',', ':'), ensure_ascii=False)}\n\n"
                self.wfile.write(payload.encode("utf-8"))
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, TimeoutError, OSError):
            pass
        finally:
            if stream_started:
                worker.end_stream()
            q.close()
            sessions.remove_sse_queue(sid, q)
            self.server._sse_sem.release()

    def do_DELETE(self):
        if not self._check_request_security(require_token=True):
            return
        try:
            path = urllib.parse.urlparse(self.path).path
        except ValueError:
            return self._send_json(400, {"error": "invalid_request"})
        matched, route_server_id = self._resolve_mcp_route(path)
        if not matched:
            return self._send_json(404, {"error": "not_found"})
        target_id = self.server.registry.resolve_id(route_server_id)
        if target_id is None:
            return self._send_json(404, {"error": "not_found"})
        sid = (self.headers.get("Mcp-Session-Id") or "").strip()
        if not sid:
            return self._send_json(400, {
                "jsonrpc": "2.0", "id": None,
                "error": {"code": -32000, "message": "Missing Mcp-Session-Id header"},
            })
        entry = self.server.registry.get_existing(target_id)
        if entry is None:
            return self._send_json(404, {
                "jsonrpc": "2.0", "id": None,
                "error": {"code": -32001, "message": "Session not found"},
            })
        _, sessions = entry
        if not sessions.delete(sid):
            return self._send_json(404, {
                "jsonrpc": "2.0", "id": None,
                "error": {"code": -32001, "message": "Session not found"},
            })
        return self._send_json(200, {"ok": True})

    def do_POST(self):
        if not self._check_request_security(require_token=True):
            return
        try:
            path = urllib.parse.urlparse(self.path).path
        except ValueError:
            return self._send_json(400, {"error": "invalid_request"})
        if path == "/internal/reload":
            raw, err = self._read_body()
            if raw is None:
                return self._send_json(err, {"error": "invalid_request_body"})
            reload_err_types = (ValueError, TypeError)
            if mcp_registry is not None:
                reload_err_types = (mcp_registry.RegistryError,) + reload_err_types
            try:
                summary = self.server.registry.reload()
            except reload_err_types as e:
                _log(f"registry reload failed: {e}", level="ERROR")
                return self._send_json(400, {"error": str(e)})
            except Exception as e:
                _log(f"registry reload error: {e}", level="ERROR")
                return self._send_json(500, {"error": str(e)})
            servers = summary["servers"] if isinstance(summary, dict) else list(self.server.registry.server_ids())
            default_server = summary["default_server"] if isinstance(summary, dict) else self.server.registry.default_server
            _log(f"reloaded registry (default={default_server}, servers={len(servers)})")
            return self._send_json(200, {
                "ok": True,
                "servers": servers,
                "default_server": default_server,
            })
        if path.startswith("/internal/"):
            return self._send_json(404, {"error": "not_found"})
        matched, route_server_id = self._resolve_mcp_route(path)
        if not matched:
            return self._send_json(404, {"error": "not_found"})
        target_id = self.server.registry.resolve_id(route_server_id)
        if target_id is None:
            return self._send_json(404, {"error": "not_found"})
        raw, err = self._read_body()
        if raw is None:
            return self._send_json(err, {
                "jsonrpc": "2.0", "id": None,
                "error": {"code": -32700, "message": "invalid or oversized request body"},
            })
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError, RecursionError):
            return self._send_json(400, {
                "jsonrpc": "2.0", "id": None,
                "error": {"code": -32700, "message": "Parse error"},
            })

        is_batch = isinstance(payload, list)
        if is_batch:
            if not payload:
                return self._send_json(400, {
                    "jsonrpc": "2.0", "id": None,
                    "error": {"code": -32600, "message": "Invalid Request"},
                })
            if len(payload) > MAX_BATCH_SIZE:
                return self._send_json(400, {
                    "jsonrpc": "2.0", "id": None,
                    "error": {
                        "code": -32600,
                        "message": f"Batch size exceeds maximum ({MAX_BATCH_SIZE})",
                    },
                })
            if not all(isinstance(m, dict) for m in payload):
                return self._send_json(400, {
                    "jsonrpc": "2.0", "id": None,
                    "error": {"code": -32600, "message": "Invalid Request"},
                })
            messages = payload
        elif isinstance(payload, dict):
            messages = [payload]
        else:
            return self._send_json(400, {
                "jsonrpc": "2.0", "id": None,
                "error": {"code": -32600, "message": "Invalid Request"},
            })

        # Single initialize creates a new virtual session bound to a pool worker.
        if (not is_batch) and messages[0].get("method") == "initialize" and ("id" in messages[0]):
            init_params = messages[0].get("params")
            if init_params is not None and not isinstance(init_params, dict):
                return self._send_json(400, {
                    "jsonrpc": "2.0", "id": messages[0].get("id"),
                    "error": {"code": -32602, "message": "Invalid params: expected object"},
                })
            entry = self.server.registry.get_or_create(target_id)
            if entry is None:
                return self._send_json(404, {"error": "not_found"})
            pool, _ = entry
            try:
                sid, init_result = pool.initialize_session(init_params)
            except Exception as e:
                _log(f"mcp[{target_id}] initialize error: {e}")
                return self._send_json(502, {
                    "jsonrpc": "2.0", "id": messages[0].get("id"),
                    "error": {"code": -32002, "message": str(e)},
                })
            return self._send_mcp_payload(
                {"jsonrpc": "2.0", "id": messages[0]["id"], "result": init_result},
                extra_headers={"Mcp-Session-Id": sid},
            )

        sid = (self.headers.get("Mcp-Session-Id") or "").strip()
        if not sid:
            return self._send_json(400, {
                "jsonrpc": "2.0", "id": None,
                "error": {"code": -32000, "message": "Missing Mcp-Session-Id header"},
            })
        entry = self.server.registry.get_existing(target_id)
        if entry is None:
            return self._send_json(404, {
                "jsonrpc": "2.0", "id": None,
                "error": {"code": -32001, "message": "Session not found"},
            })
        pool, sessions = entry
        worker_id = sessions.touch_worker(sid)
        if worker_id is None:
            return self._send_json(404, {
                "jsonrpc": "2.0", "id": None,
                "error": {"code": -32001, "message": "Session not found"},
            })
        worker = pool.worker(worker_id)

        responses = []
        for msg in messages:
            method = msg.get("method")
            if "id" not in msg:
                if isinstance(method, str) and method and method != "notifications/initialized":
                    worker.notify(msg)
                continue
            if method is None and ("result" in msg or "error" in msg):
                # Client-to-server JSON-RPC response; accept without forwarding.
                continue
            if not isinstance(method, str) or not method:
                responses.append({
                    "jsonrpc": "2.0",
                    "id": msg["id"],
                    "error": {"code": -32600, "message": "Invalid Request"},
                })
                continue
            if method == "ping":
                responses.append({"jsonrpc": "2.0", "id": msg["id"], "result": {}})
                continue
            if method == "initialize":
                init_params = msg.get("params")
                if init_params is not None and not isinstance(init_params, dict):
                    responses.append({
                        "jsonrpc": "2.0", "id": msg["id"],
                        "error": {"code": -32602, "message": "Invalid params: expected object"},
                    })
                    continue
                try:
                    _, init_result = worker.ensure_ready(init_params)
                    responses.append({"jsonrpc": "2.0", "id": msg["id"], "result": init_result})
                except Exception as e:
                    responses.append({
                        "jsonrpc": "2.0", "id": msg["id"],
                        "error": {"code": -32002, "message": str(e)},
                    })
                continue
            try:
                responses.append(worker.request(msg))
            except Exception as e:
                _log(f"mcp[{target_id}] request error ({method}): {e}")
                responses.append({
                    "jsonrpc": "2.0", "id": msg["id"],
                    "error": {"code": -32002, "message": str(e)},
                })

        if not responses:
            self.send_response(202)
            self.send_header("Mcp-Session-Id", sid)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        out = responses if is_batch else responses[0]
        return self._send_mcp_payload(out, extra_headers={"Mcp-Session-Id": sid})


def main():
    _validate_bind_host(LISTEN_HOST)
    if LOG_FILE:
        log_fh = _RotatingLogStream(LOG_FILE, max_bytes=LOG_MAX_BYTES)
        sys.stdout = log_fh
        sys.stderr = log_fh
    bridge_token = _ensure_bridge_token()
    pool_registry = PoolRegistry.from_registry()
    srv = BridgeServer(
        (LISTEN_HOST, LISTEN_PORT),
        BridgeHandler,
        bridge_token=bridge_token,
        registry=pool_registry,
    )

    shutdown_event = threading.Event()
    shutdown_triggered = False

    def _shutdown_watcher():
        shutdown_event.wait()
        _log("shutting down bridge...")
        srv.shutdown()

    threading.Thread(target=_shutdown_watcher, daemon=True).start()

    def _shutdown(*_args):
        nonlocal shutdown_triggered
        if shutdown_triggered:
            return
        shutdown_triggered = True
        shutdown_event.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, _shutdown)
        except (ValueError, OSError):
            pass

    # Pre-warm slot 0 asynchronously only for servers configured with prewarm enabled.
    threading.Thread(target=pool_registry.prewarm_configured, daemon=True).start()
    _log(
        f"listening on {LISTEN_HOST}:{LISTEN_PORT}{MCP_PATH} "
        f"(default={pool_registry.default_server}, servers={len(pool_registry.server_ids())}, "
        f"pool_size={CHILD_POOL_SIZE}, idle_ttl={CHILD_IDLE_TTL:.0f}s)"
    )
    try:
        srv.serve_forever()
    finally:
        pool_registry.stop_all()


if __name__ == "__main__":
    main()
