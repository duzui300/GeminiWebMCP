#!/usr/bin/env python3
"""Self-issued OAuth2 + Bearer auth proxy in front of DesktopCommander MCP.

Listens on 127.0.0.1:8020 (localhost only). A tunnel / reverse proxy (e.g. Tailscale
Funnel or Cloudflare Tunnel) maps the public hostname onto this proxy. Direct access to the upstream MCP (127.0.0.1:8010)
never leaves this machine.

Routes:
  /mcp                                        -> Bearer-required MCP proxy
  /.well-known/oauth-protected-resource        -> RFC 9728 metadata (public)
  /.well-known/oauth-authorization-server      -> RFC 8414 metadata (public)
  /oauth/register  (POST)                     -> Dynamic Client Registration (public)
  /oauth/authorize (GET/POST)                 -> owner-code approval (public, needs owner code)
  /oauth/token     (POST)                     -> authorization_code / refresh_token
                                               (public, needs client creds/code)
  /healthz                                      -> liveness (localhost)

Secrets live in ~/.config/mcp-auth-proxy/ (0700):
  master_bearer  (0600) - long-lived token accepted on /mcp (scripts/curl)
  owner_code     (0600) - password typed into the approve page (editable:
                           replace the file content with your own password)
  cookie_secret  (0600) - HMAC key for the owner login cookie
  store.json     (0600) - clients, auth codes, access/refresh tokens

Usability defaults (tuned so MCP clients such as Gemini stay connected):
  * Access tokens live 30 days (MCP_ACCESS_TTL, seconds).
  * Refresh tokens never expire and are NOT rotated by default, so a client
    that retries a refresh with the same token keeps working
    (set MCP_REFRESH_ROTATE=1 to restore rotation, MCP_REFRESH_TTL to
    give refresh tokens a finite lifetime in seconds).
  * After one successful owner_code approval the browser gets a signed
    30-day login cookie (MCP_OWNER_COOKIE_TTL); later approvals are a single
    click, but ONLY for clients whose redirect_uri host is in
    MCP_TRUSTED_REDIRECT_HOSTS (default: oauth-redirect.googleusercontent.com,gemini.google.com,chatgpt.com). Any other
    redirect target always needs owner_code (client registration is open).
Stdlib only. No third-party dependencies.
"""
import base64
import collections
import contextlib
import copy
import datetime
import hashlib
import hmac
import html as _htmlmod
import http.client
import ipaddress
import json
import math
import os
import re
import secrets
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

try:
    import fcntl as _fcntl
except ImportError:
    _fcntl = None

try:
    import msvcrt as _msvcrt
except ImportError:
    _msvcrt = None

try:
    import registry as _registry_mod
except ImportError:
    try:
        from . import registry as _registry_mod
    except ImportError:
        _registry_mod = None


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


LISTEN_HOST = os.environ.get("MCP_PROXY_HOST", "127.0.0.1").strip() or "127.0.0.1"
LISTEN_PORT = _env_int("MCP_PROXY_PORT", 8020, minimum=1, maximum=65535)
UPSTREAM_HOST = os.environ.get("MCP_UPSTREAM_HOST", "127.0.0.1").strip() or "127.0.0.1"
UPSTREAM_PORT = _env_int("MCP_UPSTREAM_PORT", 8010, minimum=1, maximum=65535)
_raw_upstream_path = os.environ.get("MCP_UPSTREAM_PATH", "/mcp").strip() or "/mcp"
UPSTREAM_PATH = _raw_upstream_path if _raw_upstream_path.startswith("/") else "/" + _raw_upstream_path
ALLOW_REMOTE = os.environ.get("MCP_ALLOW_REMOTE", "0") == "1"
LOG_FILE = os.environ.get("MCP_LOG_FILE", "").strip()
LOG_MAX_BYTES = _env_int("MCP_LOG_MAX_BYTES", 10 * 1024 * 1024, minimum=1024)

CONF_DIR = os.path.expanduser(os.environ.get(
    "MCP_PROXY_CONF", "~/.config/mcp-auth-proxy"))
MASTER_BEARER_FILE = os.path.join(CONF_DIR, "master_bearer")
OWNER_CODE_FILE = os.path.join(CONF_DIR, "owner_code")
COOKIE_SECRET_FILE = os.path.join(CONF_DIR, "cookie_secret")
BRIDGE_TOKEN_FILE = (
    os.environ.get("MCP_BRIDGE_TOKEN_FILE", "").strip()
    or os.path.join(CONF_DIR, "bridge_token")
)
STORE_FILE = os.path.join(CONF_DIR, "store.json")
REGISTRY_FILE = os.path.expanduser(
    os.environ.get("MCP_REGISTRY_FILE", "").strip()
    or os.path.join(CONF_DIR, "mcp_servers.json")
)

PUBLIC_HOST = (
    os.environ.get("MCP_PUBLIC_HOST", "mcp.example.com").strip() or "mcp.example.com"
).lower().rstrip(".")
PUBLIC_BASE = f"https://{PUBLIC_HOST}"
RESOURCE_URL = f"{PUBLIC_BASE}/mcp"
SCOPES = ["mcp:read", "mcp:write"]
MCP_READ_ONLY_METHODS = frozenset({
    "initialize",
    "notifications/initialized",
    "ping",
    "tools/list",
    "resources/list",
    "resources/read",
    "resources/templates/list",
    "prompts/list",
    "prompts/get",
    "completion/complete",
})

ACCESS_TTL = _env_int("MCP_ACCESS_TTL", 30 * 86400, minimum=60)  # 30 days
REFRESH_TTL = _env_int("MCP_REFRESH_TTL", 0, minimum=0)  # 0 = never expires
REFRESH_ROTATE = os.environ.get("MCP_REFRESH_ROTATE", "0") == "1"
CODE_TTL = 600             # 10 minutes
PENDING_TTL = CODE_TTL     # 10 minutes
MAX_PENDING_REQUESTS = _env_int("MCP_MAX_PENDING_REQUESTS", 100, minimum=10)
CSRF_TTL = 900             # 15 minutes
# One-click (cookie-only) approval is allowed ONLY when the client's redirect_uri
# host is on this list (exact host match, comma separated). Dynamic client
# registration is open to anyone, so any other redirect target must be approved
# by typing owner_code every time (an attacker-registered client could otherwise
# get a one-click approval from a logged-in owner).
TRUSTED_REDIRECT_HOSTS = {
    h.strip().lower() for h in os.environ.get(
        "MCP_TRUSTED_REDIRECT_HOSTS",
        "oauth-redirect.googleusercontent.com,gemini.google.com,chatgpt.com",
    ).split(",") if h.strip()}
OWNER_COOKIE_NAME = "mcp_owner"
OWNER_COOKIE_TTL = _env_int("MCP_OWNER_COOKIE_TTL", 30 * 86400, minimum=60)

# Abuse / brute-force protection
AUTH_FAIL_WINDOW = _env_int("MCP_AUTH_FAIL_WINDOW", 300, minimum=1)
AUTH_FAIL_MAX = _env_int("MCP_AUTH_FAIL_MAX", 5, minimum=1)
AUTH_FAIL_DELAY = _env_float("MCP_AUTH_FAIL_DELAY", 0.0, minimum=0.0)
DCR_WINDOW = _env_int("MCP_DCR_WINDOW", 3600, minimum=1)
DCR_MAX_PER_WINDOW = _env_int("MCP_DCR_MAX_PER_WINDOW", 30, minimum=1)
DCR_GLOBAL_MAX_PER_WINDOW = _env_int(
    "MCP_DCR_GLOBAL_MAX_PER_WINDOW", max(DCR_MAX_PER_WINDOW * 4, 120), minimum=1
)
DCR_MAX_CLIENTS = _env_int("MCP_DCR_MAX_CLIENTS", 200, minimum=1)
DCR_MAX_REDIRECT_URIS = _env_int("MCP_DCR_MAX_REDIRECT_URIS", 10, minimum=1)
DCR_MAX_REDIRECT_URI_LEN = _env_int("MCP_DCR_MAX_REDIRECT_URI_LEN", 2048, minimum=64)
MAX_ACCESS_PER_CLIENT = _env_int("MCP_MAX_ACCESS_PER_CLIENT", 5, minimum=1)
MAX_REFRESH_PER_CLIENT = _env_int("MCP_MAX_REFRESH_PER_CLIENT", 5, minimum=1)
MAX_BODY_BYTES = _env_int("MCP_MAX_BODY_BYTES", 4 * 1024 * 1024, minimum=1024)
FORM_MAX_BYTES = _env_int("MCP_FORM_MAX_BYTES", 65536, minimum=1024)
MAX_CONNECTIONS = _env_int("MCP_MAX_CONNECTIONS", 64, minimum=4)
CLIENT_IP_HEADER = os.environ.get("MCP_CLIENT_IP_HEADER", "").strip()
CLIENT_SOCKET_TIMEOUT = _env_float("MCP_CLIENT_TIMEOUT", 30.0, minimum=0.0)
# Keep this above the bridge's MCP_RPC_TIMEOUT (default 120s) so the outer
# proxy does not time out before the bridge can return its JSON-RPC timeout.
UPSTREAM_TIMEOUT = _env_float("MCP_UPSTREAM_TIMEOUT", 135.0, minimum=1.0)
UPSTREAM_SSE_TIMEOUT = _env_float("MCP_UPSTREAM_SSE_TIMEOUT", 600.0, minimum=1.0)

_HEX_CHUNK_RE = re.compile(rb"^[0-9a-fA-F]{1,8}$")
_RATE_MAX_BUCKETS = 1024
_rate_lock = threading.Lock()
_auth_fails_by_ip = {}  # source_ip -> [monotonic timestamps]
_dcr_times_by_ip = {}   # source_ip -> [monotonic timestamps]
_dcr_times_global = []  # monotonic timestamps across all sources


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
            f"Refusing to bind proxy to non-loopback host {host!r}; "
            "set MCP_ALLOW_REMOTE=1 to override."
        )


def _host_header_hostname(host_header):
    if not host_header or not isinstance(host_header, str):
        return ""
    raw = host_header.strip()
    if not raw or any(c.isspace() for c in raw):
        return ""
    try:
        parsed = urllib.parse.urlsplit(f"http://{raw}")
        _ = parsed.port
    except ValueError:
        return ""
    if parsed.path or parsed.query or parsed.fragment or parsed.username is not None:
        return ""
    return (parsed.hostname or "").lower().rstrip(".")


def _valid_host(handler):
    hosts = handler.headers.get_all("Host") or []
    if len(hosts) != 1:
        return False
    host = _host_header_hostname(hosts[0])
    if not host:
        return False
    pub_host = _host_header_hostname(PUBLIC_HOST) or PUBLIC_HOST.lower().rstrip(".")
    if host == pub_host:
        return True
    return _is_loopback_bind(host)


def _valid_authorize_origin(handler):
    origins = handler.headers.get_all("Origin") or []
    if len(origins) > 1:
        return False
    origin = (origins[0] if origins else "").strip()
    if not origin:
        return True
    if origin.lower() == "null":
        return False
    try:
        u = urllib.parse.urlsplit(origin)
        _ = u.port
    except ValueError:
        return False
    host = (u.hostname or "").lower().rstrip(".")
    if not host:
        return False
    pub_host = _host_header_hostname(PUBLIC_HOST) or PUBLIC_HOST.lower().rstrip(".")
    if u.scheme == "https" and host == pub_host:
        return True
    if u.scheme in ("http", "https") and _is_loopback_bind(host):
        return True
    return False


def _valid_machine_origin(handler):
    """Return True for no Origin or exactly https://PUBLIC_HOST.

    /oauth/register and /oauth/token are machine-to-machine endpoints.
    Reject browser Origins, including loopback, so a malicious page cannot
    drive-by register clients or spend the global DCR budget.
    """
    origins = handler.headers.get_all("Origin") or []
    if len(origins) > 1:
        return False
    origin = (origins[0] if origins else "").strip()
    if not origin:
        return True
    if origin.lower() == "null":
        return False
    return origin.rstrip("/").lower() == PUBLIC_BASE.lower()


def _client_ip(handler):
    peer = ""
    if getattr(handler, "client_address", None):
        peer = str(handler.client_address[0] or "").strip()
    if _is_loopback_bind(peer):
        if CLIENT_IP_HEADER:
            hdr_val = (handler.headers.get(CLIENT_IP_HEADER) or "").strip()
            if hdr_val:
                return hdr_val.split(",")[0].strip()[:64]
        xff_headers = handler.headers.get_all("X-Forwarded-For") or []
        parts = [
            p.strip()
            for hdr in xff_headers
            for p in hdr.split(",")
            if p.strip()
        ]
        if parts:
            return parts[-1][:64]
    return peer or "unknown"


def _get_bridge_token():
    env_tok = os.environ.get("MCP_BRIDGE_TOKEN", "").strip()
    if env_tok:
        return env_tok
    try:
        return _read_secret(BRIDGE_TOKEN_FILE)
    except FileNotFoundError:
        return ""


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


def _ct_eq(a, b):
    """Constant-time equality for str/bytes. hmac.compare_digest() raises
    TypeError on non-ASCII str, which would crash the handler (and make a
    non-ASCII owner_code unusable), so compare UTF-8 bytes instead."""
    if not isinstance(a, (str, bytes)) or not isinstance(b, (str, bytes)):
        return False
    if isinstance(a, str):
        a = a.encode("utf-8", "surrogatepass")
    if isinstance(b, str):
        b = b.encode("utf-8", "surrogatepass")
    return hmac.compare_digest(a, b)


def _csrf_binding(cookie_val):
    if not cookie_val:
        return ""
    return hashlib.sha256(cookie_val.encode("utf-8")).hexdigest()


def _csrf_token(cookie_val, client_id, redirect_uri, resource=None, scope=""):
    exp = int(time.time()) + CSRF_TTL
    nonce = secrets.token_urlsafe(16)
    key = _read_secret(COOKIE_SECRET_FILE).encode("utf-8")
    canon_resource = RESOURCE_URL if resource is None else resource
    payload = json.dumps(
        [
            "csrf-v3",
            exp,
            nonce,
            _csrf_binding(cookie_val),
            client_id,
            redirect_uri,
            canon_resource,
            scope or "",
        ],
        separators=(",", ":"), ensure_ascii=True,
    ).encode("utf-8")
    sig = hmac.new(key, payload, hashlib.sha256).hexdigest()
    return f"{exp}.{nonce}.{sig}"


def _valid_csrf_token(token, cookie_val, client_id, redirect_uri, resource=None, scope=""):
    if not token:
        return False
    parts = token.split(".")
    if len(parts) != 3:
        return False
    exp_s, nonce, sig = parts
    try:
        exp = int(exp_s)
    except ValueError:
        return False
    if exp < time.time() or not nonce or not sig:
        return False
    try:
        key = _read_secret(COOKIE_SECRET_FILE).encode("utf-8")
    except FileNotFoundError:
        return False
    canon_resource = RESOURCE_URL if resource is None else resource
    payload = json.dumps(
        [
            "csrf-v3",
            exp,
            nonce,
            _csrf_binding(cookie_val),
            client_id,
            redirect_uri,
            canon_resource,
            scope or "",
        ],
        separators=(",", ":"), ensure_ascii=True,
    ).encode("utf-8")
    expect = hmac.new(key, payload, hashlib.sha256).hexdigest()
    return _ct_eq(sig, expect)


def _prune_rate_buckets(buckets, cutoff):
    empty = []
    for k, times in buckets.items():
        fresh = [t for t in times if t >= cutoff]
        if fresh:
            buckets[k] = fresh
        else:
            empty.append(k)
    for k in empty:
        del buckets[k]
    while len(buckets) > _RATE_MAX_BUCKETS:
        oldest_key = min(buckets.items(), key=lambda kv: kv[1][-1])[0]
        del buckets[oldest_key]


def _auth_rate_limited(source_ip="default"):
    now = time.monotonic()
    cutoff = now - AUTH_FAIL_WINDOW
    with _rate_lock:
        _prune_rate_buckets(_auth_fails_by_ip, cutoff)
        fails = _auth_fails_by_ip.get(source_ip, [])
        if len(fails) >= AUTH_FAIL_MAX:
            retry_after = max(1, int(fails[0] + AUTH_FAIL_WINDOW - now))
            return True, retry_after
    return False, 0


def _record_auth_fail(source_ip="default"):
    now = time.monotonic()
    cutoff = now - AUTH_FAIL_WINDOW
    with _rate_lock:
        _prune_rate_buckets(_auth_fails_by_ip, cutoff)
        bucket = _auth_fails_by_ip.setdefault(source_ip, [])
        bucket.append(now)


def _clear_auth_fails(source_ip="default"):
    with _rate_lock:
        _auth_fails_by_ip.pop(source_ip, None)


def _check_dcr_rate(source_ip="default"):
    now = time.monotonic()
    cutoff = now - DCR_WINDOW
    with _rate_lock:
        _dcr_times_global[:] = [t for t in _dcr_times_global if t >= cutoff]
        if len(_dcr_times_global) >= DCR_GLOBAL_MAX_PER_WINDOW:
            retry_after = max(1, int(_dcr_times_global[0] + DCR_WINDOW - now))
            return False, retry_after
        _prune_rate_buckets(_dcr_times_by_ip, cutoff)
        bucket = _dcr_times_by_ip.get(source_ip, [])
        if len(bucket) >= DCR_MAX_PER_WINDOW:
            retry_after = max(1, int(bucket[0] + DCR_WINDOW - now))
            return False, retry_after
        _dcr_times_by_ip.setdefault(source_ip, []).append(now)
        _dcr_times_global.append(now)
    return True, 0


def _refresh_exp():
    if REFRESH_TTL > 0:
        return time.time() + REFRESH_TTL
    return time.time() + 100 * 365 * 86400  # effectively never


def _owner_cookie_value():
    exp = int(time.time()) + OWNER_COOKIE_TTL
    key = _read_secret(COOKIE_SECRET_FILE).encode("utf-8")
    sig = hmac.new(key, f"owner:{exp}".encode("ascii"), hashlib.sha256).hexdigest()
    return f"{exp}.{sig}"


def _get_valid_owner_cookie(handler):
    headers = handler.headers.get_all("Cookie") or []
    try:
        key = _read_secret(COOKIE_SECRET_FILE).encode("utf-8")
    except FileNotFoundError:
        return None
    if not key:
        return None
    now = time.time()
    for raw in headers:
        for part in raw.split(";"):
            part = part.strip()
            if not part.startswith(OWNER_COOKIE_NAME + "="):
                continue
            val = part[len(OWNER_COOKIE_NAME) + 1:]
            exp_s, sep, sig = val.partition(".")
            if not sep or not sig:
                continue
            try:
                exp = int(exp_s)
            except ValueError:
                continue
            if exp < now:
                continue
            expect = hmac.new(key, f"owner:{exp}".encode("ascii"),
                              hashlib.sha256).hexdigest()
            if _ct_eq(sig, expect):
                return val
    return None


def _valid_owner_cookie(handler):
    return _get_valid_owner_cookie(handler) is not None

HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailer", "transfer-encoding", "upgrade", "host", "content-length",
}
RESPONSE_HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailer", "transfer-encoding", "upgrade",
}

_lock = threading.Lock()
_store_cache = None
_store_sig = None

_store_path_locks_guard = threading.Lock()
_store_path_locks = {}
_store_lock_tls = threading.local()

LOG_RING_MAX_ENTRIES = 500
LOG_RING_MAX_LINE_LEN = 2048
_log_ring_lock = threading.Lock()
_log_ring = collections.deque(maxlen=LOG_RING_MAX_ENTRIES)
_log_seq = 0
_LOG_REDACT_TOKENS = (
    "bearer",
    "basic ",
    "code=",
    "code%3d",
    "secret",
    "token=",
    "code_verifier=",
    "mcp_at_",
    "mcp_rt_",
    "mcp_code_",
)


class StoreCorruptError(RuntimeError):
    """Raised when store.json exists but cannot be parsed as a JSON object."""


_RegistryError = (
    _registry_mod.RegistryError if _registry_mod is not None else RuntimeError
)
_SERVER_ID_RE = (
    _registry_mod.SERVER_ID_RE
    if _registry_mod is not None
    else re.compile(r"\A[a-z0-9][a-z0-9_-]{0,63}\Z")
)
_RESERVED_SERVER_IDS = (
    _registry_mod.RESERVED_SERVER_IDS
    if _registry_mod is not None
    else frozenset({
        ".", "..", ".well-known", "well-known", "healthz", "oauth", "mcp",
        "approve", "register", "authorize", "token", "admin", "metrics", "status",
    })
)


class _FallbackAuthConfig:
    __slots__ = ("scopes",)

    def __init__(self, scopes):
        self.scopes = tuple(scopes)


class _FallbackServerSpec:
    __slots__ = ("id", "enabled", "auth", "synthetic")

    def __init__(self, server_id, scopes):
        self.id = server_id
        self.enabled = True
        self.auth = _FallbackAuthConfig(scopes)
        self.synthetic = True


class _FallbackRegistrySnapshot:
    """Single-server fallback snapshot used when registry.py is unavailable."""

    def __init__(self):
        self.default_server = "default"
        self.synthetic = True
        self._default_spec = _FallbackServerSpec("default", SCOPES)
        self.servers = {"default": self._default_spec}

    def get_server(self, server_id, *, enabled_only=False):
        spec = self.servers.get(server_id)
        if spec is None or (enabled_only and not spec.enabled):
            return None
        return spec

    def get_default_server(self):
        return self._default_spec

    def list_enabled_servers(self):
        return (self._default_spec,)


class _McpRoute:
    __slots__ = ("server_id", "is_default", "resource", "metadata_url", "upstream_path", "scopes")

    def __init__(self, server_id, is_default, resource, metadata_url, upstream_path, scopes):
        self.server_id = server_id
        self.is_default = is_default
        self.resource = resource
        self.metadata_url = metadata_url
        self.upstream_path = upstream_path
        self.scopes = tuple(scopes)


def _is_valid_server_id(server_id):
    if not isinstance(server_id, str) or not server_id:
        return False
    if server_id in _RESERVED_SERVER_IDS or server_id.lower() in _RESERVED_SERVER_IDS:
        return False
    return bool(_SERVER_ID_RE.match(server_id))


def _load_registry_readonly():
    if _registry_mod is not None:
        return _registry_mod.load_registry(path=REGISTRY_FILE)
    return _FallbackRegistrySnapshot()


def _resolve_mcp_route(path):
    """Resolve /mcp or /mcp/<id> to an _McpRoute, or None if invalid/unknown/disabled."""
    if path == "/mcp":
        snap = _load_registry_readonly()
        spec = snap.get_default_server()
        upstream_path = (
            UPSTREAM_PATH
            if (snap.synthetic or UPSTREAM_PATH != "/mcp")
            else f"/mcp/{spec.id}"
        )
        return _McpRoute(
            server_id=spec.id,
            is_default=True,
            resource=RESOURCE_URL,
            metadata_url=f"{PUBLIC_BASE}/.well-known/oauth-protected-resource",
            upstream_path=upstream_path,
            scopes=spec.auth.scopes,
        )
    if path.startswith("/mcp/"):
        server_id = path[len("/mcp/"):]
        if not _is_valid_server_id(server_id):
            return None
        snap = _load_registry_readonly()
        spec = snap.get_server(server_id, enabled_only=True)
        if spec is None:
            return None
        return _McpRoute(
            server_id=spec.id,
            is_default=False,
            resource=f"{PUBLIC_BASE}/mcp/{spec.id}",
            metadata_url=f"{PUBLIC_BASE}/.well-known/oauth-protected-resource/mcp/{spec.id}",
            upstream_path=f"/mcp/{spec.id}",
            scopes=spec.auth.scopes,
        )
    return None


def _resolve_protected_resource_route(path):
    """Resolve RFC 9728 protected-resource metadata paths to an _McpRoute, or None."""
    if path in (
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-protected-resource/mcp",
    ):
        return _resolve_mcp_route("/mcp")
    prefix = "/.well-known/oauth-protected-resource/mcp/"
    if path.startswith(prefix):
        server_id = path[len(prefix):]
        return _resolve_mcp_route(f"/mcp/{server_id}")
    return None


def _resolve_target_resource(raw_resource):
    """Validate and normalize an RFC 8707 resource indicator to an _McpRoute, or None."""
    if raw_resource is None or raw_resource == "":
        return _resolve_mcp_route("/mcp")
    if not isinstance(raw_resource, str):
        return None
    cleaned = raw_resource.strip()
    if not cleaned:
        return _resolve_mcp_route("/mcp")
    try:
        u = urllib.parse.urlsplit(cleaned)
        _ = u.port
    except ValueError:
        return None
    if (
        u.scheme.lower() != "https"
        or u.query
        or u.fragment
        or u.username is not None
        or u.password is not None
    ):
        return None
    pub = urllib.parse.urlsplit(PUBLIC_BASE)
    if u.netloc.lower() != pub.netloc.lower():
        return None
    norm_path = u.path.rstrip("/")
    if norm_path in ("", "/mcp"):
        return _resolve_mcp_route("/mcp")
    if norm_path.startswith("/mcp/"):
        return _resolve_mcp_route(norm_path)
    return None


def _all_supported_scopes():
    scopes = list(SCOPES)
    seen = set(scopes)
    try:
        snap = _load_registry_readonly()
        for spec in snap.list_enabled_servers():
            for s in spec.auth.scopes:
                if s not in seen:
                    seen.add(s)
                    scopes.append(s)
    except _RegistryError:
        pass
    return scopes


def _record_resource(rec):
    """Return canonical resource for a store.json record; legacy records map strictly to /mcp."""
    raw = rec.get("resource") if isinstance(rec, dict) else None
    if not raw or not isinstance(raw, str):
        return RESOURCE_URL
    return raw.rstrip("/")


def _read_secret(path):
    with open(path, "r", encoding="utf-8") as f:
        return f.read().strip()


def _new_id(prefix, nbytes=24):
    return f"{prefix}_{secrets.token_urlsafe(nbytes)}"


def _empty_store():
    return {"clients": {}, "codes": {}, "access": {}, "refresh": {}, "pending": {}}


def _get_store_path_rlock(lock_path):
    with _store_path_locks_guard:
        rlock = _store_path_locks.get(lock_path)
        if rlock is None:
            rlock = threading.RLock()
            _store_path_locks[lock_path] = rlock
        return rlock


def _acquire_os_file_lock(fd):
    if _fcntl is not None:
        _fcntl.flock(fd, _fcntl.LOCK_EX)
        return
    if _msvcrt is not None:
        deadline = time.monotonic() + 30.0
        while True:
            try:
                os.lseek(fd, 0, os.SEEK_SET)
                _msvcrt.locking(fd, _msvcrt.LK_NBLCK, 1)
                return
            except OSError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.01)


def _release_os_file_lock(fd):
    if _fcntl is not None:
        try:
            _fcntl.flock(fd, _fcntl.LOCK_UN)
        except OSError:
            pass
        return
    if _msvcrt is not None:
        try:
            os.lseek(fd, 0, os.SEEK_SET)
            _msvcrt.locking(fd, _msvcrt.LK_UNLCK, 1)
        except OSError:
            pass


@contextlib.contextmanager
def store_file_lock(conf_dir=None):
    """Cross-process advisory file lock for store.json (re-entrant per thread)."""
    base_dir = (
        os.path.abspath(conf_dir)
        if conf_dir is not None
        else os.path.dirname(os.path.abspath(STORE_FILE))
    )
    os.makedirs(base_dir, mode=0o700, exist_ok=True)
    try:
        os.chmod(base_dir, 0o700)
    except OSError:
        pass
    lock_path = os.path.abspath(os.path.join(base_dir, "store.json.lock"))
    depths = getattr(_store_lock_tls, "depths", None)
    if depths is None:
        depths = {}
        _store_lock_tls.depths = depths

    rlock = _get_store_path_rlock(lock_path)
    with rlock:
        current_depth = depths.get(lock_path, 0)
        if current_depth > 0:
            depths[lock_path] = current_depth + 1
            try:
                yield
            finally:
                depths[lock_path] = current_depth
            return

        fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            try:
                os.chmod(lock_path, 0o600)
            except OSError:
                pass
            _acquire_os_file_lock(fd)
            depths[lock_path] = 1
            try:
                yield
            finally:
                depths.pop(lock_path, None)
                _release_os_file_lock(fd)
        finally:
            try:
                os.close(fd)
            except OSError:
                pass


def _load_store_readonly():
    global _store_cache, _store_sig
    try:
        st = os.stat(STORE_FILE)
    except FileNotFoundError:
        _store_cache = _empty_store()
        _store_sig = None
        return _store_cache
    sig = (st.st_mtime_ns, st.st_size, st.st_ino)
    if _store_cache is not None and _store_sig == sig:
        return _store_cache
    try:
        with open(STORE_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
    except json.JSONDecodeError as e:
        raise StoreCorruptError(f"corrupt store.json: {e}") from e
    if not isinstance(data, dict):
        raise StoreCorruptError("corrupt store.json: root is not a JSON object")
    for bucket in ("clients", "codes", "access", "refresh", "pending"):
        val = data.setdefault(bucket, {})
        if not isinstance(val, dict):
            raise StoreCorruptError(f"corrupt store.json: bucket '{bucket}' is not an object")
    _store_cache = data
    _store_sig = sig
    return _store_cache


def _load_store():
    return copy.deepcopy(_load_store_readonly())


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
                return existing, False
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
        return tok, True
    tok = gen()
    tmp = f"{path}.tmp.{os.getpid()}.{threading.get_ident()}"
    _write_secret_file(tmp, tok)
    os.replace(tmp, path)
    with open(path, "r", encoding="utf-8") as f:
        return (f.read().strip() or tok), True


def _save_store(data):
    global _store_cache, _store_sig
    store_dir = os.path.dirname(os.path.abspath(STORE_FILE))
    with store_file_lock(store_dir):
        tmp = (
            f"{STORE_FILE}.{os.getpid()}.{threading.get_ident()}"
            f".{secrets.token_hex(6)}.tmp"
        )
        try:
            _write_secret_file(tmp, json.dumps(data))
            last_exc = None
            for attempt in range(5):
                try:
                    os.replace(tmp, STORE_FILE)
                    break
                except OSError as e:
                    last_exc = e
                    if attempt < 4:
                        time.sleep(0.05)
            else:
                raise last_exc
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        _store_cache = copy.deepcopy(data)
        try:
            st = os.stat(STORE_FILE)
            _store_sig = (st.st_mtime_ns, st.st_size, st.st_ino)
        except OSError:
            _store_sig = None


def _purge_expired(data):
    now = time.time()
    changed = False
    for bucket in ("codes", "access", "refresh"):
        bucket_map = data.setdefault(bucket, {})
        for k in [
            k for k, v in bucket_map.items()
            if not v.get("non_expiring") and v.get("exp", 0) < now
        ]:
            del bucket_map[k]
            changed = True
    pending_map = data.setdefault("pending", {})
    for k in [
        k for k, v in pending_map.items()
        if v.get("expires_at", 0) < now
    ]:
        del pending_map[k]
        changed = True
    return changed


def _valid_redirect(uri):
    if not isinstance(uri, str) or not uri or len(uri) > DCR_MAX_REDIRECT_URI_LEN:
        return False
    if any(c in uri for c in ("#", "\\", ";", ",", "'", '"')):
        return False
    if any(c.isspace() or ord(c) < 0x20 or ord(c) == 0x7f for c in uri):
        return False
    try:
        u = urllib.parse.urlsplit(uri)
        _ = u.port
    except ValueError:
        return False
    if u.fragment or u.username is not None or u.password is not None:
        return False
    if u.scheme == "https" and u.hostname:
        return True
    if u.scheme == "http" and u.hostname in ("localhost", "127.0.0.1", "::1"):
        return True
    return False


def _normalize_scope(scope_str, allowed_scopes=None):
    if not isinstance(scope_str, str) or not scope_str:
        return None
    if any(c in "\r\n\t\v\f" or ord(c) < 0x20 or ord(c) == 0x7f for c in scope_str):
        return None
    allowed = set(SCOPES) if allowed_scopes is None else set(allowed_scopes)
    tokens = []
    seen = set()
    for t in scope_str.split(" "):
        if not t:
            continue
        if t not in allowed:
            return None
        if t not in seen:
            seen.add(t)
            tokens.append(t)
    if not tokens:
        return None
    return " ".join(tokens)


def _valid_scope(scope_str, allowed_scopes=None):
    return _normalize_scope(scope_str, allowed_scopes=allowed_scopes) is not None


def _redirect_host(uri):
    try:
        return (urllib.parse.urlsplit(uri).hostname or "").lower()
    except ValueError:
        return ""


def _redirect_trusted(uri):
    return _redirect_host(uri) in TRUSTED_REDIRECT_HOSTS


def _s256(verifier):
    digest = hashlib.sha256(verifier.encode("ascii", errors="strict")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _bearer_from_headers(headers):
    auth = headers.get("Authorization", "")
    if not auth.lower().startswith("bearer "):
        return None
    return auth[7:].strip() or None


def _parse_scopes(scope_str, allowed_scopes=None):
    if not isinstance(scope_str, str):
        return set()
    allowed = set(SCOPES) if allowed_scopes is None else set(allowed_scopes)
    return {t for t in scope_str.split(" ") if t in allowed}


def _check_mcp_auth(handler, expected_resource=None, allowed_scopes=None):
    """Return (ok, client_id_or_master, scopes_set)."""
    token = _bearer_from_headers(handler.headers)
    if not token:
        return False, None, set()
    target_resource = (
        RESOURCE_URL if expected_resource is None else expected_resource.rstrip("/")
    )
    try:
        master = _read_secret(MASTER_BEARER_FILE)
    except FileNotFoundError:
        master = ""
    if master and _ct_eq(token, master):
        master_scopes = set(SCOPES)
        if allowed_scopes:
            master_scopes |= set(allowed_scopes)
        return True, "master", master_scopes
    with _lock:
        data = _load_store_readonly()
        rec = data["access"].get(token)
        if rec and rec.get("exp", 0) >= time.time():
            if _record_resource(rec) != target_resource:
                return False, None, set()
            return (
                True,
                rec.get("client_id", "?"),
                _parse_scopes(rec.get("scope", ""), allowed_scopes=allowed_scopes),
            )
    return False, None, set()


def _mcp_scope_error(method, body_bytes, scopes, headers=None, allowed_scopes=None):
    """Return required scope string if scopes are insufficient, else None."""
    if allowed_scopes is not None:
        allowed_set = set(allowed_scopes)
        if not (allowed_set & {"mcp:read", "mcp:write"}):
            if not (scopes & allowed_set):
                return allowed_scopes[0] if allowed_scopes else "mcp:read"
            return None
    if not scopes or not (scopes & {"mcp:read", "mcp:write"}):
        return "mcp:read"
    if method in ("GET", "HEAD"):
        return None
    if method != "POST":
        return None if "mcp:write" in scopes else "mcp:write"
    if "mcp:write" in scopes:
        return None
    if headers is not None:
        if hasattr(headers, "get_all"):
            ce_vals = headers.get_all("Content-Encoding") or []
        else:
            ce_vals = [
                v for k, v in headers.items()
                if isinstance(k, str) and k.lower() == "content-encoding"
            ]
        encodings = [
            tok.strip().lower()
            for hdr in ce_vals
            for tok in str(hdr).split(",")
            if tok.strip()
        ]
        if any(enc != "identity" for enc in encodings):
            return "mcp:write"
    if not body_bytes:
        return None
    try:
        payload = json.loads(body_bytes.decode("utf-8-sig"))
    except (ValueError, UnicodeDecodeError, RecursionError):
        return "mcp:write"
    if isinstance(payload, dict):
        messages = [payload]
    elif isinstance(payload, list):
        messages = payload
    else:
        return "mcp:write"
    for msg in messages:
        if not isinstance(msg, dict):
            return "mcp:write"
        if "method" not in msg:
            continue
        rpc_method = msg["method"]
        if not isinstance(rpc_method, str) or rpc_method not in MCP_READ_ONLY_METHODS:
            return "mcp:write"
    return None


def _sanitize_log_message(raw_msg, max_len=LOG_RING_MAX_LINE_LEN):
    text = str(raw_msg)
    escaped = "".join(
        f"\\x{ord(c):02x}" if (ord(c) < 0x20 or 0x7f <= ord(c) <= 0x9f)
        else (f"\\u{ord(c):04x}" if c in "\u2028\u2029" else c)
        for c in text
    )
    low = escaped.lower()
    if any(tok in low for tok in _LOG_REDACT_TOKENS):
        escaped = "[redacted]"
    if len(escaped) > max_len:
        escaped = escaped[:max_len]
    return escaped


def _append_log_ring(message, level="INFO"):
    global _log_seq
    ts_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    with _log_ring_lock:
        _log_seq += 1
        entry = {
            "seq": _log_seq,
            "ts": ts_iso,
            "service": "proxy",
            "level": str(level or "INFO").upper(),
            "message": message,
        }
        _log_ring.append(entry)
        return entry


def _get_log_entries(after=0, limit=100):
    with _log_ring_lock:
        entries = [e for e in _log_ring if e["seq"] > after]
        if limit is not None:
            entries = entries[:limit]
        next_seq = entries[-1]["seq"] if entries else _log_seq
        return {"entries": entries, "next_seq": next_seq}


def _log(msg, level="INFO", record_ring=True):
    sanitized = _sanitize_log_message(msg)
    if record_ring:
        _append_log_ring(sanitized, level=level)
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    print(f"{ts} {sanitized}", flush=True)


def _token_id(kind, raw_token):
    prefix = "at" if kind == "access" else "rt"
    digest = hashlib.sha256(str(raw_token).encode("utf-8")).hexdigest()[:24]
    return f"{prefix}_{digest}"


def _token_preview(raw_token):
    tok = str(raw_token or "")
    if len(tok) > 16:
        return f"{tok[:10]}...{tok[-4:]}"
    if len(tok) > 6:
        return f"{tok[:4]}..."
    return "***"


_TUNNEL_FORWARD_HEADERS = (
    "X-Forwarded-Host",
    "X-Forwarded-For",
    "CF-Connecting-IP",
    "Forwarded",
)


def _check_internal_admin_request(handler):
    """Enforce strict loopback-only + X-Bridge-Token guard for /internal/* routes.

    Returns (status_code, error_payload) on rejection, or None if allowed.
    """
    if getattr(handler, "client_address", None):
        peer = str(handler.client_address[0] or "").strip()
        if peer and not _is_loopback_bind(peer):
            return 404, {"error": "not_found"}
    hosts = handler.headers.get_all("Host") or []
    if len(hosts) != 1:
        return 404, {"error": "not_found"}
    host = _host_header_hostname(hosts[0])
    if not host or not _is_loopback_bind(host):
        return 404, {"error": "not_found"}
    for hdr_name in _TUNNEL_FORWARD_HEADERS:
        if handler.headers.get_all(hdr_name):
            return 404, {"error": "not_found"}
    if CLIENT_IP_HEADER and handler.headers.get_all(CLIENT_IP_HEADER):
        return 404, {"error": "not_found"}
    origins = handler.headers.get_all("Origin") or []
    if origins:
        return 403, {"error": "forbidden_origin"}
    expected = _get_bridge_token()
    tok_vals = handler.headers.get_all("X-Bridge-Token") or []
    provided = tok_vals[0].strip() if len(tok_vals) == 1 else ""
    if not expected or not provided or not _ct_eq(provided, expected):
        return 401, {"error": "unauthorized"}
    return None


def _send_json(handler, status, obj, extra_headers=None):
    body = json.dumps(obj).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(body)))
    handler.send_header("Cache-Control", "no-store")
    handler.send_header("Pragma", "no-cache")
    handler.send_header("X-Content-Type-Options", "nosniff")
    for k, v in (extra_headers or {}).items():
        handler.send_header(k, v)
    if status >= 400:
        handler.close_connection = True
    handler.end_headers()
    handler.wfile.write(body)


def _cors(handler):
    handler.send_header("Access-Control-Allow-Origin", "*")
    handler.send_header("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
    handler.send_header("Access-Control-Allow-Headers",
                        "Content-Type, Authorization, Accept, Mcp-Session-Id, MCP-Protocol-Version")
    handler.send_header("Access-Control-Expose-Headers",
                        "WWW-Authenticate, Mcp-Session-Id")


class Handler(BaseHTTPRequestHandler):
    server_version = "MCPAuthProxy/1.2"
    sys_version = ""

    def setup(self):
        super().setup()
        if CLIENT_SOCKET_TIMEOUT > 0:
            self.connection.settimeout(CLIENT_SOCKET_TIMEOUT)

    def log_message(self, format, *args):
        # Never log Authorization headers, tokens, or raw control/line-break characters.
        raw_msg = " ".join(str(a) for a in args)
        msg = _sanitize_log_message(raw_msg)
        req_path = (getattr(self, "path", "") or "").split("?", 1)[0]
        skip_ring = getattr(self, "command", "") == "GET" and req_path == "/internal/logs"
        _log(f"{self.address_string()} {msg}", record_ring=not skip_ring)

    # ---- generic helpers ----
    def _body(self, max_bytes=None):
        limit = MAX_BODY_BYTES if max_bytes is None else max_bytes
        te_vals = self.headers.get_all("Transfer-Encoding") or []
        cl_vals = self.headers.get_all("Content-Length") or []
        if te_vals and cl_vals:
            self.close_connection = True
            return None, 400
        if te_vals:
            tokens = [t.strip().lower() for v in te_vals for t in v.split(",") if t.strip()]
            if tokens != ["chunked"]:
                self.close_connection = True
                return None, 400
            res, err = self._read_chunked(limit)
            if res is None:
                self.close_connection = True
                return None, err
            return res, 0
        if len(cl_vals) > 1:
            self.close_connection = True
            return None, 400
        if cl_vals:
            raw_cl = cl_vals[0].strip()
            if not (raw_cl.isascii() and raw_cl.isdigit()) or len(raw_cl) > 16:
                self.close_connection = True
                return None, 400
            length = int(raw_cl)
            if length > limit:
                self.close_connection = True
                return None, 413
            if length == 0:
                return b"", 0
            data = self.rfile.read(length)
            if len(data) != length:
                self.close_connection = True
                return None, 400
            return data, 0
        return b"", 0

    def _read_chunked(self, max_bytes=None):
        limit = MAX_BODY_BYTES if max_bytes is None else max_bytes
        # Some clients (notably Google's MCP client) send request bodies with
        # chunked transfer encoding and no Content-Length. Without decoding,
        # the body reads as empty and the upstream rejects it with a 400.
        out = bytearray()
        chunks = 0
        while True:
            chunks += 1
            if chunks > 4096:
                return None, 400
            line = self.rfile.readline(4096)
            if not line or not line.endswith(b"\r\n"):
                return None, 400
            size_tok = line[:-2].split(b";", 1)[0].strip()
            if not _HEX_CHUNK_RE.match(size_tok):
                return None, 400
            size = int(size_tok, 16)
            if size == 0:
                for _ in range(64):
                    trailer = self.rfile.readline(4096)
                    if trailer == b"\r\n":
                        return bytes(out), 0
                    if not trailer or not trailer.endswith(b"\r\n"):
                        return None, 400
                return None, 400
            if len(out) + size > limit:
                return None, 413
            chunk = self.rfile.read(size)
            if len(chunk) != size:
                return None, 400
            out += chunk
            if self.rfile.read(2) != b"\r\n":
                return None, 400

    def do_OPTIONS(self):
        if not _valid_host(self):
            return _send_json(self, 403, {"error": "forbidden_host"})
        try:
            path = urllib.parse.urlparse(self.path).path
        except ValueError:
            return _send_json(self, 400, {"error": "invalid_request"})
        if path.startswith("/internal/"):
            rejected = _check_internal_admin_request(self)
            if rejected is not None:
                return _send_json(self, rejected[0], rejected[1])
        self.send_response(204)
        if (
            path not in ("/oauth/authorize", "/oauth/authorize/status", "/oauth/register", "/oauth/token")
            and not path.startswith("/internal/")
        ):
            _cors(self)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_HEAD(self):
        if not _valid_host(self):
            self.close_connection = True
            self.send_response(403)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        try:
            path = urllib.parse.urlparse(self.path).path
        except ValueError:
            self.close_connection = True
            self.send_response(400)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if path == "/healthz":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", "2")
            self.end_headers()
            return
        try:
            route = _resolve_mcp_route(path)
        except _RegistryError as e:
            _log(f"{self.address_string()} registry error: {e}")
            self.close_connection = True
            self.send_response(500)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if route is not None:
            try:
                ok, who, scopes = _check_mcp_auth(
                    self, expected_resource=route.resource, allowed_scopes=route.scopes
                )
            except StoreCorruptError as e:
                _log(f"{self.address_string()} store error: {e}")
                self.close_connection = True
                self.send_response(500)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if not ok:
                self.close_connection = True
                self.send_response(401)
                self.send_header(
                    "WWW-Authenticate",
                    f'Bearer resource_metadata="{route.metadata_url}"',
                )
                _cors(self)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            missing_scope = _mcp_scope_error(
                "HEAD", b"", scopes,
                allowed_scopes=None if who == "master" else route.scopes,
            )
            if missing_scope:
                self.close_connection = True
                self.send_response(403)
                self.send_header("WWW-Authenticate",
                                 f'Bearer error="insufficient_scope", scope="{missing_scope}"')
                _cors(self)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self.send_response(200)
            _cors(self)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.close_connection = True
        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        self._route()

    def do_POST(self):
        self._route()

    def do_DELETE(self):
        self._route()

    def do_PUT(self):
        self._route()

    def do_PATCH(self):
        self._route()

    # ---- routing ----
    def _route(self):
        try:
            self._dispatch()
        except StoreCorruptError as e:
            _log(f"{self.address_string()} store error: {e}")
            _send_json(self, 500, {"error": "server_error",
                                   "error_description": "store file is unreadable"})
        except _RegistryError as e:
            _log(f"{self.address_string()} registry error: {e}")
            _send_json(self, 500, {"error": "server_error",
                                   "error_description": "registry file is unreadable"})

    def _dispatch(self):
        if not _valid_host(self):
            return _send_json(self, 403, {"error": "forbidden_host"})
        try:
            parsed = urllib.parse.urlparse(self.path)
        except ValueError:
            return _send_json(self, 400, {"error": "invalid_request"})
        path = parsed.path
        if path == "/healthz":
            body = b"ok"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif path == "/health":
            snap = _load_registry_readonly()
            enabled_ids = [spec.id for spec in snap.list_enabled_servers()]
            _send_json(self, 200, {
                "ok": True,
                "status": "ok",
                "default_server": snap.default_server,
                "servers": enabled_ids,
                "synthetic": snap.synthetic,
            })
        elif path in ("/.well-known/oauth-authorization-server",
                      "/.well-known/openid-configuration"):
            _send_json(self, 200, {
                "issuer": PUBLIC_BASE,
                "authorization_endpoint": f"{PUBLIC_BASE}/oauth/authorize",
                "token_endpoint": f"{PUBLIC_BASE}/oauth/token",
                "registration_endpoint": f"{PUBLIC_BASE}/oauth/register",
                "response_types_supported": ["code"],
                "grant_types_supported": ["authorization_code", "refresh_token"],
                "code_challenge_methods_supported": ["S256"],
                "token_endpoint_auth_methods_supported": ["client_secret_basic",
                                                          "client_secret_post", "none"],
                "scopes_supported": _all_supported_scopes(),
            }, {"Access-Control-Allow-Origin": "*"})
        elif path == "/oauth/register":
            if self.command != "POST":
                return _send_json(self, 405, {"error": "method_not_allowed"})
            self._dcr()
        elif path == "/oauth/authorize":
            if self.command == "GET":
                self._authorize_form(parsed)
            elif self.command == "POST":
                self._authorize_submit()
            else:
                _send_json(self, 405, {"error": "method_not_allowed"})
        elif path == "/oauth/authorize/status":
            if self.command != "GET":
                return _send_json(self, 405, {"error": "method_not_allowed"})
            self._authorize_status(parsed)
        elif path == "/oauth/token":
            if self.command != "POST":
                return _send_json(self, 405, {"error": "method_not_allowed"})
            self._token()
        elif path.startswith("/internal/"):
            self._handle_internal(parsed)
        else:
            pr_route = _resolve_protected_resource_route(path)
            if pr_route is not None:
                return _send_json(self, 200, {
                    "resource": pr_route.resource,
                    "authorization_servers": [PUBLIC_BASE],
                    "scopes_supported": list(pr_route.scopes),
                    "bearer_methods_supported": ["header"],
                }, {"Access-Control-Allow-Origin": "*"})
            mcp_route = _resolve_mcp_route(path)
            if mcp_route is not None:
                if self.command not in ("GET", "POST", "DELETE"):
                    return _send_json(self, 405, {"error": "method_not_allowed"})
                return self._proxy_mcp(parsed, mcp_route)
            _send_json(self, 404, {"error": "not_found"})

    # ---- DCR ----
    def _dcr(self):
        if not _valid_machine_origin(self):
            return _send_json(self, 403, {"error": "forbidden_origin"})
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if ctype != "application/json":
            return _send_json(self, 415, {"error": "unsupported_media_type"})
        raw, err = self._body(max_bytes=FORM_MAX_BYTES)
        if raw is None:
            return _send_json(self, err, {"error": "too_large" if err == 413 else "invalid_request"})
        try:
            req = json.loads(raw.decode("utf-8") or "{}")
        except (ValueError, UnicodeDecodeError, RecursionError):
            return _send_json(self, 400, {"error": "invalid_request"})
        if not isinstance(req, dict):
            return _send_json(self, 400, {"error": "invalid_request"})
        redirect_uris = req.get("redirect_uris") or []
        if not isinstance(redirect_uris, list) or not redirect_uris or len(redirect_uris) > DCR_MAX_REDIRECT_URIS:
            return _send_json(self, 400, {"error": "invalid_redirect_uri"})
        for idx, u in enumerate(redirect_uris):
            if not _valid_redirect(u):
                return _send_json(self, 400, {
                    "error": "invalid_redirect_uri",
                    "error_description": f"redirect_uris[{idx}] is invalid",
                })
        auth_method = req.get("token_endpoint_auth_method") or "client_secret_post"
        if auth_method not in ("client_secret_post", "client_secret_basic", "none"):
            return _send_json(self, 400, {"error": "invalid_client_metadata"})
        ok_rate, retry_after = _check_dcr_rate(_client_ip(self))
        if not ok_rate:
            return _send_json(self, 429, {"error": "too_many_requests"},
                              {"Retry-After": str(retry_after)})
        client_id = _new_id("mcp_cli", 12)
        client_secret = "" if auth_method == "none" else secrets.token_urlsafe(32)
        with _lock, store_file_lock():
            data = _load_store()
            _purge_expired(data)
            if len(data["clients"]) >= DCR_MAX_CLIENTS:
                active_cids = (
                    {v.get("client_id") for v in data["access"].values()}
                    | {v.get("client_id") for v in data["refresh"].values()}
                    | {v.get("client_id") for v in data["codes"].values()}
                )
                evictable = sorted(
                    (v.get("created", 0), idx, k)
                    for idx, (k, v) in enumerate(data["clients"].items())
                    if k not in active_cids
                )
                while len(data["clients"]) >= DCR_MAX_CLIENTS and evictable:
                    _, _, old_cid = evictable.pop(0)
                    del data["clients"][old_cid]
                if len(data["clients"]) >= DCR_MAX_CLIENTS:
                    return _send_json(self, 429, {
                        "error": "too_many_requests",
                        "error_description": "client registration limit reached",
                    })
            data["clients"][client_id] = {
                "secret": client_secret,
                "auth_method": auth_method,
                "redirect_uris": redirect_uris,
                "name": str(req.get("client_name", ""))[:120],
                "created": int(time.time()),
            }
            _save_store(data)
        resp = {
            "client_id": client_id,
            "redirect_uris": redirect_uris,
            "token_endpoint_auth_method": auth_method,
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "scope": " ".join(_all_supported_scopes()),
        }
        if client_secret:
            resp["client_secret"] = client_secret
        _send_json(self, 201, resp)

    # ---- authorize ----
    def _authorize_form(self, parsed):
        if not _valid_authorize_origin(self):
            return _send_json(self, 403, {"error": "forbidden_origin"})
        q = urllib.parse.parse_qs(parsed.query)
        client_id = (q.get("client_id") or [""])[0]
        redirect_uri = (q.get("redirect_uri") or [""])[0]
        state = (q.get("state") or [""])[0]
        raw_scope = (q.get("scope") or [""])[0]
        challenge = (q.get("code_challenge") or [""])[0]
        method = (q.get("code_challenge_method") or ["S256"])[0]
        rtype = (q.get("response_type") or [""])[0]
        resource = (q.get("resource") or [""])[0]
        if rtype != "code" or not client_id or not redirect_uri:
            return _send_json(self, 400, {"error": "invalid_request"})
        with _lock:
            data = _load_store_readonly()
            cli = data["clients"].get(client_id)
            if cli is not None:
                cli_redirects = list(cli.get("redirect_uris", []))
                cli_secret = (cli.get("secret") or "").strip()
                cli_name = (cli.get("name") or "").strip()
            else:
                cli_redirects = None
                cli_secret = ""
                cli_name = ""
        if cli_redirects is None:
            # Unknown clients must register via /oauth/register first.
            return _send_json(self, 400, {
                "error": "invalid_client",
                "error_description": "client is not registered",
            })
        if redirect_uri not in cli_redirects:
            return _send_json(self, 400, {"error": "invalid_redirect_uri"})
        route = _resolve_target_resource(resource)
        if route is None:
            return _send_json(self, 400, {"error": "invalid_target"})
        scope_input = raw_scope if "scope" in q else " ".join(route.scopes)
        norm_scope = _normalize_scope(scope_input, allowed_scopes=route.scopes)
        if norm_scope is None:
            return _send_json(self, 400, {"error": "invalid_scope"})
        if challenge and method != "S256":
            return _send_json(self, 400, {
                "error": "invalid_request",
                "error_description": "only S256 PKCE is supported",
            })
        # Public clients without a client_secret must use PKCE (S256).
        if not cli_secret:
            if not challenge or (method or "S256") != "S256":
                return _send_json(self, 400, {
                    "error": "invalid_request",
                    "error_description": "PKCE (S256) is required for public clients",
                })
        esc = lambda v: _htmlmod.escape(v or "", quote=True)
        who = f"{esc(cli_name)} (<code>{esc(client_id)}</code>)" if cli_name \
            else f"<code>{esc(client_id)}</code>"
        cookie_val = _get_valid_owner_cookie(self)
        trusted = _redirect_trusted(redirect_uri)
        rhost = _redirect_host(redirect_uri)
        request_id = _new_id("mcp_req", 18)
        now = time.time()
        with _lock, store_file_lock():
            data = _load_store()
            _purge_expired(data)
            pending_map = data.setdefault("pending", {})
            if len(pending_map) >= MAX_PENDING_REQUESTS:
                evictable = sorted(
                    (v.get("created_at", 0), idx, k)
                    for idx, (k, v) in enumerate(pending_map.items())
                )
                while len(pending_map) >= MAX_PENDING_REQUESTS and evictable:
                    _, _, old_req_id = evictable.pop(0)
                    pending_map.pop(old_req_id, None)
            pending_map[request_id] = {
                "request_id": request_id,
                "client_id": client_id,
                "client_name": cli_name,
                "redirect_uri": redirect_uri,
                "redirect_host_trusted": trusted,
                "scope": norm_scope,
                "resource": route.resource,
                "server_id": route.server_id,
                "code_challenge": challenge or None,
                "code_challenge_method": method,
                "state": state,
                "created_at": now,
                "expires_at": now + PENDING_TTL,
                "status": "pending",
                "redirect_url": None,
            }
            _save_store(data)
        if cookie_val and trusted:
            auth_block = "<p>You are already signed in on this browser. Click below to approve.</p>"
        else:
            auth_block = """<p>Enter this host's <code>owner_code</code> to approve access.</p>
<p><input type="password" name="owner_code" placeholder="owner code" style="width:100%;padding:8px"></p>"""
        if trusted:
            warn = ""
        else:
            warn = (f'<p style="border:2px solid #c00;padding:8px;color:#900">'
                    f'Warning: redirect host <b>{esc(rhost)}</b> is not in '
                    f'<code>MCP_TRUSTED_REDIRECT_HOSTS</code>. '
                    f'Do not approve unless you expect this site to control your machine.</p>')
        target_path = "/mcp" if route.is_default else f"/mcp/{route.server_id}"
        csrf = _csrf_token(cookie_val, client_id, redirect_uri, route.resource, norm_scope)
        page = f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>Approve MCP Access</title></head><body style="font-family:sans-serif;max-width:560px;margin:40px auto">
<h2>Approve MCP Access</h2>
<p>Client {who} (self-declared name) is requesting access to MCP server <b>{esc(route.server_id)}</b> (<code>{esc(target_path)}</code>).</p>
<p style="word-break:break-all">Target resource: <code>{esc(route.resource)}</code></p>
<p>Requested scopes: <code>{esc(norm_scope)}</code></p>
<p style="word-break:break-all">Redirect host: <b>{esc(rhost)}</b><br><span style="font-size:0.85em;color:#555"><code>{esc(redirect_uri)}</code></span></p>
{warn}
<form method="post" action="/oauth/authorize">
{auth_block}
<input type="hidden" name="request_id" value="{esc(request_id)}">
<input type="hidden" name="csrf_token" value="{esc(csrf)}">
<input type="hidden" name="client_id" value="{esc(client_id)}">
<input type="hidden" name="redirect_uri" value="{esc(redirect_uri)}">
<input type="hidden" name="state" value="{esc(state)}">
<input type="hidden" name="scope" value="{esc(norm_scope)}">
<input type="hidden" name="code_challenge" value="{esc(challenge)}">
<input type="hidden" name="code_challenge_method" value="{esc(method)}">
<input type="hidden" name="resource" value="{esc(route.resource)}">
<p><button type="submit" style="padding:8px 24px">Approve</button></p>
</form></body></html>""".encode("utf-8")
        ru_parts = urllib.parse.urlsplit(redirect_uri)
        form_action = f"'self' {ru_parts.scheme}://{ru_parts.netloc}" if ru_parts.scheme and ru_parts.netloc else "'self'"
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(page)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy",
                         f"default-src 'none'; style-src 'unsafe-inline'; form-action {form_action}; base-uri 'none'; frame-ancestors 'none'")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(page)

    def _authorize_status(self, parsed):
        if not _valid_authorize_origin(self):
            return _send_json(self, 403, {"error": "forbidden_origin"})
        q = urllib.parse.parse_qs(parsed.query)
        req_id = (q.get("id") or [""])[0].strip()
        if not req_id:
            return _send_json(self, 400, {"error": "invalid_request"})
        with _lock:
            data = _load_store_readonly()
            rec = data.get("pending", {}).get(req_id)
            now = time.time()
            if rec is None or rec.get("expires_at", 0) < now:
                return _send_json(self, 200, {"status": "expired"})
            status = rec.get("status", "pending")
            if status == "approved" and rec.get("redirect_url"):
                return _send_json(self, 200, {
                    "status": "approved",
                    "redirect_url": rec["redirect_url"],
                })
            if status not in ("pending", "denied"):
                status = "expired"
            return _send_json(self, 200, {"status": status})

    def _authorize_submit(self):
        if not _valid_authorize_origin(self):
            return _send_json(self, 403, {"error": "forbidden_origin"})
        raw, err = self._body(max_bytes=FORM_MAX_BYTES)
        if raw is None:
            return _send_json(self, err, {"error": "too_large" if err == 413 else "invalid_request"})
        form = urllib.parse.parse_qs(raw.decode("utf-8", errors="replace"))
        g = lambda k: (form.get(k) or [""])[0]
        client_id, redirect_uri = g("client_id"), g("redirect_uri")
        state = g("state")
        request_id = g("request_id").strip()
        challenge, method, resource = g("code_challenge"), g("code_challenge_method") or "S256", g("resource")
        route = _resolve_target_resource(resource)
        if route is None:
            return _send_json(self, 400, {"error": "invalid_target"})
        scope_input = g("scope") if "scope" in form else " ".join(route.scopes)
        norm_scope = _normalize_scope(scope_input, allowed_scopes=route.scopes)
        if norm_scope is None:
            return _send_json(self, 400, {"error": "invalid_scope"})
        source_ip = _client_ip(self)
        cookie_val = _get_valid_owner_cookie(self)
        one_click = bool(cookie_val) and _redirect_trusted(redirect_uri)
        if one_click:
            if not _valid_csrf_token(
                g("csrf_token"), cookie_val, client_id, redirect_uri,
                route.resource, norm_scope,
            ):
                return _send_json(self, 403, {"error": "invalid_csrf"})
        else:
            limited, retry_after = _auth_rate_limited(source_ip)
            if limited:
                _log(f"{self.address_string()} auth rate limited source_ip={source_ip}")
                return _send_json(self, 429, {"error": "too_many_requests"},
                                  {"Retry-After": str(retry_after)})
            try:
                owner = _read_secret(OWNER_CODE_FILE)
            except FileNotFoundError:
                owner = ""
            via_code = bool(owner) and _ct_eq(g("owner_code"), owner)
            if via_code:
                _clear_auth_fails(source_ip)
            else:
                _record_auth_fail(source_ip)
                _log(f"{self.address_string()} auth failure source_ip={source_ip}")
                if AUTH_FAIL_DELAY > 0:
                    time.sleep(AUTH_FAIL_DELAY)
                return _send_json(self, 403, {"error": "access_denied"})
        with _lock, store_file_lock():
            data = _load_store()
            cli = data["clients"].get(client_id)
            if cli is None or redirect_uri not in cli.get("redirect_uris", []):
                return _send_json(self, 400, {"error": "invalid_request"})
            if challenge and method != "S256":
                return _send_json(self, 400, {"error": "invalid_request",
                                              "error_description": "only S256 PKCE is supported"})
            if not (cli.get("secret") or "").strip() and not challenge:
                return _send_json(self, 400, {"error": "invalid_request",
                                              "error_description": "PKCE (S256) is required for public clients"})
            code = _new_id("mcp_code", 24)
            data["codes"][code] = {
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "challenge": challenge or None,
                "method": method,
                "scope": norm_scope,
                "resource": route.resource,
                "server_id": route.server_id,
                "exp": time.time() + CODE_TTL,
            }
            dest = redirect_uri + ("&" if "?" in redirect_uri else "?") + urllib.parse.urlencode(
                {"code": code, "state": state} if state else {"code": code})
            if request_id and request_id in data.get("pending", {}):
                data["pending"][request_id]["status"] = "approved"
                data["pending"][request_id]["redirect_url"] = dest
            _save_store(data)
        _log(f"{self.address_string()} approved client={client_id} "
             f"redirect_host={_redirect_host(redirect_uri)} "
             f"via={'cookie' if one_click else 'owner_code'} "
             f"source_ip={source_ip}")
        self.send_response(302)
        self.send_header("Location", dest)
        self.send_header("Cache-Control", "no-store")
        # Remember this browser: later approvals skip the owner_code.
        self.send_header("Set-Cookie",
                         f"{OWNER_COOKIE_NAME}={_owner_cookie_value()}; "
                         f"Max-Age={OWNER_COOKIE_TTL}; Path=/oauth; "
                         "HttpOnly; Secure; SameSite=Lax")
        self.send_header("Content-Length", "0")
        self.end_headers()

    # ---- token ----
    def _client_auth(self, form):
        """Return (client_id, authed_bool). Enforces registered token_endpoint_auth_method."""
        auth = self.headers.get("Authorization", "")
        used_basic = auth.lower().startswith("basic ")
        cid = (form.get("client_id") or [""])[0]
        csec = (form.get("client_secret") or [""])[0]
        has_post_secret = bool(csec)
        if used_basic:
            try:
                dec = base64.b64decode(auth[6:].strip()).decode("utf-8")
                cid, _, csec = dec.partition(":")
                cid = urllib.parse.unquote_plus(cid)
                csec = urllib.parse.unquote_plus(csec)
            except (ValueError, UnicodeDecodeError):
                return "", False
        with _lock:
            data = _load_store_readonly()
            cli = data["clients"].get(cid) if cid else None
            has_cli = cli is not None
            secret = cli.get("secret") if has_cli else None
            auth_method = cli.get("auth_method") if has_cli else None
        if not has_cli:
            return cid, False
        if auth_method == "client_secret_basic" and (not used_basic or has_post_secret):
            return cid, False
        if auth_method == "client_secret_post" and used_basic:
            return cid, False
        if auth_method == "none":
            if used_basic or csec:
                return cid, False
            return cid, True
        if secret:
            if not csec or not _ct_eq(csec, secret):
                return cid, False
            return cid, True
        return cid, True  # public client (PKCE-bound)

    def _token(self):
        if not _valid_machine_origin(self):
            return _send_json(self, 403, {"error": "forbidden_origin"})
        raw, err = self._body(max_bytes=FORM_MAX_BYTES)
        if raw is None:
            return _send_json(self, err, {"error": "too_large" if err == 413 else "invalid_request"})
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if ctype == "application/json":
            try:
                j = json.loads(raw.decode("utf-8") or "{}")
            except (ValueError, UnicodeDecodeError, RecursionError):
                return _send_json(self, 400, {"error": "invalid_request"})
            if not isinstance(j, dict):
                return _send_json(self, 400, {"error": "invalid_request"})
            form = {}
            for k, v in j.items():
                if v is None:
                    continue
                if isinstance(v, (dict, list)):
                    return _send_json(self, 400, {"error": "invalid_request"})
                form[k] = [str(v)]
        else:
            form = urllib.parse.parse_qs(raw.decode("utf-8", errors="replace"))
        g = lambda k: (form.get(k) or [""])[0]
        grant = g("grant_type")
        if grant == "authorization_code":
            return self._grant_code(form, g)
        if grant == "refresh_token":
            return self._grant_refresh(form, g)
        # client_credentials is intentionally unsupported because it bypasses owner approval.
        return _send_json(self, 400, {"error": "unsupported_grant_type"})

    def _issue_access(self, data, client_id, scope, resource=None):
        canon_resource = RESOURCE_URL if not resource else resource.rstrip("/")
        if MAX_ACCESS_PER_CLIENT > 0:
            existing = sorted(
                (v.get("exp", 0), idx, k)
                for idx, (k, v) in enumerate(data["access"].items())
                if v.get("client_id") == client_id
                and _record_resource(v) == canon_resource
            )
            while len(existing) >= MAX_ACCESS_PER_CLIENT:
                _, _, old_at = existing.pop(0)
                data["access"].pop(old_at, None)
        at = _new_id("mcp_at", 32)
        now = time.time()
        data["access"][at] = {
            "client_id": client_id,
            "scope": scope,
            "resource": canon_resource,
            "exp": now + ACCESS_TTL,
            "created": now,
        }
        return at

    def _issue_refresh(self, data, client_id, scope, resource=None):
        canon_resource = RESOURCE_URL if not resource else resource.rstrip("/")
        if MAX_REFRESH_PER_CLIENT > 0:
            existing = sorted(
                (v.get("created", 0), idx, k)
                for idx, (k, v) in enumerate(data["refresh"].items())
                if v.get("client_id") == client_id
                and _record_resource(v) == canon_resource
            )
            while len(existing) >= MAX_REFRESH_PER_CLIENT:
                _, _, old_rt = existing.pop(0)
                data["refresh"].pop(old_rt, None)
        rt = _new_id("mcp_rt", 32)
        data["refresh"][rt] = {
            "client_id": client_id,
            "scope": scope,
            "resource": canon_resource,
            "exp": _refresh_exp(),
            "created": time.time(),
            "non_expiring": REFRESH_TTL == 0,
        }
        return rt

    def _grant_code(self, form, g):
        code, verifier, redirect_uri = g("code"), g("code_verifier"), g("redirect_uri")
        raw_resource = g("resource")
        cid, authed = self._client_auth(form)
        if not code or not redirect_uri:
            return _send_json(self, 400, {"error": "invalid_request"})
        req_route = None
        if raw_resource:
            req_route = _resolve_target_resource(raw_resource)
            if req_route is None:
                return _send_json(self, 400, {"error": "invalid_target"})
        with _lock, store_file_lock():
            data = _load_store()
            _purge_expired(data)
            rec = data["codes"].get(code)
            if rec is None:
                return _send_json(self, 400, {"error": "invalid_grant"})
            if rec["client_id"] != cid or not authed:
                return _send_json(self, 400, {"error": "invalid_client"})
            if rec["redirect_uri"] != redirect_uri:
                return _send_json(self, 400, {"error": "invalid_grant"})
            bound_resource = _record_resource(rec)
            if req_route is not None and req_route.resource != bound_resource:
                return _send_json(self, 400, {"error": "invalid_target"})
            if _resolve_target_resource(bound_resource) is None:
                return _send_json(self, 400, {"error": "invalid_target"})
            chal = rec.get("challenge")
            if chal:
                pkce_ok = False
                if (rec.get("method") or "S256") == "S256" and verifier:
                    try:
                        pkce_ok = _ct_eq(_s256(verifier), chal)
                    except (ValueError, UnicodeError):
                        pkce_ok = False
                if not pkce_ok:
                    del data["codes"][code]
                    _save_store(data)
                    return _send_json(self, 400, {"error": "invalid_grant"})
            del data["codes"][code]
            scope = rec.get("scope", " ".join(SCOPES))
            at = self._issue_access(data, cid, scope, resource=bound_resource)
            rt = self._issue_refresh(data, cid, scope, resource=bound_resource)
            _save_store(data)
        return _send_json(self, 200, {
            "access_token": at, "token_type": "Bearer", "expires_in": ACCESS_TTL,
            "refresh_token": rt, "scope": scope,
        })

    def _grant_refresh(self, form, g):
        rt = g("refresh_token")
        raw_resource = g("resource")
        cid, authed = self._client_auth(form)
        if not rt:
            return _send_json(self, 400, {"error": "invalid_request"})
        req_route = None
        if raw_resource:
            req_route = _resolve_target_resource(raw_resource)
            if req_route is None:
                return _send_json(self, 400, {"error": "invalid_target"})
        with _lock, store_file_lock():
            data = _load_store()
            _purge_expired(data)
            rec = data["refresh"].get(rt)
            if rec is None or rec["client_id"] != cid or not authed:
                return _send_json(self, 400, {"error": "invalid_grant"})
            bound_resource = _record_resource(rec)
            if req_route is not None and req_route.resource != bound_resource:
                return _send_json(self, 400, {"error": "invalid_target"})
            target_route = _resolve_target_resource(bound_resource)
            if target_route is None:
                return _send_json(self, 400, {"error": "invalid_target"})
            allowed_scopes = target_route.scopes
            granted_scope = rec.get("scope", "")
            granted_set = _parse_scopes(granted_scope, allowed_scopes=allowed_scopes)
            if "scope" in form:
                req_scope = g("scope")
                norm_req = _normalize_scope(req_scope, allowed_scopes=allowed_scopes)
                if norm_req is None:
                    return _send_json(self, 400, {"error": "invalid_scope"})
                req_tokens = norm_req.split(" ")
                if not set(req_tokens).issubset(granted_set):
                    return _send_json(self, 400, {"error": "invalid_scope"})
                scope = norm_req
            else:
                preserved = [t for t in granted_scope.split(" ") if t in granted_set]
                if not preserved:
                    return _send_json(self, 400, {"error": "invalid_scope"})
                scope = " ".join(preserved)
            at = self._issue_access(data, cid, scope, resource=bound_resource)
            if REFRESH_ROTATE:
                del data["refresh"][rt]
                rt = self._issue_refresh(data, cid, scope, resource=bound_resource)
            _save_store(data)
        return _send_json(self, 200, {
            "access_token": at, "token_type": "Bearer", "expires_in": ACCESS_TTL,
            "refresh_token": rt, "scope": scope,
        })

    # ---- internal loopback-only admin endpoints ----
    def _handle_internal(self, parsed):
        rejected = _check_internal_admin_request(self)
        if rejected is not None:
            return _send_json(self, rejected[0], rejected[1])
        parts = [urllib.parse.unquote(p) for p in parsed.path.split("/") if p]
        if parts == ["internal", "logs"]:
            if self.command != "GET":
                return _send_json(self, 405, {"error": "method_not_allowed"})
            return self._internal_logs(parsed)
        if parts == ["internal", "oauth", "state"]:
            if self.command != "GET":
                return _send_json(self, 405, {"error": "method_not_allowed"})
            return self._internal_oauth_state()
        if (
            len(parts) == 5
            and parts[0] == "internal"
            and parts[1] == "oauth"
            and parts[2] == "pending"
            and parts[4] in ("approve", "deny")
        ):
            if self.command != "POST":
                return _send_json(self, 405, {"error": "method_not_allowed"})
            if parts[4] == "approve":
                return self._internal_oauth_pending_approve(parts[3])
            return self._internal_oauth_pending_deny(parts[3])
        if (
            len(parts) == 5
            and parts[0] == "internal"
            and parts[1] == "oauth"
            and parts[2] == "clients"
            and parts[4] == "revoke"
        ):
            if self.command != "POST":
                return _send_json(self, 405, {"error": "method_not_allowed"})
            return self._internal_oauth_client_revoke(parts[3])
        if parts == ["internal", "oauth", "tokens", "revoke"]:
            if self.command != "POST":
                return _send_json(self, 405, {"error": "method_not_allowed"})
            return self._internal_oauth_tokens_revoke()
        return _send_json(self, 404, {"error": "not_found"})

    def _internal_logs(self, parsed):
        q = urllib.parse.parse_qs(parsed.query)
        raw_after = (q.get("after") or ["0"])[0].strip()
        raw_limit = (q.get("limit") or ["100"])[0].strip()
        try:
            after = int(raw_after) if raw_after else 0
            limit = int(raw_limit) if raw_limit else 100
        except ValueError:
            return _send_json(self, 400, {"error": "invalid_request"})
        if after < 0 or limit < 1:
            return _send_json(self, 400, {"error": "invalid_request"})
        limit = min(limit, LOG_RING_MAX_ENTRIES)
        return _send_json(self, 200, _get_log_entries(after=after, limit=limit))

    def _internal_oauth_state(self):
        now = time.time()
        with _lock:
            data = _load_store_readonly()
            pending_out = []
            for req_id, rec in data.get("pending", {}).items():
                if rec.get("expires_at", 0) < now or rec.get("status") != "pending":
                    continue
                pending_out.append({
                    "request_id": req_id,
                    "client_id": rec.get("client_id", ""),
                    "client_name": rec.get("client_name", ""),
                    "redirect_uri": rec.get("redirect_uri", ""),
                    "redirect_host_trusted": bool(rec.get("redirect_host_trusted", False)),
                    "scope": rec.get("scope", ""),
                    "resource": _record_resource(rec),
                    "code_challenge_method": rec.get("code_challenge_method", "S256"),
                    "created_at": rec.get("created_at", 0),
                    "expires_at": rec.get("expires_at", 0),
                    "status": rec.get("status", "pending"),
                })
            pending_out.sort(key=lambda item: item.get("created_at", 0), reverse=True)

            clients_out = []
            for cid, cli in data.get("clients", {}).items():
                clients_out.append({
                    "client_id": cid,
                    "client_name": cli.get("name", ""),
                    "auth_method": cli.get("auth_method", "client_secret_post"),
                    "redirect_uris": list(cli.get("redirect_uris", [])),
                    "has_secret": bool((cli.get("secret") or "").strip()),
                    "created_at": cli.get("created", 0),
                })
            clients_out.sort(key=lambda item: item.get("created_at", 0), reverse=True)

            tokens_out = []
            for raw_tok, rec in data.get("access", {}).items():
                exp = rec.get("exp", 0)
                if exp < now:
                    continue
                tokens_out.append({
                    "token_id": _token_id("access", raw_tok),
                    "token_preview": _token_preview(raw_tok),
                    "type": "access",
                    "client_id": rec.get("client_id", ""),
                    "scope": rec.get("scope", ""),
                    "resource": _record_resource(rec),
                    "created_at": rec.get("created", 0),
                    "expires_at": exp,
                    "non_expiring": False,
                })
            for raw_tok, rec in data.get("refresh", {}).items():
                exp = rec.get("exp", 0)
                is_non_expiring = (
                    bool(rec.get("non_expiring"))
                    or exp == 0
                    or (REFRESH_TTL == 0 and exp > now + 50 * 365 * 86400)
                )
                if not is_non_expiring and exp < now:
                    continue
                tokens_out.append({
                    "token_id": _token_id("refresh", raw_tok),
                    "token_preview": _token_preview(raw_tok),
                    "type": "refresh",
                    "client_id": rec.get("client_id", ""),
                    "scope": rec.get("scope", ""),
                    "resource": _record_resource(rec),
                    "created_at": rec.get("created", 0),
                    "expires_at": 0 if is_non_expiring else exp,
                    "non_expiring": is_non_expiring,
                })
            tokens_out.sort(key=lambda item: item.get("created_at", 0), reverse=True)
        return _send_json(self, 200, {
            "pending": pending_out,
            "clients": clients_out,
            "tokens": tokens_out,
        })

    def _internal_oauth_pending_approve(self, request_id):
        with _lock, store_file_lock():
            data = _load_store()
            _purge_expired(data)
            rec = data.get("pending", {}).get(request_id)
            if rec is None or rec.get("expires_at", 0) < time.time():
                return _send_json(self, 404, {
                    "error": "not_found",
                    "error_description": "pending request not found or expired",
                })
            if rec.get("status") != "pending":
                return _send_json(self, 409, {
                    "error": "invalid_state",
                    "error_description": f"request already {rec.get('status')}",
                })
            client_id = rec.get("client_id", "")
            redirect_uri = rec.get("redirect_uri", "")
            cli = data["clients"].get(client_id)
            if cli is None or redirect_uri not in cli.get("redirect_uris", []):
                return _send_json(self, 400, {"error": "invalid_client"})
            route = _resolve_target_resource(_record_resource(rec))
            if route is None:
                return _send_json(self, 400, {"error": "invalid_target"})
            challenge = rec.get("code_challenge")
            method = rec.get("code_challenge_method") or "S256"
            if challenge and method != "S256":
                return _send_json(self, 400, {"error": "invalid_request"})
            if not (cli.get("secret") or "").strip() and not challenge:
                return _send_json(self, 400, {"error": "invalid_request"})
            norm_scope = _normalize_scope(
                rec.get("scope", " ".join(route.scopes)),
                allowed_scopes=route.scopes,
            )
            if norm_scope is None:
                return _send_json(self, 400, {"error": "invalid_scope"})
            code = _new_id("mcp_code", 24)
            data["codes"][code] = {
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "challenge": challenge or None,
                "method": method,
                "scope": norm_scope,
                "resource": route.resource,
                "server_id": route.server_id,
                "exp": time.time() + CODE_TTL,
            }
            state = rec.get("state") or ""
            q_params = {"code": code, "state": state} if state else {"code": code}
            redirect_url = (
                redirect_uri
                + ("&" if "?" in redirect_uri else "?")
                + urllib.parse.urlencode(q_params)
            )
            rec["status"] = "approved"
            rec["redirect_url"] = redirect_url
            _save_store(data)
        _log(
            f"{self.address_string()} approved client={client_id} "
            f"redirect_host={_redirect_host(redirect_uri)} "
            f"via=internal_admin request_id={request_id}"
        )
        return _send_json(self, 200, {
            "ok": True,
            "status": "approved",
            "redirect_url": redirect_url,
        })

    def _internal_oauth_pending_deny(self, request_id):
        with _lock, store_file_lock():
            data = _load_store()
            _purge_expired(data)
            rec = data.get("pending", {}).get(request_id)
            if rec is None or rec.get("expires_at", 0) < time.time():
                return _send_json(self, 404, {
                    "error": "not_found",
                    "error_description": "pending request not found or expired",
                })
            if rec.get("status") != "pending":
                return _send_json(self, 409, {
                    "error": "invalid_state",
                    "error_description": f"request already {rec.get('status')}",
                })
            rec["status"] = "denied"
            rec["redirect_url"] = None
            client_id = rec.get("client_id", "")
            _save_store(data)
        _log(
            f"{self.address_string()} denied client={client_id} "
            f"via=internal_admin request_id={request_id}"
        )
        return _send_json(self, 200, {"ok": True, "status": "denied"})

    def _internal_oauth_client_revoke(self, client_id):
        with _lock, store_file_lock():
            data = _load_store()
            _purge_expired(data)
            if client_id not in data["clients"]:
                return _send_json(self, 404, {
                    "error": "not_found",
                    "error_description": "client not found",
                })
            del data["clients"][client_id]
            counts = {}
            for bucket in ("codes", "access", "refresh", "pending"):
                bucket_map = data.setdefault(bucket, {})
                keys = [k for k, v in bucket_map.items() if v.get("client_id") == client_id]
                for k in keys:
                    del bucket_map[k]
                counts[bucket] = len(keys)
            _save_store(data)
        _log(f"{self.address_string()} revoked client={client_id} via=internal_admin")
        return _send_json(self, 200, {
            "ok": True,
            "client_id": client_id,
            "revoked": counts,
        })

    def _internal_oauth_tokens_revoke(self):
        raw, err = self._body(max_bytes=FORM_MAX_BYTES)
        if raw is None:
            return _send_json(self, err, {"error": "too_large" if err == 413 else "invalid_request"})
        try:
            req = json.loads(raw.decode("utf-8") or "{}")
        except (ValueError, UnicodeDecodeError, RecursionError):
            return _send_json(self, 400, {"error": "invalid_request"})
        if not isinstance(req, dict):
            return _send_json(self, 400, {"error": "invalid_request"})
        if req.get("all") is True:
            with _lock, store_file_lock():
                data = _load_store()
                counts = {
                    "codes": len(data.get("codes", {})),
                    "access": len(data.get("access", {})),
                    "refresh": len(data.get("refresh", {})),
                }
                data["codes"] = {}
                data["access"] = {}
                data["refresh"] = {}
                _save_store(data)
            _log(
                f"{self.address_string()} revoked all tokens via=internal_admin "
                f"codes={counts['codes']} access={counts['access']} refresh={counts['refresh']}"
            )
            return _send_json(self, 200, {
                "ok": True,
                "revoked_all": True,
                "revoked": counts,
            })
        target_id = req.get("token_id")
        if not isinstance(target_id, str) or not target_id.strip():
            return _send_json(self, 400, {"error": "invalid_request"})
        target_id = target_id.strip()
        found_type = None
        with _lock, store_file_lock():
            data = _load_store()
            _purge_expired(data)
            for kind in ("access", "refresh"):
                bucket_map = data.get(kind, {})
                match_key = None
                for raw_tok in bucket_map:
                    if _ct_eq(_token_id(kind, raw_tok), target_id):
                        match_key = raw_tok
                        break
                if match_key is not None:
                    del bucket_map[match_key]
                    found_type = kind
                    break
            if found_type is None:
                return _send_json(self, 404, {
                    "error": "not_found",
                    "error_description": "token not found",
                })
            _save_store(data)
        _log(
            f"{self.address_string()} revoked token_id={target_id} "
            f"type={found_type} via=internal_admin"
        )
        return _send_json(self, 200, {
            "ok": True,
            "token_id": target_id,
            "type": found_type,
        })

    # ---- MCP proxy ----
    def _proxy_mcp(self, parsed, route):
        ok, who, scopes = _check_mcp_auth(
            self, expected_resource=route.resource, allowed_scopes=route.scopes
        )
        if not ok:
            return _send_json(self, 401, {
                "jsonrpc": "2.0", "id": None,
                "error": {"code": -32001, "message":
                          "missing or invalid Bearer token. Use OAuth flow at "
                          f"{PUBLIC_BASE}/.well-known/oauth-authorization-server"},
            }, {
                "WWW-Authenticate": f'Bearer resource_metadata="{route.metadata_url}"',
                "Access-Control-Allow-Origin": "*",
                "Access-Control-Expose-Headers": "WWW-Authenticate, Mcp-Session-Id",
            })
        body, err = self._body()
        if body is None:
            return _send_json(self, err, {"error": "too_large" if err == 413 else "invalid_request"})
        missing_scope = _mcp_scope_error(
            self.command, body, scopes, headers=self.headers,
            allowed_scopes=None if who == "master" else route.scopes,
        )
        if missing_scope:
            return _send_json(self, 403, {
                "error": "insufficient_scope",
                "error_description": f"{missing_scope} scope is required for this operation",
            }, {
                "WWW-Authenticate": f'Bearer error="insufficient_scope", scope="{missing_scope}"',
                "Access-Control-Allow-Origin": "*",
                "Access-Control-Expose-Headers": "WWW-Authenticate, Mcp-Session-Id",
            })
        fwd = {k: v for k, v in self.headers.items()
               if k.lower() not in HOP_BY_HOP
               and k.lower() not in ("cookie", "authorization", "origin", "x-bridge-token")}
        bridge_tok = _get_bridge_token()
        if bridge_tok:
            fwd["X-Bridge-Token"] = bridge_tok
        fwd["Connection"] = "close"
        upstream_path = route.upstream_path + (f"?{parsed.query}" if parsed.query else "")
        upstream_timeout = UPSTREAM_SSE_TIMEOUT if self.command == "GET" else UPSTREAM_TIMEOUT
        conn = http.client.HTTPConnection(UPSTREAM_HOST, UPSTREAM_PORT, timeout=upstream_timeout)
        try:
            conn.request(self.command, upstream_path, body=body if body else None, headers=fwd)
            resp = conn.getresponse()
        except (OSError, http.client.HTTPException) as e:
            conn.close()
            _log(f"{self.address_string()} upstream error: {e}")
            return _send_json(self, 502, {"error": "upstream unavailable"}, {
                "Access-Control-Allow-Origin": "*",
                "Access-Control-Expose-Headers": "WWW-Authenticate, Mcp-Session-Id",
            })
        try:
            self.send_response(resp.status)
            sent_headers = set()
            has_te = any(k.lower() == "transfer-encoding" for k, _ in resp.getheaders())
            for k, v in resp.getheaders():
                kl = k.lower()
                if kl in RESPONSE_HOP_BY_HOP:
                    continue
                if kl == "content-length" and has_te:
                    continue
                self.send_header(k, v)
                sent_headers.add(kl)
            if "access-control-allow-origin" not in sent_headers:
                _cors(self)
            self.send_header("Connection", "close")
            self.end_headers()
            self.close_connection = True
            while True:
                try:
                    chunk = resp.read1(65536)
                except (TimeoutError, OSError, http.client.HTTPException) as e:
                    _log(f"{self.address_string()} upstream read interrupted: {e}")
                    break
                if not chunk:
                    break
                try:
                    self.wfile.write(chunk)
                    self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, TimeoutError, OSError):
                    break
        finally:
            conn.close()


class ProxyServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address, handler_cls, max_connections=None):
        cap = MAX_CONNECTIONS if max_connections is None else max(1, int(max_connections))
        self._conn_sem = threading.BoundedSemaphore(cap)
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


def main():
    _validate_bind_host(LISTEN_HOST)
    if LOG_FILE:
        log_fh = _RotatingLogStream(LOG_FILE, max_bytes=LOG_MAX_BYTES)
        sys.stdout = log_fh
        sys.stderr = log_fh
    os.makedirs(CONF_DIR, mode=0o700, exist_ok=True)
    try:
        os.chmod(CONF_DIR, 0o700)
    except OSError:
        pass
    for name in (MASTER_BEARER_FILE, OWNER_CODE_FILE, COOKIE_SECRET_FILE, BRIDGE_TOKEN_FILE):
        _, created = _ensure_secret_file(name)
        if created:
            _log(f"generated {name}")
    with _lock, store_file_lock():
        data = _load_store()
        _save_store(data)
    srv = ProxyServer((LISTEN_HOST, LISTEN_PORT), Handler)
    _log(f"mcp-auth-proxy listening on {LISTEN_HOST}:{LISTEN_PORT} -> upstream "
          f"{UPSTREAM_HOST}:{UPSTREAM_PORT}{UPSTREAM_PATH}")
    srv.serve_forever()


if __name__ == "__main__":
    main()
