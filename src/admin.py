#!/usr/bin/env python3
"""Standalone localhost-only Astrolabe Local Admin GUI & API server.

Binds strictly to 127.0.0.1:8030 (configurable via --port / MCP_ADMIN_PORT)
and refuses any non-loopback bind address even if MCP_ALLOW_REMOTE=1 is set.
Consumes Wave 3A internal endpoints on local Bridge (127.0.0.1:8010) and
local Proxy (127.0.0.1:8020) over loopback http.client with X-Bridge-Token
and no Origin header.

Stdlib only (Python 3.9+). Zero third-party packages.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import http.client
import http.cookies
import http.server
import ipaddress
import json
import os
import re
import secrets
import sys
import threading
import time
import urllib.parse
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

# Ensure sibling modules in src/ (registry.py, server.py) are importable
_SRC_DIR = os.path.dirname(os.path.abspath(__file__))
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

import registry as mcp_registry  # noqa: E402
import server as proxy_server  # noqa: E402

DEFAULT_ADMIN_HOST = "127.0.0.1"
DEFAULT_ADMIN_PORT = 8030
DEFAULT_BRIDGE_PORT = 8010
DEFAULT_PROXY_PORT = 8020
DEFAULT_CONF_DIR = "~/.config/mcp-auth-proxy"

SESSION_COOKIE_NAME = "mcp_admin"
SESSION_TTL_SECONDS = 12 * 3600
MAX_REQUEST_BODY_BYTES = 1024 * 1024  # 1 MiB
MAX_MCP_TEST_BODY_BYTES = 512 * 1024  # 512 KiB
UPSTREAM_TIMEOUT_SECONDS = 4.0
MCP_TEST_STEP_TIMEOUT = 15.0

MASKED_ENV_PLACEHOLDER = "••••••••"
_ACCEPTED_MASKED_PLACEHOLDERS = frozenset({MASKED_ENV_PLACEHOLDER, "[MASKED]", "***"})

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})

_TUNNEL_FORWARD_HEADERS = (
    "X-Forwarded-Host",
    "X-Forwarded-For",
    "CF-Connecting-IP",
    "Forwarded",
)

_SENSITIVE_HEADER_NAMES = frozenset({
    "authorization",
    "x-bridge-token",
    "cookie",
    "set-cookie",
    "x-csrf-token",
    "proxy-authorization",
})

_SECURITY_HEADERS: Tuple[Tuple[str, str], ...] = (
    ("Content-Security-Policy", "default-src 'self'"),
    ("X-Frame-Options", "DENY"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("Cache-Control", "no-store"),
)

_STATIC_DIR = os.path.join(_SRC_DIR, "admin_static")
_STATIC_FILES: Mapping[str, Tuple[str, str]] = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/static/app.css": ("app.css", "text/css; charset=utf-8"),
    "/static/app.js": ("app.js", "application/javascript; charset=utf-8"),
}

_SECRET_REDACT_PATTERNS = (
    re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]+"),
    re.compile(r"(?i)(basic\s+)[A-Za-z0-9._~+/=-]+"),
    re.compile(r"(?i)((?:access_token|refresh_token|client_secret|owner_code|cookie_secret|bridge_token|master_bearer|code_verifier|token|secret|code)\s*[=:]\s*)([^\s&,\"'\]}]+)"),
)


# ---------------------------------------------------------------------------
# Helpers: config, loopback validation, redaction, atomic writes
# ---------------------------------------------------------------------------

def _env_int(name: str, default: int, minimum: int = 1, maximum: int = 65535) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        val = int(raw)
    except ValueError as exc:
        raise ValueError(f"Invalid integer for {name}: {raw!r}") from exc
    if val < minimum or val > maximum:
        raise ValueError(f"{name} must be between {minimum} and {maximum}, got {val}")
    return val


def resolve_conf_dir(conf_dir: Optional[str] = None) -> str:
    if conf_dir and str(conf_dir).strip():
        return os.path.expanduser(str(conf_dir).strip())
    for key in ("MCP_CONF_DIR", "MCP_PROXY_CONF"):
        val = os.environ.get(key, "").strip()
        if val:
            return os.path.expanduser(val)
    return os.path.expanduser(DEFAULT_CONF_DIR)


def is_loopback_host(host: str) -> bool:
    """Return True strictly for loopback addresses (127.0.0.1, ::1, localhost)."""
    if not isinstance(host, str):
        return False
    h = host.strip().lower()
    if not h:
        return False
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    if h in _LOOPBACK_HOSTS:
        return True
    try:
        ip = ipaddress.ip_address(h)
        return ip.is_loopback
    except ValueError:
        return False


def validate_bind_host(host: str) -> str:
    """Enforce hard loopback-only bind regardless of MCP_ALLOW_REMOTE."""
    if not is_loopback_host(host):
        raise ValueError(
            f"Refusing to bind admin server to non-loopback host {host!r}. "
            "Admin server is strictly restricted to loopback (127.0.0.1 / ::1 / localhost)."
        )
    h = host.strip()
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    return h


def _read_secret_file(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return ""


def _write_file_0600(path: str, content: str) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, mode=0o700, exist_ok=True)
        try:
            os.chmod(parent, 0o700)
        except OSError:
            pass
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(content)
        f.flush()
        try:
            os.fsync(f.fileno())
        except OSError:
            pass
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _ct_eq(a: str, b: str) -> bool:
    return hmac.compare_digest(str(a).encode("utf-8"), str(b).encode("utf-8"))


def redact_text(text: str, extra_secrets: Sequence[str] = ()) -> str:
    """Redact known secrets and token patterns from text."""
    if not isinstance(text, str):
        return str(text)
    out = text
    for sec in extra_secrets:
        if sec and len(sec) >= 4:
            out = out.replace(sec, "[REDACTED]")
    for pat in _SECRET_REDACT_PATTERNS:
        out = pat.sub(r"\1[REDACTED]", out)
    # Strip/escape control characters other than tab/newline
    out = "".join(
        ch if (ord(ch) >= 32 or ch in ("\n", "\t")) else f"\\x{ord(ch):02x}"
        for ch in out
    )
    return out


def redact_headers(
    headers: Mapping[str, str],
    extra_secrets: Sequence[str] = (),
) -> Dict[str, str]:
    redacted: Dict[str, str] = {}
    for k, v in headers.items():
        if k.lower() in _SENSITIVE_HEADER_NAMES:
            redacted[k] = "[REDACTED]"
        else:
            redacted[k] = redact_text(str(v), extra_secrets=extra_secrets)
    return redacted


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64u_decode(text: str) -> bytes:
    pad = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode((text + pad).encode("ascii"))


def _token_id(kind: str, raw_token: str) -> str:
    prefix = "at" if kind == "access" else "rt"
    digest = hashlib.sha256(str(raw_token).encode("utf-8")).hexdigest()[:24]
    return f"{prefix}_{digest}"


def _token_preview(raw_token: str) -> str:
    tok = str(raw_token or "")
    if len(tok) > 16:
        return f"{tok[:10]}...{tok[-4:]}"
    if len(tok) > 6:
        return f"{tok[:4]}..."
    return "***"


def _record_resource(rec: Mapping[str, Any]) -> str:
    res = rec.get("resource")
    if isinstance(res, str) and res.strip():
        return res.strip()
    sid = rec.get("server_id")
    if isinstance(sid, str) and sid.strip():
        return f"/mcp/{sid.strip()}"
    return "/mcp"


# ---------------------------------------------------------------------------
# Session cookie signing / verification
# ---------------------------------------------------------------------------

def sign_session_cookie(cookie_secret: str, csrf_token: str, expires_at: int) -> str:
    payload = json.dumps(
        {"exp": int(expires_at), "csrf": csrf_token},
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    body = _b64u_encode(payload)
    sig = hmac.new(
        cookie_secret.encode("utf-8"),
        body.encode("ascii"),
        hashlib.sha256,
    ).digest()
    return f"{body}.{_b64u_encode(sig)}"


def verify_session_cookie(cookie_secret: str, raw_value: str) -> Optional[Dict[str, Any]]:
    if not cookie_secret or not raw_value or "." not in raw_value:
        return None
    parts = raw_value.split(".", 1)
    if len(parts) != 2:
        return None
    body, sig_b64 = parts
    expected_sig = _b64u_encode(
        hmac.new(
            cookie_secret.encode("utf-8"),
            body.encode("ascii"),
            hashlib.sha256,
        ).digest()
    )
    if not hmac.compare_digest(sig_b64, expected_sig):
        return None
    try:
        payload = json.loads(_b64u_decode(body).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(payload, dict):
        return None
    exp = payload.get("exp")
    csrf = payload.get("csrf")
    if not isinstance(exp, (int, float)) or not isinstance(csrf, str) or not csrf:
        return None
    if time.time() > float(exp):
        return None
    return {"exp": int(exp), "csrf": csrf}


# ---------------------------------------------------------------------------
# Local loopback HTTP client helper (no Origin header)
# ---------------------------------------------------------------------------

def _loopback_http_request(
    port: int,
    method: str,
    path: str,
    *,
    headers: Optional[Dict[str, str]] = None,
    body: Optional[bytes] = None,
    timeout: float = UPSTREAM_TIMEOUT_SECONDS,
) -> Tuple[Optional[int], Dict[str, str], bytes, Optional[str]]:
    """Send an HTTP request strictly to 127.0.0.1:<port> with no Origin header."""
    req_headers: Dict[str, str] = {"Host": f"127.0.0.1:{port}"}
    if headers:
        for k, v in headers.items():
            if k.lower() != "origin":
                req_headers[k] = v
    conn: Optional[http.client.HTTPConnection] = None
    try:
        conn = http.client.HTTPConnection("127.0.0.1", int(port), timeout=timeout)
        conn.request(method, path, body=body, headers=req_headers)
        resp = conn.getresponse()
        raw = resp.read(MAX_MCP_TEST_BODY_BYTES + 1)
        if len(raw) > MAX_MCP_TEST_BODY_BYTES:
            raw = raw[:MAX_MCP_TEST_BODY_BYTES]
        resp_headers = {k: v for k, v in resp.getheaders()}
        return resp.status, resp_headers, raw, None
    except (OSError, http.client.HTTPException) as exc:
        return None, {}, b"", str(exc)
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def _parse_json_or_sse(raw: bytes, content_type: str) -> Any:
    """Parse JSON response or first JSON-RPC data frame from SSE response."""
    text = raw.decode("utf-8", errors="replace").strip()
    if not text:
        return None
    if "text/event-stream" in (content_type or "").lower():
        parsed_events: List[Any] = []
        for line in text.splitlines():
            if line.startswith("data:"):
                data_str = line[5:].strip()
                if not data_str:
                    continue
                try:
                    parsed_events.append(json.loads(data_str))
                except ValueError:
                    parsed_events.append(data_str)
        if len(parsed_events) == 1:
            return parsed_events[0]
        if parsed_events:
            return parsed_events[-1]
        return text
    try:
        return json.loads(text)
    except ValueError:
        return text


# ---------------------------------------------------------------------------
# Admin Server
# ---------------------------------------------------------------------------

class AdminServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: Tuple[str, int] = (DEFAULT_ADMIN_HOST, DEFAULT_ADMIN_PORT),
        *,
        conf_dir: Optional[str] = None,
        bridge_port: Optional[int] = None,
        proxy_port: Optional[int] = None,
        registry_path: Optional[str] = None,
        bridge_token_file: Optional[str] = None,
        public_host: Optional[str] = None,
    ) -> None:
        host = validate_bind_host(server_address[0])
        port = int(server_address[1])
        self.bind_host = host
        self.conf_dir = resolve_conf_dir(conf_dir)
        self.bridge_port = (
            int(bridge_port)
            if bridge_port is not None
            else _env_int("MCP_BRIDGE_PORT", _env_int("MCP_UPSTREAM_PORT", DEFAULT_BRIDGE_PORT))
        )
        self.proxy_port = (
            int(proxy_port)
            if proxy_port is not None
            else _env_int("MCP_PROXY_PORT", DEFAULT_PROXY_PORT)
        )
        self.registry_path = (
            os.path.expanduser(registry_path)
            if registry_path
            else (
                os.path.expanduser(os.environ.get("MCP_REGISTRY_FILE", "").strip())
                if os.environ.get("MCP_REGISTRY_FILE", "").strip()
                else os.path.join(self.conf_dir, "mcp_servers.json")
            )
        )
        self.bridge_token_file = (
            os.path.expanduser(bridge_token_file)
            if bridge_token_file
            else (
                os.path.expanduser(os.environ.get("MCP_BRIDGE_TOKEN_FILE", "").strip())
                if os.environ.get("MCP_BRIDGE_TOKEN_FILE", "").strip()
                else os.path.join(self.conf_dir, "bridge_token")
            )
        )
        self.public_host_override = public_host
        self._ephemeral_cookie_secret = secrets.token_urlsafe(32)
        self._registry_lock = threading.RLock()
        super().__init__((host, port), AdminRequestHandler)
        self.bound_port = int(self.server_address[1])

    def get_owner_code(self) -> str:
        return _read_secret_file(os.path.join(self.conf_dir, "owner_code"))

    def get_cookie_secret(self) -> str:
        sec = _read_secret_file(os.path.join(self.conf_dir, "cookie_secret"))
        if sec:
            return sec
        return self._ephemeral_cookie_secret

    def get_bridge_token(self) -> str:
        return _read_secret_file(self.bridge_token_file)

    def get_master_bearer(self) -> str:
        return _read_secret_file(os.path.join(self.conf_dir, "master_bearer"))

    def get_public_host(self) -> str:
        if self.public_host_override is not None:
            return self.public_host_override.strip()
        env_host = os.environ.get("MCP_PUBLIC_HOST", "").strip()
        if env_host:
            return env_host
        return _read_secret_file(os.path.join(self.conf_dir, "public_host"))

    def get_known_secrets(self) -> Tuple[str, ...]:
        items = [
            self.get_owner_code(),
            self.get_cookie_secret(),
            self.get_bridge_token(),
            self.get_master_bearer(),
        ]
        return tuple(s for s in items if s)

    def store_path(self) -> str:
        return os.path.join(self.conf_dir, "store.json")

    def allowed_hosts(self) -> frozenset:
        p = self.bound_port
        hosts = {
            f"127.0.0.1:{p}",
            f"localhost:{p}",
            f"[::1]:{p}",
        }
        if p == 80:
            hosts.update({"127.0.0.1", "localhost", "[::1]"})
        return frozenset(hosts)


# ---------------------------------------------------------------------------
# Request Handler
# ---------------------------------------------------------------------------

class AdminRequestHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: AdminServer

    def log_message(self, format: str, *args: Any) -> None:
        # Suppress noisy default stderr logs and ensure no secrets are logged
        return

    # ---- Response helpers ----

    def _write_security_headers(self) -> None:
        for k, v in _SECURITY_HEADERS:
            self.send_header(k, v)

    def _send_bytes(
        self,
        status: int,
        body: bytes,
        content_type: str,
        extra_headers: Optional[Sequence[Tuple[str, str]]] = None,
    ) -> None:
        self.send_response(status)
        self._write_security_headers()
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for k, v in extra_headers:
                self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _send_json(
        self,
        status: int,
        payload: Any,
        extra_headers: Optional[Sequence[Tuple[str, str]]] = None,
    ) -> None:
        body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        self._send_bytes(status, body, "application/json; charset=utf-8", extra_headers=extra_headers)

    def _read_json_body(self) -> Tuple[Optional[Any], Optional[Tuple[int, str]]]:
        raw_len = self.headers.get("Content-Length")
        if raw_len is None or not raw_len.strip():
            return {}, None
        try:
            length = int(raw_len.strip())
        except ValueError:
            return None, (400, "invalid_content_length")
        if length < 0:
            return None, (400, "invalid_content_length")
        if length > MAX_REQUEST_BODY_BYTES:
            return None, (413, "payload_too_large")
        if length == 0:
            return {}, None
        raw = self.rfile.read(length)
        try:
            return json.loads(raw.decode("utf-8")), None
        except (ValueError, UnicodeDecodeError):
            return None, (400, "invalid_json")

    # ---- Security & Auth checks ----

    def _validate_request_boundary(self) -> Optional[Tuple[int, str]]:
        # 1. Reject any tunnel / proxy forwarding headers
        for hdr in _TUNNEL_FORWARD_HEADERS:
            if self.headers.get(hdr) is not None:
                return 403, "forbidden_forwarding_header"

        # 2. Enforce single loopback Host header matching listening port
        host_values = self.headers.get_all("Host")
        if not host_values or len(host_values) != 1:
            return 403, "invalid_host"
        host = host_values[0].strip().lower()
        if host not in self.server.allowed_hosts():
            return 403, "invalid_host"

        # 3. For mutating methods, enforce exact same-origin Origin header
        if self.command in ("POST", "PUT", "DELETE", "PATCH"):
            origin_values = self.headers.get_all("Origin")
            if not origin_values or len(origin_values) != 1:
                return 403, "forbidden_origin"
            origin = origin_values[0].strip().lower()
            expected_origin = f"http://{host}"
            if origin != expected_origin:
                return 403, "forbidden_origin"

        return None

    def _get_authenticated_session(self) -> Optional[Dict[str, Any]]:
        raw_cookie = self.headers.get("Cookie", "")
        if not raw_cookie:
            return None
        jar: http.cookies.SimpleCookie = http.cookies.SimpleCookie()
        try:
            jar.load(raw_cookie)
        except http.cookies.CookieError:
            return None
        morsel = jar.get(SESSION_COOKIE_NAME)
        if morsel is None or not morsel.value:
            return None
        return verify_session_cookie(self.server.get_cookie_secret(), morsel.value)

    def _require_auth(self, *, require_csrf: bool = False) -> Optional[Dict[str, Any]]:
        session = self._get_authenticated_session()
        if session is None:
            self._send_json(401, {"error": "unauthorized"})
            return None
        if require_csrf:
            csrf_hdr = (self.headers.get("X-CSRF-Token") or "").strip()
            if not csrf_hdr or not hmac.compare_digest(csrf_hdr, session["csrf"]):
                self._send_json(403, {"error": "invalid_csrf_token"})
                return None
        return session

    # ---- HTTP method dispatch ----

    def do_GET(self) -> None:
        self._dispatch()

    def do_HEAD(self) -> None:
        self._dispatch()

    def do_POST(self) -> None:
        self._dispatch()

    def do_PUT(self) -> None:
        self._dispatch()

    def do_DELETE(self) -> None:
        self._dispatch()

    def do_PATCH(self) -> None:
        self._dispatch()

    def _dispatch(self) -> None:
        err = self._validate_request_boundary()
        if err is not None:
            self._send_json(err[0], {"error": err[1]})
            return

        try:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
        except ValueError:
            self._send_json(400, {"error": "invalid_request"})
            return

        # Static assets
        if path in _STATIC_FILES:
            if self.command not in ("GET", "HEAD"):
                self._send_json(405, {"error": "method_not_allowed"})
                return
            self._serve_static(path)
            return

        if path.startswith("/static/"):
            self._send_json(404, {"error": "not_found"})
            return

        # Auth endpoints
        if path == "/api/auth/session":
            if self.command != "GET":
                self._send_json(405, {"error": "method_not_allowed"})
                return
            self._handle_auth_session()
            return

        if path == "/api/auth/login":
            if self.command != "POST":
                self._send_json(405, {"error": "method_not_allowed"})
                return
            self._handle_auth_login()
            return

        if path == "/api/auth/logout":
            if self.command != "POST":
                self._send_json(405, {"error": "method_not_allowed"})
                return
            session = self._require_auth(require_csrf=True)
            if session is None:
                return
            self._handle_auth_logout()
            return

        # All other /api/* routes require authentication (+ CSRF for mutating methods)
        if path.startswith("/api/"):
            require_csrf = self.command in ("POST", "PUT", "DELETE", "PATCH")
            session = self._require_auth(require_csrf=require_csrf)
            if session is None:
                return
            self._dispatch_api(parsed)
            return

        self._send_json(404, {"error": "not_found"})

    def _serve_static(self, path: str) -> None:
        filename, content_type = _STATIC_FILES[path]
        full_path = os.path.realpath(os.path.join(_STATIC_DIR, filename))
        static_root = os.path.realpath(_STATIC_DIR)
        if not full_path.startswith(static_root + os.sep):
            self._send_json(403, {"error": "forbidden"})
            return
        try:
            with open(full_path, "rb") as f:
                data = f.read()
        except OSError:
            self._send_json(404, {"error": "static_asset_missing"})
            return
        self._send_bytes(200, data, content_type)

    # ---- Auth handlers ----

    def _handle_auth_session(self) -> None:
        session = self._get_authenticated_session()
        if session is None:
            self._send_json(200, {"authenticated": False})
            return
        self._send_json(200, {
            "authenticated": True,
            "csrf_token": session["csrf"],
            "expires_at": session["exp"],
        })

    def _handle_auth_login(self) -> None:
        body, err = self._read_json_body()
        if err is not None:
            self._send_json(err[0], {"error": err[1]})
            return
        if not isinstance(body, dict):
            self._send_json(400, {"error": "invalid_request"})
            return
        submitted = body.get("owner_code")
        if not isinstance(submitted, str) or not submitted:
            self._send_json(401, {"error": "invalid_credentials"})
            return
        expected = self.server.get_owner_code()
        if not expected:
            self._send_json(503, {"error": "owner_code_not_configured"})
            return
        if not _ct_eq(submitted.strip(), expected):
            self._send_json(401, {"error": "invalid_credentials"})
            return

        csrf_token = secrets.token_urlsafe(24)
        expires_at = int(time.time()) + SESSION_TTL_SECONDS
        signed = sign_session_cookie(self.server.get_cookie_secret(), csrf_token, expires_at)
        cookie_val = (
            f"{SESSION_COOKIE_NAME}={signed}; HttpOnly; SameSite=Strict; "
            f"Path=/; Max-Age={SESSION_TTL_SECONDS}"
        )
        self._send_json(
            200,
            {"ok": True, "csrf_token": csrf_token, "expires_at": expires_at},
            extra_headers=[("Set-Cookie", cookie_val)],
        )

    def _handle_auth_logout(self) -> None:
        cookie_val = (
            f"{SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
        )
        self._send_json(200, {"ok": True}, extra_headers=[("Set-Cookie", cookie_val)])

    # ---- Authenticated API routing ----

    def _dispatch_api(self, parsed: urllib.parse.ParseResult) -> None:
        parts = [urllib.parse.unquote(p) for p in parsed.path.split("/") if p]

        # Observability & Logs
        if parts == ["api", "overview"]:
            if self.command != "GET":
                return self._send_json(405, {"error": "method_not_allowed"})
            return self._api_overview()

        if parts == ["api", "logs"]:
            if self.command != "GET":
                return self._send_json(405, {"error": "method_not_allowed"})
            return self._api_logs(parsed)

        # MCP Server Registry Manager
        if parts == ["api", "servers"]:
            if self.command == "GET":
                return self._api_servers_list()
            if self.command == "POST":
                return self._api_servers_create()
            return self._send_json(405, {"error": "method_not_allowed"})

        if parts == ["api", "servers", "import"]:
            if self.command != "POST":
                return self._send_json(405, {"error": "method_not_allowed"})
            return self._api_servers_import()

        if parts == ["api", "servers", "reload"]:
            if self.command != "POST":
                return self._send_json(405, {"error": "method_not_allowed"})
            return self._api_servers_reload()

        if len(parts) == 3 and parts[0] == "api" and parts[1] == "servers":
            server_id = parts[2]
            if self.command == "PUT":
                return self._api_servers_update(server_id)
            if self.command == "DELETE":
                return self._api_servers_delete(server_id)
            return self._send_json(405, {"error": "method_not_allowed"})

        # OAuth & Clients Management
        if parts == ["api", "oauth", "state"]:
            if self.command != "GET":
                return self._send_json(405, {"error": "method_not_allowed"})
            return self._api_oauth_state()

        if (
            len(parts) == 5
            and parts[0] == "api"
            and parts[1] == "oauth"
            and parts[2] == "pending"
            and parts[4] in ("approve", "deny")
        ):
            if self.command != "POST":
                return self._send_json(405, {"error": "method_not_allowed"})
            return self._api_oauth_pending_action(parts[3], parts[4])

        if (
            len(parts) == 5
            and parts[0] == "api"
            and parts[1] == "oauth"
            and parts[2] == "clients"
            and parts[4] == "revoke"
        ):
            if self.command != "POST":
                return self._send_json(405, {"error": "method_not_allowed"})
            return self._api_oauth_client_revoke(parts[3])

        if parts == ["api", "oauth", "tokens", "revoke"]:
            if self.command != "POST":
                return self._send_json(405, {"error": "method_not_allowed"})
            return self._api_oauth_tokens_revoke()

        # Interactive MCP Endpoint Tester
        if parts == ["api", "mcp-test", "run"]:
            if self.command != "POST":
                return self._send_json(405, {"error": "method_not_allowed"})
            return self._api_mcp_test_run()

        self._send_json(404, {"error": "not_found"})

    # ---- Backend client helpers ----

    def _call_bridge(
        self,
        method: str,
        path: str,
        *,
        body: Optional[bytes] = None,
        require_token: bool = True,
        timeout: float = UPSTREAM_TIMEOUT_SECONDS,
    ) -> Tuple[Optional[int], Any, Optional[str]]:
        headers: Dict[str, str] = {}
        if require_token:
            tok = self.server.get_bridge_token()
            if tok:
                headers["X-Bridge-Token"] = tok
        if body is not None:
            headers["Content-Type"] = "application/json"
        status, resp_headers, raw, err = _loopback_http_request(
            self.server.bridge_port,
            method,
            path,
            headers=headers,
            body=body,
            timeout=timeout,
        )
        if err is not None:
            return None, None, err
        parsed = _parse_json_or_sse(raw, resp_headers.get("Content-Type", ""))
        return status, parsed, None

    def _call_proxy(
        self,
        method: str,
        path: str,
        *,
        body: Optional[bytes] = None,
        timeout: float = UPSTREAM_TIMEOUT_SECONDS,
    ) -> Tuple[Optional[int], Any, Optional[str]]:
        headers: Dict[str, str] = {}
        tok = self.server.get_bridge_token()
        if tok:
            headers["X-Bridge-Token"] = tok
        if body is not None:
            headers["Content-Type"] = "application/json"
        status, resp_headers, raw, err = _loopback_http_request(
            self.server.proxy_port,
            method,
            path,
            headers=headers,
            body=body,
            timeout=timeout,
        )
        if err is not None:
            return None, None, err
        parsed = _parse_json_or_sse(raw, resp_headers.get("Content-Type", ""))
        return status, parsed, None

    # ---- Registry helpers ----

    def _load_registry_snapshot(self) -> mcp_registry.RegistrySnapshot:
        return mcp_registry.load_registry(path=self.server.registry_path)

    def _serialize_server_spec(
        self,
        spec: mcp_registry.ServerSpec,
        *,
        default_server: str,
    ) -> Dict[str, Any]:
        public_host = self.server.get_public_host()
        endpoint_path = f"/mcp/{spec.id}"
        local_url = f"http://127.0.0.1:{self.server.proxy_port}{endpoint_path}"
        public_url = f"https://{public_host}{endpoint_path}" if public_host else ""
        env_masked = [
            {
                "key": k,
                "masked": True,
                "has_value": True,
                "placeholder": MASKED_ENV_PLACEHOLDER,
            }
            for k in sorted(spec.env.keys())
        ]
        return {
            "id": spec.id,
            "command": spec.command,
            "args": list(spec.args),
            "cwd": spec.cwd,
            "enabled": spec.enabled,
            "description": spec.description,
            "pool_size": spec.pool.pool_size,
            "idle_ttl": spec.pool.idle_ttl,
            "scopes": list(spec.auth.scopes),
            "is_default": spec.id == default_server,
            "synthetic": spec.synthetic,
            "endpoint_path": endpoint_path,
            "local_url": local_url,
            "public_url": public_url,
            "env_keys": [item["key"] for item in env_masked],
            "env_masked": env_masked,
            "env": {item["key"]: MASKED_ENV_PLACEHOLDER for item in env_masked},
        }

    def _trigger_bridge_reload(self) -> Dict[str, Any]:
        status, data, err = self._call_bridge("POST", "/internal/reload", body=b"{}")
        if err is not None:
            return {
                "reloaded": False,
                "bridge_reachable": False,
                "error": f"Bridge unreachable: {err}",
            }
        if status == 200 and isinstance(data, dict):
            return {
                "reloaded": True,
                "bridge_reachable": True,
                "status": 200,
                "servers": data.get("servers", []),
                "default_server": data.get("default_server"),
            }
        return {
            "reloaded": False,
            "bridge_reachable": True,
            "status": status,
            "error": data.get("error") if isinstance(data, dict) else f"HTTP {status}",
        }

    # ---- Offline store.json helpers (using src/server.py store_file_lock) ----

    def _read_offline_store_locked(self) -> Dict[str, Any]:
        path = self.server.store_path()
        if not os.path.exists(path):
            return {"clients": {}, "codes": {}, "access": {}, "refresh": {}, "pending": {}}
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            raise ValueError("store.json root is not an object")
        for bucket in ("clients", "codes", "access", "refresh", "pending"):
            val = data.setdefault(bucket, {})
            if not isinstance(val, dict):
                raise ValueError(f"store.json bucket '{bucket}' is not an object")
        return data

    def _write_offline_store_locked(self, data: Mapping[str, Any]) -> None:
        path = self.server.store_path()
        tmp = f"{path}.{os.getpid()}.{threading.get_ident()}.{secrets.token_hex(6)}.tmp"
        try:
            _write_file_0600(tmp, json.dumps(data))
            os.replace(tmp, path)
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
        except Exception:
            try:
                if os.path.exists(tmp):
                    os.unlink(tmp)
            except OSError:
                pass
            raise

    def _build_sanitized_oauth_state_from_store(self) -> Dict[str, Any]:
        now = time.time()
        with proxy_server.store_file_lock(self.server.conf_dir):
            data = self._read_offline_store_locked()

        pending_out: List[Dict[str, Any]] = []
        for req_id, rec in data.get("pending", {}).items():
            if not isinstance(rec, dict):
                continue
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

        clients_out: List[Dict[str, Any]] = []
        for cid, cli in data.get("clients", {}).items():
            if not isinstance(cli, dict):
                continue
            clients_out.append({
                "client_id": cid,
                "client_name": cli.get("name", ""),
                "auth_method": cli.get("auth_method", "client_secret_post"),
                "redirect_uris": list(cli.get("redirect_uris", [])),
                "has_secret": bool((cli.get("secret") or "").strip()),
                "created_at": cli.get("created", 0),
            })
        clients_out.sort(key=lambda item: item.get("created_at", 0), reverse=True)

        tokens_out: List[Dict[str, Any]] = []
        for raw_tok, rec in data.get("access", {}).items():
            if not isinstance(rec, dict):
                continue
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
            if not isinstance(rec, dict):
                continue
            exp = rec.get("exp", 0)
            is_non_expiring = (
                bool(rec.get("non_expiring"))
                or exp == 0
                or exp > now + 50 * 365 * 86400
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

        return {
            "pending": pending_out,
            "clients": clients_out,
            "tokens": tokens_out,
            "source": "offline_store",
        }

    # ---- API: Observability & Logs ----

    def _api_overview(self) -> None:
        # 1. Bridge /healthz
        b_status, b_data, b_err = self._call_bridge("GET", "/healthz", require_token=False)
        bridge_reachable = b_err is None and b_status == 200 and isinstance(b_data, dict)
        bridge_health = b_data if bridge_reachable else None

        # 2. Proxy OAuth state (or offline store fallback)
        p_status, p_data, p_err = self._call_proxy("GET", "/internal/oauth/state")
        proxy_reachable = p_err is None and p_status == 200 and isinstance(p_data, dict)
        pending_count = 0
        clients_count = 0
        tokens_count = 0
        oauth_source = "proxy"
        if proxy_reachable and isinstance(p_data, dict):
            pending_count = len(p_data.get("pending", []))
            clients_count = len(p_data.get("clients", []))
            tokens_count = len(p_data.get("tokens", []))
        else:
            # Check plain /healthz to distinguish unreachable vs auth mismatch
            hz_status, _, _, hz_err = _loopback_http_request(
                self.server.proxy_port, "GET", "/healthz", timeout=2.0
            )
            if hz_err is None and hz_status == 200:
                proxy_reachable = True
            oauth_source = "offline_store"
            try:
                offline = self._build_sanitized_oauth_state_from_store()
                pending_count = len(offline["pending"])
                clients_count = len(offline["clients"])
                tokens_count = len(offline["tokens"])
            except Exception:
                pass

        # 3. Configured servers summary
        servers_summary: List[Dict[str, Any]] = []
        default_server = "default"
        registry_error = None
        try:
            snap = self._load_registry_snapshot()
            default_server = snap.default_server
            for spec in snap.list_servers():
                servers_summary.append({
                    "id": spec.id,
                    "enabled": spec.enabled,
                    "is_default": spec.id == snap.default_server,
                    "pool_size": spec.pool.pool_size,
                    "endpoint_path": f"/mcp/{spec.id}",
                    "description": spec.description,
                })
        except Exception as exc:
            registry_error = str(exc)

        self._send_json(200, {
            "epoch": int(time.time()),
            "isolation": {
                "admin_bind": f"{self.server.bind_host}:{self.server.bound_port}",
                "bridge_bind": f"127.0.0.1:{self.server.bridge_port}",
                "proxy_bind": f"127.0.0.1:{self.server.proxy_port}",
                "public_host": self.server.get_public_host(),
                "bridge_reachable": bridge_reachable,
                "proxy_reachable": proxy_reachable,
                "tunnel_isolated": True,
            },
            "bridge": bridge_health,
            "bridge_error": b_err if not bridge_reachable else None,
            "oauth": {
                "source": oauth_source,
                "pending_count": pending_count,
                "clients_count": clients_count,
                "tokens_count": tokens_count,
            },
            "default_server": default_server,
            "servers": servers_summary,
            "registry_error": registry_error,
        })

    def _api_logs(self, parsed: urllib.parse.ParseResult) -> None:
        qs = urllib.parse.parse_qs(parsed.query)
        try:
            bridge_after = max(0, int((qs.get("bridge_after") or ["0"])[0]))
            proxy_after = max(0, int((qs.get("proxy_after") or ["0"])[0]))
            limit = max(1, min(500, int((qs.get("limit") or ["100"])[0])))
        except ValueError:
            self._send_json(400, {"error": "invalid_query"})
            return

        service_filter = (qs.get("service") or ["all"])[0].strip().lower()
        if service_filter not in ("all", "bridge", "proxy"):
            service_filter = "all"
        level_filter = (qs.get("level") or [""])[0].strip().upper()
        query_filter = (qs.get("q") or [""])[0].strip().lower()

        known_secrets = self.server.get_known_secrets()
        merged: List[Dict[str, Any]] = []
        bridge_next_seq = bridge_after
        proxy_next_seq = proxy_after
        bridge_reachable = False
        proxy_reachable = False

        if service_filter in ("all", "bridge"):
            b_status, b_data, b_err = self._call_bridge(
                "GET", f"/internal/logs?after={bridge_after}&limit={limit}"
            )
            if b_err is None and b_status == 200 and isinstance(b_data, dict):
                bridge_reachable = True
                bridge_next_seq = int(b_data.get("next_seq", bridge_after))
                for entry in b_data.get("entries", []):
                    if isinstance(entry, dict):
                        merged.append({
                            "seq": entry.get("seq", 0),
                            "ts": str(entry.get("ts", "")),
                            "service": "bridge",
                            "level": str(entry.get("level", "INFO")).upper(),
                            "message": redact_text(str(entry.get("message", "")), extra_secrets=known_secrets),
                        })

        if service_filter in ("all", "proxy"):
            p_status, p_data, p_err = self._call_proxy(
                "GET", f"/internal/logs?after={proxy_after}&limit={limit}"
            )
            if p_err is None and p_status == 200 and isinstance(p_data, dict):
                proxy_reachable = True
                proxy_next_seq = int(p_data.get("next_seq", proxy_after))
                for entry in p_data.get("entries", []):
                    if isinstance(entry, dict):
                        merged.append({
                            "seq": entry.get("seq", 0),
                            "ts": str(entry.get("ts", "")),
                            "service": "proxy",
                            "level": str(entry.get("level", "INFO")).upper(),
                            "message": redact_text(str(entry.get("message", "")), extra_secrets=known_secrets),
                        })

        # Sort chronologically by ISO timestamp, tie-breaking on service + seq
        merged.sort(key=lambda e: (e["ts"], e["service"], e["seq"]))

        filtered: List[Dict[str, Any]] = []
        for item in merged:
            if level_filter and level_filter != "ALL" and item["level"] != level_filter:
                continue
            if query_filter:
                haystack = f"{item['service']} {item['level']} {item['message']}".lower()
                if query_filter not in haystack:
                    continue
            filtered.append(item)

        if len(filtered) > limit:
            filtered = filtered[-limit:]

        self._send_json(200, {
            "entries": filtered,
            "bridge_next_seq": bridge_next_seq,
            "proxy_next_seq": proxy_next_seq,
            "bridge_reachable": bridge_reachable,
            "proxy_reachable": proxy_reachable,
        })

    # ---- API: MCP Server Registry Manager ----

    def _api_servers_list(self) -> None:
        try:
            snap = self._load_registry_snapshot()
        except mcp_registry.RegistryError as exc:
            self._send_json(500, {"error": "registry_error", "detail": str(exc)})
            return
        servers = [
            self._serialize_server_spec(spec, default_server=snap.default_server)
            for spec in snap.list_servers()
        ]
        self._send_json(200, {
            "default_server": snap.default_server,
            "synthetic": snap.synthetic,
            "registry_path": snap.source_path,
            "servers": servers,
        })

    def _extract_server_payload(
        self,
        body: Mapping[str, Any],
        *,
        existing_env: Optional[Mapping[str, str]] = None,
    ) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        command = body.get("command")
        if not isinstance(command, str) or not command.strip():
            return None, "command must be a non-empty string"

        raw_args = body.get("args", [])
        if isinstance(raw_args, str):
            args_list = [a for a in raw_args.splitlines() if a.strip()]
        elif isinstance(raw_args, list):
            args_list = [str(a) for a in raw_args]
        else:
            return None, "args must be a list of strings"

        cwd_val = body.get("cwd")
        if isinstance(cwd_val, str):
            cwd_val = cwd_val.strip() or None
        elif cwd_val is not None:
            return None, "cwd must be a string or null"

        enabled = body.get("enabled", True)
        if not isinstance(enabled, bool):
            return None, "enabled must be a boolean"

        description = body.get("description", "")
        if not isinstance(description, str):
            return None, "description must be a string"

        pool_size = body.get("pool_size")
        idle_ttl = body.get("idle_ttl")
        if isinstance(body.get("pool"), dict):
            pool_size = body["pool"].get("pool_size", pool_size)
            idle_ttl = body["pool"].get("idle_ttl", idle_ttl)

        pool_obj: Dict[str, Any] = {}
        if pool_size is not None and str(pool_size).strip() != "":
            try:
                pool_obj["pool_size"] = int(pool_size)
            except (TypeError, ValueError):
                return None, "pool_size must be an integer >= 1"
        if idle_ttl is not None and str(idle_ttl).strip() != "":
            try:
                pool_obj["idle_ttl"] = float(idle_ttl)
            except (TypeError, ValueError):
                return None, "idle_ttl must be a number >= 0"

        # Merge env, preserving unchanged masked secrets when updating
        prev_env = dict(existing_env or {})
        new_env: Dict[str, str] = {}
        if "env_entries" in body and isinstance(body["env_entries"], list):
            for entry in body["env_entries"]:
                if not isinstance(entry, dict):
                    continue
                k = str(entry.get("key") or "").strip()
                if not k:
                    continue
                keep = bool(entry.get("keep", False))
                val = entry.get("value")
                if (keep or val in _ACCEPTED_MASKED_PLACEHOLDERS) and k in prev_env:
                    new_env[k] = prev_env[k]
                elif isinstance(val, str):
                    new_env[k] = val
                else:
                    new_env[k] = ""
        elif "env" in body:
            raw_env = body["env"]
            if raw_env is None:
                new_env = {}
            elif not isinstance(raw_env, dict):
                return None, "env must be an object mapping strings to strings"
            else:
                for k, v in raw_env.items():
                    if not isinstance(k, str) or not k.strip():
                        continue
                    if isinstance(v, dict):
                        if (v.get("keep") or v.get("masked")) and k in prev_env:
                            new_env[k] = prev_env[k]
                        elif isinstance(v.get("value"), str):
                            new_env[k] = v["value"]
                    elif isinstance(v, str):
                        if v in _ACCEPTED_MASKED_PLACEHOLDERS and k in prev_env:
                            new_env[k] = prev_env[k]
                        else:
                            new_env[k] = v
                    else:
                        return None, f"env.{k} value must be a string"
        else:
            new_env = prev_env

        spec_dict: Dict[str, Any] = {
            "command": command.strip(),
            "args": args_list,
            "env": new_env,
            "cwd": cwd_val,
            "enabled": enabled,
            "description": description,
        }
        if pool_obj:
            spec_dict["pool"] = pool_obj
        if isinstance(body.get("scopes"), list) and body["scopes"]:
            spec_dict["auth"] = {"scopes": body["scopes"]}
        elif isinstance(body.get("auth"), dict):
            spec_dict["auth"] = body["auth"]
        return spec_dict, None

    def _api_servers_create(self) -> None:
        body, err = self._read_json_body()
        if err is not None:
            return self._send_json(err[0], {"error": err[1]})
        if not isinstance(body, dict):
            return self._send_json(400, {"error": "invalid_request"})

        raw_id = body.get("id")
        try:
            server_id = mcp_registry.validate_server_id(raw_id, field="id")
        except mcp_registry.RegistryValidationError as exc:
            return self._send_json(400, {"error": "validation_error", "detail": str(exc)})

        spec_dict, parse_err = self._extract_server_payload(body)
        if parse_err is not None or spec_dict is None:
            return self._send_json(400, {"error": "validation_error", "detail": parse_err})

        with self.server._registry_lock:
            snap = self._load_registry_snapshot()
            servers_map = {sid: sp.to_dict() for sid, sp in snap.servers.items()}
            if server_id in servers_map and not snap.synthetic:
                return self._send_json(409, {"error": "already_exists", "detail": f"Server '{server_id}' already exists"})
            servers_map[server_id] = spec_dict
            default_server = snap.default_server
            if body.get("is_default") is True and spec_dict.get("enabled", True):
                default_server = server_id
            elif default_server not in servers_map:
                default_server = server_id

            payload = {
                "version": mcp_registry.SCHEMA_VERSION,
                "default_server": default_server,
                "servers": servers_map,
            }
            try:
                saved = mcp_registry.save_registry(payload, path=self.server.registry_path)
            except mcp_registry.RegistryError as exc:
                return self._send_json(400, {"error": "validation_error", "detail": str(exc)})

        reload_info = self._trigger_bridge_reload()
        created_spec = saved.servers[server_id]
        self._send_json(201, {
            "ok": True,
            "server": self._serialize_server_spec(created_spec, default_server=saved.default_server),
            "default_server": saved.default_server,
            "reload": reload_info,
        })

    def _api_servers_update(self, server_id: str) -> None:
        try:
            server_id = mcp_registry.validate_server_id(server_id, field="id")
        except mcp_registry.RegistryValidationError as exc:
            return self._send_json(400, {"error": "validation_error", "detail": str(exc)})

        body, err = self._read_json_body()
        if err is not None:
            return self._send_json(err[0], {"error": err[1]})
        if not isinstance(body, dict):
            return self._send_json(400, {"error": "invalid_request"})

        with self.server._registry_lock:
            snap = self._load_registry_snapshot()
            if server_id not in snap.servers:
                return self._send_json(404, {"error": "not_found", "detail": f"Server '{server_id}' not found"})
            existing_spec = snap.servers[server_id]
            spec_dict, parse_err = self._extract_server_payload(body, existing_env=existing_spec.env)
            if parse_err is not None or spec_dict is None:
                return self._send_json(400, {"error": "validation_error", "detail": parse_err})

            servers_map = {sid: sp.to_dict() for sid, sp in snap.servers.items()}
            servers_map[server_id] = spec_dict
            default_server = snap.default_server
            if body.get("is_default") is True:
                default_server = server_id

            payload = {
                "version": mcp_registry.SCHEMA_VERSION,
                "default_server": default_server,
                "servers": servers_map,
            }
            try:
                saved = mcp_registry.save_registry(payload, path=self.server.registry_path)
            except mcp_registry.RegistryError as exc:
                return self._send_json(400, {"error": "validation_error", "detail": str(exc)})

        reload_info = self._trigger_bridge_reload()
        updated_spec = saved.servers[server_id]
        self._send_json(200, {
            "ok": True,
            "server": self._serialize_server_spec(updated_spec, default_server=saved.default_server),
            "default_server": saved.default_server,
            "reload": reload_info,
        })

    def _api_servers_delete(self, server_id: str) -> None:
        with self.server._registry_lock:
            snap = self._load_registry_snapshot()
            if server_id not in snap.servers:
                return self._send_json(404, {"error": "not_found"})
            if len(snap.servers) <= 1:
                return self._send_json(
                    400,
                    {"error": "cannot_delete_last_server", "detail": "At least one MCP server must remain configured."},
                )
            servers_map = {
                sid: sp.to_dict() for sid, sp in snap.servers.items() if sid != server_id
            }
            default_server = snap.default_server
            if default_server == server_id:
                enabled_candidates = [sid for sid, sp in servers_map.items() if sp.get("enabled", True)]
                if not enabled_candidates:
                    return self._send_json(
                        400,
                        {"error": "no_enabled_default", "detail": "Cannot delete the only enabled server."},
                    )
                default_server = enabled_candidates[0]

            payload = {
                "version": mcp_registry.SCHEMA_VERSION,
                "default_server": default_server,
                "servers": servers_map,
            }
            try:
                saved = mcp_registry.save_registry(payload, path=self.server.registry_path)
            except mcp_registry.RegistryError as exc:
                return self._send_json(400, {"error": "validation_error", "detail": str(exc)})

        reload_info = self._trigger_bridge_reload()
        self._send_json(200, {
            "ok": True,
            "deleted": server_id,
            "default_server": saved.default_server,
            "reload": reload_info,
        })

    def _api_servers_import(self) -> None:
        body, err = self._read_json_body()
        if err is not None:
            return self._send_json(err[0], {"error": err[1]})
        if not isinstance(body, dict):
            return self._send_json(400, {"error": "invalid_request"})

        mode = str(body.get("mode", "merge")).strip().lower()
        if mode not in ("merge", "replace"):
            return self._send_json(400, {"error": "invalid_mode", "detail": "mode must be 'merge' or 'replace'"})
        dry_run = bool(body.get("dry_run", False))

        raw_config = body.get("config") if "config" in body else body
        if isinstance(raw_config, str):
            try:
                raw_config = json.loads(raw_config)
            except ValueError as exc:
                return self._send_json(400, {"error": "invalid_json", "detail": str(exc)})

        try:
            imported_servers, renamed_ids = mcp_registry.parse_mcp_servers_config(raw_config)
        except mcp_registry.RegistryError as exc:
            return self._send_json(400, {"error": "validation_error", "detail": str(exc)})

        with self.server._registry_lock:
            merged_servers: Dict[str, Dict[str, Any]] = {}
            existing_default: Optional[str] = None
            conflicts: List[str] = []

            if os.path.exists(self.server.registry_path):
                existing_snap = self._load_registry_snapshot()
                existing_default = existing_snap.default_server
                for sid in imported_servers:
                    if sid in existing_snap.servers:
                        conflicts.append(sid)
                if mode == "merge":
                    for sid, sp in existing_snap.servers.items():
                        merged_servers[sid] = sp.to_dict()

            for sid, sp_dict in imported_servers.items():
                merged_servers[sid] = sp_dict

            chosen_default = body.get("default_server")
            if chosen_default and chosen_default in merged_servers:
                default_server = chosen_default
            elif (
                mode == "merge"
                and existing_default
                and existing_default in merged_servers
                and merged_servers[existing_default].get("enabled", True)
            ):
                default_server = existing_default
            else:
                enabled_ids = [sid for sid, sp in merged_servers.items() if sp.get("enabled", True)]
                default_server = enabled_ids[0] if enabled_ids else next(iter(merged_servers))

            final_payload = {
                "version": mcp_registry.SCHEMA_VERSION,
                "default_server": default_server,
                "servers": merged_servers,
            }
            try:
                snapshot = mcp_registry.validate_registry_data(
                    final_payload, source_path=self.server.registry_path
                )
                if not dry_run:
                    snapshot = mcp_registry.save_registry(snapshot, path=self.server.registry_path)
            except mcp_registry.RegistryError as exc:
                return self._send_json(400, {"error": "validation_error", "detail": str(exc)})

        reload_info = None if dry_run else self._trigger_bridge_reload()
        self._send_json(200, {
            "ok": True,
            "dry_run": dry_run,
            "mode": mode,
            "imported_ids": list(imported_servers.keys()),
            "renamed_ids": renamed_ids,
            "conflicts": conflicts,
            "default_server": snapshot.default_server,
            "total_servers": len(snapshot.servers),
            "reload": reload_info,
        })

    def _api_servers_reload(self) -> None:
        reload_info = self._trigger_bridge_reload()
        status = 200 if reload_info.get("reloaded") else (503 if not reload_info.get("bridge_reachable") else 502)
        self._send_json(status, reload_info)

    # ---- API: OAuth & Clients Management ----

    def _api_oauth_state(self) -> None:
        status, data, err = self._call_proxy("GET", "/internal/oauth/state")
        if err is None and status == 200 and isinstance(data, dict):
            result = {
                "pending": data.get("pending", []),
                "clients": data.get("clients", []),
                "tokens": data.get("tokens", []),
                "source": "proxy",
                "proxy_reachable": True,
            }
            return self._send_json(200, result)

        # Offline fallback via store_file_lock
        try:
            offline = self._build_sanitized_oauth_state_from_store()
        except Exception as exc:
            return self._send_json(500, {"error": "store_read_error", "detail": str(exc)})
        offline["proxy_reachable"] = False
        if err:
            offline["proxy_error"] = err
        return self._send_json(200, offline)

    def _api_oauth_pending_action(self, request_id: str, action: str) -> None:
        safe_id = urllib.parse.quote(request_id, safe="")
        status, data, err = self._call_proxy(
            "POST", f"/internal/oauth/pending/{safe_id}/{action}", body=b"{}"
        )
        if err is not None:
            return self._send_json(
                503,
                {"error": "proxy_unreachable", "detail": f"Cannot {action} pending request while proxy is offline: {err}"},
            )
        self._send_json(status or 502, data if isinstance(data, dict) else {"error": "upstream_error"})

    def _api_oauth_client_revoke(self, client_id: str) -> None:
        safe_id = urllib.parse.quote(client_id, safe="")
        status, data, err = self._call_proxy(
            "POST", f"/internal/oauth/clients/{safe_id}/revoke", body=b"{}"
        )
        if err is None and status is not None:
            payload = data if isinstance(data, dict) else {"ok": status == 200}
            if status == 200:
                payload["source"] = "proxy"
            return self._send_json(status, payload)

        # Offline store fallback with store_file_lock
        try:
            with proxy_server.store_file_lock(self.server.conf_dir):
                store = self._read_offline_store_locked()
                if client_id not in store["clients"]:
                    return self._send_json(404, {"error": "not_found", "detail": "client not found"})
                del store["clients"][client_id]
                counts: Dict[str, int] = {}
                for bucket in ("codes", "access", "refresh", "pending"):
                    bmap = store.setdefault(bucket, {})
                    keys = [k for k, v in bmap.items() if isinstance(v, dict) and v.get("client_id") == client_id]
                    for k in keys:
                        del bmap[k]
                    counts[bucket] = len(keys)
                self._write_offline_store_locked(store)
            return self._send_json(200, {
                "ok": True,
                "client_id": client_id,
                "revoked": counts,
                "source": "offline_store",
            })
        except Exception as exc:
            return self._send_json(500, {"error": "store_write_error", "detail": str(exc)})

    def _api_oauth_tokens_revoke(self) -> None:
        body, err = self._read_json_body()
        if err is not None:
            return self._send_json(err[0], {"error": err[1]})
        if not isinstance(body, dict):
            return self._send_json(400, {"error": "invalid_request"})

        revoke_all = body.get("all") is True
        token_id = body.get("token_id")
        if not revoke_all and (not isinstance(token_id, str) or not token_id.strip()):
            return self._send_json(400, {"error": "invalid_request", "detail": "Provide 'all': true or 'token_id'"})

        req_bytes = json.dumps(body).encode("utf-8")
        status, data, call_err = self._call_proxy(
            "POST", "/internal/oauth/tokens/revoke", body=req_bytes
        )
        if call_err is None and status is not None:
            payload = data if isinstance(data, dict) else {"ok": status == 200}
            if status == 200:
                payload["source"] = "proxy"
            return self._send_json(status, payload)

        # Offline store fallback with store_file_lock
        try:
            with proxy_server.store_file_lock(self.server.conf_dir):
                store = self._read_offline_store_locked()
                if revoke_all:
                    counts = {
                        "codes": len(store.get("codes", {})),
                        "access": len(store.get("access", {})),
                        "refresh": len(store.get("refresh", {})),
                    }
                    store["codes"] = {}
                    store["access"] = {}
                    store["refresh"] = {}
                    self._write_offline_store_locked(store)
                    return self._send_json(200, {
                        "ok": True,
                        "revoked_all": True,
                        "revoked": counts,
                        "source": "offline_store",
                    })

                target_id = str(token_id).strip()
                found_type = None
                for kind in ("access", "refresh"):
                    bmap = store.get(kind, {})
                    match_key = None
                    for raw_tok in bmap:
                        if _ct_eq(_token_id(kind, raw_tok), target_id):
                            match_key = raw_tok
                            break
                    if match_key is not None:
                        del bmap[match_key]
                        found_type = kind
                        break
                if found_type is None:
                    return self._send_json(404, {"error": "not_found", "detail": "token not found"})
                self._write_offline_store_locked(store)
                return self._send_json(200, {
                    "ok": True,
                    "token_id": target_id,
                    "type": found_type,
                    "source": "offline_store",
                })
        except Exception as exc:
            return self._send_json(500, {"error": "store_write_error", "detail": str(exc)})

    # ---- API: Interactive MCP Endpoint Tester ----

    def _api_mcp_test_run(self) -> None:
        body, err = self._read_json_body()
        if err is not None:
            return self._send_json(err[0], {"error": err[1]})
        if not isinstance(body, dict):
            return self._send_json(400, {"error": "invalid_request"})

        target = str(body.get("target") or "bridge").strip().lower()
        if target not in ("bridge", "proxy"):
            return self._send_json(400, {"error": "invalid_target", "detail": "target must be 'bridge' or 'proxy'"})

        server_id = str(body.get("server_id") or "").strip()
        if server_id:
            try:
                server_id = mcp_registry.validate_server_id(server_id, field="server_id")
            except mcp_registry.RegistryValidationError as exc:
                return self._send_json(400, {"error": "invalid_server_id", "detail": str(exc)})
            mcp_path = f"/mcp/{server_id}"
        else:
            mcp_path = "/mcp"

        tool_name = body.get("tool_name")
        if tool_name is not None:
            tool_name = str(tool_name).strip() or None
        confirm_tool_call = body.get("confirm_tool_call") is True
        if tool_name and not confirm_tool_call:
            return self._send_json(400, {
                "error": "confirmation_required",
                "detail": "tools/call requires explicit confirm_tool_call: true",
            })

        tool_args = body.get("tool_args", {})
        if tool_args is None:
            tool_args = {}
        if not isinstance(tool_args, dict):
            return self._send_json(400, {"error": "invalid_tool_args", "detail": "tool_args must be a JSON object"})

        protocol_version = str(body.get("protocol_version") or "2025-03-26").strip()
        accept_hdr = str(body.get("accept") or "application/json, text/event-stream").strip()

        base_headers: Dict[str, str] = {
            "Content-Type": "application/json",
            "Accept": accept_hdr,
        }
        if target == "bridge":
            target_port = self.server.bridge_port
            tok = self.server.get_bridge_token()
            if tok:
                base_headers["X-Bridge-Token"] = tok
        else:
            target_port = self.server.proxy_port
            bearer = self.server.get_master_bearer()
            if not bearer:
                return self._send_json(400, {
                    "error": "missing_master_bearer",
                    "detail": "master_bearer file not found in config directory",
                })
            base_headers["Authorization"] = f"Bearer {bearer}"

        known_secrets = self.server.get_known_secrets()
        steps: List[Dict[str, Any]] = []
        session_id: Optional[str] = None
        server_info: Any = None
        negotiated_protocol: Optional[str] = None
        discovered_tools: List[Dict[str, Any]] = []
        overall_ok = True

        def _redact_obj(obj: Any) -> Any:
            if isinstance(obj, str):
                return redact_text(obj, extra_secrets=known_secrets)
            if isinstance(obj, list):
                return [_redact_obj(i) for i in obj]
            if isinstance(obj, dict):
                return {k: _redact_obj(v) for k, v in obj.items()}
            return obj

        def _run_step(
            step_name: str,
            method: str,
            payload_obj: Optional[Dict[str, Any]] = None,
            sid: Optional[str] = None,
        ) -> Tuple[bool, Optional[int], Dict[str, str], Any]:
            hdrs = dict(base_headers)
            if sid:
                hdrs["Mcp-Session-Id"] = sid
            req_bytes = (
                json.dumps(payload_obj, separators=(",", ":")).encode("utf-8")
                if payload_obj is not None
                else None
            )
            t0 = time.monotonic()
            st, r_hdrs, raw, err_msg = _loopback_http_request(
                target_port,
                method,
                mcp_path,
                headers=hdrs,
                body=req_bytes,
                timeout=MCP_TEST_STEP_TIMEOUT,
            )
            latency_ms = round((time.monotonic() - t0) * 1000.0, 2)
            parsed_resp = (
                _parse_json_or_sse(raw, r_hdrs.get("Content-Type", ""))
                if err_msg is None
                else None
            )
            step_ok = (
                err_msg is None
                and st is not None
                and 200 <= st < 300
                and not (isinstance(parsed_resp, dict) and "error" in parsed_resp)
            )
            steps.append({
                "step": step_name,
                "method": method,
                "path": mcp_path,
                "ok": step_ok,
                "status": st,
                "latency_ms": latency_ms,
                "error": redact_text(err_msg, extra_secrets=known_secrets) if err_msg else None,
                "request_headers": redact_headers(hdrs, extra_secrets=known_secrets),
                "request_body": _redact_obj(payload_obj),
                "response_headers": redact_headers(r_hdrs, extra_secrets=known_secrets),
                "response_body": _redact_obj(parsed_resp),
            })
            return step_ok, st, r_hdrs, parsed_resp

        try:
            # Step 1: initialize
            init_payload = {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": protocol_version,
                    "capabilities": {},
                    "clientInfo": {"name": "astrolabe-admin-tester", "version": "1.0.0"},
                },
            }
            ok1, _, r_hdrs1, r_body1 = _run_step("initialize", "POST", init_payload)
            for hk, hv in r_hdrs1.items():
                if hk.lower() == "mcp-session-id" and hv.strip():
                    session_id = hv.strip()
                    break
            if isinstance(r_body1, dict) and isinstance(r_body1.get("result"), dict):
                server_info = r_body1["result"].get("serverInfo")
                negotiated_protocol = r_body1["result"].get("protocolVersion")

            if not ok1:
                overall_ok = False
            else:
                # Step 2: notifications/initialized
                notif_payload = {
                    "jsonrpc": "2.0",
                    "method": "notifications/initialized",
                    "params": {},
                }
                ok2, _, _, _ = _run_step(
                    "notifications/initialized", "POST", notif_payload, sid=session_id
                )
                if not ok2:
                    overall_ok = False
                else:
                    # Step 3: tools/list
                    tools_payload = {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/list",
                        "params": {},
                    }
                    ok3, _, _, r_body3 = _run_step(
                        "tools/list", "POST", tools_payload, sid=session_id
                    )
                    if not ok3:
                        overall_ok = False
                    else:
                        if isinstance(r_body3, dict):
                            res = r_body3.get("result")
                            if isinstance(res, dict) and isinstance(res.get("tools"), list):
                                discovered_tools = _redact_obj(res["tools"])

                        # Step 4 (optional): confirmed tools/call
                        if tool_name and confirm_tool_call:
                            call_payload = {
                                "jsonrpc": "2.0",
                                "id": 3,
                                "method": "tools/call",
                                "params": {
                                    "name": tool_name,
                                    "arguments": tool_args,
                                },
                            }
                            ok4, _, _, _ = _run_step(
                                f"tools/call ({tool_name})", "POST", call_payload, sid=session_id
                            )
                            if not ok4:
                                overall_ok = False
        finally:
            # Step 5: Guaranteed session cleanup
            if session_id:
                _run_step("cleanup (DELETE)", "DELETE", None, sid=session_id)

        self._send_json(200, {
            "ok": overall_ok,
            "target": target,
            "endpoint": f"http://127.0.0.1:{target_port}{mcp_path}",
            "server_id": server_id or "default",
            "protocol_version": negotiated_protocol,
            "server_info": _redact_obj(server_info),
            "tools": discovered_tools,
            "session_cleaned": bool(session_id),
            "steps": steps,
        })


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------

def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="admin.py",
        description="Astrolabe standalone localhost-only Admin GUI for GeminiWebMCP.",
    )
    parser.add_argument(
        "--host",
        default=os.environ.get("MCP_ADMIN_HOST", DEFAULT_ADMIN_HOST),
        help="Bind host (strictly loopback only; default 127.0.0.1).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=_env_int("MCP_ADMIN_PORT", DEFAULT_ADMIN_PORT),
        help="Bind port (default MCP_ADMIN_PORT or 8030).",
    )
    parser.add_argument(
        "--conf-dir",
        default=None,
        help="Config directory containing owner_code, cookie_secret, bridge_token, store.json, mcp_servers.json.",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        validate_bind_host(args.host)
        httpd = AdminServer(
            (args.host, args.port),
            conf_dir=args.conf_dir,
        )
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"Error binding admin server: {exc}", file=sys.stderr)
        return 1

    print(
        f"Astrolabe Local Admin GUI listening on http://{httpd.bind_host}:{httpd.bound_port} "
        f"(bridge=127.0.0.1:{httpd.bridge_port}, proxy=127.0.0.1:{httpd.proxy_port})",
        flush=True,
    )
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
