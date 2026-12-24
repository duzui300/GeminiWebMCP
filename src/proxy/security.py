"""Host/origin validation, client IP extraction, CSRF, rate limiting, cookies, and logging.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import threading
import time
import urllib.parse
from typing import Any, Deque, Dict, List, Mapping, Optional, Tuple

try:
    from common.logging import (
        LogRingBuffer,
        _RotatingLogStream,
        sanitize_log_message as _common_sanitize_log_message,
    )
    from common.net import (
        ct_eq as _ct_eq,
        host_header_hostname as _host_header_hostname,
        is_loopback_host as _is_loopback_bind,
        validate_bind_host as _common_validate_bind_host,
    )
except ImportError:
    from ..common.logging import (  # type: ignore[no-redef]
        LogRingBuffer,
        _RotatingLogStream,
        sanitize_log_message as _common_sanitize_log_message,
    )
    from ..common.net import (  # type: ignore[no-redef]
        ct_eq as _ct_eq,
        host_header_hostname as _host_header_hostname,
        is_loopback_host as _is_loopback_bind,
        validate_bind_host as _common_validate_bind_host,
    )

from . import config, errors, origin as origin_mod, store

_rate_lock: threading.Lock = threading.Lock()
_auth_fails_by_ip: Dict[str, List[float]] = {}
_dcr_times_by_ip: Dict[str, List[float]] = {}
_dcr_times_global: List[float] = []

_LOG_BUFFER: LogRingBuffer = LogRingBuffer(
    max_entries=config.LOG_RING_MAX_ENTRIES,
    max_chars=config.LOG_RING_MAX_LINE_LEN,
    service="proxy",
)
_log_ring_lock: threading.Lock = _LOG_BUFFER._lock
_log_ring: Deque[Dict[str, Any]] = _LOG_BUFFER._entries
_log_seq: int = 0


def reset_state() -> None:
    """Reset rate-limiting buckets and log ring buffer (used on server module reload)."""
    global _LOG_BUFFER, _log_ring_lock, _log_ring, _log_seq
    with _rate_lock:
        _auth_fails_by_ip.clear()
        _dcr_times_by_ip.clear()
        _dcr_times_global.clear()
    _LOG_BUFFER = LogRingBuffer(
        max_entries=config.LOG_RING_MAX_ENTRIES,
        max_chars=config.LOG_RING_MAX_LINE_LEN,
        service="proxy",
    )
    _log_ring_lock = _LOG_BUFFER._lock
    _log_ring = _LOG_BUFFER._entries
    _log_seq = 0
    config.sync_facade_attr("_LOG_BUFFER", _LOG_BUFFER)
    config.sync_facade_attr("_log_ring_lock", _log_ring_lock)
    config.sync_facade_attr("_log_ring", _log_ring)
    config.sync_facade_attr("_log_seq", 0)


def _validate_bind_host(host: str, allow_remote: Optional[bool] = None) -> None:
    allow = bool(config.get_setting("ALLOW_REMOTE")) if allow_remote is None else allow_remote
    _common_validate_bind_host(
        host,
        allow_remote=allow,
        service_name="proxy",
        exc_cls=SystemExit,
    )


def _valid_host(handler: Any) -> bool:
    return origin_mod._resolve_request_context(handler) is not None


def _valid_authorize_origin(
    handler: Any,
    req_origin: Optional[origin_mod._RequestOrigin] = None,
) -> bool:
    resolved = req_origin if req_origin is not None else origin_mod._resolve_request_context(handler)
    if resolved is None:
        return False
    origins = handler.headers.get_all("Origin") or []
    if len(origins) > 1:
        return False
    origin_hdr = (origins[0] if origins else "").strip()
    if not origin_hdr:
        return True
    if origin_hdr.lower() == "null":
        return False
    try:
        u = urllib.parse.urlsplit(origin_hdr)
        _ = u.port
    except ValueError:
        return False
    host = (u.hostname or "").lower().rstrip(".")
    if not host:
        return False
    if u.scheme == "https" and host == resolved.host:
        return True
    if not resolved.is_subdomain and u.scheme in ("http", "https") and _is_loopback_bind(host):
        return True
    return False


def _valid_machine_origin(
    handler: Any,
    req_origin: Optional[origin_mod._RequestOrigin] = None,
) -> bool:
    """Return True for no Origin or exactly the resolved request origin's HTTPS base_url."""
    resolved = req_origin if req_origin is not None else origin_mod._resolve_request_context(handler)
    if resolved is None:
        return False
    origins = handler.headers.get_all("Origin") or []
    if len(origins) > 1:
        return False
    origin_hdr = (origins[0] if origins else "").strip()
    if not origin_hdr:
        return True
    if origin_hdr.lower() == "null":
        return False
    return origin_hdr.rstrip("/").lower() == resolved.base_url.lower()


def _client_ip(handler: Any) -> str:
    peer = ""
    if getattr(handler, "client_address", None):
        peer = str(handler.client_address[0] or "").strip()
    if _is_loopback_bind(peer):
        client_ip_header = str(config.get_setting("CLIENT_IP_HEADER"))
        if client_ip_header:
            hdr_val = (handler.headers.get(client_ip_header) or "").strip()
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


def _get_bridge_token() -> str:
    env_tok = os.environ.get("MCP_BRIDGE_TOKEN", "").strip()
    if env_tok:
        return env_tok
    try:
        return store._read_secret(str(config.get_setting("BRIDGE_TOKEN_FILE")))
    except FileNotFoundError:
        return ""


def _csrf_binding(cookie_val: Optional[str]) -> str:
    if not cookie_val:
        return ""
    return hashlib.sha256(cookie_val.encode("utf-8")).hexdigest()


def _csrf_payload(
    exp: int,
    nonce: str,
    cookie_val: Optional[str],
    client_id: str,
    redirect_uri: str,
    resource: Optional[str],
    scope: str,
) -> bytes:
    canon_resource = (
        str(config.get_setting("RESOURCE_URL")) if resource is None else resource
    )
    return json.dumps(
        [
            "csrf-v3", exp, nonce, _csrf_binding(cookie_val),
            client_id, redirect_uri, canon_resource, scope or "",
        ],
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")


def _csrf_token(
    cookie_val: Optional[str],
    client_id: str,
    redirect_uri: str,
    resource: Optional[str] = None,
    scope: str = "",
) -> str:
    exp = int(time.time()) + config.CSRF_TTL
    nonce = secrets.token_urlsafe(16)
    key = store._read_secret(str(config.get_setting("COOKIE_SECRET_FILE"))).encode("utf-8")
    payload = _csrf_payload(exp, nonce, cookie_val, client_id, redirect_uri, resource, scope)
    sig = hmac.new(key, payload, hashlib.sha256).hexdigest()
    return f"{exp}.{nonce}.{sig}"


def _valid_csrf_token(
    token: Optional[str],
    cookie_val: Optional[str],
    client_id: str,
    redirect_uri: str,
    resource: Optional[str] = None,
    scope: str = "",
) -> bool:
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
        key = store._read_secret(str(config.get_setting("COOKIE_SECRET_FILE"))).encode("utf-8")
    except FileNotFoundError:
        return False
    payload = _csrf_payload(exp, nonce, cookie_val, client_id, redirect_uri, resource, scope)
    expect = hmac.new(key, payload, hashlib.sha256).hexdigest()
    return _ct_eq(sig, expect)


def _prune_rate_buckets(buckets: Dict[str, List[float]], cutoff: float) -> None:
    empty: List[str] = []
    for k, times in buckets.items():
        fresh = [t for t in times if t >= cutoff]
        if fresh:
            buckets[k] = fresh
        else:
            empty.append(k)
    for k in empty:
        del buckets[k]
    while len(buckets) > config._RATE_MAX_BUCKETS:
        oldest_key = min(buckets.items(), key=lambda kv: kv[1][-1])[0]
        del buckets[oldest_key]


def _auth_rate_limited(source_ip: str = "default") -> Tuple[bool, int]:
    now = time.monotonic()
    window = int(config.get_setting("AUTH_FAIL_WINDOW"))
    max_fails = int(config.get_setting("AUTH_FAIL_MAX"))
    cutoff = now - window
    with _rate_lock:
        _prune_rate_buckets(_auth_fails_by_ip, cutoff)
        fails = _auth_fails_by_ip.get(source_ip, [])
        if len(fails) >= max_fails:
            retry_after = max(1, int(fails[0] + window - now))
            return True, retry_after
    return False, 0


def _record_auth_fail(source_ip: str = "default") -> None:
    now = time.monotonic()
    window = int(config.get_setting("AUTH_FAIL_WINDOW"))
    cutoff = now - window
    with _rate_lock:
        _prune_rate_buckets(_auth_fails_by_ip, cutoff)
        bucket = _auth_fails_by_ip.setdefault(source_ip, [])
        bucket.append(now)


def _clear_auth_fails(source_ip: str = "default") -> None:
    with _rate_lock:
        _auth_fails_by_ip.pop(source_ip, None)


def _check_dcr_rate(source_ip: str = "default") -> Tuple[bool, int]:
    now = time.monotonic()
    window = int(config.get_setting("DCR_WINDOW"))
    max_per = int(config.get_setting("DCR_MAX_PER_WINDOW"))
    max_global = int(config.get_setting("DCR_GLOBAL_MAX_PER_WINDOW"))
    cutoff = now - window
    with _rate_lock:
        _dcr_times_global[:] = [t for t in _dcr_times_global if t >= cutoff]
        if len(_dcr_times_global) >= max_global:
            retry_after = max(1, int(_dcr_times_global[0] + window - now))
            return False, retry_after
        _prune_rate_buckets(_dcr_times_by_ip, cutoff)
        bucket = _dcr_times_by_ip.get(source_ip, [])
        if len(bucket) >= max_per:
            retry_after = max(1, int(bucket[0] + window - now))
            return False, retry_after
        _dcr_times_by_ip.setdefault(source_ip, []).append(now)
        _dcr_times_global.append(now)
    return True, 0


def _owner_cookie_value() -> str:
    exp = int(time.time()) + int(config.get_setting("OWNER_COOKIE_TTL"))
    key = store._read_secret(str(config.get_setting("COOKIE_SECRET_FILE"))).encode("utf-8")
    sig = hmac.new(key, f"owner:{exp}".encode("ascii"), hashlib.sha256).hexdigest()
    return f"{exp}.{sig}"


def _get_valid_owner_cookie(handler: Any) -> Optional[str]:
    headers = handler.headers.get_all("Cookie") or []
    try:
        key = store._read_secret(str(config.get_setting("COOKIE_SECRET_FILE"))).encode("utf-8")
    except FileNotFoundError:
        return None
    if not key:
        return None
    now = time.time()
    cookie_prefix = config.OWNER_COOKIE_NAME + "="
    for raw in headers:
        for part in raw.split(";"):
            part = part.strip()
            if not part.startswith(cookie_prefix):
                continue
            val = part[len(cookie_prefix):]
            exp_s, sep, sig = val.partition(".")
            if not sep or not sig:
                continue
            try:
                exp = int(exp_s)
            except ValueError:
                continue
            if exp < now:
                continue
            expect = hmac.new(
                key, f"owner:{exp}".encode("ascii"), hashlib.sha256
            ).hexdigest()
            if _ct_eq(sig, expect):
                return val
    return None


def _valid_owner_cookie(handler: Any) -> bool:
    return _get_valid_owner_cookie(handler) is not None


def _sanitize_log_message(
    raw_msg: Any,
    max_len: int = config.LOG_RING_MAX_LINE_LEN,
) -> str:
    return _common_sanitize_log_message(
        raw_msg,
        max_chars=max_len,
        whole_line_redact_tokens=(),
        hex_whitespace=True,
        truncate_suffix="",
    )


def _append_log_ring(message: str, level: str = "INFO") -> Dict[str, Any]:
    global _log_seq
    entry = _LOG_BUFFER.append(message, level=level, service="proxy", sanitize=False)
    _log_seq = entry["seq"]
    config.sync_facade_attr("_log_seq", _log_seq)
    return entry


def _get_log_entries(after: int = 0, limit: int = 100) -> Dict[str, Any]:
    return _LOG_BUFFER.query(after=after, limit=limit, max_limit=config.LOG_RING_MAX_ENTRIES)


def _log(msg: Any, level: str = "INFO", record_ring: bool = True) -> None:
    sanitized = _sanitize_log_message(msg)
    if record_ring:
        _append_log_ring(sanitized, level=level)
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    print(f"{ts} {sanitized}", flush=True)


def _check_internal_admin_request(handler: Any) -> Optional[Tuple[int, Dict[str, str]]]:
    """Enforce strict loopback-only + X-Bridge-Token guard for /internal/* routes."""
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
    for hdr_name in config._TUNNEL_FORWARD_HEADERS:
        if handler.headers.get_all(hdr_name):
            return 404, {"error": "not_found"}
    client_ip_header = str(config.get_setting("CLIENT_IP_HEADER"))
    if client_ip_header and handler.headers.get_all(client_ip_header):
        return 404, {"error": "not_found"}
    if handler.headers.get_all("Origin") or []:
        return 403, {"error": "forbidden_origin"}
    expected = _get_bridge_token()
    tok_vals = handler.headers.get_all("X-Bridge-Token") or []
    provided = tok_vals[0].strip() if len(tok_vals) == 1 else ""
    if not expected or not provided or not _ct_eq(provided, expected):
        return 401, {"error": "unauthorized"}
    return None


def _send_json(
    handler: Any,
    status: int,
    obj: Any,
    extra_headers: Optional[Mapping[str, str]] = None,
) -> None:
    payload = errors.enrich_http_error_obj(status, obj)
    body = json.dumps(payload).encode("utf-8")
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


def _cors(handler: Any) -> None:
    handler.send_header("Access-Control-Allow-Origin", "*")
    handler.send_header("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
    handler.send_header(
        "Access-Control-Allow-Headers",
        "Content-Type, Authorization, Accept, Mcp-Session-Id, MCP-Protocol-Version",
    )
    handler.send_header(
        "Access-Control-Expose-Headers",
        "WWW-Authenticate, Mcp-Session-Id",
    )
