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

from common.logging import (
    LogRingBuffer,
    sanitize_log_message as _common_sanitize_log_message,
)
from common.net import (
    ct_eq as _ct_eq,
    host_header_hostname as _host_header_hostname,
    is_loopback_host as _is_loopback_bind,
    parse_host_header as _parse_host_header,
    validate_bind_host as _common_validate_bind_host,
)
from common.types import ProxyHandlerProtocol

from . import config, errors, origin as origin_mod, rate_limit, runtime_state, store

_rate_lock: threading.Lock = rate_limit._rate_lock
_auth_fails_by_ip: Dict[str, List[float]] = rate_limit._auth_fails_by_ip
_auth_fails_global: List[float] = rate_limit._auth_fails_global
_dcr_times_by_ip: Dict[str, List[float]] = rate_limit._dcr_times_by_ip
_dcr_times_global: List[float] = rate_limit._dcr_times_global
_authorize_times_by_ip: Dict[str, List[float]] = rate_limit._authorize_times_by_ip
_authorize_times_global: List[float] = rate_limit._authorize_times_global
_prune_rate_buckets = rate_limit._prune_rate_buckets
_auth_rate_limited = rate_limit._auth_rate_limited
_record_auth_fail = rate_limit._record_auth_fail
_clear_auth_fails = rate_limit._clear_auth_fails
_check_dcr_rate = rate_limit._check_dcr_rate
_check_authorize_rate = rate_limit._check_authorize_rate
_check_status_rate = rate_limit._check_status_rate

_LOG_BUFFER: LogRingBuffer = LogRingBuffer(
    max_entries=config.LOG_RING_MAX_ENTRIES, max_chars=config.LOG_RING_MAX_LINE_LEN, service="proxy",
)
_log_ring_lock: threading.Lock = _LOG_BUFFER._lock
_log_ring: Deque[Dict[str, Any]] = _LOG_BUFFER._entries
_log_seq: int = 0


def reset_state() -> None:
    """Reset rate-limiting buckets and log ring buffer (used on server module reload)."""
    global _LOG_BUFFER, _log_ring_lock, _log_ring, _log_seq
    rate_limit.reset_rate_state()
    _LOG_BUFFER = LogRingBuffer(
        max_entries=config.LOG_RING_MAX_ENTRIES, max_chars=config.LOG_RING_MAX_LINE_LEN, service="proxy",
    )
    _log_ring_lock, _log_ring, _log_seq = _LOG_BUFFER._lock, _LOG_BUFFER._entries, 0
    config.sync_facade_attr("_LOG_BUFFER", _LOG_BUFFER)
    config.sync_facade_attr("_log_ring_lock", _log_ring_lock)
    config.sync_facade_attr("_log_ring", _log_ring)
    config.sync_facade_attr("_log_seq", 0)


def _validate_bind_host(host: str, allow_remote: Optional[bool] = None, *, cfg: Optional[config.ProxyConfig] = None) -> None:
    allow = config.resolve_config(cfg).allow_remote if allow_remote is None else allow_remote
    _common_validate_bind_host(host, allow_remote=allow, service_name="proxy", exc_cls=SystemExit)


def _valid_host(handler: ProxyHandlerProtocol) -> bool:
    return origin_mod._resolve_request_context(handler) is not None


def _matches_resolved_https_origin(
    parsed_origin: urllib.parse.SplitResult,
    resolved: origin_mod._RequestOrigin,
) -> bool:
    if parsed_origin.scheme != "https":
        return False
    if parsed_origin.path or parsed_origin.query or parsed_origin.fragment:
        return False
    if parsed_origin.username is not None or parsed_origin.password is not None:
        return False
    host = (parsed_origin.hostname or "").lower().rstrip(".")
    if host != resolved.host:
        return False
    base_u = urllib.parse.urlsplit(resolved.base_url)
    expected_port = base_u.port if base_u.port is not None else 443
    actual_port = parsed_origin.port if parsed_origin.port is not None else 443
    return actual_port == expected_port


def _log_authorize_origin_reject(
    handler: ProxyHandlerProtocol,
    reason: str,
    origin_hdr: str,
    resolved: Optional[origin_mod._RequestOrigin],
) -> bool:
    hosts = ", ".join(handler.headers.get_all("Host") or [])
    r_host = resolved.host if resolved is not None else "-"
    r_base = resolved.base_url if resolved is not None else "-"
    addr_fn = getattr(handler, "address_string", None)
    addr = str(addr_fn()) if callable(addr_fn) else "?"
    _log(
        f"{addr} authorize_origin_reject reason={reason} "
        f"origin={origin_hdr[:160]!r} host={hosts[:120]!r} resolved_host={r_host!r} base={r_base!r}",
        log_buffer=runtime_state.log_buffer_for(handler),
    )
    return False


def _valid_loopback_authorize_origin(
    handler: ProxyHandlerProtocol,
    parsed_origin: urllib.parse.SplitResult,
) -> bool:
    host = (parsed_origin.hostname or "").lower().rstrip(".")
    if parsed_origin.scheme not in ("http", "https") or not _is_loopback_bind(host):
        return False
    hosts = handler.headers.get_all("Host") or []
    if len(hosts) != 1:
        return False
    _, req_port = _parse_host_header(hosts[0])
    default_port = 443 if parsed_origin.scheme == "https" else 80
    origin_port = parsed_origin.port if parsed_origin.port is not None else default_port
    if req_port is not None:
        return origin_port == req_port
    return origin_port == runtime_state.config_for(handler).listen_port


def _valid_authorize_origin(
    handler: ProxyHandlerProtocol,
    req_origin: Optional[origin_mod._RequestOrigin] = None,
) -> bool:
    resolved = req_origin if req_origin is not None else origin_mod._resolve_request_context(handler)
    origins = handler.headers.get_all("Origin") or []
    origin_hdr = (origins[0] if origins else "").strip()
    if resolved is None:
        return _log_authorize_origin_reject(handler, "host_unresolved", origin_hdr, resolved)
    if len(origins) > 1:
        return _log_authorize_origin_reject(handler, "multiple_origins", origin_hdr, resolved)
    if not origin_hdr:
        return True
    if origin_hdr.lower() == "null":
        # Some browsers/webviews submit same-origin forms from an opaque origin.
        # POST approvals still require owner_code or cookie + per-request CSRF token below.
        if str(getattr(handler, "command", "")).upper() == "POST":
            return True
        return _log_authorize_origin_reject(handler, "null_origin", origin_hdr, resolved)
    try:
        u = urllib.parse.urlsplit(origin_hdr)
        _ = u.port
    except ValueError:
        return _log_authorize_origin_reject(handler, "bad_origin_url", origin_hdr, resolved)
    if u.path or u.query or u.fragment or u.username is not None or u.password is not None:
        return _log_authorize_origin_reject(handler, "origin_has_path_or_userinfo", origin_hdr, resolved)
    if _matches_resolved_https_origin(u, resolved):
        return True
    if not resolved.is_loopback:
        return _log_authorize_origin_reject(handler, "public_origin_mismatch", origin_hdr, resolved)
    return _valid_loopback_authorize_origin(handler, u)


def _valid_machine_origin(
    handler: ProxyHandlerProtocol,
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
    try:
        u = urllib.parse.urlsplit(origin_hdr)
        _ = u.port
    except ValueError:
        return False
    return _matches_resolved_https_origin(u, resolved)


def _rightmost_untrusted_ip(header_values: List[str]) -> Optional[str]:
    parts = [
        p.strip()
        for hdr in header_values
        for p in hdr.split(",")
        if p.strip()
    ]
    if not parts:
        return None
    for candidate in reversed(parts):
        if not _is_loopback_bind(candidate):
            return candidate[:64]
    return parts[-1][:64]


def _client_ip(handler: ProxyHandlerProtocol) -> str:
    peer = ""
    if getattr(handler, "client_address", None):
        peer = str(handler.client_address[0] or "").strip()
    if _is_loopback_bind(peer):
        client_ip_header = runtime_state.config_for(handler).client_ip_header
        if client_ip_header:
            hdr_vals = handler.headers.get_all(client_ip_header) or []
            picked = _rightmost_untrusted_ip(hdr_vals)
            if picked:
                return picked
        xff_headers = handler.headers.get_all("X-Forwarded-For") or []
        picked_xff = _rightmost_untrusted_ip(xff_headers)
        if picked_xff:
            return picked_xff
    return peer or "unknown"


def _get_bridge_token(cfg: Optional[config.ProxyConfig] = None) -> str:
    env_tok = os.environ.get("MCP_BRIDGE_TOKEN", "").strip()
    if env_tok:
        return env_tok
    try:
        return store._read_secret(config.resolve_config(cfg).bridge_token_file)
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
    *,
    cfg: Optional[config.ProxyConfig] = None,
) -> bytes:
    canon_resource = (
        config.resolve_config(cfg).resource_url if resource is None else resource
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
    *,
    cfg: Optional[config.ProxyConfig] = None,
) -> str:
    active = config.resolve_config(cfg)
    exp = int(time.time()) + config.CSRF_TTL
    nonce = secrets.token_urlsafe(16)
    key = store._read_secret(active.cookie_secret_file).encode("utf-8")
    payload = _csrf_payload(
        exp, nonce, cookie_val, client_id, redirect_uri, resource, scope, cfg=active
    )
    sig = hmac.new(key, payload, hashlib.sha256).hexdigest()
    return f"{exp}.{nonce}.{sig}"


def _valid_csrf_token(
    token: Optional[str],
    cookie_val: Optional[str],
    client_id: str,
    redirect_uri: str,
    resource: Optional[str] = None,
    scope: str = "",
    *,
    cfg: Optional[config.ProxyConfig] = None,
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
    active = config.resolve_config(cfg)
    try:
        key = store._read_secret(active.cookie_secret_file).encode("utf-8")
    except FileNotFoundError:
        return False
    payload = _csrf_payload(
        exp, nonce, cookie_val, client_id, redirect_uri, resource, scope, cfg=active
    )
    expect = hmac.new(key, payload, hashlib.sha256).hexdigest()
    return _ct_eq(sig, expect)


def _owner_cookie_value(cfg: Optional[config.ProxyConfig] = None) -> str:
    active = config.resolve_config(cfg)
    exp = int(time.time()) + active.owner_cookie_ttl
    key = store._read_secret(active.cookie_secret_file).encode("utf-8")
    sig = hmac.new(key, f"owner:{exp}".encode("ascii"), hashlib.sha256).hexdigest()
    return f"{exp}.{sig}"


def _get_valid_owner_cookie(handler: ProxyHandlerProtocol) -> Optional[str]:
    headers = handler.headers.get_all("Cookie") or []
    try:
        key = store._read_secret(runtime_state.config_for(handler).cookie_secret_file).encode("utf-8")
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
                return str(val)
    return None


def _valid_owner_cookie(handler: ProxyHandlerProtocol) -> bool:
    return _get_valid_owner_cookie(handler) is not None


def _sanitize_log_message(raw_msg: Any, max_len: int = config.LOG_RING_MAX_LINE_LEN) -> str:
    return _common_sanitize_log_message(
        raw_msg, max_chars=max_len, whole_line_redact_tokens=(), hex_whitespace=True, truncate_suffix="",
    )


def _append_log_ring(message: str, level: str = "INFO", *, log_buffer: Optional[LogRingBuffer] = None) -> Dict[str, Any]:
    global _log_seq
    if log_buffer is not None:
        return log_buffer.append(message, level=level, service="proxy", sanitize=False)
    entry = _LOG_BUFFER.append(message, level=level, service="proxy", sanitize=False)
    _log_seq = entry["seq"]
    config.sync_facade_attr("_log_seq", _log_seq)
    return entry


def _get_log_entries(after: int = 0, limit: int = 100, *, log_buffer: Optional[LogRingBuffer] = None) -> Dict[str, Any]:
    buf = log_buffer if log_buffer is not None else _LOG_BUFFER
    return buf.query(after=after, limit=limit, max_limit=config.LOG_RING_MAX_ENTRIES)


def _log(msg: Any, level: str = "INFO", record_ring: bool = True, *, log_buffer: Optional[LogRingBuffer] = None) -> None:
    sanitized = _sanitize_log_message(msg)
    if record_ring:
        _append_log_ring(sanitized, level=level, log_buffer=log_buffer)
    print(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {sanitized}", flush=True)


def _check_internal_admin_request(
    handler: ProxyHandlerProtocol,
) -> Optional[Tuple[int, Dict[str, str]]]:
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
    cfg = runtime_state.config_for(handler)
    client_ip_header = cfg.client_ip_header
    if client_ip_header and handler.headers.get_all(client_ip_header):
        return 404, {"error": "not_found"}
    if handler.headers.get_all("Origin") or []:
        return 403, {"error": "forbidden_origin"}
    expected = _get_bridge_token(cfg=cfg)
    tok_vals = handler.headers.get_all("X-Bridge-Token") or []
    provided = tok_vals[0].strip() if len(tok_vals) == 1 else ""
    if not expected or not provided or not _ct_eq(provided, expected):
        return 401, {"error": "unauthorized"}
    return None


def _send_json(
    handler: ProxyHandlerProtocol,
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


def _cors(handler: ProxyHandlerProtocol) -> None:
    handler.send_header("Access-Control-Allow-Origin", "*")
    handler.send_header("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
    handler.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization, Accept, Mcp-Session-Id, MCP-Protocol-Version")
    handler.send_header("Access-Control-Expose-Headers", "WWW-Authenticate, Mcp-Session-Id")
