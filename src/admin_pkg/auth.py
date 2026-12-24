"""Authentication, HMAC session cookies, CSRF, and request boundary checks."""

from __future__ import annotations

import base64
import hashlib
import hmac
import http.cookies
import json
import secrets
import time
from typing import AbstractSet, Any, Dict, List, Mapping, Optional, Tuple

from common.net import ct_eq

SESSION_COOKIE_NAME = "mcp_admin"
SESSION_TTL_SECONDS = 12 * 3600

TUNNEL_FORWARD_HEADERS: Tuple[str, ...] = (
    "X-Forwarded-Host",
    "X-Forwarded-For",
    "CF-Connecting-IP",
    "Forwarded",
)

SECURITY_HEADERS: Tuple[Tuple[str, str], ...] = (
    ("Content-Security-Policy", "default-src 'self'"),
    ("X-Frame-Options", "DENY"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("Cache-Control", "no-store"),
)

_MUTATING_METHODS = frozenset({"POST", "PUT", "DELETE", "PATCH"})


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64u_decode(text: str) -> bytes:
    pad = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode((text + pad).encode("ascii"))


def _get_header_values(headers: Any, name: str) -> List[str]:
    """Return all values for a header name from HTTPMessage or plain Mapping."""
    if hasattr(headers, "get_all"):
        vals = headers.get_all(name)
        return list(vals) if vals else []
    target = name.lower()
    out: List[str] = []
    for k, v in headers.items():
        if str(k).lower() == target and v is not None:
            out.append(str(v))
    return out


def _get_header_first(headers: Any, name: str) -> Optional[str]:
    vals = _get_header_values(headers, name)
    return vals[0] if vals else None


def sign_session_cookie(cookie_secret: str, csrf_token: str, expires_at: int) -> str:
    """Create an HMAC-SHA256 signed session cookie value."""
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


def verify_session_cookie(
    cookie_secret: str,
    raw_value: str,
    *,
    now: Optional[float] = None,
) -> Optional[Dict[str, Any]]:
    """Verify HMAC signature and expiry of a session cookie value."""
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
    current_ts = time.time() if now is None else float(now)
    if current_ts > float(exp):
        return None
    return {"exp": int(exp), "csrf": csrf}


def validate_request_boundary(
    method: str,
    headers: Any,
    allowed_hosts: AbstractSet[str],
) -> Optional[Tuple[int, str]]:
    """Enforce forwarding-header rejection, single loopback Host, and same-origin Origin."""
    for hdr in TUNNEL_FORWARD_HEADERS:
        if _get_header_first(headers, hdr) is not None:
            return 403, "forbidden_forwarding_header"

    host_values = _get_header_values(headers, "Host")
    if not host_values or len(host_values) != 1:
        return 403, "invalid_host"
    host = host_values[0].strip().lower()
    if host not in allowed_hosts:
        return 403, "invalid_host"

    if method.upper() in _MUTATING_METHODS:
        origin_values = _get_header_values(headers, "Origin")
        if not origin_values or len(origin_values) != 1:
            return 403, "forbidden_origin"
        origin = origin_values[0].strip().lower()
        if origin != f"http://{host}":
            return 403, "forbidden_origin"

    return None


def extract_session_from_cookie_header(
    raw_cookie: str,
    cookie_secret: str,
    *,
    now: Optional[float] = None,
) -> Optional[Dict[str, Any]]:
    """Parse Cookie header and verify the admin session cookie."""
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
    return verify_session_cookie(cookie_secret, morsel.value, now=now)


def verify_csrf_token(session: Mapping[str, Any], csrf_header: Optional[str]) -> bool:
    """Constant-time comparison of X-CSRF-Token against the session CSRF token."""
    csrf_hdr = (csrf_header or "").strip()
    expected = session.get("csrf")
    if not csrf_hdr or not isinstance(expected, str) or not expected:
        return False
    return hmac.compare_digest(csrf_hdr, expected)


def authenticate_request(
    headers: Any,
    cookie_secret: str,
    *,
    require_csrf: bool = False,
    now: Optional[float] = None,
) -> Tuple[Optional[Dict[str, Any]], Optional[Tuple[int, str]]]:
    """Verify session cookie and optional CSRF header for an incoming request."""
    raw_cookie = _get_header_first(headers, "Cookie") or ""
    session = extract_session_from_cookie_header(raw_cookie, cookie_secret, now=now)
    if session is None:
        return None, (401, "unauthorized")
    if require_csrf and not verify_csrf_token(session, _get_header_first(headers, "X-CSRF-Token")):
        return None, (403, "invalid_csrf_token")
    return session, None


def build_session_response(session: Optional[Mapping[str, Any]]) -> Tuple[int, Dict[str, Any]]:
    """Build JSON response payload for GET /api/auth/session."""
    if session is None:
        return 200, {"authenticated": False}
    return 200, {
        "authenticated": True,
        "csrf_token": session["csrf"],
        "expires_at": session["exp"],
    }


def build_login_response(
    body: Any,
    expected_owner_code: str,
    cookie_secret: str,
    *,
    now: Optional[float] = None,
) -> Tuple[int, Dict[str, Any], List[Tuple[str, str]]]:
    """Validate owner_code login and return (status, payload, extra_headers)."""
    if not isinstance(body, dict):
        return 400, {"error": "invalid_request"}, []
    submitted = body.get("owner_code")
    if not isinstance(submitted, str) or not submitted:
        return 401, {"error": "invalid_credentials"}, []
    if not expected_owner_code:
        return 503, {"error": "owner_code_not_configured"}, []
    if not ct_eq(submitted.strip(), expected_owner_code):
        return 401, {"error": "invalid_credentials"}, []

    csrf_token = secrets.token_urlsafe(24)
    current_ts = int(time.time() if now is None else now)
    expires_at = current_ts + SESSION_TTL_SECONDS
    signed = sign_session_cookie(cookie_secret, csrf_token, expires_at)
    cookie_val = (
        f"{SESSION_COOKIE_NAME}={signed}; HttpOnly; SameSite=Strict; "
        f"Path=/; Max-Age={SESSION_TTL_SECONDS}"
    )
    return (
        200,
        {"ok": True, "csrf_token": csrf_token, "expires_at": expires_at},
        [("Set-Cookie", cookie_val)],
    )


def build_logout_response() -> Tuple[int, Dict[str, Any], List[Tuple[str, str]]]:
    """Build logout response clearing the admin session cookie."""
    cookie_val = f"{SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
    return 200, {"ok": True}, [("Set-Cookie", cookie_val)]
