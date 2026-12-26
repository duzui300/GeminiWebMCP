"""Shared networking, loopback validation, host header, and constant-time comparison helpers.

Python 3.9+ standard library only.
"""
from __future__ import annotations

from typing import Iterable, Optional, Tuple, Type
import hmac
import ipaddress
import urllib.parse

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})


def ct_eq(a: object, b: object) -> bool:
    """Constant-time equality for str/bytes.

    Rejects non-str/non-bytes inputs and encodes strings with ``utf-8`` +
    ``surrogatepass`` so ``hmac.compare_digest`` never raises ``TypeError`` on
    non-ASCII secrets.
    """
    if not isinstance(a, (str, bytes)) or not isinstance(b, (str, bytes)):
        return False
    a_bytes = a.encode("utf-8", "surrogatepass") if isinstance(a, str) else a
    b_bytes = b.encode("utf-8", "surrogatepass") if isinstance(b, str) else b
    return hmac.compare_digest(a_bytes, b_bytes)


def is_loopback_host(host: object) -> bool:
    """Return True strictly for loopback addresses (127.0.0.1, ::1, localhost, 127.0.0.0/8)."""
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
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def validate_bind_host(
    host: str,
    *,
    allow_remote: bool = False,
    service_name: str = "service",
    exc_cls: Type[BaseException] = SystemExit,
) -> str:
    """Validate that *host* is loopback unless *allow_remote* is True.

    Returns the normalized host string (stripped of whitespace and IPv6 brackets).
    """
    if not allow_remote and not is_loopback_host(host):
        if issubclass(exc_cls, ValueError):
            raise exc_cls(
                f"Refusing to bind {service_name} to non-loopback host {host!r}. "
                f"{service_name.capitalize()} is strictly restricted to loopback "
                "(127.0.0.1 / ::1 / localhost)."
            )
        raise exc_cls(
            f"Refusing to bind {service_name} to non-loopback host {host!r}; "
            "set MCP_ALLOW_REMOTE=1 to override."
        )
    h = host.strip() if isinstance(host, str) else ""
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    return h


def format_http_host(host: str) -> str:
    """Format a host for HTTP Host headers or URLs, bracketing IPv6 literals."""
    h = (host or "").strip()
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1].strip()
    if ":" in h:
        return f"[{h}]"
    return h


def parse_host_header(host_header: object) -> Tuple[str, Optional[int]]:
    """Parse an HTTP Host header into ``(normalized_hostname, port)``.

    Returns ``("", None)`` if the header is missing, malformed, or contains
    whitespace, userinfo, path, query, or fragment components.
    """
    if not host_header or not isinstance(host_header, str):
        return "", None
    raw = host_header.strip()
    if not raw or any(c.isspace() for c in raw):
        return "", None
    try:
        parsed = urllib.parse.urlsplit(f"http://{raw}")
        port = parsed.port
    except ValueError:
        return "", None
    if parsed.path or parsed.query or parsed.fragment or parsed.username is not None:
        return "", None
    hostname = (parsed.hostname or "").lower().rstrip(".")
    return hostname, port


def host_header_hostname(host_header: object) -> str:
    """Return the normalized lowercase hostname from an HTTP Host header, or ``""``."""
    hostname, _ = parse_host_header(host_header)
    return hostname


def is_loopback_host_header(
    host_header: object,
    expected_port: Optional[int] = None,
    *,
    allow_remote: bool = False,
    allowed_hosts: Iterable[str] = (),
) -> bool:
    """Return True if *host_header* targets loopback (or an allowed remote host)."""
    hostname, port = parse_host_header(host_header)
    if not hostname:
        return False
    if not is_loopback_host(hostname):
        if not (allow_remote and hostname in allowed_hosts):
            return False
    if expected_port is not None and port is not None and port != expected_port:
        return False
    return True


_ct_eq = ct_eq
_is_loopback_bind = is_loopback_host
_host_header_hostname = host_header_hostname

__all__ = [
    "ct_eq",
    "_ct_eq",
    "format_http_host",
    "is_loopback_host",
    "_is_loopback_bind",
    "validate_bind_host",
    "parse_host_header",
    "host_header_hostname",
    "_host_header_hostname",
    "is_loopback_host_header",
]
