"""Shared bounded-time HTTP request body reader (Content-Length & chunked framing).

Consolidates strict RFC 9112 request framing for both the OAuth proxy and the
MCP bridge, enforcing:
- Rejection of simultaneous ``Transfer-Encoding`` and ``Content-Length``
- Rejection of multiple ``Content-Length`` headers or >16-digit values
- Strict ``chunked``-only ``Transfer-Encoding`` validation
- Maximum 4096 chunks, 4096-byte chunk/trailer lines, 64 trailer lines
- Optional bounded socket deadline (returning HTTP 408 on timeout)
- Mandatory ``handler.close_connection = True`` on any framing, size, or timeout error

Python 3.9+ standard library only.
"""
from __future__ import annotations

import re
import socket
import time
from typing import Any, Callable, Optional, Tuple

from .types import (
    HeadersLike,
    HttpBodyHandlerProtocol,
    ReadableStream,
    SocketLike,
)

HEX_CHUNK_RE: re.Pattern[bytes] = re.compile(rb"^[0-9a-fA-F]{1,8}$")
MAX_CHUNKS: int = 4096
MAX_CHUNK_LINE_BYTES: int = 4096
MAX_TRAILER_LINES: int = 64
MAX_CONTENT_LENGTH_DIGITS: int = 16


def _apply_remaining_timeout(conn: Optional[SocketLike], deadline: Optional[float]) -> bool:
    """Update socket timeout to remaining deadline; return False if already expired."""
    if deadline is None:
        return True
    remaining = deadline - time.monotonic()
    if remaining <= 0.0:
        return False
    if conn is not None and hasattr(conn, "settimeout"):
        try:
            conn.settimeout(remaining)
        except OSError:
            return False
    return True


def _restore_socket_timeout(conn: Optional[SocketLike], orig_timeout: Optional[float]) -> None:
    if conn is not None and hasattr(conn, "settimeout"):
        try:
            conn.settimeout(orig_timeout)
        except OSError:
            pass


def _read_exact_bounded(
    rfile: ReadableStream,
    length: int,
    conn: Optional[SocketLike],
    deadline: Optional[float],
) -> Tuple[Optional[bytes], int]:
    out = bytearray()
    read_fn = getattr(rfile, "read1", None) or rfile.read
    while len(out) < length:
        if not _apply_remaining_timeout(conn, deadline):
            return None, 408
        want = min(65536, length - len(out))
        try:
            chunk = read_fn(want)
        except (TimeoutError, socket.timeout):
            return None, 408
        except OSError:
            return None, 400
        if not chunk:
            return None, 400
        out += chunk
    return bytes(out), 0


def _readline_bounded(
    rfile: ReadableStream,
    max_len: int,
    conn: Optional[SocketLike],
    deadline: Optional[float],
) -> Tuple[Optional[bytes], int]:
    if not _apply_remaining_timeout(conn, deadline):
        return None, 408
    try:
        line = rfile.readline(max_len)
    except (TimeoutError, socket.timeout):
        return None, 408
    except OSError:
        return None, 400
    if deadline is not None and time.monotonic() > deadline:
        return None, 408
    return line, 0


def _read_chunked_loop(
    rfile: ReadableStream,
    limit: int,
    conn: Optional[SocketLike],
    deadline: Optional[float],
) -> Tuple[Optional[bytes], int]:
    out = bytearray()
    for _ in range(MAX_CHUNKS):
        line, err = _readline_bounded(rfile, MAX_CHUNK_LINE_BYTES, conn, deadline)
        if err:
            return None, err
        if not line or not line.endswith(b"\r\n"):
            return None, 400
        size_tok = line[:-2].split(b";", 1)[0].strip()
        if not HEX_CHUNK_RE.match(size_tok):
            return None, 400
        size = int(size_tok, 16)
        if size == 0:
            for _ in range(MAX_TRAILER_LINES):
                trailer, t_err = _readline_bounded(rfile, MAX_CHUNK_LINE_BYTES, conn, deadline)
                if t_err:
                    return None, t_err
                if trailer == b"\r\n":
                    return bytes(out), 0
                if not trailer or not trailer.endswith(b"\r\n"):
                    return None, 400
            return None, 400
        if len(out) + size > limit:
            return None, 413
        chunk, c_err = _read_exact_bounded(rfile, size, conn, deadline)
        if chunk is None:
            return None, c_err
        out += chunk
        crlf, cr_err = _read_exact_bounded(rfile, 2, conn, deadline)
        if cr_err or crlf != b"\r\n":
            return None, cr_err or 400
    return None, 400


def read_chunked_body(
    handler: HttpBodyHandlerProtocol,
    max_bytes: int,
    *,
    timeout: Optional[float] = None,
) -> Tuple[Optional[bytes], int]:
    """Decode HTTP/1.1 chunked Transfer-Encoding body with strict framing and optional deadline."""
    deadline = time.monotonic() + timeout if (timeout is not None and timeout > 0.0) else None
    conn = getattr(handler, "connection", None)
    orig_timeout: Optional[float] = (
        conn.gettimeout() if (conn is not None and hasattr(conn, "gettimeout")) else None
    )
    try:
        data, err = _read_chunked_loop(handler.rfile, max_bytes, conn, deadline)
    finally:
        _restore_socket_timeout(conn, orig_timeout)
    if data is None:
        handler.close_connection = True
        return None, err
    return data, 0


def validate_body_framing(
    headers: Optional[HeadersLike],
    max_body_bytes: int,
    *,
    allow_chunked: bool = True,
) -> Tuple[Optional[int], bool, Optional[Tuple[int, str]]]:
    """Validate RFC 9112 Transfer-Encoding and Content-Length headers strictly.

    Returns ``(content_length, is_chunked, error)`` where ``error`` is
    ``(status_code, reason)`` on failure or ``None`` when valid.
    """
    if headers is None:
        return 0, False, None
    te_vals = headers.get_all("Transfer-Encoding") or []
    cl_vals = headers.get_all("Content-Length") or []
    if te_vals and cl_vals:
        return None, False, (400, "invalid_framing")
    if te_vals:
        if not allow_chunked:
            return None, False, (400, "unsupported_transfer_encoding")
        tokens = [t.strip().lower() for v in te_vals for t in v.split(",") if t.strip()]
        if tokens != ["chunked"]:
            return None, False, (400, "unsupported_transfer_encoding")
        return None, True, None
    if len(cl_vals) > 1:
        return None, False, (400, "invalid_content_length")
    if not cl_vals:
        return 0, False, None
    raw_cl = (cl_vals[0] or "").strip()
    if not (raw_cl.isascii() and raw_cl.isdigit()) or len(raw_cl) > MAX_CONTENT_LENGTH_DIGITS:
        return None, False, (400, "invalid_content_length")
    length = int(raw_cl)
    if length > max_body_bytes:
        return None, False, (413, "payload_too_large")
    return length, False, None


def read_request_body(
    handler: HttpBodyHandlerProtocol,
    max_bytes: int,
    *,
    timeout: Optional[float] = None,
    chunked_reader: Optional[Callable[[int], Tuple[Optional[bytes], int]]] = None,
) -> Tuple[Optional[bytes], int]:
    """Read Content-Length or chunked Transfer-Encoding request body with strict framing.

    Always sets ``handler.close_connection = True`` on any framing, size, or
    timeout error so keep-alive connections cannot be desynchronized.
    """
    length, is_chunked, err_info = validate_body_framing(
        handler.headers, max_bytes, allow_chunked=True
    )
    if err_info is not None:
        handler.close_connection = True
        return None, err_info[0]
    if is_chunked:
        if chunked_reader is not None:
            res, err = chunked_reader(max_bytes)
        else:
            res, err = read_chunked_body(handler, max_bytes, timeout=timeout)
        if res is None:
            handler.close_connection = True
            return None, err
        return res, 0
    if not length:
        return b"", 0
    deadline = time.monotonic() + timeout if (timeout is not None and timeout > 0.0) else None
    conn = getattr(handler, "connection", None)
    orig_timeout: Optional[float] = (
        conn.gettimeout() if (conn is not None and hasattr(conn, "gettimeout")) else None
    )
    try:
        data, err = _read_exact_bounded(handler.rfile, length, conn, deadline)
    finally:
        _restore_socket_timeout(conn, orig_timeout)
    if data is None:
        handler.close_connection = True
        return None, err
    return data, 0


__all__ = [
    "HEX_CHUNK_RE",
    "MAX_CHUNKS",
    "MAX_CHUNK_LINE_BYTES",
    "MAX_CONTENT_LENGTH_DIGITS",
    "MAX_TRAILER_LINES",
    "read_chunked_body",
    "read_request_body",
    "validate_body_framing",
]
