"""Bounded-time HTTP request body readers (Content-Length and chunked framing).

Python 3.9+ standard library only.
"""
from __future__ import annotations

import socket
import time
from typing import Any, Optional, Tuple

from . import config


def _effective_body_timeout() -> float:
    body_t = float(config.get_setting("BODY_READ_TIMEOUT") or 0.0)
    sock_t = float(config.get_setting("CLIENT_SOCKET_TIMEOUT") or 0.0)
    if body_t > 0.0 and sock_t > 0.0:
        return min(body_t, sock_t)
    return body_t if body_t > 0.0 else sock_t


def _apply_remaining_timeout(conn: Any, deadline: Optional[float]) -> bool:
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


def _restore_socket_timeout(conn: Any, orig_timeout: Any) -> None:
    if conn is not None and hasattr(conn, "settimeout"):
        try:
            conn.settimeout(orig_timeout)
        except OSError:
            pass


def _read_exact_bounded(
    rfile: Any,
    length: int,
    conn: Any,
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
    rfile: Any,
    max_len: int,
    conn: Any,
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


def read_request_body(
    handler: Any,
    max_bytes: Optional[int] = None,
) -> Tuple[Optional[bytes], int]:
    """Read Content-Length or chunked Transfer-Encoding request body with size & time limits."""
    limit = int(config.get_setting("MAX_BODY_BYTES")) if max_bytes is None else max_bytes
    te_vals = handler.headers.get_all("Transfer-Encoding") or []
    cl_vals = handler.headers.get_all("Content-Length") or []
    if te_vals and cl_vals:
        handler.close_connection = True
        return None, 400
    if te_vals:
        tokens = [t.strip().lower() for v in te_vals for t in v.split(",") if t.strip()]
        if tokens != ["chunked"]:
            handler.close_connection = True
            return None, 400
        res, err = handler._read_chunked(limit)
        if res is None:
            handler.close_connection = True
            return None, err
        return res, 0
    if len(cl_vals) > 1:
        handler.close_connection = True
        return None, 400
    if not cl_vals:
        return b"", 0
    raw_cl = cl_vals[0].strip()
    if not (raw_cl.isascii() and raw_cl.isdigit()) or len(raw_cl) > 16:
        handler.close_connection = True
        return None, 400
    length = int(raw_cl)
    if length > limit:
        handler.close_connection = True
        return None, 413
    if length == 0:
        return b"", 0
    timeout = _effective_body_timeout()
    deadline = time.monotonic() + timeout if timeout > 0.0 else None
    conn = getattr(handler, "connection", None)
    orig_timeout = conn.gettimeout() if (conn is not None and hasattr(conn, "gettimeout")) else None
    try:
        data, err = _read_exact_bounded(handler.rfile, length, conn, deadline)
    finally:
        _restore_socket_timeout(conn, orig_timeout)
    if data is None:
        handler.close_connection = True
        return None, err
    return data, 0


def _read_chunked_loop(
    rfile: Any,
    limit: int,
    conn: Any,
    deadline: Optional[float],
) -> Tuple[Optional[bytes], int]:
    out = bytearray()
    chunks = 0
    while True:
        chunks += 1
        if chunks > 4096:
            return None, 400
        line, err = _readline_bounded(rfile, 4096, conn, deadline)
        if err:
            return None, err
        if not line or not line.endswith(b"\r\n"):
            return None, 400
        size_tok = line[:-2].split(b";", 1)[0].strip()
        if not config._HEX_CHUNK_RE.match(size_tok):
            return None, 400
        size = int(size_tok, 16)
        if size == 0:
            for _ in range(64):
                trailer, t_err = _readline_bounded(rfile, 4096, conn, deadline)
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


def read_chunked_body(
    handler: Any,
    max_bytes: Optional[int] = None,
) -> Tuple[Optional[bytes], int]:
    """Decode HTTP/1.1 chunked Transfer-Encoding body with strict framing and deadline checks."""
    limit = int(config.get_setting("MAX_BODY_BYTES")) if max_bytes is None else max_bytes
    timeout = _effective_body_timeout()
    deadline = time.monotonic() + timeout if timeout > 0.0 else None
    conn = getattr(handler, "connection", None)
    orig_timeout = conn.gettimeout() if (conn is not None and hasattr(conn, "gettimeout")) else None
    try:
        return _read_chunked_loop(handler.rfile, limit, conn, deadline)
    finally:
        _restore_socket_timeout(conn, orig_timeout)
