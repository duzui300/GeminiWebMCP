"""Bounded-time HTTP request body readers (Content-Length and chunked framing).

Delegates framing and deadline enforcement to ``common.http_body``.
Python 3.9+ standard library only.
"""
from __future__ import annotations

from typing import Any, Optional, Tuple

from common.http_body import (
    _apply_remaining_timeout,
    _read_exact_bounded,
    _readline_bounded,
    _restore_socket_timeout,
    read_chunked_body as _common_read_chunked_body,
    read_request_body as _common_read_request_body,
)

from . import config


def _effective_body_timeout() -> float:
    body_t = float(config.get_setting("BODY_READ_TIMEOUT") or 0.0)
    sock_t = float(config.get_setting("CLIENT_SOCKET_TIMEOUT") or 0.0)
    if body_t > 0.0 and sock_t > 0.0:
        return min(body_t, sock_t)
    return body_t if body_t > 0.0 else sock_t


def read_request_body(
    handler: Any,
    max_bytes: Optional[int] = None,
) -> Tuple[Optional[bytes], int]:
    """Read Content-Length or chunked Transfer-Encoding request body with size & time limits."""
    limit = int(config.get_setting("MAX_BODY_BYTES")) if max_bytes is None else max_bytes
    timeout = _effective_body_timeout()
    chunked_reader = getattr(handler, "_read_chunked", None)
    return _common_read_request_body(
        handler,
        limit,
        timeout=timeout if timeout > 0.0 else None,
        chunked_reader=chunked_reader,
    )


def read_chunked_body(
    handler: Any,
    max_bytes: Optional[int] = None,
) -> Tuple[Optional[bytes], int]:
    """Read a chunked Transfer-Encoding request body with size, chunk-count, and time limits."""
    limit = int(config.get_setting("MAX_BODY_BYTES")) if max_bytes is None else max_bytes
    timeout = _effective_body_timeout()
    return _common_read_chunked_body(
        handler,
        limit,
        timeout=timeout if timeout > 0.0 else None,
    )


__all__ = [
    "_apply_remaining_timeout",
    "_effective_body_timeout",
    "_read_exact_bounded",
    "_readline_bounded",
    "_restore_socket_timeout",
    "read_chunked_body",
    "read_request_body",
]
