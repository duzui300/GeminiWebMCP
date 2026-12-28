"""Bounded-time HTTP request body readers (Content-Length and chunked framing).

Delegates framing and deadline enforcement to ``common.http_body``.
Python 3.9+ standard library only.
"""
from __future__ import annotations

from typing import Optional, Tuple

from common.http_body import (
    read_chunked_body as _common_read_chunked_body,
    read_request_body as _common_read_request_body,
)
from common.types import HttpBodyHandlerProtocol

from . import config, runtime_state


def _effective_body_timeout(cfg: Optional[config.ProxyConfig] = None) -> float:
    active = config.resolve_config(cfg)
    body_t = active.body_read_timeout
    sock_t = active.client_socket_timeout
    if body_t > 0.0 and sock_t > 0.0:
        return min(body_t, sock_t)
    return body_t if body_t > 0.0 else sock_t


def read_request_body(
    handler: HttpBodyHandlerProtocol,
    max_bytes: Optional[int] = None,
) -> Tuple[Optional[bytes], int]:
    """Read Content-Length or chunked Transfer-Encoding request body with size & time limits."""
    cfg = runtime_state.config_for(handler)
    limit = cfg.max_body_bytes if max_bytes is None else max_bytes
    timeout = _effective_body_timeout(cfg)
    chunked_reader = getattr(handler, "_read_chunked", None)
    return _common_read_request_body(
        handler,
        limit,
        timeout=timeout if timeout > 0.0 else None,
        chunked_reader=chunked_reader,
    )


def read_chunked_body(
    handler: HttpBodyHandlerProtocol,
    max_bytes: Optional[int] = None,
) -> Tuple[Optional[bytes], int]:
    """Read a chunked Transfer-Encoding request body with size, chunk-count, and time limits."""
    cfg = runtime_state.config_for(handler)
    limit = cfg.max_body_bytes if max_bytes is None else max_bytes
    timeout = _effective_body_timeout(cfg)
    return _common_read_chunked_body(
        handler,
        limit,
        timeout=timeout if timeout > 0.0 else None,
    )


__all__ = [
    "_effective_body_timeout",
    "read_chunked_body",
    "read_request_body",
]
