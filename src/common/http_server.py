"""Shared bounded ThreadingHTTPServer base class.

Python 3.9+ standard library only.
"""
from __future__ import annotations

from http.server import ThreadingHTTPServer
import json
import socket
import threading
import time
from typing import Any, Callable, Dict, Optional, Tuple, Type


def drain_overload_socket(
    request: Any,
    *,
    drain_timeout: float = 0.2,
    max_drain_bytes: int = 65536,
) -> None:
    """Half-close write side and briefly drain unread peer bytes to avoid TCP RST."""
    try:
        request.shutdown(socket.SHUT_WR)
    except (AttributeError, OSError):
        pass
    deadline = time.monotonic() + max(0.0, drain_timeout)
    drained = 0
    while drained < max_drain_bytes:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            request.settimeout(remaining)
            chunk = request.recv(min(4096, max_drain_bytes - drained))
        except (AttributeError, OSError):
            break
        if not chunk:
            break
        drained += len(chunk)


_drain_overload_socket = drain_overload_socket


def send_overload_503(
    request: Any,
    *,
    retry_after: int = 5,
    drain_timeout: float = 0.2,
    write_timeout: float = 0.25,
    payload: Optional[Dict[str, Any]] = None,
    drain_fn: Optional[Callable[..., None]] = None,
) -> None:
    """Write a bounded HTTP 503 JSON response when connection capacity is exhausted."""
    effective_payload: Dict[str, Any] = (
        payload
        if payload is not None
        else {
            "error": "server_busy",
            "detail": "Server connection limit reached.",
            "hint": f"Wait {int(retry_after)} seconds and retry the request.",
            "retryable": True,
        }
    )
    body = json.dumps(effective_payload, separators=(",", ":")).encode("utf-8")
    raw_resp = (
        "HTTP/1.1 503 Service Unavailable\r\n"
        "Content-Type: application/json\r\n"
        f"Retry-After: {int(retry_after)}\r\n"
        f"Content-Length: {len(body)}\r\n"
        "Cache-Control: no-store\r\n"
        "X-Content-Type-Options: nosniff\r\n"
        "Connection: close\r\n"
        "\r\n"
    ).encode("ascii") + body
    try:
        request.settimeout(write_timeout)
        request.sendall(raw_resp)
    except (AttributeError, OSError):
        return
    drainer = drain_overload_socket if drain_fn is None else drain_fn
    drainer(request, drain_timeout=drain_timeout)


class BoundedThreadingHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer with a bounded semaphore concurrency cap."""

    daemon_threads = True
    allow_reuse_address = True
    overload_retry_after: int = 5
    send_overload_503_response: bool = True

    def __init__(
        self,
        server_address: Tuple[str, int],
        RequestHandlerClass: Type[Any],
        *,
        max_connections: int = 64,
        bind_and_activate: bool = True,
        send_overload_503_response: Optional[bool] = None,
        overload_handler: Optional[Callable[[Any, Any], None]] = None,
    ) -> None:
        self._max_connections = max(1, int(max_connections))
        self._conn_sem = threading.BoundedSemaphore(self._max_connections)
        if send_overload_503_response is None:
            self._send_overload_503 = bool(type(self).send_overload_503_response)
        else:
            self._send_overload_503 = bool(send_overload_503_response)
        self._overload_handler = overload_handler
        super().__init__(
            server_address,
            RequestHandlerClass,
            bind_and_activate=bind_and_activate,
        )

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._conn_sem.acquire(blocking=False):
            if self._overload_handler is not None:
                self._overload_handler(self, request)
                return
            if self._send_overload_503:
                send_overload_503(request, retry_after=self.overload_retry_after)
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._conn_sem.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._conn_sem.release()


__all__ = ["BoundedThreadingHTTPServer", "drain_overload_socket", "send_overload_503"]
