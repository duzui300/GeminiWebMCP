"""Shared bounded ThreadingHTTPServer base class.

Python 3.9+ standard library only.
"""
from __future__ import annotations

from http.server import ThreadingHTTPServer
from typing import Any, Tuple, Type
import threading


class BoundedThreadingHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer with a bounded semaphore concurrency cap."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: Tuple[str, int],
        RequestHandlerClass: Type[Any],
        *,
        max_connections: int = 64,
        bind_and_activate: bool = True,
    ) -> None:
        self._max_connections = max(1, int(max_connections))
        self._conn_sem = threading.BoundedSemaphore(self._max_connections)
        super().__init__(
            server_address,
            RequestHandlerClass,
            bind_and_activate=bind_and_activate,
        )

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._conn_sem.acquire(blocking=False):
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


__all__ = ["BoundedThreadingHTTPServer"]
