"""ProxyServer HTTP server class and CLI main() entry point for the MCP auth proxy.

Python 3.9+ standard library only.
"""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler
import os
import sys
import threading
from typing import Optional, Sequence, Tuple, Type

from common.cli import emit_startup_error as _emit_startup_error
from common.http_server import BoundedThreadingHTTPServer
from common.logging import RotatingLogStream

from . import (
    cli as _cli,
    config as _config,
    errors as _errors,
    security as _security,
    store as _store,
)
from .http_handler import Handler
from .runtime_state import ProxyRuntime


class ProxyServer(BoundedThreadingHTTPServer):
    """Bounded threaded HTTP server for the MCP auth proxy with optional isolated runtime."""

    def __init__(
        self,
        server_address: Tuple[str, int],
        handler_cls: Type[BaseHTTPRequestHandler],
        max_connections: Optional[int] = None,
        *,
        runtime: Optional[ProxyRuntime] = None,
        config: Optional[_config.ProxyConfig] = None,
    ) -> None:
        if runtime is not None:
            self.runtime: Optional[ProxyRuntime] = runtime
        elif config is not None:
            self.runtime = ProxyRuntime(config)
        else:
            self.runtime = None
        active_cfg = self.runtime.config if self.runtime is not None else _config.get_config()
        cap = (
            active_cfg.max_connections
            if max_connections is None
            else max(1, int(max_connections))
        )
        self._overload_sem: threading.BoundedSemaphore = threading.BoundedSemaphore(
            max(4, min(32, cap))
        )
        super().__init__(
            server_address,
            handler_cls,
            max_connections=cap,
            overload_handler=lambda srv, req: _errors.dispatch_overload_503(
                srv, req, self._overload_sem
            ),
        )


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _cli.build_parser()
    args = parser.parse_args(argv)
    if args.check_config:
        return _cli.emit_check_config(as_json=bool(args.json), conf_dir=args.conf_dir)
    try:
        effective_env = _cli.prepare_startup_env(args.conf_dir)
        _config.reload_config(env=effective_env)
        _store.reset_state()
        _security.reset_state()
        cfg = _config.get_config()
        _security._validate_bind_host(cfg.listen_host, cfg=cfg)
        srv = ProxyServer((cfg.listen_host, cfg.listen_port), Handler)
    except (ValueError, SystemExit) as exc:
        _emit_startup_error("proxy", str(exc), as_json=bool(args.json), prog=parser.prog)
        return 1
    except OSError as exc:
        _emit_startup_error(
            "proxy", f"Error binding proxy server: {exc}", as_json=bool(args.json), prog=parser.prog
        )
        return 1

    if cfg.log_file:
        log_fh = RotatingLogStream(cfg.log_file, max_bytes=cfg.log_max_bytes)
        sys.stdout = log_fh
        sys.stderr = log_fh
    os.makedirs(cfg.conf_dir, mode=0o700, exist_ok=True)
    try:
        os.chmod(cfg.conf_dir, 0o700)
    except OSError:
        pass
    for secret_path in (
        cfg.master_bearer_file,
        cfg.owner_code_file,
        cfg.cookie_secret_file,
        cfg.bridge_token_file,
    ):
        _, created = _store._ensure_secret_file(secret_path)
        if created:
            _security._log(f"generated {secret_path}")
    with _store._lock, _store.store_file_lock():
        _store._save_store(_store._load_store())
    _security._log(
        f"mcp-auth-proxy listening on {cfg.listen_host}:{cfg.listen_port} -> upstream "
        f"{cfg.upstream_host}:{cfg.upstream_port}{cfg.upstream_path}"
    )
    srv.serve_forever()
    return 0


__all__ = ["Handler", "ProxyRuntime", "ProxyServer", "main"]
