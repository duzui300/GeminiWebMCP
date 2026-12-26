#!/usr/bin/env python3
"""Self-issued OAuth2 + Bearer auth proxy in front of DesktopCommander MCP.

Thin typed facade and CLI entry point delegating to ``src/proxy/`` submodules.
Stdlib only. No third-party dependencies.
"""
from __future__ import annotations

import os
import re
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, Type

try:
    from common.env import env_float as _env_float, env_int as _env_int
    from common.files import write_secret_file as _write_secret_file
    from common.http_server import BoundedThreadingHTTPServer
    from common.logging import LogRingBuffer, _RotatingLogStream
    from common.net import (
        ct_eq as _ct_eq, host_header_hostname as _host_header_hostname, is_loopback_host as _is_loopback_bind,
    )
    from proxy import (
        cli as _cli, config as _config, errors as _errors, internal_api as _internal_api,
        log_summary as _log_summary, mcp_proxy as _mcp_proxy, oauth as _oauth,
        origin as _origin, routing as _routing, security as _security, store as _store,
    )
except ImportError:
    from .common.env import env_float as _env_float, env_int as _env_int  # type: ignore[no-redef]
    from .common.files import write_secret_file as _write_secret_file  # type: ignore[no-redef]
    from .common.http_server import BoundedThreadingHTTPServer  # type: ignore[no-redef]
    from .common.logging import LogRingBuffer, _RotatingLogStream  # type: ignore[no-redef]
    from .common.net import (  # type: ignore[no-redef]
        ct_eq as _ct_eq, host_header_hostname as _host_header_hostname, is_loopback_host as _is_loopback_bind,
    )
    from .proxy import (  # type: ignore[no-redef]
        cli as _cli, config as _config, errors as _errors, internal_api as _internal_api,
        log_summary as _log_summary, mcp_proxy as _mcp_proxy, oauth as _oauth,
        origin as _origin, routing as _routing, security as _security, store as _store,
    )

# Refresh config and reset mutable caches on import / importlib.reload(server).
_config.bind_facade(None)
_CONFIG_LOAD_ERROR: Optional[str] = None
try:
    _config.reload_config()
except ValueError as _exc:
    _CONFIG_LOAD_ERROR = str(_exc)
    _config.reload_config(env={})
_store.reset_state()
_security.reset_state()
globals().update(_config.current_config())

_REEXPORT_MAP: Tuple[Tuple[Any, Tuple[str, ...]], ...] = (
    (_store, (
        "StoreCorruptError", "_lock", "_store_cache", "_store_sig",
        "store_file_lock", "_load_store_readonly", "_load_store", "_save_store",
        "_purge_expired", "_read_secret", "_ensure_secret_file", "_new_id",
        "_empty_store", "_record_resource", "_refresh_exp", "_token_id", "_token_preview",
    )),
    (_security, (
        "_rate_lock", "_auth_fails_by_ip", "_dcr_times_by_ip", "_dcr_times_global",
        "_LOG_BUFFER", "_log_ring_lock", "_log_ring", "_log_seq",
        "_validate_bind_host", "_valid_host", "_valid_authorize_origin",
        "_valid_machine_origin", "_client_ip", "_get_bridge_token",
        "_csrf_binding", "_csrf_token", "_valid_csrf_token", "_prune_rate_buckets",
        "_auth_rate_limited", "_record_auth_fail", "_clear_auth_fails", "_check_dcr_rate",
        "_owner_cookie_value", "_get_valid_owner_cookie", "_valid_owner_cookie",
        "_sanitize_log_message", "_append_log_ring", "_get_log_entries", "_log",
        "_check_internal_admin_request", "_send_json", "_cors",
    )),
    (_origin, (
        "_RequestOrigin", "_resolve_request_context",
    )),
    (_routing, (
        "_registry_mod", "_RegistryError", "_SERVER_ID_RE", "_RESERVED_SERVER_IDS",
        "_FallbackAuthConfig", "_FallbackServerSpec", "_FallbackRegistrySnapshot",
        "_McpRoute", "_is_valid_server_id", "_load_registry_readonly",
        "_resolve_mcp_route", "_resolve_protected_resource_route",
        "_resolve_target_resource", "_all_supported_scopes", "_valid_redirect",
        "_normalize_scope", "_valid_scope", "_redirect_host", "_redirect_trusted",
        "_s256", "_bearer_from_headers", "_parse_scopes", "_check_mcp_auth",
        "_mcp_scope_error",
    )),
)
for _src_mod, _names in _REEXPORT_MAP:
    for _name in _names:
        globals()[_name] = getattr(_src_mod, _name)

_config.bind_facade(sys.modules[__name__])


class Handler(BaseHTTPRequestHandler):
    server_version: str = "MCPAuthProxy/1.2"
    sys_version: str = ""

    def setup(self) -> None:
        super().setup()
        timeout = float(_config.get_setting("CLIENT_SOCKET_TIMEOUT"))
        if timeout > 0:
            self.connection.settimeout(timeout)

    def log_message(self, format: str, *args: Any) -> None:
        raw_msg = " ".join(str(a) for a in args)
        msg = _security._sanitize_log_message(raw_msg)
        req_path = (getattr(self, "path", "") or "").split("?", 1)[0]
        skip_ring = getattr(self, "command", "") == "GET" and req_path == "/internal/logs"
        _security._log(f"{_security._client_ip(self)} {msg}", record_ring=not skip_ring)

    def send_error(self, code: int, message: Optional[str] = None, explain: Optional[str] = None) -> None:
        _errors.send_handler_send_error_json(self, code, message=message, explain=explain)

    def _body(self, max_bytes: Optional[int] = None) -> Tuple[Optional[bytes], int]:
        return _mcp_proxy.read_request_body(self, max_bytes=max_bytes)

    def _read_chunked(self, max_bytes: Optional[int] = None) -> Tuple[Optional[bytes], int]:
        return _mcp_proxy.read_chunked_body(self, max_bytes=max_bytes)

    def do_OPTIONS(self) -> None:
        try:
            path = urllib.parse.urlparse(self.path).path
        except ValueError:
            return _security._send_json(self, 400, {"error": "invalid_request"})
        if path.startswith("/internal/"):
            rejected = _security._check_internal_admin_request(self)
            if rejected is not None:
                return _security._send_json(self, rejected[0], rejected[1])
        elif not _security._valid_host(self):
            return _security._send_json(self, 403, {"error": "forbidden_host"})
        self.send_response(204)
        if path not in ("/oauth/authorize", "/oauth/authorize/status", "/oauth/register", "/oauth/token") and not path.startswith("/internal/"):
            _security._cors(self)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_HEAD(self) -> None: _mcp_proxy.handle_head(self)
    def do_GET(self) -> None: self._route()
    def do_POST(self) -> None: self._route()
    def do_DELETE(self) -> None: self._route()
    def do_PUT(self) -> None: self._route()
    def do_PATCH(self) -> None: self._route()

    def _route(self) -> None:
        try:
            self._dispatch()
        except _store.StoreCorruptError as e:
            _security._log(f"{self.address_string()} store error: {e}")
            _security._send_json(self, 500, {"error": "server_error", "error_description": "store file is unreadable"})
        except _routing._RegistryError as e:
            _security._log(f"{self.address_string()} registry error: {e}")
            _security._send_json(self, 500, {"error": "server_error", "error_description": "registry file is unreadable"})

    def _dispatch(self) -> None:
        try:
            parsed = urllib.parse.urlparse(self.path)
        except ValueError:
            return _security._send_json(self, 400, {"error": "invalid_request"})
        if parsed.path.startswith("/internal/"):
            return self._handle_internal(parsed)
        req_origin = _origin._resolve_request_context(self)
        if req_origin is None:
            return _security._send_json(self, 403, {"error": "forbidden_host"})
        _mcp_proxy.dispatch_route(self, parsed, req_origin=req_origin)

    def _dcr(self) -> None: _oauth.handle_dcr(self)
    def _authorize_form(self, parsed: urllib.parse.ParseResult) -> None: _oauth.handle_authorize_form(self, parsed)
    def _authorize_status(self, parsed: urllib.parse.ParseResult) -> None: _oauth.handle_authorize_status(self, parsed)
    def _authorize_submit(self) -> None: _oauth.handle_authorize_submit(self)
    def _client_auth(self, form: Dict[str, List[str]]) -> Tuple[str, bool]: return _oauth.authenticate_client(self, form)
    def _token(self) -> None: _oauth.handle_token(self)
    def _issue_access(self, data: Dict[str, Any], client_id: str, scope: str, resource: Optional[str] = None) -> str: return _oauth.issue_access_token(data, client_id, scope, resource=resource)
    def _issue_refresh(self, data: Dict[str, Any], client_id: str, scope: str, resource: Optional[str] = None) -> str: return _oauth.issue_refresh_token(data, client_id, scope, resource=resource)
    def _grant_code(self, form: Dict[str, List[str]], g: Callable[[str], str]) -> None: _oauth.handle_grant_code(self, form, g)
    def _grant_refresh(self, form: Dict[str, List[str]], g: Callable[[str], str]) -> None: _oauth.handle_grant_refresh(self, form, g)
    def _handle_internal(self, parsed: urllib.parse.ParseResult) -> None: _internal_api.handle_internal(self, parsed)
    def _proxy_mcp(self, parsed: urllib.parse.ParseResult, route: _routing._McpRoute) -> None: _mcp_proxy.proxy_mcp(self, parsed, route)


class ProxyServer(BoundedThreadingHTTPServer):
    def __init__(
        self,
        server_address: Tuple[str, int],
        handler_cls: Type[BaseHTTPRequestHandler],
        max_connections: Optional[int] = None,
    ) -> None:
        cap = int(_config.get_setting("MAX_CONNECTIONS")) if max_connections is None else max(1, int(max_connections))
        super().__init__(server_address, handler_cls, max_connections=cap)
        self._overload_sem: threading.BoundedSemaphore = threading.BoundedSemaphore(max(4, min(32, cap)))

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._conn_sem.acquire(blocking=False):
            _errors.dispatch_overload_503(self, request, self._overload_sem)
            return
        try:
            ThreadingHTTPServer.process_request(self, request, client_address)
        except Exception:
            self._conn_sem.release()
            raise


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = _cli.build_parser().parse_args(argv)
    if args.check_config:
        return _cli.emit_check_config(as_json=bool(args.json), conf_dir=args.conf_dir)
    if _CONFIG_LOAD_ERROR is not None:
        print(f"Error: {_CONFIG_LOAD_ERROR}", file=sys.stderr)
        return 1

    listen_host = str(_config.get_setting("LISTEN_HOST"))
    listen_port = int(_config.get_setting("LISTEN_PORT"))
    _security._validate_bind_host(listen_host)
    log_file = str(_config.get_setting("LOG_FILE"))
    if log_file:
        log_fh = _RotatingLogStream(log_file, max_bytes=int(_config.get_setting("LOG_MAX_BYTES")))
        sys.stdout = log_fh  # type: ignore[assignment]
        sys.stderr = log_fh  # type: ignore[assignment]
    conf_dir = str(_config.get_setting("CONF_DIR"))
    os.makedirs(conf_dir, mode=0o700, exist_ok=True)
    try:
        os.chmod(conf_dir, 0o700)
    except OSError:
        pass
    for key in ("MASTER_BEARER_FILE", "OWNER_CODE_FILE", "COOKIE_SECRET_FILE", "BRIDGE_TOKEN_FILE"):
        name = str(_config.get_setting(key))
        _, created = _store._ensure_secret_file(name)
        if created:
            _security._log(f"generated {name}")
    with _store._lock, _store.store_file_lock():
        _store._save_store(_store._load_store())
    srv = ProxyServer((listen_host, listen_port), Handler)
    _security._log(
        f"mcp-auth-proxy listening on {listen_host}:{listen_port} -> upstream "
        f"{_config.get_setting('UPSTREAM_HOST')}:{_config.get_setting('UPSTREAM_PORT')}"
        f"{_config.get_setting('UPSTREAM_PATH')}"
    )
    srv.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
