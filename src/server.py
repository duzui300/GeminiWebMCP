#!/usr/bin/env python3
"""Self-issued OAuth2 + Bearer auth proxy in front of DesktopCommander MCP.

Thin static compatibility facade and CLI entry point delegating to
``src/proxy/`` submodules. Stdlib only. No third-party dependencies.
"""
from __future__ import annotations

import os as os
import re as re
import sys
import threading as threading
import time as time
import urllib.parse
from http.server import BaseHTTPRequestHandler as BaseHTTPRequestHandler, ThreadingHTTPServer as ThreadingHTTPServer
from typing import Optional

from common.cli import emit_startup_error as _emit_startup_error
from common.env import env_float as _env_float, env_int as _env_int
from common.files import write_secret_file as _write_secret_file
from common.http_server import BoundedThreadingHTTPServer as BoundedThreadingHTTPServer
from common.logging import LogRingBuffer as LogRingBuffer, RotatingLogStream as RotatingLogStream
from common.net import (
    ct_eq as _ct_eq,
    host_header_hostname as _host_header_hostname,
    is_loopback_host as _is_loopback_bind,
)
from common.oauth_store import token_id as _token_id, token_preview as _token_preview
from proxy import (
    cli as _cli, config as _config, errors as _errors, internal_api as _internal_api,
    log_summary as _log_summary, mcp_proxy as _mcp_proxy, oauth as _oauth,
    origin as _origin, registry_loader as _registry_loader, routing as _routing,
    security as _security, store as _store,
)
from proxy.config import (
    ACCESS_TTL as ACCESS_TTL, AGGREGATE_MODE as AGGREGATE_MODE, ALLOW_REMOTE as ALLOW_REMOTE,
    AUTH_FAIL_DELAY as AUTH_FAIL_DELAY, AUTH_FAIL_GLOBAL_MAX as AUTH_FAIL_GLOBAL_MAX,
    AUTH_FAIL_MAX as AUTH_FAIL_MAX, AUTH_FAIL_WINDOW as AUTH_FAIL_WINDOW,
    AUTHORIZE_GLOBAL_MAX_PER_WINDOW as AUTHORIZE_GLOBAL_MAX_PER_WINDOW,
    AUTHORIZE_MAX_PER_WINDOW as AUTHORIZE_MAX_PER_WINDOW,
    AUTHORIZE_MAX_QUERY_LEN as AUTHORIZE_MAX_QUERY_LEN,
    AUTHORIZE_MAX_STATE_LEN as AUTHORIZE_MAX_STATE_LEN,
    AUTHORIZE_STATUS_GLOBAL_MAX_PER_WINDOW as AUTHORIZE_STATUS_GLOBAL_MAX_PER_WINDOW,
    AUTHORIZE_STATUS_MAX_PER_WINDOW as AUTHORIZE_STATUS_MAX_PER_WINDOW,
    AUTHORIZE_STATUS_WINDOW as AUTHORIZE_STATUS_WINDOW, AUTHORIZE_WINDOW as AUTHORIZE_WINDOW,
    BODY_READ_TIMEOUT as BODY_READ_TIMEOUT, BRIDGE_TOKEN_FILE as BRIDGE_TOKEN_FILE,
    CLIENT_IP_HEADER as CLIENT_IP_HEADER, CLIENT_SOCKET_TIMEOUT as CLIENT_SOCKET_TIMEOUT,
    CODE_TTL as CODE_TTL, CONF_DIR as CONF_DIR, COOKIE_SECRET_FILE as COOKIE_SECRET_FILE,
    CSRF_TTL as CSRF_TTL, DCR_GLOBAL_MAX_PER_WINDOW as DCR_GLOBAL_MAX_PER_WINDOW,
    DCR_MAX_CLIENTS as DCR_MAX_CLIENTS, DCR_MAX_PER_WINDOW as DCR_MAX_PER_WINDOW,
    DCR_MAX_REDIRECT_URIS as DCR_MAX_REDIRECT_URIS,
    DCR_MAX_REDIRECT_URI_LEN as DCR_MAX_REDIRECT_URI_LEN, DCR_WINDOW as DCR_WINDOW,
    FORM_MAX_BYTES as FORM_MAX_BYTES, HOP_BY_HOP as HOP_BY_HOP,
    LISTEN_HOST as LISTEN_HOST, LISTEN_PORT as LISTEN_PORT, LOG_FILE as LOG_FILE,
    LOG_MAX_BYTES as LOG_MAX_BYTES, LOG_RING_MAX_ENTRIES as LOG_RING_MAX_ENTRIES,
    LOG_RING_MAX_LINE_LEN as LOG_RING_MAX_LINE_LEN, MASTER_BEARER_FILE as MASTER_BEARER_FILE,
    MAX_ACCESS_PER_CLIENT as MAX_ACCESS_PER_CLIENT, MAX_BODY_BYTES as MAX_BODY_BYTES,
    MAX_CONNECTIONS as MAX_CONNECTIONS, MAX_PENDING_REQUESTS as MAX_PENDING_REQUESTS,
    MAX_REFRESH_PER_CLIENT as MAX_REFRESH_PER_CLIENT,
    MCP_READ_ONLY_METHODS as MCP_READ_ONLY_METHODS, OWNER_CODE_FILE as OWNER_CODE_FILE,
    OWNER_COOKIE_NAME as OWNER_COOKIE_NAME, OWNER_COOKIE_TTL as OWNER_COOKIE_TTL,
    PENDING_TTL as PENDING_TTL, PUBLIC_BASE as PUBLIC_BASE,
    PUBLIC_BASE_DOMAIN as PUBLIC_BASE_DOMAIN, PUBLIC_HOST as PUBLIC_HOST,
    REFRESH_ROTATE as REFRESH_ROTATE, REFRESH_TTL as REFRESH_TTL,
    REGISTRY_FILE as REGISTRY_FILE, RESOURCE_URL as RESOURCE_URL,
    RESPONSE_HOP_BY_HOP as RESPONSE_HOP_BY_HOP, SCOPES as SCOPES, STORE_FILE as STORE_FILE,
    TRUST_FORWARDED_HOST as TRUST_FORWARDED_HOST,
    TRUSTED_REDIRECT_HOSTS as TRUSTED_REDIRECT_HOSTS, UPSTREAM_HOST as UPSTREAM_HOST,
    UPSTREAM_PATH as UPSTREAM_PATH, UPSTREAM_PORT as UPSTREAM_PORT,
    UPSTREAM_SSE_TIMEOUT as UPSTREAM_SSE_TIMEOUT, UPSTREAM_TIMEOUT as UPSTREAM_TIMEOUT,
    _HEX_CHUNK_RE as _HEX_CHUNK_RE, _LOG_REDACT_TOKENS as _LOG_REDACT_TOKENS,
    _RATE_MAX_BUCKETS as _RATE_MAX_BUCKETS, _TUNNEL_FORWARD_HEADERS as _TUNNEL_FORWARD_HEADERS,
)
from proxy.http_handler import Handler as Handler
from proxy.origin import (
    _RequestOrigin as _RequestOrigin,
    _resolve_request_context as _resolve_request_context,
)
from proxy.registry_loader import (
    _FallbackAuthConfig as _FallbackAuthConfig,
    _FallbackRegistrySnapshot as _FallbackRegistrySnapshot,
    _FallbackServerSpec as _FallbackServerSpec,
    _RESERVED_SERVER_IDS as _RESERVED_SERVER_IDS,
    _RegistryError as _RegistryError,
    _SERVER_ID_RE as _SERVER_ID_RE,
    _is_valid_server_id as _is_valid_server_id,
    _load_registry_readonly as _load_registry_readonly,
    _registry_mod as _registry_mod,
)
from proxy.routing import (
    _McpRoute as _McpRoute, _all_supported_scopes as _all_supported_scopes,
    _bearer_from_headers as _bearer_from_headers, _check_mcp_auth as _check_mcp_auth,
    _mcp_scope_error as _mcp_scope_error, _normalize_scope as _normalize_scope,
    _parse_scopes as _parse_scopes, _redirect_host as _redirect_host,
    _redirect_trusted as _redirect_trusted, _resolve_mcp_route as _resolve_mcp_route,
    _resolve_protected_resource_route as _resolve_protected_resource_route,
    _resolve_target_resource as _resolve_target_resource, _s256 as _s256,
    _valid_redirect as _valid_redirect, _valid_scope as _valid_scope,
)
from proxy.runtime import ProxyRuntime as ProxyRuntime, ProxyServer as ProxyServer, main as main
from proxy.security import (
    _LOG_BUFFER as _LOG_BUFFER, _append_log_ring as _append_log_ring,
    _auth_fails_by_ip as _auth_fails_by_ip, _auth_rate_limited as _auth_rate_limited,
    _check_dcr_rate as _check_dcr_rate,
    _check_internal_admin_request as _check_internal_admin_request,
    _clear_auth_fails as _clear_auth_fails, _client_ip as _client_ip, _cors as _cors,
    _csrf_binding as _csrf_binding, _csrf_token as _csrf_token,
    _dcr_times_by_ip as _dcr_times_by_ip, _dcr_times_global as _dcr_times_global,
    _get_bridge_token as _get_bridge_token, _get_log_entries as _get_log_entries,
    _get_valid_owner_cookie as _get_valid_owner_cookie, _log as _log,
    _log_ring as _log_ring, _log_ring_lock as _log_ring_lock, _log_seq as _log_seq,
    _owner_cookie_value as _owner_cookie_value, _prune_rate_buckets as _prune_rate_buckets,
    _rate_lock as _rate_lock, _record_auth_fail as _record_auth_fail,
    _sanitize_log_message as _sanitize_log_message, _send_json as _send_json,
    _valid_authorize_origin as _valid_authorize_origin,
    _valid_csrf_token as _valid_csrf_token, _valid_host as _valid_host,
    _valid_machine_origin as _valid_machine_origin,
    _valid_owner_cookie as _valid_owner_cookie, _validate_bind_host as _validate_bind_host,
)
from proxy.store import (
    StoreCorruptError as StoreCorruptError, _empty_store as _empty_store,
    _ensure_secret_file as _ensure_secret_file, _load_store as _load_store,
    _load_store_readonly as _load_store_readonly, _lock as _lock, _new_id as _new_id,
    _purge_expired as _purge_expired, _read_secret as _read_secret,
    _record_resource as _record_resource, _refresh_exp as _refresh_exp,
    _save_store as _save_store, _store_cache as _store_cache, _store_sig as _store_sig,
    store_file_lock as store_file_lock,
)

_RotatingLogStream = RotatingLogStream

# Refresh config and reset mutable caches on import / importlib.reload(server).
_config.bind_facade(sys.modules[__name__])
_CONFIG_LOAD_ERROR: Optional[str] = None
try:
    _config.reload_config()
except ValueError as _exc:
    _CONFIG_LOAD_ERROR = str(_exc)
    _config.reload_config(env={})
_store.reset_state()
_security.reset_state()


if __name__ == "__main__":
    raise SystemExit(main())
