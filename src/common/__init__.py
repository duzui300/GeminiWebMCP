"""Shared Python 3.9+ stdlib-only cross-cutting utilities for GeminiWebMCP services."""
from __future__ import annotations

from . import child_cmd, env, files, http_server, logging, net
from .child_cmd import (
    DEFAULT_DC_VERSION,
    dc_package_version,
    find_cached_dc_entrypoint,
    resolve_child_argv,
    split_child_cmd,
    which_executable,
)
from .env import DEFAULT_CONF_DIR, env_float, env_int, env_lookup, resolve_conf_dir
from .files import (
    MIN_REPLACE_RETRIES,
    atomic_write_json,
    ensure_secret_file,
    write_secret_file,
)
from .http_server import BoundedThreadingHTTPServer
from .logging import (
    LogRingBuffer,
    RotatingLogStream,
    _RotatingLogStream,
    escape_control_chars,
    redact_log_secrets,
    redact_text,
    sanitize_log_message,
)
from .net import (
    ct_eq,
    host_header_hostname,
    is_loopback_host,
    is_loopback_host_header,
    parse_host_header,
    validate_bind_host,
)

__all__ = [
    "child_cmd",
    "env",
    "files",
    "http_server",
    "logging",
    "net",
    "DEFAULT_CONF_DIR",
    "DEFAULT_DC_VERSION",
    "MIN_REPLACE_RETRIES",
    "BoundedThreadingHTTPServer",
    "LogRingBuffer",
    "RotatingLogStream",
    "_RotatingLogStream",
    "atomic_write_json",
    "ct_eq",
    "dc_package_version",
    "ensure_secret_file",
    "env_float",
    "env_int",
    "env_lookup",
    "escape_control_chars",
    "find_cached_dc_entrypoint",
    "host_header_hostname",
    "is_loopback_host",
    "is_loopback_host_header",
    "parse_host_header",
    "redact_log_secrets",
    "redact_text",
    "resolve_child_argv",
    "resolve_conf_dir",
    "sanitize_log_message",
    "split_child_cmd",
    "validate_bind_host",
    "which_executable",
    "write_secret_file",
]
