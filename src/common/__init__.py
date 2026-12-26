"""Shared Python 3.9+ stdlib-only cross-cutting utilities for GeminiWebMCP services."""
from __future__ import annotations

from . import child_cmd, cli, env, envfile, files, http_server, logging, net, win_acl
from .child_cmd import (
    DEFAULT_DC_VERSION,
    dc_package_version,
    find_cached_dc_entrypoint,
    resolve_child_argv,
    split_child_cmd,
    which_executable,
)
from .cli import JsonArgumentParser, wants_json
from .env import DEFAULT_CONF_DIR, env_float, env_int, env_lookup, resolve_conf_dir
from .envfile import SAFE_ENV_FILE_KEYS, ParsedEnvFile, load_merged_env, parse_env_file
from .files import (
    MIN_REPLACE_RETRIES,
    atomic_write_json,
    ensure_secret_file,
    write_secret_file,
)
from .http_server import BoundedThreadingHTTPServer
from .logging import (
    DEFAULT_LOG_MAX_BYTES,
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
from .win_acl import (
    clear_win_acl_caches,
    get_current_user_identity,
    get_current_user_sid,
    harden_windows_acl,
    icacls_executable,
    inspect_windows_acl,
)

__all__ = [
    "child_cmd",
    "cli",
    "env",
    "envfile",
    "files",
    "http_server",
    "logging",
    "net",
    "win_acl",
    "DEFAULT_CONF_DIR",
    "DEFAULT_DC_VERSION",
    "DEFAULT_LOG_MAX_BYTES",
    "MIN_REPLACE_RETRIES",
    "SAFE_ENV_FILE_KEYS",
    "BoundedThreadingHTTPServer",
    "JsonArgumentParser",
    "LogRingBuffer",
    "ParsedEnvFile",
    "RotatingLogStream",
    "_RotatingLogStream",
    "atomic_write_json",
    "clear_win_acl_caches",
    "ct_eq",
    "dc_package_version",
    "ensure_secret_file",
    "env_float",
    "env_int",
    "env_lookup",
    "escape_control_chars",
    "find_cached_dc_entrypoint",
    "get_current_user_identity",
    "get_current_user_sid",
    "harden_windows_acl",
    "host_header_hostname",
    "icacls_executable",
    "inspect_windows_acl",
    "is_loopback_host",
    "is_loopback_host_header",
    "load_merged_env",
    "parse_env_file",
    "parse_host_header",
    "redact_log_secrets",
    "redact_text",
    "resolve_child_argv",
    "resolve_conf_dir",
    "sanitize_log_message",
    "split_child_cmd",
    "validate_bind_host",
    "wants_json",
    "which_executable",
    "write_secret_file",
]
