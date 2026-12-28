"""Modular implementation package for ``approve_latest.py``.

Python 3.9+ standard library only.
"""
from __future__ import annotations

from common.env import DEFAULT_TRUSTED_REDIRECT_HOSTS_CSV as _DEFAULT_TRUSTED_HOSTS

from .cli import (
    BASE,
    _INITIAL_BASE,
    _build_parser,
    _emit_result,
    _parse_port_value,
    main,
)
from .http_replay import _NoRedirect, _build_local_opener, replay_approve_post
from .log_parser import (
    CONF,
    LOG_FILE,
    UNIT,
    _AUTHORIZE_200_RE,
    _TRUSTED_HOSTS,
    _decode_utf16_slice,
    _default_log_path,
    _is_trusted_redirect,
    _load_log_text,
    _looks_utf16,
    _parse_unique_query_params,
    _read_log_tail,
    extract_latest_authorize_params,
)
from .target_host import (
    _format_http_host,
    _lookup_pending_origin_host,
    _lookup_pending_record,
    _resolve_target_host,
    _validate_target_host,
)

__all__ = [
    "BASE",
    "CONF",
    "LOG_FILE",
    "UNIT",
    "_AUTHORIZE_200_RE",
    "_DEFAULT_TRUSTED_HOSTS",
    "_INITIAL_BASE",
    "_NoRedirect",
    "_TRUSTED_HOSTS",
    "_build_local_opener",
    "_build_parser",
    "_decode_utf16_slice",
    "_default_log_path",
    "_emit_result",
    "_format_http_host",
    "_is_trusted_redirect",
    "_load_log_text",
    "_looks_utf16",
    "_lookup_pending_origin_host",
    "_lookup_pending_record",
    "_parse_port_value",
    "_parse_unique_query_params",
    "_read_log_tail",
    "_resolve_target_host",
    "_validate_target_host",
    "extract_latest_authorize_params",
    "main",
    "replay_approve_post",
]
