#!/usr/bin/env python3
"""Approve the latest pending OAuth authorize request, server-side.

Thin static compatibility facade and CLI entry point delegating to
``src/approve_pkg/``. Stdlib only. No third-party dependencies.
"""
from __future__ import annotations

import os
import subprocess as subprocess
import sys

_SRC_DIR = os.path.dirname(os.path.abspath(__file__))
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from common.env import DEFAULT_TRUSTED_REDIRECT_HOSTS_CSV as _DEFAULT_TRUSTED_HOSTS
from approve_pkg.cli import (
    BASE as BASE,
    _INITIAL_BASE as _INITIAL_BASE,
    _build_parser as _build_parser,
    _emit_result as _emit_result,
    _parse_port_value as _parse_port_value,
    main as main,
)
from approve_pkg.http_replay import (
    _NoRedirect as _NoRedirect,
    _build_local_opener as _build_local_opener,
    replay_approve_post as replay_approve_post,
)
from approve_pkg.log_parser import (
    CONF as CONF,
    LOG_FILE as LOG_FILE,
    UNIT as UNIT,
    _AUTHORIZE_200_RE as _AUTHORIZE_200_RE,
    _TRUSTED_HOSTS as _TRUSTED_HOSTS,
    _decode_utf16_slice as _decode_utf16_slice,
    _default_log_path as _default_log_path,
    _is_trusted_redirect as _is_trusted_redirect,
    _load_log_text as _load_log_text,
    _looks_utf16 as _looks_utf16,
    _parse_unique_query_params as _parse_unique_query_params,
    _read_log_tail as _read_log_tail,
    extract_latest_authorize_params as extract_latest_authorize_params,
)
from approve_pkg.target_host import (
    _format_http_host as _format_http_host,
    _lookup_pending_origin_host as _lookup_pending_origin_host,
    _lookup_pending_record as _lookup_pending_record,
    _resolve_target_host as _resolve_target_host,
    _validate_target_host as _validate_target_host,
)

if __name__ == "__main__":
    raise SystemExit(main())
