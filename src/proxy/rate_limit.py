"""Thread-safe per-IP and global rate-limiting helpers for the MCP auth proxy.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import threading
import time
from typing import Dict, List, Tuple

from . import config

_rate_lock: threading.Lock = threading.Lock()
_auth_fails_by_ip: Dict[str, List[float]] = {}
_auth_fails_global: List[float] = []
_dcr_times_by_ip: Dict[str, List[float]] = {}
_dcr_times_global: List[float] = []
_authorize_times_by_ip: Dict[str, List[float]] = {}
_authorize_times_global: List[float] = []
_status_times_by_ip: Dict[str, List[float]] = {}
_status_times_global: List[float] = []


def reset_rate_state() -> None:
    """Clear all in-memory rate-limiting buckets."""
    with _rate_lock:
        _auth_fails_by_ip.clear()
        _auth_fails_global.clear()
        _dcr_times_by_ip.clear()
        _dcr_times_global.clear()
        _authorize_times_by_ip.clear()
        _authorize_times_global.clear()
        _status_times_by_ip.clear()
        _status_times_global.clear()


def _prune_rate_buckets(buckets: Dict[str, List[float]], cutoff: float) -> None:
    empty: List[str] = []
    for k, times in buckets.items():
        fresh = [t for t in times if t >= cutoff]
        if fresh:
            buckets[k] = fresh
        else:
            empty.append(k)
    for k in empty:
        del buckets[k]
    while len(buckets) > config._RATE_MAX_BUCKETS:
        oldest_key = min(buckets.items(), key=lambda kv: kv[1][-1])[0]
        del buckets[oldest_key]


def _auth_rate_limited(source_ip: str = "default") -> Tuple[bool, int]:
    """Return (limited, retry_after_secs) enforcing both global and per-IP owner_code caps."""
    now = time.monotonic()
    window = int(config.get_setting("AUTH_FAIL_WINDOW"))
    max_fails = int(config.get_setting("AUTH_FAIL_MAX"))
    max_global = int(config.get_setting("AUTH_FAIL_GLOBAL_MAX"))
    cutoff = now - window
    with _rate_lock:
        _auth_fails_global[:] = [t for t in _auth_fails_global if t >= cutoff]
        if len(_auth_fails_global) >= max_global:
            retry_after = max(1, int(_auth_fails_global[0] + window - now))
            return True, retry_after
        _prune_rate_buckets(_auth_fails_by_ip, cutoff)
        fails = _auth_fails_by_ip.get(source_ip, [])
        if len(fails) >= max_fails:
            retry_after = max(1, int(fails[0] + window - now))
            return True, retry_after
    return False, 0


def _record_auth_fail(source_ip: str = "default") -> None:
    now = time.monotonic()
    window = int(config.get_setting("AUTH_FAIL_WINDOW"))
    cutoff = now - window
    with _rate_lock:
        _auth_fails_global[:] = [t for t in _auth_fails_global if t >= cutoff]
        _auth_fails_global.append(now)
        _prune_rate_buckets(_auth_fails_by_ip, cutoff)
        bucket = _auth_fails_by_ip.setdefault(source_ip, [])
        bucket.append(now)


def _clear_auth_fails(source_ip: str = "default") -> None:
    with _rate_lock:
        _auth_fails_by_ip.pop(source_ip, None)


def _check_windowed_rate(
    source_ip: str,
    by_ip: Dict[str, List[float]],
    global_list: List[float],
    *,
    window: int,
    max_per: int,
    max_global: int,
) -> Tuple[bool, int]:
    now = time.monotonic()
    cutoff = now - window
    with _rate_lock:
        global_list[:] = [t for t in global_list if t >= cutoff]
        if len(global_list) >= max_global:
            retry_after = max(1, int(global_list[0] + window - now))
            return False, retry_after
        _prune_rate_buckets(by_ip, cutoff)
        bucket = by_ip.get(source_ip, [])
        if len(bucket) >= max_per:
            retry_after = max(1, int(bucket[0] + window - now))
            return False, retry_after
        by_ip.setdefault(source_ip, []).append(now)
        global_list.append(now)
    return True, 0


def _check_dcr_rate(source_ip: str = "default") -> Tuple[bool, int]:
    return _check_windowed_rate(
        source_ip,
        _dcr_times_by_ip,
        _dcr_times_global,
        window=int(config.get_setting("DCR_WINDOW")),
        max_per=int(config.get_setting("DCR_MAX_PER_WINDOW")),
        max_global=int(config.get_setting("DCR_GLOBAL_MAX_PER_WINDOW")),
    )


def _check_authorize_rate(source_ip: str = "default") -> Tuple[bool, int]:
    return _check_windowed_rate(
        source_ip,
        _authorize_times_by_ip,
        _authorize_times_global,
        window=int(config.get_setting("AUTHORIZE_WINDOW")),
        max_per=int(config.get_setting("AUTHORIZE_MAX_PER_WINDOW")),
        max_global=int(config.get_setting("AUTHORIZE_GLOBAL_MAX_PER_WINDOW")),
    )


def _check_status_rate(source_ip: str = "default") -> Tuple[bool, int]:
    return _check_windowed_rate(
        source_ip,
        _status_times_by_ip,
        _status_times_global,
        window=int(config.get_setting("AUTHORIZE_STATUS_WINDOW", 60)),
        max_per=int(config.get_setting("AUTHORIZE_STATUS_MAX_PER_WINDOW", 120)),
        max_global=int(config.get_setting("AUTHORIZE_STATUS_GLOBAL_MAX_PER_WINDOW", 480)),
    )
