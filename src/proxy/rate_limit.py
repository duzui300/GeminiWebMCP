"""Thread-safe per-IP and global rate-limiting helpers for the MCP auth proxy.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import threading
import time
from typing import Dict, List, Optional, Tuple

from . import config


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


class RateLimiter:
    """Thread-safe per-IP and global rate-limit state container."""

    def __init__(self, cfg: Optional[config.ProxyConfig] = None) -> None:
        self._config: Optional[config.ProxyConfig] = cfg
        self.lock: threading.Lock = threading.Lock()
        self.auth_fails_by_ip: Dict[str, List[float]] = {}
        self.auth_fails_global: List[float] = []
        self.dcr_times_by_ip: Dict[str, List[float]] = {}
        self.dcr_times_global: List[float] = []
        self.authorize_times_by_ip: Dict[str, List[float]] = {}
        self.authorize_times_global: List[float] = []
        self.status_times_by_ip: Dict[str, List[float]] = {}
        self.status_times_global: List[float] = []

    def _cfg(self) -> config.ProxyConfig:
        return config.resolve_config(self._config)

    def set_config(self, cfg: Optional[config.ProxyConfig]) -> None:
        """Rebind this rate limiter's ProxyConfig while preserving existing buckets."""
        with self.lock:
            self._config = cfg

    def reset(self) -> None:
        """Clear all in-memory rate-limiting buckets."""
        with self.lock:
            self.auth_fails_by_ip.clear()
            self.auth_fails_global.clear()
            self.dcr_times_by_ip.clear()
            self.dcr_times_global.clear()
            self.authorize_times_by_ip.clear()
            self.authorize_times_global.clear()
            self.status_times_by_ip.clear()
            self.status_times_global.clear()

    def auth_rate_limited(self, source_ip: str = "default") -> Tuple[bool, int]:
        """Return (limited, retry_after_secs) enforcing global and per-IP owner_code caps."""
        cfg = self._cfg()
        now = time.monotonic()
        window = cfg.auth_fail_window
        cutoff = now - window
        with self.lock:
            self.auth_fails_global[:] = [t for t in self.auth_fails_global if t >= cutoff]
            if len(self.auth_fails_global) >= cfg.auth_fail_global_max:
                retry_after = max(1, int(self.auth_fails_global[0] + window - now))
                return True, retry_after
            _prune_rate_buckets(self.auth_fails_by_ip, cutoff)
            fails = self.auth_fails_by_ip.get(source_ip, [])
            if len(fails) >= cfg.auth_fail_max:
                retry_after = max(1, int(fails[0] + window - now))
                return True, retry_after
        return False, 0

    def record_auth_fail(self, source_ip: str = "default") -> None:
        now = time.monotonic()
        window = self._cfg().auth_fail_window
        cutoff = now - window
        with self.lock:
            self.auth_fails_global[:] = [t for t in self.auth_fails_global if t >= cutoff]
            self.auth_fails_global.append(now)
            _prune_rate_buckets(self.auth_fails_by_ip, cutoff)
            self.auth_fails_by_ip.setdefault(source_ip, []).append(now)

    def clear_auth_fails(self, source_ip: str = "default") -> None:
        with self.lock:
            self.auth_fails_by_ip.pop(source_ip, None)

    def check_windowed_rate(
        self,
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
        with self.lock:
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

    def check_dcr_rate(self, source_ip: str = "default") -> Tuple[bool, int]:
        cfg = self._cfg()
        return self.check_windowed_rate(
            source_ip,
            self.dcr_times_by_ip,
            self.dcr_times_global,
            window=cfg.dcr_window,
            max_per=cfg.dcr_max_per_window,
            max_global=cfg.dcr_global_max_per_window,
        )

    def check_authorize_rate(self, source_ip: str = "default") -> Tuple[bool, int]:
        cfg = self._cfg()
        return self.check_windowed_rate(
            source_ip,
            self.authorize_times_by_ip,
            self.authorize_times_global,
            window=cfg.authorize_window,
            max_per=cfg.authorize_max_per_window,
            max_global=cfg.authorize_global_max_per_window,
        )

    def check_status_rate(self, source_ip: str = "default") -> Tuple[bool, int]:
        cfg = self._cfg()
        return self.check_windowed_rate(
            source_ip,
            self.status_times_by_ip,
            self.status_times_global,
            window=cfg.authorize_status_window,
            max_per=cfg.authorize_status_max_per_window,
            max_global=cfg.authorize_status_global_max_per_window,
        )


_DEFAULT_RATE_LIMITER: RateLimiter = RateLimiter()

_rate_lock: threading.Lock = _DEFAULT_RATE_LIMITER.lock
_auth_fails_by_ip: Dict[str, List[float]] = _DEFAULT_RATE_LIMITER.auth_fails_by_ip
_auth_fails_global: List[float] = _DEFAULT_RATE_LIMITER.auth_fails_global
_dcr_times_by_ip: Dict[str, List[float]] = _DEFAULT_RATE_LIMITER.dcr_times_by_ip
_dcr_times_global: List[float] = _DEFAULT_RATE_LIMITER.dcr_times_global
_authorize_times_by_ip: Dict[str, List[float]] = _DEFAULT_RATE_LIMITER.authorize_times_by_ip
_authorize_times_global: List[float] = _DEFAULT_RATE_LIMITER.authorize_times_global
_status_times_by_ip: Dict[str, List[float]] = _DEFAULT_RATE_LIMITER.status_times_by_ip
_status_times_global: List[float] = _DEFAULT_RATE_LIMITER.status_times_global


def reset_rate_state() -> None:
    """Clear all in-memory rate-limiting buckets on the default limiter."""
    _DEFAULT_RATE_LIMITER.reset()


def _auth_rate_limited(source_ip: str = "default") -> Tuple[bool, int]:
    return _DEFAULT_RATE_LIMITER.auth_rate_limited(source_ip)


def _record_auth_fail(source_ip: str = "default") -> None:
    _DEFAULT_RATE_LIMITER.record_auth_fail(source_ip)


def _clear_auth_fails(source_ip: str = "default") -> None:
    _DEFAULT_RATE_LIMITER.clear_auth_fails(source_ip)


def _check_windowed_rate(
    source_ip: str,
    by_ip: Dict[str, List[float]],
    global_list: List[float],
    *,
    window: int,
    max_per: int,
    max_global: int,
) -> Tuple[bool, int]:
    return _DEFAULT_RATE_LIMITER.check_windowed_rate(
        source_ip,
        by_ip,
        global_list,
        window=window,
        max_per=max_per,
        max_global=max_global,
    )


def _check_dcr_rate(source_ip: str = "default") -> Tuple[bool, int]:
    return _DEFAULT_RATE_LIMITER.check_dcr_rate(source_ip)


def _check_authorize_rate(source_ip: str = "default") -> Tuple[bool, int]:
    return _DEFAULT_RATE_LIMITER.check_authorize_rate(source_ip)


def _check_status_rate(source_ip: str = "default") -> Tuple[bool, int]:
    return _DEFAULT_RATE_LIMITER.check_status_rate(source_ip)
