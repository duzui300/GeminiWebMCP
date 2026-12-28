"""Isolated per-instance ProxyRuntime container and handler-context resolvers.

Python 3.9+ standard library only.
"""
from __future__ import annotations

from typing import Any, Mapping, Optional

from common.logging import LogRingBuffer

from . import config, rate_limit, store


class ProxyRuntime:
    """Isolated runtime state container for a single ProxyServer instance."""

    def __init__(
        self,
        cfg: Optional[config.ProxyConfig] = None,
        *,
        rate_limiter: Optional[rate_limit.RateLimiter] = None,
        oauth_store: Optional[store.OAuthStore] = None,
        log_buffer: Optional[LogRingBuffer] = None,
    ) -> None:
        self.config: config.ProxyConfig = config.resolve_config(cfg)
        self.rate_limiter: rate_limit.RateLimiter = (
            rate_limiter if rate_limiter is not None else rate_limit.RateLimiter(self.config)
        )
        self.store: store.OAuthStore = (
            oauth_store if oauth_store is not None else store.OAuthStore(self.config)
        )
        self.log_buffer: LogRingBuffer = (
            log_buffer
            if log_buffer is not None
            else LogRingBuffer(
                max_entries=config.LOG_RING_MAX_ENTRIES,
                max_chars=config.LOG_RING_MAX_LINE_LEN,
                service="proxy",
            )
        )

    @classmethod
    def from_env(cls, env: Optional[Mapping[str, str]] = None) -> ProxyRuntime:
        """Build a fully isolated ProxyRuntime from ``env`` without mutating globals."""
        return cls(config.ProxyConfig.from_env(env))

    def reload_config(
        self,
        cfg: Optional[config.ProxyConfig] = None,
        *,
        env: Optional[Mapping[str, str]] = None,
    ) -> config.ProxyConfig:
        """Hot-reload this runtime's ProxyConfig and rebind rate_limiter and store."""
        new_cfg = cfg if cfg is not None else config.ProxyConfig.from_env(env)
        self.config = new_cfg
        self.rate_limiter.set_config(new_cfg)
        self.store.set_config(new_cfg)
        return new_cfg


def runtime_from_handler(handler: Optional[object]) -> Optional[ProxyRuntime]:
    """Return the ProxyRuntime attached to ``handler.server``, if any."""
    srv = getattr(handler, "server", None)
    rt = getattr(srv, "runtime", None)
    return rt if isinstance(rt, ProxyRuntime) else None


def config_for(
    handler: Optional[object] = None,
    cfg: Optional[config.ProxyConfig] = None,
) -> config.ProxyConfig:
    """Resolve effective ProxyConfig from explicit ``cfg``, handler runtime, or globals."""
    if cfg is not None:
        return cfg
    rt = runtime_from_handler(handler)
    if rt is not None:
        return rt.config
    return config.get_config()


def rate_limiter_for(handler: Optional[object] = None) -> rate_limit.RateLimiter:
    """Return the RateLimiter for ``handler``'s runtime or the default global limiter."""
    rt = runtime_from_handler(handler)
    if rt is not None:
        return rt.rate_limiter
    return rate_limit._DEFAULT_RATE_LIMITER


def store_for(handler: Optional[object] = None) -> store.OAuthStore:
    """Return the OAuthStore for ``handler``'s runtime or the default global store."""
    rt = runtime_from_handler(handler)
    if rt is not None:
        return rt.store
    return store._DEFAULT_STORE


def log_buffer_for(handler: Optional[object] = None) -> Optional[LogRingBuffer]:
    """Return the isolated LogRingBuffer for ``handler``'s runtime, or None for default."""
    rt = runtime_from_handler(handler)
    if rt is not None:
        return rt.log_buffer
    return None


__all__ = [
    "ProxyRuntime",
    "config_for",
    "log_buffer_for",
    "rate_limiter_for",
    "runtime_from_handler",
    "store_for",
]
