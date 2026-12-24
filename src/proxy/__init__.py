"""Modular OAuth2 + Bearer MCP auth proxy package.

Python 3.9+ standard library only.
"""
from __future__ import annotations

from . import (
    config,
    errors,
    internal_api,
    log_summary,
    mcp_proxy,
    oauth,
    oauth_consent,
    origin,
    routing,
    security,
    store,
)

__all__ = [
    "config",
    "errors",
    "internal_api",
    "log_summary",
    "mcp_proxy",
    "oauth",
    "oauth_consent",
    "origin",
    "routing",
    "security",
    "store",
]
