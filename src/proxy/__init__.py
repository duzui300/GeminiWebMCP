"""Modular OAuth2 + Bearer MCP auth proxy package.

Python 3.9+ standard library only.
"""
from __future__ import annotations

from . import (
    config,
    internal_api,
    mcp_proxy,
    oauth,
    oauth_consent,
    routing,
    security,
    store,
)

__all__ = [
    "config",
    "internal_api",
    "mcp_proxy",
    "oauth",
    "oauth_consent",
    "routing",
    "security",
    "store",
]
