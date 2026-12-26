"""Canonical diagnostic metadata, constants, and CheckResult model for doctor_pkg.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Dict, Optional, Tuple

from common.types import CheckResultDict

from common.aggregate import (
    AGGREGATE_OFF_VALUES as _COMMON_AGGREGATE_OFF_VALUES,
    AGGREGATE_VALID_MODES as _COMMON_AGGREGATE_VALID_MODES,
)
from common.env import DEFAULT_CONF_DIR, DEFAULT_PUBLIC_HOST
from common.envfile import SAFE_ENV_FILE_KEYS as _COMMON_SAFE_ENV_FILE_KEYS

DEFAULT_BRIDGE_HOST = "127.0.0.1"
DEFAULT_BRIDGE_PORT = 8010
DEFAULT_BRIDGE_PATH = "/mcp"
DEFAULT_PROXY_HOST = "127.0.0.1"
DEFAULT_PROXY_PORT = 8020
DEFAULT_UPSTREAM_HOST = "127.0.0.1"
DEFAULT_UPSTREAM_PORT = 8010
DEFAULT_UPSTREAM_PATH = "/mcp"
DEFAULT_ADMIN_HOST = "127.0.0.1"
DEFAULT_ADMIN_PORT = 8030
DEFAULT_RPC_TIMEOUT = 120.0
DEFAULT_UPSTREAM_TIMEOUT = 135.0
PLACEHOLDER_PUBLIC_HOST = DEFAULT_PUBLIC_HOST
MIN_PYTHON_VERSION = (3, 9)
MIN_NODE_MAJOR = 20
DEFAULT_LOCAL_TIMEOUT = 3.0
DEFAULT_REMOTE_TIMEOUT = 5.0

VALID_STATUSES = frozenset({"pass", "warn", "fail", "skip"})

_SECRET_CONFIG_FILES = (
    "owner_code",
    "bridge_token",
    "master_bearer",
    "cookie_secret",
    "store.json",
    "mcp_servers.json",
    "env",
)

_SAFE_ENV_FILE_KEYS = _COMMON_SAFE_ENV_FILE_KEYS

_HEADER_TOKEN_RE = re.compile(r"\A[A-Za-z0-9!#$%&'*+.^_`|~-]+\Z")
_FUNNEL_TARGET_RE = re.compile(
    r"https?://(?:127\.0\.0\.1|localhost|\[::1\]):(\d+)",
    re.IGNORECASE,
)

_LINUX_SYSTEMD_SERVICES: Tuple[str, ...] = (
    "gemini-web-mcp-bridge.service",
    "gemini-web-mcp-proxy.service",
    "gemini-web-mcp-admin.service",
)
_MACOS_LAUNCHD_LABELS: Tuple[str, ...] = (
    "com.mcp.desktop-commander-bridge",
    "com.mcp.auth-proxy",
    "com.mcp.admin-gui",
)
_WINDOWS_SCHTASKS_NAMES: Tuple[str, ...] = (
    "DesktopCommanderBridge",
    "McpAuthProxy",
    "McpAdminGui",
)

_DNS_LABEL_RE = re.compile(r"\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_AGGREGATE_OFF_VALUES = _COMMON_AGGREGATE_OFF_VALUES
_AGGREGATE_VALID_MODES = _COMMON_AGGREGATE_VALID_MODES

_NODE_COMMAND_BASENAMES = frozenset({
    "node",
    "node.exe",
    "npx",
    "npx.cmd",
    "npx.exe",
    "npm",
    "npm.cmd",
    "npm.exe",
    "tsx",
    "tsx.cmd",
    "ts-node",
    "ts-node.cmd",
    "desktop-commander",
    "desktop-commander.cmd",
})

_NODE_SCRIPT_EXTENSIONS = (".js", ".mjs", ".cjs")
_NODE_VERSION_RE = re.compile(r"v?(\d+)\.(\d+)\.(\d+)")

# Canonical mapping of every active check ID to (category_id, display_label).
CHECK_METADATA: Dict[str, Tuple[str, str]] = {
    "python_version": ("runtime_registry", "Python Runtime"),
    "registry_validity": ("runtime_registry", "MCP Registry Manifest"),
    "node_npx_prerequisite": ("runtime_registry", "Node.js & npx Runtime"),
    "virtual_bundles": ("runtime_registry", "Virtual Bundles"),
    "config_dir_hygiene": ("config_secrets", "Config Directory Hygiene"),
    "secret_files_presence": ("config_secrets", "Secret Files & Store"),
    "bridge_token_alignment": ("config_secrets", "Bridge Token Alignment"),
    "config_parity": ("config_secrets", "Port & Config Parity"),
    "bridge_health": ("service_health", "Bridge Loopback"),
    "proxy_health": ("service_health", "OAuth Proxy Gateway"),
    "admin_health": ("service_health", "Local Admin Console"),
    "service_manager_status": ("service_health", "OS Service Manager"),
    "public_host_config": ("public_exposure", "Public Host Configuration"),
    "client_ip_header": ("public_exposure", "Client IP Header"),
    "public_https_reachability": ("public_exposure", "Public HTTPS Reachability"),
    "tailscale_funnel": ("public_exposure", "Tailscale Funnel"),
    "gemini_multi_mcp_readiness": ("public_exposure", "Gemini Web Multi-MCP Readiness"),
    "subdomain_oauth_metadata": ("public_exposure", "Subdomain OAuth Metadata"),
}

CATEGORY_ORDER: Tuple[Tuple[str, str], ...] = (
    ("runtime_registry", "Runtime & Registry"),
    ("config_secrets", "Config & Secrets"),
    ("service_health", "Service Health"),
    ("public_exposure", "Public Exposure"),
)


def get_check_metadata(check_id: str) -> Tuple[str, str]:
    """Return canonical ``(category_id, display_label)`` for *check_id*."""
    return CHECK_METADATA.get(
        check_id, ("runtime_registry", check_id.replace("_", " ").title())
    )


@dataclass(frozen=True)
class CheckResult:
    """Single diagnostic check result."""

    id: str
    status: str  # "pass" | "warn" | "fail" | "skip"
    message: str
    remediation: Optional[str] = None

    def to_dict(self) -> CheckResultDict:
        payload: CheckResultDict = {
            "id": self.id,
            "status": self.status,
            "message": self.message,
        }
        if self.remediation:
            payload["remediation"] = self.remediation
        return payload
