"""Typed configuration, loopback validation, and AdminServer for Astrolabe Local Admin.

Deduplicates environment/path resolution between ``AdminServer.__init__`` and
``admin.py --check-config``.

Python 3.9+ standard library only.
"""
from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import json
import os
import secrets
import socket
import sys
import threading
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Tuple, Type

from common.env import (
    env_int as _common_env_int,
    resolve_conf_dir as _common_resolve_conf_dir,
)
from common.files import read_single_line_file
from common.http_server import BoundedThreadingHTTPServer
from common.net import validate_bind_host as _common_validate_bind_host

from . import auth as admin_auth
from . import rpc_client, servers_service

DEFAULT_ADMIN_HOST = "127.0.0.1"
DEFAULT_ADMIN_PORT = 8030
DEFAULT_BRIDGE_PORT = 8010
DEFAULT_PROXY_PORT = 8020
DEFAULT_CONF_DIR = "~/.config/mcp-auth-proxy"

SESSION_COOKIE_NAME = admin_auth.SESSION_COOKIE_NAME
SESSION_TTL_SECONDS = admin_auth.SESSION_TTL_SECONDS
MAX_REQUEST_BODY_BYTES = 1024 * 1024  # 1 MiB
DEFAULT_CLIENT_SOCKET_TIMEOUT = 30.0
MAX_MCP_TEST_BODY_BYTES = rpc_client.MAX_MCP_TEST_BODY_BYTES
UPSTREAM_TIMEOUT_SECONDS = rpc_client.UPSTREAM_TIMEOUT_SECONDS
MCP_TEST_STEP_TIMEOUT = rpc_client.MCP_TEST_STEP_TIMEOUT


def _env_int(
    name: str,
    default: int,
    minimum: int = 1,
    maximum: int = 65535,
    *,
    env: Optional[Mapping[str, str]] = None,
) -> int:
    return _common_env_int(
        name,
        default,
        minimum=minimum,
        maximum=maximum,
        env=env,
        strict_bounds=True,
    )


def resolve_conf_dir(
    conf_dir: Optional[str] = None,
    *,
    env: Optional[Mapping[str, str]] = None,
) -> str:
    return _common_resolve_conf_dir(
        conf_dir,
        env=env,
        env_keys=("MCP_CONF_DIR", "MCP_PROXY_CONF"),
        default=DEFAULT_CONF_DIR,
    )


def validate_bind_host(host: str) -> str:
    """Enforce hard loopback-only bind regardless of MCP_ALLOW_REMOTE."""
    return _common_validate_bind_host(
        host,
        allow_remote=False,
        service_name="admin server",
        exc_cls=ValueError,
    )


def _read_secret_file(path: str) -> str:
    return read_single_line_file(path)


def _format_host_for_header(host: str) -> str:
    h = (host or "").strip()
    if ":" in h and not h.startswith("["):
        return f"[{h}]"
    return h


def _resolve_client_socket_timeout(
    override: Optional[float],
    *,
    env: Optional[Mapping[str, str]] = None,
) -> float:
    if override is not None:
        return max(0.0, float(override))
    env_map = os.environ if env is None else env
    raw = env_map.get("MCP_CLIENT_TIMEOUT", "").strip()
    if not raw:
        return DEFAULT_CLIENT_SOCKET_TIMEOUT
    try:
        val = float(raw)
        return val if val > 0 else DEFAULT_CLIENT_SOCKET_TIMEOUT
    except ValueError:
        return DEFAULT_CLIENT_SOCKET_TIMEOUT


@dataclass(frozen=True)
class AdminConfig:
    """Resolved runtime paths and ports shared by AdminServer and --check-config."""

    conf_dir: str
    bridge_port: int
    proxy_port: int
    registry_path: str
    bridge_token_file: str
    store_file: str
    client_socket_timeout: float


def resolve_admin_config(
    *,
    conf_dir: Optional[str] = None,
    bridge_port: Optional[int] = None,
    proxy_port: Optional[int] = None,
    registry_path: Optional[str] = None,
    bridge_token_file: Optional[str] = None,
    client_socket_timeout: Optional[float] = None,
    env: Optional[Mapping[str, str]] = None,
) -> AdminConfig:
    """Resolve effective admin directory, ports, and file paths from args + env."""
    env_map = os.environ if env is None else env
    resolved_conf = resolve_conf_dir(conf_dir, env=env_map)
    resolved_bridge_port = (
        int(bridge_port)
        if bridge_port is not None
        else _env_int(
            "MCP_BRIDGE_PORT",
            _env_int("MCP_UPSTREAM_PORT", DEFAULT_BRIDGE_PORT, env=env_map),
            env=env_map,
        )
    )
    resolved_proxy_port = (
        int(proxy_port)
        if proxy_port is not None
        else _env_int("MCP_PROXY_PORT", DEFAULT_PROXY_PORT, env=env_map)
    )
    reg_env = env_map.get("MCP_REGISTRY_FILE", "").strip()
    resolved_registry = (
        os.path.expanduser(registry_path)
        if registry_path
        else (os.path.expanduser(reg_env) if reg_env else os.path.join(resolved_conf, "mcp_servers.json"))
    )
    tok_env = env_map.get("MCP_BRIDGE_TOKEN_FILE", "").strip()
    resolved_token_file = (
        os.path.expanduser(bridge_token_file)
        if bridge_token_file
        else (os.path.expanduser(tok_env) if tok_env else os.path.join(resolved_conf, "bridge_token"))
    )
    return AdminConfig(
        conf_dir=resolved_conf,
        bridge_port=resolved_bridge_port,
        proxy_port=resolved_proxy_port,
        registry_path=resolved_registry,
        bridge_token_file=resolved_token_file,
        store_file=os.path.join(resolved_conf, "store.json"),
        client_socket_timeout=_resolve_client_socket_timeout(client_socket_timeout, env=env_map),
    )


def _default_handler_class() -> Type[Any]:
    admin_mod = sys.modules.get("admin")
    if admin_mod is not None and hasattr(admin_mod, "AdminRequestHandler"):
        return getattr(admin_mod, "AdminRequestHandler")  # type: ignore[no-any-return]
    import admin as _admin_mod
    return _admin_mod.AdminRequestHandler


class AdminServer(BoundedThreadingHTTPServer):
    def __init__(
        self,
        server_address: Tuple[str, int] = (DEFAULT_ADMIN_HOST, DEFAULT_ADMIN_PORT),
        *,
        conf_dir: Optional[str] = None,
        bridge_port: Optional[int] = None,
        proxy_port: Optional[int] = None,
        registry_path: Optional[str] = None,
        bridge_token_file: Optional[str] = None,
        public_host: Optional[str] = None,
        public_base_domain: Optional[str] = None,
        max_connections: int = 64,
        client_socket_timeout: Optional[float] = None,
        login_rate_limiter: Optional[admin_auth.LoginRateLimiter] = None,
        request_handler_class: Optional[Type[Any]] = None,
        env: Optional[Mapping[str, str]] = None,
    ) -> None:
        host = validate_bind_host(server_address[0])
        port = int(server_address[1])
        self.bind_host = host
        self._env: Optional[Dict[str, str]] = dict(env) if env is not None else None
        try:
            if ipaddress.ip_address(host).version == 6:
                self.address_family = socket.AF_INET6
            else:
                self.address_family = socket.AF_INET
        except ValueError:
            self.address_family = socket.AF_INET
        cfg = resolve_admin_config(
            conf_dir=conf_dir,
            bridge_port=bridge_port,
            proxy_port=proxy_port,
            registry_path=registry_path,
            bridge_token_file=bridge_token_file,
            client_socket_timeout=client_socket_timeout,
            env=self._env,
        )
        self.admin_config = cfg
        self.conf_dir = cfg.conf_dir
        self.bridge_port = cfg.bridge_port
        self.proxy_port = cfg.proxy_port
        self.registry_path = cfg.registry_path
        self.bridge_token_file = cfg.bridge_token_file
        self.public_host_override = public_host
        self.public_base_domain_override = public_base_domain
        self.client_socket_timeout = cfg.client_socket_timeout
        self._ephemeral_cookie_secret = secrets.token_urlsafe(32)
        self._registry_lock = threading.RLock()
        self._diagnostics_lock = threading.Lock()
        self._diagnostics_cache: Dict[Any, Tuple[float, Dict[str, Any]]] = {}
        self._login_rate_limiter = (
            login_rate_limiter if login_rate_limiter is not None else admin_auth.LoginRateLimiter()
        )
        handler_cls = request_handler_class if request_handler_class is not None else _default_handler_class()
        super().__init__((host, port), handler_cls, max_connections=max_connections)
        self.bound_port = int(self.server_address[1])

    def get_owner_code(self) -> str:
        return _read_secret_file(os.path.join(self.conf_dir, "owner_code"))

    def get_cookie_secret(self) -> str:
        sec = _read_secret_file(os.path.join(self.conf_dir, "cookie_secret"))
        return sec if sec else self._ephemeral_cookie_secret

    def _runtime_env(self) -> Mapping[str, str]:
        return os.environ if self._env is None else self._env

    def get_bridge_token(self) -> str:
        env_tok = self._runtime_env().get("MCP_BRIDGE_TOKEN", "").strip()
        if env_tok:
            return env_tok
        return _read_secret_file(self.bridge_token_file)

    def get_master_bearer(self) -> str:
        return _read_secret_file(os.path.join(self.conf_dir, "master_bearer"))

    def get_public_host(self) -> str:
        if self.public_host_override is not None:
            return self.public_host_override.strip()
        env_host = self._runtime_env().get("MCP_PUBLIC_HOST", "").strip()
        if env_host:
            return env_host
        return _read_secret_file(os.path.join(self.conf_dir, "public_host"))

    def get_public_base_domain(self) -> str:
        if self.public_base_domain_override is not None:
            return self.public_base_domain_override.strip().lower().rstrip(".")
        env_domain = self._runtime_env().get("MCP_PUBLIC_BASE_DOMAIN", "").strip().lower().rstrip(".")
        if env_domain:
            return env_domain
        return _read_secret_file(os.path.join(self.conf_dir, "public_base_domain")).lower().rstrip(".")

    def _collect_registry_env_secrets(self) -> List[str]:
        collected: List[str] = []
        try:
            snap = servers_service.load_registry_snapshot(self.registry_path)
            for spec in snap.servers.values():
                for val in spec.env.values():
                    if isinstance(val, str) and len(val) >= 6:
                        collected.append(val)
        except Exception:
            pass
        return collected

    def _collect_oauth_store_secrets(self) -> List[str]:
        collected: List[str] = []
        path = self.store_path()
        if not os.path.exists(path):
            return collected
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError):
            return collected
        if not isinstance(data, dict):
            return collected
        for bucket in ("access", "refresh", "codes"):
            bmap = data.get(bucket)
            if isinstance(bmap, dict):
                for tok in bmap.keys():
                    if isinstance(tok, str) and len(tok) >= 4:
                        collected.append(tok)
        clients = data.get("clients")
        if isinstance(clients, dict):
            for cli in clients.values():
                if isinstance(cli, dict):
                    sec = cli.get("secret")
                    if isinstance(sec, str) and len(sec.strip()) >= 4:
                        collected.append(sec.strip())
        return collected

    def get_known_secrets(self) -> Tuple[str, ...]:
        items: List[str] = [
            self.get_owner_code(),
            self.get_cookie_secret(),
            self.get_bridge_token(),
            self.get_master_bearer(),
        ]
        items.extend(self._collect_registry_env_secrets())
        items.extend(self._collect_oauth_store_secrets())
        return tuple(dict.fromkeys(s for s in items if s))

    def store_path(self) -> str:
        return os.path.join(self.conf_dir, "store.json")

    def allowed_hosts(self) -> FrozenSet[str]:
        p = self.bound_port
        formatted_bind = _format_host_for_header(self.bind_host).lower()
        hosts = {f"127.0.0.1:{p}", f"localhost:{p}", f"[::1]:{p}", f"{formatted_bind}:{p}"}
        if p == 80:
            hosts.update({"127.0.0.1", "localhost", "[::1]", formatted_bind})
        return frozenset(hosts)


__all__ = [
    "AdminConfig",
    "AdminServer",
    "DEFAULT_ADMIN_HOST",
    "DEFAULT_ADMIN_PORT",
    "DEFAULT_BRIDGE_PORT",
    "DEFAULT_CLIENT_SOCKET_TIMEOUT",
    "DEFAULT_CONF_DIR",
    "DEFAULT_PROXY_PORT",
    "MAX_MCP_TEST_BODY_BYTES",
    "MAX_REQUEST_BODY_BYTES",
    "MCP_TEST_STEP_TIMEOUT",
    "SESSION_COOKIE_NAME",
    "SESSION_TTL_SECONDS",
    "UPSTREAM_TIMEOUT_SECONDS",
    "_env_int",
    "_format_host_for_header",
    "_read_secret_file",
    "_resolve_client_socket_timeout",
    "resolve_admin_config",
    "resolve_conf_dir",
    "validate_bind_host",
]
