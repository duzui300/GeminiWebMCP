"""Bounded localhost-only HTTP server class for Astrolabe Local Admin.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import ipaddress
import json
import os
import secrets
import socket
import threading
import time
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Tuple, Type

from common.config_source import (
    detect_tailscale_host,
    resolve_live_public_base_domain,
    resolve_live_public_host,
)
from common.http_server import BoundedThreadingHTTPServer
from common.net import format_http_host

from . import auth as admin_auth
from . import servers_service
from .config import (
    DEFAULT_ADMIN_HOST,
    DEFAULT_ADMIN_PORT,
    _read_secret_file,
    resolve_admin_config,
    validate_bind_host,
)
from .http_handler import AdminRequestHandler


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
        self._probe_cache: Dict[str, Dict[str, Any]] = {}
        self._host_detect_cache: Tuple[float, str] = (0.0, "")
        self._login_rate_limiter = (
            login_rate_limiter if login_rate_limiter is not None else admin_auth.LoginRateLimiter()
        )
        handler_cls = request_handler_class if request_handler_class is not None else AdminRequestHandler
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

    def detect_public_host_cached(self, *, force: bool = False, ttl: float = 20.0) -> str:
        now = time.monotonic()
        cached_at, cached_host = self._host_detect_cache
        if not force and cached_at and (now - cached_at) < ttl:
            return cached_host
        host = detect_tailscale_host()
        self._host_detect_cache = (now, host)
        return host

    def get_public_host(self) -> str:
        if self.public_host_override is not None:
            return self.public_host_override.strip()
        env_path = os.path.join(self.conf_dir, "env")
        legacy_path = os.path.join(self.conf_dir, "public_host")
        if os.path.exists(env_path) or os.path.exists(legacy_path):
            live, _ = resolve_live_public_host(self.conf_dir)
            raw = str(self._runtime_env().get("MCP_PUBLIC_HOST", "")).strip()
            if raw and live == "":
                env_val = str(os.environ.get("MCP_PUBLIC_HOST", "")).strip()
                if env_val.lower().rstrip(".") == raw.lower().rstrip(".") and env_val:
                    return raw
            return live
        env_host = self._runtime_env().get("MCP_PUBLIC_HOST", "").strip()
        if env_host:
            return env_host
        return _read_secret_file(legacy_path)

    def get_public_base_domain(self) -> str:
        if self.public_base_domain_override is not None:
            return self.public_base_domain_override.strip().lower().rstrip(".")
        env_path = os.path.join(self.conf_dir, "env")
        legacy_path = os.path.join(self.conf_dir, "public_base_domain")
        if os.path.exists(env_path) or os.path.exists(legacy_path):
            live, _ = resolve_live_public_base_domain(self.conf_dir)
            raw = str(self._runtime_env().get("MCP_PUBLIC_BASE_DOMAIN", "")).strip()
            if raw and live == "":
                env_val = str(os.environ.get("MCP_PUBLIC_BASE_DOMAIN", "")).strip()
                if env_val.lower().rstrip(".") == raw.lower().rstrip(".") and env_val:
                    return raw.lower().rstrip(".")
            return live
        env_domain = self._runtime_env().get("MCP_PUBLIC_BASE_DOMAIN", "").strip().lower().rstrip(".")
        if env_domain:
            return env_domain
        return _read_secret_file(legacy_path).lower().rstrip(".")

    def _collect_registry_env_secrets(self) -> List[str]:
        collected: List[str] = []
        try:
            snap = servers_service.load_registry_snapshot(
                self.registry_path, env=self._runtime_env()
            )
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
        formatted_bind = format_http_host(self.bind_host).lower()
        hosts = {f"127.0.0.1:{p}", f"localhost:{p}", f"[::1]:{p}", f"{formatted_bind}:{p}"}
        if p == 80:
            hosts.update({"127.0.0.1", "localhost", "[::1]", formatted_bind})
        return frozenset(hosts)


__all__ = ["AdminServer"]
