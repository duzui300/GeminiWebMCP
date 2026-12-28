"""Multi-server MCP PoolRegistry with hot-reload reconciliation and health stats.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import os
import threading
from typing import Any, Dict, List, Mapping, Optional, Tuple

from common.aggregate import resolve_aggregate_mode as _resolve_aggregate_mode

from .config import (
    BridgeConfig,
    _is_valid_server_id,
    _log,
    mcp_registry,
    resolve_cfg_value,
)
from .multiplex import (
    AggregatedRouter,
    BundlePoolConfig,
    MultiplexSessionManager,
    RouteTarget,
    ToolFilter,
)
from .pool import MCPChildPool
from .pool_config import (
    ServerPoolConfig,
    _extract_bundles_and_mode,
    _extract_configs_and_default,
)
from .sessions import SessionManager
from .stdio_transport import resolve_child_cmd

class PoolRegistry:
    """Thread-safe lazy registry mapping server_id -> (MCPChildPool, SessionManager)."""

    def __init__(
        self,
        configs: Any = None,
        default_server: Optional[str] = None,
        *,
        bundles: Optional[Mapping[str, Any]] = None,
        aggregate_mode: Optional[str] = None,
        session_timeout: Optional[float] = None,
        max_sessions: Optional[int] = None,
        active_window: Optional[float] = None,
        registry_path: Optional[str] = None,
        registry_env: Optional[Mapping[str, str]] = None,
        config: Optional[BridgeConfig] = None,
    ) -> None:
        self._lock = threading.Lock()
        self._config = config
        self._session_timeout: float = (
            float(resolve_cfg_value(config, "SESSION_TIMEOUT", "session_timeout"))
            if session_timeout is None
            else float(session_timeout)
        )
        self._max_sessions: int = (
            int(resolve_cfg_value(config, "MAX_SESSIONS", "max_sessions"))
            if max_sessions is None
            else int(max_sessions)
        )
        self._active_window: float = (
            float(resolve_cfg_value(config, "WORKER_ACTIVE_WINDOW", "worker_active_window"))
            if active_window is None
            else float(active_window)
        )
        self._registry_path = registry_path
        self._registry_env = registry_env
        self._configs: Dict[str, ServerPoolConfig] = {}
        self._bundles: Dict[str, BundlePoolConfig] = {}
        self._aggregate_mode: Optional[str] = None
        self._default_server: Optional[str] = None
        self._entries: Dict[str, Tuple[MCPChildPool, SessionManager]] = {}
        self._stopped = False
        self.multiplex_sessions = MultiplexSessionManager(
            ttl=self._session_timeout,
            max_sessions=self._max_sessions,
            config=config,
        )
        self.aggregated_router = AggregatedRouter(self, self.multiplex_sessions, config=config)

        if configs is not None:
            normalized, chosen_default = _extract_configs_and_default(
                configs, default_server, config=config
            )
            self._configs = normalized
            self._default_server = chosen_default
            self._bundles, self._aggregate_mode = _extract_bundles_and_mode(
                configs, bundles=bundles, aggregate_mode=aggregate_mode
            )

    @classmethod
    def from_snapshot(cls, snapshot: Any, **kwargs: Any) -> PoolRegistry:
        return cls(configs=snapshot, **kwargs)

    @classmethod
    def from_registry(
        cls,
        path: Optional[str] = None,
        env: Optional[Mapping[str, str]] = None,
        *,
        config: Optional[BridgeConfig] = None,
        **kwargs: Any,
    ) -> PoolRegistry:
        if mcp_registry is not None:
            snapshot = mcp_registry.load_registry(path=path, env=env)
            return cls(
                configs=snapshot,
                registry_path=path,
                registry_env=env,
                config=config,
                **kwargs,
            )
        default_cfg = ServerPoolConfig(
            id="default",
            command=(),
            cmd_resolver=resolve_child_cmd,
            pool_size=int(resolve_cfg_value(config, "CHILD_POOL_SIZE", "child_pool_size")),
            idle_ttl=float(resolve_cfg_value(config, "CHILD_IDLE_TTL", "child_idle_ttl")),
            prewarm=True,
            synthetic=True,
        )
        return cls(configs={"default": default_cfg}, default_server="default", config=config, **kwargs)

    @classmethod
    def from_single_pool(
        cls,
        sessions: SessionManager,
        pool: MCPChildPool,
        server_id: str = "default",
        *,
        config: Optional[BridgeConfig] = None,
    ) -> PoolRegistry:
        default_pool_size = int(resolve_cfg_value(config, "CHILD_POOL_SIZE", "child_pool_size"))
        default_idle_ttl = float(resolve_cfg_value(config, "CHILD_IDLE_TTL", "child_idle_ttl"))
        cfg = ServerPoolConfig(
            id=server_id,
            command=(),
            cmd_resolver=resolve_child_cmd,
            pool_size=getattr(pool, "_pool_size", default_pool_size),
            idle_ttl=getattr(pool, "_idle_ttl", default_idle_ttl),
            prewarm=not getattr(pool, "_reap_slot0", False),
            synthetic=True,
        )
        reg = cls(configs={server_id: cfg}, default_server=server_id, config=config)
        reg._entries[server_id] = (pool, sessions)
        return reg

    @property
    def default_server(self) -> Optional[str]:
        with self._lock:
            return self._default_server

    def server_ids(self) -> Tuple[str, ...]:
        with self._lock:
            return tuple(self._configs.keys())

    def server_tool_filter(self, server_id: str) -> Optional[ToolFilter]:
        """Return the configured ToolFilter for *server_id*, or None."""
        with self._lock:
            cfg = self._configs.get(server_id)
            return cfg.tools if cfg is not None else None

    def tool_separator(self) -> str:
        """Return the configured tool namespace separator (default ``__``)."""
        if self._config is not None:
            return self._config.tool_separator
        env_sep = os.environ.get("MCP_TOOL_SEPARATOR", "").strip()
        if env_sep:
            return env_sep
        return str(resolve_cfg_value(self._config, "TOOL_SEPARATOR", "tool_separator"))

    def is_aggregated_mcp(self) -> bool:
        """Return True iff bare /mcp should route through the aggregated multiplexer."""
        cfg_mode = self._config.aggregate_mode if self._config is not None else None
        with self._lock:
            reg_mode = self._aggregate_mode
            enabled_count = sum(1 for cfg in self._configs.values() if cfg.enabled)
        res = _resolve_aggregate_mode(
            reg_mode,
            enabled_count=enabled_count,
            env_mode=cfg_mode,
        )
        return res.active

    def resolve_route(self, route_id: Optional[str] = None) -> Optional[RouteTarget]:
        """Resolve bare /mcp or /mcp/<id> to a direct server, aggregate, or bundle RouteTarget."""
        if route_id is None:
            if self.is_aggregated_mcp():
                with self._lock:
                    enabled_ids = tuple(sid for sid, c in self._configs.items() if c.enabled)
                return RouteTarget(kind="aggregate", target_id="__aggregate__", server_ids=enabled_ids)
            sid = self.resolve_id(None)
            if sid is None:
                return None
            return RouteTarget(kind="server", target_id=sid, server_ids=(sid,))
        if not _is_valid_server_id(route_id):
            return None
        with self._lock:
            cfg = self._configs.get(route_id)
            if cfg is not None:
                if not cfg.enabled:
                    return None
                return RouteTarget(kind="server", target_id=route_id, server_ids=(route_id,))
            bundle = self._bundles.get(route_id)
            if bundle is None:
                return None
            enabled_members = tuple(
                s for s in bundle.servers
                if s in self._configs and self._configs[s].enabled
            )
            if not enabled_members:
                return RouteTarget(kind="bundle_empty", target_id=route_id, server_ids=(), bundle=bundle)
            return RouteTarget(kind="bundle", target_id=route_id, server_ids=enabled_members, bundle=bundle)

    def resolve_id(self, server_id: Optional[str] = None) -> Optional[str]:
        """Resolve an optional server_id (None -> default) if registered and enabled, else None."""
        with self._lock:
            sid = self._default_server if server_id is None else server_id
            if not sid or not _is_valid_server_id(sid):
                return None
            cfg = self._configs.get(sid)
            if cfg is None or not cfg.enabled:
                return None
            return sid

    def get_existing(
        self,
        server_id: Optional[str] = None,
    ) -> Optional[Tuple[MCPChildPool, SessionManager]]:
        """Return (pool, sessions) if already instantiated, without triggering lazy creation."""
        with self._lock:
            sid = self._default_server if server_id is None else server_id
            if not sid or not _is_valid_server_id(sid):
                return None
            cfg = self._configs.get(sid)
            if cfg is None or not cfg.enabled:
                return None
            return self._entries.get(sid)

    def get_or_create(
        self,
        server_id: Optional[str] = None,
    ) -> Optional[Tuple[MCPChildPool, SessionManager]]:
        """Return (pool, sessions) for an enabled server, lazily creating the pool on first use."""
        with self._lock:
            if self._stopped:
                return None
            sid = self._default_server if server_id is None else server_id
            if not sid or not _is_valid_server_id(sid):
                return None
            cfg = self._configs.get(sid)
            if cfg is None or not cfg.enabled:
                return None
            entry = self._entries.get(sid)
            if entry is None:
                sessions = SessionManager(
                    ttl=self._session_timeout,
                    max_sessions=self._max_sessions,
                    mcp_id=sid,
                    config=self._config,
                )
                pool = MCPChildPool(
                    sessions,
                    pool_size=cfg.pool_size,
                    idle_ttl=cfg.idle_ttl,
                    active_window=self._active_window,
                    cmd_resolver=cfg.make_cmd_resolver(),
                    mcp_id=sid,
                    env=dict(cfg.env),
                    cwd=cfg.cwd,
                    rpc_timeout=cfg.rpc_timeout,
                    init_timeout=cfg.init_timeout,
                    reap_slot0=not cfg.prewarm,
                    isolation=cfg.isolation,
                    recycle_on_close=cfg.recycle_on_close,
                    config=self._config,
                )
                entry = (pool, sessions)
                self._entries[sid] = entry
            return entry

    def prewarm_configured(self) -> None:
        """Prewarm slot 0 only for enabled servers explicitly configured with prewarm=True."""
        with self._lock:
            to_prewarm = [
                sid for sid, cfg in self._configs.items()
                if cfg.enabled and cfg.prewarm
            ]
        for sid in to_prewarm:
            entry = self.get_or_create(sid)
            if entry is None:
                continue
            pool, _ = entry
            try:
                pool.prewarm()
            except Exception as e:
                _log(f"mcp[{sid}] prewarm failed (will retry on first initialize): {e}")

    @staticmethod
    def _format_server_health(
        cfg: ServerPoolConfig,
        entry: Optional[Tuple[MCPChildPool, SessionManager]],
    ) -> Dict[str, Any]:
        if entry is None:
            return {
                "ok": True,
                "mcp_id": cfg.id,
                "enabled": cfg.enabled,
                "instantiated": False,
                "state": "disabled" if not cfg.enabled else "idle",
                "child_pid": None,
                "child_alive": False,
                "initialized": False,
                "pool_size": cfg.pool_size,
                "alive_workers": 0,
                "in_flight": 0,
                "active_sessions": 0,
                "total_requests": 0,
                "restarts": 0,
                "reaps": 0,
                "workers": [],
                "sessions": [],
            }
        pool, _ = entry
        st = pool.stats()
        st["enabled"] = cfg.enabled
        st["instantiated"] = True
        if not cfg.enabled:
            st["state"] = "disabled"
        elif st["initialized"]:
            st["state"] = "ready"
        elif st["alive_workers"] > 0:
            st["state"] = "running"
        else:
            st["state"] = "idle"
        return st

    def server_health_stats(self, server_id: str) -> Optional[Dict[str, Any]]:
        """Return health stats for a single configured server_id, or None if unknown/malformed."""
        if not _is_valid_server_id(server_id):
            return None
        with self._lock:
            cfg = self._configs.get(server_id)
            if cfg is None:
                return None
            entry = self._entries.get(server_id)
        return self._format_server_health(cfg, entry)

    def health_stats(self) -> Dict[str, Any]:
        """Return /healthz payload preserving legacy default fields plus a per-server map."""
        with self._lock:
            default_id = self._default_server
            snapshot_items = [
                (sid, cfg, self._entries.get(sid))
                for sid, cfg in self._configs.items()
            ]

        servers: Dict[str, Dict[str, Any]] = {}
        default_stats: Optional[Dict[str, Any]] = None
        for sid, cfg, entry in snapshot_items:
            st = self._format_server_health(cfg, entry)
            servers[sid] = st
            if sid == default_id:
                default_stats = st

        if default_stats is not None:
            result = dict(default_stats)
        else:
            result = {
                "ok": True,
                "child_pid": None,
                "child_alive": False,
                "initialized": False,
                "pool_size": 0,
                "alive_workers": 0,
                "in_flight": 0,
                "active_sessions": 0,
                "total_requests": 0,
                "restarts": 0,
                "reaps": 0,
                "workers": [],
                "sessions": [],
            }
        result["default_server"] = default_id
        result["servers"] = servers
        return result

    def _collect_reload_changes(
        self,
        new_configs: Dict[str, ServerPoolConfig],
        new_bundles: Dict[str, BundlePoolConfig],
    ) -> Tuple[List[str], List[str], List[str], List[str]]:
        """Classify structural vs tool-filter reload changes for servers and bundles."""
        changed_servers: List[str] = []
        tool_filter_servers: List[str] = []
        for sid, new_cfg in new_configs.items():
            old_cfg = self._configs.get(sid)
            if (
                old_cfg is None
                or old_cfg.enabled != new_cfg.enabled
                or old_cfg.runtime_signature() != new_cfg.runtime_signature()
            ):
                changed_servers.append(sid)
            elif old_cfg.tool_filter_signature() != new_cfg.tool_filter_signature():
                tool_filter_servers.append(sid)
        for sid, old_cfg in self._configs.items():
            if sid not in new_configs and old_cfg.enabled:
                changed_servers.append(sid)

        changed_bundles: List[str] = []
        tool_filter_bundles: List[str] = []
        for bid, new_bundle in new_bundles.items():
            old_bundle = self._bundles.get(bid)
            if old_bundle is None or old_bundle.servers != new_bundle.servers:
                changed_bundles.append(bid)
            elif old_bundle.tools != new_bundle.tools:
                tool_filter_bundles.append(bid)
        return changed_servers, tool_filter_servers, changed_bundles, tool_filter_bundles

    def update_reload_context(
        self,
        *,
        env: Optional[Mapping[str, str]] = None,
        config: Optional[BridgeConfig] = None,
    ) -> None:
        """Update registry env/config used by subsequent hot reloads."""
        if env is not None:
            self._registry_env = dict(env)
        if config is not None:
            self._config = config

    def reload(self, configs: Any = None, default_server: Optional[str] = None) -> Dict[str, Any]:
        """Atomically update server configs, stopping removed/modified pools and keeping unchanged ones."""
        if configs is None:
            if mcp_registry is None:
                raise RuntimeError("Cannot reload from disk without registry module")
            if hasattr(mcp_registry, "clear_cache"):
                mcp_registry.clear_cache()
            configs = mcp_registry.load_registry(path=self._registry_path, env=self._registry_env)

        new_configs, new_default = _extract_configs_and_default(configs, default_server, config=self._config)
        new_bundles, new_agg_mode = _extract_bundles_and_mode(configs)
        to_stop: List[Tuple[str, Tuple[MCPChildPool, SessionManager]]] = []

        with self._lock:
            if default_server is None and not hasattr(configs, "default_server"):
                if self._default_server in new_configs and new_configs[self._default_server].enabled:
                    new_default = self._default_server

            chg_srvs, tf_srvs, chg_bnds, tf_bnds = self._collect_reload_changes(new_configs, new_bundles)
            for sid in list(self._entries.keys()):
                old_cfg, upd_cfg = self._configs.get(sid), new_configs.get(sid)
                if (
                    upd_cfg is None or not upd_cfg.enabled or old_cfg is None
                    or old_cfg.runtime_signature() != upd_cfg.runtime_signature()
                ):
                    to_stop.append((sid, self._entries.pop(sid)))

            self._configs, self._bundles = new_configs, new_bundles
            self._aggregate_mode, self._default_server = new_agg_mode, new_default
            server_ids = list(new_configs.keys())

        stopped_entries = dict(to_stop)
        self.multiplex_sessions.reconcile_reload(
            removed_servers=list(stopped_entries),
            active_bundles=new_bundles,
            enabled_servers={sid for sid, cfg in new_configs.items() if cfg.enabled},
            registry=self,
            stopped_entries=stopped_entries,
            invalidated_servers=list(dict.fromkeys(chg_srvs + tf_srvs)),
            invalidated_bundles=list(dict.fromkeys(chg_bnds + tf_bnds)),
            aggregate_active=self.is_aggregated_mcp(),
            changed_servers=chg_srvs, tool_filter_servers=tf_srvs,
            changed_bundles=chg_bnds, tool_filter_bundles=tf_bnds,
        )
        for sid, (pool, sessions) in to_stop:
            _log(f"mcp[{sid}] stopping pool on registry reload")
            try:
                sessions.close_all()
            finally:
                pool.stop()
        return {"servers": server_ids, "default_server": new_default}

    def stop_all(self) -> None:
        """Cleanly close all sessions and stop all active worker pools."""
        self.multiplex_sessions.close_all(self)
        with self._lock:
            self._stopped = True
            entries = list(self._entries.items())
            self._entries.clear()
        for _, (pool, sessions) in entries:
            try:
                sessions.close_all()
            finally:
                pool.stop()

