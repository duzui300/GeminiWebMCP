"""Bounded worker pools, server pool configuration normalization, and multi-server PoolRegistry.

Python 3.9+ standard library only.
"""
from __future__ import annotations

from dataclasses import dataclass
import os
import threading
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple
import uuid

from .config import (
    BridgeConfig,
    _is_valid_server_id,
    _log,
    get_default_config,
    mcp_registry,
    resolve_cfg_value,
)
from .multiplex import (
    AggregatedRouter,
    BundlePoolConfig,
    MultiplexSessionManager,
    RouteTarget,
    ToolFilter,
    normalize_bundle_config,
    normalize_tool_filter,
)
from .sessions import SessionManager
from .stdio_transport import resolve_child_cmd
from .worker import MCPChildWorker


class PoolCapacityError(RuntimeError):
    """Raised when an exclusive worker pool has no available slots to lease."""

    def __init__(
        self,
        message: str = "All exclusive worker slots are currently leased",
        *,
        reason: str = "exclusive_pool_exhausted",
        hint: str = "Close an existing session (DELETE) or increase pool.pool_size",
        retryable: bool = True,
    ) -> None:
        super().__init__(message)
        self.reason = reason
        self.hint = hint
        self.retryable = retryable

    def to_error_data(self) -> Dict[str, Any]:
        return {
            "reason": self.reason,
            "hint": self.hint,
            "retryable": self.retryable,
        }


class MCPChildPool:
    """Bounded on-demand pool of MCPChildWorker slots with idle reaping."""

    def __init__(
        self,
        sessions: SessionManager,
        pool_size: Optional[int] = None,
        idle_ttl: Optional[float] = None,
        active_window: Optional[float] = None,
        cmd_resolver: Callable[[], Sequence[str]] = resolve_child_cmd,
        *,
        mcp_id: str = "default",
        env: Optional[Mapping[str, str]] = None,
        cwd: Optional[str] = None,
        rpc_timeout: Optional[float] = None,
        init_timeout: Optional[float] = None,
        reap_slot0: bool = False,
        isolation: str = "shared",
        recycle_on_close: Optional[bool] = None,
        config: Optional[BridgeConfig] = None,
    ) -> None:
        self.mcp_id = mcp_id
        self._sessions = sessions
        self._config = config
        self._isolation = isolation if isolation in ("shared", "exclusive") else "shared"
        self._recycle_on_close = (
            (self._isolation == "exclusive") if recycle_on_close is None else bool(recycle_on_close)
        )
        eff_pool_size = resolve_cfg_value(config, "CHILD_POOL_SIZE", "child_pool_size") if pool_size is None else pool_size
        eff_idle_ttl = resolve_cfg_value(config, "CHILD_IDLE_TTL", "child_idle_ttl") if idle_ttl is None else idle_ttl
        eff_active_window = resolve_cfg_value(config, "WORKER_ACTIVE_WINDOW", "worker_active_window") if active_window is None else active_window
        self._pool_size = max(1, int(eff_pool_size))
        self._idle_ttl = max(0.0, float(eff_idle_ttl))
        self._active_window = max(1.0, float(eff_active_window))
        self._reap_slot0 = bool(reap_slot0)
        self._pool_lock = threading.Lock()
        self._leased_slots: Dict[int, str] = {}
        self._session_leases: Dict[str, int] = {}
        self._workers: List[MCPChildWorker] = [
            MCPChildWorker(
                i, sessions, cmd_resolver=cmd_resolver, mcp_id=mcp_id, env=env, cwd=cwd,
                rpc_timeout=rpc_timeout, init_timeout=init_timeout, isolation=self._isolation, config=config,
            )
            for i in range(self._pool_size)
        ]
        self._sessions.set_on_close(self.on_session_closed)
        self._stop_event = threading.Event()
        self._reaper_thread: Optional[threading.Thread] = None
        if self._idle_ttl > 0 and (self._reap_slot0 or self._pool_size > 1):
            self._reaper_thread = threading.Thread(target=self._reaper_loop, daemon=True)
            self._reaper_thread.start()

    def _reaper_loop(self) -> None:
        interval = min(30.0, max(0.05, self._idle_ttl / 4.0))
        while not self._stop_event.wait(interval):
            try:
                self._sessions.evict_expired()
            except Exception:
                pass
            targets = self._workers if self._reap_slot0 else self._workers[1:]
            for w in targets:
                if self._stop_event.is_set():
                    break
                with self._pool_lock:
                    if w.slot_id in self._leased_slots:
                        continue
                if w.is_alive():
                    try:
                        w.reap_if_idle(self._idle_ttl)
                    except Exception as e:
                        _log(f"mcp[{self.mcp_id}] worker[{w.slot_id}] reap error: {e}")

    def prewarm(self) -> None:
        self._workers[0].ensure_ready()

    def worker(self, worker_id: int) -> MCPChildWorker:
        if 0 <= worker_id < len(self._workers):
            return self._workers[worker_id]
        return self._workers[0]

    def _initialize_exclusive_session(
        self,
        client_params: Optional[Dict[str, Any]],
    ) -> Tuple[str, Dict[str, Any]]:
        marker = f"__init__:{uuid.uuid4().hex}"
        with self._pool_lock:
            free = [w for w in self._workers if w.slot_id not in self._leased_slots]
            if not free:
                raise PoolCapacityError()
            worker = min(free, key=lambda w: (0 if w.is_alive() else 1, w.slot_id))
            self._leased_slots[worker.slot_id] = marker
            worker.begin_init()
        try:
            _, init_result = worker.ensure_ready(client_params)
            sid = self._sessions.create(worker_id=worker.slot_id)
            with self._pool_lock:
                self._leased_slots[worker.slot_id] = sid
                self._session_leases[sid] = worker.slot_id
            worker.set_leased_session(sid)
            return sid, init_result
        except Exception:
            with self._pool_lock:
                if self._leased_slots.get(worker.slot_id) == marker:
                    self._leased_slots.pop(worker.slot_id, None)
            raise
        finally:
            worker.end_init()

    def on_session_closed(self, sid: str, worker_id: int) -> None:
        """Release exclusive lease and recycle worker child process outside locks."""
        worker_to_recycle: Optional[MCPChildWorker] = None
        recycling_slot: Optional[int] = None
        recycling_marker = f"__recycling__:{sid}"
        with self._pool_lock:
            leased_slot = self._session_leases.pop(sid, None)
            if leased_slot is not None and self._leased_slots.get(leased_slot) == sid:
                worker = self.worker(leased_slot)
                worker.set_leased_session(None)
                if self._recycle_on_close:
                    self._leased_slots[leased_slot] = recycling_marker
                    worker_to_recycle = worker
                    recycling_slot = leased_slot
                else:
                    self._leased_slots.pop(leased_slot, None)
            elif self._isolation == "shared" and self._recycle_on_close:
                candidate = self.worker(worker_id)
                if self._sessions.worker_session_count(worker_id) == 0 and candidate.load() == 0:
                    worker_to_recycle = candidate
        if worker_to_recycle is not None:
            try:
                worker_to_recycle.recycle()
            finally:
                if recycling_slot is not None:
                    with self._pool_lock:
                        if self._leased_slots.get(recycling_slot) == recycling_marker:
                            self._leased_slots.pop(recycling_slot, None)

    def initialize_session(
        self,
        client_params: Optional[Dict[str, Any]] = None,
    ) -> Tuple[str, Dict[str, Any]]:
        self._sessions.evict_expired()
        if self._isolation == "exclusive":
            return self._initialize_exclusive_session(client_params)
        with self._pool_lock:
            recent = self._sessions.recent_worker_counts(self._active_window)
            worker = min(
                self._workers,
                key=lambda w: (
                    w.load(),
                    recent.get(w.slot_id, 0),
                    0 if w.is_alive() else 1,
                    w.last_rpc_at(),
                    w.slot_id,
                ),
            )
            worker.begin_init()
        try:
            _, init_result = worker.ensure_ready(client_params)
            sid = self._sessions.create(worker_id=worker.slot_id)
            return sid, init_result
        finally:
            worker.end_init()

    def stats(self) -> Dict[str, Any]:
        workers = [w.stats() for w in self._workers]
        primary = workers[0]
        sessions = self._sessions.snapshot()
        return {
            "ok": True,
            "mcp_id": self.mcp_id,
            "child_pid": primary["pid"],
            "child_alive": primary["alive"],
            "initialized": primary["initialized"],
            "pool_size": self._pool_size,
            "alive_workers": sum(1 for w in workers if w["alive"]),
            "in_flight": sum(w["in_flight"] for w in workers),
            "active_sessions": len(sessions),
            "total_requests": sum(w["total_requests"] for w in workers),
            "restarts": sum(w["restarts"] for w in workers),
            "reaps": sum(w["reaps"] for w in workers),
            "workers": workers,
            "sessions": sessions,
        }

    def stop(self) -> None:
        self._stop_event.set()
        for w in self._workers:
            w.stop()


@dataclass(frozen=True)
class ServerPoolConfig:
    """Immutable bridge runtime configuration for a single MCP server."""

    id: str
    command: Tuple[str, ...] = ()
    cmd_resolver: Optional[Callable[[], Sequence[str]]] = None
    env: Tuple[Tuple[str, str], ...] = ()
    cwd: Optional[str] = None
    enabled: bool = True
    description: str = ""
    pool_size: int = get_default_config().child_pool_size
    idle_ttl: float = get_default_config().child_idle_ttl
    isolation: str = "shared"
    recycle_on_close: bool = False
    tools: Optional[ToolFilter] = None
    rpc_timeout: Optional[float] = None
    init_timeout: Optional[float] = None
    prewarm: bool = False
    synthetic: bool = False

    def make_cmd_resolver(self) -> Callable[[], List[str]]:
        if self.cmd_resolver is not None:
            resolver = self.cmd_resolver
            return lambda: list(resolver())
        argv = list(self.command)
        return lambda: list(argv)

    def runtime_signature(self) -> Tuple[Any, ...]:
        return (
            self.command,
            self.cmd_resolver,
            self.env,
            self.cwd,
            self.pool_size,
            self.idle_ttl,
            self.isolation,
            self.recycle_on_close,
            self.rpc_timeout,
            self.init_timeout,
            self.prewarm,
        )

    def __repr__(self) -> str:
        env_keys = tuple(k for k, _ in self.env)
        return (
            f"ServerPoolConfig(id={self.id!r}, command={self.command!r}, "
            f"env_keys={env_keys!r}, cwd={self.cwd!r}, enabled={self.enabled!r}, "
            f"pool_size={self.pool_size!r}, idle_ttl={self.idle_ttl!r}, "
            f"isolation={self.isolation!r}, recycle_on_close={self.recycle_on_close!r}, "
            f"rpc_timeout={self.rpc_timeout!r}, init_timeout={self.init_timeout!r}, "
            f"prewarm={self.prewarm!r})"
        )


def _normalize_dict_server_config(
    server_id: str,
    raw: Dict[str, Any],
    *,
    config: Optional[BridgeConfig] = None,
) -> ServerPoolConfig:
    cmd_resolver = raw.get("cmd_resolver")
    raw_cmd = raw.get("command")
    raw_args = raw.get("args") or ()
    command: Tuple[str, ...]
    if cmd_resolver is not None:
        command = ()
    elif isinstance(raw_cmd, (list, tuple)):
        command = tuple(str(x) for x in raw_cmd) + tuple(str(x) for x in raw_args)
    elif isinstance(raw_cmd, str) and raw_cmd.strip():
        command = (raw_cmd,) + tuple(str(x) for x in raw_args)
    else:
        raise ValueError(f"Server {server_id!r} requires 'command' or 'cmd_resolver'")

    raw_env = raw.get("env") or {}
    if not isinstance(raw_env, dict):
        raise ValueError(f"Server {server_id!r} env must be a dict")
    env_items = tuple(sorted((str(k), str(v)) for k, v in raw_env.items()))

    default_pool_size = int(resolve_cfg_value(config, "CHILD_POOL_SIZE", "child_pool_size"))
    default_idle_ttl = float(resolve_cfg_value(config, "CHILD_IDLE_TTL", "child_idle_ttl"))
    pool_cfg = raw.get("pool") if isinstance(raw.get("pool"), dict) else {}
    pool_size = raw.get("pool_size", pool_cfg.get("pool_size", default_pool_size))
    idle_ttl = raw.get("idle_ttl", pool_cfg.get("idle_ttl", default_idle_ttl))
    isolation = str(raw.get("isolation", pool_cfg.get("isolation", "shared")) or "shared")
    if isolation not in ("shared", "exclusive"):
        raise ValueError(f"Server {server_id!r} invalid pool isolation: {isolation!r}")
    raw_recycle = raw.get("recycle_on_close", pool_cfg.get("recycle_on_close"))
    recycle_on_close = (isolation == "exclusive") if raw_recycle is None else bool(raw_recycle)
    rpc_timeout = raw.get("rpc_timeout", pool_cfg.get("rpc_timeout"))
    init_timeout = raw.get("init_timeout", pool_cfg.get("init_timeout"))
    synthetic = bool(raw.get("synthetic", False))
    prewarm = bool(raw.get("prewarm", synthetic))
    return ServerPoolConfig(
        id=server_id,
        command=command,
        cmd_resolver=cmd_resolver,
        env=env_items,
        cwd=raw.get("cwd"),
        enabled=bool(raw.get("enabled", True)),
        description=str(raw.get("description", "") or ""),
        pool_size=max(1, int(pool_size)),
        idle_ttl=max(0.0, float(idle_ttl)),
        isolation=isolation,
        recycle_on_close=recycle_on_close,
        tools=normalize_tool_filter(raw.get("tools")),
        rpc_timeout=float(rpc_timeout) if rpc_timeout is not None else None,
        init_timeout=float(init_timeout) if init_timeout is not None else None,
        prewarm=prewarm,
        synthetic=synthetic,
    )


def _normalize_spec_server_config(server_id: str, raw: Any) -> ServerPoolConfig:
    argv = tuple(getattr(raw, "argv", (raw.command,) + tuple(raw.args)))
    env_map = getattr(raw, "env", None) or {}
    env_items = tuple(sorted((str(k), str(v)) for k, v in env_map.items()))
    synthetic = bool(getattr(raw, "synthetic", False))
    prewarm = bool(getattr(raw, "prewarm", synthetic))
    rpc_timeout = getattr(raw, "rpc_timeout", None)
    init_timeout = getattr(raw, "init_timeout", None)
    isolation = str(getattr(raw.pool, "isolation", "shared") or "shared")
    recycle_on_close = bool(getattr(raw.pool, "recycle_on_close", isolation == "exclusive"))
    return ServerPoolConfig(
        id=server_id,
        command=argv,
        cmd_resolver=None,
        env=env_items,
        cwd=getattr(raw, "cwd", None),
        enabled=bool(getattr(raw, "enabled", True)),
        description=str(getattr(raw, "description", "") or ""),
        pool_size=max(1, int(raw.pool.pool_size)),
        idle_ttl=max(0.0, float(raw.pool.idle_ttl)),
        isolation=isolation,
        recycle_on_close=recycle_on_close,
        tools=normalize_tool_filter(getattr(raw, "tools", None)),
        rpc_timeout=float(rpc_timeout) if rpc_timeout is not None else None,
        init_timeout=float(init_timeout) if init_timeout is not None else None,
        prewarm=prewarm,
        synthetic=synthetic,
    )


def _normalize_server_config(
    server_id: str,
    raw: Any,
    *,
    config: Optional[BridgeConfig] = None,
) -> ServerPoolConfig:
    """Normalize a ServerSpec, ServerPoolConfig, or dict into a ServerPoolConfig."""
    if not _is_valid_server_id(server_id):
        raise ValueError(f"Invalid server_id: {server_id!r}")
    if isinstance(raw, ServerPoolConfig):
        if raw.id == server_id:
            return raw
        return ServerPoolConfig(
            id=server_id,
            command=raw.command,
            cmd_resolver=raw.cmd_resolver,
            env=raw.env,
            cwd=raw.cwd,
            enabled=raw.enabled,
            description=raw.description,
            pool_size=raw.pool_size,
            idle_ttl=raw.idle_ttl,
            isolation=raw.isolation,
            recycle_on_close=raw.recycle_on_close,
            tools=raw.tools,
            rpc_timeout=raw.rpc_timeout,
            init_timeout=raw.init_timeout,
            prewarm=raw.prewarm,
            synthetic=raw.synthetic,
        )
    if isinstance(raw, dict):
        return _normalize_dict_server_config(server_id, raw, config=config)
    if hasattr(raw, "command") and hasattr(raw, "args") and hasattr(raw, "pool"):
        return _normalize_spec_server_config(server_id, raw)
    raise TypeError(f"Unsupported server config type for {server_id!r}: {type(raw).__name__}")


def _extract_configs_and_default(
    configs: Any,
    default_server: Optional[str] = None,
    *,
    config: Optional[BridgeConfig] = None,
) -> Tuple[Dict[str, ServerPoolConfig], Optional[str]]:
    """Normalize RegistrySnapshot or Mapping into ({id: ServerPoolConfig}, default_id)."""
    if hasattr(configs, "servers") and hasattr(configs, "default_server"):
        raw_servers = configs.servers
        inferred_default = configs.default_server
    elif isinstance(configs, dict):
        raw_servers = configs
        inferred_default = default_server
    else:
        raise TypeError(f"Unsupported configs type: {type(configs).__name__}")

    normalized: Dict[str, ServerPoolConfig] = {}
    for sid, raw in raw_servers.items():
        normalized[sid] = _normalize_server_config(sid, raw, config=config)

    chosen_default = default_server if default_server is not None else inferred_default
    if chosen_default is not None:
        if not _is_valid_server_id(chosen_default):
            raise ValueError(f"Invalid default_server: {chosen_default!r}")
    else:
        for sid, cfg in normalized.items():
            if cfg.enabled:
                chosen_default = sid
                break

    return normalized, chosen_default


def _extract_bundles_and_mode(
    configs: Any,
    bundles: Optional[Mapping[str, Any]] = None,
    aggregate_mode: Optional[str] = None,
) -> Tuple[Dict[str, BundlePoolConfig], Optional[str]]:
    raw_bundles = bundles if bundles is not None else getattr(configs, "bundles", None)
    norm_bundles: Dict[str, BundlePoolConfig] = {}
    if isinstance(raw_bundles, Mapping):
        for bid, raw_b in raw_bundles.items():
            norm_bundles[str(bid)] = normalize_bundle_config(str(bid), raw_b)
    mode = aggregate_mode if aggregate_mode is not None else getattr(configs, "aggregate_mode", None)
    return norm_bundles, mode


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
        return str(resolve_cfg_value(None, "TOOL_SEPARATOR", "tool_separator"))

    def is_aggregated_mcp(self) -> bool:
        """Return True iff bare /mcp should route through the aggregated multiplexer."""
        mode: Optional[str] = None
        if self._config is not None and self._config.aggregate_mode is not None:
            mode = self._config.aggregate_mode
        else:
            raw_env = os.environ.get("MCP_AGGREGATE_MODE", "").strip().lower()
            if raw_env in ("auto", "default", "aggregated"):
                mode = raw_env
        with self._lock:
            if mode is None:
                mode = self._aggregate_mode or "auto"
            enabled_count = sum(1 for cfg in self._configs.values() if cfg.enabled)
        if mode == "default":
            return False
        if mode == "aggregated":
            return enabled_count >= 1
        return enabled_count >= 2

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

    def reload(
        self,
        configs: Any = None,
        default_server: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Atomically update server configs, stopping removed/modified pools and keeping unchanged ones."""
        if configs is None:
            if mcp_registry is None:
                raise RuntimeError("Cannot reload from disk without registry module")
            if hasattr(mcp_registry, "clear_cache"):
                mcp_registry.clear_cache()
            configs = mcp_registry.load_registry(path=self._registry_path, env=self._registry_env)

        new_configs, new_default = _extract_configs_and_default(
            configs, default_server, config=self._config
        )
        new_bundles, new_agg_mode = _extract_bundles_and_mode(configs)
        to_stop: List[Tuple[str, Tuple[MCPChildPool, SessionManager]]] = []

        with self._lock:
            if default_server is None and not hasattr(configs, "default_server"):
                if self._default_server in new_configs and new_configs[self._default_server].enabled:
                    new_default = self._default_server

            for sid in list(self._entries.keys()):
                old_cfg = self._configs.get(sid)
                new_cfg = new_configs.get(sid)
                if (
                    new_cfg is None
                    or not new_cfg.enabled
                    or old_cfg is None
                    or old_cfg.runtime_signature() != new_cfg.runtime_signature()
                ):
                    to_stop.append((sid, self._entries.pop(sid)))

            self._configs = new_configs
            self._bundles = new_bundles
            self._aggregate_mode = new_agg_mode
            self._default_server = new_default
            server_ids = list(new_configs.keys())

        stopped_entries = {sid: entry for sid, entry in to_stop}
        enabled_servers = {sid for sid, cfg in new_configs.items() if cfg.enabled}
        self.multiplex_sessions.reconcile_reload(
            removed_servers=list(stopped_entries.keys()),
            active_bundles=new_bundles,
            enabled_servers=enabled_servers,
            registry=self,
            stopped_entries=stopped_entries,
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


__all__ = [
    "MCPChildPool",
    "PoolCapacityError",
    "PoolRegistry",
    "ServerPoolConfig",
    "_extract_configs_and_default",
    "_normalize_server_config",
]
