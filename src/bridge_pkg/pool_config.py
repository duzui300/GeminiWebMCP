"""ServerPoolConfig, PoolCapacityError, and registry-to-pool config normalization.

Python 3.9+ standard library only.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from .config import BridgeConfig, _is_valid_server_id, get_default_config, resolve_cfg_value
from .multiplex import (
    BundlePoolConfig,
    ToolFilter,
    normalize_bundle_config,
    normalize_tool_filter,
)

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

    def tool_filter_signature(self) -> Optional[ToolFilter]:
        """Return tool filter/prefix state for reload cache invalidation without restarting workers."""
        return self.tools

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
    raw_pool_val = raw.get("pool")
    pool_cfg: Dict[str, Any] = raw_pool_val if isinstance(raw_pool_val, dict) else {}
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
        pool_size=max(1, int(default_pool_size if pool_size is None else pool_size)),
        idle_ttl=max(0.0, float(default_idle_ttl if idle_ttl is None else idle_ttl)),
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


