"""Registry file loading, caching, atomic persistence, and default synthesis.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import json
import os
import sys
import threading
from types import MappingProxyType
from typing import Any, Dict, Mapping, Optional, Tuple

from common.child_cmd import (
    dc_package_version as _dc_package_version,
    find_cached_dc_entrypoint as _find_cached_dc_entrypoint,
    resolve_child_argv as _common_resolve_child_argv,
    split_child_cmd as _split_child_cmd,
    which_executable as _which_executable,
)
from common.env import (
    env_lookup as _env_lookup,
    resolve_conf_dir as _common_resolve_conf_dir,
)
from common.files import (
    atomic_write_json as _common_atomic_write_json,
    write_secret_file as _write_secret_file,
)

from .models import (
    PoolConfig,
    DEFAULT_CONF_DIR,
    DEFAULT_REGISTRY_FILENAME,
    DEFAULT_SCOPES,
    DEFAULT_SERVER_ID,
    SCHEMA_VERSION,
    AuthConfig,
    RegistryCorruptError,
    RegistrySnapshot,
    RegistryValidationError,
    ServerSpec,
)
from .validation import _default_pool_config, validate_registry_data

def get_conf_dir(env: Optional[Mapping[str, str]] = None) -> str:
    """Resolve ``MCP_PROXY_CONF`` directory path."""
    return _common_resolve_conf_dir(env=env, default=DEFAULT_CONF_DIR)


def get_registry_path(
    path: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
    *,
    conf_dir: Optional[str] = None,
) -> str:
    """Resolve the active registry JSON file path.

    Precedence:
      1. Explicit ``path`` argument
      2. Explicit ``conf_dir`` argument (``<conf_dir>/mcp_servers.json``)
      3. ``MCP_REGISTRY_FILE`` environment variable
      4. ``<MCP_PROXY_CONF>/mcp_servers.json`` (or default ``~/.config/mcp-auth-proxy``)
    """
    if path is not None and str(path).strip():
        return os.path.expanduser(str(path).strip())
    if conf_dir is not None and str(conf_dir).strip():
        return os.path.join(os.path.expanduser(str(conf_dir).strip()), DEFAULT_REGISTRY_FILENAME)
    override = _env_lookup(env).get("MCP_REGISTRY_FILE", "").strip()
    if override:
        return os.path.expanduser(override)
    return os.path.join(get_conf_dir(env), DEFAULT_REGISTRY_FILENAME)



def resolve_fallback_argv(env: Optional[Mapping[str, str]] = None) -> Tuple[str, ...]:
    """Resolve fallback stdio MCP command from MCP_CHILD_CMD or Desktop Commander."""
    facade = sys.modules.get("registry")
    find_fn = (
        getattr(facade, "_find_cached_dc_entrypoint", _find_cached_dc_entrypoint)
        if facade is not None
        else _find_cached_dc_entrypoint
    )
    which_fn = (
        getattr(facade, "_which_executable", _which_executable)
        if facade is not None
        else _which_executable
    )
    try:
        argv = _common_resolve_child_argv(
            env=env,
            allow_unverified_npx_fallback=True,
            find_cached_fn=find_fn,
            which_fn=which_fn,
        )
    except ValueError as exc:
        raise RegistryValidationError(str(exc)) from exc
    return tuple(argv)


def synthesize_default_snapshot(
    *,
    source_path: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
) -> RegistrySnapshot:
    """Synthesize a backwards-compatible single-server RegistrySnapshot."""
    argv = resolve_fallback_argv(env=env)
    pool = _default_pool_config(env=env)
    env_map = _env_lookup(env)
    if env_map.get("MCP_CHILD_CMD", "").strip():
        description = "Synthesized default MCP server from MCP_CHILD_CMD"
    else:
        description = "Synthesized default Desktop Commander MCP server"

    spec = ServerSpec(
        id=DEFAULT_SERVER_ID,
        command=argv[0],
        args=argv[1:],
        env=MappingProxyType({}),
        cwd=None,
        enabled=True,
        description=description,
        pool=pool,
        auth=AuthConfig(scopes=DEFAULT_SCOPES),
        synthetic=True,
    )
    return RegistrySnapshot(
        version=SCHEMA_VERSION,
        default_server=DEFAULT_SERVER_ID,
        servers=MappingProxyType({DEFAULT_SERVER_ID: spec}),
        source_path=source_path,
        synthetic=True,
    )


# ---------------------------------------------------------------------------
# Atomic 0600 file persistence (shared via src/common/files.py)
# ---------------------------------------------------------------------------

def _atomic_write_json(path: str, payload: Mapping[str, Any]) -> None:
    _common_atomic_write_json(
        path,
        payload,
        indent=2,
        trailing_newline=True,
        retries=5,
        writer=_write_secret_file,
    )


# ---------------------------------------------------------------------------
# Stat-signature cached registry loader
# ---------------------------------------------------------------------------

StatSignature = Tuple[int, int, int]


class ServerRegistry:
    """Thread-safe, stat-signature-cached multi-MCP server registry."""

    def __init__(
        self,
        path: Optional[str] = None,
        env: Optional[Mapping[str, str]] = None,
        *,
        conf_dir: Optional[str] = None,
    ) -> None:
        self._explicit_path = path
        self._explicit_conf_dir = conf_dir
        self._env = env
        self._lock = threading.RLock()
        self._cache_path: Optional[str] = None
        self._cache_sig: Optional[StatSignature] = None
        self._cache_pool_defaults: Optional[PoolConfig] = None
        self._cache_snapshot: Optional[RegistrySnapshot] = None

    @property
    def path(self) -> str:
        return get_registry_path(self._explicit_path, env=self._env, conf_dir=self._explicit_conf_dir)

    def invalidate_cache(self) -> None:
        with self._lock:
            self._cache_path = None
            self._cache_sig = None
            self._cache_pool_defaults = None
            self._cache_snapshot = None

    def load(self) -> RegistrySnapshot:
        """Load and return the current immutable ``RegistrySnapshot``.

        Caches parsed snapshots by ``(st_mtime_ns, st_size, st_ino)``.
        Synthesizes a backwards-compatible default server when no file exists.
        Raises ``RegistryCorruptError`` or ``RegistryValidationError`` when an
        existing file is unreadable, malformed JSON, or schema-invalid.
        """
        reg_path = self.path
        pool_defaults = _default_pool_config(env=self._env)

        with self._lock:
            try:
                st = os.stat(reg_path)
            except FileNotFoundError:
                self._cache_path = None
                self._cache_sig = None
                self._cache_pool_defaults = None
                self._cache_snapshot = None
                return synthesize_default_snapshot(source_path=reg_path, env=self._env)
            except OSError as exc:
                raise RegistryCorruptError(f"cannot stat registry file {reg_path!r}: {exc}") from exc

            sig: StatSignature = (st.st_mtime_ns, st.st_size, st.st_ino)
            if (
                self._cache_snapshot is not None
                and self._cache_path == reg_path
                and self._cache_sig == sig
                and self._cache_pool_defaults == pool_defaults
            ):
                return self._cache_snapshot

            try:
                with open(reg_path, "r", encoding="utf-8") as f:
                    raw_data = json.load(f)
            except FileNotFoundError:
                self._cache_path = None
                self._cache_sig = None
                self._cache_pool_defaults = None
                self._cache_snapshot = None
                return synthesize_default_snapshot(source_path=reg_path, env=self._env)
            except json.JSONDecodeError as exc:
                raise RegistryCorruptError(
                    f"corrupt registry JSON in {reg_path!r}: {exc}"
                ) from exc
            except OSError as exc:
                raise RegistryCorruptError(
                    f"failed to read registry file {reg_path!r}: {exc}"
                ) from exc

            if not isinstance(raw_data, dict):
                raise RegistryCorruptError(
                    f"corrupt registry JSON in {reg_path!r}: root is not a JSON object"
                )

            snapshot = validate_registry_data(
                raw_data,
                source_path=reg_path,
                env=self._env,
            )
            self._cache_path = reg_path
            self._cache_sig = sig
            self._cache_pool_defaults = pool_defaults
            self._cache_snapshot = snapshot
            return snapshot

    def save(self, data: Any) -> RegistrySnapshot:
        """Validate and atomically save registry data with 0600 permissions."""
        reg_path = self.path
        payload = data.to_dict() if isinstance(data, RegistrySnapshot) else data
        snapshot = validate_registry_data(payload, source_path=reg_path, env=self._env)
        pool_defaults = _default_pool_config(env=self._env)

        with self._lock:
            _atomic_write_json(reg_path, snapshot.to_dict())
            try:
                st = os.stat(reg_path)
                sig: Optional[StatSignature] = (st.st_mtime_ns, st.st_size, st.st_ino)
            except OSError:
                sig = None
            self._cache_path = reg_path
            self._cache_sig = sig
            self._cache_pool_defaults = pool_defaults
            self._cache_snapshot = snapshot
            return snapshot

    def get_server(self, server_id: str, *, enabled_only: bool = False) -> Optional[ServerSpec]:
        return self.load().get_server(server_id, enabled_only=enabled_only)

    def get_default_server(self) -> ServerSpec:
        return self.load().get_default_server()

    def list_enabled_servers(self) -> Tuple[ServerSpec, ...]:
        return self.load().list_enabled_servers()

    def list_servers(self) -> Tuple[ServerSpec, ...]:
        return self.load().list_servers()


# Module-level cached registries keyed by resolved file path.
_GLOBAL_LOCK = threading.RLock()
_GLOBAL_REGISTRIES: Dict[str, ServerRegistry] = {}


def _get_cached_registry(
    path: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
    *,
    conf_dir: Optional[str] = None,
) -> ServerRegistry:
    if env is not None:
        # Custom env mappings bypass global cache to keep callers isolated.
        return ServerRegistry(path=path, env=env, conf_dir=conf_dir)
    resolved = get_registry_path(path, conf_dir=conf_dir)
    with _GLOBAL_LOCK:
        reg = _GLOBAL_REGISTRIES.get(resolved)
        if reg is None:
            reg = ServerRegistry(path=resolved)
            _GLOBAL_REGISTRIES[resolved] = reg
        return reg


def clear_cache() -> None:
    """Clear all module-level stat-signature registry caches."""
    with _GLOBAL_LOCK:
        for reg in _GLOBAL_REGISTRIES.values():
            reg.invalidate_cache()
        _GLOBAL_REGISTRIES.clear()


def load_registry(
    path: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
    *,
    conf_dir: Optional[str] = None,
) -> RegistrySnapshot:
    """Load the cached immutable ``RegistrySnapshot`` for ``path``."""
    return _get_cached_registry(path=path, env=env, conf_dir=conf_dir).load()


def save_registry(
    data: Any,
    path: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
    *,
    conf_dir: Optional[str] = None,
) -> RegistrySnapshot:
    """Validate and atomically write registry data with 0600 permissions."""
    return _get_cached_registry(path=path, env=env, conf_dir=conf_dir).save(data)


def get_server(
    server_id: str,
    path: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
    *,
    enabled_only: bool = False,
    conf_dir: Optional[str] = None,
) -> Optional[ServerSpec]:
    """Look up a single ``ServerSpec`` by ID."""
    return load_registry(path=path, env=env, conf_dir=conf_dir).get_server(server_id, enabled_only=enabled_only)


def get_default_server(
    path: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
    *,
    conf_dir: Optional[str] = None,
) -> ServerSpec:
    """Return the default enabled ``ServerSpec``."""
    return load_registry(path=path, env=env, conf_dir=conf_dir).get_default_server()


def list_enabled_servers(
    path: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
    *,
    conf_dir: Optional[str] = None,
) -> Tuple[ServerSpec, ...]:
    """Return an immutable tuple of all enabled ``ServerSpec`` entries."""
    return load_registry(path=path, env=env, conf_dir=conf_dir).list_enabled_servers()


def list_servers(
    path: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
    *,
    conf_dir: Optional[str] = None,
) -> Tuple[ServerSpec, ...]:
    """Return an immutable tuple of all registered ``ServerSpec`` entries."""
    return load_registry(path=path, env=env, conf_dir=conf_dir).list_servers()

