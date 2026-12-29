"""Atomic store.json persistence, cross-process file locking, and OAuth store helpers.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import contextlib
import copy
import json
import os
import secrets
import threading
import time
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

_fcntl: Any = None
try:
    import fcntl as _fcntl
except ImportError:
    _fcntl = None

_msvcrt: Any = None
try:
    import msvcrt as _msvcrt
except ImportError:
    _msvcrt = None

from common.files import (
    atomic_write_json as _common_atomic_write_json,
    ensure_secret_file as _common_ensure_secret_file,
    write_secret_file as _write_secret_file,
)
from common.oauth_store import (
    build_sanitized_oauth_state as _common_build_sanitized_oauth_state,
    is_client_revoked,
    record_client_revoked,
    record_resource as _common_record_resource,
    revoke_all_tokens_in_store,
    revoke_client_in_store,
    revoke_token_by_id_in_store,
    sanitize_client_records as _common_sanitize_client_records,
    sanitize_pending_records as _common_sanitize_pending_records,
    sanitize_token_records as _common_sanitize_token_records,
    token_id as _token_id,
    token_preview as _token_preview,
)

from common.types import (
    OAuthStoreDict,
    OAuthTokenRecord,
    SanitizedClientDict,
    SanitizedOAuthStateDict,
    SanitizedPendingDict,
    SanitizedTokenDict,
)

from . import config


class StoreCorruptError(RuntimeError):
    """Raised when store.json exists but cannot be parsed as a JSON object."""


_store_path_locks_guard: threading.Lock = threading.Lock()
_store_path_locks: Dict[str, threading.RLock] = {}
_store_lock_tls: threading.local = threading.local()


def _read_secret(path: str) -> str:
    with open(path, "r", encoding="utf-8") as f:
        return f.read().strip()


def _ensure_secret_file(
    path: str,
    factory: Optional[Callable[[], str]] = None,
) -> Tuple[str, bool]:
    """Atomically create a 0600 secret file with O_EXCL or read the winner's value."""
    writer = config.resolve_attr("_write_secret_file", _write_secret_file)
    return _common_ensure_secret_file(path, factory=factory, writer=writer)


def _new_id(prefix: str, nbytes: int = 24) -> str:
    return f"{prefix}_{secrets.token_urlsafe(nbytes)}"


def _empty_store() -> OAuthStoreDict:
    return {"clients": {}, "codes": {}, "access": {}, "refresh": {}, "pending": {}}


def _get_store_path_rlock(lock_path: str) -> threading.RLock:
    with _store_path_locks_guard:
        rlock = _store_path_locks.get(lock_path)
        if rlock is None:
            rlock = threading.RLock()
            _store_path_locks[lock_path] = rlock
        return rlock


def _acquire_os_file_lock(fd: int) -> None:
    if _fcntl is not None:
        _fcntl.flock(fd, _fcntl.LOCK_EX)
        return
    if _msvcrt is not None:
        deadline = time.monotonic() + 30.0
        while True:
            try:
                os.lseek(fd, 0, os.SEEK_SET)
                _msvcrt.locking(fd, _msvcrt.LK_NBLCK, 1)
                return
            except OSError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.01)


def _release_os_file_lock(fd: int) -> None:
    if _fcntl is not None:
        try:
            _fcntl.flock(fd, _fcntl.LOCK_UN)
        except OSError:
            pass
        return
    if _msvcrt is not None:
        try:
            os.lseek(fd, 0, os.SEEK_SET)
            _msvcrt.locking(fd, _msvcrt.LK_UNLCK, 1)
        except OSError:
            pass


def _validate_loaded_store(data: Any) -> OAuthStoreDict:
    if not isinstance(data, dict):
        raise StoreCorruptError("corrupt store.json: root is not a JSON object")
    for bucket in ("clients", "codes", "access", "refresh", "pending"):
        val = data.setdefault(bucket, {})
        if not isinstance(val, dict):
            raise StoreCorruptError(f"corrupt store.json: bucket '{bucket}' is not an object")
    if "revoked_clients" in data and not isinstance(data["revoked_clients"], dict):
        raise StoreCorruptError("corrupt store.json: bucket 'revoked_clients' is not an object")
    validated: OAuthStoreDict = {
        "clients": data["clients"],
        "codes": data["codes"],
        "access": data["access"],
        "refresh": data["refresh"],
        "pending": data["pending"],
    }
    if "revoked_clients" in data:
        validated["revoked_clients"] = data["revoked_clients"]
    return validated


class OAuthStore:
    """Thread-safe, cache-backed OAuth store with cross-process advisory file locking."""

    def __init__(
        self,
        cfg: Optional[config.ProxyConfig] = None,
        *,
        sync_facade: bool = False,
    ) -> None:
        self._config: Optional[config.ProxyConfig] = cfg
        self._sync_facade: bool = sync_facade
        self.lock: threading.Lock = threading.Lock()
        self.cache: Optional[OAuthStoreDict] = None
        self.sig: Optional[Tuple[int, int, int]] = None

    def _cfg(self) -> config.ProxyConfig:
        return config.resolve_config(self._config)

    def set_config(self, cfg: Optional[config.ProxyConfig]) -> None:
        """Rebind this store's ProxyConfig and invalidate cached store state."""
        with self.lock:
            self._config = cfg
            self.reset()

    def _set_cache(
        self,
        data: Optional[OAuthStoreDict],
        sig: Optional[Tuple[int, int, int]],
    ) -> None:
        global _store_cache, _store_sig
        self.cache = data
        self.sig = sig
        if self._sync_facade:
            _store_cache = data
            _store_sig = sig
            config.sync_facade_attr("_store_cache", data)
            config.sync_facade_attr("_store_sig", sig)

    def reset(self) -> None:
        """Clear in-memory store cache and signature."""
        self._set_cache(None, None)

    @contextlib.contextmanager
    def file_lock(self, conf_dir: Optional[str] = None) -> Iterator[None]:
        """Cross-process advisory file lock for store.json (re-entrant per thread)."""
        base_dir = (
            os.path.abspath(conf_dir)
            if conf_dir is not None
            else os.path.dirname(os.path.abspath(self._cfg().store_file))
        )
        os.makedirs(base_dir, mode=0o700, exist_ok=True)
        try:
            os.chmod(base_dir, 0o700)
        except OSError:
            pass
        lock_path = os.path.abspath(os.path.join(base_dir, "store.json.lock"))
        depths: Optional[Dict[str, int]] = getattr(_store_lock_tls, "depths", None)
        if depths is None:
            depths = {}
            _store_lock_tls.depths = depths

        rlock = _get_store_path_rlock(lock_path)
        with rlock:
            current_depth = depths.get(lock_path, 0)
            if current_depth > 0:
                depths[lock_path] = current_depth + 1
                try:
                    yield
                finally:
                    depths[lock_path] = current_depth
                return
            fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
            try:
                try:
                    os.chmod(lock_path, 0o600)
                except OSError:
                    pass
                _acquire_os_file_lock(fd)
                depths[lock_path] = 1
                try:
                    yield
                finally:
                    depths.pop(lock_path, None)
                    _release_os_file_lock(fd)
            finally:
                try:
                    os.close(fd)
                except OSError:
                    pass

    def load_readonly(self, store_file: Optional[str] = None) -> OAuthStoreDict:
        path = self._cfg().store_file if store_file is None else store_file
        use_cache = store_file is None
        try:
            st = os.stat(path)
        except FileNotFoundError:
            empty = _empty_store()
            if use_cache:
                self._set_cache(empty, None)
            return empty
        sig = (st.st_mtime_ns, st.st_size, st.st_ino)
        if use_cache:
            if self._sync_facade:
                cache = config.resolve_attr("_store_cache", self.cache)
                cached_sig = config.resolve_attr("_store_sig", self.sig)
            else:
                cache = self.cache
                cached_sig = self.sig
            if cache is not None and cached_sig == sig:
                return cache
        try:
            with open(path, "r", encoding="utf-8") as f:
                raw = json.load(f)
        except json.JSONDecodeError as e:
            raise StoreCorruptError(f"corrupt store.json: {e}") from e
        data = _validate_loaded_store(raw)
        if use_cache:
            self._set_cache(data, sig)
        return data

    def load(self, store_file: Optional[str] = None) -> OAuthStoreDict:
        return copy.deepcopy(self.load_readonly(store_file=store_file))

    def save(self, data: OAuthStoreDict, store_file: Optional[str] = None) -> None:
        path = self._cfg().store_file if store_file is None else store_file
        use_cache = store_file is None
        store_dir = os.path.dirname(os.path.abspath(path))
        writer = config.resolve_attr("_write_secret_file", _write_secret_file)
        with self.file_lock(store_dir):
            _common_atomic_write_json(path, data, retries=5, writer=writer)
            if use_cache:
                try:
                    st = os.stat(path)
                    sig: Optional[Tuple[int, int, int]] = (st.st_mtime_ns, st.st_size, st.st_ino)
                except OSError:
                    sig = None
                self._set_cache(copy.deepcopy(data), sig)


_DEFAULT_STORE: OAuthStore = OAuthStore(sync_facade=True)

_lock: threading.Lock = _DEFAULT_STORE.lock
_store_cache: Optional[OAuthStoreDict] = None
_store_sig: Optional[Tuple[int, int, int]] = None


def reset_state() -> None:
    """Clear in-memory store cache and signature (used on server module reload)."""
    _DEFAULT_STORE.reset()


def _set_store_cache(
    data: Optional[OAuthStoreDict],
    sig: Optional[Tuple[int, int, int]],
) -> None:
    _DEFAULT_STORE._set_cache(data, sig)


def _record_resource(rec: Any, *, default_resource: Optional[str] = None) -> str:
    """Return canonical resource for a store.json record; legacy records map strictly to /mcp."""
    fallback = (
        default_resource
        if default_resource is not None
        else config.get_config().resource_url
    )
    return _common_record_resource(rec, default_resource=fallback)


def _refresh_exp(*, refresh_ttl: Optional[int] = None) -> float:
    ttl = config.get_config().refresh_ttl if refresh_ttl is None else refresh_ttl
    if ttl > 0:
        return time.time() + ttl
    return time.time() + 100 * 365 * 86400  # effectively never


@contextlib.contextmanager
def store_file_lock(conf_dir: Optional[str] = None) -> Iterator[None]:
    """Cross-process advisory file lock for store.json (re-entrant per thread)."""
    with _DEFAULT_STORE.file_lock(conf_dir=conf_dir):
        yield


def _load_store_readonly(store_file: Optional[str] = None) -> OAuthStoreDict:
    return _DEFAULT_STORE.load_readonly(store_file=store_file)


def _load_store(store_file: Optional[str] = None) -> OAuthStoreDict:
    return _DEFAULT_STORE.load(store_file=store_file)


def _save_store(data: OAuthStoreDict, store_file: Optional[str] = None) -> None:
    _DEFAULT_STORE.save(data, store_file=store_file)


def _purge_exp_bucket(bucket_map: Dict[str, Any], ts: float) -> bool:
    expired = [
        k for k, v in bucket_map.items()
        if not v.get("non_expiring") and v.get("exp", 0) < ts
    ]
    for k in expired:
        del bucket_map[k]
    return bool(expired)


def _purge_token_bucket(bucket_map: Dict[str, OAuthTokenRecord], ts: float) -> bool:
    expired = [
        k for k, v in bucket_map.items()
        if not v.get("non_expiring") and v.get("exp", 0) < ts
    ]
    for k in expired:
        del bucket_map[k]
    return bool(expired)


def _purge_expired(data: OAuthStoreDict, *, now: Optional[float] = None) -> bool:
    ts = time.time() if now is None else now
    changed = False
    if _purge_exp_bucket(data.setdefault("codes", {}), ts):
        changed = True
    if _purge_token_bucket(data.setdefault("access", {}), ts):
        changed = True
    if _purge_token_bucket(data.setdefault("refresh", {}), ts):
        changed = True
    pending_map = data.setdefault("pending", {})
    for k in [
        k for k, v in pending_map.items()
        if v.get("expires_at", 0) < ts
    ]:
        del pending_map[k]
        changed = True
    return changed


def _sanitize_pending_items(
    data: OAuthStoreDict,
    now: float,
    default_resource: Optional[str],
) -> List[SanitizedPendingDict]:
    fallback = (
        default_resource
        if default_resource is not None
        else config.get_config().resource_url
    )
    return _common_sanitize_pending_records(
        data.get("pending", {}),
        now=now,
        default_resource=fallback,
    )


def _sanitize_client_items(data: OAuthStoreDict) -> List[SanitizedClientDict]:
    return _common_sanitize_client_records(data.get("clients", {}))


def _sanitize_token_items(
    data: OAuthStoreDict,
    now: float,
    refresh_ttl: int,
    default_resource: Optional[str],
) -> List[SanitizedTokenDict]:
    fallback = (
        default_resource
        if default_resource is not None
        else config.get_config().resource_url
    )
    return _common_sanitize_token_records(
        data.get("access", {}),
        data.get("refresh", {}),
        now=now,
        refresh_ttl=refresh_ttl,
        default_resource=fallback,
    )


def build_sanitized_oauth_state(
    data: OAuthStoreDict,
    *,
    now: Optional[float] = None,
    refresh_ttl: Optional[int] = None,
    default_resource: Optional[str] = None,
) -> SanitizedOAuthStateDict:
    """Build sanitized pending/clients/tokens snapshot with REFRESH_TTL == 0 guard."""
    cfg = config.get_config()
    ttl = cfg.refresh_ttl if refresh_ttl is None else refresh_ttl
    fallback = default_resource if default_resource is not None else cfg.resource_url
    return _common_build_sanitized_oauth_state(
        data,
        now=now,
        refresh_ttl=ttl,
        default_resource=fallback,
    )
