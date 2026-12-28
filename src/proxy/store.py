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

from common.types import OAuthStoreDict, SanitizedOAuthStateDict

from . import config


class StoreCorruptError(RuntimeError):
    """Raised when store.json exists but cannot be parsed as a JSON object."""


_lock: threading.Lock = threading.Lock()
_store_cache: Optional[Dict[str, Any]] = None
_store_sig: Optional[Tuple[int, int, int]] = None

_store_path_locks_guard: threading.Lock = threading.Lock()
_store_path_locks: Dict[str, threading.RLock] = {}
_store_lock_tls: threading.local = threading.local()


def reset_state() -> None:
    """Clear in-memory store cache and signature (used on server module reload)."""
    global _store_cache, _store_sig
    _store_cache = None
    _store_sig = None
    config.sync_facade_attr("_store_cache", None)
    config.sync_facade_attr("_store_sig", None)


def _set_store_cache(
    data: Optional[Dict[str, Any]],
    sig: Optional[Tuple[int, int, int]],
) -> None:
    global _store_cache, _store_sig
    _store_cache = data
    _store_sig = sig
    config.sync_facade_attr("_store_cache", data)
    config.sync_facade_attr("_store_sig", sig)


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


def _record_resource(rec: Any, *, default_resource: Optional[str] = None) -> str:
    """Return canonical resource for a store.json record; legacy records map strictly to /mcp."""
    fallback = (
        default_resource
        if default_resource is not None
        else str(config.get_setting("RESOURCE_URL"))
    )
    return _common_record_resource(rec, default_resource=fallback)


def _refresh_exp(*, refresh_ttl: Optional[int] = None) -> float:
    ttl = int(config.get_setting("REFRESH_TTL")) if refresh_ttl is None else refresh_ttl
    if ttl > 0:
        return time.time() + ttl
    return time.time() + 100 * 365 * 86400  # effectively never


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


@contextlib.contextmanager
def store_file_lock(conf_dir: Optional[str] = None) -> Iterator[None]:
    """Cross-process advisory file lock for store.json (re-entrant per thread)."""
    base_dir = (
        os.path.abspath(conf_dir)
        if conf_dir is not None
        else os.path.dirname(os.path.abspath(str(config.get_setting("STORE_FILE"))))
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


def _load_store_readonly(store_file: Optional[str] = None) -> Dict[str, Any]:
    path = str(config.get_setting("STORE_FILE")) if store_file is None else store_file
    use_cache = store_file is None
    try:
        st = os.stat(path)
    except FileNotFoundError:
        empty: Dict[str, Any] = dict(_empty_store())
        if use_cache:
            _set_store_cache(empty, None)
        return empty
    sig = (st.st_mtime_ns, st.st_size, st.st_ino)
    if use_cache:
        cache = config.resolve_attr("_store_cache", _store_cache)
        cached_sig = config.resolve_attr("_store_sig", _store_sig)
        if cache is not None and cached_sig == sig:
            return cache
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except json.JSONDecodeError as e:
        raise StoreCorruptError(f"corrupt store.json: {e}") from e
    if not isinstance(data, dict):
        raise StoreCorruptError("corrupt store.json: root is not a JSON object")
    for bucket in ("clients", "codes", "access", "refresh", "pending"):
        val = data.setdefault(bucket, {})
        if not isinstance(val, dict):
            raise StoreCorruptError(f"corrupt store.json: bucket '{bucket}' is not an object")
    if "revoked_clients" in data and not isinstance(data["revoked_clients"], dict):
        raise StoreCorruptError("corrupt store.json: bucket 'revoked_clients' is not an object")
    if use_cache:
        _set_store_cache(data, sig)
    return data


def _load_store(store_file: Optional[str] = None) -> Dict[str, Any]:
    return copy.deepcopy(_load_store_readonly(store_file=store_file))


def _save_store(data: Dict[str, Any], store_file: Optional[str] = None) -> None:
    path = str(config.get_setting("STORE_FILE")) if store_file is None else store_file
    use_cache = store_file is None
    store_dir = os.path.dirname(os.path.abspath(path))
    writer = config.resolve_attr("_write_secret_file", _write_secret_file)
    with store_file_lock(store_dir):
        _common_atomic_write_json(path, data, retries=5, writer=writer)
        if use_cache:
            try:
                st = os.stat(path)
                sig: Optional[Tuple[int, int, int]] = (st.st_mtime_ns, st.st_size, st.st_ino)
            except OSError:
                sig = None
            _set_store_cache(copy.deepcopy(data), sig)


def _purge_expired(data: Dict[str, Any], *, now: Optional[float] = None) -> bool:
    ts = time.time() if now is None else now
    changed = False
    for bucket in ("codes", "access", "refresh"):
        bucket_map = data.setdefault(bucket, {})
        for k in [
            k for k, v in bucket_map.items()
            if not v.get("non_expiring") and v.get("exp", 0) < ts
        ]:
            del bucket_map[k]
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
    data: Dict[str, Any],
    now: float,
    default_resource: Optional[str],
) -> List[Dict[str, Any]]:
    fallback = (
        default_resource
        if default_resource is not None
        else str(config.get_setting("RESOURCE_URL"))
    )
    return [dict(item) for item in _common_sanitize_pending_records(
        data.get("pending", {}),
        now=now,
        default_resource=fallback,
    )]


def _sanitize_client_items(data: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [dict(item) for item in _common_sanitize_client_records(data.get("clients", {}))]


def _sanitize_token_items(
    data: Dict[str, Any],
    now: float,
    refresh_ttl: int,
    default_resource: Optional[str],
) -> List[Dict[str, Any]]:
    fallback = (
        default_resource
        if default_resource is not None
        else str(config.get_setting("RESOURCE_URL"))
    )
    return [dict(item) for item in _common_sanitize_token_records(
        data.get("access", {}),
        data.get("refresh", {}),
        now=now,
        refresh_ttl=refresh_ttl,
        default_resource=fallback,
    )]


def build_sanitized_oauth_state(
    data: Dict[str, Any],
    *,
    now: Optional[float] = None,
    refresh_ttl: Optional[int] = None,
    default_resource: Optional[str] = None,
) -> SanitizedOAuthStateDict:
    """Build sanitized pending/clients/tokens snapshot with REFRESH_TTL == 0 guard."""
    ttl = int(config.get_setting("REFRESH_TTL")) if refresh_ttl is None else refresh_ttl
    fallback = (
        default_resource
        if default_resource is not None
        else str(config.get_setting("RESOURCE_URL"))
    )
    return _common_build_sanitized_oauth_state(
        data,
        now=now,
        refresh_ttl=ttl,
        default_resource=fallback,
    )
