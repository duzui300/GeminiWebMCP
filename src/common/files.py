"""Shared secure file I/O: 0600 secret writers, atomic secret init, and atomic JSON writes.

Python 3.9+ standard library only.
"""
from __future__ import annotations

from typing import Any, Callable, Optional, Tuple
import json
import os
import secrets
import threading
import time

from .win_acl import harden_windows_acl as _harden_windows_acl

MIN_REPLACE_RETRIES = 5


def _maybe_harden_windows_acl(path: str, *, is_dir: bool = False) -> None:
    """Apply restrictive NTFS ACLs on Windows (no-op on POSIX)."""
    if os.name != "nt":
        return
    try:
        _harden_windows_acl(path, is_dir=is_dir)
    except OSError:
        pass


def write_secret_file(path: str, text: str) -> None:
    """Write *text* to *path* with 0700 parent directory, 0600 file mode, and fsync."""
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, mode=0o700, exist_ok=True)
        try:
            os.chmod(parent, 0o700)
        except OSError:
            pass
        _maybe_harden_windows_acl(parent, is_dir=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
        f.flush()
        try:
            os.fsync(f.fileno())
        except OSError:
            pass
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    _maybe_harden_windows_acl(path, is_dir=False)


def ensure_secret_file(
    path: str,
    factory: Optional[Callable[[], str]] = None,
    *,
    writer: Optional[Callable[[str, str], None]] = None,
) -> Tuple[str, bool]:
    """Atomically create a 0600 secret file with O_EXCL or read the winner's value.

    Returns ``(value, created)``.
    """
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, mode=0o700, exist_ok=True)
        try:
            os.chmod(parent, 0o700)
        except OSError:
            pass
        _maybe_harden_windows_acl(parent, is_dir=True)
    gen = factory or (lambda: secrets.token_urlsafe(32))
    write_fn = write_secret_file if writer is None else writer
    for _ in range(40):
        try:
            with open(path, "r", encoding="utf-8") as f:
                existing = f.read().strip()
            if existing:
                return existing, False
        except FileNotFoundError:
            pass
        tok = gen()
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            time.sleep(0.025)
            continue
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(tok)
            f.flush()
            try:
                os.fsync(f.fileno())
            except OSError:
                pass
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        _maybe_harden_windows_acl(path, is_dir=False)
        return tok, True
    # File existed but remained empty after waiting; populate atomically via temp + replace.
    tok = gen()
    tmp = f"{path}.tmp.{os.getpid()}.{threading.get_ident()}"
    try:
        write_fn(tmp, tok)
        os.replace(tmp, path)
    except BaseException:
        try:
            if os.path.exists(tmp):
                os.unlink(tmp)
        except OSError:
            pass
        raise
    _maybe_harden_windows_acl(path, is_dir=False)
    with open(path, "r", encoding="utf-8") as f:
        return (f.read().strip() or tok), True


def atomic_write_json(
    path: str,
    payload: Any,
    *,
    indent: Optional[int] = None,
    trailing_newline: bool = False,
    retries: int = MIN_REPLACE_RETRIES,
    retry_delay: float = 0.05,
    writer: Optional[Callable[[str, str], None]] = None,
) -> None:
    """Atomically write *payload* as JSON with 0600 mode and Windows ``os.replace`` retries.

    Enforces at least ``MIN_REPLACE_RETRIES`` (5) replace attempts and cleans up
    the unique temporary file on any failure.
    """
    abs_path = os.path.abspath(path)
    tmp = (
        f"{abs_path}.{os.getpid()}.{threading.get_ident()}"
        f".{secrets.token_hex(6)}.tmp"
    )
    serialized = json.dumps(payload, indent=indent) + ("\n" if trailing_newline else "")
    attempts = max(MIN_REPLACE_RETRIES, int(retries))
    write_fn = write_secret_file if writer is None else writer
    last_exc: Optional[OSError] = None
    try:
        write_fn(tmp, serialized)
        for attempt in range(attempts):
            try:
                os.replace(tmp, abs_path)
                break
            except OSError as exc:
                last_exc = exc
                if attempt < attempts - 1:
                    time.sleep(retry_delay)
        else:
            assert last_exc is not None
            raise last_exc
    except BaseException:
        try:
            if os.path.exists(tmp):
                os.unlink(tmp)
        except OSError:
            pass
        raise
    try:
        os.chmod(abs_path, 0o600)
    except OSError:
        pass
    _maybe_harden_windows_acl(abs_path, is_dir=False)


def read_single_line_file(path: str) -> str:
    """Read and return the first stripped line of *path*, or ``""`` if missing/unreadable."""
    try:
        with open(path, "r", encoding="utf-8") as fh:
            for line in fh:
                return line.strip()
        return ""
    except OSError:
        return ""


_write_secret_file = write_secret_file
_write_file_0600 = write_secret_file
_ensure_secret_file = ensure_secret_file
_atomic_write_json = atomic_write_json

__all__ = [
    "MIN_REPLACE_RETRIES",
    "write_secret_file",
    "ensure_secret_file",
    "atomic_write_json",
    "read_single_line_file",
    "_write_secret_file",
    "_write_file_0600",
    "_ensure_secret_file",
    "_atomic_write_json",
]
