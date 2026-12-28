"""Shared secure file I/O: 0600 secret writers, atomic secret init, and atomic JSON writes.

Python 3.9+ standard library only.
"""
from __future__ import annotations

from typing import Any, Callable, Optional, Tuple
import errno
import json
import os
import secrets
import tempfile
import threading
import time

from .win_acl import harden_windows_acl as _harden_windows_acl

MIN_REPLACE_RETRIES = 5
_O_NOFOLLOW = int(getattr(os, "O_NOFOLLOW", 0))


def _reject_symlink(path: str) -> None:
    """Raise OSError(ELOOP) if *path* is a symbolic link."""
    if os.path.islink(path):
        raise OSError(errno.ELOOP, f"Refusing to follow symlink: {path}")


def _chmod_fd_or_path(fd: int, path: str, mode: int = 0o600) -> None:
    """Apply *mode* via fchmod when available (avoids symlink TOCTOU), else chmod."""
    fchmod_fn = getattr(os, "fchmod", None)
    if callable(fchmod_fn):
        try:
            fchmod_fn(fd, mode)
            return
        except OSError:
            pass
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def _maybe_harden_windows_acl(path: str, *, is_dir: bool = False) -> None:
    """Apply restrictive NTFS ACLs on Windows (no-op on POSIX); raise on failure."""
    if os.name != "nt":
        return
    ok = _harden_windows_acl(path, is_dir=is_dir)
    if not ok:
        raise PermissionError(f"Failed to harden Windows NTFS ACL on {path}")


def _open_nofollow_text_read(path: str) -> str:
    """Read *path* as UTF-8 text without following symlinks."""
    _reject_symlink(path)
    fd = os.open(path, os.O_RDONLY | _O_NOFOLLOW)
    with os.fdopen(fd, "r", encoding="utf-8") as f:
        return f.read()


def write_secret_file(path: str, text: str) -> None:
    """Write *text* to *path* with 0700 parent directory, 0600 file mode, symlink protection, and fsync."""
    _reject_symlink(path)
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, mode=0o700, exist_ok=True)
        try:
            os.chmod(parent, 0o700)
        except OSError:
            pass
        _maybe_harden_windows_acl(parent, is_dir=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | _O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        _chmod_fd_or_path(f.fileno(), path, 0o600)
        f.write(text)
        f.flush()
        try:
            os.fsync(f.fileno())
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
    _reject_symlink(path)
    abs_path = os.path.abspath(path)
    parent = os.path.dirname(abs_path)
    if parent:
        os.makedirs(parent, mode=0o700, exist_ok=True)
        try:
            os.chmod(parent, 0o700)
        except OSError:
            pass
        _maybe_harden_windows_acl(parent, is_dir=True)
    gen = factory or (lambda: secrets.token_urlsafe(32))
    for _ in range(40):
        try:
            existing = _open_nofollow_text_read(path).strip()
            if existing:
                return existing, False
        except FileNotFoundError:
            pass
        tok = gen()
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW, 0o600)
        except FileExistsError:
            time.sleep(0.025)
            continue
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            _chmod_fd_or_path(f.fileno(), path, 0o600)
            f.write(tok)
            f.flush()
            try:
                os.fsync(f.fileno())
            except OSError:
                pass
        _maybe_harden_windows_acl(path, is_dir=False)
        return tok, True
    # File existed but remained empty after waiting; populate atomically via unpredictable temp + replace.
    _reject_symlink(path)
    tok = gen()
    tmp: Optional[str] = None
    try:
        if writer is None:
            fd, tmp = tempfile.mkstemp(
                prefix=f".{os.path.basename(abs_path)}.",
                suffix=".tmp",
                dir=parent or None,
            )
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                _chmod_fd_or_path(f.fileno(), tmp, 0o600)
                f.write(tok)
                f.flush()
                try:
                    os.fsync(f.fileno())
                except OSError:
                    pass
            _maybe_harden_windows_acl(tmp, is_dir=False)
        else:
            tmp = (
                f"{abs_path}.{os.getpid()}.{threading.get_ident()}"
                f".{secrets.token_hex(12)}.tmp"
            )
            writer(tmp, tok)
        os.replace(tmp, abs_path)
    except BaseException:
        if tmp:
            try:
                if os.path.exists(tmp):
                    os.unlink(tmp)
            except OSError:
                pass
        raise
    _maybe_harden_windows_acl(abs_path, is_dir=False)
    return (_open_nofollow_text_read(abs_path).strip() or tok), True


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
    _reject_symlink(abs_path)
    tmp = (
        f"{abs_path}.{os.getpid()}.{threading.get_ident()}"
        f".{secrets.token_hex(12)}.tmp"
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
    except (OSError, UnicodeDecodeError):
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
