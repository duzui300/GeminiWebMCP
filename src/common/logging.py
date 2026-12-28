"""Shared rotating log stream, unified secret redaction, control-char escaping, and LogRingBuffer.

Python 3.9+ standard library only.
"""
from __future__ import annotations

from typing import Any, Deque, Dict, Iterable, List, Optional, Sequence, Union
import collections
import datetime
import errno
import os
import re
import threading
import time
import uuid

from .win_acl import harden_windows_acl as _harden_windows_acl

_O_NOFOLLOW = int(getattr(os, "O_NOFOLLOW", 0))

DEFAULT_LOG_MAX_BYTES = 10 * 1024 * 1024
DEFAULT_LOG_RING_MAX_ENTRIES = 500
DEFAULT_LOG_RING_MAX_CHARS = 2048
DEFAULT_LOG_QUERY_MAX_LIMIT = 200

_LOG_HEADER_SECRET_RE = re.compile(
    r"(?i)\b(authorization|x-bridge-token)\s*([:=])\s*(?:(?:bearer|basic)\s+)?[^\s,;]+"
)
_LOG_COOKIE_SECRET_RE = re.compile(
    r"(?i)\b((?:set-)?cookie)\s*([:=])\s*[^,\r\n]+"
)
_LOG_BEARER_SECRET_RE = re.compile(
    r"(?i)\b(bearer|basic)\s+([^\s,;\"'<>]+)"
)
_LOG_KV_SECRET_RE = re.compile(
    r"(?i)\b([a-z0-9_.-]*(?:token|secret|password|passwd|api[_-]?key|bearer)|owner_code|code|code_verifier)"
    r"\s*(=|%3d|:)\s*(?:\"[^\"]*\"|'[^']*'|[^\s&;,\"'<>)}\]]+)"
)
_LOG_JSON_SECRET_RE = re.compile(
    r"(?i)([\"'](?:[a-z0-9_.-]*(?:token|secret|password|passwd|api[_-]?key|bearer)|"
    r"authorization|x-bridge-token|cookie|owner_code|code|code_verifier)[\"']\s*:\s*)"
    r"([\"'])([^\"']*)(?:\2|$)"
)
_LOG_PREFIX_TOKEN_RE = re.compile(
    r"\b(?:mcp_(?:at|rt|code)_[A-Za-z0-9._~+/=-]+)"
)
_LOG_URL_CRED_RE = re.compile(
    r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^\s/@:?#]+):([^\s/@?#]+)@"
)
_LOG_CLI_FLAG_SECRET_RE = re.compile(
    r"(?i)(?:^|(?<=\s))("
    r"--[a-z0-9_-]*(?:token|secret|password|passwd|api[-_]?key|apikey|auth[-_]?key|"
    r"access[-_]?key|private[-_]?key|bearer|credential|pat|auth)"
    r"|-k"
    r")(\s+)(?:\"[^\"]*\"|'[^']*'|[^\s,;]+)"
)
_CLI_SECRET_FLAG_RE = re.compile(
    r"(?i)\A(?:"
    r"--[a-z0-9_-]*(?:token|secret|password|passwd|api[-_]?key|apikey|auth[-_]?key|"
    r"access[-_]?key|private[-_]?key|bearer|credential|pat|auth)"
    r"|-k"
    r")\Z"
)


def _harden_log_acl(path: str, *, is_dir: bool = False) -> None:
    """Apply restrictive NTFS ACLs to log files/dirs on Windows (no-op on POSIX)."""
    if os.name != "nt":
        return
    ok = _harden_windows_acl(path, is_dir=is_dir)
    if not ok:
        raise PermissionError(f"Failed to harden Windows NTFS ACL on {path}")


class RotatingLogStream:
    """Thread-safe size-bounded log file stream (rotates 1 backup at max_bytes)."""

    def __init__(self, path: str, max_bytes: int = DEFAULT_LOG_MAX_BYTES) -> None:
        self.path = os.path.abspath(path)
        self.max_bytes = max(1024, int(max_bytes))
        self.encoding = "utf-8"
        self._lock = threading.Lock()
        self._rotate_retry_after = 0.0
        parent = os.path.dirname(self.path)
        if parent:
            os.makedirs(parent, mode=0o700, exist_ok=True)
            _harden_log_acl(parent, is_dir=True)
        self._fh = self._open_append()
        try:
            self._size = os.path.getsize(self.path)
        except OSError:
            self._size = 0

    def _open_append(self) -> Any:
        if os.path.islink(self.path):
            raise OSError(errno.ELOOP, f"Refusing to open symlink log file: {self.path}")
        fd = os.open(
            self.path,
            os.O_WRONLY | os.O_CREAT | os.O_APPEND | _O_NOFOLLOW,
            0o600,
        )
        fchmod_fn = getattr(os, "fchmod", None)
        if callable(fchmod_fn):
            try:
                fchmod_fn(fd, 0o600)
            except OSError:
                pass
        else:
            try:
                os.chmod(self.path, 0o600)
            except OSError:
                pass
        fh = os.fdopen(fd, "a", encoding="utf-8", buffering=1)
        try:
            _harden_log_acl(self.path, is_dir=False)
        except BaseException:
            try:
                fh.close()
            except OSError:
                pass
            raise
        return fh

    def _rotate_locked(self) -> None:
        try:
            self._fh.flush()
            self._fh.close()
        except OSError:
            pass
        backup = self.path + ".1"
        rotated = False
        if not os.path.islink(self.path) and not os.path.islink(backup):
            try:
                os.replace(self.path, backup)
                rotated = True
            except OSError:
                rotated = False
        self._fh = self._open_append()
        if rotated:
            self._size = 0
            self._rotate_retry_after = 0.0
        else:
            try:
                self._size = os.path.getsize(self.path)
            except OSError:
                pass
            self._rotate_retry_after = time.monotonic() + 5.0

    def write(self, data: Union[str, bytes]) -> int:
        if not data:
            return 0
        if isinstance(data, bytes):
            text = data.decode("utf-8", errors="replace")
        else:
            text = data
        nbytes = len(text.encode("utf-8"))
        with self._lock:
            if (
                self._size > 0
                and self._size + nbytes > self.max_bytes
                and time.monotonic() >= self._rotate_retry_after
            ):
                self._rotate_locked()
            self._fh.write(text)
            self._fh.flush()
            self._size += nbytes
        return len(text)

    def flush(self) -> None:
        with self._lock:
            self._fh.flush()

    def isatty(self) -> bool:
        return False

    def close(self) -> None:
        with self._lock:
            try:
                self._fh.close()
            except OSError:
                pass


_RotatingLogStream = RotatingLogStream


def redact_log_secrets(text: str, *, extra_secrets: Iterable[str] = ()) -> str:
    """Redact known secrets, bearer/basic tokens, auth headers, cookies, and query/JSON secrets."""
    s = text if isinstance(text, str) else str(text)
    if extra_secrets:
        ordered = sorted(
            {sec for sec in extra_secrets if isinstance(sec, str) and len(sec) >= 4},
            key=len,
            reverse=True,
        )
        for sec in ordered:
            s = s.replace(sec, "[REDACTED]")
    s = _LOG_URL_CRED_RE.sub(r"\1[REDACTED]@", s)
    s = _LOG_HEADER_SECRET_RE.sub(r"\1\2 [REDACTED]", s)
    s = _LOG_COOKIE_SECRET_RE.sub(r"\1\2 [REDACTED]", s)
    s = _LOG_BEARER_SECRET_RE.sub(r"\1 [REDACTED]", s)
    s = _LOG_CLI_FLAG_SECRET_RE.sub(r"\1\2[REDACTED]", s)
    s = _LOG_KV_SECRET_RE.sub(r"\1\2[REDACTED]", s)
    s = _LOG_JSON_SECRET_RE.sub(r"\1\2[REDACTED]\2", s)
    s = _LOG_PREFIX_TOKEN_RE.sub("[REDACTED]", s)
    return s


def redact_cli_argv(argv: Sequence[str]) -> str:
    """Format a child command argv sequence with CLI secret flags and URL creds redacted."""
    out: List[str] = []
    redact_next = False
    for raw_arg in argv:
        arg = str(raw_arg)
        if redact_next:
            out.append("[REDACTED]")
            redact_next = False
            continue
        if _CLI_SECRET_FLAG_RE.match(arg):
            out.append(arg)
            redact_next = True
            continue
        out.append(redact_log_secrets(arg))
    return redact_log_secrets(" ".join(out))


def escape_control_chars(
    text: str,
    *,
    preserve_newlines_tabs: bool = False,
    hex_whitespace: bool = False,
) -> str:
    """Escape C0 controls, DEL (0x7F), C1 controls (0x80-0x9F), and U+2028/U+2029."""
    out: List[str] = []
    for ch in text:
        if ch in ("\n", "\t") and preserve_newlines_tabs:
            out.append(ch)
        elif ch == "\n" and not hex_whitespace:
            out.append("\\n")
        elif ch == "\r" and not hex_whitespace:
            out.append("\\r")
        elif ch == "\t" and not hex_whitespace:
            out.append("\\t")
        else:
            code = ord(ch)
            if code < 0x20 or 0x7F <= code <= 0x9F:
                out.append(f"\\x{code:02x}")
            elif ch in ("\u2028", "\u2029"):
                out.append(f"\\u{code:04x}")
            else:
                out.append(ch)
    return "".join(out)


def redact_text(
    text: Any,
    extra_secrets: Iterable[str] = (),
    *,
    preserve_newlines_tabs: bool = True,
) -> str:
    """Redact secrets and escape control/DEL/C1/Unicode line-separator characters."""
    redacted = redact_log_secrets(str(text), extra_secrets=extra_secrets)
    return escape_control_chars(
        redacted,
        preserve_newlines_tabs=preserve_newlines_tabs,
        hex_whitespace=preserve_newlines_tabs,
    )


def sanitize_log_message(
    msg: Any,
    max_chars: int = DEFAULT_LOG_RING_MAX_CHARS,
    *,
    extra_secrets: Iterable[str] = (),
    whole_line_redact_tokens: Iterable[str] = (),
    hex_whitespace: bool = False,
    truncate_suffix: str = "...[truncated]",
) -> str:
    """Redact secrets, escape control characters, and cap line length."""
    text = msg if isinstance(msg, str) else str(msg)
    if whole_line_redact_tokens:
        escaped_raw = escape_control_chars(text, hex_whitespace=hex_whitespace)
        low = escaped_raw.lower()
        if any(tok in low for tok in whole_line_redact_tokens):
            return "[redacted]"
        redacted = redact_log_secrets(text, extra_secrets=extra_secrets)
        escaped = escape_control_chars(redacted, hex_whitespace=hex_whitespace)
    else:
        redacted = redact_log_secrets(text, extra_secrets=extra_secrets)
        escaped = escape_control_chars(redacted, hex_whitespace=hex_whitespace)
    limit = max(32, int(max_chars))
    if len(escaped) > limit:
        if truncate_suffix:
            escaped = escaped[: max(0, limit - len(truncate_suffix))] + truncate_suffix
        else:
            escaped = escaped[:limit]
    return escaped


class LogRingBuffer:
    """Thread-safe bounded in-memory log ring buffer with monotonic sequence numbers."""

    def __init__(
        self,
        max_entries: int = DEFAULT_LOG_RING_MAX_ENTRIES,
        max_chars: int = DEFAULT_LOG_RING_MAX_CHARS,
        service: str = "bridge",
    ) -> None:
        self._max_entries = max(1, int(max_entries))
        self._max_chars = max(32, int(max_chars))
        self._service = str(service)
        self._lock = threading.Lock()
        self._entries: Deque[Dict[str, Any]] = collections.deque(maxlen=self._max_entries)
        self._next_seq = 1
        self._epoch = uuid.uuid4().hex[:12]

    @property
    def epoch(self) -> str:
        return self._epoch

    def append(
        self,
        message: Any,
        level: str = "INFO",
        service: Optional[str] = None,
        *,
        sanitize: bool = True,
    ) -> Dict[str, Any]:
        clean_msg = (
            sanitize_log_message(message, max_chars=self._max_chars)
            if sanitize
            else str(message)
        )
        ts = (
            datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3]
            + "Z"
        )
        lvl = str(level or "INFO").upper()
        svc = self._service if service is None else str(service)
        with self._lock:
            seq = self._next_seq
            self._next_seq += 1
            entry: Dict[str, Any] = {
                "seq": seq,
                "ts": ts,
                "service": svc,
                "level": lvl,
                "message": clean_msg,
            }
            self._entries.append(entry)
        return dict(entry)

    def query(
        self,
        after: int = 0,
        limit: Optional[int] = DEFAULT_LOG_QUERY_MAX_LIMIT,
        *,
        max_limit: int = DEFAULT_LOG_QUERY_MAX_LIMIT,
    ) -> Dict[str, Any]:
        after_seq = max(0, int(after))
        cap = max(1, int(max_limit))
        max_items = cap if limit is None else max(1, min(int(limit), cap))
        with self._lock:
            matched = [dict(e) for e in self._entries if e["seq"] > after_seq][:max_items]
            next_seq = matched[-1]["seq"] if matched else (self._next_seq - 1)
            epoch = self._epoch
        return {"entries": matched, "next_seq": next_seq, "epoch": epoch}

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()


_redact_log_secrets = redact_log_secrets
_escape_control_chars = escape_control_chars
_sanitize_log_message = sanitize_log_message

__all__ = [
    "DEFAULT_LOG_MAX_BYTES",
    "DEFAULT_LOG_RING_MAX_ENTRIES",
    "DEFAULT_LOG_RING_MAX_CHARS",
    "DEFAULT_LOG_QUERY_MAX_LIMIT",
    "_RotatingLogStream",
    "RotatingLogStream",
    "redact_log_secrets",
    "_redact_log_secrets",
    "redact_cli_argv",
    "escape_control_chars",
    "_escape_control_chars",
    "redact_text",
    "sanitize_log_message",
    "_sanitize_log_message",
    "LogRingBuffer",
]
