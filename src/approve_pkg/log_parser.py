"""Log tail reading, UTF-16/UTF-8 decoding, and authorize query extraction.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
import urllib.parse
from typing import Collection, Dict, Optional

from common.env import parse_trusted_redirect_hosts as _parse_trusted_redirect_hosts

CONF: str = os.path.expanduser(os.environ.get("MCP_PROXY_CONF", "~/.config/mcp-auth-proxy"))
UNIT: str = os.environ.get("MCP_PROXY_UNIT", "gemini-web-mcp-proxy")
LOG_FILE: str = os.environ.get("MCP_PROXY_LOG", "")
_TRUSTED_HOSTS: Collection[str] = _parse_trusted_redirect_hosts()

# Only match line-anchored successful 200 responses from /oauth/authorize
# (rejects 400/404 spoofing and crafted/unanchored log lines).
_AUTHORIZE_200_RE: re.Pattern[str] = re.compile(
    r'^(?:(?:\S+[ \t]+){0,2}(?:\d{4}-\d{2}-\d{2}[T ])?\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?[ \t]+\S+[ \t]+\S+:[ \t]+)?'
    r'(?:\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?[ \t]+)?'
    r'\S+(?:[ \t]+-[ \t]+-[ \t]+\[[^\]]+\])?[ \t]+'
    r'(?P<q>"?)GET /oauth/authorize\?(?P<query>\S+) HTTP/\d+\.\d+(?P=q)[ \t]+200(?:[ \t]+(?:-|\d+))?[ \t]*\r?$',
    re.MULTILINE,
)


def _facade_attr(name: str, fallback: object) -> object:
    mod = sys.modules.get("approve_latest")
    if mod is not None and hasattr(mod, name):
        return getattr(mod, name)
    return fallback


def _looks_utf16(chunk: bytes) -> bool:
    """Return True if chunk has a UTF-16 BOM or genuine UTF-16 NUL density."""
    if not chunk:
        return False
    if chunk.startswith((b"\xff\xfe", b"\xfe\xff")):
        return True
    if len(chunk) < 8:
        return False
    return (chunk.count(b"\x00") / len(chunk)) >= 0.2


def _decode_utf16_slice(chunk: bytes) -> str:
    if chunk.startswith((b"\xff\xfe", b"\xfe\xff")):
        return chunk.decode("utf-16", errors="replace")
    if len(chunk) >= 2 and chunk[0::2].count(0) > chunk[1::2].count(0):
        chunk = chunk[1:]
    chunk = chunk[: len(chunk) & ~1]
    return chunk.decode("utf-16-le", errors="replace")


def _read_log_tail(path: str, max_lines: int = 400, max_bytes: int = 262144) -> str:
    """Read only the tail of a log file and detect encoding on the tail slice.

    Avoids loading huge unrotated logs into RAM and prevents a legacy UTF-16LE
    BOM at byte 0 from corrupting newly appended UTF-8 lines at the end, while
    ignoring isolated stray NUL bytes in UTF-8 logs.
    """
    with open(path, "rb") as f:
        f.seek(0, os.SEEK_END)
        size = f.tell()
        start = max(0, size - max_bytes)
        if start > 0 and (start % 2 == 1):
            start -= 1
        f.seek(start)
        raw = f.read()
    last_nul = raw.rfind(b"\x00")
    if last_nul == -1 or not _looks_utf16(raw[:last_nul + 1]):
        if raw.startswith(b"\xef\xbb\xbf"):
            raw = raw[3:]
        text = raw.replace(b"\x00", b"").decode("utf-8", errors="replace")
    else:
        tail_after_nul = raw[last_nul + 1:]
        if b"\n" in tail_after_nul or len(tail_after_nul.strip()) >= 8:
            prefix_text = _decode_utf16_slice(raw[:last_nul + 1])
            suffix_text = tail_after_nul.decode("utf-8", errors="replace")
            text = prefix_text + "\n" + suffix_text
        else:
            text = _decode_utf16_slice(raw)
    return "".join(text.splitlines(keepends=True)[-max_lines:])


def _parse_unique_query_params(query_str: str) -> Optional[Dict[str, str]]:
    """Parse query parameters, returning None if any key appears more than once."""
    params: Dict[str, str] = {}
    for k, v in urllib.parse.parse_qsl(query_str, keep_blank_values=True):
        if k in params:
            return None
        params[k] = v
    return params


def _is_trusted_redirect(
    query_str: str,
    trusted_hosts: Optional[Collection[str]] = None,
) -> bool:
    if trusted_hosts is None:
        raw_hosts = _facade_attr("_TRUSTED_HOSTS", _TRUSTED_HOSTS)
        hosts: Collection[str] = raw_hosts if isinstance(raw_hosts, (set, frozenset, list, tuple)) else _TRUSTED_HOSTS
    else:
        hosts = trusted_hosts
    params = _parse_unique_query_params(query_str)
    if params is None:
        return False
    ru = params.get("redirect_uri", "")
    try:
        u = urllib.parse.urlsplit(ru)
    except ValueError:
        return False
    host = (u.hostname or "").lower()
    return u.scheme == "https" and host in hosts


def extract_latest_authorize_params(
    log_text: str,
    trusted_hosts: Optional[Collection[str]] = None,
) -> Optional[Dict[str, str]]:
    matches = [m.group("query") for m in _AUTHORIZE_200_RE.finditer(log_text)]
    matches = [m for m in matches if _is_trusted_redirect(m, trusted_hosts=trusted_hosts)]
    if not matches:
        return None
    return _parse_unique_query_params(matches[-1])


def _default_log_path(platform: Optional[str] = None, conf_dir: Optional[str] = None) -> str:
    plat = sys.platform if platform is None else platform
    cdir = str(_facade_attr("CONF", CONF)) if conf_dir is None else conf_dir
    if plat == "darwin":
        return os.path.expanduser("~/Library/Logs/mcp-auth-proxy.log")
    return os.path.join(cdir, "proxy.log")


def _load_log_text(
    log_file: Optional[str] = None,
    platform: Optional[str] = None,
    conf_dir: Optional[str] = None,
    unit: Optional[str] = None,
) -> str:
    lf = str(_facade_attr("LOG_FILE", LOG_FILE)) if log_file is None else log_file
    plat = sys.platform if platform is None else platform
    cdir = str(_facade_attr("CONF", CONF)) if conf_dir is None else conf_dir
    svc_unit = str(_facade_attr("UNIT", UNIT)) if unit is None else unit
    log_path_fn = _facade_attr("_default_log_path", _default_log_path)
    resolve_log_path = log_path_fn if callable(log_path_fn) else _default_log_path

    if lf:
        return _read_log_tail(os.path.expanduser(lf))
    if plat == "darwin":
        default_log = str(resolve_log_path("darwin", cdir))
        if not os.path.exists(default_log):
            raise SystemExit(
                f"{default_log} does not exist; set MCP_PROXY_LOG"
            )
        return _read_log_tail(default_log)

    out = ""
    journalctl_missing = False
    try:
        out = subprocess.run(
            ["journalctl", "--user", "-u", svc_unit, "--no-pager", "-n", "400"],
            capture_output=True, text=True,
        ).stdout or ""
    except FileNotFoundError:
        journalctl_missing = True

    stripped = out.strip()
    if not stripped or stripped == "-- No entries --":
        default_log = str(resolve_log_path(plat, cdir))
        if os.path.exists(default_log):
            return _read_log_tail(default_log)
        if journalctl_missing:
            raise SystemExit(
                f"journalctl not found and {default_log} does not exist; set MCP_PROXY_LOG"
            )
    return out
