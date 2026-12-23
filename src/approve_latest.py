#!/usr/bin/env python3
"""Approve the latest pending OAuth authorize request, server-side.

Fallback for when typing the owner_code into the approval page does not
work (browser autofill overwriting the field, IME conversion, etc.).
Extracts the most recent trusted-client HTTP 200 GET /oauth/authorize?...
query from the proxy log, replays it as a form POST with the owner_code
read locally (the code never leaves this host), and prints the redirect
Location. Open that Location in the browser that started the connection
flow; the authorization code in it is single-use, expires in 10 minutes,
and is PKCE-bound to the client.

Env: MCP_PROXY_CONF (default ~/.config/mcp-auth-proxy),
     MCP_PROXY_UNIT (default gemini-web-mcp-proxy),
     MCP_PROXY_LOG  (optional path to proxy.log),
     MCP_PROXY_PORT (default 8020),
     MCP_TRUSTED_REDIRECT_HOSTS (comma-separated exact hostnames).
"""
import os
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request

CONF = os.path.expanduser(os.environ.get("MCP_PROXY_CONF",
                                         "~/.config/mcp-auth-proxy"))
UNIT = os.environ.get("MCP_PROXY_UNIT", "gemini-web-mcp-proxy")
LOG_FILE = os.environ.get("MCP_PROXY_LOG", "")
BASE = f"http://127.0.0.1:{os.environ.get('MCP_PROXY_PORT', '8020')}"

# Exact match only: never wildcard *.googleusercontent.com.
# Aligned with src/server.py defaults; override via MCP_TRUSTED_REDIRECT_HOSTS.
_DEFAULT_TRUSTED_HOSTS = (
    "oauth-redirect.googleusercontent.com,"
    "gemini.google.com,"
    "chatgpt.com"
)
_TRUSTED_HOSTS = {
    h.strip().lower()
    for h in os.environ.get("MCP_TRUSTED_REDIRECT_HOSTS", _DEFAULT_TRUSTED_HOSTS).split(",")
    if h.strip()
}

# Only match line-anchored successful 200 responses from /oauth/authorize
# (rejects 400/404 spoofing and crafted/unanchored log lines).
_AUTHORIZE_200_RE = re.compile(
    r'^(?:(?:\S+[ \t]+){0,2}(?:\d{4}-\d{2}-\d{2}[T ])?\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?[ \t]+\S+[ \t]+\S+:[ \t]+)?'
    r'(?:\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?[ \t]+)?'
    r'\S+(?:[ \t]+-[ \t]+-[ \t]+\[[^\]]+\])?[ \t]+'
    r'(?P<q>"?)GET /oauth/authorize\?(?P<query>\S+) HTTP/\d+\.\d+(?P=q)[ \t]+200(?:[ \t]+(?:-|\d+))?[ \t]*\r?$',
    re.MULTILINE,
)


def _looks_utf16(chunk):
    """Return True if chunk has a UTF-16 BOM or genuine UTF-16 NUL density."""
    if not chunk:
        return False
    if chunk.startswith((b"\xff\xfe", b"\xfe\xff")):
        return True
    if len(chunk) < 8:
        return False
    return (chunk.count(b"\x00") / len(chunk)) >= 0.2


def _decode_utf16_slice(chunk):
    if chunk.startswith((b"\xff\xfe", b"\xfe\xff")):
        return chunk.decode("utf-16", errors="replace")
    if len(chunk) >= 2 and chunk[0::2].count(0) > chunk[1::2].count(0):
        chunk = chunk[1:]
    chunk = chunk[: len(chunk) & ~1]
    return chunk.decode("utf-16-le", errors="replace")


def _read_log_tail(path, max_lines=400, max_bytes=262144):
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


def _parse_unique_query_params(query_str):
    """Parse query parameters, returning None if any key appears more than once."""
    params = {}
    for k, v in urllib.parse.parse_qsl(query_str, keep_blank_values=True):
        if k in params:
            return None
        params[k] = v
    return params


def _is_trusted_redirect(query_str, trusted_hosts=None):
    hosts = _TRUSTED_HOSTS if trusted_hosts is None else trusted_hosts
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


def extract_latest_authorize_params(log_text, trusted_hosts=None):
    matches = [m.group("query") for m in _AUTHORIZE_200_RE.finditer(log_text)]
    matches = [m for m in matches if _is_trusted_redirect(m, trusted_hosts=trusted_hosts)]
    if not matches:
        return None
    return _parse_unique_query_params(matches[-1])


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _build_local_opener():
    """Build a urllib opener for loopback requests that bypasses ambient HTTP(S)_PROXY."""
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)


def _default_log_path(platform=None, conf_dir=CONF):
    plat = sys.platform if platform is None else platform
    if plat == "darwin":
        return os.path.expanduser("~/Library/Logs/mcp-auth-proxy.log")
    return os.path.join(conf_dir, "proxy.log")


def _load_log_text(log_file=None, platform=None, conf_dir=None, unit=None):
    lf = LOG_FILE if log_file is None else log_file
    plat = sys.platform if platform is None else platform
    cdir = CONF if conf_dir is None else conf_dir
    svc_unit = UNIT if unit is None else unit

    if lf:
        return _read_log_tail(os.path.expanduser(lf))
    if plat == "darwin":
        default_log = _default_log_path("darwin", cdir)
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
        default_log = _default_log_path(plat, cdir)
        if os.path.exists(default_log):
            return _read_log_tail(default_log)
        if journalctl_missing:
            raise SystemExit(
                f"journalctl not found and {default_log} does not exist; set MCP_PROXY_LOG"
            )
    return out


def main():
    out = _load_log_text()

    params = extract_latest_authorize_params(out)
    if not params:
        raise SystemExit("no trusted-client HTTP 200 authorize GET found in log")
    print("client_id:", params.get("client_id"))

    with open(os.path.join(CONF, "owner_code"), "r", encoding="utf-8") as f:
        params["owner_code"] = f.read().strip()

    data = urllib.parse.urlencode(params).encode()
    opener = _build_local_opener()
    req = urllib.request.Request(BASE + "/oauth/authorize", data=data,
                                 method="POST")
    try:
        with opener.open(req, timeout=15) as resp:
            print("UNEXPECTED STATUS", resp.status)
    except urllib.error.HTTPError as e:
        loc = e.headers.get("Location")
        print("status:", e.code)
        if loc:
            print("LOCATION:", loc)
        else:
            print("body:", e.read().decode()[:200])


if __name__ == "__main__":
    main()
