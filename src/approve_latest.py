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
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Collection, Dict, Mapping, Optional, Sequence, Tuple

_SRC_DIR = os.path.dirname(os.path.abspath(__file__))
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from common.cli import JsonArgumentParser
from common.env import (
    DEFAULT_TRUSTED_REDIRECT_HOSTS_CSV as _DEFAULT_TRUSTED_HOSTS,
    parse_trusted_redirect_hosts as _parse_trusted_redirect_hosts,
    resolve_conf_dir as _common_resolve_conf_dir,
)
from common.envfile import load_merged_env as _load_merged_env
from common.net import (
    format_http_host as _common_format_http_host,
    is_loopback_host as _is_loopback_host,
)

CONF = os.path.expanduser(os.environ.get("MCP_PROXY_CONF",
                                         "~/.config/mcp-auth-proxy"))
UNIT = os.environ.get("MCP_PROXY_UNIT", "gemini-web-mcp-proxy")
LOG_FILE = os.environ.get("MCP_PROXY_LOG", "")
_INITIAL_BASE = f"http://127.0.0.1:{os.environ.get('MCP_PROXY_PORT', '8020')}"
BASE = _INITIAL_BASE

# Exact match only: never wildcard *.googleusercontent.com.
# Aligned with src/proxy/config.py defaults; override via MCP_TRUSTED_REDIRECT_HOSTS.
_TRUSTED_HOSTS = _parse_trusted_redirect_hosts()

# Only match line-anchored successful 200 responses from /oauth/authorize
# (rejects 400/404 spoofing and crafted/unanchored log lines).
_AUTHORIZE_200_RE = re.compile(
    r'^(?:(?:\S+[ \t]+){0,2}(?:\d{4}-\d{2}-\d{2}[T ])?\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?[ \t]+\S+[ \t]+\S+:[ \t]+)?'
    r'(?:\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?[ \t]+)?'
    r'\S+(?:[ \t]+-[ \t]+-[ \t]+\[[^\]]+\])?[ \t]+'
    r'(?P<q>"?)GET /oauth/authorize\?(?P<query>\S+) HTTP/\d+\.\d+(?P=q)[ \t]+200(?:[ \t]+(?:-|\d+))?[ \t]*\r?$',
    re.MULTILINE,
)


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
    params = {}
    for k, v in urllib.parse.parse_qsl(query_str, keep_blank_values=True):
        if k in params:
            return None
        params[k] = v
    return params


def _is_trusted_redirect(
    query_str: str,
    trusted_hosts: Optional[Collection[str]] = None,
) -> bool:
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


def extract_latest_authorize_params(
    log_text: str,
    trusted_hosts: Optional[Collection[str]] = None,
) -> Optional[Dict[str, str]]:
    matches = [m.group("query") for m in _AUTHORIZE_200_RE.finditer(log_text)]
    matches = [m for m in matches if _is_trusted_redirect(m, trusted_hosts=trusted_hosts)]
    if not matches:
        return None
    return _parse_unique_query_params(matches[-1])


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> None:
        return None


def _build_local_opener() -> urllib.request.OpenerDirector:
    """Build a urllib opener for loopback requests that bypasses ambient HTTP(S)_PROXY."""
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)


def _default_log_path(platform: Optional[str] = None, conf_dir: str = CONF) -> str:
    plat = sys.platform if platform is None else platform
    if plat == "darwin":
        return os.path.expanduser("~/Library/Logs/mcp-auth-proxy.log")
    return os.path.join(conf_dir, "proxy.log")


def _load_log_text(
    log_file: Optional[str] = None,
    platform: Optional[str] = None,
    conf_dir: Optional[str] = None,
    unit: Optional[str] = None,
) -> str:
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


def _format_http_host(host: str) -> str:
    return _common_format_http_host(host)


def _validate_target_host(raw: str) -> str:
    """Validate and normalize a forwarded Host header hostname."""
    if not isinstance(raw, str) or not raw:
        raise ValueError("target host must be a non-empty hostname")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise ValueError(f"invalid target host {raw!r}: contains whitespace or control characters")
    if "://" in raw or "/" in raw or "\\" in raw or "@" in raw or "?" in raw or "#" in raw or "," in raw:
        raise ValueError(f"invalid target host {raw!r}: must be a bare hostname without scheme or path")
    norm = raw.lower().rstrip(".")
    if not norm:
        raise ValueError(f"invalid target host {raw!r}")
    return norm


def _lookup_pending_record(
    conf_dir: str,
    params: Mapping[str, str],
) -> Tuple[Optional[str], Optional[str]]:
    """Find the latest matching pending record in store.json, returning ``(request_id, origin_host)``."""
    store_path = os.path.join(conf_dir, "store.json")
    try:
        with open(store_path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (FileNotFoundError, OSError, ValueError):
        return None, None
    if not isinstance(data, dict):
        return None, None
    pending = data.get("pending")
    if not isinstance(pending, dict):
        return None, None
    client_id = params.get("client_id", "")
    redirect_uri = params.get("redirect_uri", "")
    state = params.get("state", "")
    challenge = params.get("code_challenge", "")
    best_ts = -1.0
    best_req_id: Optional[str] = None
    best_host: Optional[str] = None
    for req_id, rec in pending.items():
        if not isinstance(rec, dict):
            continue
        if rec.get("status", "pending") != "pending":
            continue
        if rec.get("client_id") != client_id or rec.get("redirect_uri") != redirect_uri:
            continue
        if state and (rec.get("state") or "") != state:
            continue
        if challenge and (rec.get("code_challenge") or "") != challenge:
            continue
        cand_host = str(rec.get("origin_host") or "").strip()
        if not cand_host:
            rec_res = str(rec.get("resource") or "").strip()
            if rec_res:
                try:
                    cand_host = str(urllib.parse.urlsplit(rec_res).hostname or "").strip()
                except ValueError:
                    cand_host = ""
        try:
            ts = float(rec.get("created_at") or 0.0)
        except (TypeError, ValueError):
            ts = 0.0
        if ts >= best_ts:
            best_ts = ts
            best_req_id = str(req_id).strip() or None
            best_host = cand_host or None
    validated_host: Optional[str] = None
    if best_host:
        try:
            validated_host = _validate_target_host(best_host)
        except ValueError:
            validated_host = None
    return best_req_id, validated_host


def _lookup_pending_origin_host(conf_dir: str, params: Mapping[str, str]) -> Optional[str]:
    """Find the latest matching pending record in store.json and return its origin_host."""
    _, host = _lookup_pending_record(conf_dir, params)
    return host


def _resolve_target_host(
    params: Mapping[str, str],
    *,
    target_host_override: Optional[str] = None,
    conf_dir: Optional[str] = None,
) -> Optional[str]:
    """Derive the forwarded Host header from --target-host, resource param, or store.json."""
    if target_host_override is not None:
        return _validate_target_host(target_host_override)
    raw_res = (params.get("resource") or "").strip()
    if raw_res:
        try:
            u = urllib.parse.urlsplit(raw_res)
            if u.hostname:
                return _validate_target_host(u.hostname)
        except ValueError:
            return None
    if conf_dir:
        return _lookup_pending_origin_host(conf_dir, params)
    return None


def _build_parser() -> argparse.ArgumentParser:
    parser = JsonArgumentParser(
        prog="approve_latest.py",
        description="Approve the latest pending OAuth authorize request server-side.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output.",
    )
    parser.add_argument(
        "--conf-dir",
        default=None,
        help="Config directory containing owner_code, env, and proxy.log (default: MCP_PROXY_CONF or ~/.config/mcp-auth-proxy).",
    )
    parser.add_argument(
        "--log-file",
        default=None,
        help="Path to proxy log file (default: MCP_PROXY_LOG, journalctl, or <conf-dir>/proxy.log).",
    )
    parser.add_argument(
        "--host",
        default=None,
        help="Local auth proxy loopback host (default: MCP_PROXY_HOST or 127.0.0.1).",
    )
    parser.add_argument(
        "--port",
        default=None,
        help="Local auth proxy port (default: MCP_PROXY_PORT or 8020).",
    )
    parser.add_argument(
        "--unit",
        default=None,
        help="Systemd user unit name for journalctl lookup (default: MCP_PROXY_UNIT or gemini-web-mcp-proxy).",
    )
    parser.add_argument(
        "--target-host",
        default=None,
        help="Optional target OAuth Host header override for subdomain approvals (e.g. sub.mcp.example.com).",
    )
    return parser


def _parse_port_value(raw: Any, label: str = "--port") -> int:
    try:
        port = int(str(raw).strip())
    except (TypeError, ValueError):
        raise ValueError(f"invalid integer for {label}: {raw!r}")
    if port < 1 or port > 65535:
        raise ValueError(f"{label} must be between 1 and 65535, got {port}")
    return port


def _emit_result(
    as_json: bool,
    *,
    ok: bool,
    client_id: Optional[str] = None,
    status: Optional[int] = None,
    location: Optional[str] = None,
    error: Optional[str] = None,
    body_preview: Optional[str] = None,
    unexpected_status: bool = False,
) -> int:
    if as_json:
        print(json.dumps({
            "ok": bool(ok),
            "client_id": client_id,
            "status": status,
            "location": location,
            "error": error,
        }, indent=2))
    else:
        if client_id is not None:
            print("client_id:", client_id)
        if unexpected_status and status is not None:
            print("UNEXPECTED STATUS", status)
        elif status is not None:
            print("status:", status)
        if location:
            print("LOCATION:", location)
        if body_preview:
            print("body:", body_preview)
        if error:
            print(f"Error: {error}", file=sys.stderr)
    return 0 if ok else 1


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.conf_dir is not None:
        conf_dir = os.path.expanduser(args.conf_dir)
    elif os.environ.get("MCP_PROXY_CONF", "").strip():
        conf_dir = _common_resolve_conf_dir(None)
    else:
        conf_dir = CONF

    try:
        effective_env, _parsed_env = _load_merged_env(conf_dir)
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        return _emit_result(args.json, ok=False, error=f"failed to load env file: {exc}")

    if args.log_file is not None:
        log_file = args.log_file
    elif LOG_FILE:
        log_file = LOG_FILE
    else:
        log_file = effective_env.get("MCP_PROXY_LOG", "").strip()

    if args.unit is not None:
        unit = args.unit
    else:
        unit = effective_env.get("MCP_PROXY_UNIT", "").strip() or UNIT

    raw_trusted = effective_env.get("MCP_TRUSTED_REDIRECT_HOSTS", "").strip()
    trusted_hosts = (
        {h.strip().lower() for h in raw_trusted.split(",") if h.strip()}
        if raw_trusted
        else _TRUSTED_HOSTS
    )

    try:
        raw_host = (
            args.host.strip()
            if args.host is not None and str(args.host).strip()
            else effective_env.get("MCP_PROXY_HOST", "").strip()
        )
        raw_port = (
            args.port
            if args.port is not None
            else effective_env.get("MCP_PROXY_PORT", "").strip()
        )
        if not raw_host and not raw_port and BASE != _INITIAL_BASE:
            base_url = BASE
        else:
            host = raw_host or "127.0.0.1"
            if not _is_loopback_host(host):
                label = "--host" if args.host is not None else "MCP_PROXY_HOST"
                raise ValueError(
                    f"Refusing non-loopback {label} {host!r}; auth proxy must be loopback (127.0.0.1 / ::1 / localhost)."
                )
            port_label = "--port" if args.port is not None else "MCP_PROXY_PORT"
            port = _parse_port_value(raw_port, port_label) if raw_port else 8020
            base_url = f"http://{_format_http_host(host)}:{port}"
    except ValueError as exc:
        return _emit_result(args.json, ok=False, error=str(exc))

    try:
        out = _load_log_text(log_file=log_file, conf_dir=conf_dir, unit=unit)
    except SystemExit as exc:
        msg = str(exc) if exc.code not in (None, 0) else "failed to load proxy log"
        return _emit_result(args.json, ok=False, error=msg)
    except (FileNotFoundError, OSError, UnicodeDecodeError, subprocess.SubprocessError) as exc:
        return _emit_result(args.json, ok=False, error=f"failed to read proxy log: {exc}")

    params = extract_latest_authorize_params(out, trusted_hosts=trusted_hosts)
    if not params:
        return _emit_result(
            args.json,
            ok=False,
            error="no trusted-client HTTP 200 authorize GET found in log",
        )
    client_id = params.get("client_id")

    owner_code_path = os.path.join(conf_dir, "owner_code")
    try:
        with open(owner_code_path, "r", encoding="utf-8") as f:
            owner_code = f.read().strip()
    except (FileNotFoundError, OSError, UnicodeDecodeError) as exc:
        return _emit_result(
            args.json,
            ok=False,
            client_id=client_id,
            error=f"failed to read owner_code ({owner_code_path}): {exc}",
        )
    if not owner_code:
        return _emit_result(
            args.json,
            ok=False,
            client_id=client_id,
            error=f"owner_code file is empty ({owner_code_path})",
        )

    pending_request_id, pending_origin_host = _lookup_pending_record(conf_dir, params)
    try:
        target_host = _resolve_target_host(
            params,
            target_host_override=args.target_host,
            conf_dir=None,
        ) or pending_origin_host
    except ValueError as exc:
        return _emit_result(args.json, ok=False, client_id=client_id, error=str(exc))

    post_params = dict(params)
    if pending_request_id and not post_params.get("request_id"):
        post_params["request_id"] = pending_request_id
    post_params["owner_code"] = owner_code
    data = urllib.parse.urlencode(post_params).encode()
    opener = _build_local_opener()
    req = urllib.request.Request(
        base_url + "/oauth/authorize",
        data=data,
        method="POST",
    )
    if target_host:
        req.add_header("Host", target_host)
    try:
        with opener.open(req, timeout=15) as resp:
            status_code = getattr(resp, "status", None) or resp.getcode()
            return _emit_result(
                args.json,
                ok=False,
                client_id=client_id,
                status=int(status_code) if status_code is not None else None,
                error=f"unexpected non-redirect HTTP status {status_code}",
                unexpected_status=True,
            )
    except urllib.error.HTTPError as e:
        loc = e.headers.get("Location") if e.headers is not None else None
        status_code = int(e.code)
        if 300 <= status_code < 400 and loc:
            return _emit_result(
                args.json,
                ok=True,
                client_id=client_id,
                status=status_code,
                location=loc,
            )
        try:
            body_preview = e.read().decode("utf-8", errors="replace").strip()[:200]
        except Exception:
            body_preview = ""
        err_msg = f"HTTP {status_code}" + (f": {body_preview}" if body_preview else "")
        return _emit_result(
            args.json,
            ok=False,
            client_id=client_id,
            status=status_code,
            location=loc,
            error=err_msg,
            body_preview=body_preview or None,
        )
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        reason = getattr(exc, "reason", exc)
        return _emit_result(
            args.json,
            ok=False,
            client_id=client_id,
            error=f"request to {base_url}/oauth/authorize failed: {reason}",
        )


if __name__ == "__main__":
    raise SystemExit(main())
