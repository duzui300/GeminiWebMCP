"""Read-only HTTP probes, host/port helpers, env loading, and redaction for doctor_pkg.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import inspect
import math
import urllib.error
import urllib.request
from typing import Any, Callable, Dict, Iterable, Mapping, Optional, Set, Tuple

from common.env import (
    DEFAULT_CONF_DIR as DEFAULT_CONF_DIR,
    resolve_conf_dir as _common_resolve_conf_dir,
)
from common.envfile import (
    parse_env_file as _common_parse_env_file,
    read_env_file_secret_value as _common_read_env_file_secret_value,
    resolve_public_base_domain as _common_resolve_public_base_domain,
    resolve_public_host as _common_resolve_public_host,
)
from common.files import read_single_line_file as _read_first_line
from common.logging import redact_text as _common_redact_text
from common.net import format_http_host as _common_format_http_host, is_loopback_host

from .metadata import (
    DEFAULT_LOCAL_TIMEOUT,
    DEFAULT_REMOTE_TIMEOUT,
)

def _format_http_host(host: str) -> str:
    return _common_format_http_host(host)


def _normalize_path(raw: str, default: str = "/mcp") -> str:
    val = (raw or "").strip() or default
    if not val.startswith("/"):
        val = "/" + val
    return val


def _parse_port(raw: Optional[str], default: int) -> Tuple[Optional[int], Optional[str]]:
    if raw is None or not str(raw).strip():
        return default, None
    try:
        val = int(str(raw).strip())
    except ValueError:
        return None, f"invalid integer port {raw!r}"
    if val < 1 or val > 65535:
        return None, f"port {val} out of range 1..65535"
    return val, None


def _parse_float(raw: Optional[str], default: float) -> Tuple[Optional[float], Optional[str]]:
    if raw is None or not str(raw).strip():
        return default, None
    try:
        val = float(str(raw).strip())
    except ValueError:
        return None, f"invalid number {raw!r}"
    if not math.isfinite(val):
        return None, f"non-finite number {raw!r}"
    return val, None


def _is_truthy(raw: Optional[str]) -> bool:
    return (raw or "").strip().lower() in ("1", "true", "yes", "on")


def _normalize_bind_host(host: str) -> str:
    h = host.strip().lower()
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    return h


def _resolve_probe_host(host: str, allow_remote: bool) -> Tuple[Optional[str], Optional[str]]:
    """Return (probe_host, error_reason) respecting loopback and MCP_ALLOW_REMOTE."""
    if is_loopback_host(host):
        return host, None
    if not allow_remote:
        return None, "not_loopback"
    norm = _normalize_bind_host(host)
    if norm == "0.0.0.0":
        return "127.0.0.1", None
    if norm == "::":
        return "::1", None
    return host, None


def _hosts_compatible_for_upstream(bridge_host: str, upstream_host: str) -> bool:
    bh = _normalize_bind_host(bridge_host)
    uh = _normalize_bind_host(upstream_host)
    if bh == uh:
        return True
    if bh == "0.0.0.0" and uh in ("127.0.0.1", "localhost"):
        return True
    if bh == "::" and uh in ("::1", "localhost"):
        return True
    if {bh, uh} == {"127.0.0.1", "localhost"}:
        return True
    return False


def _bind_hosts_collide(host_a: str, host_b: str) -> bool:
    a = _normalize_bind_host(host_a)
    b = _normalize_bind_host(host_b)
    if a == b:
        return True
    if {a, b} == {"127.0.0.1", "localhost"}:
        return True
    if "0.0.0.0" in (a, b):
        other = b if a == "0.0.0.0" else a
        return ":" not in other
    if "::" in (a, b):
        other = b if a == "::" else a
        return ":" in other or other == "localhost"
    return False



def _parse_env_file(path: str) -> Tuple[Dict[str, str], Set[str]]:
    """Read-only parse of <conf_dir>/env returning (safe_kv, secret_values_for_redaction)."""
    parsed = _common_parse_env_file(path)
    return dict(parsed.values), set(parsed.secret_values)


def _read_env_file_secret_value(path: str, key: str) -> str:
    """Read a specific secret key from <conf_dir>/env for in-memory parity check only."""
    return _common_read_env_file_secret_value(path, key)


def _collect_store_secrets(data: Any, out: Set[str]) -> None:
    """Collect known secret strings from store.json purely for defensive redaction."""
    if not isinstance(data, dict):
        return
    for bucket_name in ("access_tokens", "refresh_tokens", "codes"):
        bucket = data.get(bucket_name)
        if isinstance(bucket, dict):
            for tok in bucket.keys():
                if isinstance(tok, str) and len(tok) >= 4:
                    out.add(tok)
    clients = data.get("clients")
    if isinstance(clients, dict):
        for rec in clients.values():
            if isinstance(rec, dict):
                cs = rec.get("client_secret")
                if isinstance(cs, str) and len(cs) >= 4:
                    out.add(cs)


def redact_text(text: str, known_secrets: Iterable[str] = ()) -> str:
    """Scrub any known secrets, token-like patterns, and control characters from output text."""
    return _common_redact_text(text, extra_secrets=known_secrets, preserve_newlines_tabs=True)


def http_get_local(
    url: str,
    timeout: float = DEFAULT_LOCAL_TIMEOUT,
    headers: Optional[Mapping[str, str]] = None,
) -> Tuple[Optional[int], bytes, Optional[str]]:
    """Perform a localhost HTTP GET bypassing any ambient HTTP_PROXY settings."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req_headers = dict(headers) if headers else {}
    req = urllib.request.Request(url, method="GET", headers=req_headers)
    try:
        with opener.open(req, timeout=timeout) as resp:
            status = getattr(resp, "status", None) or resp.getcode()
            body = resp.read(256 * 1024)
            return int(status), body, None
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(64 * 1024)
        except Exception:
            body = b""
        return int(exc.code), body, f"HTTP {exc.code}"
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        reason = getattr(exc, "reason", exc)
        return None, b"", str(reason)


def call_local_http_get(
    getter: Callable[..., Tuple[Optional[int], bytes, Optional[str]]],
    url: str,
    timeout: float,
    headers: Optional[Mapping[str, str]] = None,
) -> Tuple[Optional[int], bytes, Optional[str]]:
    """Invoke a local HTTP GET callable, passing headers when supported."""
    if not headers:
        return getter(url, timeout)
    if getter is http_get_local:
        return http_get_local(url, timeout, headers=headers)
    try:
        sig = inspect.signature(getter)
        params = list(sig.parameters.values())
        accepts_headers = any(
            p.name == "headers" or p.kind in (inspect.Parameter.VAR_KEYWORD, inspect.Parameter.VAR_POSITIONAL)
            for p in params
        ) or len(params) >= 3
    except (TypeError, ValueError):
        accepts_headers = False
    if accepts_headers:
        try:
            return getter(url, timeout, headers=headers)
        except TypeError:
            return getter(url, timeout, headers)
    return getter(url, timeout)


_call_local_http_get = call_local_http_get


def http_get_remote(
    url: str,
    timeout: float = DEFAULT_REMOTE_TIMEOUT,
) -> Tuple[Optional[int], bytes, Optional[str]]:
    """Perform a remote HTTPS GET with a short timeout."""
    req = urllib.request.Request(
        url,
        method="GET",
        headers={"Accept": "application/json", "User-Agent": "GeminiWebMCP-Doctor/1"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = getattr(resp, "status", None) or resp.getcode()
            body = resp.read(256 * 1024)
            return int(status), body, None
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(64 * 1024)
        except Exception:
            body = b""
        return int(exc.code), body, f"HTTP {exc.code}"
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        reason = getattr(exc, "reason", exc)
        return None, b"", str(reason)



_http_get_local = http_get_local
_http_get_remote = http_get_remote


def _resolve_conf_dir(
    conf_dir: Optional[str],
    env: Mapping[str, str],
) -> str:
    return _common_resolve_conf_dir(conf_dir, env=env, default=DEFAULT_CONF_DIR)


def _resolve_public_host(
    conf_dir: str,
    effective_env: Mapping[str, str],
) -> Tuple[str, str]:
    """Return (public_host, source) from env, <conf_dir>/public_host, or <conf_dir>/env."""
    return _common_resolve_public_host(
        conf_dir,
        env=effective_env,
        env_file_values={},
        prefer_file=True,
        file_source_label="public_host file",
    )


def _resolve_public_base_domain(
    conf_dir: str,
    effective_env: Mapping[str, str],
) -> Tuple[str, str]:
    """Return (public_base_domain, source) from env, <conf_dir>/env, or <conf_dir>/public_base_domain."""
    return _common_resolve_public_base_domain(
        conf_dir,
        env=effective_env,
        env_file_values={},
        prefer_file=True,
        file_source_label="public_base_domain file",
    )
