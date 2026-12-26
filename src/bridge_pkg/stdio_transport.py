"""Stdio transport helpers: bounded line framing, env sanitization, cmd resolution, process cleanup.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import os
import re
import signal
import subprocess
from typing import Any, Callable, Dict, FrozenSet, Iterator, List, Mapping, Optional, Tuple

from .config import BridgeConfig, get_facade_attr, resolve_cfg_value

try:
    from common.child_cmd import (
        dc_package_version as _dc_package_version,
        expand_user_path as _expand_user_path,
        find_cached_dc_entrypoint as _common_find_cached_dc_entrypoint,
        prepare_child_argv as _prepare_child_argv,
        resolve_child_argv as _common_resolve_child_argv,
        split_child_cmd as _split_child_cmd,
        which_executable as _which_executable,
    )
except ImportError:
    from ..common.child_cmd import (  # type: ignore[no-redef]
        dc_package_version as _dc_package_version,
        expand_user_path as _expand_user_path,
        find_cached_dc_entrypoint as _common_find_cached_dc_entrypoint,
        prepare_child_argv as _prepare_child_argv,
        resolve_child_argv as _common_resolve_child_argv,
        split_child_cmd as _split_child_cmd,
        which_executable as _which_executable,
    )

_CHILD_ENV_STRIP_PREFIXES: Tuple[str, ...] = (
    "MCP_BRIDGE_",
    "MCP_PROXY_",
    "MCP_OAUTH_",
    "MCP_OWNER_",
    "MCP_AUTH_",
    "MCP_UPSTREAM_",
)
_CHILD_ENV_STRIP_EXACT: FrozenSet[str] = frozenset({
    "MCP_ALLOW_REMOTE",
    "MCP_PUBLIC_HOST",
    "MCP_ACCESS_TTL",
    "MCP_REFRESH_TTL",
    "MCP_REFRESH_ROTATE",
    "MCP_TRUSTED_REDIRECT_HOSTS",
    "MCP_CHILD_CMD",
    "MCP_CHILD_POOL_SIZE",
    "MCP_CHILD_IDLE_TTL",
    "MCP_WORKER_ACTIVE_WINDOW",
    "MCP_RPC_TIMEOUT",
    "MCP_INIT_TIMEOUT",
    "MCP_SESSION_TIMEOUT",
    "MCP_MAX_SESSIONS",
    "MCP_MAX_CONNECTIONS",
    "MCP_MAX_SSE_STREAMS",
    "MCP_MAX_BATCH_SIZE",
    "MCP_MAX_STDIO_LINE_BYTES",
    "MCP_SSE_KEEPALIVE",
    "MCP_MAX_BODY_BYTES",
    "MCP_LOG_FILE",
    "MCP_LOG_MAX_BYTES",
    "MCP_DC_VERSION",
    "MCP_PROTOCOL_VERSION",
    "MCP_REGISTRY_FILE",
    "MCP_TOKEN",
    "MCP_SECRET",
})


_SENSITIVE_HOST_ENV_EXACT: FrozenSet[str] = frozenset({
    "DATABASE_URL",
    "REDIS_URL",
    "MONGODB_URI",
    "MONGO_URI",
    "MYSQL_PWD",
    "PGPASSWORD",
    "PGPASSFILE",
    "SSH_AUTH_SOCK",
    "GPG_AGENT_INFO",
    "DOCKER_AUTH_CONFIG",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "PIP_INDEX_URL",
    "PIP_EXTRA_INDEX_URL",
    "NPM_CONFIG__AUTHTOKEN",
    "NETRC",
    "KUBECONFIG",
})
_SENSITIVE_HOST_ENV_RE = re.compile(
    r"(?:^|_)(?:SECRET|TOKEN|PASSWORD|PASSWD|API_?KEY|ACCESS_KEY|PRIVATE_KEY|"
    r"CREDENTIAL|CREDENTIALS|AUTH_?TOKEN|CLIENT_SECRET|BEARER|COOKIE|PAT|"
    r"SIGNING_KEY|ENCRYPTION_KEY|MASTER_KEY|SESSION_KEY)(?:_|$)|"
    r"(?:SECRET|TOKEN|PASSWORD|PASSWD|API_?KEY|PRIVATE_KEY|CREDENTIAL)\Z",
    re.IGNORECASE,
)


def _is_stripped_child_env_key(key: str) -> bool:
    upper = key.upper()
    return (
        upper.startswith("MCP_")
        or upper.startswith(_CHILD_ENV_STRIP_PREFIXES)
        or upper in _CHILD_ENV_STRIP_EXACT
    )


def _is_sensitive_host_env_key(key: str) -> bool:
    upper = key.upper()
    return upper in _SENSITIVE_HOST_ENV_EXACT or bool(_SENSITIVE_HOST_ENV_RE.search(upper))


def _sanitized_child_env(
    base_env: Optional[Mapping[str, str]] = None,
    extra_env: Optional[Mapping[str, Any]] = None,
) -> Dict[str, str]:
    """Return a copy of the environment with MCP_* and sensitive host vars stripped.

    Explicit per-server ``extra_env`` entries are layered on top (allowing
    server-specific credentials), while internal ``MCP_*`` variables remain blocked.
    """
    src = os.environ if base_env is None else base_env
    cleaned: Dict[str, str] = {
        k: v
        for k, v in src.items()
        if not _is_stripped_child_env_key(k) and not _is_sensitive_host_env_key(k)
    }
    if extra_env:
        for k, v in extra_env.items():
            if isinstance(k, str) and isinstance(v, str) and not _is_stripped_child_env_key(k):
                cleaned[k] = v
    return cleaned


def _extract_bounded_segment(
    chunk: bytes,
    pos: int,
    nl: int,
    buf: bytearray,
    limit: int,
) -> Tuple[bytes, bool]:
    """Extract one newline-terminated segment from *buf* + *chunk[pos:nl+1]*."""
    seg_len = nl - pos + 1
    if len(buf) + seg_len > limit:
        take = max(0, limit - len(buf))
        if take:
            buf.extend(chunk[pos:pos + take])
        line = bytes(buf)
        buf.clear()
        return line, True
    if buf:
        buf.extend(chunk[pos:nl + 1])
        line = bytes(buf)
        buf.clear()
        return line, False
    return chunk[pos:nl + 1], False


def _iter_bounded_lines(
    stream: Any,
    max_bytes: int,
    chunk_size: int = 65536,
) -> Iterator[Tuple[bytes, bool]]:
    """Yield (line_bytes, oversized) from a binary stream without unbounded buffering.

    Reads in chunks (avoiding 1-byte readline syscalls on unbuffered pipes).
    If a line exceeds max_bytes before a newline or EOF, yields (prefix_bytes, True)
    immediately; if the caller keeps iterating, remaining bytes until the next '\\n'
    are discarded in O(1) memory.
    """
    read_fn: Callable[[int], bytes] = getattr(stream, "read1", None) or stream.read
    limit = max(1, int(max_bytes))
    read_size = max(1, min(int(chunk_size), max(4096, limit)))
    buf = bytearray()
    discarding = False

    while True:
        chunk = read_fn(read_size)
        if not chunk:
            if not discarding and buf:
                yield bytes(buf), False
            return
        pos = 0
        n = len(chunk)
        while pos < n:
            nl = chunk.find(b"\n", pos)
            if discarding:
                if nl == -1:
                    break
                discarding = False
                pos = nl + 1
                continue
            if nl != -1:
                line, oversized = _extract_bounded_segment(chunk, pos, nl, buf, limit)
                pos = nl + 1
                yield line, oversized
            elif len(buf) + (n - pos) > limit:
                take = max(0, limit - len(buf))
                if take:
                    buf.extend(chunk[pos:pos + take])
                line = bytes(buf)
                buf.clear()
                discarding = True
                yield line, True
                break
            else:
                buf.extend(chunk[pos:])
                break


def _find_cached_dc_entrypoint(
    dc_version: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
    *,
    config: Optional[BridgeConfig] = None,
) -> Optional[str]:
    """Locate @wonderwhy-er/desktop-commander dist/index.js matching DC_VERSION if cached."""
    ver = str(resolve_cfg_value(config, "DC_VERSION", "dc_version")) if dc_version is None else dc_version
    return _common_find_cached_dc_entrypoint(ver, env=env)


def resolve_child_cmd(
    *,
    config: Optional[BridgeConfig] = None,
    env: Optional[Mapping[str, str]] = None,
) -> List[str]:
    """Return argv list to launch the stdio MCP server process."""
    ver = str(resolve_cfg_value(config, "DC_VERSION", "dc_version"))
    if config is None:
        find_fn = get_facade_attr("_find_cached_dc_entrypoint", _find_cached_dc_entrypoint)
        which_fn = get_facade_attr("_which_executable", _which_executable)

        def _facade_find_cached(v: str, env: Optional[Mapping[str, str]] = None) -> Optional[str]:
            if find_fn is _find_cached_dc_entrypoint:
                return _find_cached_dc_entrypoint(v, env=env)
            return find_fn()

        return _common_resolve_child_argv(
            dc_version=ver,
            env=env,
            allow_unverified_npx_fallback=False,
            find_cached_fn=_facade_find_cached,
            which_fn=which_fn,
        )
    return _common_resolve_child_argv(
        dc_version=ver,
        env=env,
        allow_unverified_npx_fallback=False,
        find_cached_fn=lambda v, env=None: _find_cached_dc_entrypoint(v, env=env, config=config),
        which_fn=_which_executable,
    )


def _close_proc_pipes(proc: Optional[subprocess.Popen[bytes]]) -> None:
    if proc is None:
        return
    for stream in (proc.stdin, proc.stdout, proc.stderr):
        if stream is not None:
            try:
                stream.close()
            except Exception:
                pass


def _kill_proc_tree(proc: Optional[subprocess.Popen[bytes]]) -> None:
    if proc is None:
        return
    pid = proc.pid
    try:
        if proc.poll() is None:
            if os.name == "nt":
                subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(pid)],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=5,
                )
            else:
                try:
                    os.killpg(os.getpgid(pid), signal.SIGTERM)
                except OSError:
                    proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(os.getpgid(pid), signal.SIGKILL)
                    except OSError:
                        proc.kill()
            try:
                proc.wait(timeout=3)
            except Exception:
                pass
    except Exception:
        try:
            proc.kill()
            proc.wait(timeout=2)
        except Exception:
            pass
    finally:
        _close_proc_pipes(proc)


__all__ = [
    "_CHILD_ENV_STRIP_EXACT",
    "_CHILD_ENV_STRIP_PREFIXES",
    "_close_proc_pipes",
    "_dc_package_version",
    "_expand_user_path",
    "_find_cached_dc_entrypoint",
    "_is_sensitive_host_env_key",
    "_is_stripped_child_env_key",
    "_iter_bounded_lines",
    "_kill_proc_tree",
    "_prepare_child_argv",
    "_sanitized_child_env",
    "_split_child_cmd",
    "_which_executable",
    "resolve_child_cmd",
]
