"""Unified live config source for env file, public host files, and detection.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Tuple

from .env_validation import ensure_no_control_chars
from .envfile import SAFE_ENV_FILE_KEYS, parse_env_file
from .files import read_single_line_file, write_secret_file

_HOST_LABEL_RE = re.compile(r"\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_PLACEHOLDER_HOSTS = frozenset({"mcp.example.com"})
_EXPORT_PREFIX_RE = re.compile(r"\A\s*export[ \t]+")


def normalize_public_host(raw: Any, *, allow_empty: bool = True) -> str:
    """Validate and normalize a public hostname (no scheme, path, port, or whitespace)."""
    text = str(raw or "").strip().lower().rstrip(".")
    if not text:
        if allow_empty:
            return ""
        raise ValueError("public_host is required")
    if len(text) > 253 or any(ch in text for ch in "/:@?#\\ \t\r\n"):
        raise ValueError("public_host must be a bare hostname without scheme, port, or path")
    labels = text.split(".")
    for label in labels:
        if not _HOST_LABEL_RE.match(label):
            raise ValueError(f"public_host has an invalid DNS label: {label!r}")
    if len(labels) < 2 and text != "localhost":
        raise ValueError("public_host must be a fully qualified hostname")
    return text


def is_placeholder_public_host(host: str) -> bool:
    """Return True for unset or documentation placeholder hostnames."""
    clean = str(host or "").strip().lower().rstrip(".")
    return not clean or clean in _PLACEHOLDER_HOSTS


def detect_tailscale_host(
    *,
    which_fn: Optional[Callable[[str], Optional[str]]] = None,
    run_fn: Optional[Callable[..., Any]] = None,
    timeout: float = 2.5,
) -> str:
    """Best-effort Tailscale MagicDNS hostname detection; returns empty string if unavailable."""
    lookup = which_fn or shutil.which
    if not lookup("tailscale"):
        return ""
    runner = run_fn or subprocess.run
    try:
        proc = runner(
            ["tailscale", "status", "--json"],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        if getattr(proc, "returncode", 1) != 0:
            return ""
        data = json.loads(getattr(proc, "stdout", "") or "{}")
    except (OSError, ValueError, TypeError, subprocess.SubprocessError):
        return ""
    self_info = data.get("Self") if isinstance(data, dict) else None
    dns_name = str((self_info or {}).get("DNSName") or "").strip()
    if not dns_name:
        return ""
    try:
        return normalize_public_host(dns_name)
    except ValueError:
        return ""


def _read_legacy_host_file(conf_dir: str, filename: str) -> str:
    raw = read_single_line_file(os.path.join(conf_dir, filename)).strip().lower().rstrip(".")
    try:
        return normalize_public_host(raw)
    except ValueError:
        return ""


def resolve_live_public_host(
    conf_dir: str,
    *,
    base_env: Optional[Mapping[str, str]] = None,
) -> Tuple[str, str]:
    """Resolve MCP_PUBLIC_HOST from process env, live env file, then legacy host file."""
    env_map = os.environ if base_env is None else base_env
    raw_env = str(env_map.get("MCP_PUBLIC_HOST", "")).strip().lower().rstrip(".")
    if raw_env:
        return raw_env, "env"
    parsed = parse_env_file(os.path.join(conf_dir, "env"))
    raw_file_env = str(parsed.values.get("MCP_PUBLIC_HOST", "")).strip().lower().rstrip(".")
    if raw_file_env:
        return raw_file_env, "env_file"
    legacy = _read_legacy_host_file(conf_dir, "public_host")
    if legacy:
        return legacy, "public_host_file"
    return "", "unset"


def resolve_live_public_base_domain(
    conf_dir: str,
    *,
    base_env: Optional[Mapping[str, str]] = None,
) -> Tuple[str, str]:
    """Resolve MCP_PUBLIC_BASE_DOMAIN from process env, live env file, then legacy file."""
    env_map = os.environ if base_env is None else base_env
    raw_env = str(env_map.get("MCP_PUBLIC_BASE_DOMAIN", "")).strip().lower().rstrip(".")
    if raw_env:
        return raw_env, "env"
    parsed = parse_env_file(os.path.join(conf_dir, "env"))
    raw_file_env = str(parsed.values.get("MCP_PUBLIC_BASE_DOMAIN", "")).strip().lower().rstrip(".")
    if raw_file_env:
        return raw_file_env, "env_file"
    legacy = _read_legacy_host_file(conf_dir, "public_base_domain")
    if legacy:
        return legacy, "public_base_domain_file"
    return "", "unset"


def _format_env_value(value: str) -> str:
    ensure_no_control_chars(value, label="env value")
    if value and re.match(r"\A[A-Za-z0-9_.:/@-]+\Z", value):
        return value
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def write_env_updates(
    conf_dir: str,
    updates: Mapping[str, str],
    *,
    remove_keys: Iterable[str] = (),
) -> str:
    """Update safe MCP_* keys in <conf_dir>/env atomically while preserving secret lines."""
    safe_updates: Dict[str, str] = {}
    for key, val in updates.items():
        if not isinstance(key, str):
            raise ValueError(f"env key must be a string: {key!r}")
        ensure_no_control_chars(key, label="env key")
        if key not in SAFE_ENV_FILE_KEYS:
            raise ValueError(f"env key is not writable through Admin settings: {key}")
        raw_val = ensure_no_control_chars(val, label=f"env value for {key}")
        safe_updates[key] = raw_val.strip()
    remove_set = set()
    for key in remove_keys:
        if not isinstance(key, str):
            raise ValueError(f"env key must be a string: {key!r}")
        ensure_no_control_chars(key, label="env key")
        if key not in SAFE_ENV_FILE_KEYS:
            raise ValueError(f"env key is not writable through Admin settings: {key}")
        remove_set.add(key)

    path = os.path.join(conf_dir, "env")
    lines: List[str] = []
    try:
        with open(path, "r", encoding="utf-8") as fh:
            existing_lines = fh.read().splitlines()
    except FileNotFoundError:
        existing_lines = []

    written = set()
    for raw_line in existing_lines:
        stripped = raw_line.strip()
        probe = _EXPORT_PREFIX_RE.sub("", stripped, count=1).strip() if stripped else ""
        key = probe.split("=", 1)[0].strip() if "=" in probe else ""
        if key in remove_set:
            continue
        if key in safe_updates:
            if key not in written:
                lines.append(f"{key}={_format_env_value(safe_updates[key])}")
                written.add(key)
            continue
        lines.append(raw_line)
    for key, val in safe_updates.items():
        if key not in written:
            lines.append(f"{key}={_format_env_value(val)}")

    os.makedirs(conf_dir, mode=0o700, exist_ok=True)
    tmp = f"{path}.{os.getpid()}.tmp"
    try:
        write_secret_file(tmp, "\n".join(lines) + ("\n" if lines else ""))
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass
    return path


def write_public_host_settings(
    conf_dir: str,
    *,
    public_host: Optional[str] = None,
    public_base_domain: Optional[str] = None,
) -> Dict[str, str]:
    """Persist public host settings to unified env file plus legacy single-line files."""
    updates: Dict[str, str] = {}
    remove_keys: List[str] = []
    written: Dict[str, str] = {}
    if public_host is not None:
        host = normalize_public_host(public_host)
        if host:
            updates["MCP_PUBLIC_HOST"] = host
        else:
            remove_keys.append("MCP_PUBLIC_HOST")
        write_secret_file(os.path.join(conf_dir, "public_host"), host)
        written["public_host"] = host
    if public_base_domain is not None:
        domain = normalize_public_host(public_base_domain)
        if domain:
            updates["MCP_PUBLIC_BASE_DOMAIN"] = domain
        else:
            remove_keys.append("MCP_PUBLIC_BASE_DOMAIN")
        write_secret_file(os.path.join(conf_dir, "public_base_domain"), domain)
        written["public_base_domain"] = domain
    if updates or remove_keys or not os.path.exists(os.path.join(conf_dir, "env")):
        write_env_updates(conf_dir, updates, remove_keys=remove_keys)
    return written


__all__ = [
    "detect_tailscale_host",
    "is_placeholder_public_host",
    "normalize_public_host",
    "resolve_live_public_base_domain",
    "resolve_live_public_host",
    "write_env_updates",
    "write_public_host_settings",
]
