"""Shared Desktop Commander discovery, command splitting, and fallback argv resolution.

Python 3.9+ standard library only.
"""
from __future__ import annotations

from typing import Callable, List, Mapping, Optional
import glob
import json
import os
import shlex
import shutil

from .env import env_lookup

DEFAULT_DC_VERSION = "0.3.6"


def dc_package_version(entrypoint_path: str) -> str:
    """Read ``package.json`` next to ``dist/index.js``; return version string or ``""``."""
    pkg_path = os.path.join(
        os.path.dirname(os.path.dirname(entrypoint_path)), "package.json"
    )
    try:
        with open(pkg_path, "r", encoding="utf-8") as f:
            ver = json.load(f).get("version")
            return str(ver).strip() if ver else ""
    except (OSError, ValueError):
        return ""


def find_cached_dc_entrypoint(
    dc_version: str = DEFAULT_DC_VERSION,
    env: Optional[Mapping[str, str]] = None,
) -> Optional[str]:
    """Locate cached ``@wonderwhy-er/desktop-commander`` ``dist/index.js`` matching *dc_version*."""
    env_map = env_lookup(env)
    candidates: List[str] = []
    if os.name == "nt":
        local_app = env_map.get("LOCALAPPDATA", "")
        app_data = env_map.get("APPDATA", "")
        if app_data:
            candidates.append(
                os.path.join(
                    app_data,
                    "npm",
                    "node_modules",
                    "@wonderwhy-er",
                    "desktop-commander",
                    "dist",
                    "index.js",
                )
            )
        if local_app:
            candidates.extend(
                glob.glob(
                    os.path.join(
                        local_app,
                        "npm-cache",
                        "_npx",
                        "*",
                        "node_modules",
                        "@wonderwhy-er",
                        "desktop-commander",
                        "dist",
                        "index.js",
                    )
                )
            )
    else:
        home = os.path.expanduser("~")
        candidates.extend(
            glob.glob(
                os.path.join(
                    home,
                    ".npm",
                    "_npx",
                    "*",
                    "node_modules",
                    "@wonderwhy-er",
                    "desktop-commander",
                    "dist",
                    "index.js",
                )
            )
        )
        for prefix in (
            "/usr/local/lib",
            "/opt/homebrew/lib",
            os.path.join(home, ".local/lib"),
        ):
            candidates.append(
                os.path.join(
                    prefix,
                    "node_modules",
                    "@wonderwhy-er",
                    "desktop-commander",
                    "dist",
                    "index.js",
                )
            )
    existing = [
        p
        for p in candidates
        if os.path.isfile(p) and dc_package_version(p) == dc_version
    ]
    if not existing:
        return None
    existing.sort(key=lambda p: os.path.getmtime(p), reverse=True)
    return existing[0]


def split_child_cmd(cmd_str: str) -> List[str]:
    """Split ``MCP_CHILD_CMD`` into argv safely on both Windows and POSIX."""
    if os.name == "nt":
        try:
            import ctypes
            from ctypes import wintypes

            windll = getattr(ctypes, "windll")
            shell32 = windll.shell32
            kernel32 = windll.kernel32
            shell32.CommandLineToArgvW.argtypes = [
                wintypes.LPCWSTR,
                ctypes.POINTER(ctypes.c_int),
            ]
            shell32.CommandLineToArgvW.restype = ctypes.POINTER(wintypes.LPWSTR)
            kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
            argc = ctypes.c_int(0)
            argv_p = shell32.CommandLineToArgvW(cmd_str, ctypes.byref(argc))
            if argv_p:
                try:
                    return [argv_p[i] for i in range(argc.value)]
                finally:
                    kernel32.LocalFree(argv_p)
        except Exception:
            pass
        parts = shlex.split(cmd_str, posix=False)
        return [
            p[1:-1] if len(p) >= 2 and p[0] == '"' and p[-1] == '"' else p
            for p in parts
        ]
    return shlex.split(cmd_str, posix=True)


def which_executable(name: str) -> Optional[str]:
    """Locate a launchable executable/shim, preferring .cmd/.bat/.exe and skipping .ps1 on Windows."""
    if os.name == "nt":
        for candidate in (f"{name}.cmd", f"{name}.bat", f"{name}.exe", name):
            found = shutil.which(candidate)
            if found and not found.lower().endswith(".ps1"):
                return found
        return None
    return shutil.which(name)


def expand_user_path(path: Optional[str]) -> Optional[str]:
    """Expand a leading ``~`` in *path* when provided."""
    if path is None:
        return None
    expanded = os.path.expanduser(path)
    if path.startswith("~") and os.name == "nt":
        return os.path.normpath(expanded)
    return expanded


def _is_path_qualified(cmd: str) -> bool:
    return (
        cmd.startswith("~")
        or ("/" in cmd)
        or ("\\" in cmd)
        or (os.sep in cmd)
    )


_WINDOWS_CMD_CONTROL_CHARS = frozenset("\x00\r\n")
_WINDOWS_CMD_META_CHARS = frozenset('&|<>^%!"')


def _validate_windows_batch_arg(arg: str) -> None:
    """Reject control characters and cmd.exe metacharacters in batch shim arguments."""
    if any(ch in _WINDOWS_CMD_CONTROL_CHARS for ch in arg):
        raise ValueError(
            "Child command arguments must not contain NUL or newline characters"
        )
    for ch in arg:
        if ch in _WINDOWS_CMD_META_CHARS:
            raise ValueError(
                f"Child command argument for Windows .cmd/.bat shim contains "
                f"unsafe cmd.exe metacharacter {ch!r}"
            )


def prepare_child_argv(
    argv: List[str],
    *,
    is_windows: Optional[bool] = None,
    which_fn: Optional[Callable[[str], Optional[str]]] = None,
    env: Optional[Mapping[str, str]] = None,
) -> List[str]:
    """Expand leading ``~`` on path-qualified commands and wrap Windows ``.cmd``/``.bat`` shims safely."""
    if not argv:
        return []
    out = [str(part) for part in argv]
    cmd0 = out[0]
    if _is_path_qualified(cmd0):
        expanded = expand_user_path(cmd0)
        if expanded is not None:
            cmd0 = expanded
            out[0] = cmd0

    win = (os.name == "nt") if is_windows is None else bool(is_windows)
    if not win:
        return out

    resolver = which_executable if which_fn is None else which_fn
    resolved = cmd0
    if not _is_path_qualified(cmd0):
        found = resolver(cmd0)
        if found:
            resolved = found
            out[0] = resolved

    if resolved.lower().endswith((".cmd", ".bat")):
        for arg in out:
            _validate_windows_batch_arg(arg)
        env_map = env_lookup(env)
        comspec = env_map.get("COMSPEC") or env_map.get("ComSpec") or "cmd.exe"
        return [comspec, "/d", "/c", "call", resolved] + out[1:]

    return out


def resolve_child_argv(
    *,
    dc_version: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
    allow_unverified_npx_fallback: bool = False,
    find_cached_fn: Optional[Callable[..., Optional[str]]] = None,
    which_fn: Optional[Callable[[str], Optional[str]]] = None,
) -> List[str]:
    """Resolve stdio MCP child command from ``MCP_CHILD_CMD`` or Desktop Commander."""
    env_map = env_lookup(env)
    override = env_map.get("MCP_CHILD_CMD", "").strip()
    if override:
        parts = split_child_cmd(override)
        if not parts:
            raise ValueError("MCP_CHILD_CMD parsed to an empty command")
        return parts

    ver = (
        dc_version
        if dc_version is not None
        else (env_map.get("MCP_DC_VERSION", DEFAULT_DC_VERSION).strip() or DEFAULT_DC_VERSION)
    )
    finder = find_cached_dc_entrypoint if find_cached_fn is None else find_cached_fn
    which = which_executable if which_fn is None else which_fn

    node_bin = shutil.which("node")
    dc_js = finder(ver, env=env_map)
    if node_bin and dc_js:
        return [node_bin, dc_js]

    npx_bin = which("npx")
    if npx_bin:
        return [npx_bin, "-y", f"@wonderwhy-er/desktop-commander@{ver}"]

    dc_bin = which("desktop-commander")
    if dc_bin:
        return [dc_bin]

    if allow_unverified_npx_fallback:
        return ["npx", "-y", f"@wonderwhy-er/desktop-commander@{ver}"]

    raise RuntimeError("Neither node/desktop-commander nor npx was found in PATH")


_dc_package_version = dc_package_version
_find_cached_dc_entrypoint = find_cached_dc_entrypoint
_split_child_cmd = split_child_cmd
_which_executable = which_executable

__all__ = [
    "DEFAULT_DC_VERSION",
    "dc_package_version",
    "expand_user_path",
    "find_cached_dc_entrypoint",
    "prepare_child_argv",
    "split_child_cmd",
    "which_executable",
    "resolve_child_argv",
    "_dc_package_version",
    "_find_cached_dc_entrypoint",
    "_split_child_cmd",
    "_which_executable",
]
