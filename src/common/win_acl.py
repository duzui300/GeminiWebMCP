"""Shared stdlib Windows NTFS ACL hardening and inspection helpers via icacls.exe.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import os
import re
import subprocess
import threading
from typing import Any, Callable, List, Optional, Set, Tuple

_SID_RE = re.compile(r"S-1-[0-9-]+")

_BROAD_PRINCIPALS = frozenset({
    "everyone",
    "builtin\\users",
    "users",
    "nt authority\\authenticated users",
    "authenticated users",
    "builtin\\guests",
    "guests",
    "nt authority\\anonymous logon",
    "anonymous logon",
    "world",
    "*s-1-1-0",
    "s-1-1-0",
    "*s-1-5-11",
    "s-1-5-11",
    "*s-1-5-32-545",
    "s-1-5-32-545",
    "*s-1-5-32-546",
    "s-1-5-32-546",
})

_ALLOWED_SYSTEM_PRINCIPALS = frozenset({
    "nt authority\\system",
    "system",
    "builtin\\administrators",
    "administrators",
    "creator owner",
    "owner rights",
    "*s-1-5-18",
    "s-1-5-18",
    "*s-1-5-32-544",
    "s-1-5-32-544",
    "*s-1-3-0",
    "s-1-3-0",
    "*s-1-3-4",
    "s-1-3-4",
})

_CACHE_LOCK = threading.Lock()
_CACHED_USER_SID: Optional[str] = None
_CACHED_USER_ACCOUNT: Optional[str] = None
_HARDENED_DIRS: Set[str] = set()


def clear_win_acl_caches() -> None:
    """Clear cached current-user SID and hardened directory set (for tests)."""
    global _CACHED_USER_SID, _CACHED_USER_ACCOUNT
    with _CACHE_LOCK:
        _CACHED_USER_SID = None
        _CACHED_USER_ACCOUNT = None
        _HARDENED_DIRS.clear()


def icacls_executable() -> str:
    """Return the absolute path to SystemRoot\\System32\\icacls.exe."""
    sys_root = os.environ.get("SystemRoot", "").strip() or r"C:\Windows"
    return os.path.join(sys_root, "System32", "icacls.exe")


def _whoami_executable() -> str:
    sys_root = os.environ.get("SystemRoot", "").strip() or r"C:\Windows"
    return os.path.join(sys_root, "System32", "whoami.exe")


def _process_output_encodings() -> Tuple[str, ...]:
    """Return candidate encodings for decoding subprocess output."""
    if os.name == "nt":
        return ("utf-8", "mbcs", "oem")
    return ("utf-8", "gbk", "latin-1")


def _decode_process_output(value: Any) -> str:
    """Decode Windows console-tool output safely regardless of Python UTF-8 mode.

    Windows launchers set ``PYTHONUTF8=1``, which makes ``subprocess.run(text=True)``
    decode output as UTF-8. Localized tools such as ``icacls`` emit ANSI-codepage
    bytes (e.g. GBK on Chinese Windows), raising UnicodeDecodeError in the reader
    thread and leaving stdout empty. Capture bytes and try strict UTF-8 first,
    falling back to the native codepage instead.
    """
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, (bytes, bytearray)):
        data = bytes(value)
        for enc in _process_output_encodings():
            try:
                return data.decode(enc)
            except (UnicodeDecodeError, LookupError):
                continue
        fallback = "mbcs" if os.name == "nt" else "utf-8"
        return data.decode(fallback, errors="replace")
    return str(value)


def _parse_whoami_user_csv(output: str) -> Tuple[Optional[str], Optional[str]]:
    """Parse ``whoami /user /fo csv /nh`` output into ``(account, sid)``."""
    for line in (output or "").splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        m = _SID_RE.search(stripped)
        if not m:
            continue
        sid = m.group(0)
        parts = [p.strip().strip('"') for p in stripped.split(",")]
        acct = parts[0] if parts and parts[0] else None
        return acct, sid
    return None, None


def get_current_user_identity(
    *,
    run_fn: Optional[Callable[..., Any]] = None,
) -> Tuple[Optional[str], Optional[str]]:
    """Resolve and cache the current Windows user ``(account_name, sid)``."""
    global _CACHED_USER_SID, _CACHED_USER_ACCOUNT
    if run_fn is None:
        with _CACHE_LOCK:
            if _CACHED_USER_SID:
                return _CACHED_USER_ACCOUNT, _CACHED_USER_SID

    runner = run_fn or subprocess.run
    try:
        proc = runner(
            [_whoami_executable(), "/user", "/fo", "csv", "/nh"],
            capture_output=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None, None

    if getattr(proc, "returncode", 1) != 0:
        return None, None

    whoami_stdout = _decode_process_output(getattr(proc, "stdout", None))
    acct, sid = _parse_whoami_user_csv(whoami_stdout)
    if run_fn is None and sid:
        with _CACHE_LOCK:
            _CACHED_USER_ACCOUNT = acct
            _CACHED_USER_SID = sid
    return acct, sid


def get_current_user_sid(
    *,
    run_fn: Optional[Callable[..., Any]] = None,
) -> Optional[str]:
    """Resolve the current Windows user SID (e.g. ``S-1-5-21-...``)."""
    _, sid = get_current_user_identity(run_fn=run_fn)
    return sid


def harden_windows_acl(
    path: str,
    *,
    is_dir: bool = False,
    run_fn: Optional[Callable[..., Any]] = None,
    sid: Optional[str] = None,
) -> bool:
    """Disable inheritance and grant full control exclusively to the current user SID."""
    abs_path = os.path.abspath(path)
    cache_key = os.path.normcase(abs_path)
    if is_dir and run_fn is None and sid is None:
        with _CACHE_LOCK:
            if cache_key in _HARDENED_DIRS:
                return True

    user_sid = sid or get_current_user_sid(run_fn=run_fn)
    if not user_sid:
        return False

    grant_expr = f"*{user_sid}:(OI)(CI)F" if is_dir else f"*{user_sid}:F"
    cmd = [
        icacls_executable(),
        abs_path,
        "/inheritance:r",
        "/grant:r",
        grant_expr,
    ]
    runner = run_fn or subprocess.run
    try:
        proc = runner(
            cmd,
            capture_output=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False

    ok = getattr(proc, "returncode", 1) == 0
    if ok and is_dir and run_fn is None and sid is None:
        with _CACHE_LOCK:
            _HARDENED_DIRS.add(cache_key)
    return ok


def _extract_icacls_principals(stdout: str, target_path: str) -> List[Tuple[str, str]]:
    """Extract ``(principal, rights)`` tuples from ``icacls <path>`` output."""
    entries: List[Tuple[str, str]] = []
    norm_target = target_path.strip().rstrip("\\/")
    norm_prefix = norm_target.replace("/", "\\")
    base_name = norm_prefix.rsplit("\\", 1)[-1] if norm_prefix else ""
    for raw_line in (stdout or "").splitlines():
        line = raw_line.rstrip()
        if not line.strip():
            continue
        low = line.strip().lower()
        if low.startswith("successfully processed "):
            continue
        body = line
        if norm_prefix:
            norm_line = body.replace("/", "\\")
            if norm_line.lower().startswith(norm_prefix.lower()):
                body = body[len(norm_target):]
            elif not line[0].isspace() and base_name:
                # Handle Windows 8.3 short-path vs expanded long-path mismatch
                # (e.g. C:\Users\RUNNER~1\...\conf vs C:\Users\runneradmin\...\conf).
                marker = "\\" + base_name.lower() + " "
                idx = norm_line.lower().rfind(marker)
                if idx != -1:
                    body = body[idx + len(marker):]
        body = body.strip()
        if not body or ":" not in body:
            continue
        principal, rights = body.rsplit(":", 1)
        principal = principal.strip()
        rights = rights.strip()
        if principal and rights:
            entries.append((principal, rights))
    return entries


def inspect_windows_acl(
    path: str,
    *,
    run_fn: Optional[Callable[..., Any]] = None,
    current_sid: Optional[str] = None,
    current_account: Optional[str] = None,
) -> Tuple[bool, List[str]]:
    """Inspect NTFS ACLs on *path* via ``icacls.exe`` and flag broad or unexpected accounts.

    Returns ``(ok, issues)``.
    """
    abs_path = os.path.abspath(path)
    runner = run_fn or subprocess.run
    try:
        proc = runner(
            [icacls_executable(), abs_path],
            capture_output=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return False, [f"failed to inspect NTFS ACL for {path} via icacls: {exc}"]

    stdout_text = _decode_process_output(getattr(proc, "stdout", None))
    if getattr(proc, "returncode", 1) != 0:
        stderr_text = _decode_process_output(getattr(proc, "stderr", None))
        err_text = (stderr_text or stdout_text).strip()
        return False, [f"icacls failed for {path} (exit {proc.returncode}): {err_text}"]

    acct = current_account
    sid = current_sid
    if acct is None and sid is None:
        acct, sid = get_current_user_identity(run_fn=run_fn)

    allowed_principals: Set[str] = set(_ALLOWED_SYSTEM_PRINCIPALS)
    if sid:
        sid_low = sid.strip().lower()
        allowed_principals.add(sid_low)
        allowed_principals.add("*" + sid_low)
    if acct:
        acct_low = acct.strip().lower()
        allowed_principals.add(acct_low)
        if "\\" in acct_low:
            allowed_principals.add(acct_low.split("\\", 1)[1])
    env_user = os.environ.get("USERNAME", "").strip().lower()
    env_domain = os.environ.get("USERDOMAIN", "").strip().lower()
    if env_user:
        allowed_principals.add(env_user)
        if env_domain:
            allowed_principals.add(f"{env_domain}\\{env_user}")

    entries = _extract_icacls_principals(stdout_text, abs_path)
    if not entries:
        return False, [f"icacls returned no parseable ACL entries for {path}"]

    issues: List[str] = []
    for principal, rights in entries:
        # Ignore DENY entries (e.g. (DENY)(...)) when flagging overly broad grants.
        if "(deny)" in rights.lower():
            continue
        p_low = principal.strip().lower()
        if p_low in _BROAD_PRINCIPALS:
            issues.append(f"{os.path.basename(path) or path} grants {rights} to broad principal {principal!r}")
        elif p_low not in allowed_principals:
            issues.append(f"{os.path.basename(path) or path} grants {rights} to unexpected account {principal!r}")

    return len(issues) == 0, issues


__all__ = [
    "clear_win_acl_caches",
    "icacls_executable",
    "get_current_user_identity",
    "get_current_user_sid",
    "harden_windows_acl",
    "inspect_windows_acl",
]
