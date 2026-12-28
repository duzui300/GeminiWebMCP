"""Shared stdlib Windows NTFS ACL hardening and inspection helpers via icacls.exe.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import ctypes
import os
import re
import subprocess
import threading
from typing import Any, Callable, Dict, List, Mapping, Optional, Set, Tuple

_SID_RE = re.compile(r"S-1-[0-9-]+")
_ICACLS_RIGHTS_RE = re.compile(r"\A(?:\([^)]+\))+\Z")
_SDDL_ACE_RE = re.compile(r"\(([^()]+)\)")

_BROAD_SIDS = frozenset({
    "s-1-1-0",       # Everyone / World
    "s-1-5-7",       # Anonymous Logon
    "s-1-5-11",      # Authenticated Users
    "s-1-5-32-545",  # BUILTIN\Users
    "s-1-5-32-546",  # BUILTIN\Guests
})

_ALLOWED_SYSTEM_SIDS = frozenset({
    "s-1-5-18",      # NT AUTHORITY\SYSTEM
    "s-1-5-32-544",  # BUILTIN\Administrators
    "s-1-3-0",       # CREATOR OWNER
    "s-1-3-4",       # OWNER RIGHTS
})

_BROAD_SDDL_TRUSTEES = frozenset({"lg"})    # Local Guest (RID 501)
_ALLOWED_SDDL_TRUSTEES = frozenset({"la"})  # Local Administrator (RID 500)

_SDDL_TRUSTEE_TO_SID: Dict[str, str] = {
    "WD": "S-1-1-0",
    "AN": "S-1-5-7",
    "AU": "S-1-5-11",
    "BU": "S-1-5-32-545",
    "BG": "S-1-5-32-546",
    "SY": "S-1-5-18",
    "BA": "S-1-5-32-544",
    "CO": "S-1-3-0",
    "OW": "S-1-3-4",
}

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
    "*s-1-5-7",
    "s-1-5-7",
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
_CACHED_LOCALIZED_SIDS: Optional[Dict[str, str]] = None
_HARDENED_DIRS: Set[str] = set()


def clear_win_acl_caches() -> None:
    """Clear cached current-user SID, localized SID map, and hardened directory set (for tests)."""
    global _CACHED_USER_SID, _CACHED_USER_ACCOUNT, _CACHED_LOCALIZED_SIDS
    with _CACHE_LOCK:
        _CACHED_USER_SID = None
        _CACHED_USER_ACCOUNT = None
        _CACHED_LOCALIZED_SIDS = None
        _HARDENED_DIRS.clear()


def icacls_executable() -> str:
    """Return the absolute path to SystemRoot\\System32\\icacls.exe."""
    sys_root = os.environ.get("SystemRoot", "").strip() or r"C:\Windows"
    return os.path.join(sys_root, "System32", "icacls.exe")


def _whoami_executable() -> str:
    sys_root = os.environ.get("SystemRoot", "").strip() or r"C:\Windows"
    return os.path.join(sys_root, "System32", "whoami.exe")


def decode_process_output(value: Any) -> str:
    """Decode console-tool output safely regardless of Python UTF-8 mode.

    Windows launchers set ``PYTHONUTF8=1``, which makes ``subprocess.run(text=True)``
    decode output as UTF-8. Localized tools such as ``icacls`` emit ANSI-codepage
    bytes (``mbcs`` on Windows), raising UnicodeDecodeError in the reader thread and
    leaving stdout empty. Capture bytes and decode with the native codepage instead.
    """
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, (bytes, bytearray)):
        data = bytes(value)
        native = "mbcs" if os.name == "nt" else "utf-8"
        encodings = ("utf-8", native, "gbk", "oem") if os.name == "nt" else ("utf-8", "gbk", "latin-1")
        for enc in encodings:
            try:
                return data.decode(enc)
            except (UnicodeDecodeError, LookupError):
                continue
        return data.decode(native, errors="replace")
    return str(value)


_decode_process_output = decode_process_output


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
    """Extract ``(principal, rights)`` tuples from ``icacls <path>`` output (locale-neutral)."""
    entries: List[Tuple[str, str]] = []
    norm_target = target_path.strip().rstrip("\\/")
    norm_prefix = norm_target.replace("/", "\\")
    base_name = norm_prefix.rsplit("\\", 1)[-1] if norm_prefix else ""
    for raw_line in (stdout or "").splitlines():
        line = raw_line.rstrip()
        if not line.strip():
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
        # Require parenthesized icacls permission flags (e.g. (OI)(CI)(F)),
        # skipping localized summary lines in any OS display language.
        if principal and rights and _ICACLS_RIGHTS_RE.match(rights):
            entries.append((principal, rights))
    return entries


def parse_sddl_dacl(sddl: str) -> List[Tuple[str, str, str]]:
    """Parse DACL ACEs from an SDDL string into ``(ace_type, rights, normalized_sid)`` tuples."""
    if not sddl:
        return []
    idx = sddl.find("D:")
    if idx == -1:
        return []
    dacl_part = sddl[idx + 2:]
    sacl_idx = dacl_part.find("S:")
    if sacl_idx != -1:
        dacl_part = dacl_part[:sacl_idx]
    aces: List[Tuple[str, str, str]] = []
    for match in _SDDL_ACE_RE.finditer(dacl_part):
        fields = match.group(1).split(";")
        if len(fields) < 6:
            continue
        ace_type = fields[0].strip().upper()
        rights = fields[2].strip()
        trustee = fields[5].strip()
        if not ace_type or not trustee:
            continue
        sid = _SDDL_TRUSTEE_TO_SID.get(trustee.upper(), trustee)
        aces.append((ace_type, rights, sid))
    return aces


def inspect_sddl_acl(
    sddl: str,
    path: str,
    *,
    current_sid: Optional[str] = None,
) -> Tuple[bool, List[str]]:
    """Evaluate a Windows SDDL DACL purely via well-known and user SIDs (locale-independent)."""
    aces = parse_sddl_dacl(sddl)
    if not aces:
        return False, [f"SDDL returned no parseable ACL entries for {path}"]

    allowed_sids: Set[str] = set(_ALLOWED_SYSTEM_SIDS) | _ALLOWED_SDDL_TRUSTEES
    if current_sid:
        allowed_sids.add(current_sid.strip().lower())

    issues: List[str] = []
    label = os.path.basename(path) or path
    for ace_type, rights, sid in aces:
        # Ignore DENY ACEs (D / OD / XD) when flagging overly broad grants.
        if ace_type in ("D", "OD", "XD"):
            continue
        if ace_type not in ("A", "OA", "XA"):
            continue
        sid_low = sid.strip().lower()
        if sid_low in _BROAD_SIDS or sid_low in _BROAD_SDDL_TRUSTEES:
            issues.append(f"{label} grants {rights or 'access'} to broad principal {sid!r}")
        elif sid_low not in allowed_sids:
            issues.append(f"{label} grants {rights or 'access'} to unexpected account {sid!r}")
    return len(issues) == 0, issues


def _read_windows_sddl(path: str) -> Optional[str]:
    """Read the DACL SDDL string for *path* via Win32 advapi32 (locale-independent, Windows only)."""
    if os.name != "nt":
        return None
    windll = getattr(ctypes, "windll", None)
    if windll is None:
        return None
    try:
        from ctypes import wintypes

        advapi32 = windll.advapi32
        kernel32 = windll.kernel32
        advapi32.GetNamedSecurityInfoW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        advapi32.GetNamedSecurityInfoW.restype = wintypes.DWORD
        advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [
            ctypes.c_void_p,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(wintypes.DWORD),
        ]
        advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW.restype = wintypes.BOOL
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        kernel32.LocalFree.restype = ctypes.c_void_p

        sd_ptr = ctypes.c_void_p()
        rc = advapi32.GetNamedSecurityInfoW(
            path,
            1,  # SE_FILE_OBJECT
            0x00000004,  # DACL_SECURITY_INFORMATION
            None,
            None,
            None,
            None,
            ctypes.byref(sd_ptr),
        )
        if rc != 0 or not sd_ptr.value:
            return None
        try:
            str_ptr = ctypes.c_void_p()
            str_len = wintypes.DWORD(0)
            ok = advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd_ptr,
                1,  # SDDL_REVISION_1
                0x00000004,  # DACL_SECURITY_INFORMATION
                ctypes.byref(str_ptr),
                ctypes.byref(str_len),
            )
            if not ok or not str_ptr.value:
                return None
            try:
                return ctypes.wstring_at(str_ptr.value)
            finally:
                kernel32.LocalFree(str_ptr)
        finally:
            kernel32.LocalFree(sd_ptr)
    except Exception:
        return None


def _resolve_localized_well_known_sids() -> Dict[str, str]:
    """Map localized Windows account names for well-known SIDs to lowercase SID strings."""
    global _CACHED_LOCALIZED_SIDS
    if os.name != "nt":
        return {}
    with _CACHE_LOCK:
        if _CACHED_LOCALIZED_SIDS is not None:
            return dict(_CACHED_LOCALIZED_SIDS)
    windll = getattr(ctypes, "windll", None)
    if windll is None:
        return {}
    mapping: Dict[str, str] = {}
    try:
        from ctypes import wintypes

        advapi32 = windll.advapi32
        kernel32 = windll.kernel32
        advapi32.ConvertStringSidToSidW.argtypes = [
            wintypes.LPCWSTR,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        advapi32.ConvertStringSidToSidW.restype = wintypes.BOOL
        advapi32.LookupAccountSidW.argtypes = [
            wintypes.LPCWSTR,
            ctypes.c_void_p,
            wintypes.LPWSTR,
            ctypes.POINTER(wintypes.DWORD),
            wintypes.LPWSTR,
            ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(wintypes.DWORD),
        ]
        advapi32.LookupAccountSidW.restype = wintypes.BOOL
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]

        for sid_low in sorted(_BROAD_SIDS | _ALLOWED_SYSTEM_SIDS):
            sid_ptr = ctypes.c_void_p()
            if not advapi32.ConvertStringSidToSidW(sid_low.upper(), ctypes.byref(sid_ptr)):
                continue
            try:
                name_len = wintypes.DWORD(256)
                dom_len = wintypes.DWORD(256)
                name_buf = ctypes.create_unicode_buffer(256)
                dom_buf = ctypes.create_unicode_buffer(256)
                sid_use = wintypes.DWORD(0)
                if advapi32.LookupAccountSidW(
                    None,
                    sid_ptr,
                    name_buf,
                    ctypes.byref(name_len),
                    dom_buf,
                    ctypes.byref(dom_len),
                    ctypes.byref(sid_use),
                ):
                    name = name_buf.value.strip().lower()
                    dom = dom_buf.value.strip().lower()
                    if name:
                        mapping[name] = sid_low
                        if dom:
                            mapping[f"{dom}\\{name}"] = sid_low
            finally:
                kernel32.LocalFree(sid_ptr)
    except Exception:
        return {}
    with _CACHE_LOCK:
        _CACHED_LOCALIZED_SIDS = dict(mapping)
    return mapping


def inspect_windows_acl(
    path: str,
    *,
    run_fn: Optional[Callable[..., Any]] = None,
    current_sid: Optional[str] = None,
    current_account: Optional[str] = None,
    localized_sid_map: Optional[Mapping[str, str]] = None,
) -> Tuple[bool, List[str]]:
    """Inspect NTFS ACLs on *path* via locale-independent Win32 SDDL or ``icacls.exe``.

    Returns ``(ok, issues)``.
    """
    abs_path = os.path.abspath(path)
    acct = current_account
    sid = current_sid

    # On live Windows without an injected subprocess runner, inspect the DACL via
    # Win32 SDDL (pure well-known/user SIDs — 100% locale-independent, no subprocesses).
    if os.name == "nt" and run_fn is None:
        if sid is None:
            acct, sid = get_current_user_identity()
        sddl = _read_windows_sddl(abs_path)
        if sddl is not None:
            return inspect_sddl_acl(sddl, path, current_sid=sid)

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

    sid_lookup: Dict[str, str] = (
        {str(k).strip().lower(): str(v).strip().lower() for k, v in localized_sid_map.items()}
        if localized_sid_map is not None
        else _resolve_localized_well_known_sids()
    )

    entries = _extract_icacls_principals(stdout_text, abs_path)
    if not entries:
        return False, [f"icacls returned no parseable ACL entries for {path}"]

    issues: List[str] = []
    label = os.path.basename(path) or path
    for principal, rights in entries:
        # Ignore DENY entries (e.g. (DENY)(...)) when flagging overly broad grants.
        if "(deny)" in rights.lower():
            continue
        p_low = principal.strip().lower()
        mapped_sid = sid_lookup.get(p_low)
        if mapped_sid is None and "\\" in p_low:
            mapped_sid = sid_lookup.get(p_low.split("\\", 1)[1])
        if mapped_sid is not None:
            if mapped_sid in _BROAD_SIDS:
                issues.append(f"{label} grants {rights} to broad principal {principal!r}")
            elif mapped_sid not in _ALLOWED_SYSTEM_SIDS and mapped_sid != (sid or "").strip().lower():
                issues.append(f"{label} grants {rights} to unexpected account {principal!r}")
            continue
        if p_low in _BROAD_PRINCIPALS:
            issues.append(f"{label} grants {rights} to broad principal {principal!r}")
        elif p_low not in allowed_principals:
            issues.append(f"{label} grants {rights} to unexpected account {principal!r}")

    return len(issues) == 0, issues


__all__ = [
    "clear_win_acl_caches",
    "icacls_executable",
    "get_current_user_identity",
    "get_current_user_sid",
    "harden_windows_acl",
    "parse_sddl_dacl",
    "inspect_sddl_acl",
    "inspect_windows_acl",
]
