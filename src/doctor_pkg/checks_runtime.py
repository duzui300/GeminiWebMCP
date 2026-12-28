"""Runtime, registry, Node/npx, config directory, and secret file checks for doctor_pkg.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import json
import os
import shlex
import stat
import subprocess
import sys
from typing import Iterable, Any, List, Mapping, Optional, Sequence, Set, Tuple

import registry as mcp_registry
from common.child_cmd import which_executable as _which_executable
from common.win_acl import inspect_windows_acl as _inspect_windows_acl
from common.win_acl import _decode_process_output

from .metadata import (
    MIN_NODE_MAJOR,
    MIN_PYTHON_VERSION,
    _NODE_COMMAND_BASENAMES,
    _NODE_SCRIPT_EXTENSIONS,
    _NODE_VERSION_RE,
    _SECRET_CONFIG_FILES,
    CheckResult,
)
from .probes import _collect_store_secrets, _read_first_line

def _command_requires_node(command: str, args: Sequence[str] = ()) -> bool:
    """Return True if a server command/args appears to depend on Node.js or npx."""
    base = os.path.basename(command.strip()).lower()
    if base in _NODE_COMMAND_BASENAMES:
        return True
    if base.endswith(_NODE_SCRIPT_EXTENSIONS):
        return True
    for arg in args:
        low = str(arg).strip().lower()
        if low.endswith(_NODE_SCRIPT_EXTENSIONS) or "desktop-commander" in low:
            return True
    return False


# ---------------------------------------------------------------------------
# Individual Diagnostic Checks
# ---------------------------------------------------------------------------

def check_python_version(
    version_info: Optional[Tuple[int, ...]] = None,
) -> CheckResult:
    vi = version_info if version_info is not None else tuple(sys.version_info[:3])
    ver_str = ".".join(str(x) for x in vi[:3])
    if vi[:2] >= MIN_PYTHON_VERSION:
        return CheckResult(
            id="python_version",
            status="pass",
            message=f"Python {ver_str} meets minimum requirement (>= 3.9).",
        )
    return CheckResult(
        id="python_version",
        status="fail",
        message=f"Python {ver_str} is below the required minimum (>= 3.9).",
        remediation="Install Python 3.9 or newer and run GeminiWebMCP with that interpreter.",
    )


def check_registry_validity(
    conf_dir: str,
    effective_env: Mapping[str, str],
    known_secrets: Set[str],
) -> Tuple[CheckResult, Optional[Any]]:
    """Validate mcp_servers.json via src/registry.py if present, or report fallback mode."""
    reg_override = effective_env.get("MCP_REGISTRY_FILE", "").strip()
    reg_path = (
        os.path.expanduser(reg_override)
        if reg_override
        else os.path.join(conf_dir, "mcp_servers.json")
    )

    if not os.path.exists(reg_path):
        child_cmd = effective_env.get("MCP_CHILD_CMD", "").strip()
        mode_note = "custom MCP_CHILD_CMD" if child_cmd else "default Desktop Commander fallback"
        return (
            CheckResult(
                id="registry_validity",
                status="pass",
                message=f"Registry file not present ({reg_path}); using backwards-compatible {mode_note}.",
            ),
            None,
        )

    if not os.path.isfile(reg_path):
        return (
            CheckResult(
                id="registry_validity",
                status="fail",
                message=f"Registry path exists but is not a regular file: {reg_path}",
                remediation="Replace the registry path with a valid mcp_servers.json file.",
            ),
            None,
        )

    # Pre-scan raw env values only for defensive redaction (never logged).
    try:
        with open(reg_path, "r", encoding="utf-8") as f:
            raw_obj = json.load(f)
        if isinstance(raw_obj, dict) and isinstance(raw_obj.get("servers"), dict):
            for srv in raw_obj["servers"].values():
                if isinstance(srv, dict) and isinstance(srv.get("env"), dict):
                    for v in srv["env"].values():
                        if isinstance(v, str) and len(v) >= 4:
                            known_secrets.add(v)
    except Exception:
        pass

    if mcp_registry is not None:
        try:
            reg = mcp_registry.ServerRegistry(path=reg_path, env=effective_env)
            snapshot = reg.load()
            for spec in snapshot.list_servers():
                for v in spec.env.values():
                    if isinstance(v, str) and len(v) >= 4:
                        known_secrets.add(v)
            total = len(snapshot.servers)
            enabled_specs = snapshot.list_enabled_servers()
            enabled = len(enabled_specs)
            preflight_issues: List[str] = []
            for spec in enabled_specs:
                warnings = mcp_registry.preflight_server_spec(
                    spec.id,
                    spec.command,
                    cwd=spec.cwd,
                    env=spec.env,
                )
                for warn in warnings:
                    code = str(warn.get("code", ""))
                    if code in ("command_not_found", "command_unlaunchable_ps1", "cwd_not_found"):
                        msg = str(warn.get("message", "")).strip()
                        preflight_issues.append(f"[{code}] {msg}")
            if preflight_issues:
                return (
                    CheckResult(
                        id="registry_validity",
                        status="fail",
                        message=(
                            f"Registry loaded ({reg_path}), but enabled server preflight failed: "
                            + "; ".join(preflight_issues)
                            + "."
                        ),
                        remediation=(
                            "Install missing server executables, fix invalid cwd paths, "
                            "or disable unused servers in mcp_servers.json."
                        ),
                    ),
                    snapshot,
                )
            return (
                CheckResult(
                    id="registry_validity",
                    status="pass",
                    message=(
                        f"Registry valid ({reg_path}): {enabled}/{total} server(s) enabled, "
                        f"default={snapshot.default_server!r}."
                    ),
                ),
                snapshot,
            )
        except mcp_registry.RegistryCorruptError as exc:
            return (
                CheckResult(
                    id="registry_validity",
                    status="fail",
                    message=f"Registry file is corrupt or unreadable: {exc}",
                    remediation=f"Fix JSON syntax or permissions on {reg_path}.",
                ),
                None,
            )
        except mcp_registry.RegistryValidationError as exc:
            first_err = exc.errors[0] if getattr(exc, "errors", None) else str(exc)
            extra = (
                f" (+{len(exc.errors) - 1} more)"
                if getattr(exc, "errors", None) and len(exc.errors) > 1
                else ""
            )
            return (
                CheckResult(
                    id="registry_validity",
                    status="fail",
                    message=f"Registry schema validation failed: {first_err}{extra}",
                    remediation=f"Validate {reg_path} with `python3 src/registry.py validate`.",
                ),
                None,
            )
        except Exception as exc:
            return (
                CheckResult(
                    id="registry_validity",
                    status="fail",
                    message=f"Unexpected error validating registry: {exc}",
                    remediation=f"Inspect {reg_path} and fix any schema or format issues.",
                ),
                None,
            )

    # Fallback stdlib JSON check if registry module could not be imported.
    try:
        with open(reg_path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except json.JSONDecodeError as exc:
        return (
            CheckResult(
                id="registry_validity",
                status="fail",
                message=f"Invalid JSON in {reg_path} at line {exc.lineno}, column {exc.colno}.",
                remediation=f"Fix JSON syntax in {reg_path}.",
            ),
            None,
        )
    except (OSError, UnicodeDecodeError) as exc:
        return (
            CheckResult(
                id="registry_validity",
                status="fail",
                message=f"Cannot read registry file {reg_path}: {exc}",
                remediation=f"Check file permissions and UTF-8 encoding on {reg_path}.",
            ),
            None,
        )
    if not isinstance(data, dict) or not isinstance(data.get("servers"), dict):
        return (
            CheckResult(
                id="registry_validity",
                status="fail",
                message=f"Registry {reg_path} must be a JSON object with a 'servers' mapping.",
                remediation=f"Fix the structure of {reg_path}.",
            ),
            None,
        )
    return (
        CheckResult(
            id="registry_validity",
            status="pass",
            message=f"Registry JSON parsed ({reg_path}): {len(data['servers'])} server(s) defined.",
        ),
        data,
    )


def _needs_node_prerequisite(
    snapshot: Optional[Any],
    effective_env: Mapping[str, str],
) -> Tuple[bool, str]:
    """Determine whether configured MCP servers require Node.js / npx."""
    if snapshot is not None and hasattr(snapshot, "list_enabled_servers"):
        enabled = snapshot.list_enabled_servers()
        if not enabled:
            return False, "no enabled servers in registry"
        node_servers = [
            spec.id
            for spec in enabled
            if _command_requires_node(spec.command, spec.args)
        ]
        if node_servers:
            return True, f"Node/npx servers configured: {', '.join(node_servers)}"
        return False, "only non-Node MCP servers are configured in mcp_servers.json"

    if isinstance(snapshot, dict) and isinstance(snapshot.get("servers"), dict):
        node_servers = []
        enabled_count = 0
        for sid, srv in snapshot["servers"].items():
            if not isinstance(srv, dict):
                continue
            if srv.get("enabled", True) is False:
                continue
            enabled_count += 1
            cmd = str(srv.get("command", ""))
            raw_args = srv.get("args")
            args_seq: List[str] = [str(a) for a in raw_args] if isinstance(raw_args, list) else []
            if _command_requires_node(cmd, args_seq):
                node_servers.append(str(sid))
        if enabled_count == 0:
            return False, "no enabled servers in registry"
        if node_servers:
            return True, f"Node/npx servers configured: {', '.join(node_servers)}"
        return False, "only non-Node MCP servers are configured in mcp_servers.json"

    child_cmd = effective_env.get("MCP_CHILD_CMD", "").strip()
    if child_cmd:
        try:
            parts = shlex.split(child_cmd, posix=(os.name != "nt"))
        except ValueError:
            parts = child_cmd.split()
        if parts and _command_requires_node(parts[0], parts[1:]):
            return True, f"MCP_CHILD_CMD uses Node/npx ({os.path.basename(parts[0])})"
        if parts:
            return False, f"custom non-Node MCP_CHILD_CMD configured ({os.path.basename(parts[0])})"

    return True, "default Desktop Commander MCP server requires Node.js and npx"


def check_node_npx(
    snapshot: Optional[Any],
    effective_env: Mapping[str, str],
    *,
    which_fn: Any = None,
    run_fn: Any = None,
) -> CheckResult:
    required, reason = _needs_node_prerequisite(snapshot, effective_env)
    if not required:
        return CheckResult(
            id="node_npx_prerequisite",
            status="skip",
            message=f"Node.js/npx check skipped: {reason}.",
        )

    lookup = which_fn or _which_executable
    runner = run_fn or subprocess.run

    node_bin = lookup("node")
    npx_bin = lookup("npx")

    if not node_bin:
        return CheckResult(
            id="node_npx_prerequisite",
            status="fail",
            message=f"Node.js not found on PATH ({reason}).",
            remediation="Install Node.js >= 20 (which includes npx) and ensure it is on PATH.",
        )

    try:
        proc = runner(
            [node_bin, "--version"],
            capture_output=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return CheckResult(
            id="node_npx_prerequisite",
            status="fail",
            message=f"Failed to execute `node --version`: {exc}",
            remediation="Verify your Node.js installation is executable and >= 20.",
        )

    node_stdout = _decode_process_output(getattr(proc, "stdout", None))
    node_stderr = _decode_process_output(getattr(proc, "stderr", None))
    raw_ver = (node_stdout or node_stderr).strip()
    m = _NODE_VERSION_RE.search(raw_ver)
    if proc.returncode != 0 or not m:
        return CheckResult(
            id="node_npx_prerequisite",
            status="fail",
            message=f"Could not parse Node.js version from `node --version` output ({raw_ver!r}).",
            remediation="Reinstall Node.js >= 20 and verify `node --version` succeeds.",
        )

    major = int(m.group(1))
    ver_str = f"v{m.group(1)}.{m.group(2)}.{m.group(3)}"
    if major < MIN_NODE_MAJOR:
        return CheckResult(
            id="node_npx_prerequisite",
            status="fail",
            message=f"Node.js {ver_str} is below required minimum (>= v{MIN_NODE_MAJOR}).",
            remediation=f"Upgrade Node.js to v{MIN_NODE_MAJOR} or newer.",
        )

    if not npx_bin:
        return CheckResult(
            id="node_npx_prerequisite",
            status="fail",
            message=f"Node.js {ver_str} found, but `npx` is missing from PATH ({reason}).",
            remediation="Install npm/npx alongside Node.js >= 20 and ensure `npx` is on PATH.",
        )

    return CheckResult(
        id="node_npx_prerequisite",
        status="pass",
        message=f"Node.js {ver_str} and npx are available ({reason}).",
    )


def check_config_dir_hygiene(
    conf_dir: str,
    *,
    is_windows: Optional[bool] = None,
    run_fn: Any = None,
) -> CheckResult:
    win = (os.name == "nt") if is_windows is None else is_windows
    if not os.path.exists(conf_dir):
        return CheckResult(
            id="config_dir_hygiene",
            status="fail",
            message=f"Config directory does not exist: {conf_dir}",
            remediation=f"Create {conf_dir} (mode 0700 on POSIX) or start the services to initialize it.",
        )
    if not os.path.isdir(conf_dir):
        return CheckResult(
            id="config_dir_hygiene",
            status="fail",
            message=f"Config path is not a directory: {conf_dir}",
            remediation=f"Point MCP_PROXY_CONF (or --conf-dir) to a valid directory.",
        )

    if win:
        win_issues: List[str] = []
        checked_win: List[str] = []

        dir_ok, dir_findings = _inspect_windows_acl(conf_dir, run_fn=run_fn)
        if not dir_ok:
            win_issues.append(f"directory {conf_dir}: {'; '.join(dir_findings)}")

        for fname in _SECRET_CONFIG_FILES:
            fpath = os.path.join(conf_dir, fname)
            if not os.path.exists(fpath):
                continue
            checked_win.append(fname)
            f_ok, f_findings = _inspect_windows_acl(fpath, run_fn=run_fn)
            if not f_ok:
                win_issues.append(f"{fname}: {'; '.join(f_findings)}")

        if win_issues:
            return CheckResult(
                id="config_dir_hygiene",
                status="fail",
                message="Windows NTFS ACL hygiene issues: " + "; ".join(win_issues) + ".",
                remediation=(
                    f'Harden NTFS ACLs with `icacls "{conf_dir}" /inheritance:r '
                    f'/grant:r "%USERNAME%:(OI)(CI)F"` and remove broad local principals '
                    "(Everyone, Users, Authenticated Users, Guests) from secret files."
                ),
            )

        files_desc = ", ".join(checked_win) if checked_win else "no secret files present yet"
        return CheckResult(
            id="config_dir_hygiene",
            status="pass",
            message=f"Windows NTFS ACLs verified for {conf_dir} ({files_desc}).",
        )

    issues: List[str] = []
    try:
        dir_mode = stat.S_IMODE(os.stat(conf_dir).st_mode)
        if dir_mode != 0o700:
            issues.append(f"directory {conf_dir} has mode {oct(dir_mode)} (expected 0o700)")
    except OSError as exc:
        issues.append(f"cannot stat {conf_dir}: {exc}")

    checked_files: List[str] = []
    for fname in _SECRET_CONFIG_FILES:
        fpath = os.path.join(conf_dir, fname)
        if not os.path.exists(fpath):
            continue
        checked_files.append(fname)
        try:
            fmode = stat.S_IMODE(os.stat(fpath).st_mode)
            if fmode & 0o077:
                issues.append(f"{fname} has mode {oct(fmode)} (expected 0o600)")
        except OSError as exc:
            issues.append(f"cannot stat {fname}: {exc}")

    if issues:
        return CheckResult(
            id="config_dir_hygiene",
            status="fail",
            message="Config permission hygiene issues: " + "; ".join(issues) + ".",
            remediation=(
                f"Run `chmod 700 {shlex.quote(conf_dir)}` and `chmod 600` on secret/config files "
                "(owner_code, bridge_token, master_bearer, cookie_secret, store.json, mcp_servers.json)."
            ),
        )

    files_desc = ", ".join(checked_files) if checked_files else "no secret files present yet"
    return CheckResult(
        id="config_dir_hygiene",
        status="pass",
        message=f"Config directory {conf_dir} has mode 0o700 and checked files are 0o600 ({files_desc}).",
    )


def check_secret_files_presence(
    conf_dir: str,
    effective_env: Mapping[str, str],
    known_secrets: Set[str],
    *,
    env_file_secret_keys: Iterable[str] = (),
) -> CheckResult:
    issues: List[str] = []
    notes: List[str] = []
    env_secret_key_set = set(env_file_secret_keys)

    # 1. bridge_token (process env, <conf_dir>/env, or bridge_token file)
    env_bridge_tok = effective_env.get("MCP_BRIDGE_TOKEN", "").strip()
    bridge_tok_file = (
        effective_env.get("MCP_BRIDGE_TOKEN_FILE", "").strip()
        or os.path.join(conf_dir, "bridge_token")
    )
    if env_bridge_tok:
        known_secrets.add(env_bridge_tok)
        notes.append("bridge_token=env")
    elif "MCP_BRIDGE_TOKEN" in env_secret_key_set:
        notes.append("bridge_token=env_file")
    else:
        bt_val = _read_first_line(bridge_tok_file)
        if bt_val:
            known_secrets.add(bt_val)
            notes.append("bridge_token=ok")
        elif os.path.exists(bridge_tok_file):
            issues.append(f"bridge_token file is empty ({bridge_tok_file})")
        else:
            issues.append(f"bridge_token is missing ({bridge_tok_file})")

    # 2. owner_code
    owner_code_file = os.path.join(conf_dir, "owner_code")
    oc_val = _read_first_line(owner_code_file)
    if oc_val:
        known_secrets.add(oc_val)
        notes.append("owner_code=ok")
    elif os.path.exists(owner_code_file):
        issues.append(f"owner_code file is empty ({owner_code_file})")
    else:
        issues.append(f"owner_code is missing ({owner_code_file})")

    # Collect master_bearer & cookie_secret solely for defensive redaction.
    for extra_name in ("master_bearer", "cookie_secret"):
        extra_val = _read_first_line(os.path.join(conf_dir, extra_name))
        if extra_val:
            known_secrets.add(extra_val)

    # 3. store.json (optional, but must be valid JSON object if present)
    store_file = os.path.join(conf_dir, "store.json")
    if os.path.exists(store_file):
        try:
            with open(store_file, "r", encoding="utf-8") as f:
                store_data = json.load(f)
            if not isinstance(store_data, dict):
                issues.append(f"store.json root must be a JSON object ({store_file})")
            else:
                _collect_store_secrets(store_data, known_secrets)
                notes.append("store.json=valid")
        except json.JSONDecodeError as exc:
            issues.append(
                f"store.json is invalid JSON at line {exc.lineno}, column {exc.colno}"
            )
        except (OSError, UnicodeDecodeError) as exc:
            issues.append(f"store.json is unreadable: {exc}")
    else:
        notes.append("store.json=absent")

    if issues:
        return CheckResult(
            id="secret_files_presence",
            status="fail",
            message="Secret/state file issues: " + "; ".join(issues) + ".",
            remediation=(
                "Start the bridge and auth proxy once to generate missing secret files, "
                "or repair corrupt store.json."
            ),
        )

    return CheckResult(
        id="secret_files_presence",
        status="pass",
        message="Required secrets and state files look healthy (" + ", ".join(notes) + ").",
    )

