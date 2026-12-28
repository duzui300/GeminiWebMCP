"""OS service manager query and output parsing backends for Doctor.

Supports Linux ``systemd --user``, macOS ``launchd``, and Windows Scheduled Tasks.
Python 3.9+ standard library only.
"""
from __future__ import annotations

import csv
import io
import json
import os
import subprocess
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from common.win_acl import decode_process_output as _decode_process_output

from .metadata import (
    _LINUX_SYSTEMD_SERVICES,
    _MACOS_LAUNCHD_LABELS,
    _WINDOWS_SCHTASKS_NAMES,
    CheckResult,
)

# Windows Task Scheduler CIM State enum values (locale-independent)
_WINDOWS_PS_STATE_LABELS: Dict[int, str] = {
    0: "Unknown",
    1: "Disabled",
    2: "Queued",
    3: "Ready",
    4: "Running",
}
_WINDOWS_PS_HEALTHY_CODES = frozenset({3, 4})
_WINDOWS_TASK_READY_STATES = frozenset({
    "running",
    "ready",
    "正在运行",
    "就绪",
})


def parse_systemd_show_output(stdout: str) -> List[Dict[str, str]]:
    """Parse ``systemctl --user show`` key=value blocks into unit dicts."""
    units: List[Dict[str, str]] = []
    current: Dict[str, str] = {}
    for line in stdout.splitlines():
        s = line.strip()
        if not s:
            if current:
                units.append(current)
                current = {}
            continue
        if "=" in s:
            k, v = s.split("=", 1)
            current[k.strip()] = v.strip()
    if current:
        units.append(current)
    return units


def check_linux_systemd(*, lookup: Any, runner: Any) -> CheckResult:
    """Query Linux ``systemd --user`` unit status for official GeminiWebMCP services."""
    ctl = lookup("systemctl")
    if not ctl:
        return CheckResult(
            id="service_manager_status",
            status="skip",
            message="systemctl not found on PATH; skipping systemd user service check.",
        )
    try:
        proc = runner(
            [
                ctl,
                "--user",
                "show",
                "--property=Id,LoadState,ActiveState,SubState",
                *_LINUX_SYSTEMD_SERVICES,
            ],
            capture_output=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return CheckResult(
            id="service_manager_status",
            status="skip",
            message=f"Could not query systemd user services: {exc}.",
        )
    systemd_out = _decode_process_output(getattr(proc, "stdout", None))
    if proc.returncode != 0 and not systemd_out.strip():
        return CheckResult(
            id="service_manager_status",
            status="skip",
            message="systemd --user session unavailable; skipping service manager check.",
        )
    units = parse_systemd_show_output(systemd_out)
    installed = [u for u in units if u.get("LoadState", "not-found") != "not-found"]
    if not installed:
        return CheckResult(
            id="service_manager_status",
            status="skip",
            message="No GeminiWebMCP systemd user services installed.",
        )
    active = [u.get("Id", "?") for u in installed if u.get("ActiveState") == "active"]
    inactive = [
        f"{u.get('Id', '?')} ({u.get('ActiveState', '?')}/{u.get('SubState', '?')})"
        for u in installed
        if u.get("ActiveState") != "active"
    ]
    if inactive:
        return CheckResult(
            id="service_manager_status",
            status="warn",
            message=(
                f"systemd user services: {len(active)}/{len(installed)} active; "
                f"inactive: {', '.join(inactive)}."
            ),
            remediation="Inspect with `systemctl --user status gemini-web-mcp-bridge.service gemini-web-mcp-proxy.service gemini-web-mcp-admin.service`.",
        )
    return CheckResult(
        id="service_manager_status",
        status="pass",
        message=f"All {len(installed)} installed systemd user service(s) are active ({', '.join(active)}).",
    )


def parse_launchctl_list_output(
    stdout: str,
    labels: Sequence[str] = _MACOS_LAUNCHD_LABELS,
) -> Dict[str, Tuple[str, str]]:
    """Parse ``launchctl list`` rows matching official GeminiWebMCP agent labels."""
    found: Dict[str, Tuple[str, str]] = {}
    label_set = set(labels)
    for line in stdout.splitlines():
        parts = line.strip().split()
        if len(parts) >= 3 and parts[2] in label_set:
            found[parts[2]] = (parts[0], parts[1])
    return found


def check_macos_launchd(*, lookup: Any, runner: Any) -> CheckResult:
    """Query macOS ``launchctl list`` status for official GeminiWebMCP agents."""
    ctl = lookup("launchctl")
    if not ctl:
        return CheckResult(
            id="service_manager_status",
            status="skip",
            message="launchctl not found on PATH; skipping launchd service check.",
        )
    try:
        proc = runner([ctl, "list"], capture_output=True, timeout=5, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        return CheckResult(
            id="service_manager_status",
            status="skip",
            message=f"Could not query launchctl: {exc}.",
        )
    if proc.returncode != 0:
        return CheckResult(
            id="service_manager_status",
            status="skip",
            message=f"`launchctl list` exited with code {proc.returncode}; skipping launchd check.",
        )
    found = parse_launchctl_list_output(_decode_process_output(getattr(proc, "stdout", None)))
    if not found:
        return CheckResult(
            id="service_manager_status",
            status="skip",
            message="No GeminiWebMCP launchd agents loaded.",
        )
    running: List[str] = []
    not_running: List[str] = []
    for label in _MACOS_LAUNCHD_LABELS:
        if label not in found:
            continue
        pid_str, exit_code = found[label]
        if pid_str.isdigit():
            running.append(f"{label} (pid={pid_str})")
        else:
            not_running.append(f"{label} (exit={exit_code})")
    if not_running:
        return CheckResult(
            id="service_manager_status",
            status="warn",
            message=(
                f"launchd agents: {len(running)}/{len(found)} running; "
                f"stopped: {', '.join(not_running)}."
            ),
            remediation="Inspect with `launchctl list | grep com.mcp` and check service logs.",
        )
    return CheckResult(
        id="service_manager_status",
        status="pass",
        message=f"All {len(found)} loaded launchd agent(s) are running ({', '.join(running)}).",
    )


def _is_powershell_exe(path: Optional[str]) -> bool:
    return bool(path) and os.path.basename(str(path).replace("\\", "/")).lower().startswith(("powershell", "pwsh"))


def _format_windows_tasks_result(found_tasks: Mapping[str, Tuple[str, bool]]) -> CheckResult:
    if not found_tasks:
        return CheckResult(id="service_manager_status", status="skip", message="No GeminiWebMCP Windows Scheduled Tasks found.")
    healthy = [f"{t} ({found_tasks[t][0]})" for t in _WINDOWS_SCHTASKS_NAMES if t in found_tasks and found_tasks[t][1]]
    warned = [f"{t} ({found_tasks[t][0]})" for t in _WINDOWS_SCHTASKS_NAMES if t in found_tasks and not found_tasks[t][1]]
    if warned:
        return CheckResult(
            id="service_manager_status",
            status="warn",
            message=f"Windows Scheduled Tasks: {len(healthy)}/{len(found_tasks)} ready/running; issues: {', '.join(warned)}.",
            remediation="Inspect Task Scheduler or run `Get-ScheduledTask -TaskName DesktopCommanderBridge,McpAuthProxy,McpAdminGui`.",
        )
    return CheckResult(
        id="service_manager_status",
        status="pass",
        message=f"All {len(found_tasks)} Windows Scheduled Task(s) healthy ({', '.join(healthy)}).",
    )


def parse_windows_powershell_tasks(raw: str) -> Optional[Dict[str, Tuple[str, bool]]]:
    """Parse PowerShell ``Get-ScheduledTask | ConvertTo-Json`` output."""
    text = raw.strip()
    if not text:
        return {}
    try:
        parsed = json.loads(text)
    except ValueError:
        return None
    items = [parsed] if isinstance(parsed, dict) else (parsed if isinstance(parsed, list) else None)
    if items is None:
        return None
    task_set = set(_WINDOWS_SCHTASKS_NAMES)
    found: Dict[str, Tuple[str, bool]] = {}
    for item in items:
        if not isinstance(item, dict):
            continue
        tname = str(item.get("TaskName") or "").strip().lstrip("\\")
        if tname not in task_set:
            continue
        raw_state = item.get("State")
        if isinstance(raw_state, int) and not isinstance(raw_state, bool):
            found[tname] = (_WINDOWS_PS_STATE_LABELS.get(raw_state, f"State={raw_state}"), raw_state in _WINDOWS_PS_HEALTHY_CODES)
        else:
            st_str = str(raw_state or "Unknown").strip()
            found[tname] = (st_str, st_str.lower() in _WINDOWS_TASK_READY_STATES)
    return found


def _query_windows_tasks_powershell(ps_exe: str, runner: Any) -> Optional[Dict[str, Tuple[str, bool]]]:
    """Query only GeminiWebMCP scheduled tasks via locale-neutral PowerShell state codes."""
    names_arg = ",".join(f"'{n}'" for n in _WINDOWS_SCHTASKS_NAMES)
    ps_cmd = (
        f"Get-ScheduledTask -TaskName {names_arg} -ErrorAction SilentlyContinue | "
        "Select-Object TaskName,@{N='State';E={[int]$_.State}} | ConvertTo-Json -Compress"
    )
    try:
        proc = runner([ps_exe, "-NoProfile", "-NonInteractive", "-Command", ps_cmd], capture_output=True, timeout=5, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    if getattr(proc, "returncode", 1) != 0:
        return None
    return parse_windows_powershell_tasks(_decode_process_output(getattr(proc, "stdout", None)))


def _parse_schtasks_csv_into(stdout: str, found_tasks: Dict[str, Tuple[str, bool]]) -> None:
    task_set = set(_WINDOWS_SCHTASKS_NAMES)
    for row in csv.reader(io.StringIO(stdout)):
        if len(row) >= 3:
            rname = row[0].strip().lstrip("\\")
            if rname in task_set:
                rstatus = row[2].strip()
                found_tasks[rname] = (rstatus, rstatus.lower() in _WINDOWS_TASK_READY_STATES)


def check_windows_scheduled_tasks(*, lookup: Any, runner: Any) -> CheckResult:
    """Locale-independent Windows Scheduled Tasks check querying only GeminiWebMCP task names."""
    ps_exe = lookup("powershell") or lookup("pwsh")
    if _is_powershell_exe(ps_exe):
        ps_tasks = _query_windows_tasks_powershell(str(ps_exe), runner)
        if ps_tasks is not None:
            return _format_windows_tasks_result(ps_tasks)
    ctl = lookup("schtasks")
    if not ctl:
        return CheckResult(id="service_manager_status", status="skip", message="schtasks not found on PATH; skipping Windows Scheduled Tasks check.")
    found_tasks: Dict[str, Tuple[str, bool]] = {}
    any_ok, last_err = False, ""
    for tname in _WINDOWS_SCHTASKS_NAMES:
        try:
            proc = runner([ctl, "/Query", "/TN", tname, "/FO", "CSV", "/NH"], capture_output=True, timeout=5, check=False)
        except (OSError, subprocess.SubprocessError) as exc:
            last_err = str(exc)
            continue
        if getattr(proc, "returncode", 1) != 0:
            continue
        any_ok = True
        _parse_schtasks_csv_into(_decode_process_output(getattr(proc, "stdout", None)), found_tasks)
    if not any_ok and last_err:
        return CheckResult(id="service_manager_status", status="skip", message=f"Could not query Windows Scheduled Tasks: {last_err}.")
    return _format_windows_tasks_result(found_tasks)
