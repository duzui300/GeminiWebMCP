"""Loopback service health and OS service manager checks for doctor_pkg.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import csv
import io
import json
import os
import subprocess
import sys
from typing import Any, Dict, List, Mapping, Optional, Tuple

from common.child_cmd import which_executable as _which_executable
from common.net import is_loopback_host
from common.win_acl import _decode_process_output

from .metadata import (
    DEFAULT_ADMIN_HOST,
    DEFAULT_ADMIN_PORT,
    DEFAULT_BRIDGE_HOST,
    DEFAULT_BRIDGE_PORT,
    DEFAULT_LOCAL_TIMEOUT,
    DEFAULT_PROXY_HOST,
    DEFAULT_PROXY_PORT,
    DEFAULT_UPSTREAM_HOST,
    DEFAULT_UPSTREAM_PORT,
    _LINUX_SYSTEMD_SERVICES,
    _MACOS_LAUNCHD_LABELS,
    _WINDOWS_SCHTASKS_NAMES,
    CheckResult,
)
from .probes import (
    _format_http_host,
    _hosts_compatible_for_upstream,
    _is_truthy,
    _parse_port,
    _resolve_probe_host,
    http_get_local,
)

# Locale-neutral Windows Task Scheduler TASK_STATE numeric codes (MSFT_ScheduledTask).
_WINDOWS_PS_STATE_LABELS: Dict[int, str] = {
    0: "Unknown",
    1: "Disabled",
    2: "Queued",
    3: "Ready",
    4: "Running",
}
_WINDOWS_PS_HEALTHY_CODES = frozenset({3, 4})

# Fallback schtasks /FO CSV display-language state tokens (when PowerShell is unavailable).
_WINDOWS_TASK_READY_STATES = frozenset({
    "running",
    "ready",
    "正在运行",
    "就绪",
})


def check_bridge_health(
    effective_env: Mapping[str, str],
    *,
    timeout: float = DEFAULT_LOCAL_TIMEOUT,
    http_get_fn: Any = None,
) -> CheckResult:
    host = effective_env.get("MCP_BRIDGE_HOST", "").strip() or DEFAULT_BRIDGE_HOST
    port, port_err = _parse_port(effective_env.get("MCP_BRIDGE_PORT"), DEFAULT_BRIDGE_PORT)
    if port_err or port is None:
        return CheckResult(
            id="bridge_health",
            status="fail",
            message=f"Invalid MCP_BRIDGE_PORT: {port_err}.",
            remediation="Set MCP_BRIDGE_PORT to an integer between 1 and 65535 (default 8010).",
        )
    allow_remote = _is_truthy(effective_env.get("MCP_ALLOW_REMOTE"))
    probe_host, host_err = _resolve_probe_host(host, allow_remote)
    if host_err or probe_host is None:
        return CheckResult(
            id="bridge_health",
            status="fail",
            message=f"MCP_BRIDGE_HOST ({host!r}) is not a loopback address.",
            remediation=(
                "Bind the bridge to loopback only (MCP_BRIDGE_HOST=127.0.0.1), "
                "or set MCP_ALLOW_REMOTE=1 if non-loopback binding is intentional."
            ),
        )

    url = f"http://{_format_http_host(probe_host)}:{port}/healthz"
    getter = http_get_fn or http_get_local
    status, body, err = getter(url, timeout)
    if status is None:
        return CheckResult(
            id="bridge_health",
            status="fail",
            message=f"Bridge /healthz unreachable at {url}: {err}.",
            remediation=f"Start the bridge service (`python3 src/bridge.py`) and verify port {port} is listening.",
        )
    if status != 200:
        return CheckResult(
            id="bridge_health",
            status="fail",
            message=f"Bridge /healthz at {url} returned HTTP {status}.",
            remediation="Inspect bridge logs for startup or runtime errors.",
        )
    try:
        data = json.loads(body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return CheckResult(
            id="bridge_health",
            status="fail",
            message=f"Bridge /healthz at {url} returned non-JSON payload.",
            remediation=f"Verify port {port} is serving GeminiWebMCP bridge and not another process.",
        )
    if not isinstance(data, dict):
        return CheckResult(
            id="bridge_health",
            status="fail",
            message=f"Bridge /healthz at {url} returned unexpected JSON type.",
            remediation="Verify the bridge service is up to date.",
        )
    if data.get("ok") is not True:
        return CheckResult(
            id="bridge_health",
            status="fail",
            message=f"Bridge /healthz at {url} reported ok={data.get('ok')!r}.",
            remediation="Check bridge logs and MCP child server health.",
        )

    alive_workers = data.get("alive_workers", 0)
    pool_size = data.get("pool_size", 0)
    state = data.get("state")
    servers = data.get("servers")
    unhealthy_servers: List[str] = []
    server_count = 0
    if isinstance(servers, dict):
        server_count = len(servers)
        for sid, sdata in servers.items():
            if isinstance(sdata, dict) and sdata.get("enabled", True) is not False:
                if sdata.get("ok") is False:
                    unhealthy_servers.append(str(sid))

    if unhealthy_servers:
        return CheckResult(
            id="bridge_health",
            status="fail",
            message=(
                f"Bridge /healthz reports unhealthy enabled server(s): "
                f"{', '.join(unhealthy_servers)}."
            ),
            remediation="Check bridge logs for the failing MCP server(s).",
        )

    pool_note = (
        f"state={state}"
        if state
        else ("idle/lazy" if alive_workers == 0 else "active")
    )
    srv_note = f", {server_count} server(s)" if server_count else ""
    return CheckResult(
        id="bridge_health",
        status="pass",
        message=(
            f"Bridge healthy at {url} ({pool_note}, "
            f"alive_workers={alive_workers}/{pool_size}{srv_note})."
        ),
    )


def check_proxy_health(
    effective_env: Mapping[str, str],
    *,
    timeout: float = DEFAULT_LOCAL_TIMEOUT,
    http_get_fn: Any = None,
) -> CheckResult:
    host = effective_env.get("MCP_PROXY_HOST", "").strip() or DEFAULT_PROXY_HOST
    port, port_err = _parse_port(effective_env.get("MCP_PROXY_PORT"), DEFAULT_PROXY_PORT)
    if port_err or port is None:
        return CheckResult(
            id="proxy_health",
            status="fail",
            message=f"Invalid MCP_PROXY_PORT: {port_err}.",
            remediation="Set MCP_PROXY_PORT to an integer between 1 and 65535 (default 8020).",
        )
    allow_remote = _is_truthy(effective_env.get("MCP_ALLOW_REMOTE"))
    probe_host, host_err = _resolve_probe_host(host, allow_remote)
    if host_err or probe_host is None:
        return CheckResult(
            id="proxy_health",
            status="fail",
            message=f"MCP_PROXY_HOST ({host!r}) is not a loopback address.",
            remediation=(
                "Bind the auth proxy to loopback only (MCP_PROXY_HOST=127.0.0.1), "
                "or set MCP_ALLOW_REMOTE=1 if non-loopback binding is intentional."
            ),
        )

    up_host = effective_env.get("MCP_UPSTREAM_HOST", "").strip() or DEFAULT_UPSTREAM_HOST
    up_port, up_port_err = _parse_port(effective_env.get("MCP_UPSTREAM_PORT"), DEFAULT_UPSTREAM_PORT)
    bridge_host = effective_env.get("MCP_BRIDGE_HOST", "").strip() or DEFAULT_BRIDGE_HOST
    bridge_port, _ = _parse_port(effective_env.get("MCP_BRIDGE_PORT"), DEFAULT_BRIDGE_PORT)
    target_bridge_port = bridge_port if bridge_port is not None else DEFAULT_BRIDGE_PORT

    if up_port_err or up_port is None:
        return CheckResult(
            id="proxy_health",
            status="fail",
            message=f"Invalid MCP_UPSTREAM_PORT: {up_port_err}.",
            remediation=f"Set MCP_UPSTREAM_PORT to match MCP_BRIDGE_PORT ({target_bridge_port}).",
        )
    if not is_loopback_host(up_host) and not allow_remote:
        return CheckResult(
            id="proxy_health",
            status="fail",
            message=f"MCP_UPSTREAM_HOST ({up_host!r}) is not a loopback address.",
            remediation="Point MCP_UPSTREAM_HOST to loopback (127.0.0.1).",
        )

    url = f"http://{_format_http_host(probe_host)}:{port}/healthz"
    getter = http_get_fn or http_get_local
    status, body, err = getter(url, timeout)
    if status is None:
        return CheckResult(
            id="proxy_health",
            status="fail",
            message=f"Auth proxy /healthz unreachable at {url}: {err}.",
            remediation=f"Start the auth proxy service (`python3 src/server.py`) and verify port {port} is listening.",
        )
    if status != 200:
        return CheckResult(
            id="proxy_health",
            status="fail",
            message=f"Auth proxy /healthz at {url} returned HTTP {status}.",
            remediation="Inspect proxy logs for startup or host-header errors.",
        )

    body_text = body.decode("utf-8", errors="replace").strip()
    if body_text.lower() != "ok":
        return CheckResult(
            id="proxy_health",
            status="warn",
            message=f"Auth proxy /healthz at {url} returned HTTP 200 with unexpected body ({body_text[:40]!r}).",
            remediation=f"Verify port {port} is serving GeminiWebMCP src/server.py.",
        )

    if bridge_port is not None and (
        up_port != bridge_port or not _hosts_compatible_for_upstream(bridge_host, up_host)
    ):
        return CheckResult(
            id="proxy_health",
            status="warn",
            message=(
                f"Auth proxy healthy at {url}, but upstream target ({up_host}:{up_port}) "
                f"differs from configured bridge ({bridge_host}:{bridge_port})."
            ),
            remediation="Align MCP_UPSTREAM_HOST/MCP_UPSTREAM_PORT with MCP_BRIDGE_HOST/MCP_BRIDGE_PORT.",
        )

    return CheckResult(
        id="proxy_health",
        status="pass",
        message=f"Auth proxy healthy at {url} (upstream={up_host}:{up_port}).",
    )


def check_admin_health(
    effective_env: Mapping[str, str],
    *,
    timeout: float = DEFAULT_LOCAL_TIMEOUT,
    http_get_fn: Any = None,
) -> CheckResult:
    host = effective_env.get("MCP_ADMIN_HOST", "").strip() or DEFAULT_ADMIN_HOST
    port, port_err = _parse_port(effective_env.get("MCP_ADMIN_PORT"), DEFAULT_ADMIN_PORT)
    if port_err or port is None:
        return CheckResult(
            id="admin_health",
            status="fail",
            message=f"Invalid MCP_ADMIN_PORT: {port_err}.",
            remediation="Set MCP_ADMIN_PORT to an integer between 1 and 65535 (default 8030).",
        )
    if not is_loopback_host(host):
        return CheckResult(
            id="admin_health",
            status="fail",
            message=f"MCP_ADMIN_HOST ({host!r}) is not a loopback address; Admin GUI must be strictly localhost-only.",
            remediation="Set MCP_ADMIN_HOST=127.0.0.1 (never expose the Admin GUI on non-loopback interfaces).",
        )

    base = f"http://{_format_http_host(host)}:{port}"
    getter = http_get_fn or http_get_local

    # Probe /api/health first, then fall back to / if /api/health returns 401/404.
    status, _body, err = getter(f"{base}/api/health", timeout)
    if status == 200:
        return CheckResult(
            id="admin_health",
            status="pass",
            message=f"Local Admin GUI healthy at {base}/api/health.",
        )
    if status in (401, 403, 404):
        root_status, _root_body, root_err = getter(f"{base}/", timeout)
        if root_status == 200:
            return CheckResult(
                id="admin_health",
                status="pass",
                message=f"Local Admin GUI reachable at {base}/.",
            )
        if root_status is not None:
            return CheckResult(
                id="admin_health",
                status="warn",
                message=f"Local Admin GUI at {base}/ returned HTTP {root_status}.",
                remediation="Inspect admin server logs (`python3 src/admin.py`).",
            )
        err = root_err

    if status is None:
        return CheckResult(
            id="admin_health",
            status="warn",
            message=f"Local Admin GUI not running at {base} ({err}); optional service.",
            remediation="Start it with `python3 src/admin.py` if you want the local web dashboard.",
        )

    return CheckResult(
        id="admin_health",
        status="warn",
        message=f"Local Admin GUI at {base} returned unexpected HTTP {status}.",
        remediation=f"Verify port {port} is serving `src/admin.py`.",
    )


def check_service_manager_status(
    *,
    platform_name: Optional[str] = None,
    which_fn: Any = None,
    run_fn: Any = None,
) -> CheckResult:
    """Read-only check of OS service manager status for the 3 official GeminiWebMCP services."""
    plat = (platform_name or sys.platform).lower()
    lookup = which_fn or _which_executable
    runner = run_fn or subprocess.run

    if plat.startswith("linux"):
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

        units: List[Dict[str, str]] = []
        current: Dict[str, str] = {}
        for line in systemd_out.splitlines():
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

    if plat == "darwin":
        ctl = lookup("launchctl")
        if not ctl:
            return CheckResult(
                id="service_manager_status",
                status="skip",
                message="launchctl not found on PATH; skipping launchd service check.",
            )
        try:
            proc = runner(
                [ctl, "list"],
                capture_output=True,
                timeout=5,
                check=False,
            )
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
        launchctl_out = _decode_process_output(getattr(proc, "stdout", None))
        found: Dict[str, Tuple[str, str]] = {}
        label_set = set(_MACOS_LAUNCHD_LABELS)
        for line in launchctl_out.splitlines():
            parts = line.strip().split()
            if len(parts) >= 3 and parts[2] in label_set:
                found[parts[2]] = (parts[0], parts[1])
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

    if plat.startswith("win") or plat == "nt":
        return _check_windows_scheduled_tasks(lookup=lookup, runner=runner)

    return CheckResult(
        id="service_manager_status",
        status="skip",
        message=f"Unsupported platform {plat!r} for OS service manager check.",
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
    raw = _decode_process_output(getattr(proc, "stdout", None)).strip()
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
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


def _check_windows_scheduled_tasks(*, lookup: Any, runner: Any) -> CheckResult:
    """Locale-independent Windows Scheduled Tasks check querying only GeminiWebMCP task names."""
    ps_exe = lookup("powershell") or lookup("pwsh")
    if _is_powershell_exe(ps_exe):
        ps_tasks = _query_windows_tasks_powershell(str(ps_exe), runner)
        if ps_tasks is not None:
            return _format_windows_tasks_result(ps_tasks)
    ctl = lookup("schtasks")
    if not ctl:
        return CheckResult(id="service_manager_status", status="skip", message="schtasks not found on PATH; skipping Windows Scheduled Tasks check.")
    task_set = set(_WINDOWS_SCHTASKS_NAMES)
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
        for row in csv.reader(io.StringIO(_decode_process_output(getattr(proc, "stdout", None)))):
            if len(row) >= 3:
                rname = row[0].strip().lstrip("\\")
                if rname in task_set:
                    rstatus = row[2].strip()
                    found_tasks[rname] = (rstatus, rstatus.lower() in _WINDOWS_TASK_READY_STATES)
    if not any_ok and last_err:
        return CheckResult(id="service_manager_status", status="skip", message=f"Could not query Windows Scheduled Tasks: {last_err}.")
    return _format_windows_tasks_result(found_tasks)

