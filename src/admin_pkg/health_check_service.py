"""One-click connection health check and safe repair actions for Admin."""

from __future__ import annotations

import threading
import time
import urllib.error
import urllib.request
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from common.config_source import normalize_public_host

from . import home_service, mcp_tester, settings_service
from .servers_serializers import BridgeCaller

ProxyCaller = BridgeCaller
ProbeFn = Callable[[str], Tuple[int, Mapping[str, Any]]]
HttpsProbeFn = Callable[[str, float], Tuple[bool, str]]


def _default_https_probe(url: str, timeout: float) -> Tuple[bool, str]:
    """Probe a public HTTPS health endpoint, bounded in time and bytes."""
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "GeminiWebMCP-Doctor/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (strict hostname)
            body = resp.read(128).decode("utf-8", errors="replace").strip()
            ok = 200 <= int(getattr(resp, "status", 0)) < 300
            return ok, ("HTTPS reachable" if ok else f"HTTP {getattr(resp, 'status', '?')} {body[:60]}")
    except urllib.error.HTTPError as exc:
        return False, f"Public endpoint returned HTTP {exc.code}"
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return False, f"Public HTTPS unreachable: {exc}"


def _default_probe_factory(
    *,
    bridge_port: int,
    proxy_port: int,
    bridge_token: str,
    master_bearer: str,
    known_secrets: Sequence[str],
) -> ProbeFn:
    def _probe(server_id: str) -> Tuple[int, Mapping[str, Any]]:
        return mcp_tester.run_mcp_test(
            {"target": "bridge", "server_id": server_id},
            bridge_port=bridge_port,
            proxy_port=proxy_port,
            bridge_token=bridge_token,
            master_bearer=master_bearer,
            known_secrets=known_secrets,
        )
    return _probe


def _probe_server(
    entry: Mapping[str, Any],
    probe_fn: ProbeFn,
    probe_cache: Dict[str, Dict[str, Any]],
) -> Tuple[bool, int, str]:
    """Run one MCP smoke probe, update the cache, and return (ok, tool_count, hint)."""
    sid = str(entry.get("id") or "")
    status, data = probe_fn(sid)
    payload = data if isinstance(data, dict) else {}
    raw_tools = payload.get("tools")
    tools: List[Any] = raw_tools if isinstance(raw_tools, list) else []
    tool_count = len(tools)
    ok = status == 200 and payload.get("ok") is True
    hint = ""
    if not ok:
        hint = str(payload.get("hint") or payload.get("detail") or payload.get("error") or "")
        if not hint:
            for step in payload.get("steps") or []:
                if isinstance(step, dict) and not step.get("ok"):
                    hint = str(step.get("hint") or step.get("error") or "")
                    break
        hint = hint or f"MCP probe failed (HTTP {status})"
    probe_cache[sid] = {
        "ok": ok,
        "tool_count": tool_count if ok else None,
        "hint": hint,
        "at": int(time.time()),
    }
    return ok, tool_count, hint


def _https_check_url(host: str) -> str:
    clean = normalize_public_host(host)
    return "https://" + clean + "/healthz"


def _check_local_services(
    bridge_ok: bool,
    proxy_ok: bool,
    bridge_port: int,
    proxy_port: int,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    checks: List[Dict[str, Any]] = [
        {
            "id": "bridge", "label": "Local Bridge process", "ok": bridge_ok, "skipped": False,
            "detail": "127.0.0.1:" + str(bridge_port) + (" running" if bridge_ok else " not running or unreachable"),
        },
        {
            "id": "proxy", "label": "Local OAuth proxy", "ok": proxy_ok, "skipped": False,
            "detail": "127.0.0.1:" + str(proxy_port) + (" running" if proxy_ok else " not running or unreachable"),
        },
    ]
    issues: List[Dict[str, Any]] = []
    if not bridge_ok:
        issues.append({
            "code": "bridge_down", "severity": "error", "title": "Local Bridge service is not running",
            "detail": "Run `python3 src/launch.py` (or `python3 src/bridge.py`) in a terminal to start local services.",
        })
    if not proxy_ok:
        issues.append({
            "code": "proxy_down", "severity": "error", "title": "Local OAuth proxy is not running",
            "detail": "Run `python3 src/launch.py` (or `python3 src/server.py`) in a terminal to start local services.",
        })
    return checks, issues


def _check_public_https(
    home: Mapping[str, Any],
    proxy_port: int,
    https_probe_fn: Optional[HttpsProbeFn],
    https_timeout: float,
) -> Tuple[Dict[str, Any], Optional[Dict[str, Any]], str, str]:
    host_source = str(home.get("public_host_source") or "unset")
    effective_host = str(home.get("public_host") or home.get("detected_public_host") or "")
    if host_source == "configured" and effective_host:
        probe_https = https_probe_fn or _default_https_probe
        try:
            https_ok, https_detail = probe_https(_https_check_url(effective_host), https_timeout)
        except Exception as exc:
            https_ok, https_detail = False, f"Public HTTPS check failed: {exc}"
        check = {
            "id": "public_https", "label": "Public HTTPS reachability", "ok": bool(https_ok),
            "skipped": False, "detail": https_detail,
        }
        issue = None if https_ok else {
            "code": "public_https_unreachable", "severity": "error",
            "title": "Public HTTPS is not reachable yet",
            "detail": (
                f"The /healthz check for {effective_host} failed. {https_detail} "
                f"Verify Tailscale Funnel or your reverse proxy forwards only to port {proxy_port}."
            ),
        }
        return check, issue, host_source, effective_host
    if host_source == "tailscale_detected" and effective_host:
        return (
            {
                "id": "public_https", "label": "Public HTTPS reachability", "ok": False, "skipped": True,
                "detail": f"Detected Tailscale hostname {effective_host}; it is not saved yet",
            },
            {
                "code": "public_host_unsaved", "severity": "warn",
                "title": "Tailscale hostname detected but not yet enabled",
                "detail": f"Click the one-click repair to save {effective_host}, then copy the connect URL.",
                "action": {"id": "detect_public_host", "label": "Enable detected hostname"},
            },
            host_source,
            effective_host,
        )
    return (
        {
            "id": "public_https", "label": "Public HTTPS reachability", "ok": False, "skipped": True,
            "detail": "No public HTTPS hostname configured",
        },
        {
            "code": "public_host_missing", "severity": "warn",
            "title": "Public connect hostname is not configured",
            "detail": "Run `python3 src/launch.py` to auto-detect a Tailscale hostname, or enter an HTTPS hostname in Advanced settings.",
            "action": {"id": "detect_public_host", "label": "Detect Tailscale hostname"},
        },
        host_source,
        effective_host,
    )


def _check_oauth_state(
    home: Mapping[str, Any],
    proxy_ok: bool,
) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    oauth = home.get("oauth") or {}
    oauth_error = str(oauth.get("error") or "")
    pending_count = int(oauth.get("pending_count") or 0)
    check = {
        "id": "oauth", "label": "OAuth authorization status", "ok": not bool(oauth_error) and proxy_ok,
        "skipped": False,
        "detail": (
            oauth_error if oauth_error else
            f"{pending_count} pending · {int(oauth.get('clients_count') or 0)} clients · "
            f"{int(oauth.get('tokens_count') or 0)} tokens"
        ),
    }
    issues: List[Dict[str, Any]] = []
    if oauth_error:
        issues.append({
            "code": "oauth_error", "severity": "error", "title": "Failed to read OAuth state",
            "detail": oauth_error,
            "action": {"id": "reload_stack", "label": "Reload local services"},
        })
    if pending_count > 0:
        issues.append({
            "code": "pending_oauth", "severity": "info",
            "title": f"{pending_count} connection request(s) waiting for approval",
            "detail": "Click Approve connection at the top of the Simple home page.",
            "action": {"id": "approve_pending", "label": "Go to approve"},
        })
    return check, issues


def _probe_enabled_servers(
    home: Mapping[str, Any],
    bridge_ok: bool,
    probe_fn: ProbeFn,
    cache: Dict[str, Dict[str, Any]],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], Dict[str, Any]]:
    server_results: List[Dict[str, Any]] = []
    issues: List[Dict[str, Any]] = []
    enabled_servers = [s for s in home.get("servers") or [] if s.get("enabled")]
    for entry in enabled_servers:
        sid = str(entry.get("id") or "")
        if entry.get("missing_env"):
            detail = "Missing secret env vars: " + ", ".join(entry["missing_env"])
            server_results.append({"id": sid, "ok": False, "tool_count": None, "detail": detail})
            issues.append({
                "code": "missing_key", "severity": "error", "title": f"{sid} is missing an API key",
                "detail": detail, "server_id": sid,
                "action": {"id": "focus_key", "label": "Fill API key", "server_id": sid},
            })
            continue
        if not bridge_ok:
            server_results.append({
                "id": sid, "ok": False, "tool_count": None, "detail": "Local Bridge is not running",
            })
            continue
        ok, count, hint = _probe_server(entry, probe_fn, cache)
        if ok:
            detail = f"Connected · {count} tools"
        else:
            detail = "Failed to start: " + hint
            issues.append({
                "code": "server_start_failed", "severity": "error",
                "title": f"{sid} failed to start", "detail": hint, "server_id": sid,
                "action": {"id": "reload_stack", "label": "Reload services"},
            })
        server_results.append({"id": sid, "ok": ok, "tool_count": count if ok else None, "detail": detail})

    mcp_check = {
        "id": "mcp_tools", "label": "MCP tool health", "ok": all(r["ok"] for r in server_results),
        "skipped": not bool(enabled_servers),
        "detail": (
            "No enabled MCP tools" if not enabled_servers else
            f"{sum(1 for r in server_results if r['ok'])}/{len(server_results)} tools healthy"
        ),
    }
    return server_results, issues, mcp_check


def run_health_check(
    *,
    conf_dir: str,
    registry_path: str,
    bridge_port: int,
    proxy_port: int,
    public_host: str,
    public_base_domain: str,
    bridge_caller: BridgeCaller,
    proxy_caller: ProxyCaller,
    bridge_token: str = "",
    master_bearer: str = "",
    known_secrets: Sequence[str] = (),
    probe_cache: Optional[Dict[str, Dict[str, Any]]] = None,
    detect_fn: Optional[Callable[..., str]] = None,
    mcp_probe_fn: Optional[ProbeFn] = None,
    https_probe_fn: Optional[HttpsProbeFn] = None,
    https_timeout: float = 2.5,
    env: Optional[Mapping[str, str]] = None,
) -> Tuple[int, Dict[str, Any]]:
    """Check local services, public HTTPS reachability, OAuth state, and tool health."""
    cache = probe_cache if probe_cache is not None else {}
    _, home = home_service.get_home(
        conf_dir=conf_dir,
        registry_path=registry_path,
        proxy_port=proxy_port,
        public_host=public_host,
        public_base_domain=public_base_domain,
        bridge_caller=bridge_caller,
        proxy_caller=proxy_caller,
        probe_cache=cache,
        detect_fn=detect_fn,
        env=env,
    )
    services = home.get("services") or {}
    bridge_ok = bool(services.get("bridge"))
    proxy_ok = bool(services.get("proxy"))

    checks, issues = _check_local_services(bridge_ok, proxy_ok, bridge_port, proxy_port)
    https_check, https_issue, host_source, effective_host = _check_public_https(
        home, proxy_port, https_probe_fn, https_timeout
    )
    checks.append(https_check)
    if https_issue is not None:
        issues.append(https_issue)

    oauth_check, oauth_issues = _check_oauth_state(home, proxy_ok)
    checks.append(oauth_check)
    issues.extend(oauth_issues)

    probe_fn = mcp_probe_fn or _default_probe_factory(
        bridge_port=bridge_port, proxy_port=proxy_port,
        bridge_token=bridge_token, master_bearer=master_bearer,
        known_secrets=known_secrets,
    )
    server_results, server_issues, mcp_check = _probe_enabled_servers(
        home, bridge_ok, probe_fn, cache
    )
    issues.extend(server_issues)
    checks.append(mcp_check)

    errors = [i for i in issues if i.get("severity") == "error"]
    return 200, {
        "ok": len(errors) == 0,
        "status": "ready" if len(errors) == 0 else "needs_action",
        "status_label": "Ready" if len(errors) == 0 else "Needs attention",
        "checked_at": int(time.time()),
        "checks": checks,
        "servers": server_results,
        "issues": issues,
        "public_host": effective_host if host_source == "configured" else "",
        "detected_public_host": str(home.get("detected_public_host") or ""),
    }


def repair_health(
    body: Any,
    *,
    conf_dir: str,
    registry_path: str,
    registry_lock: threading.RLock,
    bridge_port: int,
    proxy_port: int,
    admin_port: int,
    bridge_caller: BridgeCaller,
    proxy_caller: ProxyCaller,
    detect_fn: Optional[Callable[..., str]] = None,
    env: Optional[Mapping[str, str]] = None,
    process_env: Optional[Mapping[str, str]] = None,
) -> Tuple[int, Dict[str, Any]]:
    """Run one safe one-click repair action requested by the health check UI."""
    if not isinstance(body, dict):
        return 400, {"error": "invalid_request", "detail": "Request body must be a JSON object"}
    action = str(body.get("action") or "").strip()
    if action == "detect_public_host":
        status, payload = settings_service.auto_configure_public_host(
            conf_dir=conf_dir,
            registry_path=registry_path,
            registry_lock=registry_lock,
            bridge_port=bridge_port,
            proxy_port=proxy_port,
            admin_port=admin_port,
            bridge_caller=bridge_caller,
            proxy_caller=proxy_caller,
            detect_fn=detect_fn,
            env=env,
            process_env=process_env,
        )
        payload["action"] = action
        return status, payload
    if action == "reload_stack":
        reload_info = settings_service.trigger_stack_reload(bridge_caller, proxy_caller)
        both_ok = bool(
            reload_info["bridge"].get("reloaded") and reload_info["proxy"].get("reloaded")
        )
        return 200, {
            "ok": both_ok,
            "action": action,
            "reload": reload_info,
            "detail": "Bridge and Proxy configuration reloaded" if both_ok else "Some services did not reload; verify they are running locally",
        }
    return 400, {
        "error": "invalid_action",
        "detail": "action must be 'detect_public_host' or 'reload_stack'",
    }


__all__ = ["repair_health", "run_health_check"]
