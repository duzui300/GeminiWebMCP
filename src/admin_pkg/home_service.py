"""Simple-mode home summary and one-click MCP tool quick-add for Admin."""

from __future__ import annotations

import json
import os
import re
import shlex
import threading
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

import registry as mcp_registry
from common.aggregate import resolve_aggregate_mode as _resolve_aggregate_mode
from common.config_source import (
    detect_tailscale_host,
    is_placeholder_public_host,
    normalize_public_host,
)

from . import oauth_service, servers_service
from .servers_serializers import BridgeCaller

ProxyCaller = BridgeCaller
_SENSITIVE_ENV_RE = re.compile(
    r"(?:API[_-]?KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|ACCESS[_-]?KEY|PRIVATE[_-]?KEY)",
    re.IGNORECASE,
)
_PLACEHOLDER_VALUE_RE = re.compile(
    r"\A(?:\s*|<[^>]+>|your[_-]?.*|changeme|change[_-]?me|placeholder|xxx+|\*{3,}|•+)\Z",
    re.IGNORECASE,
)
_SHELL_META_RE = re.compile(r"[|&;<>`$()]")
_SAFE_ID_RE = re.compile(r"[^a-z0-9_-]+")


def _missing_env_keys(env: Mapping[str, Any]) -> List[str]:
    """Return env keys that look like credentials but are empty or placeholder values."""
    missing: List[str] = []
    for key in sorted(env.keys()):
        if not _SENSITIVE_ENV_RE.search(str(key)):
            continue
        val = env.get(key)
        text = val.strip() if isinstance(val, str) else ""
        if not text or _PLACEHOLDER_VALUE_RE.match(text):
            missing.append(str(key))
    return missing


def _health_state_from_bridge(
    bridge_ok: bool,
    health_entry: Optional[Mapping[str, Any]],
) -> Tuple[bool, str, str]:
    """Return (reachable, state, issue) for a single server."""
    if not bridge_ok:
        return False, "error", "Local Bridge service is not running"
    if not isinstance(health_entry, dict):
        return True, "idle", ""
    state = str(health_entry.get("state") or "idle")
    if state == "disabled":
        return True, "disabled", ""
    return True, state, ""


def _human_server_entry(
    spec: Any,
    enabled: bool,
    bridge_ok: bool,
    health_entry: Optional[Mapping[str, Any]],
    probe_cache: Mapping[str, Mapping[str, Any]],
) -> Dict[str, Any]:
    """Build one human-readable tool card row without exposing env values or args."""
    missing = _missing_env_keys(getattr(spec, "env", {}) or {})
    reachable, state, issue = _health_state_from_bridge(bridge_ok, health_entry)
    cached = probe_cache.get(spec.id) if isinstance(probe_cache, Mapping) else None
    tool_count: Optional[int] = None
    if isinstance(cached, Mapping):
        raw_count = cached.get("tool_count")
        if isinstance(raw_count, int):
            tool_count = raw_count
        if cached.get("ok") is False:
            state = "error"
            issue = str(cached.get("hint") or cached.get("detail") or "Failed to start")

    if not enabled:
        status, label = "disabled", "Disabled"
    elif missing:
        status, label = "needs_key", "Missing API key (click to fill)"
    elif not reachable or state == "error":
        status, label = "error", "Failed to start (view reason)"
    elif tool_count is not None:
        status, label = "connected", f"Connected · {tool_count} tools"
    else:
        status, label = "connected", "Ready · run Test connection to count tools"

    return {
        "id": spec.id,
        "name": spec.id,
        "description": str(getattr(spec, "description", "") or ""),
        "enabled": bool(enabled),
        "status": status,
        "status_label": label,
        "tool_count": tool_count,
        "missing_env": missing,
        "env_keys": sorted((getattr(spec, "env", {}) or {}).keys()),
        "issue": issue,
        "is_default": bool(getattr(spec, "is_default", False)),
        "command_name": os.path.basename(str(getattr(spec, "command", "") or "")) or "",
    }


def _bridge_health(bridge_caller: BridgeCaller) -> Tuple[bool, Dict[str, Any], str]:
    status, data, err = bridge_caller("GET", "/healthz")
    if err is not None:
        return False, {}, f"Bridge unreachable: {err}"
    if status == 200 and isinstance(data, dict):
        return True, data, ""
    return False, {}, f"Bridge health HTTP {status}"


def _proxy_health(proxy_caller: ProxyCaller) -> Tuple[bool, str]:
    status, data, err = proxy_caller("GET", "/healthz")
    if err is not None:
        return False, f"Proxy unreachable: {err}"
    if status == 200:
        if isinstance(data, dict) and data.get("ok") is False:
            return False, "Proxy health reported not ok"
        return True, ""
    return False, f"Proxy health HTTP {status}"


def _resolve_home_host(
    configured_host: str,
    detect_fn: Optional[Callable[..., str]],
) -> Tuple[str, str, str]:
    """Return (effective_host, source, detected_host)."""
    clean = str(configured_host or "").strip().lower().rstrip(".")
    if clean and not is_placeholder_public_host(clean):
        return clean, "configured", ""
    runner = detect_fn or detect_tailscale_host
    try:
        detected = normalize_public_host(str(runner() or ""))
    except Exception:
        detected = ""
    if detected and not is_placeholder_public_host(detected):
        return detected, "tailscale_detected", detected
    return "", "unset", ""


def _gemini_url(host: str, proxy_port: int) -> str:
    if host:
        return "https://" + host + "/mcp"
    return f"http://127.0.0.1:{int(proxy_port)}/mcp"


def _load_home_oauth(
    conf_dir: str,
    proxy_caller: ProxyCaller,
) -> Tuple[Dict[str, Any], List[Any], str]:
    oauth_status, oauth_payload = oauth_service.get_oauth_state(
        conf_dir=conf_dir,
        store_path=os.path.join(conf_dir, "store.json"),
        proxy_caller=proxy_caller,
    )
    oauth_data = oauth_payload if isinstance(oauth_payload, dict) else {}
    raw_pending = oauth_data.get("pending")
    pending: List[Any] = raw_pending if isinstance(raw_pending, list) else []
    oauth_error = ""
    if oauth_status != 200:
        oauth_error = str(oauth_data.get("detail") or oauth_data.get("error") or "OAuth state unavailable")
        pending = []
    return oauth_data, pending, oauth_error


def _load_home_servers(
    registry_path: str,
    bridge_ok: bool,
    bridge_data: Mapping[str, Any],
    cache: Mapping[str, Mapping[str, Any]],
    env: Optional[Mapping[str, str]],
) -> Tuple[List[Dict[str, Any]], int, str, str, str, bool, str]:
    servers: List[Dict[str, Any]] = []
    enabled_count = 0
    configured_mode = "auto"
    effective_mode = "auto"
    mode_source = "default"
    aggregate_active = False
    registry_error = ""
    try:
        snap = servers_service.load_registry_snapshot(registry_path, env=env)
        configured_mode = snap.aggregate_mode or "auto"
        raw_bridge_servers = bridge_data.get("servers")
        bridge_servers = raw_bridge_servers if isinstance(raw_bridge_servers, dict) else {}
        for spec in snap.list_servers():
            if spec.enabled:
                enabled_count += 1
            servers.append(_human_server_entry(
                spec,
                spec.enabled,
                bridge_ok,
                bridge_servers.get(spec.id),
                cache,
            ))
        agg = _resolve_aggregate_mode(snap.aggregate_mode, enabled_count=enabled_count, env=env)
        effective_mode, mode_source, aggregate_active = agg.effective_mode, agg.source, agg.active
    except Exception as exc:
        registry_error = str(exc)
    return servers, enabled_count, configured_mode, effective_mode, mode_source, aggregate_active, registry_error


def _derive_home_status(
    *,
    bridge_ok: bool,
    bridge_error: str,
    proxy_ok: bool,
    proxy_error: str,
    registry_error: str,
    oauth_error: str,
    host_source: str,
    pending: Sequence[Any],
    servers: Sequence[Mapping[str, Any]],
    enabled_count: int,
) -> Tuple[str, str, List[str]]:
    issues_hint: List[str] = []
    if not bridge_ok:
        issues_hint.append(bridge_error or "Bridge offline")
    if not proxy_ok:
        issues_hint.append(proxy_error or "Proxy offline")
    if registry_error:
        issues_hint.append(registry_error)
    if host_source != "configured":
        issues_hint.append("Public HTTPS hostname is not configured")
    if oauth_error:
        issues_hint.append(oauth_error)
    tool_problem = any(
        s["enabled"] and s["status"] in ("needs_key", "error") for s in servers
    )
    if pending:
        return "waiting_auth", "Waiting for authorization", issues_hint
    needs_action = (
        not bridge_ok
        or not proxy_ok
        or bool(registry_error)
        or bool(oauth_error)
        or enabled_count == 0
        or tool_problem
        or host_source != "configured"
    )
    if needs_action:
        return "needs_action", "Needs attention", issues_hint
    return "ready", "Ready", issues_hint


def get_home(
    *,
    conf_dir: str,
    registry_path: str,
    proxy_port: int,
    public_host: str,
    public_base_domain: str,
    bridge_caller: BridgeCaller,
    proxy_caller: ProxyCaller,
    probe_cache: Optional[Dict[str, Dict[str, Any]]] = None,
    detect_fn: Optional[Callable[..., str]] = None,
    env: Optional[Mapping[str, str]] = None,
) -> Tuple[int, Dict[str, Any]]:
    """Return the Simple-mode home state: status, connect URL, pending OAuth, tools."""
    cache: Mapping[str, Mapping[str, Any]] = probe_cache or {}
    bridge_ok, bridge_data, bridge_error = _bridge_health(bridge_caller)
    proxy_ok, proxy_error = _proxy_health(proxy_caller)
    oauth_data, pending, oauth_error = _load_home_oauth(conf_dir, proxy_caller)
    (
        servers,
        enabled_count,
        configured_mode,
        effective_mode,
        mode_source,
        aggregate_active,
        registry_error,
    ) = _load_home_servers(registry_path, bridge_ok, bridge_data, cache, env)
    host, host_source, detected_host = _resolve_home_host(public_host, detect_fn)
    overall, label, issues_hint = _derive_home_status(
        bridge_ok=bridge_ok,
        bridge_error=bridge_error,
        proxy_ok=proxy_ok,
        proxy_error=proxy_error,
        registry_error=registry_error,
        oauth_error=oauth_error,
        host_source=host_source,
        pending=pending,
        servers=servers,
        enabled_count=enabled_count,
    )
    return 200, {
        "ok": True,
        "status": overall,
        "status_label": label,
        "public_host": host if host_source == "configured" else "",
        "public_base_domain": str(public_base_domain or "").strip().lower().rstrip("."),
        "public_host_source": host_source,
        "detected_public_host": detected_host,
        "gemini_url": _gemini_url(host, proxy_port),
        "local_url": f"http://127.0.0.1:{int(proxy_port)}/mcp",
        "pending": pending,
        "oauth": {
            "proxy_reachable": bool(oauth_data.get("proxy_reachable", proxy_ok)),
            "clients_count": len(oauth_data.get("clients") or []),
            "tokens_count": len(oauth_data.get("tokens") or []),
            "pending_count": len(pending),
            "error": oauth_error,
        },
        "services": {
            "bridge": bridge_ok,
            "proxy": proxy_ok,
            "admin": True,
            "errors": {"bridge": bridge_error, "proxy": proxy_error},
        },
        "servers": servers,
        "enabled_count": enabled_count,
        "aggregate_mode": configured_mode,
        "effective_aggregate_mode": effective_mode,
        "aggregate_mode_source": mode_source,
        "aggregate_active": aggregate_active,
        "registry_error": registry_error,
        "issues_hint": issues_hint,
    }


def _derive_server_id(command: str, args: List[str]) -> str:
    """Derive a safe unique-looking server id from a command and package token."""
    candidate = "server"
    for token in args:
        if not token or token.startswith("-"):
            continue
        base = token.rstrip("/\\").split("\\")[-1].split("/")[-1]
        if base.startswith("@") and "/" in base:
            base = base.split("/", 1)[1]
        if not base.startswith("@"):
            candidate = base.split("@", 1)[0]
        else:
            candidate = base.split("@", 1)[-1]
        if candidate:
            break
    if candidate == "server":
        base_cmd = os.path.basename(command).lower()
        candidate = base_cmd.rsplit(".", 1)[0] or "server"
    clean = _SAFE_ID_RE.sub("-", candidate.lower()).strip("-")
    clean = re.sub(r"-{2,}", "-", clean)[:48].strip("-")
    if not clean or not mcp_registry.SERVER_ID_RE.match(clean):
        clean = "server"
    return clean


def _split_command(text: str) -> Tuple[str, List[str]]:
    raw = text.strip()
    if "\n" in raw or "\r" in raw:
        raise ValueError("Paste a single command line or a complete mcpServers JSON object")
    if _SHELL_META_RE.search(raw):
        raise ValueError("Shell metacharacters are not supported; paste the command and arguments only")
    tokens = shlex.split(raw, posix=False)
    tokens = [t[1:-1] if len(t) >= 2 and t[0] == t[-1] and t[0] in "\"'" else t for t in tokens]
    if not tokens:
        raise ValueError("Command is empty")
    return tokens[0], tokens[1:]


def _unique_server_id(base: str, server_ids: set[str]) -> str:
    if base not in server_ids:
        return base
    for idx in range(2, 1000):
        candidate = f"{base}-{idx}"
        if candidate not in server_ids and mcp_registry.SERVER_ID_RE.match(candidate):
            return candidate
    return f"{base}-{len(server_ids) + 2}"


def _quick_add_json(
    parsed: Any,
    *,
    registry_path: str,
    registry_lock: threading.RLock,
    proxy_port: int,
    public_host: str,
    public_base_domain: str,
    bridge_caller: BridgeCaller,
    env: Optional[Mapping[str, str]] = None,
) -> Tuple[int, Dict[str, Any]]:
    if isinstance(parsed, dict) and "mcpServers" in parsed:
        status, payload = servers_service.import_servers(
            {"config": parsed, "mode": "merge"},
            registry_path=registry_path,
            registry_lock=registry_lock,
            bridge_caller=bridge_caller,
            env=env,
        )
        if status < 300:
            payload["created_ids"] = list(payload.get("imported_ids") or [])
            payload["mode"] = "json"
        return status, payload
    if isinstance(parsed, dict) and isinstance(parsed.get("command"), str):
        with registry_lock:
            try:
                snap = servers_service.load_registry_snapshot(registry_path, env=env)
                existing = set(snap.servers.keys())
            except mcp_registry.RegistryError:
                existing = set()
        raw_id = parsed.get("id")
        if isinstance(raw_id, str) and raw_id.strip():
            sid = raw_id.strip()
        else:
            raw_args = parsed.get("args")
            if isinstance(raw_args, list):
                id_args = [a for a in raw_args if isinstance(a, str)]
            elif isinstance(raw_args, str):
                id_args = [raw_args]
            else:
                id_args = []
            sid = _unique_server_id(_derive_server_id(parsed["command"], id_args), existing)
        body = {k: v for k, v in parsed.items() if k != "id"}
        body["id"] = sid
        status, payload = servers_service.create_server(
            body,
            registry_path=registry_path,
            registry_lock=registry_lock,
            proxy_port=proxy_port,
            public_host=public_host,
            public_base_domain=public_base_domain,
            bridge_caller=bridge_caller,
            env=env,
        )
        if status < 300:
            payload["created_ids"] = [sid]
            payload["mode"] = "json"
        return status, payload
    return 400, {
        "error": "invalid_request",
        "detail": "JSON must be an mcpServers object or a single server object with command/args.",
    }


def quick_add_tool(
    body: Any,
    *,
    registry_path: str,
    registry_lock: threading.RLock,
    proxy_port: int,
    public_host: str,
    public_base_domain: str,
    bridge_caller: BridgeCaller,
    env: Optional[Mapping[str, str]] = None,
) -> Tuple[int, Dict[str, Any]]:
    """Accept either a pasted command (npx/uvx/...) or standard MCP JSON."""
    if not isinstance(body, dict):
        return 400, {"error": "invalid_request", "detail": "Request body must be a JSON object"}
    raw_input = body.get("input")
    if raw_input is None and "config" in body:
        parsed_config: Any = body.get("config")
    else:
        text = str(raw_input or "").strip()
        if not text:
            return 400, {"error": "invalid_request", "detail": "Paste an npx/uvx command or MCP JSON."}
        if text[0] in "{[":
            try:
                parsed_config = json.loads(text)
            except ValueError as exc:
                return 400, {"error": "invalid_json", "detail": f"Invalid JSON: {exc}"}
        else:
            try:
                command, args = _split_command(text)
            except ValueError as exc:
                return 400, {"error": "invalid_command", "detail": str(exc)}
            with registry_lock:
                try:
                    snap = servers_service.load_registry_snapshot(registry_path, env=env)
                    existing = set(snap.servers.keys())
                except mcp_registry.RegistryError:
                    existing = set()
            sid = _unique_server_id(_derive_server_id(command, args), existing)
            status, payload = servers_service.create_server(
                {"id": sid, "command": command, "args": args, "enabled": True},
                registry_path=registry_path,
                registry_lock=registry_lock,
                proxy_port=proxy_port,
                public_host=public_host,
                public_base_domain=public_base_domain,
                bridge_caller=bridge_caller,
                env=env,
            )
            if status < 300:
                payload["created_ids"] = [sid]
                payload["mode"] = "command"
            return status, payload
    return _quick_add_json(
        parsed_config,
        registry_path=registry_path,
        registry_lock=registry_lock,
        proxy_port=proxy_port,
        public_host=public_host,
        public_base_domain=public_base_domain,
        bridge_caller=bridge_caller,
        env=env,
    )


__all__ = ["get_home", "quick_add_tool"]
