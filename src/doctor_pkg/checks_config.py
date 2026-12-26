"""Public host, port/config parity, and bridge token alignment checks for doctor_pkg.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import os
from typing import Iterable, Tuple, Any, List, Mapping, Optional, Set

from common.net import ct_eq as _ct_eq, is_loopback_host

from .metadata import (
    DEFAULT_ADMIN_HOST,
    DEFAULT_ADMIN_PORT,
    DEFAULT_BRIDGE_HOST,
    DEFAULT_BRIDGE_PATH,
    DEFAULT_BRIDGE_PORT,
    DEFAULT_LOCAL_TIMEOUT,
    DEFAULT_PROXY_HOST,
    DEFAULT_PROXY_PORT,
    DEFAULT_RPC_TIMEOUT,
    DEFAULT_UPSTREAM_HOST,
    DEFAULT_UPSTREAM_PATH,
    DEFAULT_UPSTREAM_PORT,
    DEFAULT_UPSTREAM_TIMEOUT,
    PLACEHOLDER_PUBLIC_HOST,
    CheckResult,
)
from .probes import (
    _bind_hosts_collide,
    _call_local_http_get,
    _format_http_host,
    _hosts_compatible_for_upstream,
    _is_truthy,
    _normalize_bind_host,
    _normalize_path,
    _parse_float,
    _parse_port,
    _read_env_file_secret_value,
    _read_first_line,
    _resolve_probe_host,
    _resolve_public_host,
    http_get_local,
    redact_text,
)

def check_public_host_config(
    conf_dir: str,
    effective_env: Mapping[str, str],
) -> Tuple[CheckResult, str]:
    host, source = _resolve_public_host(conf_dir, effective_env)
    if not host:
        return (
            CheckResult(
                id="public_host_config",
                status="fail",
                message="MCP_PUBLIC_HOST is unset (not found in environment, public_host file, or env file).",
                remediation=(
                    f"Set MCP_PUBLIC_HOST (or write your public hostname to "
                    f"{os.path.join(conf_dir, 'public_host')})."
                ),
            ),
            "",
        )
    if host == PLACEHOLDER_PUBLIC_HOST:
        return (
            CheckResult(
                id="public_host_config",
                status="fail",
                message=f"MCP_PUBLIC_HOST is still set to placeholder {PLACEHOLDER_PUBLIC_HOST!r} (from {source}).",
                remediation="Replace mcp.example.com with your real Tailscale Funnel or reverse-proxy hostname.",
            ),
            host,
        )
    if any(ch.isspace() for ch in host) or "://" in host or "/" in host:
        return (
            CheckResult(
                id="public_host_config",
                status="fail",
                message=f"MCP_PUBLIC_HOST value {host!r} (from {source}) is not a bare hostname.",
                remediation="Set MCP_PUBLIC_HOST to a bare hostname without scheme, path, or whitespace (e.g. my-box.tailnet.ts.net).",
            ),
            "",
        )
    return (
        CheckResult(
            id="public_host_config",
            status="pass",
            message=f"MCP_PUBLIC_HOST is configured as {host!r} (from {source}).",
        ),
        host,
    )


def check_config_parity(effective_env: Mapping[str, str]) -> CheckResult:
    bridge_host = effective_env.get("MCP_BRIDGE_HOST", "").strip() or DEFAULT_BRIDGE_HOST
    upstream_host = effective_env.get("MCP_UPSTREAM_HOST", "").strip() or DEFAULT_UPSTREAM_HOST
    proxy_host = effective_env.get("MCP_PROXY_HOST", "").strip() or DEFAULT_PROXY_HOST
    admin_host = effective_env.get("MCP_ADMIN_HOST", "").strip() or DEFAULT_ADMIN_HOST

    bridge_port, bridge_port_err = _parse_port(effective_env.get("MCP_BRIDGE_PORT"), DEFAULT_BRIDGE_PORT)
    upstream_port, upstream_port_err = _parse_port(effective_env.get("MCP_UPSTREAM_PORT"), DEFAULT_UPSTREAM_PORT)
    proxy_port, proxy_port_err = _parse_port(effective_env.get("MCP_PROXY_PORT"), DEFAULT_PROXY_PORT)
    admin_port, admin_port_err = _parse_port(effective_env.get("MCP_ADMIN_PORT"), DEFAULT_ADMIN_PORT)

    bridge_path = _normalize_path(effective_env.get("MCP_BRIDGE_PATH", ""), DEFAULT_BRIDGE_PATH)
    upstream_path = _normalize_path(effective_env.get("MCP_UPSTREAM_PATH", ""), DEFAULT_UPSTREAM_PATH)

    rpc_timeout, rpc_err = _parse_float(effective_env.get("MCP_RPC_TIMEOUT"), DEFAULT_RPC_TIMEOUT)
    up_timeout, up_err = _parse_float(effective_env.get("MCP_UPSTREAM_TIMEOUT"), DEFAULT_UPSTREAM_TIMEOUT)

    issues: List[str] = []
    if bridge_port_err:
        issues.append(f"MCP_BRIDGE_PORT invalid: {bridge_port_err}")
    if upstream_port_err:
        issues.append(f"MCP_UPSTREAM_PORT invalid: {upstream_port_err}")
    if proxy_port_err:
        issues.append(f"MCP_PROXY_PORT invalid: {proxy_port_err}")
    if admin_port_err:
        issues.append(f"MCP_ADMIN_PORT invalid: {admin_port_err}")

    if bridge_port is not None and upstream_port is not None and upstream_port != bridge_port:
        issues.append(
            f"MCP_UPSTREAM_PORT ({upstream_port}) != MCP_BRIDGE_PORT ({bridge_port})"
        )
    if not _hosts_compatible_for_upstream(bridge_host, upstream_host):
        issues.append(
            f"MCP_UPSTREAM_HOST ({upstream_host!r}) does not match MCP_BRIDGE_HOST ({bridge_host!r})"
        )

    # Detect port collisions across Bridge, Proxy, and Admin listeners.
    service_endpoints: List[Tuple[str, str, Optional[int]]] = [
        ("Bridge", bridge_host, bridge_port),
        ("Proxy", proxy_host, proxy_port),
        ("Admin", admin_host, admin_port),
    ]
    for i in range(len(service_endpoints)):
        name_a, host_a, port_a = service_endpoints[i]
        if port_a is None:
            continue
        for j in range(i + 1, len(service_endpoints)):
            name_b, host_b, port_b = service_endpoints[j]
            if port_b is None:
                continue
            if port_a == port_b and _bind_hosts_collide(host_a, host_b):
                issues.append(
                    f"port collision on port {port_a}: {name_a} ({host_a}:{port_a}) "
                    f"conflicts with {name_b} ({host_b}:{port_b})"
                )

    if bridge_path != upstream_path:
        issues.append(
            f"MCP_UPSTREAM_PATH ({upstream_path!r}) != MCP_BRIDGE_PATH ({bridge_path!r})"
        )
    if rpc_err:
        issues.append(f"MCP_RPC_TIMEOUT invalid: {rpc_err}")
    if up_err:
        issues.append(f"MCP_UPSTREAM_TIMEOUT invalid: {up_err}")
    if rpc_timeout is not None and up_timeout is not None:
        if up_timeout <= rpc_timeout:
            issues.append(
                f"MCP_UPSTREAM_TIMEOUT ({up_timeout:g}s) must be greater than "
                f"MCP_RPC_TIMEOUT ({rpc_timeout:g}s)"
            )

    if issues:
        return CheckResult(
            id="config_parity",
            status="fail",
            message="Config parity mismatch: " + "; ".join(issues) + ".",
            remediation=(
                "Ensure MCP_UPSTREAM_HOST/MCP_UPSTREAM_PORT/MCP_UPSTREAM_PATH match "
                "MCP_BRIDGE_HOST/MCP_BRIDGE_PORT/MCP_BRIDGE_PATH, assign distinct ports "
                "to Bridge, Proxy, and Admin, and keep MCP_UPSTREAM_TIMEOUT > MCP_RPC_TIMEOUT."
            ),
        )

    return CheckResult(
        id="config_parity",
        status="pass",
        message=(
            f"Config parity OK: bridge={bridge_host}:{bridge_port}{bridge_path}, "
            f"proxy={proxy_host}:{proxy_port}, admin={admin_host}:{admin_port}, "
            f"MCP_UPSTREAM_TIMEOUT={up_timeout:g}s > MCP_RPC_TIMEOUT={rpc_timeout:g}s."
        ),
    )


def check_bridge_token_alignment(
    conf_dir: str,
    effective_env: Mapping[str, str],
    known_secrets: Set[str],
    *,
    env_file_secret_keys: Iterable[str] = (),
    bridge_healthy: Optional[bool] = None,
    proxy_healthy: Optional[bool] = None,
    timeout: float = DEFAULT_LOCAL_TIMEOUT,
    http_get_fn: Any = None,
) -> CheckResult:
    """Verify static bridge token consistency and optional live loopback auth alignment."""
    env_tok = effective_env.get("MCP_BRIDGE_TOKEN", "").strip()
    env_file_path = os.path.join(conf_dir, "env")
    env_file_tok = (
        _read_env_file_secret_value(env_file_path, "MCP_BRIDGE_TOKEN")
        if ("MCP_BRIDGE_TOKEN" in set(env_file_secret_keys) or os.path.isfile(env_file_path))
        else None
    )
    bridge_tok_file = (
        effective_env.get("MCP_BRIDGE_TOKEN_FILE", "").strip()
        or os.path.join(conf_dir, "bridge_token")
    )
    file_tok = _read_first_line(bridge_tok_file) or ""

    for secret in (env_tok, env_file_tok, file_tok):
        if secret:
            known_secrets.add(secret)

    # Resolve active token using daemon precedence: process env > <conf_dir>/env > bridge_token file
    active_tok = ""
    active_source = "none"
    if env_tok:
        active_tok = env_tok
        active_source = "process env"
    elif env_file_tok:
        active_tok = env_file_tok
        active_source = "env file"
    elif file_tok:
        active_tok = file_tok
        active_source = "bridge_token file"

    if not active_tok:
        return CheckResult(
            id="bridge_token_alignment",
            status="fail",
            message="No bridge token configured in environment, env file, or bridge_token file.",
            remediation=(
                "Start the bridge once to generate bridge_token or set MCP_BRIDGE_TOKEN "
                "consistently for both bridge and auth proxy."
            ),
        )

    drift_notes: List[str] = []
    if env_tok and env_file_tok and not _ct_eq(env_tok, env_file_tok):
        drift_notes.append("process env MCP_BRIDGE_TOKEN differs from <conf_dir>/env MCP_BRIDGE_TOKEN")
    if (env_tok or env_file_tok) and file_tok:
        primary_env_tok = env_tok or env_file_tok or ""
        if not _ct_eq(primary_env_tok, file_tok):
            drift_notes.append("MCP_BRIDGE_TOKEN differs from bridge_token file")

    # Optional read-only loopback probe against bridge /internal/logs?limit=1
    live_note = ""
    should_probe = (bridge_healthy is not False) and (
        bridge_healthy is True or proxy_healthy is True or http_get_fn is not None
    )
    if should_probe:
        host = effective_env.get("MCP_BRIDGE_HOST", "").strip() or DEFAULT_BRIDGE_HOST
        port, port_err = _parse_port(effective_env.get("MCP_BRIDGE_PORT"), DEFAULT_BRIDGE_PORT)
        allow_remote = _is_truthy(effective_env.get("MCP_ALLOW_REMOTE"))
        probe_host, host_err = _resolve_probe_host(host, allow_remote)
        if not port_err and port is not None and not host_err and probe_host is not None:
            url = f"http://{_format_http_host(probe_host)}:{port}/internal/logs?limit=1"
            getter = http_get_fn or http_get_local
            status, _body, _err = _call_local_http_get(
                getter,
                url,
                timeout,
                headers={"X-Bridge-Token": active_tok},
            )
            if status in (401, 403):
                return CheckResult(
                    id="bridge_token_alignment",
                    status="fail",
                    message=(
                        f"Bridge rejected configured X-Bridge-Token (from {active_source}) "
                        f"with HTTP {status} on /internal/logs."
                    ),
                    remediation=(
                        "Ensure bridge and auth proxy share the same MCP_BRIDGE_TOKEN or "
                        "bridge_token file, then restart both services."
                    ),
                )
            if status == 200:
                live_note = "; live /internal/logs accepted X-Bridge-Token"

    if drift_notes:
        return CheckResult(
            id="bridge_token_alignment",
            status="warn",
            message=(
                f"Bridge token source drift detected (active={active_source}{live_note}): "
                + "; ".join(drift_notes)
                + "."
            ),
            remediation=(
                "Use a single bridge token source (either bridge_token file or MCP_BRIDGE_TOKEN) "
                "and restart bridge and auth proxy so both use the same token."
            ),
        )

    return CheckResult(
        id="bridge_token_alignment",
        status="pass",
        message=f"Bridge token configuration is consistent (source={active_source}{live_note}).",
    )

