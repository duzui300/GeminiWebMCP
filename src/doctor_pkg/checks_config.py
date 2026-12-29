"""Public host, port/config parity, and bridge token alignment checks for doctor_pkg.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import os
from typing import Iterable, Tuple, Any, List, Mapping, Optional, Set

from common.files import read_single_line_file as _read_first_line
from common.net import ct_eq as _ct_eq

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
    _normalize_path,
    _parse_float,
    _parse_port,
    _read_env_file_secret_value,
    _resolve_probe_host,
    _resolve_public_host,
    http_get_local,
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


def _check_port_collisions(
    service_endpoints: List[Tuple[str, str, Optional[int]]],
    issues: List[str],
) -> None:
    """Detect port collisions across Bridge, Proxy, and Admin listeners."""
    for i in range(len(service_endpoints)):
        name_a, host_a, port_a = service_endpoints[i]
        if port_a is None:
            continue
        for j in range(i + 1, len(service_endpoints)):
            name_b, host_b, port_b = service_endpoints[j]
            if port_b is not None and port_a == port_b and _bind_hosts_collide(host_a, host_b):
                issues.append(
                    f"port collision on port {port_a}: {name_a} ({host_a}:{port_a}) "
                    f"conflicts with {name_b} ({host_b}:{port_b})"
                )


def _check_timeout_parity(
    effective_env: Mapping[str, str],
    issues: List[str],
) -> Tuple[Optional[float], Optional[float]]:
    """Parse and validate RPC and upstream timeouts."""
    rpc_timeout, rpc_err = _parse_float(effective_env.get("MCP_RPC_TIMEOUT"), DEFAULT_RPC_TIMEOUT)
    up_timeout, up_err = _parse_float(effective_env.get("MCP_UPSTREAM_TIMEOUT"), DEFAULT_UPSTREAM_TIMEOUT)
    if rpc_err:
        issues.append(f"MCP_RPC_TIMEOUT invalid: {rpc_err}")
    if up_err:
        issues.append(f"MCP_UPSTREAM_TIMEOUT invalid: {up_err}")
    if rpc_timeout is not None and up_timeout is not None and up_timeout <= rpc_timeout:
        issues.append(
            f"MCP_UPSTREAM_TIMEOUT ({up_timeout:g}s) must be greater than "
            f"MCP_RPC_TIMEOUT ({rpc_timeout:g}s)"
        )
    return rpc_timeout, up_timeout


def check_config_parity(effective_env: Mapping[str, str]) -> CheckResult:
    bridge_host = effective_env.get("MCP_BRIDGE_HOST", "").strip() or DEFAULT_BRIDGE_HOST
    upstream_host = effective_env.get("MCP_UPSTREAM_HOST", "").strip() or DEFAULT_UPSTREAM_HOST
    proxy_host = effective_env.get("MCP_PROXY_HOST", "").strip() or DEFAULT_PROXY_HOST
    admin_host = effective_env.get("MCP_ADMIN_HOST", "").strip() or DEFAULT_ADMIN_HOST

    port_specs = (
        ("MCP_BRIDGE_PORT", DEFAULT_BRIDGE_PORT),
        ("MCP_UPSTREAM_PORT", DEFAULT_UPSTREAM_PORT),
        ("MCP_PROXY_PORT", DEFAULT_PROXY_PORT),
        ("MCP_ADMIN_PORT", DEFAULT_ADMIN_PORT),
    )
    parsed_ports: List[Optional[int]] = []
    issues: List[str] = []
    for env_key, default_port in port_specs:
        port_val, port_err = _parse_port(effective_env.get(env_key), default_port)
        parsed_ports.append(port_val)
        if port_err:
            issues.append(f"{env_key} invalid: {port_err}")
    bridge_port, upstream_port, proxy_port, admin_port = parsed_ports

    bridge_path = _normalize_path(effective_env.get("MCP_BRIDGE_PATH", ""), DEFAULT_BRIDGE_PATH)
    upstream_path = _normalize_path(effective_env.get("MCP_UPSTREAM_PATH", ""), DEFAULT_UPSTREAM_PATH)

    if bridge_port is not None and upstream_port is not None and upstream_port != bridge_port:
        issues.append(
            f"MCP_UPSTREAM_PORT ({upstream_port}) != MCP_BRIDGE_PORT ({bridge_port})"
        )
    if not _hosts_compatible_for_upstream(bridge_host, upstream_host):
        issues.append(
            f"MCP_UPSTREAM_HOST ({upstream_host!r}) does not match MCP_BRIDGE_HOST ({bridge_host!r})"
        )

    _check_port_collisions(
        [
            ("Bridge", bridge_host, bridge_port),
            ("Proxy", proxy_host, proxy_port),
            ("Admin", admin_host, admin_port),
        ],
        issues,
    )

    if bridge_path != upstream_path:
        issues.append(
            f"MCP_UPSTREAM_PATH ({upstream_path!r}) != MCP_BRIDGE_PATH ({bridge_path!r})"
        )
    rpc_timeout, up_timeout = _check_timeout_parity(effective_env, issues)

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


def _resolve_active_bridge_token(
    env_tok: str,
    env_file_tok: Optional[str],
    file_tok: str,
) -> Tuple[str, str, List[str]]:
    """Resolve active bridge token by daemon precedence and collect source drift notes."""
    if env_tok:
        active_tok, active_source = env_tok, "process env"
    elif env_file_tok:
        active_tok, active_source = env_file_tok, "env file"
    elif file_tok:
        active_tok, active_source = file_tok, "bridge_token file"
    else:
        return "", "none", []

    drift_notes: List[str] = []
    if env_tok and env_file_tok and not _ct_eq(env_tok, env_file_tok):
        drift_notes.append("process env MCP_BRIDGE_TOKEN differs from <conf_dir>/env MCP_BRIDGE_TOKEN")
    primary_env_tok = env_tok or env_file_tok or ""
    if primary_env_tok and file_tok and not _ct_eq(primary_env_tok, file_tok):
        drift_notes.append("MCP_BRIDGE_TOKEN differs from bridge_token file")
    return active_tok, active_source, drift_notes


def _probe_live_bridge_token(
    effective_env: Mapping[str, str],
    active_tok: str,
    active_source: str,
    timeout: float,
    http_get_fn: Any,
) -> Tuple[str, Optional[CheckResult]]:
    """Run optional read-only loopback probe against bridge /internal/logs?limit=1."""
    host = effective_env.get("MCP_BRIDGE_HOST", "").strip() or DEFAULT_BRIDGE_HOST
    port, port_err = _parse_port(effective_env.get("MCP_BRIDGE_PORT"), DEFAULT_BRIDGE_PORT)
    allow_remote = _is_truthy(effective_env.get("MCP_ALLOW_REMOTE"))
    probe_host, host_err = _resolve_probe_host(host, allow_remote)
    if port_err or port is None or host_err or probe_host is None:
        return "", None
    url = f"http://{_format_http_host(probe_host)}:{port}/internal/logs?limit=1"
    getter = http_get_fn or http_get_local
    status, _body, _err = _call_local_http_get(
        getter,
        url,
        timeout,
        headers={"X-Bridge-Token": active_tok},
    )
    if status in (401, 403):
        return "", CheckResult(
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
        return "; live /internal/logs accepted X-Bridge-Token", None
    return "", None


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
    has_env_file = "MCP_BRIDGE_TOKEN" in set(env_file_secret_keys) or os.path.isfile(env_file_path)
    env_file_tok = _read_env_file_secret_value(env_file_path, "MCP_BRIDGE_TOKEN") if has_env_file else None
    bridge_tok_file = (
        effective_env.get("MCP_BRIDGE_TOKEN_FILE", "").strip()
        or os.path.join(conf_dir, "bridge_token")
    )
    file_tok = _read_first_line(bridge_tok_file) or ""

    for secret in (env_tok, env_file_tok, file_tok):
        if secret:
            known_secrets.add(secret)

    active_tok, active_source, drift_notes = _resolve_active_bridge_token(env_tok, env_file_tok, file_tok)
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

    live_note = ""
    should_probe = (bridge_healthy is not False) and (
        bridge_healthy is True or proxy_healthy is True or http_get_fn is not None
    )
    if should_probe:
        live_note, fail_result = _probe_live_bridge_token(
            effective_env, active_tok, active_source, timeout, http_get_fn
        )
        if fail_result is not None:
            return fail_result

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

