"""Public exposure checks (client IP header, HTTPS reachability, Tailscale Funnel).

Python 3.9+ standard library only.
"""
from __future__ import annotations

import json
import subprocess
from typing import Any, List, Mapping, Optional

from common.child_cmd import which_executable as _which_executable
from common.win_acl import decode_process_output as _decode_process_output

from .metadata import (
    DEFAULT_ADMIN_PORT,
    DEFAULT_BRIDGE_PORT,
    DEFAULT_LOCAL_TIMEOUT,
    DEFAULT_PROXY_HOST,
    DEFAULT_PROXY_PORT,
    DEFAULT_REMOTE_TIMEOUT,
    PLACEHOLDER_PUBLIC_HOST,
    _FUNNEL_TARGET_RE,
    _HEADER_TOKEN_RE,
    CheckResult,
)
from .probes import (
    _call_local_http_get,
    _format_http_host,
    _is_truthy,
    _parse_port,
    _resolve_probe_host,
    _resolve_public_host,
    http_get_local,
    http_get_remote,
)

def check_client_ip_header(
    conf_dir: str,
    effective_env: Mapping[str, str],
    *,
    public_host: Optional[str] = None,
    proxy_healthy: Optional[bool] = None,
    timeout: float = DEFAULT_LOCAL_TIMEOUT,
    http_get_fn: Any = None,
) -> CheckResult:
    """Validate MCP_CLIENT_IP_HEADER syntax, reverse-proxy readiness, and optional live proxy check."""
    raw_header = effective_env.get("MCP_CLIENT_IP_HEADER", "").strip()
    pub_host = (
        public_host
        if public_host is not None
        else _resolve_public_host(conf_dir, effective_env)[0]
    )
    has_real_public_host = bool(pub_host) and pub_host != PLACEHOLDER_PUBLIC_HOST

    if not raw_header:
        if has_real_public_host:
            return CheckResult(
                id="client_ip_header",
                status="warn",
                message=(
                    f"MCP_CLIENT_IP_HEADER is unset while public host {pub_host!r} is configured; "
                    "rate limiting will attribute proxied requests to loopback."
                ),
                remediation=(
                    "Set MCP_CLIENT_IP_HEADER (e.g. X-Forwarded-For or CF-Connecting-IP) "
                    "to match the client IP header injected by your reverse proxy."
                ),
            )
        return CheckResult(
            id="client_ip_header",
            status="skip",
            message="MCP_CLIENT_IP_HEADER is unset and no public host is configured.",
        )

    if not _HEADER_TOKEN_RE.match(raw_header):
        return CheckResult(
            id="client_ip_header",
            status="fail",
            message=f"Invalid MCP_CLIENT_IP_HEADER {raw_header!r}: must be a valid HTTP header token.",
            remediation=(
                "Set MCP_CLIENT_IP_HEADER to a valid RFC 9110 header field name "
                "(e.g. X-Forwarded-For, X-Real-IP, or CF-Connecting-IP)."
            ),
        )

    live_note = ""
    should_probe = (proxy_healthy is not False) and (
        proxy_healthy is True or http_get_fn is not None
    )
    if should_probe:
        host = effective_env.get("MCP_PROXY_HOST", "").strip() or DEFAULT_PROXY_HOST
        port, port_err = _parse_port(effective_env.get("MCP_PROXY_PORT"), DEFAULT_PROXY_PORT)
        allow_remote = _is_truthy(effective_env.get("MCP_ALLOW_REMOTE"))
        probe_host, host_err = _resolve_probe_host(host, allow_remote)
        if not port_err and port is not None and not host_err and probe_host is not None:
            url = f"http://{_format_http_host(probe_host)}:{port}/healthz"
            getter = http_get_fn or http_get_local
            status, _body, _err = _call_local_http_get(
                getter,
                url,
                timeout,
                headers={raw_header: "127.0.0.1"},
            )
            if status == 200:
                live_note = "; live proxy accepted header"
            elif status is not None:
                return CheckResult(
                    id="client_ip_header",
                    status="warn",
                    message=(
                        f"MCP_CLIENT_IP_HEADER={raw_header!r} is syntactically valid, "
                        f"but live proxy probe returned HTTP {status}."
                    ),
                    remediation="Inspect auth proxy logs for header validation or reverse-proxy issues.",
                )

    return CheckResult(
        id="client_ip_header",
        status="pass",
        message=f"MCP_CLIENT_IP_HEADER={raw_header!r} is valid{live_note}.",
    )


def check_public_https_reachability(
    public_host: str,
    *,
    local_only: bool = False,
    timeout: float = DEFAULT_REMOTE_TIMEOUT,
    http_get_fn: Any = None,
    effective_env: Optional[Mapping[str, str]] = None,
) -> CheckResult:
    if local_only:
        return CheckResult(
            id="public_https_reachability",
            status="skip",
            message="Skipped public HTTPS reachability check (--local-only).",
        )
    if not public_host or public_host == PLACEHOLDER_PUBLIC_HOST:
        return CheckResult(
            id="public_https_reachability",
            status="skip",
            message="Skipped public HTTPS reachability check (MCP_PUBLIC_HOST not configured).",
        )

    env_map = effective_env or {}
    proxy_port, _ = _parse_port(env_map.get("MCP_PROXY_PORT"), DEFAULT_PROXY_PORT)
    target_proxy_port = proxy_port if proxy_port is not None else DEFAULT_PROXY_PORT

    url = f"https://{public_host}/.well-known/oauth-protected-resource"
    expected_prefix = f"https://{public_host}/"
    getter = http_get_fn or http_get_remote
    status, body, err = getter(url, timeout)
    if status is None:
        return CheckResult(
            id="public_https_reachability",
            status="fail",
            message=f"Public HTTPS probe failed for {url}: {err}.",
            remediation=(
                f"Verify your tunnel/reverse proxy (e.g. Tailscale Funnel) is running "
                f"and forwarding to 127.0.0.1:{target_proxy_port}."
            ),
        )
    if status != 200:
        return CheckResult(
            id="public_https_reachability",
            status="fail",
            message=f"Public HTTPS probe {url} returned HTTP {status}.",
            remediation="Ensure the reverse proxy forwards /.well-known/oauth-protected-resource to the auth proxy.",
        )
    try:
        data = json.loads(body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return CheckResult(
            id="public_https_reachability",
            status="fail",
            message=f"Public HTTPS probe {url} returned invalid JSON.",
            remediation="Verify the public hostname routes to GeminiWebMCP src/server.py.",
        )
    if not isinstance(data, dict):
        return CheckResult(
            id="public_https_reachability",
            status="fail",
            message=f"Public HTTPS probe {url} returned non-object JSON.",
            remediation="Verify the public hostname routes to GeminiWebMCP src/server.py.",
        )

    resource = data.get("resource")
    if not isinstance(resource, str) or not resource.lower().startswith(expected_prefix.lower()):
        return CheckResult(
            id="public_https_reachability",
            status="fail",
            message=(
                f"Public HTTPS metadata at {url} has unexpected 'resource'={resource!r} "
                f"(expected prefix {expected_prefix!r})."
            ),
            remediation="Ensure MCP_PUBLIC_HOST on the auth proxy matches your public HTTPS hostname.",
        )

    return CheckResult(
        id="public_https_reachability",
        status="pass",
        message=f"Public HTTPS endpoint reachable at {url} (resource={resource!r}).",
    )


def _extract_funnel_target_ports(combined: str) -> List[int]:
    """Parse unique local target ports from `tailscale funnel status` output."""
    target_ports: List[int] = []
    for match in _FUNNEL_TARGET_RE.finditer(combined):
        try:
            pnum = int(match.group(1))
        except ValueError:
            continue
        if pnum not in target_ports:
            target_ports.append(pnum)
    return target_ports


def _evaluate_funnel_ports(
    target_ports: List[int],
    target_proxy_port: int,
    internal_bridge_port: int,
    internal_admin_port: int,
) -> CheckResult:
    """Evaluate discovered Tailscale Funnel ports against configured service ports."""
    exposed_internal: List[str] = []
    if internal_bridge_port != target_proxy_port and internal_bridge_port in target_ports:
        exposed_internal.append(f"Bridge port {internal_bridge_port}")
    if internal_admin_port != target_proxy_port and internal_admin_port in target_ports:
        exposed_internal.append(f"Admin port {internal_admin_port}")
    if exposed_internal:
        return CheckResult(
            id="tailscale_funnel",
            status="fail",
            message=(
                "Tailscale Funnel exposes internal service port(s): "
                + ", ".join(exposed_internal)
                + "!"
            ),
            remediation=(
                "Remove internal port routes from Tailscale Funnel immediately and only "
                f"expose the auth proxy with `tailscale funnel --bg {target_proxy_port}`."
            ),
        )

    if target_ports and target_proxy_port not in target_ports:
        ports_desc = ", ".join(str(p) for p in target_ports)
        return CheckResult(
            id="tailscale_funnel",
            status="warn",
            message=(
                f"Tailscale Funnel is active, but forwards to port(s) {ports_desc} "
                f"instead of configured MCP_PROXY_PORT ({target_proxy_port})."
            ),
            remediation=f"Update Funnel to forward to the auth proxy: `tailscale funnel --bg {target_proxy_port}`.",
        )

    if target_proxy_port in target_ports:
        return CheckResult(
            id="tailscale_funnel",
            status="pass",
            message=f"Tailscale Funnel is active and forwarding to local port {target_proxy_port}.",
        )

    return CheckResult(
        id="tailscale_funnel",
        status="warn",
        message=(
            "Tailscale Funnel appears active, but no route targeting "
            f"127.0.0.1:{target_proxy_port} or localhost:{target_proxy_port} was detected."
        ),
        remediation=f"Verify `tailscale funnel status` forwards to `http://127.0.0.1:{target_proxy_port}`.",
    )


def check_tailscale_funnel(
    *,
    local_only: bool = False,
    which_fn: Any = None,
    run_fn: Any = None,
    effective_env: Optional[Mapping[str, str]] = None,
) -> CheckResult:
    if local_only:
        return CheckResult(
            id="tailscale_funnel",
            status="skip",
            message="Skipped Tailscale Funnel check (--local-only).",
        )

    env_map = effective_env or {}
    proxy_port, _ = _parse_port(env_map.get("MCP_PROXY_PORT"), DEFAULT_PROXY_PORT)
    bridge_port, _ = _parse_port(env_map.get("MCP_BRIDGE_PORT"), DEFAULT_BRIDGE_PORT)
    admin_port, _ = _parse_port(env_map.get("MCP_ADMIN_PORT"), DEFAULT_ADMIN_PORT)
    target_proxy_port = proxy_port if proxy_port is not None else DEFAULT_PROXY_PORT
    internal_bridge_port = bridge_port if bridge_port is not None else DEFAULT_BRIDGE_PORT
    internal_admin_port = admin_port if admin_port is not None else DEFAULT_ADMIN_PORT

    lookup = which_fn or _which_executable
    ts_bin = lookup("tailscale")
    if not ts_bin:
        return CheckResult(
            id="tailscale_funnel",
            status="skip",
            message="tailscale CLI not found on PATH; skipping Funnel check.",
        )

    runner = run_fn or subprocess.run
    try:
        proc = runner(
            [ts_bin, "funnel", "status"],
            capture_output=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return CheckResult(
            id="tailscale_funnel",
            status="warn",
            message=f"Could not run `tailscale funnel status`: {exc}.",
            remediation="Verify Tailscale daemon is running if you use Tailscale Funnel.",
        )

    funnel_stdout = _decode_process_output(getattr(proc, "stdout", None))
    funnel_stderr = _decode_process_output(getattr(proc, "stderr", None))
    combined = (funnel_stdout + "\n" + funnel_stderr).strip()
    if proc.returncode != 0:
        return CheckResult(
            id="tailscale_funnel",
            status="warn",
            message=f"`tailscale funnel status` exited with code {proc.returncode}.",
            remediation="Run `tailscale funnel status` manually to verify Funnel configuration.",
        )

    low = combined.lower()
    if not combined or "no serve config" in low or "funnel off" in low:
        return CheckResult(
            id="tailscale_funnel",
            status="warn",
            message="Tailscale is installed, but Funnel does not appear to be active.",
            remediation=(
                f"Enable Funnel with `tailscale funnel --bg {target_proxy_port}` "
                "if using Tailscale for public HTTPS."
            ),
        )

    target_ports = _extract_funnel_target_ports(combined)
    return _evaluate_funnel_ports(
        target_ports,
        target_proxy_port,
        internal_bridge_port,
        internal_admin_port,
    )

