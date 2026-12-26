"""Diagnostics orchestrator and human-readable report formatter for doctor_pkg.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import os
from typing import Tuple, Any, Dict, List, Mapping, Optional, Set

from common.envfile import load_merged_env as _common_load_merged_env
from common.types import CheckResultDict, DiagnosticsReportDict, DiagnosticsSummaryDict

from .checks_config import (
    check_bridge_token_alignment,
    check_config_parity,
    check_public_host_config,
)
from .checks_multimcp import (
    check_gemini_multi_mcp_readiness,
    check_subdomain_oauth_metadata,
    check_virtual_bundles,
)
from .checks_network import (
    check_client_ip_header,
    check_public_https_reachability,
    check_tailscale_funnel,
)
from .checks_runtime import (
    check_config_dir_hygiene,
    check_node_npx,
    check_python_version,
    check_registry_validity,
    check_secret_files_presence,
)
from .checks_services import (
    check_admin_health,
    check_bridge_health,
    check_proxy_health,
    check_service_manager_status,
)
from .metadata import (
    DEFAULT_LOCAL_TIMEOUT,
    DEFAULT_REMOTE_TIMEOUT,
    VALID_STATUSES,
    _SAFE_ENV_FILE_KEYS,
    CheckResult,
)
from .probes import (
    _resolve_conf_dir,
    redact_text,
)

def run_diagnostics(
    *,
    conf_dir: Optional[str] = None,
    local_only: bool = False,
    env: Optional[Mapping[str, str]] = None,
    version_info: Optional[Tuple[int, ...]] = None,
    is_windows: Optional[bool] = None,
    local_timeout: float = DEFAULT_LOCAL_TIMEOUT,
    remote_timeout: float = DEFAULT_REMOTE_TIMEOUT,
    local_http_get_fn: Any = None,
    remote_http_get_fn: Any = None,
    which_fn: Any = None,
    run_fn: Any = None,
) -> DiagnosticsReportDict:
    """Run all read-only diagnostic checks and return a structured report dict."""
    base_env: Dict[str, str] = dict(os.environ if env is None else env)
    resolved_conf_dir = _resolve_conf_dir(conf_dir, base_env)

    # Read optional <conf_dir>/env as fallback beneath explicit process env.
    known_secrets: Set[str] = set()
    effective_env, parsed_env_file = _common_load_merged_env(
        resolved_conf_dir,
        base_env=base_env,
        safe_keys=_SAFE_ENV_FILE_KEYS,
    )
    known_secrets.update(parsed_env_file.secret_values)
    env_file_secret_keys = parsed_env_file.secret_keys_present

    # Collect known secret env values solely for defensive redaction.
    for sk in ("MCP_BRIDGE_TOKEN", "MCP_TOKEN", "MCP_SECRET"):
        sv = effective_env.get(sk, "").strip()
        if sv:
            known_secrets.add(sv)

    results: List[CheckResult] = []

    # 1. Python version
    results.append(check_python_version(version_info=version_info))

    # 2. Registry validity
    reg_result, snapshot = check_registry_validity(resolved_conf_dir, effective_env, known_secrets)
    results.append(reg_result)

    # 3. Node.js / npx prerequisite
    results.append(
        check_node_npx(
            snapshot,
            effective_env,
            which_fn=which_fn,
            run_fn=run_fn,
        )
    )

    # 4. Config directory & secret file hygiene
    results.append(
        check_config_dir_hygiene(
            resolved_conf_dir,
            is_windows=is_windows,
            run_fn=run_fn,
        )
    )

    # 5. Secret files presence & store.json validity
    results.append(
        check_secret_files_presence(
            resolved_conf_dir,
            effective_env,
            known_secrets,
            env_file_secret_keys=env_file_secret_keys,
        )
    )

    # 6. Public host configuration
    pub_result, public_host = check_public_host_config(resolved_conf_dir, effective_env)
    results.append(pub_result)

    # 7. Config parity
    results.append(check_config_parity(effective_env))

    # 8. Bridge loopback & /healthz
    bridge_result = check_bridge_health(
        effective_env,
        timeout=local_timeout,
        http_get_fn=local_http_get_fn,
    )
    results.append(bridge_result)

    # 9. Auth proxy loopback & /healthz
    proxy_result = check_proxy_health(
        effective_env,
        timeout=local_timeout,
        http_get_fn=local_http_get_fn,
    )
    results.append(proxy_result)

    # 10. Bridge token alignment (static + optional live loopback auth check)
    results.append(
        check_bridge_token_alignment(
            resolved_conf_dir,
            effective_env,
            known_secrets,
            env_file_secret_keys=env_file_secret_keys,
            bridge_healthy=(bridge_result.status == "pass"),
            proxy_healthy=(proxy_result.status == "pass"),
            timeout=local_timeout,
            http_get_fn=local_http_get_fn,
        )
    )

    # 11. Local Admin GUI loopback & probe
    results.append(
        check_admin_health(
            effective_env,
            timeout=local_timeout,
            http_get_fn=local_http_get_fn,
        )
    )

    # 12. OS service manager status (read-only)
    results.append(
        check_service_manager_status(
            which_fn=which_fn,
            run_fn=run_fn,
        )
    )

    # 13. Client IP header configuration & validation
    results.append(
        check_client_ip_header(
            resolved_conf_dir,
            effective_env,
            public_host=public_host,
            proxy_healthy=(proxy_result.status == "pass"),
            timeout=local_timeout,
            http_get_fn=local_http_get_fn,
        )
    )

    # 14. Public HTTPS reachability (optional unless --local-only)
    results.append(
        check_public_https_reachability(
            public_host,
            local_only=local_only,
            timeout=remote_timeout,
            http_get_fn=remote_http_get_fn,
            effective_env=effective_env,
        )
    )

    # 15. Tailscale Funnel status (optional unless --local-only)
    results.append(
        check_tailscale_funnel(
            local_only=local_only,
            which_fn=which_fn,
            run_fn=run_fn,
            effective_env=effective_env,
        )
    )

    # 16. Gemini Web multi-MCP readiness & hostname deduplication risk
    results.append(
        check_gemini_multi_mcp_readiness(
            snapshot,
            resolved_conf_dir,
            effective_env,
        )
    )

    # 17. Virtual bundles validation
    results.append(check_virtual_bundles(snapshot))

    # 18. Per-subdomain OAuth protected-resource metadata consistency
    results.append(
        check_subdomain_oauth_metadata(
            snapshot,
            resolved_conf_dir,
            effective_env,
            local_only=local_only,
            timeout=remote_timeout,
            http_get_fn=remote_http_get_fn,
        )
    )

    # Defensive redaction pass across every emitted string.
    sanitized_checks: List[CheckResultDict] = []
    counts: Dict[str, int] = {"pass": 0, "warn": 0, "fail": 0, "skip": 0}
    for item in results:
        status = item.status if item.status in VALID_STATUSES else "fail"
        counts[status] += 1
        entry: CheckResultDict = {
            "id": item.id,
            "status": status,
            "message": redact_text(item.message, known_secrets),
        }
        if item.remediation:
            entry["remediation"] = redact_text(item.remediation, known_secrets)
        sanitized_checks.append(entry)

    summary: DiagnosticsSummaryDict = {
        "total": len(sanitized_checks),
        "pass": counts["pass"],
        "warn": counts["warn"],
        "fail": counts["fail"],
        "skip": counts["skip"],
    }
    return {
        "ok": counts["fail"] == 0,
        "summary": summary,
        "checks": sanitized_checks,
    }


def format_human_report(report: Mapping[str, Any]) -> str:
    """Format a diagnostic report dict into readable CLI text."""
    lines: List[str] = ["GeminiWebMCP Doctor", "=" * 60]
    tag_map = {"pass": "PASS", "warn": "WARN", "fail": "FAIL", "skip": "SKIP"}
    for chk in report.get("checks", []):
        tag = tag_map.get(str(chk.get("status", "")), "INFO")
        cid = chk.get("id", "unknown")
        msg = chk.get("message", "")
        lines.append(f"[{tag}] {cid}: {msg}")
        rem = chk.get("remediation")
        if rem:
            lines.append(f"       -> {rem}")
    summary = report.get("summary", {})
    lines.append("-" * 60)
    overall = "OK" if report.get("ok") else "FAILED"
    lines.append(
        f"Result: {overall} "
        f"(pass={summary.get('pass', 0)}, warn={summary.get('warn', 0)}, "
        f"fail={summary.get('fail', 0)}, skip={summary.get('skip', 0)}, "
        f"total={summary.get('total', 0)})"
    )
    return "\n".join(lines)

