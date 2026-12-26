"""Read-only setup readiness diagnostics backed by co-deployed src/doctor.py."""

from __future__ import annotations

import os
import threading
import time
import urllib.parse
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

import doctor as doctor_mod
import registry as mcp_registry
from .rpc_client import redact_text

DEFAULT_CACHE_TTL_SECONDS = 10.0
DEFAULT_LOCAL_PROBE_TIMEOUT = 2.0
DEFAULT_REMOTE_PROBE_TIMEOUT = 3.5

_CHECK_METADATA: Dict[str, Tuple[str, str]] = {
    "python_version": ("runtime_registry", "Python Runtime"),
    "registry_validity": ("runtime_registry", "MCP Registry Manifest"),
    "node_npx": ("runtime_registry", "Node.js & npx Runtime"),
    "node_npx_prerequisite": ("runtime_registry", "Node.js & npx Runtime"),
    "config_dir_hygiene": ("config_secrets", "Config Directory Hygiene"),
    "secret_files_presence": ("config_secrets", "Secret Files & Store"),
    "bridge_token_alignment": ("config_secrets", "Bridge Token Alignment"),
    "config_parity": ("config_secrets", "Port & Config Parity"),
    "bridge_health": ("service_health", "Bridge Loopback"),
    "proxy_health": ("service_health", "OAuth Proxy Gateway"),
    "admin_health": ("service_health", "Local Admin Console"),
    "service_manager_status": ("service_health", "OS Service Manager"),
    "public_host_config": ("public_exposure", "Public Host Configuration"),
    "client_ip_header": ("public_exposure", "Client IP Header"),
    "public_https_reachability": ("public_exposure", "Public HTTPS Reachability"),
    "tailscale_funnel": ("public_exposure", "Tailscale Funnel"),
    "virtual_bundles": ("runtime_registry", "Virtual Bundles"),
    "gemini_multi_mcp_readiness": ("public_exposure", "Gemini Web Multi-MCP Readiness"),
    "subdomain_oauth_metadata": ("public_exposure", "Subdomain OAuth Metadata"),
}

_CATEGORY_ORDER: Tuple[Tuple[str, str], ...] = (
    ("runtime_registry", "Runtime & Registry"),
    ("config_secrets", "Config & Secrets"),
    ("service_health", "Service Health"),
    ("public_exposure", "Public Exposure"),
)


def _parse_bool_param(values: Sequence[str], default: bool = False) -> bool:
    if not values:
        return default
    raw = str(values[0]).strip().lower()
    if raw in ("1", "true", "yes", "on"):
        return True
    if raw in ("0", "false", "no", "off"):
        return False
    return default


def parse_diagnostics_query(query: str) -> Tuple[bool, bool]:
    """Parse ?local_only=1&refresh=1 query parameters."""
    qs = urllib.parse.parse_qs(query or "")
    local_only = _parse_bool_param(qs.get("local_only") or (), default=False)
    refresh = _parse_bool_param(qs.get("refresh") or (), default=False)
    return local_only, refresh


def _format_host_for_url(host: str) -> str:
    if ":" in host and not host.startswith("["):
        return f"[{host}]"
    return host


def _build_inprocess_local_getter(
    admin_host: str,
    admin_port: int,
    base_getter: Optional[Callable[[str, float], Tuple[Optional[int], bytes, Optional[str]]]] = None,
) -> Callable[[str, float], Tuple[Optional[int], bytes, Optional[str]]]:
    """Short-circuit self-probes to AdminServer /api/health to prevent deadlocks."""
    delegate = base_getter or doctor_mod._http_get_local
    formatted = _format_host_for_url(admin_host)
    self_health_urls = {
        f"http://{formatted}:{int(admin_port)}/api/health",
        f"http://127.0.0.1:{int(admin_port)}/api/health",
        f"http://localhost:{int(admin_port)}/api/health",
    }

    def _local_get(url: str, timeout: float) -> Tuple[Optional[int], bytes, Optional[str]]:
        if url in self_health_urls:
            return 200, b'{"ok":true,"status":"ok","service":"admin"}', None
        return delegate(url, timeout)

    return _local_get


def _collect_registry_context(
    registry_path: str,
    known_secrets: Sequence[str],
) -> Tuple[bool, Optional[str]]:
    """Inspect whether the active registry is synthetic or has a load error."""
    try:
        snap = mcp_registry.load_registry(path=registry_path)
        return bool(getattr(snap, "synthetic", False)), None
    except Exception as exc:
        return False, redact_text(str(exc), extra_secrets=known_secrets)


def _compute_overall_status(summary: Mapping[str, Any]) -> str:
    fail_count = int(summary.get("fail") or 0)
    warn_count = int(summary.get("warn") or 0)
    if fail_count > 0:
        return "ECLIPSE"
    if warn_count > 0:
        return "DEGRADED"
    return "SEALED"


def _build_diagnostics_env(
    *,
    bind_host: str,
    bound_port: int,
    bridge_port: int,
    proxy_port: int,
    conf_dir: str,
    registry_path: str,
    bridge_token_file: str,
    public_host: str,
    public_base_domain: str,
    base_env: Optional[Mapping[str, str]] = None,
) -> Dict[str, str]:
    env: Dict[str, str] = dict(os.environ if base_env is None else base_env)
    env["MCP_CONF_DIR"] = conf_dir
    env["MCP_PROXY_CONF"] = conf_dir
    env["MCP_ADMIN_HOST"] = bind_host
    env["MCP_ADMIN_PORT"] = str(int(bound_port))
    env["MCP_BRIDGE_PORT"] = str(int(bridge_port))
    env["MCP_UPSTREAM_PORT"] = str(int(bridge_port))
    env["MCP_PROXY_PORT"] = str(int(proxy_port))
    env["MCP_REGISTRY_FILE"] = registry_path
    env["MCP_BRIDGE_TOKEN_FILE"] = bridge_token_file
    if public_host:
        env["MCP_PUBLIC_HOST"] = public_host
    if public_base_domain:
        env["MCP_PUBLIC_BASE_DOMAIN"] = public_base_domain
    return env


def get_diagnostics(
    query: str = "",
    *,
    bind_host: str = "127.0.0.1",
    bound_port: int = 8030,
    bridge_port: int = 8010,
    proxy_port: int = 8020,
    conf_dir: str,
    registry_path: str,
    bridge_token_file: str = "",
    public_host: str = "",
    public_base_domain: str = "",
    known_secrets: Sequence[str] = (),
    cache_store: Optional[Dict[Any, Tuple[float, Dict[str, Any]]]] = None,
    cache_lock: Optional[threading.Lock] = None,
    cache_ttl: float = DEFAULT_CACHE_TTL_SECONDS,
    now_fn: Callable[[], float] = time.monotonic,
    run_diagnostics_fn: Optional[Callable[..., Dict[str, Any]]] = None,
    local_http_get_fn: Optional[Callable[[str, float], Tuple[Optional[int], bytes, Optional[str]]]] = None,
    remote_http_get_fn: Optional[Callable[[str, float], Tuple[Optional[int], bytes, Optional[str]]]] = None,
    which_fn: Any = None,
    run_fn: Any = None,
    base_env: Optional[Mapping[str, str]] = None,
) -> Tuple[int, Dict[str, Any]]:
    """Run (or serve cached) redacted doctor diagnostics with in-process admin self-health."""
    local_only, refresh = parse_diagnostics_query(query)
    cache_key = (bool(local_only),)
    lock = cache_lock if cache_lock is not None else threading.Lock()

    with lock:
        if cache_store is not None and not refresh:
            cached_entry = cache_store.get(cache_key)
            if cached_entry is not None:
                cached_ts, cached_payload = cached_entry
                if (now_fn() - cached_ts) < max(0.0, float(cache_ttl)):
                    result = dict(cached_payload)
                    result["cached"] = True
                    return 200, result

        diag_env = _build_diagnostics_env(
            bind_host=bind_host,
            bound_port=bound_port,
            bridge_port=bridge_port,
            proxy_port=proxy_port,
            conf_dir=conf_dir,
            registry_path=registry_path,
            bridge_token_file=bridge_token_file or os.path.join(conf_dir, "bridge_token"),
            public_host=public_host,
            public_base_domain=public_base_domain,
            base_env=base_env,
        )

        safe_local_getter = _build_inprocess_local_getter(
            bind_host, bound_port, base_getter=local_http_get_fn
        )
        runner = run_diagnostics_fn or doctor_mod.run_diagnostics
        raw_report = runner(
            conf_dir=conf_dir,
            local_only=local_only,
            env=diag_env,
            local_timeout=DEFAULT_LOCAL_PROBE_TIMEOUT,
            remote_timeout=DEFAULT_REMOTE_PROBE_TIMEOUT,
            local_http_get_fn=safe_local_getter,
            remote_http_get_fn=remote_http_get_fn,
            which_fn=which_fn,
            run_fn=run_fn,
        )

        # Extra defensive redaction pass across every returned string.
        sanitized_checks: List[Dict[str, Any]] = []
        for item in raw_report.get("checks", []):
            if not isinstance(item, dict):
                continue
            cid = str(item.get("id") or "unknown")
            category, label = _CHECK_METADATA.get(cid, ("runtime_registry", cid.replace("_", " ").title()))
            entry: Dict[str, Any] = {
                "id": cid,
                "category": category,
                "label": label,
                "status": str(item.get("status") or "fail"),
                "message": redact_text(str(item.get("message") or ""), extra_secrets=known_secrets),
            }
            if item.get("remediation"):
                entry["remediation"] = redact_text(
                    str(item.get("remediation")), extra_secrets=known_secrets
                )
            sanitized_checks.append(entry)

        summary = dict(raw_report.get("summary") or {})
        overall_status = _compute_overall_status(summary)
        registry_synthetic, registry_error = _collect_registry_context(registry_path, known_secrets)
        clean_public_host = redact_text(str(public_host or "").strip(), extra_secrets=known_secrets)
        clean_base_domain = redact_text(str(public_base_domain or "").strip(), extra_secrets=known_secrets)
        placeholder = getattr(doctor_mod, "PLACEHOLDER_PUBLIC_HOST", "your-machine.your-tailnet.ts.net")
        public_host_configured = bool(clean_public_host and clean_public_host != placeholder)

        payload: Dict[str, Any] = {
            "ok": bool(raw_report.get("ok", False)),
            "overall_status": overall_status,
            "local_only": local_only,
            "cached": False,
            "generated_at": int(time.time()),
            "summary": summary,
            "categories": [
                {"id": cat_id, "label": cat_label} for cat_id, cat_label in _CATEGORY_ORDER
            ],
            "checks": sanitized_checks,
            "context": {
                "public_host": clean_public_host,
                "public_base_domain": clean_base_domain,
                "public_host_configured": public_host_configured,
                "registry_synthetic": registry_synthetic,
                "registry_error": registry_error,
            },
        }
        if cache_store is not None:
            cache_store[cache_key] = (now_fn(), dict(payload))
        return 200, payload
