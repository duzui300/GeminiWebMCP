"""Overview telemetry aggregation and chronologically merged, redacted logs."""

from __future__ import annotations

import time
import urllib.parse
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from .oauth_service import build_sanitized_oauth_state_from_store
from .rpc_client import LoopbackRequestFn, loopback_http_request, redact_text
from .servers_service import load_registry_snapshot, serialize_bundle_spec

ServiceCaller = Callable[..., Tuple[Optional[int], Any, Optional[str]]]


DEFAULT_PENDING_TTL_SECONDS = 300


def _extract_pending_expiry_meta(pending_records: Sequence[Any]) -> Tuple[Optional[float], int]:
    """Derive earliest pending expires_at timestamp and TTL seconds from active pending records."""
    earliest_expires: Optional[float] = None
    ttl_seconds = DEFAULT_PENDING_TTL_SECONDS
    for rec in pending_records:
        if not isinstance(rec, dict):
            continue
        raw_exp = rec.get("expires_at")
        if not isinstance(raw_exp, (int, float)) or raw_exp <= 0:
            continue
        exp_val = float(raw_exp)
        if earliest_expires is None or exp_val < earliest_expires:
            earliest_expires = exp_val
            raw_created = rec.get("created_at")
            if isinstance(raw_created, (int, float)) and raw_created > 0 and exp_val > float(raw_created):
                ttl_seconds = max(1, int(round(exp_val - float(raw_created))))
            else:
                ttl_seconds = DEFAULT_PENDING_TTL_SECONDS
    return earliest_expires, ttl_seconds


def _resolve_overview_oauth(
    *,
    conf_dir: str,
    store_path: str,
    proxy_port: int,
    proxy_caller: ServiceCaller,
    http_request: LoopbackRequestFn = loopback_http_request,
) -> Tuple[bool, str, int, int, int, Optional[float], int, Optional[str]]:
    p_status, p_data, p_err = proxy_caller("GET", "/internal/oauth/state")
    proxy_reachable = p_err is None and p_status == 200 and isinstance(p_data, dict)
    if proxy_reachable and isinstance(p_data, dict):
        pending_list = p_data.get("pending", [])
        if not isinstance(pending_list, list):
            pending_list = []
        earliest_exp, pending_ttl = _extract_pending_expiry_meta(pending_list)
        return (
            True,
            "proxy",
            len(pending_list),
            len(p_data.get("clients", [])),
            len(p_data.get("tokens", [])),
            earliest_exp,
            pending_ttl,
            None,
        )

    proxy_auth_error: Optional[str] = None
    if p_err is None and p_status in (401, 403):
        proxy_reachable = True
        proxy_auth_error = f"Proxy rejected internal authentication (HTTP {p_status})."
    else:
        # Check plain /healthz to distinguish unreachable vs auth mismatch
        hz_status, _, _, hz_err = http_request(proxy_port, "GET", "/healthz", timeout=2.0)
        if hz_err is None and hz_status == 200:
            proxy_reachable = True

    pending_count = 0
    clients_count = 0
    tokens_count = 0
    earliest_exp: Optional[float] = None
    pending_ttl = DEFAULT_PENDING_TTL_SECONDS
    try:
        offline = build_sanitized_oauth_state_from_store(conf_dir, store_path)
        pending_list = offline.get("pending", [])
        pending_count = len(pending_list)
        clients_count = len(offline["clients"])
        tokens_count = len(offline["tokens"])
        earliest_exp, pending_ttl = _extract_pending_expiry_meta(pending_list)
    except Exception:
        pass
    return (
        proxy_reachable,
        "offline_store",
        pending_count,
        clients_count,
        tokens_count,
        earliest_exp,
        pending_ttl,
        proxy_auth_error,
    )


def _build_servers_summary(
    registry_path: str,
    *,
    proxy_port: int = 8020,
    public_host: str = "",
    public_base_domain: str = "",
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], str, str, Optional[str]]:
    servers_summary: List[Dict[str, Any]] = []
    bundles_summary: List[Dict[str, Any]] = []
    default_server = "default"
    aggregate_mode = "auto"
    registry_error: Optional[str] = None
    try:
        snap = load_registry_snapshot(registry_path)
        default_server = snap.default_server
        aggregate_mode = snap.aggregate_mode or "auto"
        for spec in snap.list_servers():
            servers_summary.append({
                "id": spec.id,
                "enabled": spec.enabled,
                "is_default": spec.id == snap.default_server,
                "pool_size": spec.pool.pool_size,
                "session_isolation": spec.pool.isolation,
                "endpoint_path": f"/mcp/{spec.id}",
                "description": spec.description,
                "host_alias": spec.host_alias,
            })
        for bundle in snap.list_bundles():
            bundles_summary.append(
                serialize_bundle_spec(
                    bundle,
                    proxy_port=proxy_port,
                    public_host=public_host,
                    public_base_domain=public_base_domain,
                )
            )
    except Exception as exc:
        registry_error = str(exc)
    return servers_summary, bundles_summary, default_server, aggregate_mode, registry_error


def get_overview(
    *,
    bind_host: str,
    bound_port: int,
    bridge_port: int,
    proxy_port: int,
    public_host: str,
    public_base_domain: str = "",
    conf_dir: str,
    store_path: str,
    registry_path: str,
    bridge_caller: ServiceCaller,
    proxy_caller: ServiceCaller,
    http_request: LoopbackRequestFn = loopback_http_request,
) -> Tuple[int, Dict[str, Any]]:
    """Aggregate bridge health, OAuth summary counts, and configured server summaries."""
    b_status, b_data, b_err = bridge_caller("GET", "/healthz", require_token=False)
    bridge_reachable = b_err is None and b_status == 200 and isinstance(b_data, dict)
    bridge_health = b_data if bridge_reachable else None

    (
        proxy_reachable,
        oauth_source,
        pending_count,
        clients_count,
        tokens_count,
        earliest_pending_expires_at,
        pending_ttl_seconds,
        proxy_auth_error,
    ) = _resolve_overview_oauth(
        conf_dir=conf_dir,
        store_path=store_path,
        proxy_port=proxy_port,
        proxy_caller=proxy_caller,
        http_request=http_request,
    )
    (
        servers_summary,
        bundles_summary,
        default_server,
        aggregate_mode,
        registry_error,
    ) = _build_servers_summary(
        registry_path,
        proxy_port=proxy_port,
        public_host=public_host,
        public_base_domain=public_base_domain,
    )
    clean_host = str(public_host or "").strip().lower().rstrip(".")
    clean_base = str(public_base_domain or "").strip().lower().rstrip(".")
    aggregated_url = f"https://{clean_host}/mcp" if clean_host else f"http://127.0.0.1:{proxy_port}/mcp"
    formatted_bind = f"[{bind_host}]" if ":" in bind_host and not bind_host.startswith("[") else bind_host

    oauth_summary: Dict[str, Any] = {
        "source": oauth_source,
        "pending_count": pending_count,
        "clients_count": clients_count,
        "tokens_count": tokens_count,
        "earliest_pending_expires_at": earliest_pending_expires_at,
        "pending_ttl_seconds": pending_ttl_seconds,
    }
    if proxy_auth_error:
        oauth_summary["proxy_auth_error"] = proxy_auth_error

    return 200, {
        "epoch": int(time.time()),
        "isolation": {
            "admin_bind": f"{formatted_bind}:{bound_port}",
            "bridge_bind": f"127.0.0.1:{bridge_port}",
            "proxy_bind": f"127.0.0.1:{proxy_port}",
            "public_host": public_host,
            "public_base_domain": clean_base,
            "bridge_reachable": bridge_reachable,
            "proxy_reachable": proxy_reachable,
            "tunnel_isolated": True,
        },
        "bridge": bridge_health,
        "bridge_error": b_err if not bridge_reachable else None,
        "oauth": oauth_summary,
        "default_server": default_server,
        "aggregate_mode": aggregate_mode,
        "aggregated_url": aggregated_url,
        "public_base_domain": clean_base,
        "servers": servers_summary,
        "bundles": bundles_summary,
        "registry_error": registry_error,
    }


def _parse_logs_query(query: str) -> Tuple[Optional[Dict[str, Any]], Optional[Tuple[int, str]]]:
    qs = urllib.parse.parse_qs(query)
    try:
        bridge_after = max(0, int((qs.get("bridge_after") or ["0"])[0]))
        proxy_after = max(0, int((qs.get("proxy_after") or ["0"])[0]))
        limit = max(1, min(500, int((qs.get("limit") or ["100"])[0])))
    except ValueError:
        return None, (400, "invalid_query")

    service_filter = (qs.get("service") or ["all"])[0].strip().lower()
    if service_filter not in ("all", "bridge", "proxy"):
        service_filter = "all"
    return {
        "bridge_after": bridge_after,
        "proxy_after": proxy_after,
        "limit": limit,
        "service_filter": service_filter,
        "level_filter": (qs.get("level") or [""])[0].strip().upper(),
        "query_filter": (qs.get("q") or [""])[0].strip().lower(),
    }, None


def _fetch_service_logs(
    service: str,
    after: int,
    limit: int,
    caller: ServiceCaller,
    known_secrets: Sequence[str],
) -> Tuple[bool, int, List[Dict[str, Any]]]:
    status, data, err = caller("GET", f"/internal/logs?after={after}&limit={limit}")
    if err is not None or status != 200 or not isinstance(data, dict):
        return False, after, []
    next_seq = int(data.get("next_seq", after))
    entries: List[Dict[str, Any]] = []
    for entry in data.get("entries", []):
        if isinstance(entry, dict):
            entries.append({
                "seq": entry.get("seq", 0),
                "ts": str(entry.get("ts", "")),
                "service": service,
                "level": str(entry.get("level", "INFO")).upper(),
                "message": redact_text(str(entry.get("message", "")), extra_secrets=known_secrets),
            })
    return True, next_seq, entries


def get_logs(
    query: str,
    *,
    known_secrets: Sequence[str],
    bridge_caller: ServiceCaller,
    proxy_caller: ServiceCaller,
) -> Tuple[int, Dict[str, Any]]:
    """Fetch, redact, chronologically merge, and filter bridge & proxy logs."""
    params, err = _parse_logs_query(query)
    if err is not None or params is None:
        return err[0], {"error": err[1]}

    merged: List[Dict[str, Any]] = []
    bridge_next_seq = params["bridge_after"]
    proxy_next_seq = params["proxy_after"]
    bridge_reachable = False
    proxy_reachable = False

    if params["service_filter"] in ("all", "bridge"):
        bridge_reachable, bridge_next_seq, b_entries = _fetch_service_logs(
            "bridge", params["bridge_after"], params["limit"], bridge_caller, known_secrets
        )
        merged.extend(b_entries)

    if params["service_filter"] in ("all", "proxy"):
        proxy_reachable, proxy_next_seq, p_entries = _fetch_service_logs(
            "proxy", params["proxy_after"], params["limit"], proxy_caller, known_secrets
        )
        merged.extend(p_entries)

    merged.sort(key=lambda e: (e["ts"], e["service"], e["seq"]))
    level_filter = params["level_filter"]
    query_filter = params["query_filter"]
    filtered: List[Dict[str, Any]] = []
    for item in merged:
        if level_filter and level_filter != "ALL" and item["level"] != level_filter:
            continue
        if query_filter:
            haystack = f"{item['service']} {item['level']} {item['message']}".lower()
            if query_filter not in haystack:
                continue
        filtered.append(item)

    limit = params["limit"]
    if len(filtered) > limit:
        filtered = filtered[-limit:]

    return 200, {
        "entries": filtered,
        "bridge_next_seq": bridge_next_seq,
        "proxy_next_seq": proxy_next_seq,
        "bridge_reachable": bridge_reachable,
        "proxy_reachable": proxy_reachable,
    }
