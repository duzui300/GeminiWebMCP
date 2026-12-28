"""Overview telemetry aggregation and chronologically merged, redacted logs."""

from __future__ import annotations

import time
import urllib.parse
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from common.aggregate import resolve_aggregate_mode as _resolve_aggregate_mode
from common.net import format_http_host as _format_http_host
from common.types import LogEntryDict, ProxyCallerProtocol

from .oauth_service import build_sanitized_oauth_state_from_store
from .rpc_client import LoopbackRequestFn, loopback_http_request, redact_text
from .servers_service import load_registry_snapshot, serialize_bundle_spec

ServiceCaller = ProxyCallerProtocol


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
    earliest_exp = None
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
    env: Optional[Mapping[str, str]] = None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], str, Optional[str], Optional[str]]:
    servers_summary: List[Dict[str, Any]] = []
    bundles_summary: List[Dict[str, Any]] = []
    default_server = "default"
    aggregate_mode: Optional[str] = None
    registry_error: Optional[str] = None
    try:
        snap = load_registry_snapshot(registry_path, env=env)
        default_server = snap.default_server
        aggregate_mode = snap.aggregate_mode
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
        enabled_ids = {sp.id for sp in snap.list_enabled_servers()}
        for bundle in snap.list_bundles():
            bundles_summary.append(
                serialize_bundle_spec(
                    bundle,
                    proxy_port=proxy_port,
                    public_host=public_host,
                    public_base_domain=public_base_domain,
                    enabled_server_ids=enabled_ids,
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
    env: Optional[Mapping[str, str]] = None,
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
        env=env,
    )
    clean_host = str(public_host or "").strip().lower().rstrip(".")
    clean_base = str(public_base_domain or "").strip().lower().rstrip(".")
    aggregated_url = f"https://{clean_host}/mcp" if clean_host else f"http://127.0.0.1:{proxy_port}/mcp"
    enabled_count = sum(1 for item in servers_summary if item.get("enabled", True))
    agg = _resolve_aggregate_mode(aggregate_mode, enabled_count=enabled_count, env=env)
    formatted_bind = _format_http_host(bind_host)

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
        "aggregate_mode": aggregate_mode or "auto",
        "effective_aggregate_mode": agg.effective_mode,
        "aggregate_mode_source": agg.source,
        "aggregate_active": agg.active,
        "aggregated_url": aggregated_url,
        "public_base_domain": clean_base,
        "servers": servers_summary,
        "bundles": bundles_summary,
        "registry_error": registry_error,
    }


_LOG_LEVEL_ALIASES: Dict[str, str] = {
    "WARN": "WARNING",
    "ERR": "ERROR",
}


def _normalize_log_level(level: Any) -> str:
    """Normalize log level aliases (WARN -> WARNING, ERR -> ERROR)."""
    raw = str(level or "").strip().upper()
    return _LOG_LEVEL_ALIASES.get(raw, raw)


def _parse_logs_query(query: str) -> Tuple[Optional[Dict[str, Any]], Optional[Tuple[int, str]]]:
    qs = urllib.parse.parse_qs(query)
    try:
        raw_after = (qs.get("after") or [""])[0].strip()
        default_after = max(0, int(raw_after)) if raw_after else 0
        raw_bridge_after = (qs.get("bridge_after") or [""])[0].strip()
        raw_proxy_after = (qs.get("proxy_after") or [""])[0].strip()
        bridge_after = max(0, int(raw_bridge_after)) if raw_bridge_after else default_after
        proxy_after = max(0, int(raw_proxy_after)) if raw_proxy_after else default_after
        limit = max(1, min(500, int((qs.get("limit") or ["100"])[0])))
    except ValueError:
        return None, (400, "invalid_query")

    raw_service = (qs.get("service") or [""])[0].strip().lower()
    raw_source = (qs.get("source") or [""])[0].strip().lower()
    service_filter = raw_service or raw_source or "all"
    if service_filter not in ("all", "bridge", "proxy"):
        service_filter = "all"
    return {
        "bridge_after": bridge_after,
        "proxy_after": proxy_after,
        "bridge_epoch": (qs.get("bridge_epoch") or [""])[0].strip(),
        "proxy_epoch": (qs.get("proxy_epoch") or [""])[0].strip(),
        "limit": limit,
        "service_filter": service_filter,
        "level_filter": _normalize_log_level((qs.get("level") or [""])[0]),
        "query_filter": (qs.get("q") or [""])[0].strip().lower(),
    }, None


def _extract_service_entries(
    service: str,
    data: Dict[str, Any],
    resp_epoch: str,
    known_secrets: Sequence[str],
) -> List[LogEntryDict]:
    entries: List[LogEntryDict] = []
    for entry in data.get("entries", []):
        if isinstance(entry, dict):
            item: LogEntryDict = {
                "seq": int(entry.get("seq", 0)),
                "ts": str(entry.get("ts", "")),
                "service": service,
                "level": str(entry.get("level", "INFO")).upper(),
                "message": redact_text(str(entry.get("message", "")), extra_secrets=known_secrets),
            }
            if resp_epoch:
                item["epoch"] = resp_epoch
            entries.append(item)
    return entries


def _fetch_service_logs(
    service: str,
    after: int,
    limit: int,
    caller: ServiceCaller,
    known_secrets: Sequence[str],
    *,
    epoch: str = "",
) -> Tuple[bool, int, str, List[LogEntryDict], bool]:
    status, data, err = caller("GET", f"/internal/logs?after={after}&limit={limit}")
    if err is not None or status != 200 or not isinstance(data, dict):
        return False, after, epoch, [], False
    next_seq = int(data.get("next_seq", after))
    resp_epoch = str(data.get("epoch") or "").strip()
    restarted = bool(
        (epoch and resp_epoch and resp_epoch != epoch)
        or (after > 0 and next_seq < after)
    )
    if restarted and after > 0:
        r_status, r_data, r_err = caller("GET", f"/internal/logs?after=0&limit={limit}")
        if r_err is None and r_status == 200 and isinstance(r_data, dict):
            data = r_data
            next_seq = int(data.get("next_seq", 0))
            resp_epoch = str(data.get("epoch") or resp_epoch).strip()
    entries = _extract_service_entries(service, data, resp_epoch, known_secrets)
    return True, next_seq, resp_epoch, entries, restarted


def _compute_window_next_seq(
    *,
    service: str,
    reachable: bool,
    restarted: bool,
    prior_after: int,
    fetched_next_seq: int,
    window_entries: Sequence[LogEntryDict],
    deferred_entries: Sequence[LogEntryDict],
) -> int:
    if not reachable:
        return prior_after
    has_deferred = any(e.get("service") == service for e in deferred_entries)
    if not has_deferred:
        return fetched_next_seq
    included_seqs = [
        int(e["seq"])
        for e in window_entries
        if e.get("service") == service and isinstance(e.get("seq"), int)
    ]
    if included_seqs:
        return max(included_seqs)
    return 0 if restarted else prior_after


def get_logs(
    query: str,
    *,
    known_secrets: Sequence[str],
    bridge_caller: ServiceCaller,
    proxy_caller: ServiceCaller,
) -> Tuple[int, Dict[str, Any]]:
    """Fetch, redact, chronologically merge, and filter bridge & proxy logs."""
    params, err = _parse_logs_query(query)
    if err is not None:
        return err[0], {"error": err[1]}
    if params is None:
        return 400, {"error": "invalid_query"}

    merged: List[LogEntryDict] = []
    bridge_next_seq = params["bridge_after"]
    proxy_next_seq = params["proxy_after"]
    bridge_epoch = params["bridge_epoch"]
    proxy_epoch = params["proxy_epoch"]
    bridge_reachable = False
    proxy_reachable = False
    bridge_restarted = False
    proxy_restarted = False

    if params["service_filter"] in ("all", "bridge"):
        (
            bridge_reachable,
            bridge_next_seq,
            bridge_epoch,
            b_entries,
            bridge_restarted,
        ) = _fetch_service_logs(
            "bridge",
            params["bridge_after"],
            params["limit"],
            bridge_caller,
            known_secrets,
            epoch=params["bridge_epoch"],
        )
        merged.extend(b_entries)

    if params["service_filter"] in ("all", "proxy"):
        (
            proxy_reachable,
            proxy_next_seq,
            proxy_epoch,
            p_entries,
            proxy_restarted,
        ) = _fetch_service_logs(
            "proxy",
            params["proxy_after"],
            params["limit"],
            proxy_caller,
            known_secrets,
            epoch=params["proxy_epoch"],
        )
        merged.extend(p_entries)

    merged.sort(key=lambda e: (str(e.get("ts", "")), str(e.get("service", "")), int(e.get("seq", 0))))
    limit = params["limit"]
    window = merged[:limit]
    deferred = merged[limit:]

    bridge_next_seq = _compute_window_next_seq(
        service="bridge",
        reachable=bridge_reachable,
        restarted=bridge_restarted,
        prior_after=params["bridge_after"],
        fetched_next_seq=bridge_next_seq,
        window_entries=window,
        deferred_entries=deferred,
    )
    proxy_next_seq = _compute_window_next_seq(
        service="proxy",
        reachable=proxy_reachable,
        restarted=proxy_restarted,
        prior_after=params["proxy_after"],
        fetched_next_seq=proxy_next_seq,
        window_entries=window,
        deferred_entries=deferred,
    )

    level_filter = params["level_filter"]
    query_filter = params["query_filter"]
    filtered: List[LogEntryDict] = []
    for item in window:
        if level_filter and level_filter != "ALL" and _normalize_log_level(item.get("level")) != level_filter:
            continue
        if query_filter:
            haystack = f"{item.get('service', '')} {item.get('level', '')} {item.get('message', '')}".lower()
            if query_filter not in haystack:
                continue
        filtered.append(item)

    return 200, {
        "entries": filtered,
        "bridge_next_seq": bridge_next_seq,
        "proxy_next_seq": proxy_next_seq,
        "bridge_epoch": bridge_epoch,
        "proxy_epoch": proxy_epoch,
        "bridge_reachable": bridge_reachable,
        "proxy_reachable": proxy_reachable,
    }
