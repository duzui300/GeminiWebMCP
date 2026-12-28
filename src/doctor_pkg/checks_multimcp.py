"""Multi-MCP readiness, virtual bundle, and subdomain OAuth metadata checks.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import json
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from common.aggregate import resolve_aggregate_mode as _resolve_aggregate_mode

from .metadata import (
    DEFAULT_REMOTE_TIMEOUT,
    _AGGREGATE_OFF_VALUES,
    _AGGREGATE_VALID_MODES,
    _DNS_LABEL_RE,
    CheckResult,
)
from .probes import (
    _resolve_public_base_domain,
    http_get_remote,
)

def _snapshot_servers_and_bundles(
    snapshot: Optional[Any],
) -> Tuple[List[Any], List[Any], Dict[str, Any], Optional[str]]:
    """Extract (all_servers, enabled_servers, bundles_map, aggregate_mode) from a snapshot or dict."""
    if snapshot is None:
        return [], [], {}, None
    if hasattr(snapshot, "list_servers") and hasattr(snapshot, "list_enabled_servers"):
        all_srvs = list(snapshot.list_servers())
        enabled_srvs = list(snapshot.list_enabled_servers())
        bundles = dict(getattr(snapshot, "bundles", {}) or {})
        agg_mode = getattr(snapshot, "aggregate_mode", None)
        return all_srvs, enabled_srvs, bundles, agg_mode
    if isinstance(snapshot, dict):
        raw_servers = snapshot.get("servers")
        all_srvs = []
        enabled_srvs = []
        if isinstance(raw_servers, dict):
            for sid, sdata in raw_servers.items():
                if not isinstance(sdata, dict):
                    continue
                entry = {
                    "id": str(sid),
                    "enabled": sdata.get("enabled", True) is not False,
                    "host_alias": sdata.get("host_alias"),
                }
                all_srvs.append(entry)
                if entry["enabled"]:
                    enabled_srvs.append(entry)
        raw_bundles = snapshot.get("bundles")
        bundles = dict(raw_bundles) if isinstance(raw_bundles, dict) else {}
        agg_mode = snapshot.get("aggregate_mode")
        return all_srvs, enabled_srvs, bundles, (str(agg_mode) if agg_mode is not None else None)
    return [], [], {}, None


def _spec_attr(obj: Any, name: str, default: Any = None) -> Any:
    if isinstance(obj, Mapping):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _is_aggregate_enabled(
    snapshot_agg_mode: Optional[str],
    effective_env: Mapping[str, str],
    *,
    enabled_count: int = 2,
) -> Tuple[bool, str]:
    """Match shared aggregate mode activation semantics."""
    res = _resolve_aggregate_mode(
        snapshot_agg_mode,
        enabled_count=enabled_count,
        env=effective_env,
    )
    return res.active, res.effective_mode


def check_gemini_multi_mcp_readiness(
    snapshot: Optional[Any],
    conf_dir: str,
    effective_env: Mapping[str, str],
) -> CheckResult:
    """Check Gemini Web multi-MCP readiness and hostname deduplication risk."""
    if snapshot is None:
        return CheckResult(
            id="gemini_multi_mcp_readiness",
            status="pass",
            message="Single-server fallback mode active; no Gemini Web multi-MCP hostname deduplication risk.",
        )

    env_agg = effective_env.get("MCP_AGGREGATE_MODE", "").strip().lower()
    if env_agg and env_agg not in _AGGREGATE_VALID_MODES:
        return CheckResult(
            id="gemini_multi_mcp_readiness",
            status="fail",
            message=f"Invalid MCP_AGGREGATE_MODE value {env_agg!r}.",
            remediation="Set MCP_AGGREGATE_MODE to 'auto', 'aggregated', or 'default'.",
        )

    _all_srvs, enabled_srvs, bundles, snap_agg_mode = _snapshot_servers_and_bundles(snapshot)
    enabled_count = len(enabled_srvs)
    if enabled_count <= 1:
        return CheckResult(
            id="gemini_multi_mcp_readiness",
            status="pass",
            message=f"Single enabled MCP server ({enabled_count}); no Gemini Web hostname deduplication risk.",
        )

    agg_active, agg_label = _is_aggregate_enabled(
        snap_agg_mode,
        effective_env,
        enabled_count=enabled_count,
    )
    base_domain, _base_src = _resolve_public_base_domain(conf_dir, effective_env)

    subdomain_labels: List[str] = []
    missing_subdomain_labels: List[str] = []
    for spec in enabled_srvs:
        sid = str(_spec_attr(spec, "id", ""))
        alias = _spec_attr(spec, "host_alias", None)
        label = str(alias).strip().lower() if isinstance(alias, str) and alias.strip() else sid.lower()
        if label and _DNS_LABEL_RE.match(label):
            subdomain_labels.append(label)
        else:
            missing_subdomain_labels.append(sid)

    distinct_subdomains_ready = (
        bool(base_domain)
        and not missing_subdomain_labels
        and len(set(subdomain_labels)) == enabled_count
    )

    if agg_active:
        extras: List[str] = []
        if bundles:
            extras.append(f"{len(bundles)} bundle(s)")
        if distinct_subdomains_ready:
            extras.append(f"subdomains *.{base_domain}")
        extra_note = f" (also configured: {', '.join(extras)})" if extras else ""
        return CheckResult(
            id="gemini_multi_mcp_readiness",
            status="pass",
            message=(
                f"Gemini Web multi-MCP ready: aggregated /mcp is active (mode={agg_label}) "
                f"for {enabled_count} enabled servers{extra_note}."
            ),
        )

    if distinct_subdomains_ready:
        return CheckResult(
            id="gemini_multi_mcp_readiness",
            status="pass",
            message=(
                f"Gemini Web multi-MCP ready: {enabled_count} enabled servers have distinct "
                f"subdomain URLs under *.{base_domain}."
            ),
        )

    if bundles:
        return CheckResult(
            id="gemini_multi_mcp_readiness",
            status="warn",
            message=(
                f"Hostname deduplication risk: {enabled_count} servers enabled with /mcp aggregation "
                f"inactive (mode={agg_label}) and no subdomain base domain. {len(bundles)} virtual "
                "bundle(s) are configured, but adding multiple /mcp/<id> connectors on the same host "
                "will be deduplicated by Gemini Web."
            ),
            remediation=(
                "Connect a single virtual bundle URL (/mcp/<bundle_id>), enable aggregated /mcp "
                "(set aggregate_mode='auto' or MCP_AGGREGATE_MODE=auto), or configure "
                "MCP_PUBLIC_BASE_DOMAIN with per-server host_alias subdomains."
            ),
        )

    return CheckResult(
        id="gemini_multi_mcp_readiness",
        status="warn",
        message=(
            f"Hostname deduplication risk: {enabled_count} servers are enabled on a single host "
            f"without /mcp aggregation (mode={agg_label}), virtual bundles, or MCP_PUBLIC_BASE_DOMAIN. "
            "Gemini Web deduplicates connectors sharing the same hostname."
        ),
        remediation=(
            "Enable /mcp aggregation (set aggregate_mode='auto' in mcp_servers.json or "
            "MCP_AGGREGATE_MODE=auto), define virtual bundles, or configure MCP_PUBLIC_BASE_DOMAIN "
            "with distinct per-server host_alias subdomains."
        ),
    )


def check_virtual_bundles(snapshot: Optional[Any]) -> CheckResult:
    """Validate configured virtual bundles and their member server references."""
    if snapshot is None:
        return CheckResult(
            id="virtual_bundles",
            status="skip",
            message="Skipped virtual bundle check (no mcp_servers.json registry loaded).",
        )

    all_srvs, _enabled_srvs, bundles, _agg_mode = _snapshot_servers_and_bundles(snapshot)
    if not bundles:
        return CheckResult(
            id="virtual_bundles",
            status="pass",
            message="No virtual bundles configured.",
        )

    servers_by_id: Dict[str, Any] = {str(_spec_attr(s, "id", "")): s for s in all_srvs}
    failures: List[str] = []
    warnings: List[str] = []

    for bid, bundle in bundles.items():
        bid_str = str(bid)
        if bid_str in servers_by_id:
            failures.append(f"bundle {bid_str!r} collides with server ID {bid_str!r}")
        members = _spec_attr(bundle, "servers", None)
        if not isinstance(members, (list, tuple)) or not members:
            failures.append(f"bundle {bid_str!r} has no member servers")
            continue
        missing: List[str] = []
        disabled: List[str] = []
        enabled_members: List[str] = []
        for mid in members:
            ms = str(mid)
            sp = servers_by_id.get(ms)
            if sp is None:
                missing.append(ms)
            elif not bool(_spec_attr(sp, "enabled", True)):
                disabled.append(ms)
            else:
                enabled_members.append(ms)
        if missing:
            failures.append(
                f"bundle {bid_str!r} references missing server(s): {', '.join(missing)}"
            )
        if not enabled_members and not missing:
            failures.append(
                f"bundle {bid_str!r} has no enabled member servers (all disabled: {', '.join(disabled)})"
            )
        elif disabled:
            warnings.append(
                f"bundle {bid_str!r} includes disabled server(s): {', '.join(disabled)}"
            )

    if failures:
        return CheckResult(
            id="virtual_bundles",
            status="fail",
            message="Virtual bundle validation failed: " + "; ".join(failures) + ".",
            remediation="Update bundles in mcp_servers.json to reference existing enabled servers.",
        )

    if warnings:
        return CheckResult(
            id="virtual_bundles",
            status="warn",
            message=f"{len(bundles)} virtual bundle(s) configured with warnings: " + "; ".join(warnings) + ".",
            remediation="Enable the disabled member servers or remove them from the bundle definition.",
        )

    return CheckResult(
        id="virtual_bundles",
        status="pass",
        message=f"All {len(bundles)} virtual bundle(s) valid ({', '.join(sorted(str(b) for b in bundles))}).",
    )


def _is_active_bundle(bundle_obj: Any, enabled_server_ids: Set[str]) -> bool:
    if _spec_attr(bundle_obj, "enabled", True) is False:
        return False
    members = _spec_attr(bundle_obj, "servers", None)
    if isinstance(members, (list, tuple)) and not any(str(m) in enabled_server_ids for m in members):
        return False
    return True


def _collect_active_aliases(
    enabled_srvs: Sequence[Any],
    bundles: Mapping[str, Any],
    enabled_server_ids: Set[str],
) -> Tuple[List[Tuple[str, str]], List[Tuple[str, str]]]:
    aliased_servers: List[Tuple[str, str]] = []
    for s in enabled_srvs:
        alias = _spec_attr(s, "host_alias", None)
        if isinstance(alias, str) and alias.strip():
            aliased_servers.append((str(_spec_attr(s, "id", "")), alias.strip().lower()))
    aliased_bundles: List[Tuple[str, str]] = []
    for bid in sorted(str(b) for b in bundles):
        bundle_obj = bundles[bid]
        if not _is_active_bundle(bundle_obj, enabled_server_ids):
            continue
        alias = _spec_attr(bundle_obj, "host_alias", None)
        if isinstance(alias, str) and alias.strip():
            aliased_bundles.append((bid, alias.strip().lower()))
    return aliased_servers, aliased_bundles


def _collect_subdomain_labels(
    enabled_srvs: Sequence[Any],
    bundles: Mapping[str, Any],
    enabled_server_ids: Set[str],
) -> Tuple[List[str], List[str], List[str]]:
    target_labels: List[str] = []
    seen_labels: Set[str] = set()
    invalid_servers: List[str] = []
    for spec in enabled_srvs:
        sid = str(_spec_attr(spec, "id", ""))
        alias = _spec_attr(spec, "host_alias", None)
        label = alias.strip().lower() if isinstance(alias, str) and alias.strip() else sid.lower()
        if label and _DNS_LABEL_RE.match(label):
            if label not in seen_labels:
                seen_labels.add(label)
                target_labels.append(label)
        else:
            invalid_servers.append(sid)
    invalid_bundles: List[str] = []
    for bid in sorted(str(b) for b in bundles):
        bundle_obj = bundles[bid]
        if not _is_active_bundle(bundle_obj, enabled_server_ids):
            continue
        alias = _spec_attr(bundle_obj, "host_alias", None)
        label = alias.strip().lower() if isinstance(alias, str) and alias.strip() else bid.lower()
        if label and _DNS_LABEL_RE.match(label):
            if label not in seen_labels:
                seen_labels.add(label)
                target_labels.append(label)
        else:
            invalid_bundles.append(bid)
    return target_labels, invalid_servers, invalid_bundles


def _probe_subdomain_metadata(
    label: str,
    base_domain: str,
    timeout: float,
    getter: Any,
) -> Optional[str]:
    fqdn = f"{label}.{base_domain}"
    expected_issuer = f"https://{fqdn}"
    expected_resource = f"{expected_issuer}/mcp"
    status, body, err = getter(f"{expected_issuer}/.well-known/oauth-protected-resource", timeout)
    if status is None:
        return f"{fqdn}: unreachable ({err})"
    if status != 200:
        return f"{fqdn}: HTTP {status}"
    try:
        data = json.loads(body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return f"{fqdn}: invalid JSON"
    if not isinstance(data, dict):
        return f"{fqdn}: non-object JSON"
    resource = data.get("resource")
    if not isinstance(resource, str) or resource.lower() != expected_resource.lower():
        return f"{fqdn}: resource={resource!r} (expected {expected_resource!r})"
    auth_servers = data.get("authorization_servers")
    has_issuer = isinstance(auth_servers, list) and any(
        isinstance(a, str) and a.lower().rstrip("/") == expected_issuer.lower()
        for a in auth_servers
    )
    if not has_issuer:
        return f"{fqdn}: authorization_servers={auth_servers!r} missing issuer {expected_issuer!r}"
    return None


def _format_subdomain_metadata_result(
    base_domain: str,
    target_labels: Sequence[str],
    failures: Sequence[str],
    invalid_servers: Sequence[str],
    invalid_bundles: Sequence[str],
) -> CheckResult:
    if failures:
        return CheckResult(
            id="subdomain_oauth_metadata",
            status="fail",
            message="Subdomain OAuth protected-resource metadata issues: " + "; ".join(failures) + ".",
            remediation=(
                f"Verify wildcard DNS/TLS for *.{base_domain}, ensure your reverse proxy forwards Host or X-Forwarded-Host, "
                "and set MCP_PUBLIC_BASE_DOMAIN and MCP_TRUST_FORWARDED_HOST=1 on the auth proxy."
            ),
        )
    if invalid_servers or invalid_bundles:
        invalid_parts: List[str] = []
        if invalid_servers:
            invalid_parts.append(f"server(s): {', '.join(invalid_servers)}")
        if invalid_bundles:
            invalid_parts.append(f"bundle(s): {', '.join(invalid_bundles)}")
        return CheckResult(
            id="subdomain_oauth_metadata",
            status="warn",
            message=(
                f"Subdomain OAuth metadata OK for {len(target_labels)} subdomain(s) under *.{base_domain}, "
                f"but target(s) lack valid DNS-label host_alias ({'; '.join(invalid_parts)})."
            ),
            remediation="Set a valid RFC 1123 host_alias on servers and virtual bundles whose IDs contain underscores.",
        )
    return CheckResult(
        id="subdomain_oauth_metadata",
        status="pass",
        message=(
            f"Subdomain OAuth protected-resource metadata valid for all {len(target_labels)} "
            f"subdomain(s) under *.{base_domain}."
        ),
    )


def check_subdomain_oauth_metadata(
    snapshot: Optional[Any],
    conf_dir: str,
    effective_env: Mapping[str, str],
    *,
    local_only: bool = False,
    timeout: float = DEFAULT_REMOTE_TIMEOUT,
    http_get_fn: Any = None,
) -> CheckResult:
    """Validate subdomain routing config and per-subdomain OAuth protected-resource metadata."""
    base_domain, base_src = _resolve_public_base_domain(conf_dir, effective_env)
    _all_srvs, enabled_srvs, bundles, _agg_mode = _snapshot_servers_and_bundles(snapshot)
    enabled_server_ids: Set[str] = {str(_spec_attr(s, "id", "")) for s in enabled_srvs}
    aliased_servers, aliased_bundles = _collect_active_aliases(enabled_srvs, bundles, enabled_server_ids)

    if not base_domain and not aliased_servers and not aliased_bundles:
        return CheckResult(
            id="subdomain_oauth_metadata",
            status="skip",
            message="Subdomain routing not configured (MCP_PUBLIC_BASE_DOMAIN and host_alias unset).",
        )
    if not base_domain:
        parts = [f"{sid}->{alias}" for sid, alias in aliased_servers]
        parts.extend(f"bundle:{bid}->{alias}" for bid, alias in aliased_bundles)
        return CheckResult(
            id="subdomain_oauth_metadata",
            status="warn",
            message=f"host_alias configured ({', '.join(parts)}), but MCP_PUBLIC_BASE_DOMAIN is unset so subdomain routing is inactive.",
            remediation=(
                "Set MCP_PUBLIC_BASE_DOMAIN (e.g. mcp.example.com) and MCP_TRUST_FORWARDED_HOST=1 "
                "behind a wildcard TLS reverse proxy to activate subdomain URLs."
            ),
        )
    if any(ch.isspace() for ch in base_domain) or "://" in base_domain or "/" in base_domain:
        return CheckResult(
            id="subdomain_oauth_metadata",
            status="fail",
            message=f"MCP_PUBLIC_BASE_DOMAIN value {base_domain!r} (from {base_src}) is not a bare domain.",
            remediation="Set MCP_PUBLIC_BASE_DOMAIN to a bare domain without scheme, path, or whitespace (e.g. mcp.example.com).",
        )
    target_labels, invalid_servers, invalid_bundles = _collect_subdomain_labels(enabled_srvs, bundles, enabled_server_ids)
    if not target_labels:
        return CheckResult(
            id="subdomain_oauth_metadata",
            status="warn",
            message=f"MCP_PUBLIC_BASE_DOMAIN={base_domain!r} is set, but no enabled servers have valid RFC 1123 subdomain labels.",
            remediation="Configure a lowercase RFC 1123 host_alias on each enabled server.",
        )
    if local_only:
        preview = ", ".join(f"{lbl}.{base_domain}" for lbl in target_labels)
        return CheckResult(
            id="subdomain_oauth_metadata",
            status="skip",
            message=(
                f"Skipped remote subdomain OAuth metadata probe (--local-only); "
                f"configured base domain {base_domain!r} ({len(target_labels)} subdomain(s): {preview})."
            ),
        )
    getter = http_get_fn or http_get_remote
    failures = [
        err for err in (_probe_subdomain_metadata(lbl, base_domain, timeout, getter) for lbl in target_labels)
        if err is not None
    ]
    return _format_subdomain_metadata_result(base_domain, target_labels, failures, invalid_servers, invalid_bundles)

