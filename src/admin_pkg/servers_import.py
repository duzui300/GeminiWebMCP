"""Claude Desktop / Cursor mcpServers import and diff helpers for admin API."""

from __future__ import annotations

import json
import os
import threading
from typing import Any, Dict, List, Mapping, Optional, Tuple

import registry as mcp_registry
from common.types import ApiErrorItem

from .servers_serializers import (
    BridgeCaller,
    _build_registry_payload,
    _make_error_item,
    _registry_error_response,
    load_registry_snapshot,
    parse_validation_errors,
    trigger_bridge_reload,
)

def _diff_server_fields(old_dict: Mapping[str, Any], new_dict: Mapping[str, Any]) -> List[str]:
    """Return sorted list of changed top-level field names (never exposes raw env values)."""
    keys = sorted(set(old_dict.keys()) | set(new_dict.keys()))
    changed: List[str] = []
    for k in keys:
        if old_dict.get(k) != new_dict.get(k):
            changed.append(k)
    return changed


def _resolve_import_default(
    body: Mapping[str, Any],
    mode: str,
    existing_default: Optional[str],
    merged_servers: Mapping[str, Dict[str, Any]],
) -> str:
    chosen_default = body.get("default_server")
    if chosen_default and chosen_default in merged_servers:
        return str(chosen_default)
    if (
        mode == "merge"
        and existing_default
        and existing_default in merged_servers
        and merged_servers[existing_default].get("enabled", True)
    ):
        return existing_default
    enabled_ids = [sid for sid, sp in merged_servers.items() if sp.get("enabled", True)]
    return enabled_ids[0] if enabled_ids else next(iter(merged_servers))


def _compute_import_diff(
    existing_servers: Mapping[str, Dict[str, Any]],
    imported_servers: Mapping[str, Dict[str, Any]],
    merged_servers: Mapping[str, Dict[str, Any]],
) -> Tuple[List[str], List[Dict[str, Any]], List[str], List[str], List[str]]:
    added: List[str] = []
    overwritten: List[Dict[str, Any]] = []
    unchanged: List[str] = []
    conflicts: List[str] = []

    for sid, new_spec in imported_servers.items():
        if sid not in existing_servers:
            added.append(sid)
        else:
            conflicts.append(sid)
            changed = _diff_server_fields(existing_servers[sid], new_spec)
            if changed:
                overwritten.append({"id": sid, "changed_fields": changed})
            else:
                unchanged.append(sid)

    removed = [sid for sid in existing_servers if sid not in merged_servers]
    return added, overwritten, removed, unchanged, conflicts


def _parse_import_request(
    body: Any,
) -> Tuple[Optional[Tuple[str, bool, bool, Any]], Optional[Tuple[int, Dict[str, Any]]]]:
    if not isinstance(body, dict):
        err = _make_error_item("body", "Request body must be a JSON object", code="invalid_request")
        return None, (400, {"error": "invalid_request", "detail": err["message"], "errors": [err]})
    mode = str(body.get("mode", "merge")).strip().lower()
    if mode not in ("merge", "replace"):
        err = _make_error_item("mode", "mode must be 'merge' or 'replace'", code="invalid_mode")
        return None, (400, {"error": "invalid_mode", "detail": err["message"], "errors": [err]})
    dry_run = bool(body.get("dry_run", False))
    confirm_replace = body.get("confirm_replace") is True
    raw_config = body.get("config") if "config" in body else body
    if isinstance(raw_config, str):
        try:
            raw_config = json.loads(raw_config)
        except ValueError as exc:
            err = _make_error_item("config", f"Invalid JSON: {exc}", code="invalid_json")
            return None, (400, {"error": "invalid_json", "detail": str(exc), "errors": [err]})
    return (mode, dry_run, confirm_replace, raw_config), None


def _check_bundle_import_conflict(
    bid: str,
    bundle: mcp_registry.BundleSpec,
    merged_servers: Mapping[str, Dict[str, Any]],
    used_aliases: Mapping[str, bool],
) -> Optional[Tuple[Dict[str, Any], ApiErrorItem]]:
    """Return ``(dropped_record, warning)`` if ``bundle`` collides or loses members, else ``None``."""
    missing_members = [m for m in bundle.servers if m not in merged_servers]
    bundle_alias = (bundle.host_alias or "").strip().lower()
    if bid in merged_servers:
        reason = f"Bundle '{bid}' collides with server ID '{bid}' and was dropped."
        return {"id": bid, "reason": "id_collision", "message": reason}, _make_error_item(
            "bundles", reason, server_id=bid, code="bundle_collision"
        )
    if bid in used_aliases:
        reason = f"Bundle '{bid}' collides with server host_alias '{bid}' and was dropped."
        return {"id": bid, "reason": "host_alias_collision", "message": reason}, _make_error_item(
            "bundles", reason, server_id=bid, code="bundle_collision"
        )
    if bundle_alias and bundle_alias in merged_servers:
        reason = f"Bundle '{bid}' host_alias '{bundle_alias}' collides with server ID '{bundle_alias}' and was dropped."
        return {"id": bid, "reason": "host_alias_collision", "message": reason}, _make_error_item(
            "bundles", reason, server_id=bid, code="bundle_collision"
        )
    if bundle_alias and bundle_alias in used_aliases:
        reason = f"Bundle '{bid}' host_alias '{bundle_alias}' collides with server host_alias '{bundle_alias}' and was dropped."
        return {"id": bid, "reason": "host_alias_collision", "message": reason}, _make_error_item(
            "bundles", reason, server_id=bid, code="bundle_collision"
        )
    if missing_members:
        reason = f"Bundle '{bid}' references removed member server(s) ({', '.join(missing_members)}) and was dropped."
        return {
            "id": bid, "reason": "missing_members", "missing_members": missing_members, "message": reason,
        }, _make_error_item("bundles", reason, server_id=bid, code="bundle_invalidated")
    return None


def _filter_bundles_for_import(
    existing_snap: Optional[mcp_registry.RegistrySnapshot],
    merged_servers: Mapping[str, Dict[str, Any]],
    warnings: List[Mapping[str, Any]],
) -> Tuple[Dict[str, Dict[str, Any]], List[Dict[str, Any]]]:
    """Preserve valid virtual bundles and record colliding or invalidated bundles."""
    preserved_bundles: Dict[str, Dict[str, Any]] = {}
    dropped_bundles: List[Dict[str, Any]] = []
    if existing_snap is None or not existing_snap.bundles:
        return preserved_bundles, dropped_bundles
    used_aliases = {
        str(sp.get("host_alias")).strip().lower(): True
        for sp in merged_servers.values()
        if isinstance(sp.get("host_alias"), str) and str(sp.get("host_alias")).strip()
    }
    for bid, bundle in existing_snap.bundles.items():
        conflict = _check_bundle_import_conflict(bid, bundle, merged_servers, used_aliases)
        if conflict is not None:
            dropped_rec, warn_item = conflict
            dropped_bundles.append(dropped_rec)
            warnings.append(warn_item)
        else:
            preserved_bundles[bid] = dict(bundle.to_dict())
    return preserved_bundles, dropped_bundles


def _build_replace_confirmation_response(
    *,
    mode: str,
    removed: List[str],
    added: List[str],
    overwritten: List[Dict[str, Any]],
    unchanged: List[str],
    renamed_ids: Mapping[str, str],
    preserved_bundles: Mapping[str, Dict[str, Any]],
    dropped_bundles: List[Dict[str, Any]],
    warnings: List[Mapping[str, Any]],
    default_server_change: Optional[Dict[str, str]],
) -> Tuple[int, Dict[str, Any]]:
    detail_parts: List[str] = []
    if mode == "replace" and removed:
        detail_parts.append(f"remove {len(removed)} existing server(s): {', '.join(removed)}")
    if dropped_bundles:
        dropped_ids = [str(b.get("id", "")) for b in dropped_bundles if b.get("id")]
        detail_parts.append(f"drop {len(dropped_bundles)} virtual bundle(s): {', '.join(dropped_ids)}")
    return 409, {
        "error": "confirmation_required",
        "detail": f"This import will {' and '.join(detail_parts)}. Pass confirm_replace: true to confirm.",
        "hint": "Review the import diff and retry with confirm_replace: true.",
        "removed": removed,
        "added": added,
        "overwritten": overwritten,
        "unchanged": unchanged,
        "renamed_ids": renamed_ids,
        "preserved_bundles": list(preserved_bundles.keys()),
        "dropped_bundles": dropped_bundles,
        "warnings": warnings,
        "default_server_change": default_server_change,
    }


def _load_existing_for_import(
    registry_path: str,
    mode: str,
    env: Optional[Mapping[str, str]],
    warnings: List[Mapping[str, Any]],
) -> Tuple[
    Optional[mcp_registry.RegistrySnapshot],
    Dict[str, Dict[str, Any]],
    Optional[str],
    Dict[str, Dict[str, Any]],
    Optional[Tuple[int, Dict[str, Any]]],
]:
    if not os.path.exists(registry_path):
        return None, {}, None, {}, None
    try:
        existing_snap = load_registry_snapshot(registry_path, env=env)
    except mcp_registry.RegistryError as exc:
        if mode != "replace":
            return None, {}, None, {}, _registry_error_response(exc)
        warnings.append(
            _make_error_item(
                "registry",
                f"Existing mcp_servers.json is corrupt and will be overwritten: {exc}",
                code="corrupt_registry_replaced",
            )
        )
        return None, {}, None, {}, None
    existing_servers = {sid: dict(sp.to_dict()) for sid, sp in existing_snap.servers.items()}
    merged_servers = dict(existing_servers) if mode == "merge" else {}
    return existing_snap, existing_servers, existing_snap.default_server, merged_servers, None


def import_servers(
    body: Any,
    *,
    registry_path: str,
    registry_lock: threading.RLock,
    bridge_caller: BridgeCaller,
    env: Optional[Mapping[str, str]] = None,
) -> Tuple[int, Dict[str, Any]]:
    """Bulk-import mcpServers JSON with preflight warnings, diffs, and replace guard."""
    parsed_req, req_err = _parse_import_request(body)
    if req_err is not None or parsed_req is None:
        return req_err or (400, {"error": "invalid_request"})
    mode, dry_run, confirm_replace, raw_config = parsed_req

    try:
        imported_servers, renamed_ids = mcp_registry.parse_mcp_servers_config(raw_config)
    except mcp_registry.RegistryError as exc:
        errs = parse_validation_errors(exc, default_field="mcpServers")
        return 400, {"error": "validation_error", "detail": str(exc), "errors": errs}

    warnings: List[Mapping[str, Any]] = list(mcp_registry.preflight_servers_map(imported_servers))

    with registry_lock:
        existing_snap, existing_servers, existing_default, merged_servers, load_err = _load_existing_for_import(
            registry_path, mode, env, warnings
        )
        if load_err is not None:
            return load_err
        merged_servers.update(imported_servers)
        added, overwritten, removed, unchanged, conflicts = _compute_import_diff(
            existing_servers, imported_servers, merged_servers
        )
        default_server = _resolve_import_default(body, mode, existing_default, merged_servers)
        default_server_change = (
            {"from": existing_default, "to": default_server}
            if existing_default is not None and existing_default != default_server
            else None
        )
        preserved_bundles, dropped_bundles = _filter_bundles_for_import(existing_snap, merged_servers, warnings)

        final_payload = _build_registry_payload(
            existing_snap, servers_map=merged_servers, default_server=default_server, bundles_map=preserved_bundles
        )
        try:
            snapshot = mcp_registry.validate_registry_data(final_payload, source_path=registry_path)
        except mcp_registry.RegistryError as exc:
            errs = parse_validation_errors(exc, default_field="mcpServers")
            return 400, {"error": "validation_error", "detail": str(exc), "errors": errs}

        if not dry_run and mode == "replace" and (removed or dropped_bundles) and not confirm_replace:
            return _build_replace_confirmation_response(
                mode=mode, removed=removed, added=added, overwritten=overwritten, unchanged=unchanged,
                renamed_ids=renamed_ids, preserved_bundles=preserved_bundles, dropped_bundles=dropped_bundles,
                warnings=warnings, default_server_change=default_server_change,
            )

        if not dry_run:
            try:
                snapshot = mcp_registry.save_registry(snapshot, path=registry_path)
            except mcp_registry.RegistryError as exc:
                errs = parse_validation_errors(exc, default_field="mcpServers")
                return 400, {"error": "validation_error", "detail": str(exc), "errors": errs}

    reload_info = None if dry_run else trigger_bridge_reload(bridge_caller)
    return 200, {
        "ok": True,
        "dry_run": dry_run,
        "mode": mode,
        "imported_ids": list(imported_servers.keys()),
        "renamed_ids": renamed_ids,
        "conflicts": conflicts,
        "added": added,
        "overwritten": overwritten,
        "removed": removed,
        "unchanged": unchanged,
        "preserved_bundles": list(preserved_bundles.keys()),
        "dropped_bundles": dropped_bundles,
        "warnings": warnings,
        "default_server": snapshot.default_server,
        "default_server_change": default_server_change,
        "total_servers": len(snapshot.servers),
        "reload": reload_info,
    }




__all__ = [
    "_compute_import_diff",
    "_diff_server_fields",
    "_resolve_import_default",
    "import_servers",
]
