"""Target Host validation and locked pending-record lookup from ``store.json``.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import os
import urllib.parse
from typing import Mapping, Optional, Tuple

from common.net import format_http_host as _common_format_http_host
from common.oauth_store import read_store_file_locked
from proxy import store as _proxy_store


def _format_http_host(host: str) -> str:
    return _common_format_http_host(host)


def _validate_target_host(raw: str) -> str:
    """Validate and normalize a forwarded Host header hostname."""
    if not isinstance(raw, str) or not raw:
        raise ValueError("target host must be a non-empty hostname")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise ValueError(f"invalid target host {raw!r}: contains whitespace or control characters")
    if "://" in raw or "/" in raw or "\\" in raw or "@" in raw or "?" in raw or "#" in raw or "," in raw:
        raise ValueError(f"invalid target host {raw!r}: must be a bare hostname without scheme or path")
    norm = raw.lower().rstrip(".")
    if not norm:
        raise ValueError(f"invalid target host {raw!r}")
    return norm


def _pending_record_matches(
    rec: Mapping[str, object],
    *,
    client_id: str,
    redirect_uri: str,
    state: str,
    challenge: str,
) -> bool:
    if rec.get("status", "pending") != "pending":
        return False
    if rec.get("client_id") != client_id or rec.get("redirect_uri") != redirect_uri:
        return False
    if state and (rec.get("state") or "") != state:
        return False
    if challenge and (rec.get("code_challenge") or "") != challenge:
        return False
    return True


def _extract_pending_host(rec: Mapping[str, object]) -> str:
    cand_host = str(rec.get("origin_host") or "").strip()
    if cand_host:
        return cand_host
    rec_res = str(rec.get("resource") or "").strip()
    if not rec_res:
        return ""
    try:
        return str(urllib.parse.urlsplit(rec_res).hostname or "").strip()
    except ValueError:
        return ""


def _parse_created_at(rec: Mapping[str, object]) -> float:
    raw = rec.get("created_at")
    if isinstance(raw, (int, float)):
        return float(raw)
    if isinstance(raw, str):
        try:
            return float(raw)
        except ValueError:
            return 0.0
    return 0.0


def _lookup_pending_record(
    conf_dir: str,
    params: Mapping[str, str],
) -> Tuple[Optional[str], Optional[str]]:
    """Find the latest matching pending record in store.json under ``store_file_lock``."""
    store_path = os.path.join(conf_dir, "store.json")
    if not os.path.exists(store_path):
        return None, None
    try:
        with _proxy_store.store_file_lock(conf_dir):
            data = read_store_file_locked(store_path)
    except (FileNotFoundError, OSError, ValueError):
        return None, None
    pending = data.get("pending") if isinstance(data, dict) else None
    if not isinstance(pending, dict):
        return None, None
    client_id = params.get("client_id", "")
    redirect_uri = params.get("redirect_uri", "")
    state = params.get("state", "")
    challenge = params.get("code_challenge", "")
    best_ts = -1.0
    best_req_id: Optional[str] = None
    best_host: Optional[str] = None
    for req_id, rec in pending.items():
        if not isinstance(rec, dict):
            continue
        if not _pending_record_matches(
            rec,
            client_id=client_id,
            redirect_uri=redirect_uri,
            state=state,
            challenge=challenge,
        ):
            continue
        ts = _parse_created_at(rec)
        if ts >= best_ts:
            best_ts = ts
            best_req_id = str(req_id).strip() or None
            best_host = _extract_pending_host(rec) or None
    validated_host: Optional[str] = None
    if best_host:
        try:
            validated_host = _validate_target_host(best_host)
        except ValueError:
            validated_host = None
    return best_req_id, validated_host


def _lookup_pending_origin_host(conf_dir: str, params: Mapping[str, str]) -> Optional[str]:
    """Find the latest matching pending record in store.json and return its origin_host."""
    _, host = _lookup_pending_record(conf_dir, params)
    return host


def _resolve_target_host(
    params: Mapping[str, str],
    *,
    target_host_override: Optional[str] = None,
    conf_dir: Optional[str] = None,
) -> Optional[str]:
    """Derive the forwarded Host header from --target-host, resource param, or store.json."""
    if target_host_override is not None:
        return _validate_target_host(target_host_override)
    raw_res = (params.get("resource") or "").strip()
    if raw_res:
        try:
            u = urllib.parse.urlsplit(raw_res)
            if u.hostname:
                return _validate_target_host(u.hostname)
        except ValueError:
            return None
    if conf_dir:
        return _lookup_pending_origin_host(conf_dir, params)
    return None
