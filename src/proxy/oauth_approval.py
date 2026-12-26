"""Single shared authorization-code issuance path for browser and Admin GUI approvals.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import time
import urllib.parse
from typing import Any, Dict, Optional, Tuple

from . import config, routing, store, target_binding


def _validate_issue_request(
    data: Dict[str, Any],
    client_id: str,
    redirect_uri: str,
    challenge: str,
    method: str,
    norm_scope: str,
    route: Any,
) -> Tuple[Optional[str], Optional[Tuple[int, Dict[str, Any]]]]:
    """Return (normalized_scope, None) or (None, (status, error_payload))."""
    cli = data.get("clients", {}).get(client_id)
    if cli is None or redirect_uri not in cli.get("redirect_uris", []):
        return None, (400, {"error": "invalid_request"})
    if route is None:
        return None, (400, {"error": "invalid_target"})
    if challenge and method != "S256":
        return None, (400, {
            "error": "invalid_request",
            "error_description": "only S256 PKCE is supported",
        })
    if not (cli.get("secret") or "").strip() and not challenge:
        return None, (400, {
            "error": "invalid_request",
            "error_description": "PKCE (S256) is required for public clients",
        })
    norm = routing._normalize_scope(norm_scope, allowed_scopes=getattr(route, "scopes", None))
    if norm is None:
        return None, (400, {"error": "invalid_scope"})
    return norm, None


def issue_code_for_pending(
    data: Dict[str, Any],
    rec: Optional[Dict[str, Any]],
    *,
    client_id: str,
    redirect_uri: str,
    state: str,
    challenge: str,
    method: str,
    norm_scope: str,
    route: Any,
    via: str,
) -> Tuple[int, Dict[str, Any], str]:
    """Issue a PKCE-bound authorization code, mark the pending record approved, return redirect URL."""
    norm, err = _validate_issue_request(
        data, client_id, redirect_uri, challenge, method, norm_scope, route
    )
    if err is not None:
        return err[0], err[1], ""
    new_id = config.resolve_attr("_new_id", store._new_id)
    code = new_id("mcp_code", 24)
    now = time.time()
    code_rec: Dict[str, Any] = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "challenge": challenge or None,
        "method": method,
        "scope": norm,
        "resource": route.resource,
        "exp": now + config.CODE_TTL,
    }
    binding = (
        target_binding.target_binding_from_record(rec)
        if rec is not None
        else None
    ) or target_binding.target_binding_from_route(route)
    target_binding.apply_target_binding(code_rec, binding)
    data.setdefault("codes", {})[code] = code_rec
    q_params = {"code": code, "state": state} if state else {"code": code}
    redirect_url = (
        redirect_uri + ("&" if "?" in redirect_uri else "?") + urllib.parse.urlencode(q_params)
    )
    if rec is not None:
        rec["status"] = "approved"
        rec["redirect_url"] = redirect_url
        rec["decided_via"] = via
        rec["decided_at"] = now
    return 200, {
        "ok": True,
        "status": "approved",
        "redirect_url": redirect_url,
        "decided_via": via,
    }, redirect_url


__all__ = ["issue_code_for_pending"]
