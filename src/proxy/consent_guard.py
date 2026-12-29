"""OAuth /oauth/authorize parameter caps and pending-consent state verification.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import hashlib
import time
from typing import Any, Dict, Mapping, Optional, Tuple

from common.net import ct_eq as _ct_eq
from common.types import OAuthPendingRecord, OAuthStoreDict

from . import config, store, target_binding

_MAX_QUERY_LEN: int = 16384
_MAX_CLIENT_ID_LEN: int = 128
_MAX_STATE_LEN: int = 4096
_MAX_SCOPE_LEN: int = 1024
_MAX_CHALLENGE_LEN: int = 256
_MAX_METHOD_LEN: int = 16
_MAX_RESOURCE_LEN: int = 2048
_MAX_RTYPE_LEN: int = 32
_MAX_REQUEST_ID_LEN: int = 128


def csrf_token_hash(token: Optional[str]) -> str:
    """Return a SHA-256 hex digest of a CSRF token for pending-request binding."""
    if not token:
        return ""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def find_authorize_length_violation(
    raw_query: str = "",
    *,
    client_id: str,
    redirect_uri: str,
    state: str,
    raw_scope: str,
    challenge: str,
    method: str,
    rtype: str = "",
    resource: str = "",
    request_id: str = "",
    cfg: Optional[config.ProxyConfig] = None,
) -> Optional[Tuple[str, int, int]]:
    """Return (field_name, actual_len, max_cap) for the first cap exceeded, else None."""
    active = config.resolve_config(cfg)
    max_redir = active.dcr_max_redirect_uri_len
    max_query = active.authorize_max_query_len
    max_state = active.authorize_max_state_len
    if raw_query and len(raw_query) > max_query:
        return "query", len(raw_query), max_query
    checks = (
        ("client_id", client_id, _MAX_CLIENT_ID_LEN),
        ("redirect_uri", redirect_uri, max_redir),
        ("state", state, max_state),
        ("scope", raw_scope, _MAX_SCOPE_LEN),
        ("code_challenge", challenge, _MAX_CHALLENGE_LEN),
        ("code_challenge_method", method, _MAX_METHOD_LEN),
        ("response_type", rtype, _MAX_RTYPE_LEN),
        ("resource", resource, _MAX_RESOURCE_LEN),
        ("request_id", request_id, _MAX_REQUEST_ID_LEN),
    )
    for field_name, val, cap in checks:
        if len(val) > cap:
            return field_name, len(val), cap
    return None


def validate_authorize_query_lengths(
    raw_query: str,
    *,
    client_id: str,
    redirect_uri: str,
    state: str,
    raw_scope: str,
    challenge: str,
    method: str,
    rtype: str,
    resource: str,
) -> bool:
    """Enforce strict parameter length caps on GET /oauth/authorize before locking store."""
    return find_authorize_length_violation(
        raw_query,
        client_id=client_id,
        redirect_uri=redirect_uri,
        state=state,
        raw_scope=raw_scope,
        challenge=challenge,
        method=method,
        rtype=rtype,
        resource=resource,
    ) is None


def _pending_matches_submission(
    pend: Mapping[str, Any],
    *,
    client_id: str,
    redirect_uri: str,
    challenge: str,
    method: str,
    norm_scope: str,
    route: Any,
    state: Optional[str] = None,
) -> bool:
    if pend.get("client_id") != client_id or pend.get("redirect_uri") != redirect_uri:
        return False
    if store._record_resource(pend) != route.resource:
        return False
    if not target_binding.record_matches_route(pend, route):
        return False
    pend_chal = pend.get("code_challenge") or ""
    if pend_chal != (challenge or ""):
        return False
    if (pend.get("code_challenge_method") or "S256") != (method or "S256"):
        return False
    if pend.get("scope") and pend.get("scope") != norm_scope:
        return False
    if state is not None and (pend.get("state") or "") != state:
        return False
    return True


def _locate_pending_record(
    pending_map: Dict[str, OAuthPendingRecord],
    *,
    request_id: str,
    csrf_token: str,
    one_click: bool,
    now: float,
) -> Tuple[Optional[str], Optional[OAuthPendingRecord], int, Optional[Dict[str, str]]]:
    if request_id:
        pend = pending_map.get(request_id)
        if pend is None or pend.get("expires_at", 0) < now:
            return None, None, 400, {
                "error": "invalid_request",
                "error_description": "pending authorization request not found or expired",
            }
        return request_id, pend, 0, None
    if one_click:
        if csrf_token:
            c_hash = csrf_token_hash(csrf_token)
            for pid, prec in pending_map.items():
                stored_hash = prec.get("csrf_hash")
                if isinstance(stored_hash, str) and stored_hash and _ct_eq(stored_hash, c_hash):
                    return pid, prec, 0, None
        return None, None, 400, {
            "error": "invalid_request",
            "error_description": "pending authorization request not found or expired",
        }
    return None, None, 0, None


def verify_pending_for_submit(
    data: OAuthStoreDict,
    *,
    request_id: str,
    csrf_token: str,
    one_click: bool,
    client_id: str,
    redirect_uri: str,
    challenge: str,
    method: str,
    norm_scope: str,
    route: Any,
    state: Optional[str] = None,
    allow_approved: bool = False,
) -> Tuple[Optional[str], int, Optional[Dict[str, str]]]:
    """Verify pending request state on POST /oauth/authorize.

    With ``allow_approved=True`` an already-approved record whose submission fields
    and CSRF still match is returned as valid so callers can replay its redirect URL
    idempotently instead of returning ``409 invalid_state``.
    """
    now = time.time()
    target_id, pend, err_status, err_payload = _locate_pending_record(
        data.get("pending", {}),
        request_id=request_id,
        csrf_token=csrf_token,
        one_click=one_click,
        now=now,
    )
    if err_payload is not None or pend is None:
        return None, err_status, err_payload
    if pend.get("expires_at", 0) < now:
        return None, 400, {
            "error": "invalid_request",
            "error_description": "pending authorization request expired",
        }
    status = str(pend.get("status") or "pending")
    if status != "pending" and not (status == "approved" and allow_approved):
        return None, 409, {
            "error": "invalid_state",
            "error_description": f"authorization request already {status}",
        }
    if not _pending_matches_submission(
        pend, client_id=client_id, redirect_uri=redirect_uri,
        challenge=challenge, method=method, norm_scope=norm_scope,
        route=route, state=state,
    ):
        return None, 400, {
            "error": "invalid_request",
            "error_description": "submission does not match pending authorization request",
        }
    if one_click and csrf_token:
        stored_hash = pend.get("csrf_hash")
        if isinstance(stored_hash, str) and stored_hash and not _ct_eq(stored_hash, csrf_token_hash(csrf_token)):
            return None, 403, {"error": "invalid_csrf"}
    return target_id, 0, None
