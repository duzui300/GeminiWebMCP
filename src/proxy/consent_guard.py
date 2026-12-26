"""OAuth /oauth/authorize parameter caps and pending-consent state verification.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import hashlib
import time
from typing import Any, Dict, Mapping, Optional, Tuple

try:
    from common.net import ct_eq as _ct_eq
except ImportError:
    from ..common.net import ct_eq as _ct_eq  # type: ignore[no-redef]

from . import config, store, target_binding

_MAX_QUERY_LEN: int = 8192
_MAX_CLIENT_ID_LEN: int = 128
_MAX_STATE_LEN: int = 1024
_MAX_SCOPE_LEN: int = 1024
_MAX_CHALLENGE_LEN: int = 256
_MAX_METHOD_LEN: int = 16
_MAX_RESOURCE_LEN: int = 2048
_MAX_RTYPE_LEN: int = 32


def csrf_token_hash(token: Optional[str]) -> str:
    """Return a SHA-256 hex digest of a CSRF token for pending-request binding."""
    if not token:
        return ""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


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
    max_redir = int(config.get_setting("DCR_MAX_REDIRECT_URI_LEN"))
    if len(raw_query) > _MAX_QUERY_LEN:
        return False
    checks = (
        (client_id, _MAX_CLIENT_ID_LEN),
        (redirect_uri, max_redir),
        (state, _MAX_STATE_LEN),
        (raw_scope, _MAX_SCOPE_LEN),
        (challenge, _MAX_CHALLENGE_LEN),
        (method, _MAX_METHOD_LEN),
        (rtype, _MAX_RTYPE_LEN),
        (resource, _MAX_RESOURCE_LEN),
    )
    return all(len(val) <= cap for val, cap in checks)


def _pending_matches_submission(
    pend: Mapping[str, Any],
    *,
    client_id: str,
    redirect_uri: str,
    challenge: str,
    method: str,
    norm_scope: str,
    route: Any,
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
    return True


def _locate_pending_record(
    pending_map: Dict[str, Any],
    *,
    request_id: str,
    csrf_token: str,
    one_click: bool,
    now: float,
) -> Tuple[Optional[str], Optional[Dict[str, Any]], int, Optional[Dict[str, str]]]:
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
    data: Dict[str, Any],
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
) -> Tuple[Optional[str], int, Optional[Dict[str, str]]]:
    """Verify pending request state on POST /oauth/authorize."""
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
    status = str(pend.get("status") or "pending")
    if status != "pending":
        return None, 409, {
            "error": "invalid_state",
            "error_description": f"authorization request already {status}",
        }
    if pend.get("expires_at", 0) < now:
        return None, 400, {
            "error": "invalid_request",
            "error_description": "pending authorization request expired",
        }
    if not _pending_matches_submission(
        pend, client_id=client_id, redirect_uri=redirect_uri,
        challenge=challenge, method=method, norm_scope=norm_scope, route=route,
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
