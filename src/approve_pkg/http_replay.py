"""Loopback HTTP POST replay helper for server-side OAuth approval.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Mapping, Optional, Tuple


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> None:
        return None


def _build_local_opener() -> urllib.request.OpenerDirector:
    """Build a urllib opener for loopback requests that bypasses ambient HTTP(S)_PROXY."""
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)


def replay_approve_post(
    *,
    base_url: str,
    post_params: Mapping[str, str],
    target_host: Optional[str] = None,
    timeout: float = 15.0,
) -> Tuple[bool, Optional[int], Optional[str], Optional[str], Optional[str], bool]:
    """POST approval form to loopback proxy; return ``(ok, status, location, error, body_preview, unexpected_status)``."""
    data = urllib.parse.urlencode(post_params).encode()
    opener = _build_local_opener()
    req = urllib.request.Request(
        base_url + "/oauth/authorize",
        data=data,
        method="POST",
    )
    if target_host:
        req.add_header("Host", target_host)
    try:
        with opener.open(req, timeout=timeout) as resp:
            status_code = getattr(resp, "status", None) or resp.getcode()
            return (
                False,
                int(status_code) if status_code is not None else None,
                None,
                f"unexpected non-redirect HTTP status {status_code}",
                None,
                True,
            )
    except urllib.error.HTTPError as e:
        loc = e.headers.get("Location") if e.headers is not None else None
        status_code = int(e.code)
        if 300 <= status_code < 400 and loc:
            return True, status_code, loc, None, None, False
        try:
            body_preview = e.read().decode("utf-8", errors="replace").strip()[:200]
        except Exception:
            body_preview = ""
        err_msg = f"HTTP {status_code}" + (f": {body_preview}" if body_preview else "")
        return False, status_code, loc, err_msg, (body_preview or None), False
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        reason = getattr(exc, "reason", exc)
        return False, None, None, f"request to {base_url}/oauth/authorize failed: {reason}", None, False
