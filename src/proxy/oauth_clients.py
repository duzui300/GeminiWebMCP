"""OAuth Dynamic Client Registration client eviction and cached-client auto-restore.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import re
import time
from typing import Any, Optional

from common.oauth_store import (
    is_client_revoked as _is_client_revoked,
    record_client_revoked as _record_client_revoked,
)
from common.types import OAuthStoreDict

_CLIENT_ID_RE: re.Pattern[str] = re.compile(r"\Amcp_cli_[A-Za-z0-9_-]{8,64}\Z")
_RESTORED_CLIENT_NAME: str = "Restored MCP client"


def is_restorable_client_id(client_id: str) -> bool:
    """Return True for a well-formed ``mcp_cli_*`` id (never an arbitrary string)."""
    return isinstance(client_id, str) and bool(_CLIENT_ID_RE.match(client_id))


def _is_confidential_client(cli: Any) -> bool:
    if not isinstance(cli, dict):
        return False
    return bool((cli.get("secret") or "").strip()) or cli.get("auth_method") == "client_secret_basic"


def evict_idle_clients(data: OAuthStoreDict, max_clients: int) -> bool:
    """Evict oldest inactive clients until below max_clients; return False if still full."""
    if len(data["clients"]) < max_clients:
        return True
    active_pending = {
        v.get("client_id")
        for v in data.get("pending", {}).values()
        if isinstance(v, dict) and v.get("status") in ("pending", "approved")
    }
    active_cids = (
        {v.get("client_id") for v in data.get("access", {}).values()}
        | {v.get("client_id") for v in data.get("refresh", {}).values()}
        | {v.get("client_id") for v in data.get("codes", {}).values()}
        | active_pending
    )
    evictable = sorted(
        (v.get("created", 0), idx, k)
        for idx, (k, v) in enumerate(data["clients"].items())
        if k not in active_cids
    )
    while len(data["clients"]) >= max_clients and evictable:
        _, _, old_cid = evictable.pop(0)
        old_cli = data["clients"].pop(old_cid, None)
        if _is_confidential_client(old_cli):
            _record_client_revoked(data, old_cid)
    return len(data["clients"]) < max_clients


def restore_public_client(
    data: OAuthStoreDict,
    client_id: str,
    redirect_uri: str,
    max_clients: int,
    *,
    name: str = _RESTORED_CLIENT_NAME,
    now: Optional[float] = None,
) -> bool:
    """Restore a lost cached registration as a PKCE-bound client record; False if revoked/full."""
    if client_id in data.get("clients", {}):
        return True
    if _is_client_revoked(data, client_id):
        return False
    if not evict_idle_clients(data, max_clients):
        return False
    data.setdefault("clients", {})[client_id] = {
        "secret": "",
        "auth_method": "client_secret_post",
        "redirect_uris": [redirect_uri],
        "name": name,
        "created": int(time.time() if now is None else now),
    }
    return True


__all__ = [
    "evict_idle_clients",
    "is_restorable_client_id",
    "restore_public_client",
]
