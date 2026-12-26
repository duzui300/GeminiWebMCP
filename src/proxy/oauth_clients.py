"""OAuth Dynamic Client Registration client eviction and cached-client auto-restore.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import re
import time
from typing import Any, Dict, Optional

_CLIENT_ID_RE: re.Pattern[str] = re.compile(r"\Amcp_cli_[A-Za-z0-9_-]{8,64}\Z")
_RESTORED_CLIENT_NAME: str = "Restored MCP client"


def is_restorable_client_id(client_id: str) -> bool:
    """Return True for a well-formed ``mcp_cli_*`` id (never an arbitrary string)."""
    return isinstance(client_id, str) and bool(_CLIENT_ID_RE.match(client_id))


def evict_idle_clients(data: Dict[str, Any], max_clients: int) -> bool:
    """Evict oldest inactive clients until below max_clients; return False if still full."""
    if len(data["clients"]) < max_clients:
        return True
    active_cids = (
        {v.get("client_id") for v in data.get("access", {}).values()}
        | {v.get("client_id") for v in data.get("refresh", {}).values()}
        | {v.get("client_id") for v in data.get("codes", {}).values()}
    )
    evictable = sorted(
        (v.get("created", 0), idx, k)
        for idx, (k, v) in enumerate(data["clients"].items())
        if k not in active_cids
    )
    while len(data["clients"]) >= max_clients and evictable:
        _, _, old_cid = evictable.pop(0)
        del data["clients"][old_cid]
    return len(data["clients"]) < max_clients


def restore_public_client(
    data: Dict[str, Any],
    client_id: str,
    redirect_uri: str,
    max_clients: int,
    *,
    name: str = _RESTORED_CLIENT_NAME,
    now: Optional[float] = None,
) -> bool:
    """Restore a lost cached registration as a PKCE-bound client record; False if full."""
    if client_id in data.get("clients", {}):
        return True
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
