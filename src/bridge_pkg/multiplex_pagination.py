"""Bounded cursor pagination helper for multiplexed MCP discovery fanout.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import time
from typing import Any, Callable, Dict, List, Optional, Set

MAX_DISCOVERY_PAGES: int = 20

LIST_METHOD_KEYS: Dict[str, str] = {
    "tools/list": "tools",
    "resources/list": "resources",
    "resources/templates/list": "resourceTemplates",
    "prompts/list": "prompts",
}


def _next_cursor_or_stop(
    res_obj: Dict[str, Any],
    *,
    seen_cursors: Set[str],
    pages: int,
    max_pages: int,
    target_id: str,
    method: str,
    srv_id: str,
    log_fn: Callable[..., None],
) -> Optional[str]:
    next_cur = res_obj.get("nextCursor")
    if not isinstance(next_cur, str) or not next_cur:
        return None
    if next_cur in seen_cursors:
        log_fn(
            f"mcp[{target_id}] fanout {method} repeated nextCursor on {srv_id}; stopping",
            level="WARNING",
        )
        return None
    if pages >= max_pages:
        log_fn(
            f"mcp[{target_id}] fanout {method} hit page cap ({max_pages}) on {srv_id}",
            level="WARNING",
        )
        return None
    seen_cursors.add(next_cur)
    return next_cur


def fetch_paginated_list(
    *,
    worker: Any,
    ctx: Any,
    msg: Dict[str, Any],
    deadline: float,
    target_id: str,
    srv_id: str,
    log_fn: Callable[..., None],
    max_pages: int = MAX_DISCOVERY_PAGES,
) -> Optional[Dict[str, Any]]:
    """Follow ``nextCursor`` across pages with page-cap, cycle, and deadline guards."""
    method = str(msg.get("method") or "")
    list_key = LIST_METHOD_KEYS.get(method)
    if list_key is None:
        resp = worker.request(msg, timeout=max(0.05, deadline - time.monotonic()), context=ctx)
        return resp if isinstance(resp, dict) else None
    collected: List[Any] = []
    seen_cursors: Set[str] = set()
    raw_params = msg.get("params")
    base_params: Dict[str, Any] = dict(raw_params) if isinstance(raw_params, dict) else {}
    init_cursor = base_params.get("cursor")
    if isinstance(init_cursor, str) and init_cursor:
        seen_cursors.add(init_cursor)
    cursor: Optional[str] = None
    pages = 0
    while True:
        rem = deadline - time.monotonic()
        if rem <= 0:
            log_fn(f"mcp[{target_id}] fanout {method} exceeded deadline on {srv_id} after {pages} page(s)", level="WARNING")
            break
        page_msg = dict(msg)
        if cursor is not None:
            p = dict(base_params)
            p["cursor"] = cursor
            page_msg["params"] = p
        try:
            resp = worker.request(page_msg, timeout=rem, context=ctx)
        except Exception as e:
            log_fn(f"mcp[{target_id}] fanout {method} failed on {srv_id} (page {pages + 1}): {e}", level="WARNING")
            break
        if not isinstance(resp, dict) or not isinstance(resp.get("result"), dict):
            return resp if pages == 0 else {"jsonrpc": "2.0", "id": msg.get("id"), "result": {list_key: collected}}
        res_obj = resp["result"]
        page_items = res_obj.get(list_key)
        if isinstance(page_items, list):
            collected.extend(page_items)
        pages += 1
        cursor = _next_cursor_or_stop(
            res_obj, seen_cursors=seen_cursors, pages=pages, max_pages=max_pages,
            target_id=target_id, method=method, srv_id=srv_id, log_fn=log_fn,
        )
        if cursor is None:
            break
    return None if pages == 0 else {"jsonrpc": "2.0", "id": msg.get("id"), "result": {list_key: collected}}


__all__ = [
    "LIST_METHOD_KEYS",
    "MAX_DISCOVERY_PAGES",
    "fetch_paginated_list",
]
