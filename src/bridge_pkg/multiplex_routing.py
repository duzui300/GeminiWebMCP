"""Discovery merge, owner resolution, completion routing, and cancel tracking helpers.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import threading
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from .config import _log
from .tool_filters import RouteTarget, ToolFilter, filter_tools_list_response, is_tool_allowed
from .worker_proc import make_request_id_key

InFlightTarget = Tuple[str, str, Any]  # (srv_id, child_sid, worker)


class InFlightTracker:
    """Thread-safe tracker mapping (virtual_sid, client_req_id) to owning child workers."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._entries: Dict[Tuple[str, type, Any], List[InFlightTarget]] = {}

    def register(
        self,
        virtual_sid: str,
        req_id: Any,
        srv_id: str,
        child_sid: str,
        worker: Any,
    ) -> Optional[Tuple[str, type, Any]]:
        key = make_request_id_key(virtual_sid, req_id)
        if key is None:
            return None
        target: InFlightTarget = (srv_id, child_sid, worker)
        with self._lock:
            self._entries.setdefault(key, []).append(target)
        return key

    def unregister(
        self,
        key: Optional[Tuple[str, type, Any]],
        srv_id: str,
        child_sid: str,
        worker: Any,
    ) -> None:
        if key is None:
            return
        target: InFlightTarget = (srv_id, child_sid, worker)
        with self._lock:
            items = self._entries.get(key)
            if not items:
                return
            try:
                items.remove(target)
            except ValueError:
                pass
            if not items:
                self._entries.pop(key, None)

    def lookup(self, virtual_sid: str, req_id: Any) -> List[InFlightTarget]:
        key = make_request_id_key(virtual_sid, req_id)
        if key is None:
            return []
        with self._lock:
            return list(self._entries.get(key, ()))


def merge_tools_discovery(
    route: RouteTarget,
    per_srv: Dict[str, Dict[str, Any]],
    effective_filter: Callable[[RouteTarget, str], Optional[ToolFilter]],
    effective_prefix: Callable[[RouteTarget, str], str],
) -> Tuple[List[Any], Dict[str, Tuple[str, str]]]:
    """Merge tools/list results with deterministic first-server-wins collision ownership."""
    merged_tools: List[Any] = []
    seen_names: Set[str] = set()
    owners: Dict[str, Tuple[str, str]] = {}
    for srv_id in route.server_ids:
        resp = per_srv.get(srv_id)
        if resp is None:
            continue
        filt = effective_filter(route, srv_id)
        prefix = effective_prefix(route, srv_id)
        filtered = filter_tools_list_response(resp, filt, default_prefix=prefix)
        tools = (filtered.get("result") or {}).get("tools") or []
        for item in tools:
            if isinstance(item, dict) and isinstance(item.get("name"), str):
                exposed = item["name"]
                upstream = exposed[len(prefix):] if exposed.startswith(prefix) else exposed
                if exposed in seen_names:
                    owner_srv = owners[exposed][0] if exposed in owners else "?"
                    if owner_srv != srv_id:
                        _log(
                            f"mcp[{route.target_id}] tool name collision on {exposed!r}: "
                            f"keeping {owner_srv!r}, skipping {srv_id!r}",
                            level="WARNING",
                        )
                    continue
                seen_names.add(exposed)
                owners[exposed] = (srv_id, upstream)
            merged_tools.append(item)
    return merged_tools, owners


def merge_prompts_discovery(
    route: RouteTarget,
    per_srv: Dict[str, Dict[str, Any]],
    sep: str,
) -> Tuple[List[Any], Dict[str, Tuple[str, str]]]:
    """Merge prompts/list results with deterministic first-server-wins collision ownership."""
    merged: List[Any] = []
    seen_names: Set[str] = set()
    owners: Dict[str, Tuple[str, str]] = {}
    for srv_id in route.server_ids:
        resp = per_srv.get(srv_id)
        if resp is None:
            continue
        for item in (resp.get("result") or {}).get("prompts") or []:
            if isinstance(item, dict) and isinstance(item.get("name"), str):
                orig_name = item["name"]
                exposed = f"{srv_id}{sep}{orig_name}"
                if exposed in seen_names:
                    owner_srv = owners[exposed][0] if exposed in owners else "?"
                    if owner_srv != srv_id:
                        _log(
                            f"mcp[{route.target_id}] prompt name collision on {exposed!r}: "
                            f"keeping {owner_srv!r}, skipping {srv_id!r}",
                            level="WARNING",
                        )
                    continue
                seen_names.add(exposed)
                owners[exposed] = (srv_id, orig_name)
                out_item = dict(item)
                out_item["name"] = exposed
                merged.append(out_item)
    return merged, owners


def resolve_tool_owner(
    route: RouteTarget,
    tool_name: str,
    *,
    sid: Optional[str],
    sessions: Any,
    effective_prefix: Callable[[RouteTarget, str], str],
    effective_filter: Callable[[RouteTarget, str], Optional[ToolFilter]],
) -> Tuple[Optional[Tuple[str, str, Optional[ToolFilter]]], Optional[str]]:
    """Resolve owning (server_id, upstream_name, filter) for an exposed tool name."""
    if sid is not None:
        recorded = sessions.lookup_tool_owner(sid, tool_name)
        if recorded is not None and recorded[0] in route.server_ids:
            r_srv, r_up = recorded
            return (r_srv, r_up, effective_filter(route, r_srv)), None
    candidates: List[Tuple[int, str, str, Optional[ToolFilter]]] = []
    for srv_id in route.server_ids:
        prefix = effective_prefix(route, srv_id)
        if tool_name.startswith(prefix) and len(tool_name) > len(prefix):
            filt = effective_filter(route, srv_id)
            candidates.append((len(prefix), srv_id, tool_name[len(prefix):], filt))
    if not candidates:
        return None, None
    candidates.sort(key=lambda item: item[0], reverse=True)
    top_len = candidates[0][0]
    tied = [c for c in candidates if c[0] == top_len]
    if len(tied) > 1:
        allowed_tied = [c for c in tied if is_tool_allowed(c[2], c[3])]
        if len(allowed_tied) == 1:
            _, srv_id, upstream_name, filt = allowed_tied[0]
            return (srv_id, upstream_name, filt), None
        return None, f"Ambiguous tool prefix collision for {tool_name!r}"
    _, srv_id, upstream_name, filt = tied[0]
    return (srv_id, upstream_name, filt), None


def resolve_prompt_owner(
    route: RouteTarget,
    raw_name: str,
    *,
    sid: str,
    sessions: Any,
    sep: str,
) -> Optional[Tuple[str, str]]:
    """Resolve owning (server_id, upstream_prompt_name) for an exposed prompt name."""
    recorded = sessions.lookup_prompt_owner(sid, raw_name)
    if recorded is not None and recorded[0] in route.server_ids:
        return (str(recorded[0]), str(recorded[1]))
    candidates: List[Tuple[int, str, str]] = [
        (len(f"{s}{sep}"), s, raw_name[len(f"{s}{sep}"):])
        for s in route.server_ids
        if raw_name.startswith(f"{s}{sep}") and len(raw_name) > len(f"{s}{sep}")
    ]
    if not candidates:
        return None
    candidates.sort(key=lambda item: item[0], reverse=True)
    _, srv_id, orig_name = candidates[0]
    return srv_id, orig_name


def _invalid_params_err(msg_id: Any, message: str) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32602, "message": message}}


def prepare_completion_dispatch(
    route: RouteTarget,
    sid: str,
    msg: Dict[str, Any],
    *,
    sessions: Any,
    sep: str,
    resolve_resource_owner: Callable[[RouteTarget, str, str], Optional[str]],
) -> Tuple[Optional[str], Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
    """Validate and rewrite ``completion/complete`` for ref/prompt or ref/resource."""
    params = msg.get("params")
    ref = params.get("ref") if isinstance(params, dict) else None
    ref_type = ref.get("type") if isinstance(ref, dict) else None
    if not isinstance(params, dict) or not isinstance(ref, dict) or not isinstance(ref_type, str):
        return None, None, _invalid_params_err(msg["id"], "Invalid params: missing completion ref")
    if ref_type == "ref/prompt":
        raw_name = ref.get("name")
        if not isinstance(raw_name, str) or not raw_name:
            return None, None, _invalid_params_err(msg["id"], "Invalid params: missing prompt name")
        owner = resolve_prompt_owner(route, raw_name, sid=sid, sessions=sessions, sep=sep)
        if owner is None:
            return None, None, _invalid_params_err(msg["id"], f"Unknown prompt {raw_name!r}")
        srv_id, orig_name = owner
        new_ref = dict(ref)
        new_ref["name"] = orig_name
        new_params = dict(params)
        new_params["ref"] = new_ref
        sub_msg = dict(msg)
        sub_msg["params"] = new_params
        return srv_id, sub_msg, None
    if ref_type == "ref/resource":
        uri = ref.get("uri")
        if not isinstance(uri, str) or not uri:
            return None, None, _invalid_params_err(msg["id"], "Invalid params: missing resource uri")
        res_srv_id = resolve_resource_owner(route, sid, uri)
        if res_srv_id is None:
            return None, None, _invalid_params_err(msg["id"], f"Unknown resource uri {uri!r}")
        return res_srv_id, msg, None
    return None, None, _invalid_params_err(msg["id"], f"Invalid params: unsupported completion ref type {ref_type!r}")


__all__ = [
    "InFlightTarget",
    "InFlightTracker",
    "merge_prompts_discovery",
    "merge_tools_discovery",
    "prepare_completion_dispatch",
    "resolve_prompt_owner",
    "resolve_tool_owner",
]
