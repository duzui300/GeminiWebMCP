"""Concurrent fan-out discovery and aggregated list/call routing helpers for AggregatedRouter.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import concurrent.futures
import time
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from common.types import JsonRpcId, JsonRpcMessageDict

from .config import _log
from .multiplex_pagination import MAX_DISCOVERY_PAGES, fetch_paginated_list
from .multiplex_routing import (
    InFlightTracker,
    merge_prompts_discovery,
    merge_tools_discovery,
    prepare_completion_dispatch,
    resolve_prompt_owner,
    resolve_tool_owner,
)
from .multiplex_sessions import MultiplexSessionManager
from .tool_filters import RouteTarget, ToolFilter, is_tool_allowed
from .worker import RequestContext, extract_progress_token

EnsureChildFn = Callable[[str, str], Optional[Tuple[Any, str]]]
EffectiveFilterFn = Callable[[RouteTarget, str], Optional[ToolFilter]]
EffectivePrefixFn = Callable[[RouteTarget, str], str]
DispatchToServerFn = Callable[[str, str, Dict[str, Any], Optional[str]], JsonRpcMessageDict]
FanoutFn = Callable[[RouteTarget, str, Mapping[str, Any], Optional[str]], Dict[str, Dict[str, Any]]]


def _rpc_err(msg_id: JsonRpcId, code: int, message: str) -> JsonRpcMessageDict:
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}}


def fetch_server_pages(
    route: RouteTarget, sid: str, srv_id: str, msg: Mapping[str, Any],
    client_id: Optional[str], deadline: float, *,
    ensure_child: EnsureChildFn, in_flight: InFlightTracker,
) -> Optional[Dict[str, Any]]:
    child = ensure_child(sid, srv_id)
    if child is None:
        return None
    worker, child_sid = child
    ctx = RequestContext(
        server_id=srv_id, session_id=child_sid, client_id=client_id,
        orig_req_id=msg.get("id"), orig_progress_token=extract_progress_token(msg),
    )
    req_key = in_flight.register(sid, msg.get("id"), srv_id, child_sid, worker)
    try:
        return fetch_paginated_list(
            worker=worker, ctx=ctx, msg=dict(msg), deadline=deadline,
            target_id=route.target_id, srv_id=srv_id, log_fn=_log, max_pages=MAX_DISCOVERY_PAGES,
        )
    finally:
        in_flight.unregister(req_key, srv_id, child_sid, worker)


def fanout_list(
    route: RouteTarget, sid: str, msg: Mapping[str, Any], client_id: Optional[str], *,
    timeout: float, ensure_child: EnsureChildFn, in_flight: InFlightTracker,
) -> Dict[str, Dict[str, Any]]:
    deadline = time.monotonic() + timeout
    results: Dict[str, Dict[str, Any]] = {}
    server_ids = route.server_ids
    if not server_ids:
        return results

    def _query_one(srv_id: str) -> Tuple[str, Optional[Dict[str, Any]]]:
        try:
            return srv_id, fetch_server_pages(
                route, sid, srv_id, msg, client_id, deadline,
                ensure_child=ensure_child, in_flight=in_flight,
            )
        except Exception as e:
            _log(f"mcp[{route.target_id}] fanout {msg.get('method')} failed on {srv_id}: {e}", level="WARNING")
            return srv_id, None

    pool = concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(len(server_ids), 8)))
    try:
        futs = {pool.submit(_query_one, s): s for s in server_ids}
        wait_sec = max(0.1, deadline - time.monotonic()) + 0.5
        done, not_done = concurrent.futures.wait(futs.keys(), timeout=wait_sec)
        for fut in done:
            srv_id, resp = fut.result()
            if isinstance(resp, dict) and "result" in resp:
                results[srv_id] = resp
        for fut in not_done:
            fut.cancel()
            _log(f"mcp[{route.target_id}] fanout {msg.get('method')} timed out on {futs[fut]}", level="WARNING")
    finally:
        pool.shutdown(wait=False)
    return results


def warn_prefix_collisions(route: RouteTarget, *, effective_prefix: EffectivePrefixFn) -> None:
    by_prefix: Dict[str, List[str]] = {}
    for srv_id in route.server_ids:
        by_prefix.setdefault(effective_prefix(route, srv_id), []).append(srv_id)
    for pref, members in by_prefix.items():
        if len(members) > 1:
            _log(f"mcp[{route.target_id}] tool prefix collision {pref!r} shared by {members}", level="WARNING")


def handle_tools_list(
    route: RouteTarget, sid: str, msg: Mapping[str, Any], client_id: Optional[str], *,
    sessions: MultiplexSessionManager, effective_filter: EffectiveFilterFn,
    effective_prefix: EffectivePrefixFn, fanout: FanoutFn,
) -> JsonRpcMessageDict:
    warn_prefix_collisions(route, effective_prefix=effective_prefix)
    per_srv = fanout(route, sid, msg, client_id)
    merged_tools, owners = merge_tools_discovery(route, per_srv, effective_filter, effective_prefix)
    sessions.record_tool_owners(sid, owners)
    return {"jsonrpc": "2.0", "id": msg["id"], "result": {"tools": merged_tools}}


def handle_tools_call(
    route: RouteTarget, sid: str, msg: Mapping[str, Any], client_id: Optional[str], *,
    sessions: MultiplexSessionManager, effective_filter: EffectiveFilterFn,
    effective_prefix: EffectivePrefixFn, dispatch_to_server: DispatchToServerFn,
) -> JsonRpcMessageDict:
    params = msg.get("params")
    raw_name = params.get("name") if isinstance(params, dict) else None
    if not isinstance(raw_name, str) or not raw_name:
        return _rpc_err(msg["id"], -32602, "Invalid params: missing tool name")
    owner, err_msg = resolve_tool_owner(
        route, raw_name, sid=sid, sessions=sessions,
        effective_prefix=effective_prefix, effective_filter=effective_filter,
    )
    if owner is None:
        return _rpc_err(msg["id"], -32602, err_msg or f"Unknown or unpermitted tool {raw_name!r}")
    srv_id, upstream_name, filt = owner
    if not is_tool_allowed(upstream_name, filt):
        return _rpc_err(msg["id"], -32602, f"Tool {raw_name!r} is not permitted")
    new_params = dict(params) if isinstance(params, dict) else {}
    new_params["name"] = upstream_name
    sub_msg = dict(msg)
    sub_msg["params"] = new_params
    return dispatch_to_server(srv_id, sid, sub_msg, client_id)


def handle_resources_list(
    route: RouteTarget, sid: str, msg: Mapping[str, Any], client_id: Optional[str], *,
    key: str, sessions: MultiplexSessionManager, fanout: FanoutFn,
) -> JsonRpcMessageDict:
    per_srv = fanout(route, sid, msg, client_id)
    merged: List[Any] = []
    for srv_id in route.server_ids:
        resp = per_srv.get(srv_id)
        if resp is None:
            continue
        items = (resp.get("result") or {}).get(key) or []
        if key == "resourceTemplates":
            tpls = [it["uriTemplate"] for it in items if isinstance(it, dict) and isinstance(it.get("uriTemplate"), str)]
            if tpls:
                sessions.record_resource_templates(sid, tpls, srv_id)
        else:
            uris = [it["uri"] for it in items if isinstance(it, dict) and isinstance(it.get("uri"), str)]
            if uris:
                sessions.record_resource_routes(sid, uris, srv_id)
        merged.extend(items)
    return {"jsonrpc": "2.0", "id": msg["id"], "result": {key: merged}}


def lookup_resource_owner(
    sessions: MultiplexSessionManager, route: RouteTarget, sid: str, uri: str,
) -> Optional[str]:
    srv_id = sessions.lookup_resource_route(sid, uri)
    if srv_id is not None and srv_id in route.server_ids:
        return srv_id
    return sessions.lookup_resource_template_route(sid, uri, allowed_servers=route.server_ids)


def resolve_resource_owner(
    route: RouteTarget, sid: str, uri: str, client_id: Optional[str], *,
    sessions: MultiplexSessionManager, fanout: FanoutFn,
) -> Optional[str]:
    srv_id = lookup_resource_owner(sessions, route, sid, uri)
    if srv_id is None:
        handle_resources_list(
            route, sid, {"jsonrpc": "2.0", "id": "res-discover", "method": "resources/list", "params": {}},
            client_id, key="resources", sessions=sessions, fanout=fanout,
        )
        srv_id = lookup_resource_owner(sessions, route, sid, uri)
    if srv_id is None:
        handle_resources_list(
            route, sid, {"jsonrpc": "2.0", "id": "res-tpl-discover", "method": "resources/templates/list", "params": {}},
            client_id, key="resourceTemplates", sessions=sessions, fanout=fanout,
        )
        srv_id = lookup_resource_owner(sessions, route, sid, uri)
    return srv_id


def handle_resource_by_uri(
    route: RouteTarget, sid: str, msg: Mapping[str, Any], client_id: Optional[str], *,
    sessions: MultiplexSessionManager, fanout: FanoutFn, dispatch_to_server: DispatchToServerFn,
) -> JsonRpcMessageDict:
    params = msg.get("params")
    uri = params.get("uri") if isinstance(params, dict) else None
    if not isinstance(uri, str) or not uri:
        return _rpc_err(msg["id"], -32602, "Invalid params: missing resource uri")
    srv_id = resolve_resource_owner(route, sid, uri, client_id, sessions=sessions, fanout=fanout)
    if srv_id is None:
        return _rpc_err(msg["id"], -32602, f"Unknown resource uri {uri!r}")
    return dispatch_to_server(srv_id, sid, dict(msg), client_id)


def handle_completion_complete(
    route: RouteTarget, sid: str, msg: Mapping[str, Any], client_id: Optional[str], *,
    sessions: MultiplexSessionManager, sep: str, fanout: FanoutFn,
    dispatch_to_server: DispatchToServerFn,
) -> JsonRpcMessageDict:
    srv_id, sub_msg, err_resp = prepare_completion_dispatch(
        route, sid, dict(msg), sessions=sessions, sep=sep,
        resolve_resource_owner=lambda r, s, u: resolve_resource_owner(
            r, s, u, client_id, sessions=sessions, fanout=fanout
        ),
    )
    if err_resp is not None or srv_id is None or sub_msg is None:
        assert err_resp is not None
        err_obj = err_resp.get("error") if isinstance(err_resp, dict) else None
        code = int(err_obj.get("code", -32602)) if isinstance(err_obj, dict) else -32602
        message = str(err_obj.get("message", "Invalid params")) if isinstance(err_obj, dict) else "Invalid params"
        return _rpc_err(err_resp.get("id"), code, message)
    return dispatch_to_server(srv_id, sid, sub_msg, client_id)


def handle_prompts_list(
    route: RouteTarget, sid: str, msg: Mapping[str, Any], client_id: Optional[str], *,
    sessions: MultiplexSessionManager, sep: str, fanout: FanoutFn,
) -> JsonRpcMessageDict:
    per_srv = fanout(route, sid, msg, client_id)
    merged, owners = merge_prompts_discovery(route, per_srv, sep)
    sessions.record_prompt_owners(sid, owners)
    return {"jsonrpc": "2.0", "id": msg["id"], "result": {"prompts": merged}}


def handle_prompts_get(
    route: RouteTarget, sid: str, msg: Mapping[str, Any], client_id: Optional[str], *,
    sessions: MultiplexSessionManager, sep: str, dispatch_to_server: DispatchToServerFn,
) -> JsonRpcMessageDict:
    params = msg.get("params")
    raw_name = params.get("name") if isinstance(params, dict) else None
    if not isinstance(raw_name, str) or not raw_name:
        return _rpc_err(msg["id"], -32602, "Invalid params: missing prompt name")
    owner = resolve_prompt_owner(route, raw_name, sid=sid, sessions=sessions, sep=sep)
    if owner is None:
        return _rpc_err(msg["id"], -32602, f"Unknown prompt {raw_name!r}")
    srv_id, orig_name = owner
    new_params = dict(params) if isinstance(params, dict) else {}
    new_params["name"] = orig_name
    sub_msg = dict(msg)
    sub_msg["params"] = new_params
    return dispatch_to_server(srv_id, sid, sub_msg, client_id)


__all__ = [
    "fanout_list",
    "fetch_server_pages",
    "handle_completion_complete",
    "handle_prompts_get",
    "handle_prompts_list",
    "handle_resource_by_uri",
    "handle_resources_list",
    "handle_tools_call",
    "handle_tools_list",
    "lookup_resource_owner",
    "resolve_resource_owner",
    "warn_prefix_collisions",
]
