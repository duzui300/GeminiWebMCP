"""Wave 19B tests: Bridge & Multiplex Fixes (7 Insights).

Covers:
  1. Per-session notifications/cancelled ID remapping & targeted worker routing.
  2. Hot reload teardown for inactive aggregate routes & empty bundles + orphaned DELETE.
  3. Aggregated router handling for resources/subscribe, resources/unsubscribe, completion/complete.
  4. SSE attach race safety & superseded worker stream refcount cleanup.
  5. Deterministic tool/prompt collision routing & registry prefix collision/overlap validation.
  6. Multiplex reload list_changed SSE notifications on surviving sessions.
  7. Structured error.data enrichment on HTTP 200, batch arrays, and SSE + bridge.py startup handling.
"""
from __future__ import annotations

import copy
import http.client
import json
import os
import queue
import sys
import tempfile
import threading
import time
import unittest
import warnings
from types import SimpleNamespace
from typing import Any, Dict, List, Optional, Tuple
from unittest import mock

_SRC_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src"))
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

import bridge
from bridge_pkg import (
    AggregatedRouter,
    BridgeConfig,
    BridgeHandler,
    BridgeServer,
    MultiplexSessionManager,
    PoolRegistry,
    RouteTarget,
    SessionManager,
    _SSEStream,
)
from bridge_pkg.http_sse import _enrich_bridge_error
from bridge_pkg.multiplex_sessions import _ForwardingSSEQueue
from bridge_pkg.pool_config import ServerPoolConfig
from bridge_pkg.tool_filters import BundlePoolConfig, ToolFilter
from bridge_pkg.worker import MCPChildWorker, RequestContext
from registry_pkg import validation as registry_validation


_SLOW_CANCEL_MOCK = r"""
import json, sys, threading

lock = threading.Lock()
cancels = []
pending_events = {}

def write_msg(obj):
    with lock:
        sys.stdout.write(json.dumps(obj) + "\n")
        sys.stdout.flush()

def handle_slow(mid):
    ev = threading.Event()
    with lock:
        pending_events[mid] = ev
    cancelled = ev.wait(5.0)
    with lock:
        pending_events.pop(mid, None)
    write_msg({
        "jsonrpc": "2.0",
        "id": mid,
        "result": {"internal_id": mid, "cancelled": cancelled},
    })

for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    msg = json.loads(raw)
    method = msg.get("method")
    if "id" not in msg:
        if method == "notifications/cancelled":
            rid = (msg.get("params") or {}).get("requestId")
            with lock:
                cancels.append(rid)
                ev = pending_events.get(rid)
                if ev is not None:
                    ev.set()
        continue
    mid = msg["id"]
    if method == "initialize":
        write_msg({
            "jsonrpc": "2.0",
            "id": mid,
            "result": {
                "protocolVersion": "2025-03-26",
                "serverInfo": {"name": "cancel-mock", "version": "1.0"},
                "capabilities": {},
            },
        })
    elif method == "slow":
        threading.Thread(target=handle_slow, args=(mid,), daemon=True).start()
    elif method == "get_cancels":
        with lock:
            seen = list(cancels)
        write_msg({"jsonrpc": "2.0", "id": mid, "result": {"cancels": seen}})
    elif method == "tools/list":
        write_msg({"jsonrpc": "2.0", "id": mid, "result": {"tools": [{"name": "echo"}]}})
    elif method == "tools/call":
        write_msg({"jsonrpc": "2.0", "id": mid, "result": {"ok": True}})
    else:
        write_msg({"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "Method not found"}})
"""


def _slow_cancel_cmd() -> List[str]:
    return [sys.executable, "-u", "-c", _SLOW_CANCEL_MOCK]


def _start_server(reg: PoolRegistry, cfg: Optional[BridgeConfig] = None) -> Tuple[BridgeServer, threading.Thread, int]:
    srv = BridgeServer(
        ("127.0.0.1", 0),
        BridgeHandler,
        bridge_token="wave19b-tok",
        registry=reg,
        config=cfg,
    )
    t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    t.start()
    return srv, t, srv.server_address[1]


def _stop_server(srv: BridgeServer, reg: PoolRegistry, t: threading.Thread) -> None:
    srv.shutdown()
    srv.server_close()
    reg.stop_all()
    t.join(timeout=3.0)


def _http_req(
    port: int,
    method: str,
    path: str,
    body: Any = None,
    headers: Optional[Dict[str, str]] = None,
) -> Tuple[int, Dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    hdrs: Dict[str, str] = {"Host": f"127.0.0.1:{port}", "X-Bridge-Token": "wave19b-tok"}
    if headers:
        hdrs.update(headers)
    raw = None
    if body is not None:
        raw = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    try:
        conn.request(method, path, body=raw, headers=hdrs)
        resp = conn.getresponse()
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, resp.read()
    finally:
        conn.close()


class _FakeWorker:
    def __init__(self, srv_id: str, handler: Any) -> None:
        self.srv_id = srv_id
        self._handler = handler
        self._active_streams = 0
        self._lock = threading.Lock()
        self.requests: List[Dict[str, Any]] = []
        self.notifications: List[Tuple[Dict[str, Any], Optional[RequestContext]]] = []

    def request(self, msg: Dict[str, Any], timeout: float = 5.0, context: Optional[RequestContext] = None) -> Dict[str, Any]:
        self.requests.append(copy.deepcopy(msg))
        return self._handler(msg, timeout, context)

    def notify(self, msg: Dict[str, Any], context: Optional[RequestContext] = None) -> None:
        self.notifications.append((copy.deepcopy(msg), context))

    def begin_stream(self) -> None:
        with self._lock:
            self._active_streams += 1

    def end_stream(self) -> None:
        with self._lock:
            self._active_streams = max(0, self._active_streams - 1)


class _FakeRegistry:
    def __init__(
        self,
        configs: Dict[str, ServerPoolConfig],
        workers: Dict[str, _FakeWorker],
        default_server: Optional[str] = None,
    ) -> None:
        self._configs = dict(configs)
        self._workers = dict(workers)
        self.default_server = default_server or next(iter(configs))
        self.multiplex_sessions = MultiplexSessionManager()

    def server_tool_filter(self, sid: str) -> Optional[ToolFilter]:
        cfg = self._configs.get(sid)
        return cfg.tools if cfg is not None else None

    def tool_separator(self) -> str:
        return "__"

    def get_existing(self, sid: str) -> Optional[Tuple[Any, Any]]:
        w = self._workers.get(sid)
        if w is None:
            return None

        class _PoolWrap:
            def worker(self_inner, _wid: int) -> _FakeWorker:
                return w

        return _PoolWrap(), None


class CancelNotificationRoutingTests(unittest.TestCase):
    """Issue 1: Per-session notifications/cancelled ID remapping and targeted forwarding."""

    def test_direct_worker_remaps_cancel_id_per_session_and_drops_unmatched(self) -> None:
        cfg = BridgeConfig(rpc_timeout=6.0, init_timeout=5.0)
        sessions = SessionManager(mcp_id="cancel", config=cfg)
        worker = MCPChildWorker(0, sessions, cmd_resolver=_slow_cancel_cmd, mcp_id="cancel", config=cfg)
        self.addCleanup(worker.stop)
        worker.ensure_ready()

        res_a: Dict[str, Any] = {}
        res_b: Dict[str, Any] = {}

        def run_req(sid: str, out: Dict[str, Any]) -> None:
            ctx = RequestContext(server_id="cancel", session_id=sid, orig_req_id=42)
            out["resp"] = worker.request({"jsonrpc": "2.0", "id": 42, "method": "slow"}, context=ctx)

        ta = threading.Thread(target=run_req, args=("sess-a", res_a))
        tb = threading.Thread(target=run_req, args=("sess-b", res_b))
        ta.start()
        tb.start()

        # Wait until both in-flight requests are registered on the worker.
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            with worker._pending_lock:
                proc = worker._proc
                state = worker._proc_states.get(proc) if proc is not None else None
                if state is not None and len(state["client_requests"]) == 2:
                    break
            time.sleep(0.02)

        # Unmatched session or unknown requestId must be dropped cleanly.
        worker.notify(
            {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 42}},
            context=RequestContext(server_id="cancel", session_id="sess-unknown"),
        )
        worker.notify(
            {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 999}},
            context=RequestContext(server_id="cancel", session_id="sess-a"),
        )

        # Cancel sess-a's requestId=42; sess-b must stay uncancelled until explicitly cancelled.
        worker.notify(
            {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 42}},
            context=RequestContext(server_id="cancel", session_id="sess-a"),
        )
        ta.join(timeout=3.0)
        self.assertFalse(ta.is_alive())
        self.assertTrue(tb.is_alive(), "Cancelling sess-a must not cancel sess-b")
        self.assertEqual(res_a["resp"]["id"], 42)
        self.assertTrue(res_a["resp"]["result"]["cancelled"])
        internal_a = res_a["resp"]["result"]["internal_id"]
        self.assertNotEqual(internal_a, 42)

        # Now cancel sess-b's requestId=42.
        worker.notify(
            {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 42}},
            context=RequestContext(server_id="cancel", session_id="sess-b"),
        )
        tb.join(timeout=3.0)
        self.assertFalse(tb.is_alive())
        self.assertTrue(res_b["resp"]["result"]["cancelled"])
        internal_b = res_b["resp"]["result"]["internal_id"]
        self.assertNotEqual(internal_a, internal_b)

        cancels_resp = worker.request({"jsonrpc": "2.0", "id": 100, "method": "get_cancels"})
        self.assertEqual(cancels_resp["result"]["cancels"], [internal_a, internal_b])

    def test_aggregated_router_forwards_cancel_only_to_owning_server(self) -> None:
        started = threading.Event()
        release = threading.Event()

        def alpha_handler(msg: Dict[str, Any], _t: float, _ctx: Any) -> Dict[str, Any]:
            if msg.get("method") == "tools/call":
                started.set()
                release.wait(3.0)
                return {"jsonrpc": "2.0", "id": msg["id"], "result": {"server": "alpha"}}
            return {"jsonrpc": "2.0", "id": msg["id"], "result": {}}

        def beta_handler(msg: Dict[str, Any], _t: float, _ctx: Any) -> Dict[str, Any]:
            return {"jsonrpc": "2.0", "id": msg["id"], "result": {"server": "beta"}}

        w_alpha = _FakeWorker("alpha", alpha_handler)
        w_beta = _FakeWorker("beta", beta_handler)
        reg = _FakeRegistry(
            {"alpha": ServerPoolConfig(id="alpha", command=("py",)), "beta": ServerPoolConfig(id="beta", command=("py",))},
            {"alpha": w_alpha, "beta": w_beta},
            default_server="alpha",
        )
        router = AggregatedRouter(reg, reg.multiplex_sessions)
        route = RouteTarget(kind="aggregate", target_id="__aggregate__", server_ids=("alpha", "beta"))
        sid, _ = router.initialize(route, {"protocolVersion": "2025-03-26"})

        # Bind both alpha and beta to the virtual session.
        reg.multiplex_sessions.set_child_binding(sid, "alpha", "c-alpha", 0, _ForwardingSSEQueue(reg.multiplex_sessions, sid), worker=w_alpha)
        reg.multiplex_sessions.set_child_binding(sid, "beta", "c-beta", 0, _ForwardingSSEQueue(reg.multiplex_sessions, sid), worker=w_beta)

        with mock.patch.object(router, "_ensure_child", side_effect=lambda _vsid, s: (reg._workers[s], f"c-{s}")):
            t = threading.Thread(
                target=router.dispatch_one,
                args=(route, sid, {"jsonrpc": "2.0", "id": "req-7", "method": "tools/call", "params": {"name": "alpha__work"}}),
            )
            t.start()
            self.assertTrue(started.wait(2.0))

            # Unmatched cancel for another session or unknown ID must hit neither worker.
            router.dispatch_one(route, "other-sid", {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": "req-7"}})
            router.dispatch_one(route, sid, {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": "nope"}})
            self.assertEqual(w_alpha.notifications, [])
            self.assertEqual(w_beta.notifications, [])

            # Matching cancel must hit ONLY alpha (never beta).
            router.dispatch_one(route, sid, {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": "req-7"}})
            release.set()
            t.join(timeout=2.0)

        self.assertEqual(len(w_alpha.notifications), 1)
        notif_msg, notif_ctx = w_alpha.notifications[0]
        self.assertEqual(notif_msg["method"], "notifications/cancelled")
        assert notif_ctx is not None
        self.assertEqual(notif_ctx.session_id, "c-alpha")
        self.assertEqual(w_beta.notifications, [])


class HotReloadTeardownAndOrphanDeleteTests(unittest.TestCase):
    """Issue 2: Reload tears down inactive aggregate & empty bundle sessions and releases leases."""

    def test_reload_tears_down_inactive_aggregate_and_releases_exclusive_lease(self) -> None:
        cfg = BridgeConfig(rpc_timeout=5.0, init_timeout=5.0, sse_keepalive=0.05)
        reg = PoolRegistry(
            configs={
                "alpha": {"cmd_resolver": _slow_cancel_cmd, "pool": {"pool_size": 1, "isolation": "exclusive", "idle_ttl": 0}},
                "beta": {"cmd_resolver": _slow_cancel_cmd, "pool": {"pool_size": 1, "isolation": "shared", "idle_ttl": 0}},
            },
            default_server="alpha",
            aggregate_mode="auto",
            config=cfg,
        )
        srv, t, port = _start_server(reg, cfg=cfg)
        self.addCleanup(_stop_server, srv, reg, t)

        st, hdrs, _ = _http_req(port, "POST", "/mcp", {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        self.assertEqual(st, 200)
        agg_sid = hdrs["mcp-session-id"]

        # Bind exclusive server alpha under the aggregate session.
        st, _, _ = _http_req(
            port, "POST", "/mcp",
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "alpha__echo", "arguments": {}}},
            {"Mcp-Session-Id": agg_sid},
        )
        self.assertEqual(st, 200)

        # Attach an SSE queue to simulate an open stream.
        sse_q = _SSEStream(maxsize=8)
        self.assertTrue(reg.multiplex_sessions.add_sse_queue(agg_sid, "__aggregate__", sse_q, registry=reg))

        # Direct initialize on exclusive alpha currently fails with 503 capacity exhausted.
        st_busy, _, _ = _http_req(port, "POST", "/mcp/alpha", {"jsonrpc": "2.0", "id": 3, "method": "initialize", "params": {}})
        self.assertEqual(st_busy, 503)

        # Reload disabling beta -> auto aggregate becomes inactive while alpha stays enabled.
        reg.reload(
            {
                "alpha": {"cmd_resolver": _slow_cancel_cmd, "pool": {"pool_size": 1, "isolation": "exclusive", "idle_ttl": 0}},
                "beta": {"cmd_resolver": _slow_cancel_cmd, "enabled": False, "pool": {"pool_size": 1, "isolation": "shared", "idle_ttl": 0}},
            },
            default_server="alpha",
        )

        # Aggregate session must be torn down and its SSE stream closed.
        self.assertFalse(reg.multiplex_sessions.touch(agg_sid, "__aggregate__"))
        self.assertIsNone(sse_q.get(timeout=0.5))

        # Exclusive lease on alpha must be released immediately (200, not 503).
        st_ok, _, _ = _http_req(port, "POST", "/mcp/alpha", {"jsonrpc": "2.0", "id": 4, "method": "initialize", "params": {}})
        self.assertEqual(st_ok, 200)

    def test_reload_tears_down_empty_bundle_and_delete_cleans_orphaned_sessions(self) -> None:
        cfg = BridgeConfig(rpc_timeout=5.0, init_timeout=5.0)
        reg = PoolRegistry(
            configs={
                "alpha": {"cmd_resolver": _slow_cancel_cmd},
                "beta": {"cmd_resolver": _slow_cancel_cmd},
            },
            bundles={"dev": {"servers": ["alpha"]}},
            default_server="beta",
            aggregate_mode="default",
            config=cfg,
        )
        srv, t, port = _start_server(reg, cfg=cfg)
        self.addCleanup(_stop_server, srv, reg, t)

        st, hdrs, _ = _http_req(port, "POST", "/mcp/dev", {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        self.assertEqual(st, 200)
        dev_sid = hdrs["mcp-session-id"]
        q = _SSEStream(maxsize=8)
        self.assertTrue(reg.multiplex_sessions.add_sse_queue(dev_sid, "dev", q, registry=reg))

        # Disable alpha so bundle dev becomes bundle_empty.
        reg.reload(
            SimpleNamespace(
                servers={
                    "alpha": {"cmd_resolver": _slow_cancel_cmd, "enabled": False},
                    "beta": {"cmd_resolver": _slow_cancel_cmd, "enabled": True},
                },
                bundles={"dev": {"servers": ["alpha"]}},
                default_server="beta",
                aggregate_mode="default",
            )
        )
        self.assertFalse(reg.multiplex_sessions.touch(dev_sid, "dev"))
        self.assertIsNone(q.get(timeout=0.5))

        # Orphaned session on bundle_empty, removed bundle, and aggregate->direct can still be DELETEd.
        orphan_bundle = reg.multiplex_sessions.create("dev", {})
        st_del1, _, _ = _http_req(port, "DELETE", "/mcp/dev", headers={"Mcp-Session-Id": orphan_bundle})
        self.assertEqual(st_del1, 200)
        self.assertFalse(reg.multiplex_sessions.touch(orphan_bundle, "dev"))

        orphan_removed = reg.multiplex_sessions.create("gone_bundle", {})
        st_del2, _, _ = _http_req(port, "DELETE", "/mcp/gone_bundle", headers={"Mcp-Session-Id": orphan_removed})
        self.assertEqual(st_del2, 200)

        orphan_agg = reg.multiplex_sessions.create("__aggregate__", {})
        st_del3, _, _ = _http_req(port, "DELETE", "/mcp", headers={"Mcp-Session-Id": orphan_agg})
        self.assertEqual(st_del3, 200)


class AggregatedSubscriptionAndCompletionTests(unittest.TestCase):
    """Issue 3: resources/subscribe, resources/unsubscribe, and completion/complete routing."""

    def test_subscriptions_and_completions_route_to_owning_member_server(self) -> None:
        def make_handler(tag: str, resources: List[str], templates: List[str], prompts: List[str]) -> Any:
            def _h(msg: Dict[str, Any], _t: float, _ctx: Any) -> Dict[str, Any]:
                method = msg.get("method")
                mid = msg["id"]
                if method == "resources/list":
                    return {"jsonrpc": "2.0", "id": mid, "result": {"resources": [{"uri": u} for u in resources]}}
                if method == "resources/templates/list":
                    return {"jsonrpc": "2.0", "id": mid, "result": {"resourceTemplates": [{"uriTemplate": tpl} for tpl in templates]}}
                if method == "prompts/list":
                    return {"jsonrpc": "2.0", "id": mid, "result": {"prompts": [{"name": p} for p in prompts]}}
                if method in ("resources/subscribe", "resources/unsubscribe"):
                    return {"jsonrpc": "2.0", "id": mid, "result": {"owner": tag, "method": method, "uri": msg["params"]["uri"]}}
                if method == "completion/complete":
                    return {"jsonrpc": "2.0", "id": mid, "result": {"owner": tag, "ref": msg["params"]["ref"]}}
                return {"jsonrpc": "2.0", "id": mid, "result": {"owner": tag}}
            return _h

        w_alpha = _FakeWorker("alpha", make_handler("alpha", ["file:///alpha.txt"], [], ["greet"]))
        w_beta = _FakeWorker("beta", make_handler("beta", ["file:///beta.txt"], ["db://{table}/{id}"], ["review"]))
        reg = _FakeRegistry(
            {"alpha": ServerPoolConfig(id="alpha", command=("py",)), "beta": ServerPoolConfig(id="beta", command=("py",))},
            {"alpha": w_alpha, "beta": w_beta},
            default_server="alpha",
        )
        router = AggregatedRouter(reg, reg.multiplex_sessions)
        route = RouteTarget(kind="aggregate", target_id="__aggregate__", server_ids=("alpha", "beta"))
        sid, _ = router.initialize(route, {"protocolVersion": "2025-03-26"})

        with mock.patch.object(router, "_ensure_child", side_effect=lambda _vsid, s: (reg._workers[s], f"c-{s}")):
            # Subscribe & unsubscribe route to beta (even before explicit resources/list).
            sub = router.dispatch_one(route, sid, {"jsonrpc": "2.0", "id": 1, "method": "resources/subscribe", "params": {"uri": "file:///beta.txt"}})
            assert sub is not None
            self.assertEqual(sub["result"], {"owner": "beta", "method": "resources/subscribe", "uri": "file:///beta.txt"})

            unsub = router.dispatch_one(route, sid, {"jsonrpc": "2.0", "id": 2, "method": "resources/unsubscribe", "params": {"uri": "db://users/42"}})
            assert unsub is not None
            self.assertEqual(unsub["result"], {"owner": "beta", "method": "resources/unsubscribe", "uri": "db://users/42"})

            # completion/complete for ref/prompt routes to beta and strips prefix.
            comp_p = router.dispatch_one(
                route, sid,
                {"jsonrpc": "2.0", "id": 3, "method": "completion/complete", "params": {"ref": {"type": "ref/prompt", "name": "beta__review"}, "argument": {"name": "x", "value": "a"}}},
            )
            assert comp_p is not None
            self.assertEqual(comp_p["result"], {"owner": "beta", "ref": {"type": "ref/prompt", "name": "review"}})

            # completion/complete for ref/resource supports both exact uriTemplate and concrete URI.
            comp_tpl = router.dispatch_one(
                route, sid,
                {"jsonrpc": "2.0", "id": 4, "method": "completion/complete", "params": {"ref": {"type": "ref/resource", "uri": "db://{table}/{id}"}, "argument": {"name": "table", "value": "u"}}},
            )
            assert comp_tpl is not None
            self.assertEqual(comp_tpl["result"]["owner"], "beta")

            comp_res = router.dispatch_one(
                route, sid,
                {"jsonrpc": "2.0", "id": 5, "method": "completion/complete", "params": {"ref": {"type": "ref/resource", "uri": "file:///beta.txt"}, "argument": {"name": "p", "value": "b"}}},
            )
            assert comp_res is not None
            self.assertEqual(comp_res["result"]["owner"], "beta")

            # Unknown URI / invalid ref returns -32602.
            bad = router.dispatch_one(
                route, sid,
                {"jsonrpc": "2.0", "id": 6, "method": "completion/complete", "params": {"ref": {"type": "ref/unknown"}}},
            )
            assert bad is not None
            self.assertEqual(bad["error"]["code"], -32602)


class SSEAttachRaceTests(unittest.TestCase):
    """Issue 4: SSE attach verifies binding identity and decrements superseded workers."""

    def test_sse_attach_race_does_not_leak_stale_or_superseded_worker_streams(self) -> None:
        mgr = MultiplexSessionManager()
        sid = mgr.create("__aggregate__", {})
        w_old = _FakeWorker("srv", lambda m, _t, _c: {})
        w_new = _FakeWorker("srv", lambda m, _t, _c: {})

        mgr.set_child_binding(sid, "srv", "child-1", 0, _ForwardingSSEQueue(mgr, sid), worker=w_old)

        class _RacingRegistry:
            def get_existing(self, srv_id: str) -> Tuple[Any, Any]:
                # Simulate binding replacement while add_sse_queue released mgr._lock.
                mgr.clear_child_binding(sid, srv_id)
                mgr.set_child_binding(sid, srv_id, "child-2", 0, _ForwardingSSEQueue(mgr, sid), worker=w_new)

                class _PoolOld:
                    def worker(self_inner, _wid: int) -> _FakeWorker:
                        return w_old

                return _PoolOld(), None

        q = _SSEStream(maxsize=4)
        self.assertTrue(mgr.add_sse_queue(sid, "__aggregate__", q, registry=_RacingRegistry()))
        # w_old was superseded before attach re-acquired the lock -> must NOT leak stream count!
        self.assertEqual(w_old._active_streams, 0)
        self.assertEqual(w_new._active_streams, 1)

        mgr.remove_sse_queue(sid, q)
        self.assertEqual(w_old._active_streams, 0)
        self.assertEqual(w_new._active_streams, 0)


class CollisionDisambiguationAndValidationTests(unittest.TestCase):
    """Issue 5: Colliding tools/prompts route to advertised owner + validation prefix warnings."""

    def test_colliding_tools_and_prompts_route_to_advertised_owner(self) -> None:
        def make_handler(tag: str, tools: List[str], prompts: List[str]) -> Any:
            def _h(msg: Dict[str, Any], _t: float, _ctx: Any) -> Dict[str, Any]:
                method = msg.get("method")
                mid = msg["id"]
                if method == "tools/list":
                    return {"jsonrpc": "2.0", "id": mid, "result": {"tools": [{"name": n, "description": f"from-{tag}"} for n in tools]}}
                if method == "prompts/list":
                    return {"jsonrpc": "2.0", "id": mid, "result": {"prompts": [{"name": n, "description": f"from-{tag}"} for n in prompts]}}
                if method == "tools/call":
                    return {"jsonrpc": "2.0", "id": mid, "result": {"owner": tag, "tool": msg["params"]["name"]}}
                if method == "prompts/get":
                    return {"jsonrpc": "2.0", "id": mid, "result": {"owner": tag, "prompt": msg["params"]["name"]}}
                return {"jsonrpc": "2.0", "id": mid, "result": {}}
            return _h

        # Case A: overlapping prefixes ("app__" vs "app__admin__") colliding on "app__admin__dup"
        w_app = _FakeWorker("app", make_handler("app", ["admin__dup"], ["admin__dup"]))
        w_admin = _FakeWorker("app_admin", make_handler("app_admin", ["dup"], ["dup"]))
        # Case B: identical custom prefixes ("dup_") colliding on "dup_ping"
        w_s1 = _FakeWorker("s1", make_handler("s1", ["ping"], []))
        w_s2 = _FakeWorker("s2", make_handler("s2", ["ping"], []))

        reg = _FakeRegistry(
            {
                "app": ServerPoolConfig(id="app", command=("py",), tools=ToolFilter(prefix="app__")),
                "app_admin": ServerPoolConfig(id="app_admin", command=("py",), tools=ToolFilter(prefix="app__admin__")),
                "s1": ServerPoolConfig(id="s1", command=("py",), tools=ToolFilter(prefix="dup_")),
                "s2": ServerPoolConfig(id="s2", command=("py",), tools=ToolFilter(prefix="dup_")),
            },
            {"app": w_app, "app_admin": w_admin, "s1": w_s1, "s2": w_s2},
            default_server="app",
        )
        router = AggregatedRouter(reg, reg.multiplex_sessions)
        route = RouteTarget(kind="aggregate", target_id="__aggregate__", server_ids=("app", "app_admin", "s1", "s2"))
        sid, _ = router.initialize(route, {"protocolVersion": "2025-03-26"})

        with mock.patch.object(router, "_ensure_child", side_effect=lambda _vsid, s: (reg._workers[s], f"c-{s}")):
            tl = router.dispatch_one(route, sid, {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
            assert tl is not None
            by_name = {t["name"]: t for t in tl["result"]["tools"]}
            self.assertEqual(by_name["app__admin__dup"]["description"], "from-app")
            self.assertEqual(by_name["dup_ping"]["description"], "from-s1")

            # Calling the advertised colliding tools must route to the exact advertised owner.
            c1 = router.dispatch_one(route, sid, {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "app__admin__dup", "arguments": {}}})
            assert c1 is not None
            self.assertEqual(c1["result"], {"owner": "app", "tool": "admin__dup"})

            c2 = router.dispatch_one(route, sid, {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "dup_ping", "arguments": {}}})
            assert c2 is not None
            self.assertEqual(c2["result"], {"owner": "s1", "tool": "ping"})

    def test_registry_validation_detects_and_warns_prefix_collisions_and_overlaps(self) -> None:
        payload = {
            "version": 1,
            "default_server": "app",
            "servers": {
                "app": {"command": "python3", "tools": {"prefix": "app__"}},
                "app_admin": {"command": "python3", "tools": {"prefix": "app__admin__"}},
                "s1": {"command": "python3", "tools": {"prefix": "dup_"}},
                "s2": {"command": "python3", "tools": {"prefix": "dup_"}},
            },
            "bundles": {
                "b1": {
                    "servers": ["app", "s1"],
                    "tools": {"app": {"prefix": "same_"}, "s1": {"prefix": "same_"}},
                }
            },
        }
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            snap = registry_validation.validate_registry_data(payload)

        msgs = [str(w.message) for w in caught]
        self.assertTrue(any("overlapping tool prefixes" in m for m in msgs), msgs)
        self.assertTrue(any("colliding tool prefix 'dup_'" in m for m in msgs), msgs)
        self.assertTrue(any("bundles.b1: colliding tool prefix 'same_'" in m for m in msgs), msgs)

        direct = registry_validation.detect_prefix_collisions(snap.servers, snap.bundles)
        self.assertEqual(len(direct), len(msgs))


class MultiplexReloadListChangedTests(unittest.TestCase):
    """Issue 6: Surviving multiplex sessions receive list_changed notifications on reload."""

    def test_reload_emits_list_changed_notifications_to_surviving_sse_streams(self) -> None:
        cfg_a = ServerPoolConfig(id="alpha", command=("python3", "-V"), tools=ToolFilter(allow=("t1", "t2")))
        cfg_b = ServerPoolConfig(id="beta", command=("python3", "-V"))
        cfg_c = ServerPoolConfig(id="gamma", command=("python3", "-V"))
        reg = PoolRegistry(
            {"alpha": cfg_a, "beta": cfg_b, "gamma": cfg_c},
            bundles={"b_alpha": BundlePoolConfig(id="b_alpha", servers=("alpha",)), "b_gamma": BundlePoolConfig(id="b_gamma", servers=("gamma",))},
            default_server="alpha",
            aggregate_mode="aggregated",
        )
        agg_sid = reg.multiplex_sessions.create("__aggregate__", {})
        ba_sid = reg.multiplex_sessions.create("b_alpha", {})
        bg_sid = reg.multiplex_sessions.create("b_gamma", {})

        q_agg = _SSEStream(maxsize=16)
        q_ba = _SSEStream(maxsize=16)
        q_bg = _SSEStream(maxsize=16)
        reg.multiplex_sessions.add_sse_queue(agg_sid, "__aggregate__", q_agg)
        reg.multiplex_sessions.add_sse_queue(ba_sid, "b_alpha", q_ba)
        reg.multiplex_sessions.add_sse_queue(bg_sid, "b_gamma", q_bg)

        def drain(q: _SSEStream) -> List[str]:
            methods: List[str] = []
            while True:
                try:
                    item = q.get(timeout=0.02)
                except queue.Empty:
                    break
                if isinstance(item, dict) and "method" in item:
                    methods.append(item["method"])
            return methods

        # 1. Tool-filter-only change on alpha -> tools/list_changed on agg and b_alpha, nothing on b_gamma.
        cfg_a2 = ServerPoolConfig(id="alpha", command=("python3", "-V"), tools=ToolFilter(allow=("t1",)))
        reg.reload(
            SimpleNamespace(
                servers={"alpha": cfg_a2, "beta": cfg_b, "gamma": cfg_c},
                bundles={"b_alpha": {"servers": ["alpha"]}, "b_gamma": {"servers": ["gamma"]}},
                default_server="alpha",
                aggregate_mode="aggregated",
            )
        )
        self.assertEqual(drain(q_agg), ["notifications/tools/list_changed"])
        self.assertEqual(drain(q_ba), ["notifications/tools/list_changed"])
        self.assertEqual(drain(q_bg), [])

        # 2. Disabling beta -> structural change on agg emits tools, resources, and prompts list_changed.
        cfg_b_off = ServerPoolConfig(id="beta", command=("python3", "-V"), enabled=False)
        reg.reload(
            SimpleNamespace(
                servers={"alpha": cfg_a2, "beta": cfg_b_off, "gamma": cfg_c},
                bundles={"b_alpha": {"servers": ["alpha"]}, "b_gamma": {"servers": ["gamma"]}},
                default_server="alpha",
                aggregate_mode="aggregated",
            )
        )
        self.assertEqual(
            drain(q_agg),
            [
                "notifications/tools/list_changed",
                "notifications/resources/list_changed",
                "notifications/prompts/list_changed",
            ],
        )
        self.assertEqual(drain(q_ba), [])
        self.assertEqual(drain(q_bg), [])


class StructuredErrorEnrichmentAndStartupTests(unittest.TestCase):
    """Issue 7: Structured error.data on HTTP 200, batch arrays, SSE + bridge.py startup errors."""

    def test_http_200_batch_and_sse_jsonrpc_errors_include_structured_data(self) -> None:
        cfg = BridgeConfig(rpc_timeout=5.0, init_timeout=5.0)
        reg = PoolRegistry(configs={"alpha": {"cmd_resolver": _slow_cancel_cmd}}, default_server="alpha", config=cfg)
        srv, t, port = _start_server(reg, cfg=cfg)
        self.addCleanup(_stop_server, srv, reg, t)

        st, hdrs, _ = _http_req(port, "POST", "/mcp", {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        self.assertEqual(st, 200)
        sid = hdrs["mcp-session-id"]

        # 1. Single HTTP 200 JSON-RPC error (-32601) has structured error.data
        st, _, raw = _http_req(
            port, "POST", "/mcp",
            {"jsonrpc": "2.0", "id": 2, "method": "nonexistent/method"},
            {"Mcp-Session-Id": sid},
        )
        self.assertEqual(st, 200)
        body = json.loads(raw)
        data = body["error"]["data"]
        self.assertEqual(data["reason"], "method_not_found")
        self.assertEqual(data["category"], "method_not_found")
        self.assertIn("hint", data)
        self.assertIs(data["retryable"], False)

        # 2. HTTP 200 JSON-RPC batch array enriches error elements while leaving ok elements intact
        st, _, raw = _http_req(
            port, "POST", "/mcp",
            [
                {"jsonrpc": "2.0", "id": 3, "method": "ping"},
                {"jsonrpc": "2.0", "id": 4, "method": "nonexistent/method"},
            ],
            {"Mcp-Session-Id": sid},
        )
        self.assertEqual(st, 200)
        batch = json.loads(raw)
        self.assertEqual(batch[0], {"jsonrpc": "2.0", "id": 3, "result": {}})
        self.assertEqual(batch[1]["error"]["data"]["reason"], "method_not_found")
        self.assertIs(batch[1]["error"]["data"]["retryable"], False)

        # 3. HTTP 200 SSE response enriches JSON-RPC error payload
        st, rhdrs, raw = _http_req(
            port, "POST", "/mcp",
            {"jsonrpc": "2.0", "id": 5, "method": "nonexistent/method"},
            {"Mcp-Session-Id": sid, "Accept": "text/event-stream"},
        )
        self.assertEqual(st, 200)
        self.assertIn("text/event-stream", rhdrs.get("content-type", ""))
        data_line = [ln for ln in raw.decode("utf-8").splitlines() if ln.startswith("data: ")][0]
        sse_obj = json.loads(data_line[len("data: "):])
        self.assertEqual(sse_obj["error"]["data"]["reason"], "method_not_found")
        self.assertIs(sse_obj["error"]["data"]["retryable"], False)

        # 4. Non-dict upstream error.data is preserved cleanly
        enriched = _enrich_bridge_error(200, {"jsonrpc": "2.0", "id": 6, "error": {"code": -32003, "message": "slow", "data": "raw-info"}})
        self.assertEqual(enriched["error"]["data"]["upstream_data"], "raw-info")
        self.assertIs(enriched["error"]["data"]["retryable"], True)

    def test_bridge_main_wraps_secret_and_log_stream_init_errors(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # 1. Secret initialization OSError handled via startup error handler
            with mock.patch.object(bridge, "_bootstrap_runtime_env", return_value=(td, {"MCP_PROXY_CONF": td}, {})), \
                 mock.patch.object(bridge, "_ensure_bridge_token", side_effect=PermissionError("no write")), \
                 mock.patch.object(bridge, "_emit_startup_error") as mock_emit:
                rc = bridge.main(["--json"])
            self.assertEqual(rc, 1)
            mock_emit.assert_called_once()
            self.assertIn("initializing bridge secret", mock_emit.call_args[0][1])

            # 2. RotatingLogStream OSError closes bound server, stops registry, and emits startup error
            fake_srv = mock.MagicMock()
            fake_reg = mock.MagicMock()
            env_with_log = {"MCP_PROXY_CONF": td, "MCP_LOG_FILE": os.path.join(td, "bridge.log")}
            with mock.patch.object(bridge, "_bootstrap_runtime_env", return_value=(td, env_with_log, {})), \
                 mock.patch.object(bridge, "_ensure_bridge_token", return_value="tok"), \
                 mock.patch.object(bridge.PoolRegistry, "from_registry", return_value=fake_reg), \
                 mock.patch.object(bridge, "BridgeServer", return_value=fake_srv), \
                 mock.patch.object(bridge, "RotatingLogStream", side_effect=OSError("disk full")), \
                 mock.patch.object(bridge, "_emit_startup_error") as mock_emit:
                rc2 = bridge.main(["--json"])
            self.assertEqual(rc2, 1)
            fake_srv.server_close.assert_called_once()
            fake_reg.stop_all.assert_called_once()
            mock_emit.assert_called_once()
            self.assertIn("opening bridge log file", mock_emit.call_args[0][1])


if __name__ == "__main__":
    unittest.main()
