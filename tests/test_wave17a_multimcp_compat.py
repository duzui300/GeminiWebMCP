"""Wave 17A tests: Backend Multi-MCP Compatibility & Subdomain OAuth/Doctor/Multiplexer Fixes.

Covers:
  - Part 1: Bounded cursor pagination across tools/resources/templates/prompts,
    tool/prompt deduplication & recorded-owner routing, reload ownership cache
    invalidation without restarting healthy workers, and lock-safe SSE stream
    refcounting under concurrency.
  - Part 2: Subdomain OAuth parity (pending origin_host, approve_latest target
    host resolution & Host forwarding, doctor virtual bundle subdomain probing,
    HTTPS :443 / trailing-dot resource matching, and 403 insufficient_scope
    WWW-Authenticate resource_metadata).
  - Part 3: Shared common.aggregate resolver parity across proxy, bridge,
    doctor, registry CLI/snippets, and admin services.
  - Part 4: Disabled virtual bundle snippet metadata (has_enabled_member + warning).
"""
from __future__ import annotations

import copy
import email.message
import io
import json
import os
import queue
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from types import SimpleNamespace
from typing import Any, Dict, List, Optional, Tuple
from unittest import mock

_SRC_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src"))
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

import approve_latest
from admin_pkg import bundles_service, logs_service, servers_service
from bridge_pkg import config as bridge_config
from bridge_pkg import multiplex, multiplex_pagination, multiplex_sessions, pool_config, pool_registry
from common import aggregate as common_aggregate
from doctor_pkg import checks_multimcp
from proxy import config as proxy_config
from proxy import mcp_proxy, oauth_consent, origin as proxy_origin, routing as proxy_routing, store as proxy_store
from registry_pkg import cli as registry_cli, models as registry_models, snippets as registry_snippets


# ---------------------------------------------------------------------------
# Helpers for Part 1 (Multiplexer)
# ---------------------------------------------------------------------------

class _FakeWorker:
    """In-memory mock MCPWorker for pagination, routing, and SSE refcounting tests."""

    def __init__(self, srv_id: str, handler: Any) -> None:
        self.srv_id = srv_id
        self._handler = handler
        self._active_streams = 0
        self._stream_lock = threading.Lock()
        self.requests: List[Dict[str, Any]] = []
        self.reaped = False
        self.stopped = False

    def request(self, msg: Dict[str, Any], timeout: float = 5.0, context: Any = None) -> Dict[str, Any]:
        self.requests.append(copy.deepcopy(msg))
        return self._handler(msg, timeout)

    def notify(self, msg: Dict[str, Any], context: Any = None) -> None:
        self.requests.append(copy.deepcopy(msg))

    def begin_stream(self) -> None:
        with self._stream_lock:
            self._active_streams += 1

    def end_stream(self) -> None:
        with self._stream_lock:
            self._active_streams = max(0, self._active_streams - 1)

    def reap_if_idle(self) -> bool:
        with self._stream_lock:
            if self._active_streams > 0:
                return False
            self.reaped = True
            return True

    def stop(self) -> None:
        self.stopped = True


class _FakePool:
    def __init__(self, worker: _FakeWorker) -> None:
        self.worker = worker
        self.stopped = False

    def stop(self) -> None:
        self.stopped = True
        self.worker.stop()


class _FakeChildSessions:
    def __init__(self, worker: _FakeWorker) -> None:
        self.worker = worker
        self._sessions: Dict[str, _FakeWorker] = {}
        self.closed = False

    def create(self, worker: Optional[_FakeWorker] = None, client_protocol: str = "2025-03-26") -> str:
        sid = f"child-{len(self._sessions) + 1}"
        self._sessions[sid] = worker or self.worker
        return sid

    def get_worker(self, sid: str) -> Optional[_FakeWorker]:
        return self._sessions.get(sid)

    def close(self, sid: str) -> None:
        self._sessions.pop(sid, None)

    def close_all(self) -> None:
        self.closed = True
        self._sessions.clear()


class _FakeRegistry:
    """Minimal registry fixture for exercising multiplex.AggregatedRouter."""

    def __init__(
        self,
        configs: Dict[str, pool_config.ServerPoolConfig],
        workers: Dict[str, _FakeWorker],
        bundles: Optional[Dict[str, pool_config.BundlePoolConfig]] = None,
    ) -> None:
        self._configs = dict(configs)
        self._workers = dict(workers)
        self._pools = {sid: _FakePool(w) for sid, w in workers.items()}
        self._child_sessions = {sid: _FakeChildSessions(w) for sid, w in workers.items()}
        self._bundles = dict(bundles or {})
        self.multiplex_sessions = multiplex_sessions.MultiplexSessionManager()

    def get_bundle(self, bundle_id: str) -> Optional[pool_config.BundlePoolConfig]:
        return self._bundles.get(bundle_id)

    def get_config(self, sid: str) -> Optional[pool_config.ServerPoolConfig]:
        return self._configs.get(sid)

    def get_server_config(self, sid: str) -> Optional[pool_config.ServerPoolConfig]:
        return self._configs.get(sid)

    def server_tool_filter(self, sid: str) -> Optional[pool_config.ToolFilter]:
        cfg = self._configs.get(sid)
        return cfg.tools if cfg is not None else None

    def tool_separator(self) -> str:
        return "__"

    def enabled_server_ids(self) -> List[str]:
        return [sid for sid, cfg in self._configs.items() if cfg.enabled]

    def get_entry(self, sid: str) -> Tuple[_FakePool, _FakeChildSessions]:
        return self._pools[sid], self._child_sessions[sid]


def _make_pool_cfg(
    sid: str,
    *,
    enabled: bool = True,
    tool_prefix: Optional[str] = None,
    allow: Tuple[str, ...] = (),
    deny: Tuple[str, ...] = (),
    command: Tuple[str, ...] = ("python3", "-V"),
) -> pool_config.ServerPoolConfig:
    tf: Optional[pool_config.ToolFilter] = None
    if tool_prefix is not None or allow or deny:
        tf = pool_config.ToolFilter(allow=allow, deny=deny, prefix=tool_prefix)
    return pool_config.ServerPoolConfig(
        id=sid,
        command=command,
        enabled=enabled,
        tools=tf,
    )


# ---------------------------------------------------------------------------
# Part 1 Tests: Multiplexer Pagination, Ownership, Reload, SSE Refcounting
# ---------------------------------------------------------------------------

class Part1MultiplexerTests(unittest.TestCase):
    def _make_router(
        self,
        reg: _FakeRegistry,
    ) -> Tuple[multiplex.AggregatedRouter, multiplex.RouteTarget, str]:
        router = multiplex.AggregatedRouter(reg, reg.multiplex_sessions)
        route = multiplex.RouteTarget(
            kind="aggregate",
            target_id="__aggregate__",
            server_ids=tuple(reg.enabled_server_ids()),
        )
        sid, _init_res = router.initialize(route, {"protocolVersion": "2025-03-26"})
        return router, route, sid

    def test_paginated_discovery_merges_all_pages_and_routes_page2_resource(self) -> None:
        def alpha_handler(msg: Dict[str, Any], _timeout: float) -> Dict[str, Any]:
            method = msg.get("method")
            cur = (msg.get("params") or {}).get("cursor")
            mid = msg.get("id")
            if method == "initialize":
                return {"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2025-03-26", "capabilities": {}}}
            if method == "tools/list":
                if cur is None:
                    return {"jsonrpc": "2.0", "id": mid, "result": {"tools": [{"name": "t1"}], "nextCursor": "p2"}}
                return {"jsonrpc": "2.0", "id": mid, "result": {"tools": [{"name": "t2"}]}}
            if method == "resources/list":
                if cur is None:
                    return {"jsonrpc": "2.0", "id": mid, "result": {"resources": [{"uri": "file:///a1"}], "nextCursor": "r2"}}
                return {"jsonrpc": "2.0", "id": mid, "result": {"resources": [{"uri": "file:///a2"}]}}
            if method == "resources/templates/list":
                if cur is None:
                    return {"jsonrpc": "2.0", "id": mid, "result": {"resourceTemplates": [{"uriTemplate": "file:///{x}"}], "nextCursor": "rt2"}}
                return {"jsonrpc": "2.0", "id": mid, "result": {"resourceTemplates": [{"uriTemplate": "file:///{y}"}]}}
            if method == "prompts/list":
                if cur is None:
                    return {"jsonrpc": "2.0", "id": mid, "result": {"prompts": [{"name": "p1"}], "nextCursor": "pr2"}}
                return {"jsonrpc": "2.0", "id": mid, "result": {"prompts": [{"name": "p2"}]}}
            if method == "resources/read":
                return {"jsonrpc": "2.0", "id": mid, "result": {"contents": [{"uri": msg["params"]["uri"], "text": "ok"}]}}
            return {"jsonrpc": "2.0", "id": mid, "result": {}}

        w_alpha = _FakeWorker("alpha", alpha_handler)
        reg = _FakeRegistry(
            configs={"alpha": _make_pool_cfg("alpha")},
            workers={"alpha": w_alpha},
        )
        router, route, sid = self._make_router(reg)
        with mock.patch.object(router, "_ensure_child", side_effect=lambda _vsid, srv_id: (reg._workers[srv_id], f"c-{srv_id}")):
            for method, key, expected in [
                ("tools/list", "tools", ["alpha__t1", "alpha__t2"]),
                ("resources/list", "resources", ["file:///a1", "file:///a2"]),
                ("resources/templates/list", "resourceTemplates", ["file:///{x}", "file:///{y}"]),
                ("prompts/list", "prompts", ["alpha__p1", "alpha__p2"]),
            ]:
                body = router.dispatch_one(route, sid, {"jsonrpc": "2.0", "id": 2, "method": method, "params": {}})
                self.assertIsNotNone(body)
                assert body is not None
                items = body["result"][key]
                field = "name" if key in ("tools", "prompts") else ("uri" if key == "resources" else "uriTemplate")
                self.assertEqual([it[field] for it in items], expected)

            # resources/read on page-2 URI must route to alpha via recorded ownership
            read_body = router.dispatch_one(
                route,
                sid,
                {"jsonrpc": "2.0", "id": 3, "method": "resources/read", "params": {"uri": "file:///a2"}},
            )
            self.assertIsNotNone(read_body)
            assert read_body is not None
            self.assertEqual(read_body["result"]["contents"][0]["uri"], "file:///a2")

    def test_pagination_guards_cycle_page_cap_and_deadline(self) -> None:
        logs: List[str] = []

        def log_fn(msg: str, level: str = "INFO") -> None:
            logs.append(f"{level}:{msg}")

        # 1. Cyclic nextCursor stops cleanly with partial results + warning
        w_cycle = _FakeWorker(
            "cyc",
            lambda m, _t: {"jsonrpc": "2.0", "id": m["id"], "result": {"tools": [{"name": "a"}], "nextCursor": "loop"}},
        )
        res = multiplex_pagination.fetch_paginated_list(
            worker=w_cycle,
            ctx=None,
            msg={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
            deadline=time.monotonic() + 5.0,
            target_id="__aggregate__",
            srv_id="cyc",
            log_fn=log_fn,
        )
        self.assertIsNotNone(res)
        assert res is not None
        self.assertEqual(len(res["result"]["tools"]), 2)
        self.assertTrue(any("repeated nextCursor" in entry for entry in logs))

        # 2. Page cap stops at max_pages
        logs.clear()
        counter = {"n": 0}

        def infinite_pages(m: Dict[str, Any], _t: float) -> Dict[str, Any]:
            counter["n"] += 1
            return {
                "jsonrpc": "2.0",
                "id": m["id"],
                "result": {"tools": [{"name": f"t{counter['n']}"}], "nextCursor": f"c{counter['n']}"},
            }

        w_cap = _FakeWorker("cap", infinite_pages)
        res_cap = multiplex_pagination.fetch_paginated_list(
            worker=w_cap,
            ctx=None,
            msg={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
            deadline=time.monotonic() + 5.0,
            target_id="__aggregate__",
            srv_id="cap",
            log_fn=log_fn,
            max_pages=3,
        )
        self.assertIsNotNone(res_cap)
        assert res_cap is not None
        self.assertEqual([t["name"] for t in res_cap["result"]["tools"]], ["t1", "t2", "t3"])
        self.assertTrue(any("hit page cap" in entry for entry in logs))

        # 3. Deadline expiry returns cleanly with warning
        logs.clear()
        w_dead = _FakeWorker("dead", infinite_pages)
        res_dead = multiplex_pagination.fetch_paginated_list(
            worker=w_dead,
            ctx=None,
            msg={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
            deadline=time.monotonic() - 0.1,
            target_id="__aggregate__",
            srv_id="dead",
            log_fn=log_fn,
        )
        self.assertIsNone(res_dead)
        self.assertTrue(any("exceeded deadline" in entry for entry in logs))

    def test_overlapping_prefixes_dedup_and_recorded_owner_routing(self) -> None:
        def make_handler(tag: str, tools: List[str], prompts: List[str]) -> Any:
            def _h(msg: Dict[str, Any], _t: float) -> Dict[str, Any]:
                method = msg.get("method")
                mid = msg.get("id")
                if method == "initialize":
                    return {"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2025-03-26", "capabilities": {}}}
                if method == "tools/list":
                    return {"jsonrpc": "2.0", "id": mid, "result": {"tools": [{"name": n} for n in tools]}}
                if method == "prompts/list":
                    return {"jsonrpc": "2.0", "id": mid, "result": {"prompts": [{"name": n} for n in prompts]}}
                if method == "tools/call":
                    return {"jsonrpc": "2.0", "id": mid, "result": {"owner": tag, "tool": msg["params"]["name"]}}
                if method == "prompts/get":
                    return {"jsonrpc": "2.0", "id": mid, "result": {"owner": tag, "prompt": msg["params"]["name"]}}
                return {"jsonrpc": "2.0", "id": mid, "result": {}}
            return _h

        w_app = _FakeWorker("app", make_handler("app", ["admin__only_app", "admin__dup"], ["admin__only_prompt", "admin__dup"]))
        w_app_admin = _FakeWorker("app_admin", make_handler("app_admin", ["dup", "status"], ["dup", "info"]))
        reg = _FakeRegistry(
            configs={
                "app": _make_pool_cfg("app", tool_prefix="app__"),
                "app_admin": _make_pool_cfg("app_admin", tool_prefix="app__admin__"),
            },
            workers={"app": w_app, "app_admin": w_app_admin},
        )
        router, route, sid = self._make_router(reg)
        with mock.patch.object(router, "_ensure_child", side_effect=lambda _vsid, srv_id: (reg._workers[srv_id], f"c-{srv_id}")):
            # tools/list deduplicates colliding exposed name and records owner for overlapping prefix
            body = router.dispatch_one(route, sid, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
            assert body is not None
            tool_names = [t["name"] for t in body["result"]["tools"]]
            self.assertEqual(tool_names.count("app__admin__dup"), 1)
            self.assertIn("app__admin__only_app", tool_names)
            self.assertIn("app__admin__status", tool_names)

            # Calling overlapping-prefix tool routes to recorded owner "app" (not longer-prefix "app_admin")
            call_body = router.dispatch_one(
                route,
                sid,
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "app__admin__only_app", "arguments": {}}},
            )
            assert call_body is not None
            self.assertEqual(call_body["result"], {"owner": "app", "tool": "admin__only_app"})

            # prompts/list records prompt_owners and routes prompts/get via recorded owner
            p_body = router.dispatch_one(route, sid, {"jsonrpc": "2.0", "id": 4, "method": "prompts/list", "params": {}})
            assert p_body is not None
            prompt_names = [p["name"] for p in p_body["result"]["prompts"]]
            self.assertIn("app__admin__only_prompt", prompt_names)
            self.assertIn("app_admin__info", prompt_names)

            pg_body = router.dispatch_one(
                route,
                sid,
                {"jsonrpc": "2.0", "id": 5, "method": "prompts/get", "params": {"name": "app__admin__only_prompt"}},
            )
            assert pg_body is not None
            self.assertEqual(pg_body["result"], {"owner": "app", "prompt": "admin__only_prompt"})

            # Empty tools/list must still clear stale tool_owners unconditionally
            reg._workers["app"]._handler = make_handler("app", [], [])
            reg._workers["app_admin"]._handler = make_handler("app_admin", [], [])
            empty_body = router.dispatch_one(route, sid, {"jsonrpc": "2.0", "id": 6, "method": "tools/list", "params": {}})
            assert empty_body is not None
            self.assertEqual(empty_body["result"]["tools"], [])
            self.assertIsNone(reg.multiplex_sessions.lookup_tool_owner(sid, "app__admin__only_app"))

    def test_reload_invalidates_ownership_caches_without_restarting_healthy_worker(self) -> None:
        cfg_a = _make_pool_cfg("alpha", allow=("t1", "t2"))
        cfg_b = _make_pool_cfg("beta")
        reg = pool_registry.PoolRegistry({"alpha": cfg_a, "beta": cfg_b}, default_server="alpha")

        fake_worker = _FakeWorker("alpha", lambda m, _t: {"jsonrpc": "2.0", "id": m["id"], "result": {}})
        fake_pool = _FakePool(fake_worker)
        fake_sessions = _FakeChildSessions(fake_worker)
        reg._entries["alpha"] = (fake_pool, fake_sessions)  # type: ignore[assignment]

        msid = reg.multiplex_sessions.create("__aggregate__", {"protocolVersion": "2025-03-26"})
        reg.multiplex_sessions.record_tool_owners(msid, {"alpha__t1": ("alpha", "t1")})
        reg.multiplex_sessions.record_prompt_owners(msid, {"alpha__p1": ("alpha", "p1")})

        # Change only tool_filter (deny t2) — runtime_signature unchanged, tool_filter_signature changed
        cfg_a_updated = _make_pool_cfg("alpha", allow=("t1",), deny=("t2",))
        self.assertEqual(cfg_a.runtime_signature(), cfg_a_updated.runtime_signature())
        self.assertNotEqual(cfg_a.tool_filter_signature(), cfg_a_updated.tool_filter_signature())

        reg.reload({"alpha": cfg_a_updated, "beta": cfg_b})
        # Healthy worker pool must NOT be stopped
        self.assertFalse(fake_pool.stopped)
        self.assertIn("alpha", reg._entries)
        # Ownership caches must be cleared
        self.assertIsNone(reg.multiplex_sessions.lookup_tool_owner(msid, "alpha__t1"))
        self.assertIsNone(reg.multiplex_sessions.lookup_prompt_owner(msid, "alpha__p1"))

    def test_sse_stream_refcounting_concurrency_reaches_zero_and_allows_reap(self) -> None:
        mgr = multiplex_sessions.MultiplexSessionManager()
        sid = mgr.create("__aggregate__", {"protocolVersion": "2025-03-26"})
        workers = [_FakeWorker(f"s{i}", lambda m, _t: {}) for i in range(4)]

        errors: List[Exception] = []

        def sse_churn() -> None:
            try:
                for _ in range(150):
                    q: "queue.Queue[Optional[Dict[str, Any]]]" = queue.Queue()
                    self.assertTrue(mgr.add_sse_queue(sid, "__aggregate__", q))
                    mgr.remove_sse_queue(sid, q)
            except Exception as exc:
                errors.append(exc)

        def bind_churn() -> None:
            try:
                for i in range(150):
                    w = workers[i % len(workers)]
                    proxy_q = multiplex_sessions._ForwardingSSEQueue(sid, mgr)
                    mgr.set_child_binding(sid, w.srv_id, f"c-{i}", 0, proxy_q, worker=w)
            except Exception as exc:
                errors.append(exc)

        threads = [
            threading.Thread(target=sse_churn),
            threading.Thread(target=sse_churn),
            threading.Thread(target=bind_churn),
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10.0)
            self.assertFalse(t.is_alive())

        self.assertEqual(errors, [])
        for w in workers:
            self.assertEqual(w._active_streams, 0, f"{w.srv_id} leaked active_streams={w._active_streams}")
            self.assertTrue(w.reap_if_idle())


# ---------------------------------------------------------------------------
# Part 2 Tests: Subdomain OAuth Parity, Doctor, Routing, 403 WWW-Authenticate
# ---------------------------------------------------------------------------

class Part2SubdomainOAuthTests(unittest.TestCase):
    def test_validate_and_resolve_target_host_precedence_and_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store_path = os.path.join(td, "store.json")
            with open(store_path, "w", encoding="utf-8") as fh:
                json.dump(
                    {
                        "pending": {
                            "k1": {
                                "client_id": "cid-1",
                                "redirect_uri": "https://gemini.google.com/oauth",
                                "state": "st-1",
                                "code_challenge": "cc-1",
                                "origin_host": "notes.example.com",
                                "exp": time.time() + 300,
                            }
                        }
                    },
                    fh,
                )

            base_params = {
                "client_id": "cid-1",
                "redirect_uri": "https://gemini.google.com/oauth",
                "state": "st-1",
                "code_challenge": "cc-1",
            }
            # 1. Omitted resource falls back to store.json pending origin_host
            self.assertEqual(
                approve_latest._resolve_target_host(base_params, conf_dir=td),
                "notes.example.com",
            )
            # 2. resource query param takes precedence over store.json
            with_res = dict(base_params, resource="https://docs.example.com/mcp")
            self.assertEqual(
                approve_latest._resolve_target_host(with_res, conf_dir=td),
                "docs.example.com",
            )
            # 3. explicit --target-host overrides both
            self.assertEqual(
                approve_latest._resolve_target_host(
                    with_res, target_host_override="Override.Example.com.", conf_dir=td
                ),
                "override.example.com",
            )
            # 4. Invalid --target-host values rejected
            for bad in ["", "bad host", "bad\r\nhost", "https://sub.example.com", "sub.example.com/mcp", "a@b.com"]:
                with self.assertRaises(ValueError):
                    approve_latest._validate_target_host(bad)

    def test_approve_latest_forwards_host_header_on_loopback_post(self) -> None:
        captured: Dict[str, Any] = {}

        class _Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                captured["host"] = self.headers.get("Host")
                captured["path"] = self.path
                length = int(self.headers.get("Content-Length") or "0")
                captured["body"] = self.rfile.read(length).decode("utf-8")
                self.send_response(302)
                self.send_header("Location", "https://gemini.google.com/oauth?code=abc&state=st1")
                self.end_headers()

            def log_message(self, _fmt: str, *_args: Any) -> None:
                return

        srv = HTTPServer(("127.0.0.1", 0), _Handler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                with open(os.path.join(td, "owner_code"), "w", encoding="utf-8") as fh:
                    fh.write("secret-code\n")
                log_path = os.path.join(td, "proxy.log")
                q = (
                    "client_id=cid1&redirect_uri=https%3A%2F%2Fgemini.google.com%2Foauth"
                    "&state=st1&code_challenge=cc1&code_challenge_method=S256"
                    "&resource=https%3A%2F%2Fnotes.example.com%2Fmcp"
                )
                with open(log_path, "w", encoding="utf-8") as fh:
                    fh.write(f'127.0.0.1 - - [01/Jan/2026:00:00:00 +0000] "GET /oauth/authorize?{q} HTTP/1.1" 200 123\n')

                buf = io.StringIO()
                with mock.patch.dict(
                    os.environ,
                    {
                        "MCP_PROXY_CONF": td,
                        "MCP_PROXY_LOG": log_path,
                        "MCP_PROXY_PORT": str(port),
                    },
                    clear=False,
                ), mock.patch.object(sys, "stdout", buf):
                    rc = approve_latest.main(["--json"])
                self.assertEqual(rc, 0)
                payload = json.loads(buf.getvalue())
                self.assertTrue(payload["ok"])
                self.assertEqual(captured["host"], "notes.example.com")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_oauth_consent_records_origin_host_and_binds_subdomain_resource(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store_path = os.path.join(td, "store.json")
            owner_file = os.path.join(td, "owner_code")
            with open(owner_file, "w", encoding="utf-8") as fh:
                fh.write("owner-secret\n")
            cookie_file = os.path.join(td, "cookie_secret")
            with open(cookie_file, "w", encoding="utf-8") as fh:
                fh.write("cookie-secret-key\n")
            s_notes = registry_models.ServerSpec(
                id="notes", command="python3", args=("-V",), enabled=True, host_alias="notes",
                auth=registry_models.AuthConfig(scopes=("mcp:read",)),
            )
            reg_snap = registry_models.RegistrySnapshot(
                version=1,
                servers={"notes": s_notes},
                bundles={},
                default_server="notes",
                aggregate_mode="default",
            )
            settings = {
                "STORE_FILE": store_path,
                "OWNER_CODE_FILE": owner_file,
                "COOKIE_SECRET_FILE": cookie_file,
                "PUBLIC_BASE": "https://mcp.example.com",
                "RESOURCE_URL": "https://mcp.example.com/mcp",
                "PUBLIC_BASE_DOMAIN": "example.com",
                "DEFAULT_SCOPE": "mcp:read",
                "ALLOWED_SCOPES": ("mcp:read",),
                "TRUST_FORWARDED_HOST": False,
                "TRUSTED_REDIRECT_HOSTS": ("gemini.google.com",),
            }
            orig_get_setting = proxy_config.get_setting
            route_notes = proxy_routing._McpRoute(
                server_id="notes",
                is_default=False,
                resource="https://notes.example.com/mcp",
                metadata_url="https://notes.example.com/.well-known/oauth-protected-resource",
                upstream_path="/mcp/notes",
                scopes=("mcp:read",),
            )
            with mock.patch.object(
                proxy_config, "get_setting", side_effect=lambda k, d=None: settings[k] if k in settings else orig_get_setting(k, d)
            ), mock.patch(
                "proxy.registry_loader._load_registry_readonly", return_value=reg_snap
            ), mock.patch(
                "proxy.routing._load_registry_readonly", return_value=reg_snap
            ), mock.patch(
                "proxy.origin.registry_loader._load_registry_readonly", return_value=reg_snap
            ):
                proxy_store._save_store(
                    {
                        "clients": {
                            "cid1": {
                                "client_id": "cid1",
                                "redirect_uris": ["https://gemini.google.com/oauth"],
                                "scope": "mcp:read",
                            }
                        },
                        "codes": {},
                        "tokens": {},
                        "refresh_tokens": {},
                        "pending": {},
                    }
                )
                # The fixture must land in the temporary store, never the user's real store.json.
                self.assertTrue(os.path.isfile(store_path))
                pending_key = oauth_consent._create_pending_request(
                    client_id="cid1",
                    cli_name="Gemini",
                    redirect_uri="https://gemini.google.com/oauth",
                    trusted=True,
                    norm_scope="mcp:read",
                    route=route_notes,
                    challenge="E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
                    method="S256",
                    state="st1",
                    origin_host="notes.example.com",
                )
                stored = proxy_store._load_store()
                self.assertEqual(stored["pending"][pending_key]["origin_host"], "notes.example.com")

                # Simulate loopback POST /oauth/authorize with Host: notes.example.com
                sent: Dict[str, Any] = {}
                form_bytes = urllib.parse.urlencode(
                    {
                        "client_id": "cid1",
                        "redirect_uri": "https://gemini.google.com/oauth",
                        "state": "st1",
                        "code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
                        "code_challenge_method": "S256",
                        "scope": "mcp:read",
                        "resource": "https://notes.example.com/mcp",
                        "owner_code": "owner-secret",
                    }
                ).encode("utf-8")

                hdrs = email.message.Message()
                hdrs["Host"] = "notes.example.com"
                hdrs["Content-Type"] = "application/x-www-form-urlencoded"
                hdrs["Content-Length"] = str(len(form_bytes))

                class _DummyHandler:
                    headers = hdrs
                    client_address = ("127.0.0.1", 55555)
                    rfile = io.BytesIO(form_bytes)
                    wfile = io.BytesIO()

                    def address_string(self) -> str:
                        return "127.0.0.1"

                    def send_response(self, code: int) -> None:
                        sent["code"] = code
                        sent.setdefault("extra", {})

                    def send_header(self, k: str, v: str) -> None:
                        sent.setdefault("extra", {})[k] = v

                    def end_headers(self) -> None:
                        return

                    def _body(self, max_bytes: Optional[int] = None) -> Tuple[bytes, Optional[str]]:
                        return form_bytes, None

                    def _read_body(self) -> bytes:
                        return form_bytes

                    def _send(self, code: int, body: bytes, ctype: str = "text/plain", extra: Any = None) -> None:
                        sent["code"] = code
                        sent["body"] = body
                        sent["extra"] = extra or {}

                    def _json(self, code: int, obj: Any) -> None:
                        sent["code"] = code
                        sent["json"] = obj

                    def _client_ip(self) -> str:
                        return "127.0.0.1"

                oauth_consent.handle_authorize_submit(_DummyHandler())
                self.assertEqual(sent.get("code"), 302, sent)
                loc = sent["extra"]["Location"]
                self.assertIn("code=", loc)
                # Verify stored code is bound to subdomain resource
                stored2 = proxy_store._load_store()
                code_records = list(stored2["codes"].values())
                self.assertEqual(len(code_records), 1)
                self.assertEqual(code_records[0]["resource"], "https://notes.example.com/mcp")

    def test_doctor_subdomain_oauth_metadata_handles_bundle_host_aliases(self) -> None:
        # 1. Unset MCP_PUBLIC_BASE_DOMAIN warns when ONLY a virtual bundle sets host_alias
        s_alpha = registry_models.ServerSpec(id="alpha", command="python3", args=("-V",), enabled=True)
        snap_bundle_alias = registry_models.RegistrySnapshot(
            version=1,
            default_server="alpha",
            servers={"alpha": s_alpha},
            bundles={
                "work_suite": registry_models.BundleSpec(id="work_suite", servers=("alpha",), host_alias="work"),
            },
            aggregate_mode="default",
        )
        res_unset = checks_multimcp.check_subdomain_oauth_metadata(snap_bundle_alias, tempfile.gettempdir(), {})
        self.assertEqual(res_unset.status, "warn")
        self.assertIn("bundle:work_suite", res_unset.message)

        # 2. Probes <bundle.host_alias>.<base_domain> when base_domain is set
        probed_hosts: List[str] = []

        def fake_probe(url: str, _timeout: float = 5.0) -> Tuple[int, bytes, Optional[str]]:
            h = urllib.parse.urlsplit(url).hostname or ""
            probed_hosts.append(h)
            return (
                200,
                json.dumps(
                    {
                        "resource": f"https://{h}/mcp",
                        "authorization_servers": [f"https://{h}"],
                    }
                ).encode("utf-8"),
                None,
            )

        res_ok = checks_multimcp.check_subdomain_oauth_metadata(
            snap_bundle_alias,
            tempfile.gettempdir(),
            {"MCP_PUBLIC_BASE_DOMAIN": "example.com"},
            http_get_fn=fake_probe,
        )
        self.assertEqual(res_ok.status, "pass")
        self.assertIn("work.example.com", probed_hosts)

        # 3. Reports invalid DNS label bundles (underscore without host_alias)
        snap_bad_bundle = registry_models.RegistrySnapshot(
            version=1,
            default_server="alpha",
            servers={"alpha": s_alpha},
            bundles={
                "bad_bundle": registry_models.BundleSpec(id="bad_bundle", servers=("alpha",), host_alias=None),
            },
            aggregate_mode="default",
        )
        res_warn = checks_multimcp.check_subdomain_oauth_metadata(
            snap_bad_bundle,
            tempfile.gettempdir(),
            {"MCP_PUBLIC_BASE_DOMAIN": "example.com"},
            http_get_fn=fake_probe,
        )
        self.assertEqual(res_warn.status, "warn")
        self.assertIn("bad_bundle", res_warn.message)

    def test_resolve_target_resource_normalizes_https_443_and_trailing_dot(self) -> None:
        s_notes = registry_models.ServerSpec(
            id="notes", command="python3", args=("-V",), enabled=True, host_alias="notes",
            auth=registry_models.AuthConfig(scopes=("mcp:read",)),
        )
        reg_snap = registry_models.RegistrySnapshot(
            version=1,
            default_server="notes",
            servers={"notes": s_notes},
            bundles={},
            aggregate_mode="default",
        )
        settings = {
            "PUBLIC_BASE": "https://mcp.example.com",
            "RESOURCE_URL": "https://mcp.example.com/mcp",
            "PUBLIC_BASE_DOMAIN": "example.com",
        }
        orig_get_setting = proxy_config.get_setting
        with mock.patch.object(
            proxy_config, "get_setting", side_effect=lambda k, d=None: settings[k] if k in settings else orig_get_setting(k, d)
        ), mock.patch(
            "proxy.registry_loader._load_registry_readonly", return_value=reg_snap
        ), mock.patch(
            "proxy.routing._load_registry_readonly", return_value=reg_snap
        ), mock.patch(
            "proxy.origin.registry_loader._load_registry_readonly", return_value=reg_snap
        ):
            # Primary origin with :443 and trailing dot
            r_prim = proxy_routing._resolve_target_resource("https://MCP.EXAMPLE.COM.:443/mcp")
            self.assertIsNotNone(r_prim)
            assert r_prim is not None
            self.assertEqual(r_prim.resource, "https://mcp.example.com/mcp")
            # Subdomain origin with :443 and trailing dot
            r_sub = proxy_routing._resolve_target_resource("https://Notes.Example.com.:443/mcp")
            self.assertIsNotNone(r_sub)
            assert r_sub is not None
            self.assertEqual(r_sub.resource, "https://notes.example.com/mcp")
            # Non-443 port rejected
            self.assertIsNone(proxy_routing._resolve_target_resource("https://notes.example.com:8443/mcp"))
            # Mismatched host rejected
            self.assertIsNone(proxy_routing._resolve_target_resource("https://evil.example.com/mcp"))

    def test_403_insufficient_scope_includes_resource_metadata_on_head_and_post(self) -> None:
        route = proxy_routing._McpRoute(
            server_id="__aggregate__",
            is_default=True,
            resource="https://mcp.example.com/mcp",
            metadata_url="https://mcp.example.com/.well-known/oauth-protected-resource",
            upstream_path="/mcp",
            scopes=("mcp:read", "mcp:write"),
        )
        token_rec = {
            "client_id": "cid1",
            "scope": "mcp:read",
            "resource": "https://mcp.example.com/mcp",
            "exp": time.time() + 300,
        }

        class _DummyHandler:
            def __init__(self, method: str = "POST") -> None:
                self.command = method
                self.headers = {"Authorization": "Bearer tok1", "Host": "mcp.example.com"}
                self.path = "/mcp"
                self.close_connection = False
                self.wfile = io.BytesIO()
                self.responses: List[Tuple[int, Dict[str, str]]] = []
                self._cur_status = 0
                self._cur_headers: Dict[str, str] = {}

            def send_response(self, code: int) -> None:
                self._cur_status = code
                self._cur_headers = {}

            def send_header(self, k: str, v: str) -> None:
                self._cur_headers[k] = v

            def end_headers(self) -> None:
                self.responses.append((self._cur_status, dict(self._cur_headers)))

            def _body(self) -> Tuple[bytes, Optional[str]]:
                return b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x"}}', None

            def _read_body(self) -> bytes:
                return b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x"}}'

            def _send(self, code: int, _body: bytes, _ctype: str = "text/plain", extra: Optional[Dict[str, str]] = None) -> None:
                self.responses.append((code, dict(extra or {})))

            def _json(self, code: int, _obj: Any, extra: Optional[Dict[str, str]] = None) -> None:
                self.responses.append((code, dict(extra or {})))

        req_origin = proxy_origin._RequestOrigin(
            host="mcp.example.com",
            base_url="https://mcp.example.com",
            default_resource="https://mcp.example.com/mcp",
            is_subdomain=False,
            is_loopback=False,
        )
        with mock.patch("proxy.mcp_proxy.origin_mod._resolve_request_context", return_value=req_origin), mock.patch(
            "proxy.mcp_proxy.routing._call_route_resolver", return_value=route
        ), mock.patch(
            "proxy.mcp_proxy._call_check_mcp_auth", return_value=(True, "cid1", ("mcp:read",), None)
        ), mock.patch(
            "proxy.mcp_proxy.routing._mcp_scope_error", return_value="mcp:write"
        ), mock.patch(
            "proxy.mcp_proxy.security._cors", return_value=None
        ):
            # 1. HEAD /mcp
            h_head = _DummyHandler("HEAD")
            mcp_proxy.handle_head(h_head)
            self.assertEqual(h_head.responses[0][0], 403)
            www_head = h_head.responses[0][1]["WWW-Authenticate"]
            self.assertIn("insufficient_scope", www_head)
            self.assertIn(f'resource_metadata="{route.metadata_url}"', www_head)

            # 2. POST /mcp (_authorize_mcp_request)
            h_post = _DummyHandler("POST")
            body, _cid, _st, _err = mcp_proxy._authorize_mcp_request(h_post, route, req_origin)
            self.assertIsNone(body)
            self.assertEqual(h_post.responses[0][0], 403)
            www_post = h_post.responses[0][1]["WWW-Authenticate"]
            self.assertIn("insufficient_scope", www_post)
            self.assertIn(f'resource_metadata="{route.metadata_url}"', www_post)


# ---------------------------------------------------------------------------
# Part 3 Tests: Shared Aggregate Mode Resolver Parity
# ---------------------------------------------------------------------------

class Part3AggregateModeParityTests(unittest.TestCase):
    def test_all_off_values_disable_aggregation_across_all_layers(self) -> None:
        for off_val in sorted(common_aggregate.AGGREGATE_OFF_VALUES):
            res = common_aggregate.resolve_aggregate_mode(off_val, enabled_count=3, env={})
            self.assertEqual(res.effective_mode, "default", off_val)
            self.assertEqual(res.source, "registry", off_val)
            self.assertFalse(res.active, off_val)

            # Env override wins over registry "aggregated"
            res_env = common_aggregate.resolve_aggregate_mode(
                "aggregated", enabled_count=3, env={"MCP_AGGREGATE_MODE": off_val}
            )
            self.assertEqual(res_env.effective_mode, "default", off_val)
            self.assertEqual(res_env.source, "env", off_val)
            self.assertFalse(res_env.active, off_val)

            # BridgeConfig.from_env normalizes off values to "default"
            bcfg = bridge_config.BridgeConfig.from_env({"MCP_AGGREGATE_MODE": off_val})
            self.assertEqual(bcfg.aggregate_mode, "default", off_val)

            # PoolRegistry.is_aggregated_mcp agrees
            preg = pool_registry.PoolRegistry(
                {"a": _make_pool_cfg("a"), "b": _make_pool_cfg("b")},
                default_server="a",
                config=bcfg,
            )
            self.assertFalse(preg.is_aggregated_mcp(), off_val)

            # Proxy origin.is_aggregate_mode_active agrees
            s_a = registry_models.ServerSpec(id="a", command="python3", args=("-V",), enabled=True)
            s_b = registry_models.ServerSpec(id="b", command="python3", args=("-V",), enabled=True)
            snap = registry_models.RegistrySnapshot(
                version=1,
                default_server="a",
                servers={"a": s_a, "b": s_b},
                aggregate_mode=off_val,
            )
            with mock.patch.object(proxy_config, "get_setting", return_value=""):
                self.assertFalse(proxy_origin.is_aggregate_mode_active(snap), off_val)

    def test_registry_snippets_and_cli_respect_inactive_aggregation(self) -> None:
        s_a = registry_models.ServerSpec(id="alpha", command="python3", args=("-V",), enabled=True)
        s_b = registry_models.ServerSpec(id="beta", command="python3", args=("-V",), enabled=True)
        snap = registry_models.RegistrySnapshot(
            version=1,
            servers={"alpha": s_a, "beta": s_b},
            default_server="alpha",
            source_path="/tmp/mcp_servers.json",
            aggregate_mode="off",
        )

        # build_aggregated_snippets reports inactive + warning
        agg = registry_snippets.build_aggregated_snippets(
            snap, public_host="mcp.example.com", env={}
        )
        self.assertFalse(agg["aggregate_active"])
        self.assertEqual(agg["effective_aggregate_mode"], "default")
        self.assertEqual(agg["aggregate_mode_source"], "registry")
        self.assertIsNotNone(agg["warning"])

        # CLI snippets without target omits aggregated section when inactive
        buf = io.StringIO()
        with mock.patch("registry_pkg.cli.load_registry", return_value=snap), mock.patch.object(
            sys, "stdout", buf
        ), mock.patch.dict(os.environ, {"MCP_PUBLIC_HOST": "mcp.example.com"}, clear=False):
            os.environ.pop("MCP_AGGREGATE_MODE", None)
            rc = registry_cli.main(["snippets", "--json"])
        self.assertEqual(rc, 0)
        out = json.loads(buf.getvalue())
        self.assertIsNone(out.get("aggregated"))

    def test_admin_services_expose_resolved_aggregate_fields(self) -> None:
        s_a = registry_models.ServerSpec(id="alpha", command="python3", args=("-V",), enabled=True)
        s_b = registry_models.ServerSpec(id="beta", command="python3", args=("-V",), enabled=True)
        snap = registry_models.RegistrySnapshot(
            version=1,
            servers={"alpha": s_a, "beta": s_b},
            default_server="alpha",
            source_path="/tmp/mcp_servers.json",
            aggregate_mode="off",
        )
        with mock.patch("admin_pkg.servers_service.load_registry_snapshot", return_value=snap), mock.patch.dict(
            os.environ, {"MCP_AGGREGATE_MODE": "aggregated"}, clear=False
        ):
            st, srv_payload = servers_service.list_servers(
                registry_path="/tmp/mcp_servers.json", proxy_port=8020, public_host="mcp.example.com"
            )
            self.assertEqual(st, 200)
            self.assertEqual(srv_payload["aggregate_mode"], "off")
            self.assertEqual(srv_payload["effective_aggregate_mode"], "aggregated")
            self.assertEqual(srv_payload["aggregate_mode_source"], "env")
            self.assertTrue(srv_payload["aggregate_active"])

        with mock.patch("admin_pkg.bundles_service.load_registry_snapshot", return_value=snap), mock.patch.dict(
            os.environ, {"MCP_AGGREGATE_MODE": "none"}, clear=False
        ):
            st, bnd_payload = bundles_service.list_bundles(
                registry_path="/tmp/mcp_servers.json", proxy_port=8020, public_host="mcp.example.com"
            )
            self.assertEqual(st, 200)
            self.assertEqual(bnd_payload["effective_aggregate_mode"], "default")
            self.assertEqual(bnd_payload["aggregate_mode_source"], "env")
            self.assertFalse(bnd_payload["aggregate_active"])

        with mock.patch("admin_pkg.logs_service.load_registry_snapshot", return_value=snap), mock.patch.dict(
            os.environ, {"MCP_AGGREGATE_MODE": "false"}, clear=False
        ):
            st, ov = logs_service.get_overview(
                bind_host="127.0.0.1",
                bound_port=8090,
                bridge_port=8010,
                proxy_port=8020,
                public_host="mcp.example.com",
                conf_dir=tempfile.gettempdir(),
                store_path=os.path.join(tempfile.gettempdir(), "nonexistent_store.json"),
                registry_path="/tmp/mcp_servers.json",
                bridge_caller=lambda *_a, **_kw: (503, None, "down"),
                proxy_caller=lambda *_a, **_kw: (503, None, "down"),
            )
            self.assertEqual(st, 200)
            self.assertEqual(ov["effective_aggregate_mode"], "default")
            self.assertEqual(ov["aggregate_mode_source"], "env")
            self.assertFalse(ov["aggregate_active"])


# ---------------------------------------------------------------------------
# Part 4 Tests: Disabled Virtual Bundle Snippet Metadata
# ---------------------------------------------------------------------------

class Part4DisabledBundleSnippetTests(unittest.TestCase):
    def test_bundle_snippet_marks_all_disabled_members_and_warns(self) -> None:
        s_dis = registry_models.ServerSpec(id="alpha", command="python3", args=("-V",), enabled=False)
        s_en = registry_models.ServerSpec(id="beta", command="python3", args=("-V",), enabled=True)
        b_dead = registry_models.BundleSpec(id="dead", servers=("alpha",))
        b_live = registry_models.BundleSpec(id="live", servers=("alpha", "beta"))
        snap = registry_models.RegistrySnapshot(
            version=1,
            servers={"alpha": s_dis, "beta": s_en},
            default_server="beta",
            source_path="/tmp/mcp_servers.json",
            bundles={"dead": b_dead, "live": b_live},
        )

        dead_snip = registry_snippets.build_bundle_snippets(
            b_dead, snapshot=snap, public_host="mcp.example.com"
        )
        self.assertFalse(dead_snip["has_enabled_member"])
        self.assertIsNotNone(dead_snip["warning"])
        self.assertIn("no enabled member servers", dead_snip["warning"])
        self.assertIn("Warning:", dead_snip["snippets"]["gemini_web"])

        live_snip = registry_snippets.build_bundle_snippets(
            b_live, snapshot=snap, public_host="mcp.example.com"
        )
        self.assertTrue(live_snip["has_enabled_member"])
        self.assertIsNone(live_snip["warning"])

        no_snap = registry_snippets.build_bundle_snippets(
            b_dead, snapshot=None, public_host="mcp.example.com"
        )
        self.assertTrue(no_snap["has_enabled_member"])
        self.assertIsNone(no_snap["warning"])


if __name__ == "__main__":
    unittest.main()
