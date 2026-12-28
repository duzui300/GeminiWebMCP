"""Wave 21B unit tests for src/bridge.py, src/bridge_pkg/http_sse.py, and src/doctor_pkg/probes.py."""
from __future__ import annotations

import io
import json
import os
import queue
import signal
import sys
import tempfile
import threading
import time
import types
import unittest
import urllib.error
from typing import Any, Dict, List, Optional, Tuple
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)

import bridge
from bridge_pkg import BridgeConfig, http_sse
from bridge_pkg.multiplex import RouteTarget
from bridge_pkg.sessions import _SSEStream
from doctor_pkg import probes


class _FakeSSEHandler:
    def __init__(self, headers: Optional[Dict[str, str]] = None, keepalive: float = 0.01) -> None:
        self.headers: Dict[str, str] = headers or {}
        self.keepalive = keepalive
        self.status: int = 0
        self.sent_headers: List[Tuple[str, str]] = []
        self.ended: bool = False
        self.close_connection: bool = False
        self.wfile = io.BytesIO()
        self.json_responses: List[Tuple[int, Any, Optional[Dict[str, str]]]] = []
        self.server: Any = types.SimpleNamespace(
            registry=types.SimpleNamespace(
                multiplex_sessions=types.SimpleNamespace(
                    touch=lambda sid, tid: True,
                    add_sse_queue=lambda sid, tid, q, registry=None: True,
                    remove_sse_queue=lambda sid, q: None,
                ),
                get_existing=lambda tid: None,
            ),
            _sse_sem=threading.Semaphore(1),
        )

    def _cfg(self, _const: str, _attr: str) -> float:
        return self.keepalive

    def send_response(self, code: int) -> None:
        self.status = code

    def send_header(self, k: str, v: str) -> None:
        self.sent_headers.append((k, v))

    def end_headers(self) -> None:
        self.ended = True

    def _send_json(
        self,
        status: int,
        payload: Any,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> None:
        self.json_responses.append((status, payload, extra_headers))


class TestBridgeFacade(unittest.TestCase):
    def test_sync_facade_config_updates_module_globals(self) -> None:
        orig_cfg = bridge._CONFIG
        try:
            cfg = BridgeConfig.from_env(env={"MCP_BRIDGE_PORT": "19019", "MCP_CHILD_POOL_SIZE": "3"})
            bridge._sync_facade_config(cfg)
            self.assertEqual(bridge.LISTEN_PORT, 19019)
            self.assertEqual(bridge.CHILD_POOL_SIZE, 3)
        finally:
            bridge._sync_facade_config(orig_cfg)

    def test_run_server_loop_starts_prewarm_handles_shutdown_and_stops_pools(self) -> None:
        events: List[str] = []
        captured_handlers: Dict[int, Any] = {}

        class _FakeSrv:
            def serve_forever(self) -> None:
                events.append("serve")
                # Invoke registered SIGTERM handler twice to test idempotency
                handler = captured_handlers.get(signal.SIGTERM)
                if callable(handler):
                    handler(signal.SIGTERM, None)
                    handler(signal.SIGTERM, None)
                # Wait briefly for shutdown watcher thread
                done.wait(timeout=2.0)

            def shutdown(self) -> None:
                events.append("shutdown")
                done.set()

        done = threading.Event()

        class _FakePoolReg:
            default_server = "default"

            def prewarm_configured(self) -> None:
                events.append("prewarm")

            def server_ids(self) -> List[str]:
                return ["default"]

            def stop_all(self) -> None:
                events.append("stop_all")

        def _fake_signal(sig: int, fn: Any) -> None:
            captured_handlers[sig] = fn

        cfg = BridgeConfig.from_env(env={})
        with mock.patch.object(bridge.signal, "signal", side_effect=_fake_signal):
            bridge._run_server_loop(_FakeSrv(), _FakePoolReg(), cfg)  # type: ignore[arg-type]

        self.assertIn("serve", events)
        self.assertIn("shutdown", events)
        self.assertIn("stop_all", events)

    def test_main_check_config_and_error_and_happy_paths(self) -> None:
        with mock.patch.object(bridge._cli, "emit_check_config", return_value=0) as m_chk:
            self.assertEqual(bridge.main(["--check-config", "--json"]), 0)
            m_chk.assert_called_once()

        # Error path: invalid bind host triggers clean cleanup and return 1
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.object(
                bridge,
                "_bootstrap_runtime_env",
                return_value=(td, {"MCP_BRIDGE_HOST": "0.0.0.0", "MCP_ALLOW_REMOTE": "0"}, {}),
            ), mock.patch.object(bridge, "_emit_startup_error") as m_err:
                rc = bridge.main(["--conf-dir", td])
                self.assertEqual(rc, 1)
                m_err.assert_called_once()

        # Happy path: mocked BridgeServer, PoolRegistry, log file, and _run_server_loop
        with tempfile.TemporaryDirectory() as td:
            log_path = os.path.join(td, "bridge.log")
            fake_srv = mock.MagicMock()
            fake_reg = mock.MagicMock()
            orig_out, orig_err = sys.stdout, sys.stderr
            orig_cfg = bridge._CONFIG
            try:
                with mock.patch.object(
                    bridge,
                    "_bootstrap_runtime_env",
                    return_value=(td, {"MCP_BRIDGE_LOG_FILE": log_path, "MCP_PROXY_CONF": td}, {}),
                ), mock.patch.object(
                    bridge, "_ensure_bridge_token", return_value="tok-test"
                ), mock.patch.object(
                    bridge.PoolRegistry, "from_registry", return_value=fake_reg
                ), mock.patch.object(
                    bridge, "BridgeServer", return_value=fake_srv
                ), mock.patch.object(
                    bridge, "_run_server_loop"
                ) as m_loop:
                    rc = bridge.main(["--conf-dir", td])
                    self.assertEqual(rc, 0)
                    m_loop.assert_called_once()
            finally:
                if sys.stdout is not orig_out and hasattr(sys.stdout, "close"):
                    sys.stdout.close()
                sys.stdout = orig_out
                sys.stderr = orig_err
                bridge._sync_facade_config(orig_cfg)


class TestBridgeHttpSse(unittest.TestCase):
    def test_error_enrichment_jsonrpc_batch_and_http(self) -> None:
        # Non-JSONRPC dict passthrough
        self.assertEqual(http_sse._enrich_jsonrpc_error({"ok": True}), {"ok": True})
        self.assertEqual(http_sse._enrich_bridge_error(200, "raw"), "raw")
        self.assertEqual(http_sse._enrich_bridge_error(200, {"error": "ignored"}), {"error": "ignored"})

        # JSON-RPC error with dict data, scalar data, and None data
        e1 = http_sse._enrich_bridge_error(
            400, {"jsonrpc": "2.0", "id": 1, "error": {"code": -32601, "message": "nope", "data": {"x": 1}}}
        )
        self.assertEqual(e1["error"]["data"]["reason"], "method_not_found")
        self.assertEqual(e1["error"]["data"]["x"], 1)

        e2 = http_sse._enrich_jsonrpc_error(
            {"jsonrpc": "2.0", "id": 2, "error": {"code": -32003, "message": "slow", "data": "raw-info"}}
        )
        self.assertEqual(e2["error"]["data"]["upstream_data"], "raw-info")
        self.assertTrue(e2["error"]["data"]["retryable"])

        # Batch list enrichment
        batch = http_sse._enrich_bridge_error(
            200,
            [{"jsonrpc": "2.0", "id": 1, "error": {"code": -32700, "message": "bad json"}}, "non-dict"],
        )
        self.assertEqual(batch[0]["error"]["data"]["reason"], "parse_error")
        self.assertEqual(batch[1], "non-dict")

        # HTTP error enrichment
        http_err = http_sse._enrich_bridge_error(403, {"error": "forbidden_host"})
        self.assertIn("loopback", http_err["detail"])
        self.assertFalse(http_err["retryable"])

        unknown_http = http_sse._enrich_bridge_error(500, {"error": "custom_boom"})
        self.assertTrue(unknown_http["retryable"])
        self.assertEqual(http_sse._enrich_bridge_error(500, {"detail": "no error key"}), {"detail": "no error key"})

    def test_accept_wants_sse(self) -> None:
        self.assertFalse(http_sse.accept_wants_sse(""))
        self.assertTrue(http_sse.accept_wants_sse("text/event-stream"))
        self.assertFalse(http_sse.accept_wants_sse("application/json, text/event-stream"))
        self.assertTrue(http_sse.accept_wants_sse("application/json;q=0.5, text/event-stream;q=0.9"))
        self.assertFalse(http_sse.accept_wants_sse("text/event-stream;q=bad, application/json"))
        self.assertFalse(http_sse.accept_wants_sse(" , */*;q=0.8"))

    def test_stream_sse_events_keepalive_and_messages(self) -> None:
        handler = _FakeSSEHandler(keepalive=0.01)
        q = _SSEStream(maxsize=8)

        def _feeder() -> None:
            time.sleep(0.025)
            q.put({"jsonrpc": "2.0", "method": "notifications/ping"})
            q.put(None)

        t = threading.Thread(target=_feeder, daemon=True)
        t.start()
        http_sse.stream_sse_events(handler, "sid-1", q)  # type: ignore[arg-type]
        t.join(timeout=2.0)

        out = handler.wfile.getvalue().decode("utf-8")
        self.assertEqual(handler.status, 200)
        self.assertTrue(handler.close_connection)
        self.assertIn(": connected\n\n", out)
        self.assertIn(": keepalive\n\n", out)
        self.assertIn("event: message\ndata: ", out)
        self.assertIn("notifications/ping", out)

    def test_handle_multiplex_and_direct_sse_paths(self) -> None:
        # bundle_empty -> 503
        h0 = _FakeSSEHandler()
        http_sse.handle_mcp_sse(h0, RouteTarget(kind="bundle_empty", target_id="b0", server_ids=()))  # type: ignore[arg-type]
        self.assertEqual(h0.json_responses[0][0], 503)

        # Multiplex missing sid -> 400
        h1 = _FakeSSEHandler()
        http_sse.handle_mcp_sse(h1, RouteTarget(kind="aggregate", target_id="__aggregate__", server_ids=("alpha",)))  # type: ignore[arg-type]
        self.assertEqual(h1.json_responses[0][0], 400)

        # Multiplex unknown session -> 404
        h2 = _FakeSSEHandler(headers={"Mcp-Session-Id": "s1"})
        h2.server.registry.multiplex_sessions.touch = lambda sid, tid: False
        http_sse.handle_multiplex_sse(h2, RouteTarget(kind="bundle", target_id="b1", server_ids=("alpha",)))  # type: ignore[arg-type]
        self.assertEqual(h2.json_responses[0][0], 404)

        # Multiplex semaphore exhausted -> 503
        h3 = _FakeSSEHandler(headers={"Mcp-Session-Id": "s1"})
        h3.server._sse_sem.acquire()
        http_sse.handle_multiplex_sse(h3, RouteTarget(kind="bundle", target_id="b1", server_ids=("alpha",)))  # type: ignore[arg-type]
        self.assertEqual(h3.json_responses[0][0], 503)
        h3.server._sse_sem.release()

        # Multiplex add_sse_queue returns False -> 404 and releases semaphore
        h4 = _FakeSSEHandler(headers={"Mcp-Session-Id": "s1"})
        h4.server.registry.multiplex_sessions.add_sse_queue = lambda sid, tid, q, registry=None: False
        http_sse.handle_multiplex_sse(h4, RouteTarget(kind="bundle", target_id="b1", server_ids=("alpha",)))  # type: ignore[arg-type]
        self.assertEqual(h4.json_responses[0][0], 404)
        self.assertTrue(h4.server._sse_sem.acquire(blocking=False))
        h4.server._sse_sem.release()

        # Direct missing sid -> 400
        h5 = _FakeSSEHandler()
        http_sse.handle_mcp_sse(h5, RouteTarget(kind="server", target_id="alpha", server_ids=("alpha",)))  # type: ignore[arg-type]
        self.assertEqual(h5.json_responses[0][0], 400)

        # Direct unknown server -> 404
        h6 = _FakeSSEHandler(headers={"Mcp-Session-Id": "s1"})
        http_sse.handle_mcp_sse(h6, RouteTarget(kind="server", target_id="alpha", server_ids=("alpha",)))  # type: ignore[arg-type]
        self.assertEqual(h6.json_responses[0][0], 404)

        # Direct unknown session -> 404
        h7 = _FakeSSEHandler(headers={"Mcp-Session-Id": "s1"})
        fake_sessions = types.SimpleNamespace(
            touch_worker=lambda sid: None,
            add_sse_queue=lambda sid, q: True,
            remove_sse_queue=lambda sid, q: None,
        )
        h7.server.registry.get_existing = lambda tid: (mock.MagicMock(), fake_sessions)
        http_sse.handle_mcp_sse(h7, RouteTarget(kind="server", target_id="alpha", server_ids=("alpha",)))  # type: ignore[arg-type]
        self.assertEqual(h7.json_responses[0][0], 404)

        # Direct semaphore exhausted -> 503
        h8 = _FakeSSEHandler(headers={"Mcp-Session-Id": "s1"})
        fake_sessions.touch_worker = lambda sid: 0
        h8.server.registry.get_existing = lambda tid: (mock.MagicMock(), fake_sessions)
        h8.server._sse_sem.acquire()
        http_sse.handle_mcp_sse(h8, RouteTarget(kind="server", target_id="alpha", server_ids=("alpha",)))  # type: ignore[arg-type]
        self.assertEqual(h8.json_responses[0][0], 503)
        h8.server._sse_sem.release()

        # Direct happy path + BrokenPipeError handling in run_direct_sse_stream
        h9 = _FakeSSEHandler(headers={"Mcp-Session-Id": "s1"})
        fake_worker = types.SimpleNamespace(
            worker_id=0,
            slot_id=0,
            begin_stream=lambda: None,
            end_stream=lambda: None,
            add_sse_queue=lambda q: None,
            remove_sse_queue=lambda q: None,
        )
        fake_pool = types.SimpleNamespace(worker=lambda wid: fake_worker)
        h9.server.registry.get_existing = lambda tid: (fake_pool, fake_sessions)
        with mock.patch.object(http_sse, "stream_sse_events", side_effect=BrokenPipeError()):
            http_sse.handle_mcp_sse(h9, RouteTarget(kind="server", target_id="alpha", server_ids=("alpha",)))  # type: ignore[arg-type]
        self.assertTrue(h9.server._sse_sem.acquire(blocking=False))
        h9.server._sse_sem.release()


class TestDoctorProbes(unittest.TestCase):
    def test_host_port_float_and_collision_helpers(self) -> None:
        self.assertEqual(probes._format_http_host("::1"), "[::1]")
        self.assertEqual(probes._normalize_path("mcp"), "/mcp")
        self.assertEqual(probes._normalize_path(""), "/mcp")

        self.assertEqual(probes._parse_port(None, 8020), (8020, None))
        self.assertEqual(probes._parse_port("8080", 8020), (8080, None))
        self.assertIsNone(probes._parse_port("abc", 8020)[0])
        self.assertIsNone(probes._parse_port("70000", 8020)[0])

        self.assertEqual(probes._parse_float(None, 1.5), (1.5, None))
        self.assertEqual(probes._parse_float("2.5", 1.5), (2.5, None))
        self.assertIsNone(probes._parse_float("bad", 1.5)[0])
        self.assertIsNone(probes._parse_float("nan", 1.5)[0])

        self.assertTrue(probes._is_truthy("yes"))
        self.assertFalse(probes._is_truthy("no"))
        self.assertEqual(probes._normalize_bind_host("[::1]"), "::1")

        self.assertEqual(probes._resolve_probe_host("127.0.0.1", False), ("127.0.0.1", None))
        self.assertEqual(probes._resolve_probe_host("10.0.0.1", False), (None, "not_loopback"))
        self.assertEqual(probes._resolve_probe_host("0.0.0.0", True), ("127.0.0.1", None))
        self.assertEqual(probes._resolve_probe_host("::", True), ("::1", None))
        self.assertEqual(probes._resolve_probe_host("10.0.0.1", True), ("10.0.0.1", None))

        self.assertTrue(probes._hosts_compatible_for_upstream("127.0.0.1", "localhost"))
        self.assertTrue(probes._hosts_compatible_for_upstream("0.0.0.0", "127.0.0.1"))
        self.assertTrue(probes._hosts_compatible_for_upstream("::", "::1"))
        self.assertFalse(probes._hosts_compatible_for_upstream("10.0.0.1", "10.0.0.2"))

        self.assertTrue(probes._bind_hosts_collide("127.0.0.1", "localhost"))
        self.assertTrue(probes._bind_hosts_collide("0.0.0.0", "127.0.0.1"))
        self.assertFalse(probes._bind_hosts_collide("0.0.0.0", "::1"))
        self.assertTrue(probes._bind_hosts_collide("::", "localhost"))
        self.assertFalse(probes._bind_hosts_collide("10.0.0.1", "10.0.0.2"))

    def test_collect_store_secrets_and_http_get_helpers(self) -> None:
        secrets_out: set[str] = set()
        probes._collect_store_secrets("not-a-dict", secrets_out)
        self.assertEqual(secrets_out, set())
        probes._collect_store_secrets(
            {
                "access_tokens": {"tok_access_1234": {}, "ab": {}},
                "refresh_tokens": {"tok_refresh_5678": {}},
                "codes": {"code_9999": {}},
                "clients": {"c1": {"client_secret": "sec_client_1111"}},
            },
            secrets_out,
        )
        self.assertEqual(secrets_out, {"tok_access_1234", "tok_refresh_5678", "code_9999", "sec_client_1111"})
        redacted = probes.redact_text("secret=tok_access_1234", secrets_out)
        self.assertNotIn("tok_access_1234", redacted)

        # call_local_http_get dispatch variants
        self.assertEqual(probes.call_local_http_get(lambda u, t: (200, b"a", None), "http://x", 1.0), (200, b"a", None))
        self.assertEqual(
            probes.call_local_http_get(lambda u, t, headers=None: (200, b"b", None), "http://x", 1.0, {"X": "1"}),
            (200, b"b", None),
        )
        self.assertEqual(
            probes.call_local_http_get(lambda u, t, h: (200, b"c", None), "http://x", 1.0, {"X": "1"}),
            (200, b"c", None),
        )
        self.assertEqual(
            probes.call_local_http_get(lambda u, t: (200, b"d", None), "http://x", 1.0, {"X": "1"}),
            (200, b"d", None),
        )

        # http_get_local success, HTTPError, and URLError
        class _FakeResp:
            status = 200

            def __enter__(self) -> "_FakeResp":
                return self

            def __exit__(self, *_a: Any) -> None:
                return None

            def read(self, _n: int = -1) -> bytes:
                return b'{"ok":true}'

        fake_opener = mock.MagicMock()
        fake_opener.open.return_value = _FakeResp()
        with mock.patch.object(probes.urllib.request, "build_opener", return_value=fake_opener):
            self.assertEqual(probes.http_get_local("http://127.0.0.1/healthz", 1.0, {"A": "B"}), (200, b'{"ok":true}', None))

        http_err = urllib.error.HTTPError("http://127.0.0.1/x", 401, "Unauth", {}, io.BytesIO(b"nope"))  # type: ignore[arg-type]
        fake_opener.open.side_effect = http_err
        with mock.patch.object(probes.urllib.request, "build_opener", return_value=fake_opener):
            self.assertEqual(probes.http_get_local("http://127.0.0.1/x", 1.0), (401, b"nope", "HTTP 401"))

        fake_opener.open.side_effect = urllib.error.URLError("refused")
        with mock.patch.object(probes.urllib.request, "build_opener", return_value=fake_opener):
            st, body, err = probes.http_get_local("http://127.0.0.1/x", 1.0)
            self.assertIsNone(st)
            self.assertEqual(body, b"")
            self.assertIn("refused", err or "")

        # http_get_remote success, HTTPError, and URLError
        with mock.patch.object(probes.urllib.request, "urlopen", return_value=_FakeResp()):
            self.assertEqual(probes.http_get_remote("https://example.com/.well-known", 1.0), (200, b'{"ok":true}', None))

        http_err2 = urllib.error.HTTPError("https://example.com/x", 502, "Bad GW", {}, io.BytesIO(b"bad"))  # type: ignore[arg-type]
        with mock.patch.object(probes.urllib.request, "urlopen", side_effect=http_err2):
            self.assertEqual(probes.http_get_remote("https://example.com/x", 1.0), (502, b"bad", "HTTP 502"))

        with mock.patch.object(probes.urllib.request, "urlopen", side_effect=TimeoutError("timed out")):
            st, body, err = probes.http_get_remote("https://example.com/x", 1.0)
            self.assertIsNone(st)
            self.assertIn("timed out", err or "")


if __name__ == "__main__":
    unittest.main()
