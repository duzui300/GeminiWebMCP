#!/usr/bin/env python3
"""Unit tests for Wave 21A bridge_pkg submodules and multi-instance BridgeServer isolation."""
from __future__ import annotations

import email.message
import http.client
import json
import os
import pathlib
import sys
import tempfile
import threading
import unittest
from typing import Any, Dict, List, Optional, Tuple
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC_DIR = ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from bridge_pkg.config import BridgeConfig, LogRingBuffer
from bridge_pkg.http_endpoints import (
    check_request_security,
    handle_healthz,
    handle_internal_logs,
    handle_server_healthz,
    resolve_mcp_route,
)
from bridge_pkg.http_handler import BridgeHandler, BridgeServer
from bridge_pkg.multiplex_discovery import (
    handle_prompts_get,
    handle_tools_call,
    warn_prefix_collisions,
)
from bridge_pkg.multiplex_sessions import MultiplexSessionManager
from bridge_pkg.pool import MCPChildPool
from bridge_pkg.sessions import SessionManager
from bridge_pkg.tool_filters import RouteTarget
from bridge_pkg.worker_proc import RequestContext
from bridge_pkg.worker_transport import WorkerTransport


class _FakeBridgeHandler:
    def __init__(
        self,
        *,
        headers: Optional[Dict[str, str]] = None,
        port: int = 8010,
        token: str = "tok-secret",
        log_buffer: Optional[LogRingBuffer] = None,
    ) -> None:
        msg = email.message.Message()
        for k, v in (headers or {}).items():
            msg[k] = v
        self.headers = msg
        self.rfile = None
        self.wfile = None
        self.close_connection = False
        self.path = "/healthz"
        self.command = "GET"
        self.responses: List[Tuple[int, Any]] = []
        self.server = mock.MagicMock()
        self.server.server_address = ("127.0.0.1", port)
        self.server._explicit_config = None
        self.server.bridge_token = token
        self.server.log_buffer = log_buffer or LogRingBuffer(service="bridge")
        self.server.registry.health_stats.return_value = {"ok": True}
        self.server.registry.server_health_stats.return_value = {"ok": True, "server": "alpha"}

    def _cfg(self, facade_name: str, field_name: str) -> Any:
        if field_name == "log_query_max_limit":
            return 50
        return "/mcp"

    def _send_json(
        self,
        status: int,
        obj: Any,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> None:
        self.responses.append((status, obj))

    def _send_mcp_payload(self, obj: Any, extra_headers: Optional[Dict[str, str]] = None) -> None:
        self.responses.append((200, obj))

    def _read_body(self) -> Tuple[Optional[bytes], int]:
        return b"{}", 0

    def _client_id_header(self) -> Optional[str]:
        return None

    def send_response(self, code: int, message: Optional[str] = None) -> None:
        pass

    def send_header(self, keyword: str, value: str) -> None:
        pass

    def end_headers(self) -> None:
        pass


class WorkerTransportUnitTests(unittest.TestCase):
    def test_progress_token_remapping_and_cancel_remap(self) -> None:
        sessions = SessionManager()
        sid = sessions.create(0)
        sent: List[Tuple[str, Dict[str, Any]]] = []
        sessions.send_to_session = lambda s, m: sent.append((s, m)) or True  # type: ignore[method-assign]

        lock = threading.Lock()
        fake_proc: Any = object()
        proc_states: Dict[Any, Dict[str, Any]] = {
            fake_proc: {
                "closed": False,
                "pending": {},
                "progress_tokens": {},
                "client_requests": {},
                "iid_to_req_key": {},
            }
        }
        transport = WorkerTransport(
            slot_id=0,
            isolation="shared",
            sessions=sessions,
            pending_lock=lock,
            proc_states=proc_states,
            leased_session_getter=lambda: None,
            write_line=lambda _p, _o, _t: None,
            on_rpc_registered=lambda _track: None,
            on_rpc_finished=lambda _track: None,
        )
        ev = threading.Event()
        box: Dict[str, Any] = {}
        ctx = RequestContext(server_id="alpha", session_id=sid, orig_req_id="req-1", orig_progress_token="pt-1")
        reg = transport.register_pending_rpc(
            fake_proc,
            {"jsonrpc": "2.0", "id": "req-1", "method": "tools/call", "params": {"_meta": {"progressToken": "pt-1"}}},
            ev,
            box,
            True,
            ctx,
        )
        self.assertIsNotNone(reg)
        assert reg is not None
        iid, out_msg = reg
        remapped_pt = out_msg["params"]["_meta"]["progressToken"]
        self.assertNotEqual(remapped_pt, "pt-1")

        # Progress notification restores original token and routes to owning session
        transport.route_child_notification(
            fake_proc,
            {"jsonrpc": "2.0", "method": "notifications/progress", "params": {"progressToken": remapped_pt, "progress": 50}},
        )
        self.assertEqual(len(sent), 1)
        self.assertEqual(sent[0][0], sid)
        self.assertEqual(sent[0][1]["params"]["progressToken"], "pt-1")

        # Cancel notification remaps client requestId to internal iid
        remapped_cancel = transport.remap_cancel_notification(
            fake_proc,
            {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": "req-1"}},
            ctx,
        )
        self.assertIsNotNone(remapped_cancel)
        assert remapped_cancel is not None
        self.assertEqual(remapped_cancel["params"]["requestId"], iid)

        # Pop clears all tracking maps
        popped = transport.pop_pending(fake_proc, iid)
        self.assertIsNotNone(popped)
        self.assertEqual(proc_states[fake_proc]["pending"], {})
        self.assertEqual(proc_states[fake_proc]["progress_tokens"], {})


class MultiplexDiscoveryUnitTests(unittest.TestCase):
    def test_warn_prefix_collisions_logs_warning(self) -> None:
        route = RouteTarget(kind="aggregate", target_id="__aggregate__", server_ids=("a", "b"))
        with mock.patch("bridge_pkg.multiplex_discovery._log") as log_mock:
            warn_prefix_collisions(route, effective_prefix=lambda _r, _s: "dup__")
        log_mock.assert_called_once()
        self.assertIn("collision", log_mock.call_args[0][0])

    def test_handle_tools_call_missing_name_and_prompts_get_missing_name(self) -> None:
        mux = MultiplexSessionManager()
        route = RouteTarget(kind="aggregate", target_id="__aggregate__", server_ids=("a",))
        err1 = handle_tools_call(
            route,
            "sid-1",
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {}},
            None,
            sessions=mux,
            effective_filter=lambda _r, _s: None,
            effective_prefix=lambda _r, s: f"{s}__",
            dispatch_to_server=lambda _srv, _sid, _msg, _cid: {"jsonrpc": "2.0", "id": 1, "result": {}},
        )
        self.assertEqual(err1["error"]["code"], -32602)

        err2 = handle_prompts_get(
            route,
            "sid-1",
            {"jsonrpc": "2.0", "id": 2, "method": "prompts/get", "params": {}},
            None,
            sessions=mux,
            sep="__",
            dispatch_to_server=lambda _srv, _sid, _msg, _cid: {"jsonrpc": "2.0", "id": 2, "result": {}},
        )
        self.assertEqual(err2["error"]["code"], -32602)


class HttpEndpointsAndIsolationUnitTests(unittest.TestCase):
    def test_resolve_mcp_route_and_security_checks(self) -> None:
        cfg = BridgeConfig.from_env(env={"MCP_BRIDGE_PATH": "/custom"})
        self.assertEqual(resolve_mcp_route("/custom", config=cfg), (True, None))
        self.assertEqual(resolve_mcp_route("/custom/alpha", config=cfg), (True, "alpha"))
        self.assertEqual(resolve_mcp_route("/custom/bad%20id", config=cfg), (False, None))

        bad_host = _FakeBridgeHandler(headers={"Host": "evil.example.com"})
        self.assertFalse(check_request_security(bad_host, require_token=False))
        self.assertEqual(bad_host.responses[-1][0], 403)

        bad_tok = _FakeBridgeHandler(headers={"Host": "127.0.0.1:8010", "X-Bridge-Token": "wrong"})
        self.assertFalse(check_request_security(bad_tok, require_token=True))
        self.assertEqual(bad_tok.responses[-1][0], 401)

        ok_handler = _FakeBridgeHandler(headers={"Host": "127.0.0.1:8010", "X-Bridge-Token": "tok-secret"})
        self.assertTrue(check_request_security(ok_handler, require_token=True))
        handle_healthz(ok_handler)
        self.assertEqual(ok_handler.responses[-1][0], 200)
        handle_server_healthz(ok_handler, "/healthz/bad%20id")
        self.assertEqual(ok_handler.responses[-1][0], 404)
        handle_internal_logs(ok_handler, "after=-1&limit=10")
        self.assertEqual(ok_handler.responses[-1][0], 400)

    def test_two_concurrent_bridge_servers_are_isolated(self) -> None:
        with tempfile.TemporaryDirectory() as d1, tempfile.TemporaryDirectory() as d2:
            cfg1 = BridgeConfig.from_env(env={"MCP_PROXY_CONF": d1, "MCP_BRIDGE_PATH": "/mcp1"})
            cfg2 = BridgeConfig.from_env(env={"MCP_PROXY_CONF": d2, "MCP_BRIDGE_PATH": "/mcp2"})
            buf1 = LogRingBuffer(service="bridge")
            buf2 = LogRingBuffer(service="bridge")
            buf1.append("server-1-only-entry")
            buf2.append("server-2-only-entry")

            s1 = SessionManager()
            p1 = MCPChildPool(sessions=s1, pool_size=1, idle_ttl=60.0, config=cfg1)
            s2 = SessionManager()
            p2 = MCPChildPool(sessions=s2, pool_size=1, idle_ttl=60.0, config=cfg2)

            srv1 = BridgeServer(("127.0.0.1", 0), BridgeHandler, sessions=s1, pool=p1, bridge_token="tok-1", log_buffer=buf1, config=cfg1)
            srv2 = BridgeServer(("127.0.0.1", 0), BridgeHandler, sessions=s2, pool=p2, bridge_token="tok-2", log_buffer=buf2, config=cfg2)
            t1 = threading.Thread(target=srv1.serve_forever, daemon=True)
            t2 = threading.Thread(target=srv2.serve_forever, daemon=True)
            t1.start()
            t2.start()
            try:
                port1 = srv1.server_address[1]
                port2 = srv2.server_address[1]

                # Server 1 rejects Server 2's token and returns only its own log buffer
                conn1 = http.client.HTTPConnection("127.0.0.1", port1, timeout=5)
                conn1.request("GET", "/internal/logs", headers={"X-Bridge-Token": "tok-2"})
                self.assertEqual(conn1.getresponse().status, 401)
                conn1.close()

                conn1 = http.client.HTTPConnection("127.0.0.1", port1, timeout=5)
                conn1.request("GET", "/internal/logs", headers={"X-Bridge-Token": "tok-1"})
                resp1 = conn1.getresponse()
                data1 = json.loads(resp1.read().decode("utf-8"))
                conn1.close()

                conn2 = http.client.HTTPConnection("127.0.0.1", port2, timeout=5)
                conn2.request("GET", "/internal/logs", headers={"X-Bridge-Token": "tok-2"})
                resp2 = conn2.getresponse()
                data2 = json.loads(resp2.read().decode("utf-8"))
                conn2.close()

                msgs1 = [e["message"] for e in data1["entries"]]
                msgs2 = [e["message"] for e in data2["entries"]]
                self.assertIn("server-1-only-entry", msgs1)
                self.assertNotIn("server-2-only-entry", msgs1)
                self.assertIn("server-2-only-entry", msgs2)
                self.assertNotIn("server-1-only-entry", msgs2)
            finally:
                srv1.shutdown()
                srv1.server_close()
                srv2.shutdown()
                srv2.server_close()


if __name__ == "__main__":
    unittest.main()
