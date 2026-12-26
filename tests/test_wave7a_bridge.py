"""Comprehensive Wave 7A tests for bridge isolation, progressToken routing,
tool filtering, aggregated /mcp multiplexer, virtual bundles, and log summaries.
"""
from __future__ import annotations

import http.client
import io
import json
import os
import queue
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)

import bridge
import registry
from bridge_pkg.config import (
    BridgeConfig,
    LogRingBuffer,
    hash_session_id,
    summarize_jsonrpc_messages,
)
from bridge_pkg.http_handler import BridgeHandler, BridgeServer
from bridge_pkg.pool import MCPChildPool, PoolCapacityError
from bridge_pkg.pool_registry import PoolRegistry
from bridge_pkg.sessions import SessionManager


_WAVE7A_MOCK_MCP = r"""
import json, os, sys, time

SRV = os.environ.get("MOCK_SRV", "srv")
SLOW_LIST = float(os.environ.get("MOCK_SLOW_LIST", "0"))
FAIL_LIST = os.environ.get("MOCK_FAIL_LIST", "0") == "1"
TOOLS_JSON = os.environ.get("MOCK_TOOLS_JSON", "")
CALL_LOG_FILE = os.environ.get("MOCK_CALL_LOG", "")

if TOOLS_JSON:
    TOOLS = json.loads(TOOLS_JSON)
else:
    TOOLS = [
        {"name": "read_file", "description": f"read on {SRV}"},
        {"name": "write_file", "description": f"write on {SRV}"},
        {"name": "run_shell", "description": f"shell on {SRV}"},
        {"name": "get_secret_token", "description": f"secret tool on {SRV}"},
    ]

for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    msg = json.loads(raw)
    if "id" not in msg:
        continue
    mid = msg["id"]
    method = msg.get("method")
    params = msg.get("params") or {}

    if method == "initialize":
        proto = params.get("protocolVersion") or "2025-03-26"
        resp = {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {
                "protocolVersion": proto,
                "serverInfo": {"name": f"mock-{SRV}", "version": "1.0"},
                "capabilities": {"tools": {}, "resources": {}, "prompts": {}},
            },
        }
    elif method == "tools/list":
        if SLOW_LIST > 0:
            time.sleep(SLOW_LIST)
        if FAIL_LIST:
            resp = {"jsonrpc": "2.0", "id": mid, "error": {"code": -32000, "message": "boom"}}
        else:
            resp = {"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}}
    elif method == "tools/call":
        name = params.get("name", "")
        if CALL_LOG_FILE:
            with open(CALL_LOG_FILE, "a", encoding="utf-8") as fh:
                fh.write(name + "\n")
        meta = params.get("_meta") or {}
        pt = meta.get("progressToken")
        if pt is not None:
            delay = float((params.get("arguments") or {}).get("delay", 0.05))
            label = (params.get("arguments") or {}).get("label", SRV)
            time.sleep(delay)
            notif = {
                "jsonrpc": "2.0",
                "method": "notifications/progress",
                "params": {"progressToken": pt, "progress": 50, "total": 100, "message": label},
            }
            sys.stdout.write(json.dumps(notif) + "\n")
            sys.stdout.flush()
            time.sleep(delay)
        if name == "emit_unknown_progress":
            notif = {
                "jsonrpc": "2.0",
                "method": "notifications/progress",
                "params": {"progressToken": "unknown-stale-token", "progress": 1, "total": 1},
            }
            sys.stdout.write(json.dumps(notif) + "\n")
            sys.stdout.flush()
        elif name == "emit_tools_changed":
            notif = {"jsonrpc": "2.0", "method": "notifications/tools/list_changed", "params": {"srv": SRV}}
            sys.stdout.write(json.dumps(notif) + "\n")
            sys.stdout.flush()
        elif name == "emit_message":
            notif = {"jsonrpc": "2.0", "method": "notifications/message", "params": {"data": f"msg-from-{SRV}"}}
            sys.stdout.write(json.dumps(notif) + "\n")
            sys.stdout.flush()
        resp = {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {
                "content": [{"type": "text", "text": f"{SRV}:{name}"}],
                "pid": os.getpid(),
                "srv": SRV,
                "tool": name,
                "arguments": params.get("arguments") or {},
            },
        }
    elif method == "resources/list":
        resp = {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {"resources": [{"uri": f"file:///{SRV}/doc.txt", "name": f"{SRV}-doc"}]},
        }
    elif method == "resources/templates/list":
        resp = {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {"resourceTemplates": [{"uriTemplate": f"file:///{SRV}/{{id}}", "name": f"{SRV}-tpl"}]},
        }
    elif method == "resources/read":
        resp = {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {"contents": [{"uri": params.get("uri"), "text": f"content-from-{SRV}"}]},
        }
    elif method == "prompts/list":
        resp = {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {"prompts": [{"name": "summarize", "description": f"prompt on {SRV}"}]},
        }
    elif method == "prompts/get":
        resp = {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {"description": f"{SRV}:{params.get('name')}", "messages": []},
        }
    else:
        resp = {"jsonrpc": "2.0", "id": mid, "result": {"ok": True, "pid": os.getpid(), "srv": SRV}}

    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()
"""


def _mock_cmd() -> list:
    return [sys.executable, "-u", "-c", _WAVE7A_MOCK_MCP]


class _BridgeTestBase(unittest.TestCase):
    BRIDGE_TOKEN = "wave7a-test-token"

    def _start_bridge(
        self,
        configs: dict,
        *,
        default_server: str | None = None,
        bundles: dict | None = None,
        aggregate_mode: str | None = None,
        session_timeout: float = 60.0,
        config: BridgeConfig | None = None,
    ) -> tuple[BridgeServer, PoolRegistry]:
        reg = PoolRegistry(
            configs=configs,
            default_server=default_server,
            bundles=bundles,
            aggregate_mode=aggregate_mode,
            session_timeout=session_timeout,
            config=config,
        )
        srv = BridgeServer(
            ("127.0.0.1", 0),
            BridgeHandler,
            bridge_token=self.BRIDGE_TOKEN,
            registry=reg,
            config=config,
        )
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        t.start()

        def _cleanup() -> None:
            srv.shutdown()
            srv.server_close()
            reg.stop_all()
            t.join(timeout=3)

        self.addCleanup(_cleanup)
        return srv, reg

    def _req(
        self,
        port: int,
        method: str,
        path: str,
        body: object = None,
        headers: dict | None = None,
        timeout: float = 10.0,
    ) -> tuple[int, dict[str, str], bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
        hdrs = {"Host": f"127.0.0.1:{port}", "X-Bridge-Token": self.BRIDGE_TOKEN}
        if headers:
            hdrs.update(headers)
        raw = None
        if body is not None:
            raw = json.dumps(body).encode("utf-8")
            hdrs["Content-Type"] = "application/json"
        try:
            conn.request(method, path, body=raw, headers=hdrs)
            resp = conn.getresponse()
            return resp.status, {k.lower(): v for k, v in resp.getheaders()}, resp.read()
        finally:
            conn.close()

    def _init(self, port: int, path: str = "/mcp") -> tuple[int, dict[str, str], dict]:
        st, hdrs, data = self._req(
            port,
            "POST",
            path,
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}},
        )
        return st, hdrs, json.loads(data.decode("utf-8"))

    def _open_sse(self, port: int, path: str, sid: str) -> tuple[http.client.HTTPConnection, http.client.HTTPResponse]:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
        conn.request(
            "GET",
            path,
            headers={
                "Host": f"127.0.0.1:{port}",
                "X-Bridge-Token": self.BRIDGE_TOKEN,
                "Mcp-Session-Id": sid,
                "Accept": "text/event-stream",
            },
        )
        resp = conn.getresponse()
        self.assertEqual(resp.status, 200)
        self.assertEqual(resp.fp.readline(), b": connected\n")
        self.assertEqual(resp.fp.readline(), b"\n")
        q: queue.Queue[dict | None] = queue.Queue()

        def _pump() -> None:
            data_line: bytes | None = None
            try:
                while True:
                    line = resp.fp.readline()
                    if not line:
                        break
                    if line.startswith(b"data:"):
                        data_line = line[len(b"data:"):].strip()
                    elif line == b"\n" and data_line is not None:
                        q.put(json.loads(data_line.decode("utf-8")))
                        data_line = None
            except Exception:
                pass
            finally:
                q.put(None)

        threading.Thread(target=_pump, daemon=True).start()
        resp._sse_queue = q  # type: ignore[attr-defined]
        return conn, resp

    @staticmethod
    def _read_sse_event(resp: http.client.HTTPResponse, timeout: float = 3.0) -> dict | None:
        q: queue.Queue[dict | None] = resp._sse_queue  # type: ignore[attr-defined]
        try:
            return q.get(timeout=timeout)
        except queue.Empty:
            return None


class ProgressTokenAndExclusiveIsolationTests(_BridgeTestBase):
    def test_concurrent_same_worker_progress_token_remapping_and_stale_drop(self) -> None:
        srv, _ = self._start_bridge(
            {"shared-srv": {"command": _mock_cmd(), "env": {"MOCK_SRV": "shared"}, "pool_size": 1}},
            default_server="shared-srv",
        )
        port = srv.server_address[1]

        st1, h1, _ = self._init(port, "/mcp/shared-srv")
        st2, h2, _ = self._init(port, "/mcp/shared-srv")
        self.assertEqual((st1, st2), (200, 200))
        sid1, sid2 = h1["mcp-session-id"], h2["mcp-session-id"]

        conn1, resp1 = self._open_sse(port, "/mcp/shared-srv", sid1)
        conn2, resp2 = self._open_sse(port, "/mcp/shared-srv", sid2)
        self.addCleanup(conn1.close)
        self.addCleanup(conn2.close)

        results: dict[str, dict] = {}

        def _call(key: str, sid: str, label: str) -> None:
            st, _, body = self._req(
                port,
                "POST",
                "/mcp/shared-srv",
                {
                    "jsonrpc": "2.0",
                    "id": 10,
                    "method": "tools/call",
                    "params": {
                        "name": "read_file",
                        "arguments": {"label": label, "delay": 0.08},
                        "_meta": {"progressToken": 1},
                    },
                },
                headers={"Mcp-Session-Id": sid},
            )
            self.assertEqual(st, 200)
            results[key] = json.loads(body)

        t1 = threading.Thread(target=_call, args=("s1", sid1, "only-for-s1"))
        t2 = threading.Thread(target=_call, args=("s2", sid2, "only-for-s2"))
        t1.start()
        t2.start()
        t1.join(timeout=5)
        t2.join(timeout=5)

        ev1 = self._read_sse_event(resp1, timeout=2.0)
        ev2 = self._read_sse_event(resp2, timeout=2.0)
        self.assertIsNotNone(ev1)
        self.assertIsNotNone(ev2)
        assert ev1 is not None and ev2 is not None
        self.assertEqual(ev1["method"], "notifications/progress")
        self.assertEqual(ev1["params"]["progressToken"], 1)
        self.assertEqual(ev1["params"]["message"], "only-for-s1")
        self.assertEqual(ev2["method"], "notifications/progress")
        self.assertEqual(ev2["params"]["progressToken"], 1)
        self.assertEqual(ev2["params"]["message"], "only-for-s2")

        # Stale/unknown progress token must be dropped, NOT broadcast.
        st, _, _ = self._req(
            port,
            "POST",
            "/mcp/shared-srv",
            {"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "emit_unknown_progress", "arguments": {}}},
            headers={"Mcp-Session-Id": sid1},
        )
        self.assertEqual(st, 200)
        self.assertIsNone(self._read_sse_event(resp1, timeout=0.3))
        self.assertIsNone(self._read_sse_event(resp2, timeout=0.3))

        # Server-wide notification (tools/list_changed) broadcasts to both sessions on the worker.
        st, _, _ = self._req(
            port,
            "POST",
            "/mcp/shared-srv",
            {"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {"name": "emit_tools_changed", "arguments": {}}},
            headers={"Mcp-Session-Id": sid1},
        )
        self.assertEqual(st, 200)
        b1 = self._read_sse_event(resp1, timeout=2.0)
        b2 = self._read_sse_event(resp2, timeout=2.0)
        self.assertIsNotNone(b1)
        self.assertIsNotNone(b2)
        assert b1 is not None and b2 is not None
        self.assertEqual(b1["method"], "notifications/tools/list_changed")
        self.assertEqual(b2["method"], "notifications/tools/list_changed")

    def test_exclusive_isolation_contention_503_and_recycle_on_delete_and_ttl(self) -> None:
        srv, _ = self._start_bridge(
            {
                "stateful": {
                    "command": _mock_cmd(),
                    "env": {"MOCK_SRV": "stateful"},
                    "pool": {"pool_size": 1, "isolation": "exclusive", "recycle_on_close": True},
                }
            },
            default_server="stateful",
            session_timeout=0.4,
        )
        port = srv.server_address[1]

        # First session leases slot 0.
        st1, h1, _ = self._init(port, "/mcp/stateful")
        self.assertEqual(st1, 200)
        sid1 = h1["mcp-session-id"]
        st, _, b1 = self._req(
            port,
            "POST",
            "/mcp/stateful",
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "read_file", "arguments": {}}},
            headers={"Mcp-Session-Id": sid1},
        )
        self.assertEqual(st, 200)
        pid1 = json.loads(b1)["result"]["pid"]

        # Second concurrent initialize fails with HTTP 503 and JSON-RPC -32004 + structured error.data.
        st2, hdrs2, err2 = self._init(port, "/mcp/stateful")
        self.assertEqual(st2, 503)
        self.assertEqual(hdrs2.get("retry-after"), "5")
        self.assertEqual(err2["error"]["code"], -32004)
        self.assertEqual(err2["error"]["data"]["reason"], "exclusive_pool_exhausted")
        self.assertTrue(err2["error"]["data"]["retryable"])
        self.assertIn("hint", err2["error"]["data"])

        # Exclusive worker routes notifications/message to the leased session.
        conn, sse_resp = self._open_sse(port, "/mcp/stateful", sid1)
        st, _, _ = self._req(
            port,
            "POST",
            "/mcp/stateful",
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "emit_message", "arguments": {}}},
            headers={"Mcp-Session-Id": sid1},
        )
        self.assertEqual(st, 200)
        msg_ev = self._read_sse_event(sse_resp, timeout=2.0)
        conn.close()
        self.assertIsNotNone(msg_ev)
        assert msg_ev is not None
        self.assertEqual(msg_ev["method"], "notifications/message")

        # DELETE releases the lease and recycles the child process (new PID on next session).
        st, _, _ = self._req(port, "DELETE", "/mcp/stateful", headers={"Mcp-Session-Id": sid1})
        self.assertEqual(st, 200)

        st3, h3, _ = self._init(port, "/mcp/stateful")
        self.assertEqual(st3, 200)
        sid3 = h3["mcp-session-id"]
        st, _, b3 = self._req(
            port,
            "POST",
            "/mcp/stateful",
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "read_file", "arguments": {}}},
            headers={"Mcp-Session-Id": sid3},
        )
        self.assertEqual(st, 200)
        pid2 = json.loads(b3)["result"]["pid"]
        self.assertNotEqual(pid1, pid2)

        # Wait past session_timeout (0.4s): TTL eviction releases lease and recycles PID.
        time.sleep(0.55)
        st4, h4, _ = self._init(port, "/mcp/stateful")
        self.assertEqual(st4, 200)
        sid4 = h4["mcp-session-id"]
        st, _, b4 = self._req(
            port,
            "POST",
            "/mcp/stateful",
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "read_file", "arguments": {}}},
            headers={"Mcp-Session-Id": sid4},
        )
        self.assertEqual(st, 200)
        pid3 = json.loads(b4)["result"]["pid"]
        self.assertNotEqual(pid2, pid3)


class ToolFilterBundleAndAggregateTests(_BridgeTestBase):
    def test_per_server_tool_filter_allow_deny_prefix_and_server_side_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            call_log = os.path.join(td, "calls.log")
            srv, _ = self._start_bridge(
                {
                    "fs": {
                        "command": _mock_cmd(),
                        "env": {"MOCK_SRV": "fs", "MOCK_CALL_LOG": call_log},
                        "pool_size": 1,
                        "tools": {
                            "allow": ["*_file", "run_*"],
                            "deny": ["run_*"],
                            "prefix": "fs_",
                        },
                    }
                },
                default_server="fs",
            )
            port = srv.server_address[1]
            st, hdrs, _ = self._init(port, "/mcp/fs")
            self.assertEqual(st, 200)
            sid = hdrs["mcp-session-id"]

            # tools/list returns only allowed (not denied) tools with prefix applied.
            st, _, body = self._req(
                port,
                "POST",
                "/mcp/fs",
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                headers={"Mcp-Session-Id": sid},
            )
            self.assertEqual(st, 200)
            names = [t["name"] for t in json.loads(body)["result"]["tools"]]
            self.assertEqual(names, ["fs_read_file", "fs_write_file"])

            # Denied tool call is rejected server-side BEFORE reaching the child worker.
            st, _, body = self._req(
                port,
                "POST",
                "/mcp/fs",
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "fs_run_shell", "arguments": {}}},
                headers={"Mcp-Session-Id": sid},
            )
            self.assertEqual(st, 200)
            self.assertIn("error", json.loads(body))
            self.assertEqual(json.loads(body)["error"]["code"], -32602)
            self.assertFalse(os.path.exists(call_log))

            # Allowed prefixed tool call strips prefix and reaches child worker.
            st, _, body = self._req(
                port,
                "POST",
                "/mcp/fs",
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "fs_read_file", "arguments": {"p": "a"}}},
                headers={"Mcp-Session-Id": sid},
            )
            self.assertEqual(st, 200)
            res = json.loads(body)["result"]
            self.assertEqual(res["tool"], "read_file")
            with open(call_log, "r", encoding="utf-8") as fh:
                self.assertEqual(fh.read().strip().splitlines(), ["read_file"])

    def test_aggregated_mcp_fanout_partial_failure_sse_and_default_mode(self) -> None:
        cfg = BridgeConfig(discovery_timeout=0.6)
        srv, _ = self._start_bridge(
            {
                "alpha": {
                    "command": _mock_cmd(),
                    "env": {
                        "MOCK_SRV": "alpha",
                        "MOCK_TOOLS_JSON": json.dumps([
                            {"name": "read_file", "description": "alpha read"},
                            {"name": "emit_tools_changed", "description": "alpha notify"},
                        ]),
                    },
                    "pool_size": 1,
                },
                "beta": {
                    "command": _mock_cmd(),
                    "env": {
                        "MOCK_SRV": "beta",
                        "MOCK_TOOLS_JSON": json.dumps([{"name": "query_db", "description": "beta db"}]),
                    },
                    "pool_size": 1,
                },
                "slow": {
                    "command": _mock_cmd(),
                    "env": {"MOCK_SRV": "slow", "MOCK_SLOW_LIST": "3.0"},
                    "pool_size": 1,
                },
            },
            default_server="alpha",
            config=cfg,
        )
        port = srv.server_address[1]

        st, hdrs, init_body = self._init(port, "/mcp")
        self.assertEqual(st, 200)
        sid = hdrs["mcp-session-id"]
        self.assertIn("tools", init_body["result"]["capabilities"])

        # tools/list returns healthy alpha and beta tools despite slow server timing out.
        t0 = time.monotonic()
        st, _, body = self._req(
            port,
            "POST",
            "/mcp",
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            headers={"Mcp-Session-Id": sid},
        )
        elapsed = time.monotonic() - t0
        self.assertEqual(st, 200)
        self.assertLess(elapsed, 2.5)
        names = [t["name"] for t in json.loads(body)["result"]["tools"]]
        self.assertIn("alpha__read_file", names)
        self.assertIn("beta__query_db", names)

        # tools/call routes beta__query_db to beta with original name restored.
        st, _, body = self._req(
            port,
            "POST",
            "/mcp",
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "beta__query_db", "arguments": {"q": "1"}}},
            headers={"Mcp-Session-Id": sid},
        )
        self.assertEqual(st, 200)
        res = json.loads(body)["result"]
        self.assertEqual(res["srv"], "beta")
        self.assertEqual(res["tool"], "query_db")

        # resources/list + resources/read & prompts/list + prompts/get
        st, _, body = self._req(
            port,
            "POST",
            "/mcp",
            {"jsonrpc": "2.0", "id": 4, "method": "resources/list", "params": {}},
            headers={"Mcp-Session-Id": sid},
        )
        self.assertEqual(st, 200)
        uris = [r["uri"] for r in json.loads(body)["result"]["resources"]]
        self.assertIn("file:///beta/doc.txt", uris)

        st, _, body = self._req(
            port,
            "POST",
            "/mcp",
            {"jsonrpc": "2.0", "id": 5, "method": "resources/read", "params": {"uri": "file:///beta/doc.txt"}},
            headers={"Mcp-Session-Id": sid},
        )
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(body)["result"]["contents"][0]["text"], "content-from-beta")

        st, _, body = self._req(
            port,
            "POST",
            "/mcp",
            {"jsonrpc": "2.0", "id": 6, "method": "prompts/list", "params": {}},
            headers={"Mcp-Session-Id": sid},
        )
        self.assertEqual(st, 200)
        pnames = [p["name"] for p in json.loads(body)["result"]["prompts"]]
        self.assertIn("beta__summarize", pnames)

        st, _, body = self._req(
            port,
            "POST",
            "/mcp",
            {"jsonrpc": "2.0", "id": 7, "method": "prompts/get", "params": {"name": "beta__summarize"}},
            headers={"Mcp-Session-Id": sid},
        )
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(body)["result"]["description"], "beta:summarize")

        # SSE multiplexing on GET /mcp receives notifications from bound child workers.
        conn, sse_resp = self._open_sse(port, "/mcp", sid)
        self.addCleanup(conn.close)
        st, _, _ = self._req(
            port,
            "POST",
            "/mcp",
            {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "alpha__emit_tools_changed", "arguments": {}}},
            headers={"Mcp-Session-Id": sid},
        )
        self.assertEqual(st, 200)
        ev = self._read_sse_event(sse_resp, timeout=2.0)
        self.assertIsNotNone(ev)
        assert ev is not None
        self.assertEqual(ev["method"], "notifications/tools/list_changed")

        # DELETE /mcp closes aggregated session cleanly.
        st, _, body = self._req(port, "DELETE", "/mcp", headers={"Mcp-Session-Id": sid})
        self.assertEqual(st, 200)
        self.assertTrue(json.loads(body)["ok"])
        st, _, _ = self._req(
            port,
            "POST",
            "/mcp",
            {"jsonrpc": "2.0", "id": 9, "method": "ping"},
            headers={"Mcp-Session-Id": sid},
        )
        self.assertEqual(st, 404)

    def test_virtual_bundle_route_overrides_empty_bundle_and_reload(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            reg_path = os.path.join(td, "mcp_servers.json")
            cmd = _mock_cmd()
            registry.save_registry(
                {
                    "version": 1,
                    "default_server": "alpha",
                    "aggregate_mode": "default",
                    "servers": {
                        "alpha": {
                            "command": cmd[0],
                            "args": cmd[1:],
                            "env": {"MOCK_SRV": "alpha"},
                            "pool": {"pool_size": 1},
                        },
                        "beta": {
                            "command": cmd[0],
                            "args": cmd[1:],
                            "env": {"MOCK_SRV": "beta"},
                            "pool": {"pool_size": 1},
                        },
                        "off": {
                            "command": cmd[0],
                            "args": cmd[1:],
                            "enabled": False,
                            "pool": {"pool_size": 1},
                        },
                    },
                    "bundles": {
                        "dev": {
                            "servers": ["alpha", "beta"],
                            "description": "Dev tools",
                            "tools": {
                                "alpha": {"allow": ["read_file"], "prefix": "a_"},
                                "beta": {"deny": ["run_shell", "get_secret_token"]},
                            },
                        },
                        "empty-bundle": {
                            "servers": ["off"],
                        },
                    },
                },
                path=reg_path,
            )
            pool_reg = PoolRegistry.from_registry(path=reg_path)
            srv = BridgeServer(("127.0.0.1", 0), BridgeHandler, bridge_token=self.BRIDGE_TOKEN, registry=pool_reg)
            t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            t.start()
            self.addCleanup(lambda: (srv.shutdown(), srv.server_close(), pool_reg.stop_all(), t.join(timeout=3)))
            port = srv.server_address[1]

            # aggregate_mode=default keeps bare /mcp routed to default_server (alpha) without namespacing.
            st, h_def, _ = self._init(port, "/mcp")
            self.assertEqual(st, 200)
            st, _, b_def = self._req(
                port,
                "POST",
                "/mcp",
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                headers={"Mcp-Session-Id": h_def["mcp-session-id"]},
            )
            self.assertIn("read_file", [t["name"] for t in json.loads(b_def)["result"]["tools"]])

            # Bundle with zero enabled servers returns clean 503 error.
            st, _, b_empty = self._init(port, "/mcp/empty-bundle")
            self.assertEqual(st, 503)
            self.assertEqual(b_empty["error"]["code"], -32002)

            # /mcp/dev applies per-server bundle tool overrides and custom prefix.
            st, h_dev, _ = self._init(port, "/mcp/dev")
            self.assertEqual(st, 200)
            sid_dev = h_dev["mcp-session-id"]
            st, _, b_dev = self._req(
                port,
                "POST",
                "/mcp/dev",
                {"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}},
                headers={"Mcp-Session-Id": sid_dev},
            )
            self.assertEqual(st, 200)
            dev_names = [t["name"] for t in json.loads(b_dev)["result"]["tools"]]
            self.assertEqual(dev_names, ["a_read_file", "beta__read_file", "beta__write_file"])

            # Calling denied tool in bundle fails server-side.
            st, _, b_deny = self._req(
                port,
                "POST",
                "/mcp/dev",
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "beta__run_shell", "arguments": {}}},
                headers={"Mcp-Session-Id": sid_dev},
            )
            self.assertEqual(json.loads(b_deny)["error"]["code"], -32602)

            # Calling allowed tool routes to alpha with prefix stripped.
            st, _, b_ok = self._req(
                port,
                "POST",
                "/mcp/dev",
                {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "a_read_file", "arguments": {}}},
                headers={"Mcp-Session-Id": sid_dev},
            )
            self.assertEqual(json.loads(b_ok)["result"]["srv"], "alpha")
            self.assertEqual(json.loads(b_ok)["result"]["tool"], "read_file")

            # Hot-reload updates bundle tool filters without restarting the bridge.
            updated = registry.load_registry(path=reg_path).to_dict()
            updated["bundles"]["dev"]["tools"]["alpha"] = {"allow": ["write_file"], "prefix": "a_"}
            registry.save_registry(updated, path=reg_path)
            st, _, _ = self._req(port, "POST", "/internal/reload", {})
            self.assertEqual(st, 200)

            st, _, b_after = self._req(
                port,
                "POST",
                "/mcp/dev",
                {"jsonrpc": "2.0", "id": 6, "method": "tools/list", "params": {}},
                headers={"Mcp-Session-Id": sid_dev},
            )
            after_names = [t["name"] for t in json.loads(b_after)["result"]["tools"]]
            self.assertEqual(after_names, ["a_write_file", "beta__read_file", "beta__write_file"])


class BridgeLogRingSummaryTests(_BridgeTestBase):
    def test_hash_and_summary_helpers(self) -> None:
        self.assertEqual(hash_session_id(None), "-")
        self.assertEqual(hash_session_id(""), "-")
        h = hash_session_id("session-abc-123")
        self.assertEqual(len(h), 8)
        self.assertEqual(h, hash_session_id("session-abc-123"))

        long_name = "x" * 150
        summary = summarize_jsonrpc_messages(
            [{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": long_name, "arguments": {"secret": "NEVER"}}}],
            is_batch=True,
        )
        self.assertEqual(summary["method"], "tools/call")
        self.assertEqual(len(summary["tool"]), 96)
        self.assertEqual(summary["batch"], 1)

    def test_mcp_request_sse_delete_log_summaries_and_silent_internal_logs(self) -> None:
        iso_buf = LogRingBuffer(max_entries=100, max_chars=2048, service="bridge")
        with mock.patch.object(bridge, "_LOG_BUFFER", iso_buf), mock.patch("sys.stdout", io.StringIO()):
            srv, _ = self._start_bridge(
                {"alpha": {"command": _mock_cmd(), "env": {"MOCK_SRV": "alpha"}, "pool_size": 1}},
                default_server="alpha",
            )
            port = srv.server_address[1]

            st, hdrs, _ = self._init(port, "/mcp/alpha")
            self.assertEqual(st, 200)
            sid = hdrs["mcp-session-id"]
            sid_hash = hash_session_id(sid)

            # Call tool with 'secret' and 'token' in its name AND sensitive params.arguments.
            st, _, _ = self._req(
                port,
                "POST",
                "/mcp/alpha",
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "get_secret_token",
                        "arguments": {"api_key": "DO_NOT_LOG_THIS_ARG_VALUE"},
                    },
                },
                headers={"Mcp-Session-Id": sid},
            )
            self.assertEqual(st, 200)

            # Batch call
            st, _, _ = self._req(
                port,
                "POST",
                "/mcp/alpha",
                [
                    {"jsonrpc": "2.0", "id": 3, "method": "ping"},
                    {"jsonrpc": "2.0", "id": 4, "method": "tools/list", "params": {}},
                ],
                headers={"Mcp-Session-Id": sid},
            )
            self.assertEqual(st, 200)

            # Open & close SSE
            conn, _ = self._open_sse(port, "/mcp/alpha", sid)
            conn.close()
            time.sleep(0.1)

            # DELETE session
            st, _, _ = self._req(port, "DELETE", "/mcp/alpha", headers={"Mcp-Session-Id": sid})
            self.assertEqual(st, 200)

            # GET /internal/logs must stay silent (count before == count after).
            count_before = len(iso_buf.query(after=0, limit=100)["entries"])
            st, _, body = self._req(port, "GET", "/internal/logs?after=0&limit=100")
            self.assertEqual(st, 200)
            count_after = len(iso_buf.query(after=0, limit=100)["entries"])
            self.assertEqual(count_before, count_after)

            msgs = [e["message"] for e in json.loads(body)["entries"]]
            joined = "\n".join(msgs)
            self.assertIn(f"sid={sid_hash}", joined)
            self.assertNotIn(sid, joined)
            self.assertNotIn("DO_NOT_LOG_THIS_ARG_VALUE", joined)
            self.assertTrue(any("method=initialize" in m and "status=200" in m for m in msgs))
            self.assertTrue(any("method=tools/call" in m and "tool=get_secret_token" in m for m in msgs))
            self.assertTrue(any("batch=2" in m and "method=ping" in m for m in msgs))
            self.assertTrue(any("event=sse_open" in m for m in msgs))
            self.assertTrue(any("event=session_close" in m for m in msgs))


if __name__ == "__main__":
    unittest.main()
