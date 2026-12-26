#!/usr/bin/env python3
"""Unit and concurrency tests for src/bridge.py."""

import http.client
import io
import json
import os
import queue
import socket
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

import bridge  # noqa: E402
import registry  # noqa: E402


MOCK_CHILD_CODE = r"""
import json, sys, time

delay_init = float(sys.argv[1]) if len(sys.argv) > 1 else 0.0
for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    msg = json.loads(line)
    method = msg.get("method")
    mid = msg.get("id")
    if method == "initialize":
        if delay_init > 0:
            time.sleep(delay_init)
        resp = {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {
                "protocolVersion": "2025-03-26",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "mock-mcp", "version": "1.0"},
            },
        }
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
    elif method == "tools/call":
        sleep_s = float((msg.get("params") or {}).get("sleep", 0.0))
        if sleep_s > 0:
            time.sleep(sleep_s)
        resp = {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {"pid": __import__("os").getpid(), "ok": True},
        }
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
    elif method == "crash":
        sys.exit(1)
    elif method == "emit":
        note = {
            "jsonrpc": "2.0",
            "method": "notifications/message",
            "params": {"level": "info", "data": "hello"},
        }
        sys.stdout.write(json.dumps(note) + "\n")
        sys.stdout.flush()
        resp = {"jsonrpc": "2.0", "id": mid, "result": {"ok": True}}
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
    elif method == "emit_custom":
        data = (msg.get("params") or {}).get("data", "hello")
        note = {
            "jsonrpc": "2.0",
            "method": "notifications/message",
            "params": {"level": "info", "data": data},
        }
        sys.stdout.write(json.dumps(note) + "\n")
        sys.stdout.flush()
        resp = {"jsonrpc": "2.0", "id": mid, "result": {"ok": True}}
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
    elif method == "cwd":
        resp = {"jsonrpc": "2.0", "id": mid, "result": {"cwd": __import__("os").getcwd()}}
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
    elif method == "noisy_stdout":
        sys.stdout.write("plain non-json banner\n")
        sys.stdout.write("{bad json line\n")
        sys.stdout.flush()
        resp = {"jsonrpc": "2.0", "id": mid, "result": {"ok": True}}
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
    elif method == "noisy_stderr":
        sys.stderr.write("diagnostic stderr line\n")
        sys.stderr.flush()
        resp = {"jsonrpc": "2.0", "id": mid, "result": {"ok": True}}
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
    elif method == "log_payload":
        params = msg.get("params") or {}
        if "stdout" in params:
            sys.stdout.write(str(params["stdout"]) + "\n")
            sys.stdout.flush()
        if "stderr" in params:
            sys.stderr.write(str(params["stderr"]) + "\n")
            sys.stderr.flush()
        resp = {"jsonrpc": "2.0", "id": mid, "result": {"ok": True}}
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
    elif method == "env":
        resp = {"jsonrpc": "2.0", "id": mid, "result": {"env": dict(__import__("os").environ)}}
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
    elif method == "oversized_stdout":
        size = int((msg.get("params") or {}).get("size", 8192))
        sys.stdout.write("x" * size + "\n")
        sys.stdout.flush()
    elif method == "oversized_stderr":
        size = int((msg.get("params") or {}).get("size", 8192))
        sys.stderr.write("e" * size + "\n")
        sys.stderr.flush()
        resp = {"jsonrpc": "2.0", "id": mid, "result": {"ok": True}}
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
    elif method == "server_initiated_req":
        srv_method = (msg.get("params") or {}).get("server_method", "ping")
        srv_id = (msg.get("params") or {}).get("server_id", "srv-req-1")
        req_msg = {"jsonrpc": "2.0", "id": srv_id, "method": srv_method, "params": {}}
        sys.stdout.write(json.dumps(req_msg) + "\n")
        sys.stdout.flush()
        reply_line = sys.stdin.readline()
        reply_obj = json.loads(reply_line) if reply_line else None
        resp = {"jsonrpc": "2.0", "id": mid, "result": {"bridge_reply": reply_obj}}
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
    elif mid is not None:
        resp = {"jsonrpc": "2.0", "id": mid, "result": {"echo": method}}
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
"""


def _mock_cmd(delay_init=0.0):
    return [sys.executable, "-u", "-c", MOCK_CHILD_CODE, str(delay_init)]


class BridgeUnitTests(unittest.TestCase):
    BRIDGE_TOKEN = "unit-test-bridge-token-123456"

    def _start_bridge(
        self,
        pool_size=2,
        idle_ttl=60.0,
        delay_init=0.0,
        bridge_token=None,
        max_connections=None,
        max_sse_streams=None,
    ):
        sessions = bridge.SessionManager()
        pool = bridge.MCPChildPool(
            sessions,
            pool_size=pool_size,
            idle_ttl=idle_ttl,
            cmd_resolver=lambda: _mock_cmd(delay_init),
        )
        tok = self.BRIDGE_TOKEN if bridge_token is None else bridge_token
        srv = bridge.BridgeServer(
            ("127.0.0.1", 0),
            bridge.BridgeHandler,
            sessions,
            pool,
            bridge_token=tok,
            max_connections=max_connections,
            max_sse_streams=max_sse_streams,
        )
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        t.start()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close(), sessions.close_all(), pool.stop()))
        return srv, sessions, pool

    def _req(self, port, method, path, body=None, headers=None, include_token=True):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        hdrs = dict(headers or {})
        if include_token and "X-Bridge-Token" not in hdrs:
            hdrs["X-Bridge-Token"] = self.BRIDGE_TOKEN
        raw = None
        if body is not None:
            raw = body if isinstance(body, bytes) else json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        conn.request(method, path, body=raw, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        out_hdrs = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        return resp.status, out_hdrs, data

    def _raw(self, port, request_bytes):
        s = socket.create_connection(("127.0.0.1", port), timeout=5)
        try:
            s.sendall(request_bytes)
            chunks = []
            while True:
                part = s.recv(65536)
                if not part:
                    break
                chunks.append(part)
            return b"".join(chunks)
        finally:
            s.close()

    def test_sse_stream_close_never_lost_under_broadcast_flood(self):
        """H4 & L8: _SSEStream.close() cannot be overwritten by concurrent broadcasts."""
        stream = bridge._SSEStream(maxsize=4)
        for i in range(10):
            stream.put({"n": i})
        stream.close()
        # Subsequent puts after close must be ignored.
        self.assertFalse(stream.put({"n": 999}))
        seen = []
        while True:
            item = stream.get(timeout=0.5)
            if item is None:
                break
            seen.append(item)
        # Queue held [6,7,8,9]; close() evicted 6 to guarantee sentinel None fits.
        self.assertEqual(seen, [{"n": 7}, {"n": 8}, {"n": 9}])
        self.assertIsNone(stream.get(timeout=0.5))

    def test_reap_if_idle_atomic_with_request(self):
        """H2: Concurrent reap_if_idle() and request() never returns -32002."""
        sessions = bridge.SessionManager()
        worker = bridge.MCPChildWorker(0, sessions, cmd_resolver=_mock_cmd)
        self.addCleanup(worker.stop)
        worker.ensure_ready()
        worker._last_rpc_at = time.monotonic() - 10.0

        errors = []
        barrier = threading.Barrier(2)

        def do_reap():
            barrier.wait()
            worker.reap_if_idle(idle_ttl=1.0)

        def do_req():
            barrier.wait()
            resp = worker.request({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {}})
            if "error" in resp:
                errors.append(resp)

        t1 = threading.Thread(target=do_reap)
        t2 = threading.Thread(target=do_req)
        t1.start()
        t2.start()
        t1.join(timeout=10)
        t2.join(timeout=10)
        self.assertEqual(errors, [])

    def test_stop_synchronizes_with_in_flight_ensure_ready(self):
        """H5: stop() during slow initialize leaves no live child and initialized=False."""
        sessions = bridge.SessionManager()
        worker = bridge.MCPChildWorker(0, sessions, cmd_resolver=lambda: _mock_cmd(delay_init=0.8))
        exc_box = []

        def start_worker():
            try:
                worker.ensure_ready()
            except Exception as e:
                exc_box.append(e)

        t = threading.Thread(target=start_worker)
        t.start()
        time.sleep(0.15)
        worker.stop()
        t.join(timeout=5)
        st = worker.stats()
        self.assertFalse(st["alive"])
        self.assertFalse(st["initialized"])
        self.assertTrue(exc_box, "ensure_ready should raise when stopped mid-init")

    def test_malformed_and_client_response_jsonrpc_do_not_hang(self):
        """H6: Client JSON-RPC responses return 202; missing/non-string method returns -32600 immediately."""
        srv, _, _ = self._start_bridge(pool_size=1)
        port = srv.server_address[1]
        status, hdrs, _ = self._req(port, "POST", "/mcp", {
            "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {},
        })
        self.assertEqual(status, 200)
        sid = hdrs["mcp-session-id"]

        # Client-to-server JSON-RPC response -> 202 Accepted immediately.
        t0 = time.monotonic()
        st, _, _ = self._req(
            port, "POST", "/mcp",
            {"jsonrpc": "2.0", "id": 42, "result": {}},
            headers={"Mcp-Session-Id": sid},
        )
        self.assertEqual(st, 202)
        self.assertLess(time.monotonic() - t0, 2.0)

        # Missing method (and no result/error) -> -32600 Invalid Request immediately.
        st, _, body = self._req(
            port, "POST", "/mcp",
            {"jsonrpc": "2.0", "id": 43},
            headers={"Mcp-Session-Id": sid},
        )
        self.assertEqual(st, 200)
        parsed = json.loads(body)
        self.assertEqual(parsed["error"]["code"], -32600)

        # Non-string method -> -32600 Invalid Request.
        st, _, body = self._req(
            port, "POST", "/mcp",
            {"jsonrpc": "2.0", "id": 44, "method": 123},
            headers={"Mcp-Session-Id": sid},
        )
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(body)["error"]["code"], -32600)

    def test_initialize_rejects_non_dict_params_without_spawning_child(self):
        """M5c: Non-dict initialize params return 400/-32602 and spawn zero children."""
        srv, _, pool = self._start_bridge(pool_size=2)
        port = srv.server_address[1]
        st, _, body = self._req(port, "POST", "/mcp", {
            "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": ["bad"],
        })
        self.assertEqual(st, 400)
        self.assertEqual(json.loads(body)["error"]["code"], -32602)
        self.assertEqual(pool.stats()["alive_workers"], 0)

    def test_crashed_idle_worker_clears_proc_and_pipes(self):
        """M5b: Crashed worker clears _proc and _init_result in _stdout_loop finally."""
        sessions = bridge.SessionManager()
        worker = bridge.MCPChildWorker(0, sessions, cmd_resolver=_mock_cmd)
        self.addCleanup(worker.stop)
        worker.ensure_ready()
        worker.request({"jsonrpc": "2.0", "id": 1, "method": "crash"})
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline and worker._proc is not None:
            time.sleep(0.05)
        self.assertIsNone(worker._proc)
        self.assertFalse(worker.stats()["alive"])
        self.assertFalse(worker.stats()["initialized"])

    def test_parallel_sessions_route_across_pool_workers(self):
        """Bounded pool routes concurrent sessions across distinct child processes."""
        srv, _, pool = self._start_bridge(pool_size=3, idle_ttl=60.0)
        port = srv.server_address[1]
        sids = []
        for i in range(3):
            st, hdrs, _ = self._req(port, "POST", "/mcp", {
                "jsonrpc": "2.0", "id": i + 1, "method": "initialize", "params": {},
            })
            self.assertEqual(st, 200)
            sids.append(hdrs["mcp-session-id"])

        pids = []
        for i, sid in enumerate(sids):
            st, _, body = self._req(
                port, "POST", "/mcp",
                {"jsonrpc": "2.0", "id": 100 + i, "method": "tools/call", "params": {}},
                headers={"Mcp-Session-Id": sid},
            )
            self.assertEqual(st, 200)
            pids.append(json.loads(body)["result"]["pid"])
        self.assertEqual(len(set(pids)), 3)
        self.assertEqual(pool.stats()["alive_workers"], 3)

    def test_c1_bridge_host_origin_and_token_enforcement(self):
        """C1: Bridge enforces loopback Host, rejects Origin, and requires X-Bridge-Token."""
        srv, _, _ = self._start_bridge(pool_size=1)
        port = srv.server_address[1]
        init_body = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}

        # Non-loopback Host -> 403
        st, _, _ = self._req(port, "POST", "/mcp", init_body, headers={"Host": "evil.example:8010"})
        self.assertEqual(st, 403)

        # Browser Origin header -> 403
        st, _, _ = self._req(port, "POST", "/mcp", init_body, headers={"Origin": "https://evil.example"})
        self.assertEqual(st, 403)

        # Missing X-Bridge-Token on /mcp -> 401
        st, _, _ = self._req(port, "POST", "/mcp", init_body, include_token=False)
        self.assertEqual(st, 401)

        # Wrong X-Bridge-Token on /mcp -> 401
        st, _, _ = self._req(port, "POST", "/mcp", init_body, headers={"X-Bridge-Token": "wrong"})
        self.assertEqual(st, 401)

        # /healthz works on loopback without X-Bridge-Token, still rejects Origin
        st, _, _ = self._req(port, "GET", "/healthz", include_token=False)
        self.assertEqual(st, 200)
        st, _, _ = self._req(port, "GET", "/healthz", headers={"Origin": "https://evil.example"}, include_token=False)
        self.assertEqual(st, 403)

    def test_m2_stdin_write_timeout_kills_stalled_worker_and_recovers(self):
        """M2: Stalled child stdin write times out, kills worker, and next call restarts."""
        sessions = bridge.SessionManager()
        worker = bridge.MCPChildWorker(0, sessions, cmd_resolver=_mock_cmd)
        self.addCleanup(worker.stop)
        proc, _ = worker.ensure_ready()
        old_pid = proc.pid

        # Replace stdin with a blocking stream to deterministically simulate a full OS pipe.
        unblock = threading.Event()

        class BlockingStdin:
            def write(self, _data):
                unblock.wait(5.0)
                raise BrokenPipeError("closed")

            def flush(self):
                pass

            def close(self):
                unblock.set()

        orig_stdin = proc.stdin
        proc.stdin = BlockingStdin()
        try:
            resp = worker.request({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {}}, timeout=0.15)
        finally:
            unblock.set()
            try:
                orig_stdin.close()
            except Exception:
                pass
        self.assertEqual(resp["error"]["code"], -32003)
        self.assertIsNone(worker._proc)

        # Subsequent request respawns a fresh worker and succeeds.
        resp2 = worker.request({"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {}}, timeout=5.0)
        self.assertTrue(resp2["result"]["ok"])
        self.assertNotEqual(resp2["result"]["pid"], old_pid)

    def test_m7_resolve_child_cmd_pins_dc_version(self):
        """M7: npx fallback pins MCP_DC_VERSION (default 0.3.6) and respects MCP_CHILD_CMD."""
        with mock.patch.dict(os.environ, {"MCP_CHILD_CMD": ""}, clear=False), \
             mock.patch.object(bridge, "_find_cached_dc_entrypoint", return_value=None), \
             mock.patch.object(bridge, "_which_executable", side_effect=lambda n: "/usr/bin/npx" if n == "npx" else None):
            cmd = bridge.resolve_child_cmd()
            self.assertEqual(cmd, ["/usr/bin/npx", "-y", f"@wonderwhy-er/desktop-commander@{bridge.DC_VERSION}"])
            self.assertEqual(bridge.DC_VERSION, "0.3.6")

        with mock.patch.dict(os.environ, {"MCP_CHILD_CMD": "python -u custom.py"}, clear=False):
            self.assertEqual(bridge.resolve_child_cmd(), ["python", "-u", "custom.py"])

    def test_m8_validate_bind_host_refuses_remote_by_default(self):
        """M8: Non-loopback bind is rejected unless MCP_ALLOW_REMOTE=1."""
        bridge._validate_bind_host("127.0.0.1", allow_remote=False)
        bridge._validate_bind_host("localhost", allow_remote=False)
        bridge._validate_bind_host("::1", allow_remote=False)
        with self.assertRaises(SystemExit):
            bridge._validate_bind_host("0.0.0.0", allow_remote=False)
        bridge._validate_bind_host("0.0.0.0", allow_remote=True)

    def test_l5_numeric_env_flooring_and_validation(self):
        """L5: Numeric env helpers enforce floors and reject non-numeric strings."""
        with mock.patch.dict(os.environ, {"_TEST_INT": "-5", "_TEST_FLT": "0"}, clear=False):
            self.assertEqual(bridge._env_int("_TEST_INT", 10, minimum=1), 1)
            self.assertEqual(bridge._env_float("_TEST_FLT", 10.0, minimum=1.0), 1.0)
        with mock.patch.dict(os.environ, {"_TEST_BAD": "notanumber"}, clear=False):
            with self.assertRaises(ValueError):
                bridge._env_int("_TEST_BAD", 10, minimum=1)

    def test_l9_rotating_log_stream_rotates_on_size(self):
        """L9: _RotatingLogStream rotates to .1 when size exceeds max_bytes."""
        with tempfile.TemporaryDirectory() as td:
            log_path = os.path.join(td, "bridge.log")
            stream = bridge._RotatingLogStream(log_path, max_bytes=1024)
            try:
                stream.write("A" * 700 + "\n")
                stream.write("B" * 700 + "\n")
            finally:
                stream.close()
            self.assertTrue(os.path.isfile(log_path + ".1"))
            with open(log_path + ".1", "r", encoding="utf-8") as f:
                self.assertIn("AAAA", f.read())
            with open(log_path, "r", encoding="utf-8") as f:
                self.assertIn("BBBB", f.read())

    def test_atomic_bridge_token_race_converges(self):
        """High-1: Concurrent _ensure_bridge_token calls converge on a single token."""
        with tempfile.TemporaryDirectory() as td:
            tok_path = os.path.join(td, "nested", "bridge_token")
            n = 6
            barrier = threading.Barrier(n)
            results = []
            lock = threading.Lock()

            def worker():
                barrier.wait()
                tok = bridge._ensure_bridge_token(tok_path)
                with lock:
                    results.append(tok)

            threads = [threading.Thread(target=worker) for _ in range(n)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=5)
            self.assertEqual(len(results), n)
            self.assertEqual(len(set(results)), 1)
            with open(tok_path, "r", encoding="utf-8") as f:
                self.assertEqual(f.read().strip(), results[0])

    def test_rotating_log_locked_backup_does_not_zero_size(self):
        """Medium-1: Failed os.replace (e.g. Windows lock) preserves actual _size."""
        with tempfile.TemporaryDirectory() as td:
            log_path = os.path.join(td, "locked.log")
            stream = bridge._RotatingLogStream(log_path, max_bytes=1024)
            try:
                stream.write("A" * 700 + "\n")
                with mock.patch.object(bridge.os, "replace", side_effect=PermissionError("locked")):
                    stream.write("B" * 700 + "\n")
                self.assertGreaterEqual(stream._size, 1400)
            finally:
                stream.close()

    def test_dc_package_version_filters_mismatched_cache(self):
        """Medium-6: _dc_package_version matches package.json version against DC_VERSION."""
        with tempfile.TemporaryDirectory() as td:
            dist = os.path.join(td, "dc", "dist")
            os.makedirs(dist, exist_ok=True)
            entry = os.path.join(dist, "index.js")
            with open(entry, "w", encoding="utf-8") as f:
                f.write("// mock\n")
            with open(os.path.join(td, "dc", "package.json"), "w", encoding="utf-8") as f:
                json.dump({"version": "0.2.0"}, f)
            self.assertEqual(bridge._dc_package_version(entry), "0.2.0")
            self.assertNotEqual(bridge._dc_package_version(entry), bridge.DC_VERSION)

    def test_env_float_rejects_nan_inf_and_host_allowlist(self):
        """Low-1 & Low-2: Reject nan/inf floats; normalize trailing dot and allow MCP_BRIDGE_ALLOWED_HOSTS."""
        for bad in ("nan", "inf", "-inf"):
            with mock.patch.dict(os.environ, {"_TEST_FLT_BAD": bad}, clear=False):
                with self.assertRaises(ValueError):
                    bridge._env_float("_TEST_FLT_BAD", 1.0, minimum=0.0)
        self.assertTrue(bridge._is_loopback_host_header("127.0.0.1.:8010", expected_port=8010))
        with mock.patch.object(bridge, "ALLOW_REMOTE", True), \
             mock.patch.object(bridge, "BRIDGE_ALLOWED_HOSTS", {"bridge.internal"}):
            self.assertTrue(bridge._is_loopback_host_header("bridge.internal:8010", expected_port=8010))
            self.assertFalse(bridge._is_loopback_host_header("other.internal:8010", expected_port=8010))

    def test_active_stream_blocks_idle_reap(self):
        sessions = bridge.SessionManager()
        worker = bridge.MCPChildWorker(0, sessions, cmd_resolver=_mock_cmd)
        self.addCleanup(worker.stop)
        worker.ensure_ready()
        worker._last_rpc_at = time.monotonic() - 10.0
        worker.begin_stream()
        try:
            self.assertFalse(worker.reap_if_idle(idle_ttl=1.0))
            self.assertTrue(worker.is_alive())
        finally:
            worker.end_stream()
        self.assertTrue(worker.reap_if_idle(idle_ttl=1.0))

    def test_protocol_version_mismatch_logs_warning(self):
        worker = bridge.MCPChildWorker(0, bridge.SessionManager(), cmd_resolver=_mock_cmd)
        self.addCleanup(worker.stop)
        worker.ensure_ready({"protocolVersion": "2025-03-26"})
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            worker.ensure_ready({"protocolVersion": "2024-11-05"})
        self.assertIn("protocolVersion mismatch", buf.getvalue())

    def test_get_sse_receives_notification(self):
        srv, _, _ = self._start_bridge(pool_size=2, idle_ttl=60.0)
        port = srv.server_address[1]
        st, hdrs, _ = self._req(port, "POST", "/mcp", {
            "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {},
        })
        self.assertEqual(st, 200)
        sid = hdrs["mcp-session-id"]
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.request("GET", "/mcp", headers={
                "X-Bridge-Token": self.BRIDGE_TOKEN,
                "Mcp-Session-Id": sid,
                "Accept": "text/event-stream",
            })
            resp = conn.getresponse()
            self.assertEqual(resp.status, 200)
            self.assertIn("text/event-stream", resp.getheader("Content-Type", ""))
            self.assertEqual(resp.fp.readline(), b": connected\n")
            self.assertEqual(resp.fp.readline(), b"\n")
            st, _, _ = self._req(port, "POST", "/mcp", {
                "jsonrpc": "2.0", "id": 2, "method": "emit", "params": {},
            }, headers={"Mcp-Session-Id": sid})
            self.assertEqual(st, 200)
            data = b""
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline and b"notifications/message" not in data:
                try:
                    line = resp.fp.readline()
                except (TimeoutError, socket.timeout):
                    break
                if not line:
                    break
                data += line
            self.assertIn(b"notifications/message", data)
        finally:
            conn.close()

    def test_chunked_post_body_is_dechunked(self):
        srv, _, _ = self._start_bridge(pool_size=1)
        port = srv.server_address[1]
        payload = json.dumps({
            "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {},
        }).encode()
        chunked = f"{len(payload):x}\r\n".encode() + payload + b"\r\n0\r\n\r\n"
        req = (
            f"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
            f"X-Bridge-Token: {self.BRIDGE_TOKEN}\r\n"
            "Content-Type: application/json\r\nTransfer-Encoding: chunked\r\n"
            "Connection: close\r\n\r\n"
        ).encode() + chunked
        data = self._raw(port, req)
        head, _, body = data.partition(b"\r\n\r\n")
        self.assertIn(b" 200", head.split(b"\r\n", 1)[0])
        self.assertIn(b"mcp-session-id", head.lower())
        parsed = json.loads(body.decode("utf-8"))
        self.assertEqual(parsed["id"], 1)
        self.assertIn("result", parsed)

    def test_malformed_http_inputs_return_4xx(self):
        srv, _, _ = self._start_bridge(pool_size=1)
        port = srv.server_address[1]
        host = f"127.0.0.1:{port}"
        long_cl = (
            f"POST /mcp HTTP/1.1\r\nHost: {host}\r\n"
            f"X-Bridge-Token: {self.BRIDGE_TOKEN}\r\n"
            "Content-Type: application/json\r\nContent-Length: "
            + "9" * 5000
            + "\r\nConnection: close\r\n\r\n"
        ).encode()
        data = self._raw(port, long_cl)
        self.assertIn(b" 400", data.split(b"\r\n", 1)[0])

        bad_path = (
            f"GET http://[::1 HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
        ).encode()
        data = self._raw(port, bad_path)
        self.assertIn(b" 400", data.split(b"\r\n", 1)[0])

    def test_sanitized_child_env_strips_sensitive_vars_and_preserves_runtime(self):
        """Child process env strips bridge/proxy secrets while preserving standard OS vars."""
        sample_env = {
            "PATH": "/usr/bin:/bin",
            "HOME": "/home/tester",
            "USER": "tester",
            "LANG": "en_US.UTF-8",
            "TMPDIR": "/tmp",
            "SystemRoot": "C:\\Windows",
            "APPDATA": "C:\\Users\\tester\\AppData\\Roaming",
            "LOCALAPPDATA": "C:\\Users\\tester\\AppData\\Local",
            "MCP_BRIDGE_TOKEN": "super-secret-bridge-token",
            "mcp_bridge_token_file": "/secret/path",
            "MCP_PROXY_CONF": "/home/tester/.config/mcp-auth-proxy",
            "MCP_OWNER_CODE": "owner-secret-code",
            "MCP_OAUTH_CLIENT_SECRET": "oauth-secret",
            "MCP_AUTH_SECRET": "auth-secret",
            "MCP_ALLOW_REMOTE": "1",
            "MCP_CHILD_CMD": "python -u child.py",
        }
        cleaned = bridge._sanitized_child_env(sample_env)
        for keep in ("PATH", "HOME", "USER", "LANG", "TMPDIR", "SystemRoot", "APPDATA", "LOCALAPPDATA"):
            self.assertEqual(cleaned.get(keep), sample_env[keep])
        for strip in (
            "MCP_BRIDGE_TOKEN",
            "mcp_bridge_token_file",
            "MCP_PROXY_CONF",
            "MCP_OWNER_CODE",
            "MCP_OAUTH_CLIENT_SECRET",
            "MCP_AUTH_SECRET",
            "MCP_ALLOW_REMOTE",
            "MCP_CHILD_CMD",
        ):
            self.assertNotIn(strip, cleaned)

        # End-to-end check with a real spawned MCP child process.
        with mock.patch.dict(
            os.environ,
            {
                "MCP_BRIDGE_TOKEN": "leaked-token-must-not-appear",
                "MCP_OWNER_CODE": "leaked-owner-code",
                "MCP_OAUTH_SECRET": "leaked-oauth-secret",
                "MCP_PROXY_CONF": "/tmp/leaked-proxy-conf",
                "TEST_SAFE_RUNTIME_VAR": "keep-me",
            },
            clear=False,
        ):
            sessions = bridge.SessionManager()
            worker = bridge.MCPChildWorker(0, sessions, cmd_resolver=_mock_cmd)
            self.addCleanup(worker.stop)
            resp = worker.request({"jsonrpc": "2.0", "id": 1, "method": "env", "params": {}})
            child_env = resp["result"]["env"]
            self.assertNotIn("MCP_BRIDGE_TOKEN", child_env)
            self.assertNotIn("MCP_OWNER_CODE", child_env)
            self.assertNotIn("MCP_OAUTH_SECRET", child_env)
            self.assertNotIn("MCP_PROXY_CONF", child_env)
            self.assertEqual(child_env.get("TEST_SAFE_RUNTIME_VAR"), "keep-me")
            self.assertTrue(child_env.get("PATH") or child_env.get("Path"))

    def test_sse_stream_cap_enforced_and_released_on_disconnect(self):
        """Global SSE stream cap stays below MAX_CONNECTIONS, returns 503 at cap, and releases cleanly."""
        self.assertLess(bridge.MAX_SSE_STREAMS, bridge.MAX_CONNECTIONS)
        srv, _, _ = self._start_bridge(pool_size=1, max_connections=6, max_sse_streams=99)
        self.assertEqual(srv._max_sse_streams, 5)

        srv2, _, _ = self._start_bridge(pool_size=1, max_connections=8, max_sse_streams=2)
        port = srv2.server_address[1]
        sids = []
        for i in range(3):
            st, hdrs, _ = self._req(port, "POST", "/mcp", {
                "jsonrpc": "2.0", "id": i + 1, "method": "initialize", "params": {},
            })
            self.assertEqual(st, 200)
            sids.append(hdrs["mcp-session-id"])

        def open_sse(sid):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/mcp", headers={
                "X-Bridge-Token": self.BRIDGE_TOKEN,
                "Mcp-Session-Id": sid,
                "Accept": "text/event-stream",
            })
            resp = conn.getresponse()
            if resp.status == 200:
                self.assertEqual(resp.fp.readline(), b": connected\n")
                self.assertEqual(resp.fp.readline(), b"\n")
            return conn, resp

        conns = []
        try:
            with mock.patch.object(bridge, "SSE_KEEPALIVE", 0.05):
                c1, r1 = open_sse(sids[0])
                conns.append(c1)
                self.assertEqual(r1.status, 200)

                c2, r2 = open_sse(sids[1])
                conns.append(c2)
                self.assertEqual(r2.status, 200)

                # Third concurrent SSE stream must be rejected with 503.
                c3, r3 = open_sse(sids[2])
                try:
                    self.assertEqual(r3.status, 503)
                    err_body = json.loads(r3.read().decode("utf-8"))
                    self.assertEqual(err_body["error"]["code"], -32004)
                finally:
                    c3.close()

                # Normal POST /mcp and /healthz must not be starved while SSE cap is full.
                st, _, _ = self._req(port, "GET", "/healthz", include_token=False)
                self.assertEqual(st, 200)
                st, _, body = self._req(
                    port, "POST", "/mcp",
                    {"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {}},
                    headers={"Mcp-Session-Id": sids[2]},
                )
                self.assertEqual(st, 200)
                self.assertTrue(json.loads(body)["result"]["ok"])

                # Deleting session 0 closes its SSE stream and releases a slot immediately.
                st, _, _ = self._req(port, "DELETE", "/mcp", headers={"Mcp-Session-Id": sids[0]})
                self.assertEqual(st, 200)
                c1.close()

                deadline = time.monotonic() + 3.0
                c4 = None
                while time.monotonic() < deadline:
                    c_try, r_try = open_sse(sids[2])
                    if r_try.status == 200:
                        c4 = c_try
                        conns.append(c4)
                        break
                    c_try.close()
                    time.sleep(0.05)
                self.assertIsNotNone(c4, "SSE slot was not released after session delete")

                # Abrupt client socket disconnect releases slot on next keepalive write.
                c2.close()
                deadline = time.monotonic() + 3.0
                c5 = None
                while time.monotonic() < deadline:
                    c_try, r_try = open_sse(sids[1])
                    if r_try.status == 200:
                        c5 = c_try
                        conns.append(c5)
                        break
                    c_try.close()
                    time.sleep(0.05)
                self.assertIsNotNone(c5, "SSE slot was not released after client disconnect")
        finally:
            for c in conns:
                try:
                    c.close()
                except Exception:
                    pass

    def test_iter_bounded_lines_chunking_and_oversized_handling(self):
        """_iter_bounded_lines bounds memory per line and handles multi-chunk and oversized input."""
        raw = b"ok1\n0123456789ABCDEF\nok2\n" + (b"Z" * 50) + b"\nlast"
        out = list(bridge._iter_bounded_lines(io.BytesIO(raw), max_bytes=10, chunk_size=7))
        self.assertEqual(
            out,
            [
                (b"ok1\n", False),
                (b"0123456789", True),
                (b"ok2\n", False),
                (b"ZZZZZZZZZZ", True),
                (b"last", False),
            ],
        )

    def test_oversized_stdio_line_terminates_runaway_child_and_recovers(self):
        """Oversized child stdout line kills runaway child, fails RPC promptly, and recovers."""
        sessions = bridge.SessionManager()
        worker = bridge.MCPChildWorker(0, sessions, cmd_resolver=_mock_cmd)
        self.addCleanup(worker.stop)

        with mock.patch.object(bridge, "MAX_STDIO_LINE_BYTES", 1024):
            proc, _ = worker.ensure_ready()
            old_pid = proc.pid

            # Oversized stderr line is truncated/drained without killing the healthy worker.
            resp_err = worker.request(
                {"jsonrpc": "2.0", "id": 1, "method": "oversized_stderr", "params": {"size": 4096}},
                timeout=5.0,
            )
            self.assertTrue(resp_err["result"]["ok"])
            self.assertTrue(worker.is_alive())

            # Oversized stdout line terminates the runaway child and fails the pending RPC.
            t0 = time.monotonic()
            resp = worker.request(
                {"jsonrpc": "2.0", "id": 2, "method": "oversized_stdout", "params": {"size": 4096}},
                timeout=5.0,
            )
            self.assertLess(time.monotonic() - t0, 3.0)
            self.assertEqual(resp["error"]["code"], -32002)
            self.assertIn("exceeded", resp["error"]["message"])

            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline and worker._proc is not None:
                time.sleep(0.05)
            self.assertIsNone(worker._proc)

            # Next request respawns a fresh worker and succeeds.
            resp2 = worker.request(
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {}},
                timeout=5.0,
            )
            self.assertTrue(resp2["result"]["ok"])
            self.assertNotEqual(resp2["result"]["pid"], old_pid)

    def test_jsonrpc_batch_size_limit_enforced(self):
        """POST /mcp rejects JSON-RPC batches exceeding MAX_BATCH_SIZE with 400 and -32600."""
        srv, _, _ = self._start_bridge(pool_size=1)
        port = srv.server_address[1]
        st, hdrs, _ = self._req(port, "POST", "/mcp", {
            "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {},
        })
        self.assertEqual(st, 200)
        sid = hdrs["mcp-session-id"]

        with mock.patch.object(bridge, "MAX_BATCH_SIZE", 3):
            ok_batch = [{"jsonrpc": "2.0", "id": i, "method": "ping"} for i in range(3)]
            st, _, body = self._req(port, "POST", "/mcp", ok_batch, headers={"Mcp-Session-Id": sid})
            self.assertEqual(st, 200)
            parsed = json.loads(body)
            self.assertEqual(len(parsed), 3)

            too_big = [{"jsonrpc": "2.0", "id": i, "method": "ping"} for i in range(4)]
            st, _, body = self._req(port, "POST", "/mcp", too_big, headers={"Mcp-Session-Id": sid})
            self.assertEqual(st, 400)
            parsed = json.loads(body)
            self.assertEqual(parsed["error"]["code"], -32600)
            self.assertIn("Batch size exceeds maximum", parsed["error"]["message"])

    def test_stdin_flush_race_when_child_exits_returns_jsonrpc_error(self):
        """Race: _stdout_loop closing pipes before stdin.flush() returns -32002 instead of raising."""
        sessions = bridge.SessionManager()
        worker = bridge.MCPChildWorker(0, sessions, cmd_resolver=_mock_cmd)
        self.addCleanup(worker.stop)
        proc, _ = worker.ensure_ready()
        real_stdin = proc.stdin

        class DelayedFlushStdin:
            def write(self, data):
                return real_stdin.write(data)

            def flush(self):
                # Wait until the crashed child exits and _stdout_loop closes real_stdin.
                deadline = time.monotonic() + 3.0
                while time.monotonic() < deadline and not real_stdin.closed:
                    time.sleep(0.01)
                return real_stdin.flush()

            def close(self):
                return real_stdin.close()

        proc.stdin = DelayedFlushStdin()
        resp = worker.request({"jsonrpc": "2.0", "id": 1, "method": "crash"}, timeout=5.0)
        self.assertEqual(resp["error"]["code"], -32002)
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline and worker._proc is not None:
            time.sleep(0.05)
        self.assertIsNone(worker._proc)


class PoolRegistryMultiServerTests(unittest.TestCase):
    BRIDGE_TOKEN = "unit-test-multi-bridge-token-987654"

    def _start_registry_bridge(self, configs, default_server=None, bridge_token=None):
        pool_reg = bridge.PoolRegistry(configs=configs, default_server=default_server)
        tok = self.BRIDGE_TOKEN if bridge_token is None else bridge_token
        srv = bridge.BridgeServer(
            ("127.0.0.1", 0),
            bridge.BridgeHandler,
            bridge_token=tok,
            registry=pool_reg,
        )
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        t.start()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close(), pool_reg.stop_all()))
        return srv, pool_reg

    def _req(self, port, method, path, body=None, headers=None, include_token=True):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        hdrs = dict(headers or {})
        if include_token and "X-Bridge-Token" not in hdrs:
            hdrs["X-Bridge-Token"] = self.BRIDGE_TOKEN
        raw = None
        if body is not None:
            raw = body if isinstance(body, bytes) else json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        conn.request(method, path, body=raw, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        out_hdrs = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        return resp.status, out_hdrs, data

    def _init_session(self, port, path):
        st, hdrs, body = self._req(
            port,
            "POST",
            path,
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        )
        return st, hdrs, json.loads(body.decode("utf-8"))

    def test_routing_mcp_id_default_and_404_for_unknown_malformed_disabled(self):
        configs = {
            "server-a": {"command": _mock_cmd(), "env": {"SRV_NAME": "alpha"}, "pool_size": 1},
            "server-b": {"command": _mock_cmd(), "env": {"SRV_NAME": "beta"}, "pool_size": 1},
            "disabled-srv": {"command": _mock_cmd(), "enabled": False, "pool_size": 1},
        }
        srv, _ = self._start_registry_bridge(configs, default_server="server-a")
        port = srv.server_address[1]

        # Bare /mcp routes to default server (server-a)
        st, hdrs, _ = self._init_session(port, "/mcp")
        self.assertEqual(st, 200)
        sid_default = hdrs["mcp-session-id"]
        st, _, body = self._req(
            port, "POST", "/mcp",
            {"jsonrpc": "2.0", "id": 2, "method": "env", "params": {}},
            headers={"Mcp-Session-Id": sid_default},
        )
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(body)["result"]["env"]["SRV_NAME"], "alpha")

        # /mcp/server-b routes to server-b
        st, hdrs, _ = self._init_session(port, "/mcp/server-b")
        self.assertEqual(st, 200)
        sid_b = hdrs["mcp-session-id"]
        st, _, body = self._req(
            port, "POST", "/mcp/server-b",
            {"jsonrpc": "2.0", "id": 3, "method": "env", "params": {}},
            headers={"Mcp-Session-Id": sid_b},
        )
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(body)["result"]["env"]["SRV_NAME"], "beta")

        # DELETE /mcp/server-b closes only server-b's session
        st, _, _ = self._req(port, "DELETE", "/mcp/server-b", headers={"Mcp-Session-Id": sid_b})
        self.assertEqual(st, 200)
        st, _, body = self._req(
            port, "POST", "/mcp/server-b",
            {"jsonrpc": "2.0", "id": 4, "method": "ping"},
            headers={"Mcp-Session-Id": sid_b},
        )
        self.assertEqual(st, 404)
        self.assertEqual(json.loads(body)["error"]["code"], -32001)

        # Unknown, malformed, reserved, and disabled IDs return 404 {"error":"not_found"} across POST/GET/DELETE
        bad_paths = [
            "/mcp/unknown-srv",
            "/mcp/disabled-srv",
            "/mcp/",
            "/mcp/UPPERCASE",
            "/mcp/a/b",
            "/mcp/../etc",
            "/mcp/healthz",
            "/mcp/bad%20id",
        ]
        for bad_path in bad_paths:
            for method in ("POST", "GET", "DELETE"):
                req_body = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}} if method == "POST" else None
                st, _, body = self._req(port, method, bad_path, body=req_body, headers={"Mcp-Session-Id": sid_default})
                self.assertEqual(st, 404, f"{method} {bad_path} expected 404, got {st}")
                parsed_err = json.loads(body)
                self.assertEqual(parsed_err["error"], "not_found")
                self.assertIn("detail", parsed_err)
                self.assertIn("hint", parsed_err)

    def test_lazy_instantiation_and_prewarm_behavior(self):
        configs = {
            f"srv-{i}": {"command": _mock_cmd(), "pool_size": 1, "idle_ttl": 60.0}
            for i in range(1, 6)
        }
        srv, pool_reg = self._start_registry_bridge(configs, default_server="srv-1")
        port = srv.server_address[1]

        # Initially zero pools instantiated and zero alive workers
        pool_reg.prewarm_configured()
        st, _, body = self._req(port, "GET", "/healthz", include_token=False)
        self.assertEqual(st, 200)
        health = json.loads(body)
        for i in range(1, 6):
            s = health["servers"][f"srv-{i}"]
            self.assertFalse(s["instantiated"])
            self.assertEqual(s["alive_workers"], 0)

        # Initialize only srv-3 -> only srv-3 spawns a worker
        st, _, _ = self._init_session(port, "/mcp/srv-3")
        self.assertEqual(st, 200)
        st, _, body = self._req(port, "GET", "/healthz", include_token=False)
        health = json.loads(body)
        self.assertTrue(health["servers"]["srv-3"]["instantiated"])
        self.assertEqual(health["servers"]["srv-3"]["alive_workers"], 1)
        for i in (1, 2, 4, 5):
            self.assertFalse(health["servers"][f"srv-{i}"]["instantiated"])
            self.assertEqual(health["servers"][f"srv-{i}"]["alive_workers"], 0)

        # Explicitly prewarmed server spawns slot 0 on prewarm_configured()
        prewarm_reg = bridge.PoolRegistry(
            configs={
                "warm": {"command": _mock_cmd(), "pool_size": 1, "prewarm": True},
                "cold": {"command": _mock_cmd(), "pool_size": 1, "prewarm": False},
            },
            default_server="warm",
        )
        self.addCleanup(prewarm_reg.stop_all)
        prewarm_reg.prewarm_configured()
        h = prewarm_reg.health_stats()
        self.assertEqual(h["servers"]["warm"]["alive_workers"], 1)
        self.assertEqual(h["servers"]["cold"]["alive_workers"], 0)
        self.assertFalse(h["servers"]["cold"]["instantiated"])

    def test_idle_reaping_of_lazy_server_including_slot0_and_respawn(self):
        configs = {
            "lazy-srv": {"command": _mock_cmd(), "pool_size": 1, "idle_ttl": 0.25, "prewarm": False},
            "warm-srv": {"command": _mock_cmd(), "pool_size": 1, "idle_ttl": 0.25, "prewarm": True},
        }
        srv, pool_reg = self._start_registry_bridge(configs, default_server="lazy-srv")
        port = srv.server_address[1]

        st, hdrs_lazy, _ = self._init_session(port, "/mcp/lazy-srv")
        self.assertEqual(st, 200)
        sid_lazy = hdrs_lazy["mcp-session-id"]
        st, _, body = self._req(
            port, "POST", "/mcp/lazy-srv",
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {}},
            headers={"Mcp-Session-Id": sid_lazy},
        )
        self.assertEqual(st, 200)
        pid1 = json.loads(body)["result"]["pid"]

        st, _, _ = self._init_session(port, "/mcp/warm-srv")
        self.assertEqual(st, 200)

        # Wait for lazy-srv slot 0 to be reaped after idle_ttl
        deadline = time.monotonic() + 5.0
        reaped = False
        while time.monotonic() < deadline:
            st_lazy = pool_reg.server_health_stats("lazy-srv")
            if st_lazy["alive_workers"] == 0 and st_lazy["reaps"] >= 1:
                reaped = True
                break
            time.sleep(0.05)
        self.assertTrue(reaped, "lazy server slot 0 was not reaped after idle_ttl")
        # Prewarmed server slot 0 stays alive
        self.assertEqual(pool_reg.server_health_stats("warm-srv")["alive_workers"], 1)

        # Subsequent request on the existing lazy session transparently respawns slot 0
        st, _, body = self._req(
            port, "POST", "/mcp/lazy-srv",
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {}},
            headers={"Mcp-Session-Id": sid_lazy},
        )
        self.assertEqual(st, 200)
        pid2 = json.loads(body)["result"]["pid"]
        self.assertNotEqual(pid1, pid2)

    def test_per_server_env_sanitization_cwd_and_timeouts(self):
        with tempfile.TemporaryDirectory() as dir_a, tempfile.TemporaryDirectory() as dir_b:
            configs = {
                "server-a": {
                    "command": _mock_cmd(),
                    "env": {
                        "SERVER_TAG": "alpha",
                        "MCP_BRIDGE_TOKEN": "attempted-override-secret",
                        "MCP_OWNER_CODE": "attempted-owner-leak",
                    },
                    "cwd": dir_a,
                    "pool_size": 1,
                    "rpc_timeout": 0.3,
                    "init_timeout": 5.0,
                },
                "server-b": {
                    "command": _mock_cmd(delay_init=3.0),
                    "env": {"SERVER_TAG": "beta"},
                    "cwd": dir_b,
                    "pool_size": 1,
                    "init_timeout": 0.3,
                },
            }
            with mock.patch.dict(
                os.environ,
                {
                    "MCP_BRIDGE_TOKEN": "host-bridge-secret",
                    "MCP_OWNER_CODE": "host-owner-secret",
                    "MCP_REGISTRY_FILE": "/tmp/should-not-leak.json",
                    "SAFE_HOST_VAR": "visible-to-child",
                },
                clear=False,
            ):
                srv, pool_reg = self._start_registry_bridge(configs, default_server="server-a")
                port = srv.server_address[1]
                try:
                    st, hdrs_a, _ = self._init_session(port, "/mcp/server-a")
                    self.assertEqual(st, 200)
                    sid_a = hdrs_a["mcp-session-id"]

                    # Check env sanitization + per-server env merge
                    st, _, body = self._req(
                        port, "POST", "/mcp/server-a",
                        {"jsonrpc": "2.0", "id": 2, "method": "env", "params": {}},
                        headers={"Mcp-Session-Id": sid_a},
                    )
                    self.assertEqual(st, 200)
                    child_env = json.loads(body)["result"]["env"]
                    self.assertEqual(child_env.get("SERVER_TAG"), "alpha")
                    self.assertEqual(child_env.get("SAFE_HOST_VAR"), "visible-to-child")
                    self.assertNotIn("MCP_BRIDGE_TOKEN", child_env)
                    self.assertNotIn("MCP_OWNER_CODE", child_env)
                    self.assertNotIn("MCP_REGISTRY_FILE", child_env)

                    # Check per-server cwd (samefile handles Windows 8.3 short paths & case)
                    st, _, body = self._req(
                        port, "POST", "/mcp/server-a",
                        {"jsonrpc": "2.0", "id": 3, "method": "cwd", "params": {}},
                        headers={"Mcp-Session-Id": sid_a},
                    )
                    self.assertEqual(st, 200)
                    self.assertTrue(os.path.samefile(json.loads(body)["result"]["cwd"], dir_a))

                    # Check per-server rpc_timeout
                    t0 = time.monotonic()
                    st, _, body = self._req(
                        port, "POST", "/mcp/server-a",
                        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"sleep": 3.0}},
                        headers={"Mcp-Session-Id": sid_a},
                    )
                    self.assertEqual(st, 200)
                    self.assertLess(time.monotonic() - t0, 2.5)
                    self.assertEqual(json.loads(body)["error"]["code"], -32003)

                    # Check per-server init_timeout on server-b
                    t0 = time.monotonic()
                    st, _, parsed = self._init_session(port, "/mcp/server-b")
                    self.assertEqual(st, 502)
                    self.assertLess(time.monotonic() - t0, 2.5)
                    self.assertEqual(parsed["error"]["code"], -32002)
                finally:
                    # Stop all child processes before TemporaryDirectory removes dir_a/dir_b (Windows locks cwd).
                    srv.shutdown()
                    srv.server_close()
                    pool_reg.stop_all()

    def test_session_and_sse_isolation_across_servers(self):
        configs = {
            "server-a": {"command": _mock_cmd(), "pool_size": 1},
            "server-b": {"command": _mock_cmd(), "pool_size": 1},
        }
        srv, _ = self._start_registry_bridge(configs, default_server="server-b")
        port = srv.server_address[1]

        st, hdrs_a, _ = self._init_session(port, "/mcp/server-a")
        self.assertEqual(st, 200)
        sid_a = hdrs_a["mcp-session-id"]

        st, hdrs_b, _ = self._init_session(port, "/mcp/server-b")
        self.assertEqual(st, 200)
        sid_b = hdrs_b["mcp-session-id"]

        # Cross-server session IDs return 404 (-32001) on POST, GET, DELETE
        for target_path in ("/mcp/server-b", "/mcp"):
            st, _, body = self._req(
                port, "POST", target_path,
                {"jsonrpc": "2.0", "id": 10, "method": "ping"},
                headers={"Mcp-Session-Id": sid_a},
            )
            self.assertEqual(st, 404)
            self.assertEqual(json.loads(body)["error"]["code"], -32001)

            st, _, body = self._req(
                port, "GET", target_path,
                headers={"Mcp-Session-Id": sid_a, "Accept": "text/event-stream"},
            )
            self.assertEqual(st, 404)
            self.assertEqual(json.loads(body)["error"]["code"], -32001)

            st, _, body = self._req(
                port, "DELETE", target_path,
                headers={"Mcp-Session-Id": sid_a},
            )
            self.assertEqual(st, 404)
            self.assertEqual(json.loads(body)["error"]["code"], -32001)

        # SSE notifications stay strictly isolated per server
        conn_a = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
        conn_b = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
        try:
            conn_a.request("GET", "/mcp/server-a", headers={
                "X-Bridge-Token": self.BRIDGE_TOKEN,
                "Mcp-Session-Id": sid_a,
                "Accept": "text/event-stream",
            })
            resp_a = conn_a.getresponse()
            self.assertEqual(resp_a.status, 200)
            self.assertEqual(resp_a.fp.readline(), b": connected\n")
            self.assertEqual(resp_a.fp.readline(), b"\n")

            conn_b.request("GET", "/mcp/server-b", headers={
                "X-Bridge-Token": self.BRIDGE_TOKEN,
                "Mcp-Session-Id": sid_b,
                "Accept": "text/event-stream",
            })
            resp_b = conn_b.getresponse()
            self.assertEqual(resp_b.status, 200)
            self.assertEqual(resp_b.fp.readline(), b": connected\n")
            self.assertEqual(resp_b.fp.readline(), b"\n")

            # Emit distinct notifications on each server
            st, _, _ = self._req(
                port, "POST", "/mcp/server-a",
                {"jsonrpc": "2.0", "id": 20, "method": "emit_custom", "params": {"data": "only-for-a"}},
                headers={"Mcp-Session-Id": sid_a},
            )
            self.assertEqual(st, 200)
            st, _, _ = self._req(
                port, "POST", "/mcp/server-b",
                {"jsonrpc": "2.0", "id": 21, "method": "emit_custom", "params": {"data": "only-for-b"}},
                headers={"Mcp-Session-Id": sid_b},
            )
            self.assertEqual(st, 200)

            def read_event(resp):
                chunks = b""
                deadline = time.monotonic() + 3.0
                while time.monotonic() < deadline and b"data:" not in chunks:
                    line = resp.fp.readline()
                    if not line:
                        break
                    chunks += line
                return chunks.decode("utf-8", errors="replace")

            ev_a = read_event(resp_a)
            ev_b = read_event(resp_b)
            self.assertIn("only-for-a", ev_a)
            self.assertNotIn("only-for-b", ev_a)
            self.assertIn("only-for-b", ev_b)
            self.assertNotIn("only-for-a", ev_b)
        finally:
            conn_a.close()
            conn_b.close()

    def test_crash_and_stall_isolation_between_servers(self):
        configs = {
            "server-a": {"command": _mock_cmd(), "pool_size": 1},
            "server-b": {"command": _mock_cmd(), "pool_size": 1},
        }
        srv, _ = self._start_registry_bridge(configs, default_server="server-a")
        port = srv.server_address[1]

        _, hdrs_a, _ = self._init_session(port, "/mcp/server-a")
        sid_a = hdrs_a["mcp-session-id"]
        _, hdrs_b, _ = self._init_session(port, "/mcp/server-b")
        sid_b = hdrs_b["mcp-session-id"]

        st, _, body = self._req(
            port, "POST", "/mcp/server-b",
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {}},
            headers={"Mcp-Session-Id": sid_b},
        )
        self.assertEqual(st, 200)
        pid_b_before = json.loads(body)["result"]["pid"]

        # Slow call on server-a must not block concurrent fast call on server-b
        slow_done = []

        def slow_a():
            slow_done.append(
                self._req(
                    port, "POST", "/mcp/server-a",
                    {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"sleep": 1.5}},
                    headers={"Mcp-Session-Id": sid_a},
                )
            )

        t = threading.Thread(target=slow_a)
        t.start()
        time.sleep(0.05)
        t0 = time.monotonic()
        st, _, body = self._req(
            port, "POST", "/mcp/server-b",
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {}},
            headers={"Mcp-Session-Id": sid_b},
        )
        elapsed_b = time.monotonic() - t0
        self.assertEqual(st, 200)
        self.assertLess(elapsed_b, 1.0)
        self.assertEqual(json.loads(body)["result"]["pid"], pid_b_before)
        t.join(timeout=5)
        self.assertEqual(slow_done[0][0], 200)

        # Crashing server-a leaves server-b healthy and unaffected
        st, _, body = self._req(
            port, "POST", "/mcp/server-a",
            {"jsonrpc": "2.0", "id": 4, "method": "crash"},
            headers={"Mcp-Session-Id": sid_a},
        )
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(body)["error"]["code"], -32002)

        st, _, body = self._req(
            port, "POST", "/mcp/server-b",
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {}},
            headers={"Mcp-Session-Id": sid_b},
        )
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(body)["result"]["pid"], pid_b_before)

    def test_worker_logs_prefixed_with_mcp_id_and_slot_id_without_env_leak(self):
        sessions = bridge.SessionManager(mcp_id="github")
        worker = bridge.MCPChildWorker(
            2,
            sessions,
            cmd_resolver=_mock_cmd,
            mcp_id="github",
            env={"GITHUB_SECRET_TOKEN": "ghp_super_secret_value_12345"},
        )
        self.addCleanup(worker.stop)

        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            worker.ensure_ready()
            worker.request({"jsonrpc": "2.0", "id": 1, "method": "noisy_stdout"})
            worker.request({"jsonrpc": "2.0", "id": 2, "method": "noisy_stderr"})
            time.sleep(0.1)
            worker.stop()
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline and "child process exited" not in buf.getvalue():
                time.sleep(0.05)

        logs = buf.getvalue()
        self.assertIn("mcp[github] worker[2] starting MCP child:", logs)
        self.assertIn("mcp[github] worker[2] ready", logs)
        self.assertIn("mcp[github] worker[2] child stdout (non-json): plain non-json banner", logs)
        self.assertIn("mcp[github] worker[2] child stdout (bad json): {bad json line", logs)
        self.assertIn("mcp[github] worker[2] child stderr: diagnostic stderr line", logs)
        self.assertIn("mcp[github] worker[2] child process exited", logs)
        self.assertNotIn("ghp_super_secret_value_12345", logs)

    def test_healthz_and_healthz_by_id_backward_compat_and_no_secret_leak(self):
        configs = {
            "default-srv": {
                "command": _mock_cmd(),
                "env": {"SECRET_ONE": "top-secret-alpha-111"},
                "pool_size": 2,
            },
            "extra-srv": {
                "command": _mock_cmd(),
                "env": {"SECRET_TWO": "top-secret-beta-222"},
                "pool_size": 1,
            },
            "off-srv": {
                "command": _mock_cmd(),
                "enabled": False,
                "pool_size": 1,
            },
        }
        srv, _ = self._start_registry_bridge(configs, default_server="default-srv")
        port = srv.server_address[1]

        st, _, raw = self._req(port, "GET", "/healthz", include_token=False)
        self.assertEqual(st, 200)
        text = raw.decode("utf-8")
        self.assertNotIn("top-secret-alpha-111", text)
        self.assertNotIn("top-secret-beta-222", text)
        data = json.loads(text)

        # Legacy top-level fields preserved
        for key in (
            "ok", "child_pid", "child_alive", "initialized", "pool_size",
            "alive_workers", "in_flight", "active_sessions", "total_requests",
            "restarts", "reaps", "workers", "default_server", "servers",
        ):
            self.assertIn(key, data)
        self.assertTrue(data["ok"])
        self.assertEqual(data["default_server"], "default-srv")
        self.assertEqual(set(data["servers"].keys()), {"default-srv", "extra-srv", "off-srv"})
        self.assertEqual(data["servers"]["extra-srv"]["state"], "idle")
        self.assertFalse(data["servers"]["extra-srv"]["instantiated"])
        self.assertEqual(data["servers"]["off-srv"]["state"], "disabled")

        # GET /healthz/<id>
        st, _, raw_extra = self._req(port, "GET", "/healthz/extra-srv", include_token=False)
        self.assertEqual(st, 200)
        self.assertNotIn("top-secret-beta-222", raw_extra.decode("utf-8"))
        extra_data = json.loads(raw_extra)
        self.assertEqual(extra_data["mcp_id"], "extra-srv")
        self.assertFalse(extra_data["instantiated"])

        # Unknown and malformed /healthz/<id> return 404
        for bad in ("/healthz/unknown", "/healthz/BAD_ID", "/healthz/../etc", "/healthz/a/b"):
            st, _, body = self._req(port, "GET", bad, include_token=False)
            self.assertEqual(st, 404)
            parsed_err = json.loads(body)
            self.assertEqual(parsed_err["error"], "not_found")
            self.assertIn("detail", parsed_err)
            self.assertIn("hint", parsed_err)

    def test_reload_removes_deleted_restarts_modified_keeps_unchanged(self):
        configs_v1 = {
            "keep-srv": {"command": _mock_cmd(), "env": {"VER": "1"}, "pool_size": 1},
            "modify-srv": {"command": _mock_cmd(), "env": {"VER": "1"}, "pool_size": 1},
            "remove-srv": {"command": _mock_cmd(), "env": {"VER": "1"}, "pool_size": 1},
        }
        srv, pool_reg = self._start_registry_bridge(configs_v1, default_server="keep-srv")
        port = srv.server_address[1]

        _, hdrs_keep, _ = self._init_session(port, "/mcp/keep-srv")
        sid_keep = hdrs_keep["mcp-session-id"]
        _, hdrs_mod, _ = self._init_session(port, "/mcp/modify-srv")
        sid_mod = hdrs_mod["mcp-session-id"]
        _, hdrs_rem, _ = self._init_session(port, "/mcp/remove-srv")
        sid_rem = hdrs_rem["mcp-session-id"]

        st, _, body = self._req(
            port, "POST", "/mcp/keep-srv",
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {}},
            headers={"Mcp-Session-Id": sid_keep},
        )
        self.assertEqual(st, 200)
        keep_pid_before = json.loads(body)["result"]["pid"]

        # Reload: keep keep-srv identical, modify modify-srv env, remove remove-srv, add added-srv
        configs_v2 = {
            "keep-srv": {"command": _mock_cmd(), "env": {"VER": "1"}, "pool_size": 1},
            "modify-srv": {"command": _mock_cmd(), "env": {"VER": "2"}, "pool_size": 1},
            "added-srv": {"command": _mock_cmd(), "env": {"VER": "new"}, "pool_size": 1},
        }
        pool_reg.reload(configs_v2, default_server="keep-srv")

        # Unchanged server keeps session and worker PID alive
        st, _, body = self._req(
            port, "POST", "/mcp/keep-srv",
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {}},
            headers={"Mcp-Session-Id": sid_keep},
        )
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(body)["result"]["pid"], keep_pid_before)

        # Modified server closed old session and spawns fresh worker with updated env
        st, _, body = self._req(
            port, "POST", "/mcp/modify-srv",
            {"jsonrpc": "2.0", "id": 3, "method": "ping"},
            headers={"Mcp-Session-Id": sid_mod},
        )
        self.assertEqual(st, 404)
        self.assertEqual(json.loads(body)["error"]["code"], -32001)

        st, hdrs_mod2, _ = self._init_session(port, "/mcp/modify-srv")
        self.assertEqual(st, 200)
        st, _, body = self._req(
            port, "POST", "/mcp/modify-srv",
            {"jsonrpc": "2.0", "id": 4, "method": "env", "params": {}},
            headers={"Mcp-Session-Id": hdrs_mod2["mcp-session-id"]},
        )
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(body)["result"]["env"]["VER"], "2")

        # Removed server returns 404 not_found
        st, _, body = self._req(
            port, "POST", "/mcp/remove-srv",
            {"jsonrpc": "2.0", "id": 5, "method": "ping"},
            headers={"Mcp-Session-Id": sid_rem},
        )
        self.assertEqual(st, 404)
        parsed_err = json.loads(body)
        self.assertEqual(parsed_err["error"], "not_found")
        self.assertIn("detail", parsed_err)
        self.assertIn("hint", parsed_err)

        # Newly added server instantiates lazily
        self.assertFalse(pool_reg.server_health_stats("added-srv")["instantiated"])
        st, hdrs_add, _ = self._init_session(port, "/mcp/added-srv")
        self.assertEqual(st, 200)
        st, _, body = self._req(
            port, "POST", "/mcp/added-srv",
            {"jsonrpc": "2.0", "id": 6, "method": "env", "params": {}},
            headers={"Mcp-Session-Id": hdrs_add["mcp-session-id"]},
        )
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(body)["result"]["env"]["VER"], "new")

        # Invalid reload fails atomically without disturbing existing servers
        with self.assertRaises(ValueError):
            pool_reg.reload({"BAD_UPPER": {"command": _mock_cmd()}})
        st, _, body = self._req(
            port, "POST", "/mcp/keep-srv",
            {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {}},
            headers={"Mcp-Session-Id": sid_keep},
        )
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(body)["result"]["pid"], keep_pid_before)

    def test_pool_registry_from_registry_file_and_legacy_fallback(self):
        with tempfile.TemporaryDirectory() as td:
            reg_path = os.path.join(td, "mcp_servers.json")
            cmd = _mock_cmd()
            registry.save_registry(
                {
                    "version": 1,
                    "default_server": "alpha",
                    "servers": {
                        "alpha": {
                            "command": cmd[0],
                            "args": list(cmd[1:]),
                            "env": {"WHO": "alpha"},
                            "pool": {"pool_size": 2, "idle_ttl": 30},
                        },
                        "beta": {
                            "command": cmd[0],
                            "args": list(cmd[1:]),
                            "env": {"WHO": "beta"},
                            "pool": {"pool_size": 1, "idle_ttl": 10},
                        },
                    },
                },
                path=reg_path,
            )
            pool_reg = bridge.PoolRegistry.from_registry(path=reg_path)
            self.addCleanup(pool_reg.stop_all)
            self.assertEqual(pool_reg.default_server, "alpha")
            self.assertEqual(set(pool_reg.server_ids()), {"alpha", "beta"})
            # Non-synthetic registry servers are lazy by default
            pool_reg.prewarm_configured()
            self.assertEqual(pool_reg.health_stats()["servers"]["alpha"]["alive_workers"], 0)
            self.assertEqual(pool_reg.health_stats()["servers"]["beta"]["alive_workers"], 0)

            # Missing registry file synthesizes legacy default server with prewarm=True
            missing_path = os.path.join(td, "does_not_exist.json")
            legacy_reg = bridge.PoolRegistry.from_registry(
                path=missing_path,
                env={"MCP_CHILD_CMD": f'"{sys.executable}" -u -c pass'},
            )
            self.addCleanup(legacy_reg.stop_all)
            self.assertEqual(legacy_reg.default_server, "default")
            self.assertTrue(legacy_reg._configs["default"].prewarm)
            self.assertTrue(legacy_reg._configs["default"].synthetic)

    def test_enriched_worker_stats_and_masked_session_snapshot_in_healthz(self):
        """Wave 3A-1: Worker stats and masked SessionManager.snapshot() appear in /healthz and /healthz/<id>."""
        sessions = bridge.SessionManager(mcp_id="obs")
        worker = bridge.MCPChildWorker(0, sessions, cmd_resolver=_mock_cmd, mcp_id="obs")
        self.addCleanup(worker.stop)

        # Before initialization
        st0 = worker.stats()
        self.assertEqual(st0["active_streams"], 0)
        self.assertEqual(st0["pending_inits"], 0)
        self.assertIsNone(st0["last_rpc_age_s"])
        self.assertIsNone(st0["server_info"])
        self.assertIsNone(st0["protocol_version"])

        worker.begin_init()
        try:
            self.assertEqual(worker.stats()["pending_inits"], 1)
            worker.ensure_ready()
        finally:
            worker.end_init()

        worker.begin_stream()
        try:
            st1 = worker.stats()
            self.assertTrue(st1["alive"])
            self.assertTrue(st1["initialized"])
            self.assertEqual(st1["active_streams"], 1)
            self.assertEqual(st1["pending_inits"], 0)
            self.assertIsInstance(st1["last_rpc_age_s"], float)
            self.assertGreaterEqual(st1["last_rpc_age_s"], 0.0)
            self.assertEqual(st1["server_info"], {"name": "mock-mcp", "version": "1.0"})
            self.assertEqual(st1["protocol_version"], "2025-03-26")
        finally:
            worker.end_stream()
        self.assertEqual(worker.stats()["active_streams"], 0)

        # SessionManager.snapshot() masks raw session tokens
        raw_sid = sessions.create(worker_id=0)
        q = bridge._SSEStream(maxsize=4)
        self.assertTrue(sessions.add_sse_queue(raw_sid, q))
        snap = sessions.snapshot()
        self.assertEqual(len(snap), 1)
        item = snap[0]
        self.assertNotEqual(item["session_id"], raw_sid)
        self.assertIn("...", item["session_id"])
        self.assertTrue(item["session_id"].startswith(raw_sid[:6]))
        self.assertTrue(item["session_id"].endswith(raw_sid[-4:]))
        self.assertEqual(item["worker_id"], 0)
        self.assertIsInstance(item["age_s"], float)
        self.assertIsInstance(item["idle_s"], float)
        self.assertEqual(item["sse_queues"], 1)

        # End-to-end check on GET /healthz and GET /healthz/<id>
        configs = {
            "alpha": {"command": _mock_cmd(), "pool_size": 1},
            "beta": {"command": _mock_cmd(), "pool_size": 1},
        }
        srv, _ = self._start_registry_bridge(configs, default_server="alpha")
        port = srv.server_address[1]
        st, hdrs, _ = self._init_session(port, "/mcp/alpha")
        self.assertEqual(st, 200)
        sid_alpha = hdrs["mcp-session-id"]

        for endpoint in ("/healthz", "/healthz/alpha"):
            st, _, raw = self._req(port, "GET", endpoint, include_token=False)
            self.assertEqual(st, 200)
            text = raw.decode("utf-8")
            self.assertNotIn(sid_alpha, text)
            data = json.loads(text)
            target = data["servers"]["alpha"] if endpoint == "/healthz" else data
            self.assertEqual(len(target["workers"]), 1)
            w = target["workers"][0]
            self.assertEqual(w["server_info"], {"name": "mock-mcp", "version": "1.0"})
            self.assertEqual(w["protocol_version"], "2025-03-26")
            self.assertEqual(w["active_streams"], 0)
            self.assertEqual(w["pending_inits"], 0)
            self.assertIsInstance(w["last_rpc_age_s"], float)
            self.assertEqual(len(target["sessions"]), 1)
            s = target["sessions"][0]
            self.assertIn("...", s["session_id"])
            self.assertNotEqual(s["session_id"], sid_alpha)
            self.assertEqual(s["worker_id"], 0)
            self.assertEqual(s["sse_queues"], 0)
            self.assertIsInstance(s["age_s"], float)
            self.assertIsInstance(s["idle_s"], float)

    def test_log_redaction_control_escaping_ring_buffer_and_internal_logs(self):
        """Wave 3A-1: Secret redaction, control-char escaping, ring eviction, and /internal/logs polling."""
        # 1. Direct _log redaction and control-character escaping
        iso_buf = bridge.LogRingBuffer(max_entries=5, max_chars=256)
        with mock.patch.object(bridge, "_LOG_BUFFER", iso_buf), mock.patch("sys.stdout", io.StringIO()) as out:
            bridge._log(
                "auth Authorization: Bearer tok_auth_111 "
                "X-Bridge-Token: tok_bridge_222 "
                "Cookie: sid=cook_333; theme=dark, "
                "bearer tok_bare_444 "
                "token=tok_kv_555 secret=sec_kv_666 code=code_kv_777\r\n"
                "\x1b[31mFAKE_INJECTED_LINE\x1b[0m\x00"
            )
            printed = out.getvalue()

        for secret in (
            "tok_auth_111",
            "tok_bridge_222",
            "cook_333",
            "tok_bare_444",
            "tok_kv_555",
            "sec_kv_666",
            "code_kv_777",
        ):
            self.assertNotIn(secret, printed)
        self.assertIn("[REDACTED]", printed)
        # Only the single trailing newline from print() may exist; embedded CR/LF/ESC/NUL must be escaped.
        self.assertEqual(printed.count("\n"), 1)
        self.assertNotIn("\r", printed)
        self.assertNotIn("\x1b", printed)
        self.assertNotIn("\x00", printed)
        self.assertIn("\\r\\n", printed)
        self.assertIn("\\x1b[31m", printed)
        self.assertIn("\\x00", printed)

        # 2. Child stdout and stderr go through the same redaction & escaping
        sessions = bridge.SessionManager(mcp_id="sec-test")
        worker = bridge.MCPChildWorker(
            0,
            sessions,
            cmd_resolver=_mock_cmd,
            mcp_id="sec-test",
            env={"API_SECRET_KEY": "env_secret_should_never_log_999"},
        )
        self.addCleanup(worker.stop)
        with mock.patch.object(bridge, "_LOG_BUFFER", iso_buf), mock.patch("sys.stdout", io.StringIO()) as out:
            worker.ensure_ready()
            worker.request({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "log_payload",
                "params": {
                    "stdout": "banner bearer stdout_secret_aaa token=stdout_tok_bbb \x1b[33mwarn\r",
                    "stderr": "err Authorization: Bearer stderr_secret_ccc secret=stderr_sec_ddd code=stderr_code_eee \x1b[31mboom\x00",
                },
            })
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline and "child stderr:" not in out.getvalue():
                time.sleep(0.05)
            child_logs = out.getvalue()

        for secret in (
            "env_secret_should_never_log_999",
            "stdout_secret_aaa",
            "stdout_tok_bbb",
            "stderr_secret_ccc",
            "stderr_sec_ddd",
            "stderr_code_eee",
        ):
            self.assertNotIn(secret, child_logs)
        self.assertNotIn("\x1b", child_logs)
        self.assertNotIn("\x00", child_logs)
        self.assertIn("child stdout (non-json):", child_logs)
        self.assertIn("child stderr:", child_logs)

        # 3. Bounded ring buffer eviction and line length cap
        small_buf = bridge.LogRingBuffer(max_entries=3, max_chars=64)
        for i in range(1, 6):
            small_buf.append(f"entry-{i}-" + ("X" * 100), level="INFO")
        res_all = small_buf.query(after=0, limit=10)
        self.assertEqual([e["seq"] for e in res_all["entries"]], [3, 4, 5])
        self.assertEqual(res_all["next_seq"], 5)
        for entry in res_all["entries"]:
            self.assertEqual(entry["service"], "bridge")
            self.assertEqual(entry["level"], "INFO")
            self.assertTrue(entry["ts"].endswith("Z"))
            self.assertLessEqual(len(entry["message"]), 64)

        # 4. Cursor-based GET /internal/logs?after=...&limit=... polling
        pool_reg = bridge.PoolRegistry(
            configs={"alpha": {"command": _mock_cmd(), "pool_size": 1}},
            default_server="alpha",
        )
        srv = bridge.BridgeServer(
            ("127.0.0.1", 0),
            bridge.BridgeHandler,
            bridge_token=self.BRIDGE_TOKEN,
            registry=pool_reg,
            log_buffer=small_buf,
        )
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        t.start()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close(), pool_reg.stop_all()))
        port = srv.server_address[1]

        st, _, body = self._req(port, "GET", "/internal/logs?after=0&limit=2")
        self.assertEqual(st, 200)
        page1 = json.loads(body)
        self.assertEqual([e["seq"] for e in page1["entries"]], [3, 4])
        self.assertEqual(page1["next_seq"], 4)

        st, _, body = self._req(port, "GET", f"/internal/logs?after={page1['next_seq']}&limit=10")
        self.assertEqual(st, 200)
        page2 = json.loads(body)
        self.assertEqual([e["seq"] for e in page2["entries"]], [5])
        self.assertEqual(page2["next_seq"], 5)

        st, _, body = self._req(port, "GET", f"/internal/logs?after={page2['next_seq']}")
        self.assertEqual(st, 200)
        page3 = json.loads(body)
        self.assertEqual(page3["entries"], [])
        self.assertEqual(page3["next_seq"], 5)

        # Invalid query parameters return 400
        st, _, _ = self._req(port, "GET", "/internal/logs?after=bad")
        self.assertEqual(st, 400)
        st, _, _ = self._req(port, "GET", "/internal/logs?limit=0")
        self.assertEqual(st, 400)

    def test_internal_reload_endpoint_from_registry_file_and_invalid_handling(self):
        """Wave 3A-1: POST /internal/reload reloads mcp_servers.json cleanly and rejects invalid files with 400."""
        with tempfile.TemporaryDirectory() as td:
            reg_path = os.path.join(td, "mcp_servers.json")
            cmd = _mock_cmd()
            registry.save_registry(
                {
                    "version": 1,
                    "default_server": "keep-srv",
                    "servers": {
                        "keep-srv": {
                            "command": cmd[0],
                            "args": list(cmd[1:]),
                            "env": {"VER": "1"},
                            "pool": {"pool_size": 1, "idle_ttl": 60},
                        },
                        "mod-srv": {
                            "command": cmd[0],
                            "args": list(cmd[1:]),
                            "env": {"VER": "1"},
                            "pool": {"pool_size": 1, "idle_ttl": 60},
                        },
                        "del-srv": {
                            "command": cmd[0],
                            "args": list(cmd[1:]),
                            "env": {"VER": "1"},
                            "pool": {"pool_size": 1, "idle_ttl": 60},
                        },
                    },
                },
                path=reg_path,
            )
            pool_reg = bridge.PoolRegistry.from_registry(path=reg_path)
            srv = bridge.BridgeServer(
                ("127.0.0.1", 0),
                bridge.BridgeHandler,
                bridge_token=self.BRIDGE_TOKEN,
                registry=pool_reg,
            )
            t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            t.start()
            self.addCleanup(lambda: (srv.shutdown(), srv.server_close(), pool_reg.stop_all()))
            port = srv.server_address[1]

            # Start sessions on all 3 servers
            _, hdrs_keep, _ = self._init_session(port, "/mcp/keep-srv")
            sid_keep = hdrs_keep["mcp-session-id"]
            _, hdrs_mod, _ = self._init_session(port, "/mcp/mod-srv")
            sid_mod = hdrs_mod["mcp-session-id"]
            _, hdrs_del, _ = self._init_session(port, "/mcp/del-srv")
            sid_del = hdrs_del["mcp-session-id"]

            st, _, body = self._req(
                port, "POST", "/mcp/keep-srv",
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {}},
                headers={"Mcp-Session-Id": sid_keep},
            )
            self.assertEqual(st, 200)
            keep_pid_before = json.loads(body)["result"]["pid"]

            # Update mcp_servers.json: keep keep-srv, modify mod-srv, remove del-srv, add new-srv
            registry.save_registry(
                {
                    "version": 1,
                    "default_server": "keep-srv",
                    "servers": {
                        "keep-srv": {
                            "command": cmd[0],
                            "args": list(cmd[1:]),
                            "env": {"VER": "1"},
                            "pool": {"pool_size": 1, "idle_ttl": 60},
                        },
                        "mod-srv": {
                            "command": cmd[0],
                            "args": list(cmd[1:]),
                            "env": {"VER": "2"},
                            "pool": {"pool_size": 1, "idle_ttl": 60},
                        },
                        "new-srv": {
                            "command": cmd[0],
                            "args": list(cmd[1:]),
                            "env": {"VER": "new"},
                            "pool": {"pool_size": 1, "idle_ttl": 60},
                        },
                    },
                },
                path=reg_path,
            )

            st, _, body = self._req(port, "POST", "/internal/reload")
            self.assertEqual(st, 200)
            payload = json.loads(body)
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["default_server"], "keep-srv")
            self.assertEqual(set(payload["servers"]), {"keep-srv", "mod-srv", "new-srv"})

            # Unchanged server keeps session and worker PID alive
            st, _, body = self._req(
                port, "POST", "/mcp/keep-srv",
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {}},
                headers={"Mcp-Session-Id": sid_keep},
            )
            self.assertEqual(st, 200)
            self.assertEqual(json.loads(body)["result"]["pid"], keep_pid_before)

            # Modified server invalidated old session and serves updated env
            st, _, _ = self._req(
                port, "POST", "/mcp/mod-srv",
                {"jsonrpc": "2.0", "id": 3, "method": "ping"},
                headers={"Mcp-Session-Id": sid_mod},
            )
            self.assertEqual(st, 404)
            st, hdrs_mod2, _ = self._init_session(port, "/mcp/mod-srv")
            self.assertEqual(st, 200)
            st, _, body = self._req(
                port, "POST", "/mcp/mod-srv",
                {"jsonrpc": "2.0", "id": 4, "method": "env", "params": {}},
                headers={"Mcp-Session-Id": hdrs_mod2["mcp-session-id"]},
            )
            self.assertEqual(st, 200)
            self.assertEqual(json.loads(body)["result"]["env"]["VER"], "2")

            # Removed server returns 404
            st, _, _ = self._req(
                port, "POST", "/mcp/del-srv",
                {"jsonrpc": "2.0", "id": 5, "method": "ping"},
                headers={"Mcp-Session-Id": sid_del},
            )
            self.assertEqual(st, 404)

            # Added server works
            st, hdrs_new, _ = self._init_session(port, "/mcp/new-srv")
            self.assertEqual(st, 200)
            st, _, body = self._req(
                port, "POST", "/mcp/new-srv",
                {"jsonrpc": "2.0", "id": 6, "method": "env", "params": {}},
                headers={"Mcp-Session-Id": hdrs_new["mcp-session-id"]},
            )
            self.assertEqual(st, 200)
            self.assertEqual(json.loads(body)["result"]["env"]["VER"], "new")

            # Corrupt registry file returns HTTP 400 {"error": "..."} and keeps existing servers alive
            with open(reg_path, "w", encoding="utf-8") as f:
                f.write("{not valid json")
            st, _, body = self._req(port, "POST", "/internal/reload")
            self.assertEqual(st, 400)
            err_payload = json.loads(body)
            self.assertIn("error", err_payload)
            self.assertTrue(err_payload["error"])

            # Existing unchanged server still works after failed reload
            st, _, body = self._req(
                port, "POST", "/mcp/keep-srv",
                {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {}},
                headers={"Mcp-Session-Id": sid_keep},
            )
            self.assertEqual(st, 200)
            self.assertEqual(json.loads(body)["result"]["pid"], keep_pid_before)

    def test_internal_endpoints_enforce_security_checks(self):
        """Wave 3A-1: /internal/logs and /internal/reload enforce X-Bridge-Token, Origin, and loopback Host."""
        configs = {"alpha": {"command": _mock_cmd(), "pool_size": 1}}
        srv, _ = self._start_registry_bridge(configs, default_server="alpha")
        port = srv.server_address[1]

        for method, path in (("GET", "/internal/logs"), ("POST", "/internal/reload")):
            # Missing X-Bridge-Token -> 401
            st, _, _ = self._req(port, method, path, include_token=False)
            self.assertEqual(st, 401, f"{method} {path} missing token expected 401")

            # Wrong X-Bridge-Token -> 401
            st, _, _ = self._req(port, method, path, headers={"X-Bridge-Token": "wrong-token"})
            self.assertEqual(st, 401, f"{method} {path} wrong token expected 401")

            # Browser Origin header -> 403
            st, _, _ = self._req(port, method, path, headers={"Origin": "https://evil.example"})
            self.assertEqual(st, 403, f"{method} {path} Origin expected 403")

            # Non-loopback Host header -> 403
            st, _, _ = self._req(port, method, path, headers={"Host": "evil.example:8010"})
            self.assertEqual(st, 403, f"{method} {path} non-loopback Host expected 403")

    def test_delete_mcp_and_multi_mcp_session_teardown_paths(self):
        """Cover DELETE /mcp and DELETE /mcp/<id> success, missing header, unknown session, and invalid paths."""
        configs = {
            "alpha": {"command": _mock_cmd(), "pool_size": 1},
            "beta": {"command": _mock_cmd(), "pool_size": 1},
        }
        srv, _ = self._start_registry_bridge(configs, default_server="alpha")
        port = srv.server_address[1]

        # Non-MCP path -> 404
        st, _, _ = self._req(port, "DELETE", "/not-mcp")
        self.assertEqual(st, 404)

        # Unknown server ID -> 404
        st, _, _ = self._req(port, "DELETE", "/mcp/nonexistent", headers={"Mcp-Session-Id": "sid-1"})
        self.assertEqual(st, 404)

        # Missing Mcp-Session-Id -> 400 (-32000)
        st, _, body = self._req(port, "DELETE", "/mcp")
        self.assertEqual(st, 400)
        self.assertEqual(json.loads(body)["error"]["code"], -32000)

        # Uninitialized server pool -> 404 (-32001)
        st, _, body = self._req(port, "DELETE", "/mcp/beta", headers={"Mcp-Session-Id": "sid-missing"})
        self.assertEqual(st, 404)
        self.assertEqual(json.loads(body)["error"]["code"], -32001)

        # Initialize on /mcp (default=alpha) and /mcp/beta, then verify isolated teardown
        st, hdrs_a, _ = self._init_session(port, "/mcp")
        self.assertEqual(st, 200)
        sid_a = hdrs_a["mcp-session-id"]

        st, hdrs_b, _ = self._init_session(port, "/mcp/beta")
        self.assertEqual(st, 200)
        sid_b = hdrs_b["mcp-session-id"]

        # Deleting alpha's session via /mcp/beta fails with 404
        st, _, body = self._req(port, "DELETE", "/mcp/beta", headers={"Mcp-Session-Id": sid_a})
        self.assertEqual(st, 404)
        self.assertEqual(json.loads(body)["error"]["code"], -32001)

        # Deleting /mcp tears down sid_a; second DELETE and subsequent POST return 404
        st, _, body = self._req(port, "DELETE", "/mcp", headers={"Mcp-Session-Id": sid_a})
        self.assertEqual(st, 200)
        self.assertTrue(json.loads(body)["ok"])
        st, _, _ = self._req(port, "DELETE", "/mcp", headers={"Mcp-Session-Id": sid_a})
        self.assertEqual(st, 404)
        st, _, _ = self._req(
            port, "POST", "/mcp",
            {"jsonrpc": "2.0", "id": 10, "method": "ping"},
            headers={"Mcp-Session-Id": sid_a},
        )
        self.assertEqual(st, 404)

        # Beta session is still alive and can be torn down via DELETE /mcp/beta
        st, _, _ = self._req(
            port, "POST", "/mcp/beta",
            {"jsonrpc": "2.0", "id": 11, "method": "ping"},
            headers={"Mcp-Session-Id": sid_b},
        )
        self.assertEqual(st, 200)
        st, _, body = self._req(port, "DELETE", "/mcp/beta", headers={"Mcp-Session-Id": sid_b})
        self.assertEqual(st, 200)
        self.assertTrue(json.loads(body)["ok"])

    def test_session_manager_max_sessions_eviction_and_ttl(self):
        """SessionManager evicts expired idle sessions and prioritizes non-SSE victims at MAX_SESSIONS."""
        sm = bridge.SessionManager(ttl=0.05, max_sessions=2, mcp_id="evict")
        s1 = sm.create(worker_id=0)
        q1 = bridge._SSEStream(maxsize=4)
        self.assertTrue(sm.add_sse_queue(s1, q1))

        s2 = sm.create(worker_id=0)
        # Wait past TTL: s2 (no SSE) expires, s1 (active SSE) is preserved on next create
        time.sleep(0.08)
        s3 = sm.create(worker_id=0)
        self.assertTrue(sm.touch(s1))
        self.assertFalse(sm.touch(s2))
        self.assertTrue(sm.touch(s3))

        # At max_sessions=2 with s1 (SSE) and s3 (no SSE), creating s4 evicts s3 (non-SSE) first
        s4 = sm.create(worker_id=0)
        self.assertTrue(sm.touch(s1))
        self.assertFalse(sm.touch(s3))
        self.assertTrue(sm.touch(s4))

        # Give s4 an SSE queue too; creating s5 must evict oldest SSE session (s1) and close q1
        q4 = bridge._SSEStream(maxsize=4)
        self.assertTrue(sm.add_sse_queue(s4, q4))
        s5 = sm.create(worker_id=0)
        self.assertFalse(sm.touch(s1))
        self.assertIsNone(q1.get(timeout=0.5))
        self.assertTrue(sm.touch(s4))
        self.assertTrue(sm.touch(s5))

    def test_server_initiated_jsonrpc_ping_and_method_not_found(self):
        """Bridge responds to child server-initiated ping with {} and unknown methods with -32601."""
        sessions = bridge.SessionManager(mcp_id="srv-req")
        worker = bridge.MCPChildWorker(0, sessions, cmd_resolver=_mock_cmd, mcp_id="srv-req")
        self.addCleanup(worker.stop)
        worker.ensure_ready()

        # 1) Child sends server-initiated "ping" -> bridge replies with result: {}
        resp_ping = worker.request({
            "jsonrpc": "2.0",
            "id": 101,
            "method": "server_initiated_req",
            "params": {"server_method": "ping", "server_id": "srv-ping-1"},
        })
        self.assertEqual(resp_ping["id"], 101)
        reply_ping = resp_ping["result"]["bridge_reply"]
        self.assertEqual(reply_ping, {"jsonrpc": "2.0", "id": "srv-ping-1", "result": {}})

        # 2) Child sends unsupported server-initiated method -> bridge replies with -32601
        resp_unk = worker.request({
            "jsonrpc": "2.0",
            "id": 102,
            "method": "server_initiated_req",
            "params": {"server_method": "sampling/createMessage", "server_id": "srv-unk-2"},
        })
        self.assertEqual(resp_unk["id"], 102)
        reply_unk = resp_unk["result"]["bridge_reply"]
        self.assertEqual(reply_unk["id"], "srv-unk-2")
        self.assertEqual(reply_unk["error"]["code"], -32601)
        self.assertIn("sampling/createMessage", reply_unk["error"]["message"])

    def test_multi_mcp_lazy_reaping_and_pool_registry_edge_cases(self):
        """Cover lazy extra-worker reaping across isolated pools and PoolRegistry reload/lookup edge cases."""
        configs = {
            "alpha": {"command": _mock_cmd(), "pool_size": 2, "idle_ttl": 60.0, "prewarm": True},
            "beta": {"command": _mock_cmd(), "pool_size": 1, "idle_ttl": 60.0},
        }
        pool_reg = bridge.PoolRegistry(configs=configs, default_server="alpha")
        self.addCleanup(pool_reg.stop_all)

        # Before first request, get_existing returns None and unknown server_health_stats returns None
        self.assertIsNone(pool_reg.get_existing("alpha"))
        self.assertIsNone(pool_reg.server_health_stats("unknown"))
        self.assertIsNone(pool_reg.resolve_id("unknown"))

        # Spawn 2 workers on alpha and 1 on beta
        pool_a, _ = pool_reg.get_or_create("alpha")
        pool_b, _ = pool_reg.get_or_create("beta")
        pool_a.initialize_session({})
        pool_a.initialize_session({})
        pool_b.initialize_session({})
        self.assertEqual(pool_a.stats()["alive_workers"], 2)
        self.assertEqual(pool_b.stats()["alive_workers"], 1)

        # Trigger lazy reap on alpha's extra slot (slot 1); slot 0 stays warm and beta stays alive
        pool_a.worker(1)._last_rpc_at = time.monotonic() - 120.0
        self.assertTrue(pool_a.worker(1).reap_if_idle(idle_ttl=60.0))
        self.assertEqual(pool_a.stats()["alive_workers"], 1)
        self.assertTrue(pool_a.worker(0).is_alive())
        self.assertTrue(pool_b.worker(0).is_alive())

        # Reload with identical configs + changed default_server keeps existing pools intact
        alpha_pid_before = pool_a.worker(0)._proc.pid
        beta_pid_before = pool_b.worker(0)._proc.pid
        pool_reg.reload(configs=configs, default_server="beta")
        self.assertEqual(pool_reg.default_server, "beta")
        self.assertEqual(pool_a.worker(0)._proc.pid, alpha_pid_before)
        self.assertEqual(pool_b.worker(0)._proc.pid, beta_pid_before)

        # PoolRegistry.from_single_pool wraps an existing session/pool pair cleanly
        single_sess = bridge.SessionManager(mcp_id="default")
        single_pool = bridge.MCPChildPool(single_sess, pool_size=1, cmd_resolver=_mock_cmd)
        single_reg = bridge.PoolRegistry.from_single_pool(single_sess, single_pool)
        self.addCleanup(single_reg.stop_all)
        self.assertEqual(single_reg.default_server, "default")
        self.assertEqual(single_reg.get_existing("default"), (single_pool, single_sess))

    def test_bridge_log_escapes_unicode_line_separators_and_controls(self):
        """_escape_control_chars and _log escape CR, LF, TAB, C0/C1 controls, and U+2028/U+2029."""
        raw = "a\nb\rc\td\x00e\x1bf\x7fg\x85h\u2028i\u2029j"
        escaped = bridge._escape_control_chars(raw)
        self.assertEqual(escaped, r"a\nb\rc\td\x00e\x1bf\x7fg\x85h\u2028i\u2029j")

        iso_buf = bridge.LogRingBuffer(max_entries=5, max_chars=256)
        with mock.patch.object(bridge, "_LOG_BUFFER", iso_buf), mock.patch("sys.stdout", io.StringIO()) as out:
            bridge._log("hello\u2028world\u2029\t\x85")
            printed = out.getvalue()
        self.assertIn(r"\u2028", printed)
        self.assertIn(r"\u2029", printed)
        self.assertIn(r"\t", printed)
        self.assertIn(r"\x85", printed)
        self.assertNotIn("\u2028", printed)
        self.assertNotIn("\u2029", printed)


if __name__ == "__main__":
    unittest.main()
