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
        t = threading.Thread(target=srv.serve_forever, daemon=True)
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


if __name__ == "__main__":
    unittest.main()
