"""Focused unit tests for src/bridge_pkg/ submodules using injected BridgeConfig."""
from __future__ import annotations

import ast
import http.client
import io
import json
import os
import pathlib
import socket
import subprocess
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

from bridge_pkg.config import (
    BridgeConfig,
    LogRingBuffer,
    _ensure_bridge_token,
    _is_loopback_host_header,
    _log,
    _validate_bind_host,
)
from bridge_pkg.http_handler import BridgeHandler, BridgeServer
from bridge_pkg.pool import (
    MCPChildPool,
    ServerPoolConfig,
    _extract_configs_and_default,
    _normalize_server_config,
)
from bridge_pkg.pool_registry import PoolRegistry
from bridge_pkg.sessions import SessionManager, _SSEStream
from bridge_pkg.stdio_transport import (
    _iter_bounded_lines,
    _sanitized_child_env,
    resolve_child_cmd,
)
from bridge_pkg.worker import MCPChildWorker


_INLINE_MOCK_MCP = r"""
import json, os, sys
for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    msg = json.loads(raw)
    if "id" not in msg:
        continue
    mid = msg["id"]
    method = msg.get("method")
    if method == "initialize":
        proto = (msg.get("params") or {}).get("protocolVersion") or "2025-03-26"
        resp = {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {
                "protocolVersion": proto,
                "serverInfo": {"name": "inline-mock", "version": "1.0"},
                "capabilities": {},
            },
        }
    elif method == "oversized":
        size = int((msg.get("params") or {}).get("size", 2048))
        sys.stdout.write("{" + ("A" * size) + "}\n")
        sys.stdout.flush()
        continue
    else:
        resp = {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {"ok": True, "pid": os.getpid(), "method": method},
        }
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()
"""


def _mock_cmd() -> list:
    return [sys.executable, "-u", "-c", _INLINE_MOCK_MCP]


class BridgeConfigTests(unittest.TestCase):
    def test_from_env_defaults_and_overrides(self) -> None:
        cfg = BridgeConfig.from_env(env={})
        self.assertEqual(cfg.listen_host, "127.0.0.1")
        self.assertEqual(cfg.listen_port, 8010)
        self.assertEqual(cfg.mcp_path, "/mcp")
        self.assertEqual(cfg.dc_version, "0.3.6")
        self.assertEqual(cfg.rpc_timeout, 120.0)
        self.assertEqual(cfg.client_socket_timeout, 30.0)
        self.assertFalse(cfg.allow_remote)
        self.assertEqual(cfg.allowed_hosts, frozenset())

        custom = BridgeConfig.from_env(env={
            "MCP_BRIDGE_HOST": "0.0.0.0",
            "MCP_BRIDGE_PORT": "9010",
            "MCP_BRIDGE_PATH": "/custom-mcp",
            "MCP_ALLOW_REMOTE": "1",
            "MCP_BRIDGE_ALLOWED_HOSTS": "Bridge.Internal., extra.local ",
            "MCP_DC_VERSION": "0.9.9",
            "MCP_MAX_CONNECTIONS": "8",
            "MCP_MAX_SSE_STREAMS": "50",
            "MCP_MAX_BATCH_SIZE": "5",
            "MCP_SSE_KEEPALIVE": "2.5",
        })
        self.assertEqual(custom.listen_host, "0.0.0.0")
        self.assertEqual(custom.listen_port, 9010)
        self.assertEqual(custom.mcp_path, "/custom-mcp")
        self.assertTrue(custom.allow_remote)
        self.assertEqual(custom.allowed_hosts, frozenset({"bridge.internal", "extra.local"}))
        self.assertEqual(custom.dc_version, "0.9.9")
        self.assertEqual(custom.max_connections, 8)
        self.assertEqual(custom.max_sse_streams, 7)  # clamped to max_connections - 1
        self.assertEqual(custom.max_batch_size, 5)
        self.assertEqual(custom.sse_keepalive, 2.5)

    def test_host_validation_and_token_use_injected_config(self) -> None:
        cfg = BridgeConfig(
            allow_remote=True,
            allowed_hosts=frozenset({"bridge.internal"}),
        )
        _validate_bind_host("0.0.0.0", config=cfg)
        self.assertTrue(_is_loopback_host_header("bridge.internal:8010", expected_port=8010, config=cfg))
        self.assertFalse(_is_loopback_host_header("evil.example:8010", expected_port=8010, config=cfg))

        with tempfile.TemporaryDirectory() as td:
            tok_path = os.path.join(td, "tok")
            cfg_tok = BridgeConfig(bridge_token_file=tok_path)
            tok1 = _ensure_bridge_token(config=cfg_tok, env={})
            tok2 = _ensure_bridge_token(config=cfg_tok, env={})
            self.assertEqual(tok1, tok2)
            self.assertTrue(os.path.isfile(tok_path))

    def test_log_with_explicit_log_buffer(self) -> None:
        buf = LogRingBuffer(max_entries=10, max_chars=256, service="bridge")
        with mock.patch("sys.stdout", io.StringIO()):
            _log("injected token=secret_12345", log_buffer=buf)
        res = buf.query(after=0, limit=10)
        self.assertEqual(len(res["entries"]), 1)
        self.assertNotIn("secret_12345", res["entries"][0]["message"])
        self.assertIn("[REDACTED]", res["entries"][0]["message"])


class StdioTransportTests(unittest.TestCase):
    def test_resolve_child_cmd_with_injected_config(self) -> None:
        cfg = BridgeConfig(dc_version="1.2.3")
        self.assertEqual(
            resolve_child_cmd(config=cfg, env={"MCP_CHILD_CMD": "python3 -u app.py"}),
            ["python3", "-u", "app.py"],
        )
        with mock.patch("bridge_pkg.stdio_transport._find_cached_dc_entrypoint", return_value=None), \
             mock.patch("bridge_pkg.stdio_transport._which_executable", side_effect=lambda n: "/usr/bin/npx" if n == "npx" else None):
            self.assertEqual(
                resolve_child_cmd(config=cfg, env={"MCP_CHILD_CMD": ""}),
                ["/usr/bin/npx", "-y", "@wonderwhy-er/desktop-commander@1.2.3"],
            )

    def test_sanitized_child_env_and_bounded_lines(self) -> None:
        cleaned = _sanitized_child_env(
            base_env={"PATH": "/usr/bin", "MCP_BRIDGE_TOKEN": "topsecret", "MCP_SECRET": "no"},
            extra_env={"CUSTOM_VAR": "yes", "MCP_PROXY_KEY": "blocked"},
        )
        self.assertEqual(cleaned["PATH"], "/usr/bin")
        self.assertEqual(cleaned["CUSTOM_VAR"], "yes")
        self.assertNotIn("MCP_BRIDGE_TOKEN", cleaned)
        self.assertNotIn("MCP_SECRET", cleaned)
        self.assertNotIn("MCP_PROXY_KEY", cleaned)

        data = b"short\n" + (b"X" * 25) + b"\ntail"
        lines = list(_iter_bounded_lines(io.BytesIO(data), max_bytes=8, chunk_size=5))
        self.assertEqual(lines, [(b"short\n", False), (b"XXXXXXXX", True), (b"tail", False)])


class SessionsAndWorkerTests(unittest.TestCase):
    def test_session_manager_and_sse_stream_with_injected_config(self) -> None:
        cfg = BridgeConfig(session_timeout=60.0, max_sessions=2, worker_active_window=30.0)
        mgr = SessionManager(mcp_id="unit", config=cfg)
        s1 = mgr.create(worker_id=0)
        s2 = mgr.create(worker_id=1)
        self.assertEqual(mgr.count(), 2)
        self.assertEqual(mgr.recent_worker_counts(), {0: 1, 1: 1})

        stream = _SSEStream(maxsize=2)
        self.assertTrue(mgr.add_sse_queue(s2, stream))
        # Creating a third session evicts s1 (no SSE stream), preserving s2.
        s3 = mgr.create(worker_id=0)
        self.assertFalse(mgr.touch(s1))
        self.assertTrue(mgr.touch(s2))
        self.assertTrue(mgr.touch(s3))

        stream.put({"n": 1})
        stream.put({"n": 2})
        stream.put({"n": 3})  # drops oldest
        self.assertEqual(stream.get(timeout=0.1), {"n": 2})
        stream.close()
        self.assertFalse(stream.put({"n": 4}))
        self.assertEqual(stream.get(timeout=0.1), {"n": 3})
        self.assertIsNone(stream.get(timeout=0.1))

    def test_worker_respects_injected_bridge_config(self) -> None:
        cfg = BridgeConfig(
            default_protocol_version="2025-06-18",
            max_stdio_line_bytes=512,
            max_body_bytes=4096,
            rpc_timeout=5.0,
            init_timeout=5.0,
        )
        sessions = SessionManager(mcp_id="wk", config=cfg)
        worker = MCPChildWorker(0, sessions, cmd_resolver=_mock_cmd, mcp_id="wk", config=cfg)
        self.addCleanup(worker.stop)

        _, init_res = worker.ensure_ready()
        self.assertEqual(init_res["protocolVersion"], "2025-06-18")

        resp = worker.request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        self.assertTrue(resp["result"]["ok"])

        # Oversized stdout line triggers injected max_stdio_line_bytes=512 limit.
        over = worker.request({"jsonrpc": "2.0", "id": 2, "method": "oversized", "params": {"size": 1024}})
        self.assertEqual(over["error"]["code"], -32002)
        self.assertIn("512", over["error"]["message"])


class PoolAndHttpHandlerTests(unittest.TestCase):
    def test_pool_normalization_and_registry_with_injected_config(self) -> None:
        cfg = BridgeConfig(child_pool_size=2, child_idle_ttl=12.0, session_timeout=30.0, max_sessions=8)
        norm = _normalize_server_config("alpha", {"command": _mock_cmd()}, config=cfg)
        self.assertIsInstance(norm, ServerPoolConfig)
        self.assertEqual(norm.pool_size, 2)
        self.assertEqual(norm.idle_ttl, 12.0)

        cfgs, default_id = _extract_configs_and_default({"alpha": {"command": _mock_cmd()}}, config=cfg)
        self.assertEqual(default_id, "alpha")
        self.assertIn("alpha", cfgs)

        reg = PoolRegistry(configs={"alpha": {"command": _mock_cmd()}}, config=cfg)
        self.addCleanup(reg.stop_all)
        entry = reg.get_or_create("alpha")
        self.assertIsNotNone(entry)
        assert entry is not None
        pool, sessions = entry
        self.assertIsInstance(pool, MCPChildPool)
        self.assertEqual(pool._pool_size, 2)
        self.assertEqual(sessions._max_sessions, 8)

    def test_http_server_with_injected_config(self) -> None:
        cfg = BridgeConfig(
            mcp_path="/custom-mcp",
            max_batch_size=2,
            sse_keepalive=0.05,
            allow_remote=True,
            allowed_hosts=frozenset({"bridge.internal"}),
            max_connections=8,
            max_sse_streams=2,
        )
        reg = PoolRegistry(configs={"alpha": {"cmd_resolver": _mock_cmd}}, default_server="alpha", config=cfg)
        srv = BridgeServer(
            ("127.0.0.1", 0),
            BridgeHandler,
            bridge_token="unit-tok",
            registry=reg,
            config=cfg,
        )
        thread = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()

        def _cleanup() -> None:
            srv.shutdown()
            srv.server_close()
            reg.stop_all()
            thread.join(timeout=3)

        self.addCleanup(_cleanup)
        port = srv.server_address[1]

        def req(method: str, path: str, body: object = None, headers: object = None) -> tuple:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            hdrs = {"Host": f"bridge.internal:{port}", "X-Bridge-Token": "unit-tok"}
            if isinstance(headers, dict):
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

        # /healthz works with allowed_hosts from injected config
        st, _, data = req("GET", "/healthz")
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(data)["default_server"], "alpha")

        # Default /mcp does not match custom mcp_path="/custom-mcp"
        st, _, _ = req("POST", "/mcp", {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        self.assertEqual(st, 404)

        # Initialize on /custom-mcp succeeds
        st, hdrs, data = req("POST", "/custom-mcp", {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        self.assertEqual(st, 200)
        sid = hdrs["mcp-session-id"]

        # Injected max_batch_size=2 rejects a 3-item batch
        batch = [{"jsonrpc": "2.0", "id": i, "method": "ping"} for i in range(3)]
        st, _, data = req("POST", "/custom-mcp", batch, headers={"Mcp-Session-Id": sid})
        self.assertEqual(st, 400)
        self.assertIn("(2)", json.loads(data)["error"]["message"])

        # /internal/logs uses isolated server log_buffer
        srv.log_buffer.append("hello isolated log")
        st, _, data = req("GET", "/internal/logs?after=0&limit=10")
        self.assertEqual(st, 200)
        self.assertEqual(len(json.loads(data)["entries"]), 1)


class BridgePackageStructureAndCLITests(unittest.TestCase):
    def test_facade_size_and_function_length_limits(self) -> None:
        facade_lines = pathlib.Path(SRC, "bridge.py").read_text(encoding="utf-8").splitlines()
        self.assertLess(len(facade_lines), 250)

        files = [pathlib.Path(SRC, "bridge.py")] + sorted(pathlib.Path(SRC, "bridge_pkg").glob("*.py"))
        for path in files:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    length = (node.end_lineno or node.lineno) - node.lineno + 1
                    self.assertLessEqual(
                        length,
                        60,
                        f"{path.name}:{node.name} is {length} lines (> 60)",
                    )
                    self.assertIsNotNone(
                        node.returns,
                        f"{path.name}:{node.name} is missing a return type annotation",
                    )

    def test_cli_direct_invocation_starts_and_serves_healthz(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            free_port = s.getsockname()[1]

        with tempfile.TemporaryDirectory() as td:
            env = dict(os.environ)
            env.update({
                "MCP_BRIDGE_HOST": "127.0.0.1",
                "MCP_BRIDGE_PORT": str(free_port),
                "MCP_PROXY_CONF": td,
                "MCP_CHILD_CMD": f"{sys.executable} -u -c 'import time; time.sleep(60)'",
                "MCP_REGISTRY_FILE": os.path.join(td, "missing_registry.json"),
            })
            proc = subprocess.Popen(
                [sys.executable, os.path.join(SRC, "bridge.py")],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
            )
            try:
                ready = False
                deadline = time.monotonic() + 10.0
                while time.monotonic() < deadline:
                    if proc.poll() is not None:
                        break
                    try:
                        conn = http.client.HTTPConnection("127.0.0.1", free_port, timeout=1)
                        conn.request("GET", "/healthz", headers={"Host": f"127.0.0.1:{free_port}"})
                        resp = conn.getresponse()
                        body = json.loads(resp.read().decode("utf-8"))
                        conn.close()
                        if resp.status == 200 and body.get("ok") is True:
                            ready = True
                            break
                    except Exception:
                        time.sleep(0.1)
                self.assertTrue(ready, "python3 src/bridge.py did not become healthy in time")
                self.assertTrue(os.path.isfile(os.path.join(td, "bridge_token")))
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=2)
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()


if __name__ == "__main__":
    unittest.main()
