"""Comprehensive unit & integration tests for Wave 12b bridge security, multiplexing, pool, Windows/tilde, registry, and JSON error fixes."""
from __future__ import annotations

import http.client
import io
import json
import os
import pathlib
import stat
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

import registry as mcp_registry
from bridge_pkg.config import BridgeConfig, LogRingBuffer
from bridge_pkg.http_handler import BridgeHandler, BridgeServer
from bridge_pkg.multiplex import (
    BundlePoolConfig,
    RouteTarget,
    ToolFilter,
    is_tool_allowed,
    merge_tool_filters,
)
from bridge_pkg.pool import MCPChildPool
from bridge_pkg.pool_registry import PoolRegistry
from bridge_pkg.sessions import SessionManager
from bridge_pkg.stdio_transport import _sanitized_child_env
from bridge_pkg.worker import MCPChildWorker
from common import child_cmd, logging as common_logging


_RICH_MOCK_MCP = r"""
import json, os, sys

SRV = os.environ.get("MOCK_SRV_NAME", "mock")
TOOLS = json.loads(os.environ.get("MOCK_TOOLS_JSON", "[]"))
PROMPTS = json.loads(os.environ.get("MOCK_PROMPTS_JSON", "[]"))
RESOURCES = json.loads(os.environ.get("MOCK_RESOURCES_JSON", "[]"))
TEMPLATES = json.loads(os.environ.get("MOCK_TEMPLATES_JSON", "[]"))
INIT_DELAY = float(os.environ.get("MOCK_INIT_DELAY", "0"))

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
        if INIT_DELAY > 0:
            import time
            time.sleep(INIT_DELAY)
        resp = {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {
                "protocolVersion": params.get("protocolVersion") or "2025-03-26",
                "serverInfo": {"name": SRV, "version": "1.0"},
                "capabilities": {"tools": {}, "resources": {}, "prompts": {}},
            },
        }
    elif method == "tools/list":
        resp = {"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}}
    elif method == "tools/call":
        resp = {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {"server": SRV, "tool": params.get("name"), "pid": os.getpid()},
        }
    elif method == "prompts/list":
        resp = {"jsonrpc": "2.0", "id": mid, "result": {"prompts": PROMPTS}}
    elif method == "prompts/get":
        resp = {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {"server": SRV, "prompt": params.get("name")},
        }
    elif method == "resources/list":
        resp = {"jsonrpc": "2.0", "id": mid, "result": {"resources": RESOURCES}}
    elif method == "resources/templates/list":
        resp = {"jsonrpc": "2.0", "id": mid, "result": {"resourceTemplates": TEMPLATES}}
    elif method == "resources/read":
        resp = {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {"server": SRV, "uri": params.get("uri")},
        }
    elif method == "pid":
        resp = {"jsonrpc": "2.0", "id": mid, "result": {"pid": os.getpid(), "server": SRV}}
    else:
        resp = {"jsonrpc": "2.0", "id": mid, "result": {"ok": True, "server": SRV, "pid": os.getpid()}}
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()
"""


def _rich_mock_cmd() -> list:
    return [sys.executable, "-u", "-c", _RICH_MOCK_MCP]


def _start_bridge_server(
    reg: PoolRegistry,
    *,
    cfg: BridgeConfig | None = None,
    token: str = "wave12b-tok",
    max_connections: int | None = None,
) -> tuple:
    log_buf = LogRingBuffer(max_entries=200, max_chars=2048, service="bridge")
    srv = BridgeServer(
        ("127.0.0.1", 0),
        BridgeHandler,
        bridge_token=token,
        registry=reg,
        log_buffer=log_buf,
        max_connections=max_connections,
        config=cfg,
    )
    t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    t.start()
    return srv, t, srv.server_address[1], log_buf


def _stop_bridge_server(srv: BridgeServer, reg: PoolRegistry, t: threading.Thread) -> None:
    srv.shutdown()
    srv.server_close()
    reg.stop_all()
    t.join(timeout=3)


def _http_req(
    port: int,
    method: str,
    path: str,
    body: object = None,
    headers: dict | None = None,
    token: str = "wave12b-tok",
) -> tuple:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    hdrs = {"Host": f"127.0.0.1:{port}"}
    if token:
        hdrs["X-Bridge-Token"] = token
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


class Req1ToolDenyFilterTests(unittest.TestCase):
    def test_merge_tool_filters_preserves_server_deny_and_narrows_allow(self) -> None:
        server_f = ToolFilter(allow=("read_*", "write_*", "delete_*"), deny=("delete_*", "write_secret"), prefix="srv_")
        # Bundle only overrides prefix -> server deny and allow MUST stay enforced.
        merged_prefix = merge_tool_filters(server_f, ToolFilter(prefix="custom_"))
        self.assertIsNotNone(merged_prefix)
        assert merged_prefix is not None
        self.assertEqual(merged_prefix.prefix, "custom_")
        self.assertTrue(is_tool_allowed("read_file", merged_prefix))
        self.assertFalse(is_tool_allowed("delete_file", merged_prefix))
        self.assertFalse(is_tool_allowed("write_secret", merged_prefix))
        self.assertFalse(is_tool_allowed("exec_cmd", merged_prefix))

        # Bundle tries to widen with allow=("*",) -> cannot re-expose denied or non-server-allowed tools.
        merged_wide = merge_tool_filters(server_f, ToolFilter(allow=("*",), deny=("write_*",)))
        assert merged_wide is not None
        self.assertTrue(is_tool_allowed("read_file", merged_wide))
        self.assertFalse(is_tool_allowed("write_file", merged_wide))
        self.assertFalse(is_tool_allowed("delete_file", merged_wide))
        self.assertFalse(is_tool_allowed("exec_cmd", merged_wide))

    def test_bundle_prefix_override_enforces_server_deny_end_to_end(self) -> None:
        tools = [{"name": "read_doc"}, {"name": "delete_db"}, {"name": "exec_shell"}]
        reg = PoolRegistry(
            configs={
                "fs": {
                    "command": _rich_mock_cmd(),
                    "env": {"MOCK_SRV_NAME": "fs", "MOCK_TOOLS_JSON": json.dumps(tools)},
                    "tools": {"deny": ["delete_*", "exec_*"]},
                },
            },
            bundles={
                "dev": {
                    "servers": ["fs"],
                    "tools": {"fs": {"prefix": "myfs_"}},
                },
            },
            default_server="fs",
            config=BridgeConfig(),
        )
        srv, t, port, _ = _start_bridge_server(reg, cfg=BridgeConfig())
        self.addCleanup(_stop_bridge_server, srv, reg, t)

        st, hdrs, _ = _http_req(port, "POST", "/mcp/dev", {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        self.assertEqual(st, 200)
        sid = hdrs["mcp-session-id"]

        st, _, data = _http_req(port, "POST", "/mcp/dev", {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}, {"Mcp-Session-Id": sid})
        self.assertEqual(st, 200)
        names = [item["name"] for item in json.loads(data)["result"]["tools"]]
        self.assertEqual(names, ["myfs_read_doc"])

        # Attempting to call denied tool through bundle prefix must fail with -32602.
        st, _, data = _http_req(
            port,
            "POST",
            "/mcp/dev",
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "myfs_delete_db"}},
            {"Mcp-Session-Id": sid},
        )
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(data)["error"]["code"], -32602)


class Req2BatchedInitializeMultiplexTests(unittest.TestCase):
    def test_batched_and_in_session_initialize_do_not_evict_active_sessions(self) -> None:
        cfg = BridgeConfig(max_sessions=2, aggregate_mode="aggregated")
        reg = PoolRegistry(
            configs={"alpha": {"command": _rich_mock_cmd(), "env": {"MOCK_SRV_NAME": "alpha"}}},
            default_server="alpha",
            aggregate_mode="aggregated",
            max_sessions=2,
            config=cfg,
        )
        srv, t, port, _ = _start_bridge_server(reg, cfg=cfg)
        self.addCleanup(_stop_bridge_server, srv, reg, t)

        st1, h1, _ = _http_req(port, "POST", "/mcp", {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        self.assertEqual(st1, 200)
        sid1 = h1["mcp-session-id"]

        st2, h2, _ = _http_req(port, "POST", "/mcp", {"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": {}})
        self.assertEqual(st2, 200)
        sid2 = h2["mcp-session-id"]

        # Batched [initialize, ping] on sid2 must reject initialize and NOT evict sid1.
        batch = [
            {"jsonrpc": "2.0", "id": 10, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "id": 11, "method": "ping"},
        ]
        st, _, data = _http_req(port, "POST", "/mcp", batch, {"Mcp-Session-Id": sid2})
        self.assertEqual(st, 200)
        resps = json.loads(data)
        self.assertEqual(resps[0]["error"]["code"], -32600)
        self.assertEqual(resps[1]["result"], {})

        # sid1 MUST still be alive!
        st, _, _ = _http_req(port, "POST", "/mcp", {"jsonrpc": "2.0", "id": 12, "method": "ping"}, {"Mcp-Session-Id": sid1})
        self.assertEqual(st, 200)

        # Standalone initialize WITH Mcp-Session-Id header must also be rejected without evicting sid1.
        st, _, data = _http_req(
            port,
            "POST",
            "/mcp",
            {"jsonrpc": "2.0", "id": 13, "method": "initialize", "params": {}},
            {"Mcp-Session-Id": sid2},
        )
        self.assertEqual(st, 400)
        self.assertEqual(json.loads(data)["error"]["code"], -32600)
        st, _, _ = _http_req(port, "POST", "/mcp", {"jsonrpc": "2.0", "id": 14, "method": "ping"}, {"Mcp-Session-Id": sid1})
        self.assertEqual(st, 200)


class Req3PoolReaperAndSharedRecycleTests(unittest.TestCase):
    def test_exclusive_worker_with_active_lease_is_not_reaped(self) -> None:
        cfg = BridgeConfig(session_timeout=60.0)
        sessions = SessionManager(ttl=60.0, mcp_id="excl", config=cfg)
        pool = MCPChildPool(
            sessions,
            pool_size=1,
            idle_ttl=0.12,
            cmd_resolver=_rich_mock_cmd,
            mcp_id="excl",
            reap_slot0=True,
            isolation="exclusive",
            recycle_on_close=True,
            config=cfg,
        )
        self.addCleanup(pool.stop)

        sid, _ = pool.initialize_session({})
        pid1 = pool.worker(0).request({"jsonrpc": "2.0", "id": 1, "method": "pid"})["result"]["pid"]
        # Wait past multiple idle_ttl reaper cycles while lease is active.
        time.sleep(0.4)
        self.assertTrue(pool.worker(0).is_alive())
        pid2 = pool.worker(0).request({"jsonrpc": "2.0", "id": 2, "method": "pid"})["result"]["pid"]
        self.assertEqual(pid1, pid2)
        self.assertEqual(pool.worker(0).stats()["reaps"], 0)

        # Deleting the session releases the lease and recycles the worker.
        self.assertTrue(sessions.delete(sid))
        sid2, _ = pool.initialize_session({})
        pid3 = pool.worker(0).request({"jsonrpc": "2.0", "id": 3, "method": "pid"})["result"]["pid"]
        self.assertNotEqual(pid1, pid3)
        sessions.delete(sid2)

    def test_shared_recycle_on_close_waits_for_last_attached_session(self) -> None:
        cfg = BridgeConfig(session_timeout=60.0)
        sessions = SessionManager(ttl=60.0, mcp_id="shr", config=cfg)
        pool = MCPChildPool(
            sessions,
            pool_size=1,
            idle_ttl=0.0,
            cmd_resolver=_rich_mock_cmd,
            mcp_id="shr",
            isolation="shared",
            recycle_on_close=True,
            config=cfg,
        )
        self.addCleanup(pool.stop)

        sid1, _ = pool.initialize_session({})
        sid2, _ = pool.initialize_session({})
        pid_before = pool.worker(0).request({"jsonrpc": "2.0", "id": 1, "method": "pid"})["result"]["pid"]

        # Closing sid1 while sid2 is still attached MUST NOT recycle worker 0.
        self.assertTrue(sessions.delete(sid1))
        self.assertTrue(pool.worker(0).is_alive())
        pid_after_s1 = pool.worker(0).request({"jsonrpc": "2.0", "id": 2, "method": "pid"})["result"]["pid"]
        self.assertEqual(pid_before, pid_after_s1)

        # Closing sid2 (last session on slot 0) MUST recycle worker 0.
        self.assertTrue(sessions.delete(sid2))
        sid3, _ = pool.initialize_session({})
        pid_after_s2 = pool.worker(0).request({"jsonrpc": "2.0", "id": 3, "method": "pid"})["result"]["pid"]
        self.assertNotEqual(pid_before, pid_after_s2)
        sessions.delete(sid3)


class Req4MultiplexLeaksAndRoutingTests(unittest.TestCase):
    def test_concurrent_ensure_child_exclusive_no_leak_and_forwarding_ttl_eviction(self) -> None:
        cfg = BridgeConfig(session_timeout=0.4)
        reg = PoolRegistry(
            configs={
                "excl": {
                    "command": _rich_mock_cmd(),
                    "env": {"MOCK_SRV_NAME": "excl", "MOCK_INIT_DELAY": "0.08"},
                    "isolation": "exclusive",
                    "pool_size": 1,
                },
            },
            default_server="excl",
            aggregate_mode="aggregated",
            session_timeout=0.4,
            config=cfg,
        )
        self.addCleanup(reg.stop_all)
        route = RouteTarget(kind="aggregate", target_id="__aggregate__", server_ids=("excl",))
        vsid, _ = reg.aggregated_router.initialize(route, {})

        # Concurrent _ensure_child calls must serialize and share ONE child session.
        results: list = []
        errors: list = []

        def _worker_call() -> None:
            try:
                results.append(reg.aggregated_router._ensure_child(vsid, "excl"))
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=_worker_call) for _ in range(4)]
        for th in threads:
            th.start()
        for th in threads:
            th.join(timeout=5)
        self.assertEqual(errors, [])
        self.assertEqual(len(results), 4)
        child_sids = {r[1] for r in results if r is not None}
        self.assertEqual(len(child_sids), 1)

        # Without an open virtual SSE stream, the forwarding queue MUST NOT block child TTL eviction.
        entry = reg.get_existing("excl")
        assert entry is not None
        pool, child_sessions = entry
        self.assertEqual(child_sessions.count(), 1)
        time.sleep(0.55)
        evicted = child_sessions.evict_expired()
        self.assertEqual(evicted, 1)
        self.assertEqual(child_sessions.count(), 0)

    def test_multiplex_sse_tracks_child_worker_active_streams(self) -> None:
        cfg = BridgeConfig(sse_keepalive=0.05)
        reg = PoolRegistry(
            configs={"alpha": {"command": _rich_mock_cmd(), "env": {"MOCK_SRV_NAME": "alpha"}}},
            default_server="alpha",
            aggregate_mode="aggregated",
            config=cfg,
        )
        srv, t, port, _ = _start_bridge_server(reg, cfg=cfg)
        self.addCleanup(_stop_bridge_server, srv, reg, t)

        st, hdrs, _ = _http_req(port, "POST", "/mcp", {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        self.assertEqual(st, 200)
        sid = hdrs["mcp-session-id"]

        # Bind child worker via tools/list.
        st, _, _ = _http_req(port, "POST", "/mcp", {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}, {"Mcp-Session-Id": sid})
        self.assertEqual(st, 200)
        entry = reg.get_existing("alpha")
        assert entry is not None
        child_worker = entry[0].worker(0)
        self.assertEqual(child_worker.stats()["active_streams"], 0)

        # Open multiplexed SSE stream -> child worker active_streams must become 1.
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", "/mcp", headers={"Host": f"127.0.0.1:{port}", "X-Bridge-Token": "wave12b-tok", "Mcp-Session-Id": sid})
        resp = conn.getresponse()
        self.assertEqual(resp.status, 200)
        self.assertEqual(resp.readline(), b": connected\n")
        self.assertEqual(child_worker.stats()["active_streams"], 1)

        # Delete virtual session -> closes SSE and decrements child worker active_streams back to 0.
        st, _, _ = _http_req(port, "DELETE", "/mcp", headers={"Mcp-Session-Id": sid})
        self.assertEqual(st, 200)
        conn.close()
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline and child_worker.stats()["active_streams"] != 0:
            time.sleep(0.02)
        self.assertEqual(child_worker.stats()["active_streams"], 0)

    def test_prompt_longest_prefix_tool_collision_resource_templates_and_reload_invalidation(self) -> None:
        cfg = BridgeConfig(tool_separator="_")
        reg = PoolRegistry(
            configs={
                "git": {
                    "command": _rich_mock_cmd(),
                    "env": {
                        "MOCK_SRV_NAME": "git",
                        "MOCK_PROMPTS_JSON": json.dumps([{"name": "hub_status"}]),
                        "MOCK_TOOLS_JSON": json.dumps([{"name": "shared_op"}]),
                        "MOCK_TEMPLATES_JSON": json.dumps([{"uriTemplate": "file:///{+path}", "name": "f"}]),
                    },
                    "tools": {"prefix": "dup_"},
                },
                "git_hub": {
                    "command": _rich_mock_cmd(),
                    "env": {
                        "MOCK_SRV_NAME": "git_hub",
                        "MOCK_PROMPTS_JSON": json.dumps([{"name": "status"}]),
                        "MOCK_TOOLS_JSON": json.dumps([{"name": "shared_op"}]),
                        "MOCK_TEMPLATES_JSON": json.dumps([{"uriTemplate": "db://{table}/{id}", "name": "db"}]),
                    },
                    "tools": {"prefix": "dup_"},
                },
            },
            bundles={"dev": {"servers": ["git", "git_hub"]}},
            default_server="git",
            aggregate_mode="aggregated",
            config=cfg,
        )
        srv, t, port, _ = _start_bridge_server(reg, cfg=cfg)
        self.addCleanup(_stop_bridge_server, srv, reg, t)

        st, hdrs, _ = _http_req(port, "POST", "/mcp/dev", {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        self.assertEqual(st, 200)
        sid = hdrs["mcp-session-id"]

        # 1. Longest-prefix prompt routing: git_hub_status must route to git_hub (not naive first-match git).
        st, _, data = _http_req(
            port,
            "POST",
            "/mcp/dev",
            {"jsonrpc": "2.0", "id": 2, "method": "prompts/get", "params": {"name": "git_hub_status"}},
            {"Mcp-Session-Id": sid},
        )
        self.assertEqual(st, 200)
        res = json.loads(data)["result"]
        self.assertEqual(res["server"], "git_hub")
        self.assertEqual(res["prompt"], "status")

        # 2. Ambiguous tool prefix collision ("dup_" on both git & git_hub) returns -32602 collision error.
        st, _, data = _http_req(
            port,
            "POST",
            "/mcp/dev",
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "dup_shared_op"}},
            {"Mcp-Session-Id": sid},
        )
        self.assertEqual(st, 200)
        err = json.loads(data)["error"]
        self.assertEqual(err["code"], -32602)
        self.assertIn("collision", err["message"].lower())

        # 3. Resource template URI routing (lazy discovery via resources/templates/list).
        st, _, data = _http_req(
            port,
            "POST",
            "/mcp/dev",
            {"jsonrpc": "2.0", "id": 4, "method": "resources/read", "params": {"uri": "db://users/42"}},
            {"Mcp-Session-Id": sid},
        )
        self.assertEqual(st, 200)
        res = json.loads(data)["result"]
        self.assertEqual(res["server"], "git_hub")
        self.assertEqual(res["uri"], "db://users/42")

        st, _, data = _http_req(
            port,
            "POST",
            "/mcp/dev",
            {"jsonrpc": "2.0", "id": 5, "method": "resources/read", "params": {"uri": "file:///etc/hosts"}},
            {"Mcp-Session-Id": sid},
        )
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(data)["result"]["server"], "git")

        # 4. Bundle reload removes git_hub from bundle dev -> stale child binding is invalidated.
        self.assertIsNotNone(reg.multiplex_sessions.get_child_binding(sid, "git_hub"))
        new_snapshot = mcp_registry.validate_registry_data({
            "version": 1,
            "default_server": "git",
            "servers": {
                "git": {"command": sys.executable, "args": ["-u", "-c", _RICH_MOCK_MCP]},
                "git_hub": {"command": sys.executable, "args": ["-u", "-c", _RICH_MOCK_MCP]},
            },
            "bundles": {"dev": {"servers": ["git"]}},
        })
        reg.reload(configs=new_snapshot)
        self.assertIsNone(reg.multiplex_sessions.get_child_binding(sid, "git_hub"))
        self.assertIsNone(reg.multiplex_sessions.lookup_resource_template_route(sid, "db://users/42"))


class Req5EnvHardeningAndLogRedactionTests(unittest.TestCase):
    def test_sanitized_child_env_strips_all_mcp_and_host_secrets_but_allows_explicit_extra(self) -> None:
        base = {
            "PATH": "/usr/bin",
            "HOME": "/home/u",
            "PWD": "/workspace",
            "LANG": "en_US.UTF-8",
            "MCP_CUSTOM_INTERNAL": "nope",
            "MCP_BRIDGE_TOKEN": "nope",
            "AWS_SECRET_ACCESS_KEY": "aws-sec",
            "GITHUB_TOKEN": "ghp_host_secret",
            "OPENAI_API_KEY": "sk-host-secret",
            "DATABASE_URL": "postgres://u:p@host/db",
            "PGPASSWORD": "pg-secret",
            "SSH_AUTH_SOCK": "/tmp/ssh.sock",
            "MY_SERVICE_PASSWORD": "pw",
        }
        extra = {
            "GITHUB_TOKEN": "ghp_explicit_server_token",
            "MCP_INTERNAL_OVERRIDE": "blocked",
            "APP_MODE": "prod",
        }
        cleaned = _sanitized_child_env(base_env=base, extra_env=extra)
        self.assertEqual(cleaned["PATH"], "/usr/bin")
        self.assertEqual(cleaned["PWD"], "/workspace")
        self.assertEqual(cleaned["GITHUB_TOKEN"], "ghp_explicit_server_token")
        self.assertEqual(cleaned["APP_MODE"], "prod")
        for leaked in (
            "MCP_CUSTOM_INTERNAL",
            "MCP_BRIDGE_TOKEN",
            "MCP_INTERNAL_OVERRIDE",
            "AWS_SECRET_ACCESS_KEY",
            "OPENAI_API_KEY",
            "DATABASE_URL",
            "PGPASSWORD",
            "SSH_AUTH_SOCK",
            "MY_SERVICE_PASSWORD",
        ):
            self.assertNotIn(leaked, cleaned, f"{leaked} should have been stripped")

    def test_redact_cli_flags_and_url_credentials(self) -> None:
        raw = (
            "npx -y mcp-server --token ghp_supersecret123 --api-key sk-live-999 "
            "-k shortkeyval --password 'my pass' postgres://admin:s3cr3t@db.local:5432/app"
        )
        red = common_logging.redact_log_secrets(raw)
        for sec in ("ghp_supersecret123", "sk-live-999", "shortkeyval", "my pass", "s3cr3t"):
            self.assertNotIn(sec, red)
        self.assertIn("postgres://[REDACTED]@db.local:5432/app", red)

        argv_red = common_logging.redact_cli_argv([
            "npx", "-y", "srv", "--token", "tok_val_1", "-k", "key_val_2",
            "https://user:pw123@api.example.com/v1",
        ])
        for sec in ("tok_val_1", "key_val_2", "pw123"):
            self.assertNotIn(sec, argv_red)
        self.assertIn("https://[REDACTED]@api.example.com/v1", argv_red)


class Req6WindowsShimsAndTildeExpansionTests(unittest.TestCase):
    def test_tilde_expansion_and_windows_cmd_shim_wrapping(self) -> None:
        with tempfile.TemporaryDirectory() as fake_home:
            with mock.patch.dict(os.environ, {"HOME": fake_home, "USERPROFILE": fake_home}):
                self.assertEqual(child_cmd.expand_user_path("~/sub"), os.path.join(fake_home, "sub"))
                argv = child_cmd.prepare_child_argv(["~/bin/mcp", "--flag"], is_windows=False)
                self.assertEqual(argv, [os.path.join(fake_home, "bin", "mcp"), "--flag"])

        # Simulate Windows ntpath.expanduser behavior (which preserves '/' after USERPROFILE)
        import ntpath
        win_home = r"C:\Users\runneradmin\Temp\fakehome"
        with mock.patch.object(child_cmd.os, "path", ntpath), \
             mock.patch.object(child_cmd.os, "name", "nt"), \
             mock.patch.dict(os.environ, {"USERPROFILE": win_home}):
            self.assertEqual(child_cmd.expand_user_path("~/sub"), ntpath.join(win_home, "sub"))
            win_argv = child_cmd.prepare_child_argv(
                ["~/bin/tool.cmd", "--flag"],
                is_windows=True,
                env={"COMSPEC": r"C:\Windows\System32\cmd.exe"},
            )
            self.assertEqual(
                win_argv,
                [
                    r"C:\Windows\System32\cmd.exe",
                    "/d",
                    "/c",
                    "call",
                    ntpath.join(win_home, "bin", "tool.cmd"),
                    "--flag",
                ],
            )

        # Windows bare command resolving to .cmd wraps safely via cmd.exe /d /c call
        wrapped = child_cmd.prepare_child_argv(
            ["npx", "-y", "@pkg/mcp-server"],
            is_windows=True,
            which_fn=lambda name: r"C:\Program Files\nodejs\npx.cmd" if name == "npx" else None,
            env={"COMSPEC": r"C:\Windows\System32\cmd.exe"},
        )
        self.assertEqual(
            wrapped,
            [r"C:\Windows\System32\cmd.exe", "/d", "/c", "call", r"C:\Program Files\nodejs\npx.cmd", "-y", "@pkg/mcp-server"],
        )

        # Rejects newline injection in .cmd args
        with self.assertRaises(ValueError):
            child_cmd.prepare_child_argv(
                [r"C:\tools\run.bat", "ok\n&calc.exe"],
                is_windows=True,
            )

    def test_preflight_windows_distinguishes_cmd_bat_from_ps1(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cmd_shim = os.path.join(td, "tool.cmd")
            ps1_script = os.path.join(td, "tool.ps1")
            pathlib.Path(cmd_shim).write_text("@echo off\r\n", encoding="utf-8")
            pathlib.Path(ps1_script).write_text("Write-Host hi\r\n", encoding="utf-8")

            with mock.patch.object(mcp_registry.os, "name", "nt"):
                # Path-qualified .cmd passes
                w_cmd = mcp_registry.preflight_server_spec("s1", cmd_shim)
                self.assertEqual(w_cmd, [])

                # Path-qualified .ps1 emits clear unlaunchable warning
                w_ps1 = mcp_registry.preflight_server_spec("s1", ps1_script)
                self.assertEqual(len(w_ps1), 1)
                self.assertEqual(w_ps1[0]["code"], "command_unlaunchable_ps1")

                # Bare command resolving only to .ps1 emits clear warning
                with mock.patch.object(mcp_registry, "_which_executable", return_value=None), \
                     mock.patch.object(mcp_registry.shutil, "which", return_value=ps1_script):
                    w_bare = mcp_registry.preflight_server_spec("s2", "npx")
                    self.assertEqual(len(w_bare), 1)
                    self.assertEqual(w_bare[0]["code"], "command_unlaunchable_ps1")

                # Bare command resolving to .cmd passes
                with mock.patch.object(mcp_registry, "_which_executable", return_value=cmd_shim):
                    self.assertEqual(mcp_registry.preflight_server_spec("s3", "npx"), [])


class Req7RegistryBundleHostAliasTests(unittest.TestCase):
    def test_bundle_host_alias_roundtrip_and_shadowing_validation(self) -> None:
        valid = {
            "version": 1,
            "default_server": "alpha",
            "servers": {
                "alpha": {"command": "python3", "host_alias": "alpha-sub"},
                "beta": {"command": "python3"},
            },
            "bundles": {
                "dev": {"servers": ["alpha", "beta"], "host_alias": "dev-bundle"},
            },
        }
        snap = mcp_registry.validate_registry_data(valid)
        self.assertEqual(snap.get_bundle("dev").host_alias, "dev-bundle")
        self.assertIs(snap.get_bundle_by_host_alias("dev-bundle"), snap.get_bundle("dev"))
        self.assertEqual(snap.to_dict()["bundles"]["dev"]["host_alias"], "dev-bundle")

        # Self-aliasing own ID is allowed
        self_alias = json.loads(json.dumps(valid))
        self_alias["servers"]["alpha"]["host_alias"] = "alpha"
        self_alias["bundles"]["dev"]["host_alias"] = "dev"
        snap2 = mcp_registry.validate_registry_data(self_alias)
        self.assertEqual(snap2.get_bundle("dev").host_alias, "dev")

        # Shadowing cases must all be rejected
        bad_cases = [
            ("server shadows server ID", lambda d: d["servers"]["alpha"].__setitem__("host_alias", "beta")),
            ("server shadows bundle ID", lambda d: d["servers"]["alpha"].__setitem__("host_alias", "dev")),
            ("bundle shadows server ID", lambda d: d["bundles"]["dev"].__setitem__("host_alias", "beta")),
            ("bundle duplicates server alias", lambda d: d["bundles"]["dev"].__setitem__("host_alias", "alpha-sub")),
        ]
        for label, mutator in bad_cases:
            with self.subTest(case=label):
                payload = json.loads(json.dumps(valid))
                mutator(payload)
                with self.assertRaises(mcp_registry.RegistryValidationError):
                    mcp_registry.validate_registry_data(payload)


class Req8BridgeJsonErrorsAndOverload503Tests(unittest.TestCase):
    def test_bridge_send_error_returns_json_and_errors_include_detail_and_hint(self) -> None:
        reg = PoolRegistry(
            configs={"alpha": {"command": _rich_mock_cmd(), "env": {"MOCK_SRV_NAME": "alpha"}}},
            default_server="alpha",
            config=BridgeConfig(),
        )
        srv, t, port, _ = _start_bridge_server(reg, cfg=BridgeConfig())
        self.addCleanup(_stop_bridge_server, srv, reg, t)

        # Unhandled HTTP verb triggers BridgeHandler.send_error -> structured JSON (NOT HTML!)
        st, hdrs, data = _http_req(port, "TRACE", "/mcp")
        self.assertEqual(st, 501)
        self.assertIn("application/json", hdrs.get("content-type", ""))
        self.assertNotIn(b"<html", data.lower())
        parsed = json.loads(data.decode("utf-8"))
        self.assertIn("error", parsed)
        self.assertIn("detail", parsed)
        self.assertIn("hint", parsed)

        # Missing token 401 includes detail + hint
        st, _, data = _http_req(port, "POST", "/mcp", {"jsonrpc": "2.0", "id": 1, "method": "ping"}, token="")
        self.assertEqual(st, 401)
        p401 = json.loads(data.decode("utf-8"))
        self.assertEqual(p401["error"], "unauthorized")
        self.assertTrue(p401["detail"])
        self.assertTrue(p401["hint"])

        # Missing Mcp-Session-Id JSON-RPC error includes data.hint and data.detail
        st, _, data = _http_req(port, "POST", "/mcp", {"jsonrpc": "2.0", "id": 1, "method": "ping"})
        self.assertEqual(st, 400)
        p400 = json.loads(data.decode("utf-8"))
        self.assertEqual(p400["error"]["code"], -32000)
        self.assertTrue(p400["error"]["data"]["hint"])
        self.assertTrue(p400["error"]["data"]["detail"])


if __name__ == "__main__":
    unittest.main()
