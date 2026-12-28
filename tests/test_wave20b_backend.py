"""Wave 20B backend fix tests covering all 10 audit findings and regression invariants."""

from __future__ import annotations

import base64
import hashlib
import http.client
import importlib
import io
import json
import os
import re
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stdout
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Mapping, Optional, Tuple
from urllib.parse import parse_qs, urlparse

SRC_DIR = Path(__file__).resolve().parent.parent / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import registry as mcp_registry
import server as proxy_server
from admin_pkg import (
    auth as admin_auth,
    bundles_service,
    diagnostics_service,
    home_service,
    logs_service,
    mcp_tester,
    oauth_service,
    servers_import,
    servers_payload,
    servers_service,
    settings_service,
)
from admin_pkg.server import AdminServer
from proxy import oauth_page, routing
from registry_pkg import cli as registry_cli, snippets as registry_snippets


def _write_registry(
    path: Path,
    *,
    servers: Optional[Dict[str, Any]] = None,
    bundles: Optional[Dict[str, Any]] = None,
    aggregate_mode: Optional[str] = None,
) -> None:
    payload: Dict[str, Any] = {
        "version": 1,
        "default_server": "alpha",
        "servers": servers
        if servers is not None
        else {
            "alpha": {
                "command": "python3",
                "args": ["-c", "print(1)"],
                "enabled": True,
                "auth": {"scopes": ["mcp:read"]},
            },
            "beta": {
                "command": "python3",
                "args": ["-c", "print(2)"],
                "enabled": True,
                "auth": {"scopes": ["mcp:write"]},
            },
        },
    }
    if bundles is not None:
        payload["bundles"] = bundles
    if aggregate_mode is not None:
        payload["aggregate_mode"] = aggregate_mode
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def _noop_caller(*args: Any, **kwargs: Any) -> Tuple[Optional[int], Any, Optional[str]]:
    return 200, {"ok": True}, None


class Fix01RuntimeEnvAndAggregateModeTests(unittest.TestCase):
    """Fix 1 (4f76a718): runtime env propagation & explicit aggregate_mode."""

    def test_services_honor_injected_env_and_preserve_explicit_aggregate_source(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            reg_path = Path(td) / "servers.json"
            _write_registry(reg_path)

            # Unset in registry and unset in env -> source == "default" (never coerced to "registry")
            st_default, body_default = settings_service.get_settings(
                conf_dir=td,
                registry_path=str(reg_path),
                bridge_port=8010,
                proxy_port=8020,
                env={},
            )
            self.assertEqual(st_default, 200)
            self.assertEqual(body_default["aggregate_mode_source"], "default")
            self.assertEqual(body_default["effective_aggregate_mode"], "auto")

            old_env = os.environ.get("MCP_AGGREGATE_MODE")
            try:
                os.environ.pop("MCP_AGGREGATE_MODE", None)
                injected = {"MCP_AGGREGATE_MODE": "default"}

                st_env, body_env = settings_service.get_settings(
                    conf_dir=td,
                    registry_path=str(reg_path),
                    bridge_port=8010,
                    proxy_port=8020,
                    env=injected,
                )
                self.assertEqual(st_env, 200)
                self.assertEqual(body_env["aggregate_mode_source"], "env")
                self.assertEqual(body_env["effective_aggregate_mode"], "default")

                st_ov, overview = logs_service.get_overview(
                    bind_host="127.0.0.1",
                    bound_port=8030,
                    bridge_port=8010,
                    proxy_port=8020,
                    public_host="demo.example.ts.net",
                    conf_dir=td,
                    store_path=str(Path(td) / "oauth_store.json"),
                    registry_path=str(reg_path),
                    bridge_caller=_noop_caller,
                    proxy_caller=_noop_caller,
                    env=injected,
                )
                self.assertEqual(st_ov, 200)
                self.assertEqual(overview["effective_aggregate_mode"], "default")
                self.assertEqual(overview["aggregate_mode_source"], "env")
                self.assertFalse(overview["aggregate_active"])

                st_home, body_home = home_service.get_home(
                    conf_dir=td,
                    registry_path=str(reg_path),
                    proxy_port=8020,
                    public_host="demo.example.ts.net",
                    public_base_domain="",
                    bridge_caller=_noop_caller,
                    proxy_caller=_noop_caller,
                    env=injected,
                )
                self.assertEqual(st_home, 200)
                self.assertEqual(body_home["effective_aggregate_mode"], "default")
                self.assertEqual(body_home["aggregate_mode_source"], "env")
                self.assertFalse(body_home["aggregate_active"])

                st_list, body_list = servers_service.list_servers(
                    str(reg_path),
                    proxy_port=8020,
                    public_host="demo.example.ts.net",
                    env=injected,
                )
                self.assertEqual(st_list, 200)
                self.assertEqual(body_list["effective_aggregate_mode"], "default")
                self.assertEqual(body_list["aggregate_mode_source"], "env")
                self.assertFalse(body_list["aggregate_active"])
            finally:
                if old_env is not None:
                    os.environ["MCP_AGGREGATE_MODE"] = old_env

    def test_live_admin_server_propagates_runtime_env(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td)
            reg_path = cfg / "servers.json"
            _write_registry(reg_path)
            (cfg / "owner_code").write_text("secret-owner-code\n", encoding="utf-8")

            old_env = os.environ.get("MCP_AGGREGATE_MODE")
            os.environ.pop("MCP_AGGREGATE_MODE", None)
            srv = AdminServer(
                ("127.0.0.1", 0),
                conf_dir=str(cfg),
                registry_path=str(reg_path),
                env={"MCP_AGGREGATE_MODE": "default"},
            )
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
                origin = f"http://127.0.0.1:{port}"
                conn.request(
                    "POST",
                    "/api/auth/login",
                    body=json.dumps({"owner_code": "secret-owner-code"}),
                    headers={"Content-Type": "application/json", "Origin": origin},
                )
                resp = conn.getresponse()
                self.assertEqual(resp.status, 200)
                cookie = resp.getheader("Set-Cookie", "").split(";", 1)[0]
                resp.read()

                conn.request("GET", "/api/settings", headers={"Cookie": cookie})
                resp2 = conn.getresponse()
                data = json.loads(resp2.read().decode("utf-8"))
                self.assertEqual(resp2.status, 200)
                self.assertEqual(data["aggregate_mode_source"], "env")
                self.assertEqual(data["effective_aggregate_mode"], "default")
                conn.close()
            finally:
                srv.shutdown()
                srv.server_close()
                if old_env is not None:
                    os.environ["MCP_AGGREGATE_MODE"] = old_env

    def test_update_settings_remerges_live_env_file_for_startup_snapshot(self) -> None:
        from common.envfile import bootstrap_runtime_env

        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td)
            reg_path = cfg / "servers.json"
            _write_registry(reg_path)
            (cfg / "env").write_text(
                "MCP_PUBLIC_HOST=old.tail.ts.net\nMCP_AGGREGATE_MODE=default\n",
                encoding="utf-8",
            )
            old_host = os.environ.pop("MCP_PUBLIC_HOST", None)
            old_mode = os.environ.pop("MCP_AGGREGATE_MODE", None)
            try:
                _, snapshot, _ = bootstrap_runtime_env(str(cfg), base_env={})
                self.assertEqual(snapshot.get("MCP_PUBLIC_HOST"), "old.tail.ts.net")
                self.assertEqual(snapshot.get("MCP_AGGREGATE_MODE"), "default")

                st, payload = settings_service.update_settings(
                    {"public_host": "new.tail.ts.net", "aggregate_mode": "aggregated"},
                    conf_dir=str(cfg),
                    registry_path=str(reg_path),
                    registry_lock=threading.RLock(),
                    bridge_port=8010,
                    proxy_port=8020,
                    bridge_caller=_noop_caller,
                    proxy_caller=_noop_caller,
                    env=snapshot,
                )
                self.assertEqual(st, 200, payload)
                self.assertEqual(payload["public_host"], "new.tail.ts.net")
                self.assertEqual(payload["public_host_source"], "env_file")
                self.assertEqual(payload["aggregate_mode"], "aggregated")
                self.assertEqual(payload["effective_aggregate_mode"], "aggregated")
                self.assertEqual(payload["aggregate_mode_source"], "registry")
                env_text = (cfg / "env").read_text(encoding="utf-8")
                self.assertIn("MCP_PUBLIC_HOST=new.tail.ts.net", env_text)
                self.assertNotIn("MCP_AGGREGATE_MODE", env_text)
            finally:
                if old_host is not None:
                    os.environ["MCP_PUBLIC_HOST"] = old_host
                if old_mode is not None:
                    os.environ["MCP_AGGREGATE_MODE"] = old_mode

    def test_live_admin_server_settings_update_overrides_env_file_startup_snapshot(self) -> None:
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        from common.envfile import bootstrap_runtime_env

        class _StubUpstreamHandler(BaseHTTPRequestHandler):
            def _reply(self) -> None:
                body = json.dumps(
                    {"ok": True, "pending": [], "clients": [], "tokens": []}
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:  # noqa: N802
                self._reply()

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length") or "0")
                if length > 0:
                    self.rfile.read(length)
                self._reply()

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td)
            reg_path = cfg / "servers.json"
            _write_registry(reg_path)
            (cfg / "owner_code").write_text("secret-owner-code\n", encoding="utf-8")
            (cfg / "env").write_text(
                "MCP_PUBLIC_HOST=old.tail.ts.net\nMCP_AGGREGATE_MODE=default\n",
                encoding="utf-8",
            )

            old_host = os.environ.pop("MCP_PUBLIC_HOST", None)
            old_mode = os.environ.pop("MCP_AGGREGATE_MODE", None)
            _, snapshot, _ = bootstrap_runtime_env(
                str(cfg),
                base_env={},
                env_keys=("MCP_CONF_DIR", "MCP_PROXY_CONF"),
                bind_admin_key=True,
            )
            stub = ThreadingHTTPServer(("127.0.0.1", 0), _StubUpstreamHandler)
            stub.daemon_threads = True
            stub_port = stub.server_address[1]
            stub_thread = threading.Thread(
                target=stub.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
            )
            stub_thread.start()
            srv = AdminServer(
                ("127.0.0.1", 0),
                conf_dir=str(cfg),
                registry_path=str(reg_path),
                bridge_port=stub_port,
                proxy_port=stub_port,
                env=snapshot,
            )
            port = srv.server_address[1]
            t = threading.Thread(
                target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
            )
            t.start()
            conn: Optional[http.client.HTTPConnection] = None
            try:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
                origin = f"http://127.0.0.1:{port}"
                conn.request(
                    "POST",
                    "/api/auth/login",
                    body=json.dumps({"owner_code": "secret-owner-code"}),
                    headers={"Content-Type": "application/json", "Origin": origin},
                )
                login_resp = conn.getresponse()
                login_data = json.loads(login_resp.read().decode("utf-8"))
                self.assertEqual(login_resp.status, 200, login_data)
                cookie = login_resp.getheader("Set-Cookie", "").split(";", 1)[0]
                csrf = login_data["csrf_token"]

                # Before update: startup env-file values are active.
                conn.request("GET", "/api/settings", headers={"Cookie": cookie})
                pre_resp = conn.getresponse()
                pre_data = json.loads(pre_resp.read().decode("utf-8"))
                self.assertEqual(pre_resp.status, 200)
                self.assertEqual(pre_data["public_host"], "old.tail.ts.net")
                self.assertEqual(pre_data["public_host_source"], "env_file")
                self.assertEqual(pre_data["effective_aggregate_mode"], "default")
                self.assertEqual(pre_data["aggregate_mode_source"], "env")

                # Update host and aggregate_mode via API.
                conn.request(
                    "POST",
                    "/api/settings",
                    body=json.dumps({
                        "public_host": "new.tail.ts.net",
                        "aggregate_mode": "aggregated",
                    }),
                    headers={
                        "Content-Type": "application/json",
                        "Cookie": cookie,
                        "Origin": origin,
                        "X-CSRF-Token": csrf,
                    },
                )
                upd_resp = conn.getresponse()
                upd_data = json.loads(upd_resp.read().decode("utf-8"))
                self.assertEqual(upd_resp.status, 200, upd_data)
                self.assertEqual(upd_data["public_host"], "new.tail.ts.net")
                self.assertEqual(upd_data["public_host_source"], "env_file")
                self.assertEqual(upd_data["aggregate_mode"], "aggregated")
                self.assertEqual(upd_data["effective_aggregate_mode"], "aggregated")
                self.assertEqual(upd_data["aggregate_mode_source"], "registry")

                # Subsequent /api/settings immediately reflects the live values.
                conn.request("GET", "/api/settings", headers={"Cookie": cookie})
                post_resp = conn.getresponse()
                post_data = json.loads(post_resp.read().decode("utf-8"))
                self.assertEqual(post_resp.status, 200)
                self.assertEqual(post_data["public_host"], "new.tail.ts.net")
                self.assertEqual(post_data["public_host_source"], "env_file")
                self.assertEqual(post_data["aggregate_mode"], "aggregated")
                self.assertEqual(post_data["effective_aggregate_mode"], "aggregated")
                self.assertEqual(post_data["aggregate_mode_source"], "registry")

                # Subsequent /api/overview immediately reflects the live values too.
                conn.request("GET", "/api/overview", headers={"Cookie": cookie})
                ov_resp = conn.getresponse()
                ov_data = json.loads(ov_resp.read().decode("utf-8"))
                self.assertEqual(ov_resp.status, 200, ov_data)
                self.assertEqual(ov_data["isolation"]["public_host"], "new.tail.ts.net")
                self.assertEqual(ov_data["aggregated_url"], "https://new.tail.ts.net/mcp")
                self.assertEqual(ov_data["effective_aggregate_mode"], "aggregated")
                self.assertEqual(ov_data["aggregate_mode_source"], "registry")
                self.assertTrue(ov_data["aggregate_active"])
            finally:
                if conn is not None:
                    conn.close()
                srv.shutdown()
                srv.server_close()
                stub.shutdown()
                stub.server_close()
                if old_host is not None:
                    os.environ["MCP_PUBLIC_HOST"] = old_host
                if old_mode is not None:
                    os.environ["MCP_AGGREGATE_MODE"] = old_mode


class Fix02NonAsciiCsrfTests(unittest.TestCase):
    """Fix 2 (75d60f07): non-ASCII CSRF token and session cookie fail closed without 500."""

    def test_verify_csrf_and_cookie_handle_non_ascii(self) -> None:
        secret = b"0123456789abcdef0123456789abcdef"
        self.assertFalse(admin_auth.verify_csrf_token({"csrf": "expected-ascii-token"}, "café-🚀"))
        self.assertIsNone(admin_auth.verify_session_cookie(secret, "bad-🚀.sig"))

    def test_live_admin_returns_403_on_non_ascii_csrf_header(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td)
            reg_path = cfg / "servers.json"
            _write_registry(reg_path)
            (cfg / "owner_code").write_text("owner-code-123\n", encoding="utf-8")

            srv = AdminServer(("127.0.0.1", 0), conf_dir=str(cfg), registry_path=str(reg_path))
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
                origin = f"http://127.0.0.1:{port}"
                conn.request(
                    "POST",
                    "/api/auth/login",
                    body=json.dumps({"owner_code": "owner-code-123"}),
                    headers={"Content-Type": "application/json", "Origin": origin},
                )
                r1 = conn.getresponse()
                self.assertEqual(r1.status, 200)
                cookie = r1.getheader("Set-Cookie", "").split(";", 1)[0]
                r1.read()

                # Latin-1 non-ASCII header value (0xe9 = 'é') previously triggered ValueError in hmac.compare_digest
                conn.request(
                    "PUT",
                    "/api/settings",
                    body=json.dumps({"aggregate_mode": "on"}),
                    headers={
                        "Content-Type": "application/json",
                        "Origin": origin,
                        "Cookie": cookie,
                        "X-CSRF-Token": "tok\xe9n",
                    },
                )
                r2 = conn.getresponse()
                body = json.loads(r2.read().decode("utf-8"))
                self.assertEqual(r2.status, 403)
                self.assertEqual(body.get("error"), "invalid_csrf_token")
                conn.close()
            finally:
                srv.shutdown()
                srv.server_close()


class Fix03MaskedEnvKeyRenameTests(unittest.TestCase):
    """Fix 3 (bf58e6a8): masked env key rename resolves orig_key before target key."""

    def test_rename_masked_key_onto_existing_key_and_swap(self) -> None:
        prev = {"KEY_A": "secret-alpha", "KEY_B": "secret-beta"}

        # Rename KEY_A -> KEY_B via env_entries
        merged, err = servers_payload._merge_env_entries(
            {"env_entries": [{"key": "KEY_B", "original_key": "KEY_A", "keep": True}]},
            prev,
        )
        self.assertIsNone(err)
        self.assertEqual(merged, {"KEY_B": "secret-alpha"})

        # Swap KEY_A <-> KEY_B via env_entries
        swapped, err2 = servers_payload._merge_env_entries(
            {
                "env_entries": [
                    {"key": "KEY_B", "original_key": "KEY_A", "keep": True},
                    {"key": "KEY_A", "original_key": "KEY_B", "keep": True},
                ]
            },
            prev,
        )
        self.assertIsNone(err2)
        self.assertEqual(swapped, {"KEY_B": "secret-alpha", "KEY_A": "secret-beta"})

        # Same via env dict format
        merged_dict, err3 = servers_payload._merge_env_entries(
            {"env": {"KEY_B": {"original_key": "KEY_A", "masked": True}}},
            prev,
        )
        self.assertIsNone(err3)
        self.assertEqual(merged_dict, {"KEY_B": "secret-alpha"})

        # Unknown explicit original_key must fail closed (not silently copy prev["KEY_B"])
        bad_env, bad_err = servers_payload._merge_env_entries(
            {"env_entries": [{"key": "KEY_B", "original_key": "MISSING_KEY", "keep": True}]},
            prev,
        )
        self.assertIsNone(bad_env)
        self.assertIsNotNone(bad_err)
        self.assertIn("MISSING_KEY", str(bad_err))


class Fix04BulkImportBundleCollisionTests(unittest.TestCase):
    """Fix 4 (81f732fe): bulk import drops bundles whose host_alias collides with imported servers."""

    def test_merge_drops_colliding_bundle_host_alias(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            reg_path = Path(td) / "servers.json"
            _write_registry(
                reg_path,
                bundles={
                    "suite": {
                        "servers": ["alpha"],
                        "host_alias": "shared-alias",
                    }
                },
            )
            status, body = servers_import.import_servers(
                {
                    "mode": "merge",
                    "mcpServers": {
                        "shared-alias": {
                            "command": "python3",
                            "args": ["-c", "print('ok')"],
                        }
                    },
                },
                registry_path=str(reg_path),
                registry_lock=threading.RLock(),
                bridge_caller=_noop_caller,
            )
            self.assertEqual(status, 200, body)
            dropped = body.get("dropped_bundles") or []
            self.assertTrue(
                any(
                    d.get("id") == "suite" and d.get("reason") == "host_alias_collision"
                    for d in dropped
                ),
                dropped,
            )
            self.assertTrue(
                any(
                    isinstance(w, dict)
                    and w.get("code") == "bundle_collision"
                    and "host_alias" in str(w.get("message", ""))
                    for w in body.get("warnings") or []
                ),
                body.get("warnings"),
            )


class Fix05AdminErrorHintsAndBridgeReloadTests(unittest.TestCase):
    """Fix 5 (a7ff1aef): accurate error hints, OAuth error_description preservation, Bridge reload codes."""

    def test_confirmation_required_hints_are_endpoint_specific(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            reg_path = Path(td) / "servers.json"
            _write_registry(reg_path)
            st, body = servers_import.import_servers(
                {"mode": "replace", "mcpServers": {"x": {"command": "echo"}}},
                registry_path=str(reg_path),
                registry_lock=threading.RLock(),
                bridge_caller=_noop_caller,
            )
            self.assertEqual(st, 409)
            self.assertEqual(body["error"], "confirmation_required")
            self.assertIn("confirm_replace", body.get("hint", ""))
            self.assertNotIn("confirm_tool_call", body.get("hint", ""))

        _, err = mcp_tester.validate_mcp_test_request(
            {"target": "bridge", "tool_name": "my_tool", "confirm_tool_call": False}
        )
        assert err is not None
        self.assertEqual(err[0], 400)
        self.assertEqual(err[1]["error"], "confirmation_required")
        self.assertIn("confirm_tool_call", err[1]["hint"])

    def test_oauth_service_preserves_proxy_error_description(self) -> None:
        def _fake_proxy(
            method: str, path: str, body: Optional[Dict[str, Any]] = None, timeout: float = 5.0
        ) -> Tuple[Optional[int], Any, Optional[str]]:
            return (
                400,
                {
                    "error": "invalid_target",
                    "error_description": "Target client cannot be revoked while pending.",
                },
                None,
            )

        with tempfile.TemporaryDirectory() as td:
            st, body = oauth_service.revoke_client(
                "cli_1",
                conf_dir=td,
                store_path=str(Path(td) / "oauth_store.json"),
                proxy_caller=_fake_proxy,
            )
            self.assertEqual(st, 400)
            self.assertEqual(body["detail"], "Target client cannot be revoked while pending.")
            self.assertNotIn("bridge", body.get("hint", "").lower())

    def test_bridge_reload_error_mapping(self) -> None:
        st_unreach, body_unreach = bundles_service.reload_servers(
            lambda *a, **kw: (None, None, "Connection refused to 127.0.0.1:8010")
        )
        self.assertEqual(st_unreach, 503)
        self.assertEqual(body_unreach["error"], "bridge_unreachable")
        self.assertNotIn("Connection refused", body_unreach.get("detail", ""))

        st_auth, body_auth = bundles_service.reload_servers(
            lambda *a, **kw: (401, {"error": "unauthorized"}, None)
        )
        self.assertEqual(st_auth, 502)
        self.assertEqual(body_auth["error"], "bridge_auth_error")
        self.assertIn("bridge_token", body_auth.get("hint", ""))

        st_cfg, body_cfg = bundles_service.reload_servers(
            lambda *a, **kw: (400, {"error": "invalid_config", "detail": "invalid server config"}, None)
        )
        self.assertEqual(st_cfg, 502)
        self.assertEqual(body_cfg["error"], "bridge_reload_config_error")
        self.assertIs(body_cfg.get("retryable"), False)

        st_fail, body_fail = bundles_service.reload_servers(
            lambda *a, **kw: (500, {"error": "internal"}, None)
        )
        self.assertEqual(st_fail, 502)
        self.assertEqual(body_fail["error"], "bridge_reload_failed")


class Fix06DiagnosticsLockContentionTests(unittest.TestCase):
    """Fix 6 (c8a2490b): diagnostics cache lock is released while slow probes run."""

    def test_slow_remote_probe_does_not_block_fast_local_only_call(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td)
            reg_path = cfg / "servers.json"
            _write_registry(reg_path)
            cache: Dict[Any, Tuple[float, Dict[str, Any]]] = {}
            lock = threading.Lock()
            started = threading.Event()
            release = threading.Event()

            def _runner(*, local_only: bool = False, **kwargs: Any) -> Dict[str, Any]:
                if not local_only:
                    started.set()
                    release.wait(timeout=5.0)
                return {"ok": True, "summary": {"pass": 1, "warn": 0, "fail": 0}, "checks": []}

            slow_thread = threading.Thread(
                target=diagnostics_service.get_diagnostics,
                kwargs={
                    "query": "refresh=1",
                    "conf_dir": str(cfg),
                    "registry_path": str(reg_path),
                    "cache_store": cache,
                    "cache_lock": lock,
                    "run_diagnostics_fn": _runner,
                },
                daemon=True,
            )
            slow_thread.start()
            self.assertTrue(started.wait(timeout=2.0))

            t0 = time.monotonic()
            st, body = diagnostics_service.get_diagnostics(
                query="local_only=1",
                conf_dir=str(cfg),
                registry_path=str(reg_path),
                cache_store=cache,
                cache_lock=lock,
                run_diagnostics_fn=_runner,
            )
            elapsed = time.monotonic() - t0
            release.set()
            slow_thread.join(timeout=2.0)

            self.assertEqual(st, 200)
            self.assertTrue(body["ok"])
            self.assertLess(elapsed, 0.5, f"local_only call was blocked by slow probe ({elapsed:.2f}s)")


class Fix07EndpointTesterStrictValidationTests(unittest.TestCase):
    """Fix 7 (b2cb0c34): strict HTTP/JSON/JSON-RPC/MCP isError validation in mcp_tester."""

    def test_rejects_non_json_and_empty_200_on_initialize(self) -> None:
        def _html_200(*args: Any, **kwargs: Any) -> Tuple[Optional[int], Dict[str, str], bytes, Optional[str]]:
            return 200, {"Content-Type": "text/html"}, b"<html>not mcp</html>", None

        st, body = mcp_tester.run_mcp_test(
            {"target": "bridge"},
            bridge_port=8010,
            proxy_port=8000,
            bridge_token="",
            master_bearer="",
            known_secrets=[],
            http_request=_html_200,
        )
        self.assertEqual(st, 200)
        self.assertFalse(body["ok"])
        self.assertFalse(body["steps"][0]["ok"])
        self.assertIn("Non-JSON", body["steps"][0]["hint"])

        def _empty_200(*args: Any, **kwargs: Any) -> Tuple[Optional[int], Dict[str, str], bytes, Optional[str]]:
            return 200, {"Content-Type": "application/json"}, b"", None

        _, body_empty = mcp_tester.run_mcp_test(
            {"target": "bridge"},
            bridge_port=8010,
            proxy_port=8000,
            bridge_token="",
            master_bearer="",
            known_secrets=[],
            http_request=_empty_200,
        )
        self.assertFalse(body_empty["ok"])
        self.assertIn("Empty", body_empty["steps"][0]["hint"])

    def test_rejects_is_error_and_allows_empty_notification_and_delete(self) -> None:
        def _mcp_with_tool_error(
            port: int, method: str, path: str, *, headers: Mapping[str, str], body: Optional[bytes], timeout: float
        ) -> Tuple[Optional[int], Dict[str, str], bytes, Optional[str]]:
            if method == "DELETE":
                return 204, {}, b"", None
            req = json.loads((body or b"{}").decode("utf-8"))
            m = req.get("method")
            if m == "initialize":
                return (
                    200,
                    {"Content-Type": "application/json", "Mcp-Session-Id": "sid-1"},
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": 1,
                            "result": {
                                "protocolVersion": "2025-03-26",
                                "serverInfo": {"name": "demo"},
                            },
                        }
                    ).encode("utf-8"),
                    None,
                )
            if m == "notifications/initialized":
                return 202, {}, b"", None
            if m == "tools/list":
                return (
                    200,
                    {"Content-Type": "application/json"},
                    json.dumps(
                        {"jsonrpc": "2.0", "id": 2, "result": {"tools": [{"name": "boom"}]}}
                    ).encode("utf-8"),
                    None,
                )
            if m == "tools/call":
                return (
                    200,
                    {"Content-Type": "application/json"},
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": 3,
                            "result": {
                                "isError": True,
                                "content": [{"type": "text", "text": "tool failed"}],
                            },
                        }
                    ).encode("utf-8"),
                    None,
                )
            return 404, {}, b"", None

        st, res = mcp_tester.run_mcp_test(
            {"target": "bridge", "tool_name": "boom", "confirm_tool_call": True},
            bridge_port=8010,
            proxy_port=8000,
            bridge_token="",
            master_bearer="",
            known_secrets=[],
            http_request=_mcp_with_tool_error,
        )
        self.assertEqual(st, 200)
        self.assertFalse(res["ok"])
        by_step = {s["step"]: s for s in res["steps"]}
        self.assertTrue(by_step["initialize"]["ok"])
        self.assertTrue(by_step["notifications/initialized"]["ok"])
        self.assertTrue(by_step["tools/list"]["ok"])
        self.assertFalse(by_step["tools/call (boom)"]["ok"])
        self.assertIn("isError: true", by_step["tools/call (boom)"]["hint"])
        self.assertTrue(by_step["cleanup (DELETE)"]["ok"])
        self.assertTrue(res["session_cleaned"])


class Fix08OAuthConsentPageHardeningTests(unittest.TestCase):
    """Fix 8 (a80b9047): nonce CSP, no inline styles, Deny link, viewport, Astrolabe theme, c43c92b/f72027f."""

    def test_render_consent_page_hardening_and_deny_url(self) -> None:
        route = routing._McpRoute(
            server_id="default",
            is_default=True,
            resource="https://example.ts.net/mcp",
            metadata_url="https://example.ts.net/.well-known/oauth-protected-resource",
            upstream_path="/mcp",
            scopes=("mcp:read", "mcp:write"),
        )
        nonce = "TestNonce12345"
        html = oauth_page.render_consent_page(
            cli_name="Gemini Web",
            client_id="mcp_cli_demo",
            redirect_uri="https://gemini.google.com/cb?existing=1",
            state="xyz-state",
            norm_scope="mcp:read mcp:write",
            challenge="abc",
            method="S256",
            route=route,
            request_id="mcp_req_demo",
            csrf="csrf_tok",
            cookie_val=None,
            trusted=False,
            nonce=nonce,
        ).decode("utf-8")

        self.assertNotIn("style=", html)
        self.assertIn(f'<style nonce="{nonce}">', html)
        self.assertIn(f'<script nonce="{nonce}">', html)
        self.assertIn('<meta name="viewport" content="width=device-width, initial-scale=1">', html)
        self.assertIn('<label class="field-label" for="owner-code">', html)
        self.assertIn('id="owner-code"', html)
        self.assertIn("--bg-obsidian", html)
        self.assertIn("--brass-gold", html)
        self.assertIn("Requested scopes: <code>mcp:read mcp:write</code>", html)

        # f72027f browser/GUI unified polling preserved
        self.assertIn('var reqId = "mcp_req_demo";', html)
        self.assertIn("/oauth/authorize/status?id=", html)
        self.assertIn('id="covenant-status"', html)
        self.assertIn("1500", html)

        # Working Deny button preserves existing query params + adds RFC 6749 error & state
        m = re.search(r'<a id="deny-btn"[^>]*href="([^"]+)"', html)
        self.assertIsNotNone(m)
        assert m is not None
        deny_href = m.group(1).replace("&amp;", "&")
        parsed = urlparse(deny_href)
        qs = parse_qs(parsed.query)
        self.assertEqual(qs.get("existing"), ["1"])
        self.assertEqual(qs.get("error"), ["access_denied"])
        self.assertEqual(qs.get("state"), ["xyz-state"])

    def test_live_proxy_csp_and_origin_null_contract_c43c92b(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td)
            reg_path = cfg / "servers.json"
            _write_registry(reg_path)
            env_updates = {
                "MCP_PUBLIC_HOST": "test.example.ts.net",
                "MCP_PROXY_CONF": str(cfg),
                "MCP_REGISTRY_PATH": str(reg_path),
                "MCP_UPSTREAM_HOST": "127.0.0.1",
                "MCP_UPSTREAM_PORT": "18999",
                "MCP_AUTH_FAIL_DELAY": "0",
            }
            old_env = {k: os.environ.get(k) for k in env_updates}
            os.environ.update(env_updates)
            try:
                srv_mod = importlib.reload(proxy_server)
                owner_code = "owner_secret_wave20b_123456"
                srv_mod._write_secret_file(srv_mod.OWNER_CODE_FILE, owner_code)
                srv_mod._write_secret_file(srv_mod.MASTER_BEARER_FILE, "master_wave20b_123456")
                srv_mod._write_secret_file(srv_mod.COOKIE_SECRET_FILE, "cookie_wave20b_123456")
                srv_mod._write_secret_file(srv_mod.BRIDGE_TOKEN_FILE, "bridge_wave20b_123456")

                httpd = ThreadingHTTPServer(("127.0.0.1", 0), srv_mod.Handler)
                httpd.daemon_threads = True
                port = httpd.server_address[1]
                t = threading.Thread(
                    target=httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
                )
                t.start()
                try:
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
                    conn.request(
                        "POST",
                        "/oauth/register",
                        body=json.dumps(
                            {
                                "client_name": "consent-test",
                                "redirect_uris": ["https://gemini.google.com/cb"],
                            }
                        ),
                        headers={"Content-Type": "application/json"},
                    )
                    r_reg = conn.getresponse()
                    self.assertEqual(r_reg.status, 201)
                    client_id = json.loads(r_reg.read().decode("utf-8"))["client_id"]

                    verifier = "v" * 48
                    challenge = (
                        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest())
                        .rstrip(b"=")
                        .decode("ascii")
                    )
                    auth_path = (
                        f"/oauth/authorize?response_type=code&client_id={client_id}"
                        f"&redirect_uri=https%3A%2F%2Fgemini.google.com%2Fcb"
                        f"&scope=mcp%3Aread&code_challenge={challenge}&code_challenge_method=S256"
                        f"&state=st1"
                    )

                    # c43c92b: GET /oauth/authorize rejects Origin: null
                    conn.request("GET", auth_path, headers={"Origin": "null"})
                    r_null_get = conn.getresponse()
                    r_null_get.read()
                    self.assertEqual(r_null_get.status, 403)

                    # Normal GET returns hardened CSP with style-src nonce and no unsafe-inline
                    conn.request("GET", auth_path)
                    r_get = conn.getresponse()
                    csp = r_get.getheader("Content-Security-Policy", "")
                    page = r_get.read().decode("utf-8")
                    self.assertEqual(r_get.status, 200)
                    self.assertNotIn("unsafe-inline", csp)
                    self.assertRegex(csp, r"style-src 'nonce-[A-Za-z0-9_-]+'")
                    self.assertRegex(csp, r"script-src 'nonce-[A-Za-z0-9_-]+'")
                    self.assertNotIn("style=", page)

                    # c43c92b: POST /oauth/authorize allows Origin: null with owner_code + CSRF
                    csrf_m = re.search(r'name="csrf_token" value="([^"]+)"', page)
                    req_m = re.search(r'name="request_id" value="([^"]+)"', page)
                    self.assertIsNotNone(csrf_m)
                    self.assertIsNotNone(req_m)
                    assert csrf_m is not None and req_m is not None
                    form_body = (
                        f"owner_code={owner_code}&csrf_token={csrf_m.group(1)}"
                        f"&request_id={req_m.group(1)}&client_id={client_id}"
                        f"&redirect_uri=https%3A%2F%2Fgemini.google.com%2Fcb"
                        f"&state=st1&scope=mcp%3Aread&code_challenge={challenge}"
                        f"&code_challenge_method=S256&resource=https%3A%2F%2Ftest.example.ts.net%2Fmcp"
                    )
                    conn.request(
                        "POST",
                        "/oauth/authorize",
                        body=form_body,
                        headers={
                            "Content-Type": "application/x-www-form-urlencoded",
                            "Origin": "null",
                        },
                    )
                    r_post = conn.getresponse()
                    r_post.read()
                    self.assertEqual(r_post.status, 302)
                    conn.close()
                finally:
                    httpd.shutdown()
                    httpd.server_close()
            finally:
                for k, v in old_env.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v


class Fix09RegistryCliBundlesTests(unittest.TestCase):
    """Fix 9 (f77a56c2): registry CLI list shows bundles & JSON includes aliases/filters/scopes."""

    def test_cli_list_text_and_json_include_bundles_and_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            reg_path = Path(td) / "mcp_servers.json"
            _write_registry(
                reg_path,
                servers={
                    "alpha": {
                        "command": "python3",
                        "args": ["-c", "print(1)"],
                        "enabled": True,
                        "host_alias": "alpha-host",
                        "tools": {"allow": ["read_*"], "deny": ["read_secret"]},
                        "auth": {"scopes": ["mcp:read"]},
                    },
                    "beta": {
                        "command": "python3",
                        "args": ["-c", "print(2)"],
                        "enabled": True,
                        "auth": {"scopes": ["mcp:write"]},
                    },
                },
                bundles={
                    "combo": {
                        "servers": ["alpha", "beta"],
                        "host_alias": "combo-host",
                        "tools": {
                            "alpha": {"allow": ["read_*"]},
                            "beta": {"deny": ["drop"]},
                        },
                    }
                },
            )

            buf_text = io.StringIO()
            with redirect_stdout(buf_text):
                rc_text = registry_cli.main(["--conf-dir", td, "list"])
            self.assertEqual(rc_text, 0)
            text_out = buf_text.getvalue()
            self.assertIn("Bundles:", text_out)
            self.assertIn("combo", text_out)
            self.assertIn("combo-host", text_out)

            buf_json = io.StringIO()
            with redirect_stdout(buf_json):
                rc_json = registry_cli.main(["--conf-dir", td, "--json", "list"])
            self.assertEqual(rc_json, 0)
            data = json.loads(buf_json.getvalue())
            alpha_row = next(s for s in data["servers"] if s["id"] == "alpha")
            self.assertEqual(alpha_row["host_alias"], "alpha-host")
            self.assertEqual(alpha_row["include_tools"], ["read_*"])
            self.assertEqual(alpha_row["exclude_tools"], ["read_secret"])

            self.assertEqual(len(data["bundles"]), 1)
            bundle_row = data["bundles"][0]
            self.assertEqual(bundle_row["id"], "combo")
            self.assertEqual(bundle_row["host_alias"], "combo-host")
            self.assertEqual(bundle_row["tools"]["alpha"]["allow"], ["read_*"])
            self.assertEqual(bundle_row["tools"]["beta"]["deny"], ["drop"])
            self.assertEqual(set(bundle_row["scopes"]), {"mcp:read", "mcp:write"})


class Fix10DisabledServerSnippetsWarningTests(unittest.TestCase):
    """Fix 10 (82aa9983): build_client_snippets warns when target server is disabled."""

    def test_disabled_server_includes_warning_and_enabled_does_not(self) -> None:
        disabled = mcp_registry.ServerSpec(
            id="off-srv",
            command="python3",
            args=("-c", "print(1)"),
            enabled=False,
        )
        enabled = mcp_registry.ServerSpec(
            id="on-srv",
            command="python3",
            args=("-c", "print(1)"),
            enabled=True,
        )

        snip_off = registry_snippets.build_client_snippets(
            disabled, public_host="demo.example.ts.net"
        )
        self.assertIsNotNone(snip_off["warning"])
        self.assertIn("disabled", str(snip_off["warning"]).lower())
        gemini_off = next(c for c in snip_off["clients"] if c["id"] == "gemini_web")
        self.assertIn("Warning:", gemini_off["snippet"])
        rendered_off = registry_snippets._format_snippet_target_text(snip_off)
        self.assertIn("Warning:", rendered_off)

        snip_on = registry_snippets.build_client_snippets(
            enabled, public_host="demo.example.ts.net"
        )
        self.assertIsNone(snip_on["warning"])
        gemini_on = next(c for c in snip_on["clients"] if c["id"] == "gemini_web")
        self.assertNotIn("Warning:", gemini_on["snippet"])


if __name__ == "__main__":
    unittest.main()
