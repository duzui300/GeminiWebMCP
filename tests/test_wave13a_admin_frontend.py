#!/usr/bin/env python3
"""Unit, API, and ESM logic tests for Wave 13A (Admin Frontend Reliability, Snippets, Tester, Logs & Connect UI)."""

from __future__ import annotations

import http.client
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_SRC_DIR = os.path.join(_REPO_ROOT, "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

import admin as admin_mod  # noqa: E402
import registry as registry_mod  # noqa: E402
from admin_pkg import logs_service, mcp_tester, servers_service  # noqa: E402
from common.logging import LogRingBuffer  # noqa: E402


_STATIC_DIR = Path(_REPO_ROOT) / "src" / "admin_static"


def _read_static(rel_path: str) -> str:
    return (_STATIC_DIR / rel_path).read_text(encoding="utf-8")


def _noop_bridge_caller(method: str, path: str, body=None, timeout: float = 5.0):
    return 200, {"ok": True}, None


class TestWave13AFormsAndBundles(unittest.TestCase):
    """Items 1 & 8: Server/Bundle forms, masked env rename, import dropped_bundles, host_alias."""

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.reg_path = os.path.join(self.tmpdir.name, "servers.json")
        self.lock = threading.RLock()
        initial = {
            "version": 1,
            "default_server": "alpha",
            "servers": {
                "alpha": {
                    "command": "python3",
                    "args": ["-c", "pass"],
                    "env": {"API_KEY": "super-secret-value-1234"},
                    "auth": {"scopes": ["mcp:read"]},
                    "enabled": True,
                },
                "beta_raw": {
                    "command": "python3",
                    "args": ["-c", "pass"],
                    "enabled": True,
                },
                "gamma_off": {
                    "command": "python3",
                    "args": ["-c", "pass"],
                    "enabled": False,
                },
            },
            "bundles": {
                "dev_pack": {
                    "host_alias": "dev-pack",
                    "servers": ["alpha"],
                    "auth": {"scopes": ["mcp:read", "mcp:dev"]},
                    "tools": {"alpha": {"allow": ["ping"], "deny": ["rm"], "prefix": "a_"}},
                },
                "off_pack": {
                    "servers": ["gamma_off"],
                },
            },
        }
        with open(self.reg_path, "w", encoding="utf-8") as fh:
            json.dump(initial, fh)

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_bundle_serialization_host_alias_subdomain_url_and_has_enabled_member(self):
        status, payload = servers_service.list_servers(
            self.reg_path,
            proxy_port=8020,
            public_host="mcp.example.com",
            public_base_domain="mcp.example.com",
        )
        self.assertEqual(status, 200)
        bundles = {b["id"]: b for b in payload["bundles"]}
        self.assertIn("dev_pack", bundles)
        self.assertEqual(bundles["dev_pack"]["host_alias"], "dev-pack")
        self.assertEqual(bundles["dev_pack"]["subdomain_url"], "https://dev-pack.mcp.example.com/mcp")
        self.assertTrue(bundles["dev_pack"]["has_enabled_member"])
        self.assertEqual(bundles["dev_pack"]["scopes"], ["mcp:read", "mcp:dev"])
        self.assertEqual(
            bundles["dev_pack"]["tools"]["alpha"],
            {"allow": ["ping"], "deny": ["rm"], "prefix": "a_"},
        )
        self.assertFalse(bundles["off_pack"]["has_enabled_member"])
        self.assertEqual(bundles["off_pack"]["subdomain_url"], "")

    def test_bundle_crud_preserves_host_alias_scopes_and_tools(self):
        status, created = servers_service.create_bundle(
            {
                "id": "ops_bundle",
                "host_alias": "ops-hub",
                "servers": ["alpha"],
                "scopes": ["mcp:ops"],
                "tools": {"alpha": {"allow": ["status"], "prefix": "ops_"}},
            },
            registry_path=self.reg_path,
            registry_lock=self.lock,
            proxy_port=8020,
            public_host="mcp.example.com",
            public_base_domain="mcp.example.com",
            bridge_caller=_noop_bridge_caller,
        )
        self.assertEqual(status, 201)
        b = created["bundle"]
        self.assertEqual(b["host_alias"], "ops-hub")
        self.assertEqual(b["subdomain_url"], "https://ops-hub.mcp.example.com/mcp")
        self.assertEqual(b["scopes"], ["mcp:ops"])
        self.assertEqual(b["tools"]["alpha"]["prefix"], "ops_")

        status2, updated = servers_service.update_bundle(
            "ops_bundle",
            {
                "host_alias": "ops-v2",
                "servers": ["alpha"],
                "scopes": ["mcp:ops", "mcp:write"],
                "tools": {"alpha": {"deny": ["drop"]}},
            },
            registry_path=self.reg_path,
            registry_lock=self.lock,
            proxy_port=8020,
            public_host="mcp.example.com",
            public_base_domain="mcp.example.com",
            bridge_caller=_noop_bridge_caller,
        )
        self.assertEqual(status2, 200)
        self.assertEqual(updated["bundle"]["host_alias"], "ops-v2")
        self.assertEqual(updated["bundle"]["subdomain_url"], "https://ops-v2.mcp.example.com/mcp")
        self.assertEqual(updated["bundle"]["scopes"], ["mcp:ops", "mcp:write"])
        self.assertEqual(updated["bundle"]["tools"]["alpha"]["deny"], ["drop"])

    def test_masked_env_rename_with_original_key_preserves_secret(self):
        status, _ = servers_service.update_server(
            "alpha",
            {
                "command": "python3",
                "args": ["-c", "pass"],
                "scopes": ["mcp:read", "mcp:admin"],
                "env_entries": [{"key": "RENAMED_API_KEY", "original_key": "API_KEY", "keep": True}],
            },
            registry_path=self.reg_path,
            registry_lock=self.lock,
            proxy_port=8020,
            public_host="mcp.example.com",
            public_base_domain="mcp.example.com",
            bridge_caller=_noop_bridge_caller,
        )
        self.assertEqual(status, 200)
        reg = registry_mod.load_registry(self.reg_path)
        self.assertNotIn("API_KEY", reg.servers["alpha"].env)
        self.assertEqual(reg.servers["alpha"].env["RENAMED_API_KEY"], "super-secret-value-1234")
        self.assertEqual(list(reg.servers["alpha"].auth.scopes), ["mcp:read", "mcp:admin"])

    def test_import_replace_guard_requires_confirmation_when_bundles_dropped(self):
        # Replace-mode import that keeps all existing servers but drops bundle 'dev_pack' via ID collision.
        import_payload = {
            "mode": "replace",
            "dry_run": False,
            "confirm_replace": False,
            "config": {
                "mcpServers": {
                    "alpha": {"command": "python3", "args": ["-c", "pass"]},
                    "beta_raw": {"command": "python3", "args": ["-c", "pass"]},
                    "gamma_off": {"command": "python3", "args": ["-c", "pass"]},
                    "dev_pack": {"command": "python3", "args": ["-c", "pass"]},
                }
            },
        }
        status, err_body = servers_service.import_servers(
            import_payload,
            registry_path=self.reg_path,
            registry_lock=self.lock,
            bridge_caller=_noop_bridge_caller,
        )
        self.assertEqual(status, 409)
        self.assertEqual(err_body["error"], "confirmation_required")
        dropped_ids = [b["id"] for b in err_body["dropped_bundles"]]
        self.assertIn("dev_pack", dropped_ids)

        import_payload["confirm_replace"] = True
        status2, ok_body = servers_service.import_servers(
            import_payload,
            registry_path=self.reg_path,
            registry_lock=self.lock,
            bridge_caller=_noop_bridge_caller,
        )
        self.assertEqual(status2, 200)
        self.assertTrue(ok_body["ok"])

    def test_frontend_form_and_banner_markers(self):
        index_html = _read_static("index.html")
        servers_js = (
            _read_static("js/servers.js")
            + "\n"
            + _read_static("js/servers_form.js")
            + "\n"
            + _read_static("js/servers_import.js")
        )
        for dom_id in ("srv-scopes", "bundle-scopes", "bundle-host-alias", "bundle-tools-editor"):
            self.assertIn(f'id="{dom_id}"', index_html)
        self.assertIn("original_key", servers_js)
        self.assertIn("dropped_bundles", servers_js)
        self.assertIn("populateServerForm(res.data.server)", servers_js)
        self.assertIn("showReloadBanner", servers_js)


class TestWave13ACsrfAndAuth(unittest.TestCase):
    """Items 2 & 4: CSRF 403 recovery, logout teardown, single-flight polling, networkError."""

    def test_api_js_csrf_recovery_and_network_error_markers(self):
        api_js = _read_static("js/api.js")
        self.assertIn("invalid_csrf_token", api_js)
        self.assertIn("csrfRefreshPromise", api_js)
        self.assertIn("networkError: true", api_js)
        self.assertIn('path !== "/api/auth/login"', api_js)
        self.assertIn('path !== "/api/auth/session"', api_js)

    def test_auth_js_polling_logout_and_drawer_teardown_markers(self):
        auth_js = _read_static("js/auth.js")
        self.assertNotIn("setInterval", auth_js)
        self.assertIn("setTimeout", auth_js)
        self.assertIn("sessionGen", auth_js)
        self.assertIn("connect-drawer", auth_js)
        self.assertIn("connect-drawer-backdrop", auth_js)
        self.assertIn("owner-code-input", auth_js)


class TestWave13AWireLogs(unittest.TestCase):
    """Items 3 & 4: LogRingBuffer epoch, level normalization, burst-safe cursor, restart recovery."""

    def test_log_ring_buffer_includes_epoch(self):
        buf = LogRingBuffer(max_entries=10, service="bridge")
        self.assertTrue(isinstance(buf.epoch, str) and len(buf.epoch) >= 8)
        buf.append("INFO", "hello")
        q = buf.query(after=0, limit=10)
        self.assertEqual(q["epoch"], buf.epoch)
        self.assertEqual(q["next_seq"], 1)
        self.assertEqual(len(q["entries"]), 1)

    def test_level_normalization_warn_and_err_aliases(self):
        def fake_bridge(method, path, body=None, timeout=5.0):
            return 200, {
                "epoch": "b1",
                "next_seq": 3,
                "entries": [
                    {"seq": 1, "ts": "2026-01-01T00:00:01.000Z", "service": "bridge", "level": "WARNING", "message": "w1"},
                    {"seq": 2, "ts": "2026-01-01T00:00:02.000Z", "service": "bridge", "level": "ERROR", "message": "e1"},
                    {"seq": 3, "ts": "2026-01-01T00:00:03.000Z", "service": "bridge", "level": "INFO", "message": "i1"},
                ],
            }, None

        def fake_proxy(method, path, body=None, timeout=5.0):
            return 200, {
                "epoch": "p1",
                "next_seq": 2,
                "entries": [
                    {"seq": 1, "ts": "2026-01-01T00:00:01.500Z", "service": "proxy", "level": "WARN", "message": "w2"},
                    {"seq": 2, "ts": "2026-01-01T00:00:02.500Z", "service": "proxy", "level": "ERR", "message": "e2"},
                ],
            }, None

        _, warn_res = logs_service.get_logs(
            "level=WARN", known_secrets=(), bridge_caller=fake_bridge, proxy_caller=fake_proxy
        )
        self.assertEqual([e["message"] for e in warn_res["entries"]], ["w1", "w2"])

        _, warning_res = logs_service.get_logs(
            "level=WARNING", known_secrets=(), bridge_caller=fake_bridge, proxy_caller=fake_proxy
        )
        self.assertEqual([e["message"] for e in warning_res["entries"]], ["w1", "w2"])

        _, err_res = logs_service.get_logs(
            "level=ERR", known_secrets=(), bridge_caller=fake_bridge, proxy_caller=fake_proxy
        )
        self.assertEqual([e["message"] for e in err_res["entries"]], ["e1", "e2"])

        _, error_res = logs_service.get_logs(
            "level=ERROR", known_secrets=(), bridge_caller=fake_bridge, proxy_caller=fake_proxy
        )
        self.assertEqual([e["message"] for e in error_res["entries"]], ["e1", "e2"])

    def test_burst_safe_cursor_accounting_drops_zero_entries(self):
        bridge_entries = [
            {"seq": i, "ts": f"2026-01-01T00:00:{i:02d}.000Z", "service": "bridge", "level": "INFO", "message": f"b{i}"}
            for i in range(1, 6)
        ]
        proxy_entries = [
            {"seq": i, "ts": f"2026-01-01T00:00:{i:02d}.500Z", "service": "proxy", "level": "INFO", "message": f"p{i}"}
            for i in range(1, 6)
        ]

        def fake_bridge(method, path, body=None, timeout=5.0):
            after = int(path.split("after=")[1].split("&")[0])
            items = [e for e in bridge_entries if e["seq"] > after]
            return 200, {"epoch": "b-ep", "next_seq": 5, "entries": items}, None

        def fake_proxy(method, path, body=None, timeout=5.0):
            after = int(path.split("after=")[1].split("&")[0])
            items = [e for e in proxy_entries if e["seq"] > after]
            return 200, {"epoch": "p-ep", "next_seq": 5, "entries": items}, None

        _, page1 = logs_service.get_logs(
            "service=all&limit=5&bridge_after=0&proxy_after=0",
            known_secrets=(),
            bridge_caller=fake_bridge,
            proxy_caller=fake_proxy,
        )
        self.assertEqual(len(page1["entries"]), 5)
        self.assertEqual([e["message"] for e in page1["entries"]], ["b1", "p1", "b2", "p2", "b3"])
        self.assertEqual(page1["bridge_next_seq"], 3)
        self.assertEqual(page1["proxy_next_seq"], 2)

        qs2 = (
            f"service=all&limit=5&bridge_after={page1['bridge_next_seq']}"
            f"&proxy_after={page1['proxy_next_seq']}"
            f"&bridge_epoch={page1['bridge_epoch']}&proxy_epoch={page1['proxy_epoch']}"
        )
        _, page2 = logs_service.get_logs(
            qs2,
            known_secrets=(),
            bridge_caller=fake_bridge,
            proxy_caller=fake_proxy,
        )
        self.assertEqual(len(page2["entries"]), 5)
        self.assertEqual([e["message"] for e in page2["entries"]], ["p3", "b4", "p4", "b5", "p5"])
        self.assertEqual(page2["bridge_next_seq"], 5)
        self.assertEqual(page2["proxy_next_seq"], 5)

    def test_restart_detection_on_epoch_change_refetches_from_zero(self):
        seen_paths = []

        def fake_bridge(method, path, body=None, timeout=5.0):
            seen_paths.append(path)
            after = int(path.split("after=")[1].split("&")[0])
            entries = [
                {"seq": 1, "ts": "2026-01-01T00:01:00Z", "service": "bridge", "level": "INFO", "message": "post-restart"}
            ]
            return 200, {
                "epoch": "new-epoch",
                "next_seq": 1,
                "entries": [e for e in entries if e["seq"] > after],
            }, None

        def fake_proxy(method, path, body=None, timeout=5.0):
            return 200, {"epoch": "p1", "next_seq": 0, "entries": []}, None

        _, res = logs_service.get_logs(
            "service=bridge&bridge_after=42&bridge_epoch=old-epoch",
            known_secrets=(),
            bridge_caller=fake_bridge,
            proxy_caller=fake_proxy,
        )
        self.assertEqual(len(seen_paths), 2)
        self.assertIn("after=42", seen_paths[0])
        self.assertIn("after=0", seen_paths[1])
        self.assertEqual(res["bridge_epoch"], "new-epoch")
        self.assertEqual(res["bridge_next_seq"], 1)
        self.assertEqual([e["message"] for e in res["entries"]], ["post-restart"])


class TestWave13AOverviewTesterAndDiagnostics(unittest.TestCase):
    """Items 4, 5, 6: Tester cleanup accuracy, diagnostics cache isolation, keyed DOM reconciliation."""

    def test_mcp_tester_aggregate_server_id_and_failed_cleanup_delete(self):
        def fake_http(port, method, path, headers=None, body=None, timeout=15.0):
            payload = json.loads(body.decode("utf-8")) if isinstance(body, (bytes, bytearray)) else (body or {})
            if method == "POST" and payload.get("method") == "initialize":
                return (
                    200,
                    {"mcp-session-id": "sess-123", "content-type": "application/json"},
                    json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"serverInfo": {"name": "agg"}}}).encode(),
                    None,
                )
            if method == "POST" and payload.get("method") == "notifications/initialized":
                return 202, {"content-type": "application/json"}, b"{}", None
            if method == "POST" and payload.get("method") == "tools/list":
                return (
                    200,
                    {"content-type": "application/json"},
                    json.dumps({"jsonrpc": "2.0", "id": 2, "result": {"tools": [{"name": "ping"}]}}).encode(),
                    None,
                )
            if method == "DELETE":
                return 500, {"content-type": "application/json"}, json.dumps({"error": "cleanup_boom"}).encode(), None
            return 404, {"content-type": "application/json"}, b"{}", None

        status, res = mcp_tester.run_mcp_test(
            {"target": "bridge", "action": "tools/list", "server_id": "__aggregate__"},
            bridge_port=8010,
            proxy_port=8020,
            bridge_token="tok",
            master_bearer="mb",
            known_secrets=(),
            http_request=fake_http,
        )
        self.assertEqual(status, 200)
        self.assertEqual(res["server_id"], "__aggregate__")
        self.assertFalse(res["session_cleaned"])
        self.assertTrue(res.get("hint"))

    def test_mcp_tester_successful_cleanup_delete_marks_session_cleaned(self):
        def fake_http(port, method, path, headers=None, body=None, timeout=15.0):
            payload = json.loads(body.decode("utf-8")) if isinstance(body, (bytes, bytearray)) else (body or {})
            if method == "POST" and payload.get("method") == "initialize":
                return (
                    200,
                    {"mcp-session-id": "sess-456", "content-type": "application/json"},
                    json.dumps({"jsonrpc": "2.0", "id": 1, "result": {}}).encode(),
                    None,
                )
            if method == "POST" and payload.get("method") == "notifications/initialized":
                return 202, {"content-type": "application/json"}, b"{}", None
            if method == "POST" and payload.get("method") == "tools/list":
                return (
                    200,
                    {"content-type": "application/json"},
                    json.dumps({"jsonrpc": "2.0", "id": 2, "result": {"tools": []}}).encode(),
                    None,
                )
            if method == "DELETE":
                return 200, {"content-type": "application/json"}, json.dumps({"ok": True}).encode(), None
            return 404, {"content-type": "application/json"}, b"{}", None

        status, res = mcp_tester.run_mcp_test(
            {"target": "bridge", "action": "tools/list", "server_id": "__aggregate__"},
            bridge_port=8010,
            proxy_port=8020,
            bridge_token="tok",
            master_bearer="mb",
            known_secrets=(),
            http_request=fake_http,
        )
        self.assertEqual(status, 200)
        self.assertTrue(res["session_cleaned"])

    def test_frontend_isolation_keyed_reconciliation_and_tester_markers(self):
        logs_js = _read_static("js/logs.js")
        overview_js = _read_static("js/overview.js")
        oauth_js = _read_static("js/oauth.js")
        tester_js = _read_static("js/tester.js")

        self.assertIn("diagnosticsExportLocalData", logs_js)
        self.assertIn("resetTesterServerState", overview_js)
        self.assertIn("data-worker-key", overview_js)
        self.assertIn("data-client-id", oauth_js)
        self.assertIn("data-token-id", oauth_js)
        self.assertIn("forceTemplate", tester_js)
        self.assertIn("buildCurlCommandForSelectedStep", tester_js)
        self.assertIn("<MCP_SESSION_ID>", tester_js)


class TestWave13ASnippetsEndpoints(unittest.TestCase):
    """Item 7: GET /api/aggregated/snippets and GET /api/bundles/<id>/snippets."""

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.conf_dir = self.tmpdir.name
        self.owner_code = "wave13a-owner-code"
        for name, val in (
            ("owner_code", self.owner_code),
            ("cookie_secret", "wave13a-cookie-secret"),
            ("bridge_token", "wave13a-bridge-token"),
            ("master_bearer", "wave13a-master-bearer"),
        ):
            with open(os.path.join(self.conf_dir, name), "w", encoding="utf-8") as fh:
                fh.write(val)
        self.reg_path = os.path.join(self.conf_dir, "mcp_servers.json")
        with open(self.reg_path, "w", encoding="utf-8") as fh:
            json.dump(
                {
                    "version": 1,
                    "default_server": "alpha",
                    "servers": {
                        "alpha": {"command": "python3", "args": ["-c", "pass"], "enabled": True}
                    },
                    "bundles": {
                        "dev_pack": {"host_alias": "dev-pack", "servers": ["alpha"]},
                        "coding-tools": {"host_alias": "dev", "servers": ["alpha"]},
                    },
                },
                fh,
            )
        self.server = admin_mod.AdminServer(
            ("127.0.0.1", 0),
            conf_dir=self.conf_dir,
            bridge_port=1,
            proxy_port=8020,
            registry_path=self.reg_path,
            public_host="mcp.example.com",
            public_base_domain="mcp.example.com",
        )
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self.thread.start()
        self.cookie, self.csrf = self._login()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)
        self.tmpdir.cleanup()

    def _req(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        hdrs = {"Host": f"127.0.0.1:{self.port}"}
        if headers:
            hdrs.update(headers)
        raw = None
        if body is not None:
            raw = json.dumps(body).encode("utf-8")
            hdrs["Content-Type"] = "application/json"
            hdrs["Content-Length"] = str(len(raw))
        try:
            conn.request(method, path, body=raw, headers=hdrs)
            resp = conn.getresponse()
            data = resp.read().decode("utf-8")
            return resp.status, dict(resp.getheaders()), json.loads(data) if data else {}
        finally:
            conn.close()

    def _login(self):
        status, hdrs, body = self._req(
            "POST",
            "/api/auth/login",
            body={"owner_code": self.owner_code},
            headers={"Origin": f"http://127.0.0.1:{self.port}"},
        )
        self.assertEqual(status, 200)
        set_cookie = hdrs.get("Set-Cookie") or hdrs.get("set-cookie") or ""
        return set_cookie.split(";", 1)[0], body["csrf_token"]

    def test_aggregated_and_bundle_snippets_endpoints(self):
        auth_hdrs = {"Cookie": self.cookie}

        # 200 Aggregated snippets
        reg = registry_mod.load_registry(self.reg_path)
        status, _, body = self._req("GET", "/api/aggregated/snippets", headers=auth_hdrs)
        self.assertEqual(status, 200)
        self.assertEqual(body["kind"], "aggregated")
        expected_agg = registry_mod.build_aggregated_snippets(
            reg, public_host="mcp.example.com", proxy_port=8020, public_base_domain="mcp.example.com"
        )
        self.assertEqual(body["snippets"], expected_agg["snippets"])

        # 405 on POST /api/aggregated/snippets
        mut_hdrs = {
            "Cookie": self.cookie,
            "Origin": f"http://127.0.0.1:{self.port}",
            "X-CSRF-Token": self.csrf,
        }
        status_405, _, _ = self._req("POST", "/api/aggregated/snippets", body={}, headers=mut_hdrs)
        self.assertEqual(status_405, 405)

        # 200 Bundle snippets (underscored ID with host_alias)
        status_b, _, body_b = self._req("GET", "/api/bundles/dev_pack/snippets", headers=auth_hdrs)
        self.assertEqual(status_b, 200)
        self.assertEqual(body_b["kind"], "bundle")
        self.assertEqual(body_b["bundle_id"], "dev_pack")
        self.assertEqual(body_b["host_alias"], "dev-pack")
        self.assertEqual(body_b["subdomain_url"], "https://dev-pack.mcp.example.com/mcp")
        self.assertEqual(body_b["primary_url"], "https://dev-pack.mcp.example.com/mcp")
        self.assertEqual(body_b["endpoint_path"], "/mcp/dev_pack")
        self.assertEqual(body_b["public_url"], "https://mcp.example.com/mcp/dev_pack")
        self.assertEqual(body_b["local_url"], "http://127.0.0.1:8020/mcp/dev_pack")
        expected_b = registry_mod.build_bundle_snippets(
            reg.bundles["dev_pack"],
            snapshot=reg,
            public_host="mcp.example.com",
            proxy_port=8020,
            public_base_domain="mcp.example.com",
        )
        self.assertEqual(body_b["snippets"], expected_b["snippets"])

        # 200 Bundle snippets (DNS-valid ID with custom host_alias)
        status_c, _, body_c = self._req("GET", "/api/bundles/coding-tools/snippets", headers=auth_hdrs)
        self.assertEqual(status_c, 200)
        self.assertEqual(body_c["bundle_id"], "coding-tools")
        self.assertEqual(body_c["host_alias"], "dev")
        self.assertEqual(body_c["subdomain_url"], "https://dev.mcp.example.com/mcp")
        self.assertEqual(body_c["primary_url"], "https://dev.mcp.example.com/mcp")
        self.assertEqual(body_c["endpoint_path"], "/mcp/coding-tools")
        self.assertEqual(body_c["public_url"], "https://mcp.example.com/mcp/coding-tools")

        # 404 Unknown bundle
        status_404, _, _ = self._req("GET", "/api/bundles/nonexistent/snippets", headers=auth_hdrs)
        self.assertEqual(status_404, 404)

        # 405 on POST /api/bundles/dev_pack/snippets
        status_b405, _, _ = self._req("POST", "/api/bundles/dev_pack/snippets", body={}, headers=mut_hdrs)
        self.assertEqual(status_b405, 405)


@unittest.skipUnless(shutil.which("node"), "Node.js not available for ESM logic checks")
class TestWave13ANodeEsmLogic(unittest.TestCase):
    """Direct Node.js ESM tests for exported frontend helpers."""

    def _run_node(self, script: str) -> dict:
        proc = subprocess.run(
            ["node", "--input-type=module", "-e", script],
            cwd=_REPO_ROOT,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"Node failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")
        return json.loads(proc.stdout.strip())

    def test_normalize_log_level_and_curl_sanitization_and_reverse_proxy(self):
        script = r"""
globalThis.document = {
  getElementById: () => null,
  querySelectorAll: () => [],
  createElement: () => ({ className: "", style: {}, appendChild() {}, setAttribute() {}, addEventListener() {} }),
  createDocumentFragment: () => ({ appendChild() {} }),
  addEventListener: () => {},
};
globalThis.window = { location: { origin: "http://127.0.0.1:8030" }, addEventListener: () => {} };

const { normalizeLogLevel } = await import("./src/admin_static/js/logs.js");
const { buildCurlCommandForSelectedStep } = await import("./src/admin_static/js/tester.js");
const { isValidDnsLabel, buildReverseProxySnippet } = await import("./src/admin_static/js/connect.js");

const cleanedRes = {
  endpoint: "https://mcp.example.com/mcp",
  session_cleaned: true,
  steps: [
    {
      name: "initialize",
      method: "POST",
      path: "/mcp",
      request_headers: { "Content-Type": "application/json" },
      request_body: { jsonrpc: "2.0", id: 1, method: "initialize", params: {} },
    },
    {
      name: "tools/list",
      method: "POST",
      path: "/mcp",
      request_headers: { "Content-Type": "application/json", "Mcp-Session-Id": "sess_deadbeef" },
      request_body: { jsonrpc: "2.0", id: 2, method: "tools/list", params: {} },
    },
  ],
};
const uncleanedRes = { ...cleanedRes, session_cleaned: false };

const curlInit = buildCurlCommandForSelectedStep(cleanedRes, 0);
const curlCleaned = buildCurlCommandForSelectedStep(cleanedRes, 1);
const curlUncleaned = buildCurlCommandForSelectedStep(uncleanedRes, 1);

const caddy = buildReverseProxySnippet(
  "caddy",
  "mcp.example.com",
  [
    { id: "alpha", enabled: true, subdomain_url: "https://alpha.mcp.example.com/mcp" },
    { id: "bad_raw", enabled: true, subdomain_url: null },
  ],
  8020,
  [
    { id: "dev_pack", host_alias: "dev-pack", has_enabled_member: true, subdomain_url: "https://dev-pack.mcp.example.com/mcp" },
    { id: "off_pack", host_alias: "off-pack", has_enabled_member: false, subdomain_url: "https://off-pack.mcp.example.com/mcp" },
  ]
);

console.log(JSON.stringify({
  warnFromWarn: normalizeLogLevel("WARN"),
  warnFromWarning: normalizeLogLevel("WARNING"),
  errFromErr: normalizeLogLevel("ERR"),
  errFromError: normalizeLogLevel("ERROR"),
  info: normalizeLogLevel("info"),
  dnsOk: isValidDnsLabel("dev-pack"),
  dnsBad: isValidDnsLabel("bad_raw"),
  curlCleaned,
  curlUncleaned,
  curlInit,
  caddy,
}));
"""
        out = self._run_node(script)
        self.assertEqual(out["warnFromWarn"], "WARNING")
        self.assertEqual(out["warnFromWarning"], "WARNING")
        self.assertEqual(out["errFromErr"], "ERROR")
        self.assertEqual(out["errFromError"], "ERROR")
        self.assertEqual(out["info"], "INFO")
        self.assertTrue(out["dnsOk"])
        self.assertFalse(out["dnsBad"])

        # Cleaned step replaces session ID with placeholder and prepends comment
        self.assertIn("<MCP_SESSION_ID>", out["curlCleaned"])
        self.assertNotIn("sess_deadbeef", out["curlCleaned"])
        self.assertTrue(out["curlCleaned"].startswith("# Note:"))

        # Uncleaned step keeps session ID verbatim
        self.assertIn("sess_deadbeef", out["curlUncleaned"])
        self.assertFalse(out["curlUncleaned"].startswith("# Note:"))

        # Initialize step has no session comment
        self.assertFalse(out["curlInit"].startswith("# Note:"))

        # Reverse proxy snippet includes valid server + active bundle with host_alias, excludes bad_raw and off_pack
        self.assertIn("alpha.mcp.example.com", out["caddy"])
        self.assertIn("dev-pack.mcp.example.com", out["caddy"])
        self.assertNotIn("bad_raw", out["caddy"])
        self.assertNotIn("off-pack", out["caddy"])


if __name__ == "__main__":
    unittest.main()
