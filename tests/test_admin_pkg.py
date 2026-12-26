#!/usr/bin/env python3
"""Direct socket-free unit tests for src/admin_pkg/ service modules."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import time
import unittest

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_SRC_DIR = os.path.join(_REPO_ROOT, "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from admin_pkg import (  # noqa: E402
    auth,
    diagnostics_service,
    logs_service,
    mcp_tester,
    oauth_service,
    rpc_client,
    servers_service,
)
import registry as registry_mod  # noqa: E402


class TestAdminAuthModule(unittest.TestCase):
    def test_sign_and_verify_session_cookie_lifecycle(self):
        secret = "unit-cookie-secret"
        now = 1_700_000_000.0
        token = auth.sign_session_cookie(secret, "csrf_abc", int(now) + 3600)

        verified = auth.verify_session_cookie(secret, token, now=now + 10)
        self.assertEqual(verified, {"exp": int(now) + 3600, "csrf": "csrf_abc"})

        # Wrong secret fails
        self.assertIsNone(auth.verify_session_cookie("wrong-secret", token, now=now + 10))
        # Tampered payload fails
        self.assertIsNone(auth.verify_session_cookie(secret, token + "x", now=now + 10))
        # Expired cookie fails
        self.assertIsNone(auth.verify_session_cookie(secret, token, now=now + 3601))

    def test_validate_request_boundary_and_csrf(self):
        allowed = frozenset({"127.0.0.1:8030", "localhost:8030"})

        # Valid GET
        self.assertIsNone(
            auth.validate_request_boundary("GET", {"Host": "127.0.0.1:8030"}, allowed)
        )
        # Forwarding header rejected
        self.assertEqual(
            auth.validate_request_boundary(
                "GET",
                {"Host": "127.0.0.1:8030", "X-Forwarded-For": "1.2.3.4"},
                allowed,
            ),
            (403, "forbidden_forwarding_header"),
        )
        # Non-loopback host rejected
        self.assertEqual(
            auth.validate_request_boundary("GET", {"Host": "evil.test:8030"}, allowed),
            (403, "invalid_host"),
        )
        # Mutating method without Origin rejected
        self.assertEqual(
            auth.validate_request_boundary("POST", {"Host": "127.0.0.1:8030"}, allowed),
            (403, "forbidden_origin"),
        )
        # Mutating method with matching Origin passes
        self.assertIsNone(
            auth.validate_request_boundary(
                "POST",
                {"Host": "127.0.0.1:8030", "Origin": "http://127.0.0.1:8030"},
                allowed,
            )
        )

    def test_login_logout_and_authenticate_request(self):
        secret = "cookie-sec-123"
        now = 1_700_000_000.0
        status, payload, hdrs = auth.build_login_response(
            {"owner_code": "my-owner-code"}, "my-owner-code", secret, now=now
        )
        self.assertEqual(status, 200)
        self.assertTrue(payload["ok"])
        cookie_pair = hdrs[0][1].split(";", 1)[0]

        # Valid auth without CSRF
        sess, err = auth.authenticate_request({"Cookie": cookie_pair}, secret, now=now + 5)
        self.assertIsNone(err)
        self.assertEqual(sess["csrf"], payload["csrf_token"])

        # Missing CSRF fails when required
        _, err = auth.authenticate_request(
            {"Cookie": cookie_pair}, secret, require_csrf=True, now=now + 5
        )
        self.assertEqual(err, (403, "invalid_csrf_token"))

        # Valid CSRF succeeds
        sess, err = auth.authenticate_request(
            {"Cookie": cookie_pair, "X-CSRF-Token": payload["csrf_token"]},
            secret,
            require_csrf=True,
            now=now + 5,
        )
        self.assertIsNone(err)
        self.assertIsNotNone(sess)

        # Logout clears cookie
        l_status, l_payload, l_hdrs = auth.build_logout_response()
        self.assertEqual(l_status, 200)
        self.assertTrue(l_payload["ok"])
        self.assertIn("Max-Age=0", l_hdrs[0][1])


class TestAdminRpcClientModule(unittest.TestCase):
    def test_parse_json_or_sse_and_redaction(self):
        self.assertEqual(
            rpc_client.parse_json_or_sse(b'{"ok":true}', "application/json"),
            {"ok": True},
        )
        sse_raw = b'event: message\ndata: {"jsonrpc":"2.0","id":1,"result":{"ok":1}}\n\n'
        self.assertEqual(
            rpc_client.parse_json_or_sse(sse_raw, "text/event-stream"),
            {"jsonrpc": "2.0", "id": 1, "result": {"ok": 1}},
        )

        hdrs = rpc_client.redact_headers(
            {"Authorization": "Bearer secret1", "X-Bridge-Token": "tok1", "X-Custom": "val tok1"},
            extra_secrets=("tok1",),
        )
        self.assertEqual(hdrs["Authorization"], "[REDACTED]")
        self.assertEqual(hdrs["X-Bridge-Token"], "[REDACTED]")
        self.assertNotIn("tok1", hdrs["X-Custom"])

    def test_call_bridge_and_proxy_inject_token_without_origin(self):
        captured = []

        def fake_http(port, method, path, *, headers=None, body=None, timeout=4.0):
            captured.append((port, method, path, headers, body))
            return 200, {"Content-Type": "application/json"}, b'{"ok":true}', None

        st, data, err = rpc_client.call_bridge(
            8010, "btok", "POST", "/internal/reload", body=b"{}", http_request=fake_http
        )
        self.assertEqual((st, data, err), (200, {"ok": True}, None))
        self.assertEqual(captured[-1][3].get("X-Bridge-Token"), "btok")
        self.assertNotIn("Origin", captured[-1][3])

        st, data, err = rpc_client.call_proxy(
            8020, "btok", "GET", "/internal/oauth/state", http_request=fake_http
        )
        self.assertEqual((st, data, err), (200, {"ok": True}, None))
        self.assertEqual(captured[-1][0], 8020)
        self.assertEqual(captured[-1][3].get("X-Bridge-Token"), "btok")


class TestAdminServersService(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.registry_path = os.path.join(self.tmpdir.name, "mcp_servers.json")
        self.lock = threading.RLock()
        registry_mod.save_registry(
            {
                "version": 1,
                "default_server": "alpha",
                "servers": {
                    "alpha": {
                        "command": "python3",
                        "args": ["-c", "print(1)"],
                        "env": {"SECRET_A": "real-secret-a", "REMOVE_ME": "old"},
                        "enabled": True,
                        "pool": {"pool_size": 2, "idle_ttl": 60},
                    }
                },
            },
            path=self.registry_path,
        )

    def tearDown(self):
        registry_mod.clear_cache()
        self.tmpdir.cleanup()

    def test_crud_masked_env_preservation_and_import_dry_run(self):
        reload_calls = []

        def fake_bridge(method, path, **kwargs):
            reload_calls.append((method, path))
            return 200, {"ok": True, "servers": ["alpha"], "default_server": "alpha"}, None

        # List masks env secrets
        st, listed = servers_service.list_servers(
            self.registry_path, proxy_port=8020, public_host="mcp.test"
        )
        self.assertEqual(st, 200)
        self.assertNotIn("real-secret-a", json.dumps(listed))

        # Update preserves masked secret via env_entries
        st, updated = servers_service.update_server(
            "alpha",
            {
                "command": "python3",
                "args": ["-c", "print(2)"],
                "env_entries": [
                    {"key": "SECRET_A", "value": servers_service.MASKED_ENV_PLACEHOLDER, "keep": True},
                    {"key": "NEW_VAR", "value": "fresh", "keep": False},
                ],
            },
            registry_path=self.registry_path,
            registry_lock=self.lock,
            proxy_port=8020,
            public_host="mcp.test",
            bridge_caller=fake_bridge,
        )
        self.assertEqual(st, 200)
        self.assertTrue(updated["reload"]["reloaded"])
        snap = registry_mod.load_registry(path=self.registry_path)
        self.assertEqual(snap.servers["alpha"].env, {"SECRET_A": "real-secret-a", "NEW_VAR": "fresh"})

        # Dry-run import does not persist or trigger reload
        reloads_before = len(reload_calls)
        st, dry = servers_service.import_servers(
            {
                "dry_run": True,
                "mode": "merge",
                "config": {"mcpServers": {"Beta One": {"command": "node", "args": ["b.js"]}}},
            },
            registry_path=self.registry_path,
            registry_lock=self.lock,
            bridge_caller=fake_bridge,
        )
        self.assertEqual(st, 200)
        self.assertTrue(dry["dry_run"])
        self.assertIsNone(dry["reload"])
        self.assertEqual(len(reload_calls), reloads_before)
        self.assertNotIn("beta-one", registry_mod.load_registry(path=self.registry_path).servers)

        # Cannot delete last remaining server
        st, err = servers_service.delete_server(
            "alpha",
            registry_path=self.registry_path,
            registry_lock=self.lock,
            bridge_caller=fake_bridge,
        )
        self.assertEqual(st, 400)
        self.assertEqual(err["error"], "cannot_delete_last_server")


class TestAdminOAuthService(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.conf_dir = self.tmpdir.name
        self.store_path = os.path.join(self.conf_dir, "store.json")

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_offline_refresh_ttl_guard_matches_live_proxy(self):
        now = 1_700_000_000.0
        far_future = now + 80 * 365 * 86400
        with open(self.store_path, "w", encoding="utf-8") as f:
            json.dump(
                {
                    "clients": {},
                    "codes": {},
                    "access": {},
                    "refresh": {
                        "mcp_rt_far_future_token_000001": {
                            "client_id": "cli_1",
                            "scope": "mcp:read",
                            "resource": "/mcp/alpha",
                            "created": now - 10,
                            "exp": far_future,
                            "non_expiring": False,
                        }
                    },
                    "pending": {},
                },
                f,
            )

        # When REFRESH_TTL == 0, far-future exp (> 50 years) is treated as non_expiring
        st_zero = oauth_service.build_sanitized_oauth_state_from_store(
            self.conf_dir, self.store_path, now=now, refresh_ttl=0
        )
        self.assertTrue(st_zero["tokens"][0]["non_expiring"])
        self.assertEqual(st_zero["tokens"][0]["expires_at"], 0)

        # When REFRESH_TTL > 0, non_expiring=False with far-future exp stays expiring
        st_pos = oauth_service.build_sanitized_oauth_state_from_store(
            self.conf_dir, self.store_path, now=now, refresh_ttl=3600
        )
        self.assertFalse(st_pos["tokens"][0]["non_expiring"])
        self.assertEqual(st_pos["tokens"][0]["expires_at"], far_future)

    def test_offline_client_and_token_revocation(self):
        now = int(time.time())
        raw_tok = "mcp_at_unit_secret_token_987654321"
        with open(self.store_path, "w", encoding="utf-8") as f:
            json.dump(
                {
                    "clients": {"c1": {"name": "C1", "secret": "s1", "redirect_uris": [], "created": now}},
                    "codes": {"k1": {"client_id": "c1", "exp": now + 60}},
                    "access": {raw_tok: {"client_id": "c1", "scope": "mcp:read", "created": now, "exp": now + 300}},
                    "refresh": {},
                    "pending": {},
                },
                f,
            )

        def offline_proxy(*args, **kwargs):
            return None, None, "connection refused"

        st, state = oauth_service.get_oauth_state(
            conf_dir=self.conf_dir, store_path=self.store_path, proxy_caller=offline_proxy
        )
        self.assertEqual(st, 200)
        self.assertEqual(state["source"], "offline_store")
        tid = state["tokens"][0]["token_id"]

        st, res = oauth_service.revoke_tokens(
            {"token_id": tid},
            conf_dir=self.conf_dir,
            store_path=self.store_path,
            proxy_caller=offline_proxy,
        )
        self.assertEqual(st, 200)
        self.assertEqual(res["type"], "access")

        st, res = oauth_service.revoke_client(
            "c1",
            conf_dir=self.conf_dir,
            store_path=self.store_path,
            proxy_caller=offline_proxy,
        )
        self.assertEqual(st, 200)
        self.assertEqual(res["revoked"]["codes"], 1)


class TestAdminLogsService(unittest.TestCase):
    def test_get_logs_merges_chronologically_and_redacts(self):
        def fake_bridge(method, path, **kwargs):
            return 200, {
                "next_seq": 5,
                "entries": [
                    {"seq": 2, "ts": "2026-12-23T10:00:02Z", "level": "INFO", "message": "bridge supersecret_val"},
                ],
            }, None

        def fake_proxy(method, path, **kwargs):
            return 200, {
                "next_seq": 3,
                "entries": [
                    {"seq": 1, "ts": "2026-12-23T10:00:01Z", "level": "ERROR", "message": "proxy first"},
                ],
            }, None

        st, res = logs_service.get_logs(
            "service=all&limit=10",
            known_secrets=("supersecret_val",),
            bridge_caller=fake_bridge,
            proxy_caller=fake_proxy,
        )
        self.assertEqual(st, 200)
        self.assertEqual([e["service"] for e in res["entries"]], ["proxy", "bridge"])
        self.assertNotIn("supersecret_val", res["entries"][1]["message"])
        self.assertIn("[REDACTED]", res["entries"][1]["message"])

    def test_get_overview_pending_expiry_metadata(self):
        now = time.time()
        with tempfile.TemporaryDirectory() as tmpdir:
            registry_path = os.path.join(tmpdir, "mcp_servers.json")
            store_path = os.path.join(tmpdir, "store.json")
            registry_mod.save_registry(
                {
                    "version": 1,
                    "default_server": "alpha",
                    "servers": {
                        "alpha": {
                            "command": "python3",
                            "args": ["-c", "print(1)"],
                            "enabled": True,
                            "pool": {"pool_size": 2, "idle_ttl": 60},
                        }
                    },
                },
                path=registry_path,
            )

            def fake_bridge(method, path, **kwargs):
                return 200, {"ok": True, "workers": [], "sessions": []}, None

            # 1. Live proxy with multiple pending records picks earliest expires_at
            def proxy_with_pending(method, path, **kwargs):
                return 200, {
                    "pending": [
                        {"request_id": "r2", "created_at": now - 10, "expires_at": now + 290},
                        {"request_id": "r1", "created_at": now - 100, "expires_at": now + 200},
                    ],
                    "clients": [],
                    "tokens": [],
                }, None

            st, ov = logs_service.get_overview(
                bind_host="127.0.0.1",
                bound_port=8030,
                bridge_port=8010,
                proxy_port=8020,
                public_host="",
                conf_dir=tmpdir,
                store_path=store_path,
                registry_path=registry_path,
                bridge_caller=fake_bridge,
                proxy_caller=proxy_with_pending,
            )
            self.assertEqual(st, 200)
            self.assertEqual(ov["oauth"]["pending_count"], 2)
            self.assertAlmostEqual(ov["oauth"]["earliest_pending_expires_at"], now + 200, places=3)
            self.assertEqual(ov["oauth"]["pending_ttl_seconds"], 300)

            # 2. Empty pending list defaults cleanly
            def proxy_empty(method, path, **kwargs):
                return 200, {"pending": [], "clients": [], "tokens": []}, None

            st, ov_empty = logs_service.get_overview(
                bind_host="127.0.0.1",
                bound_port=8030,
                bridge_port=8010,
                proxy_port=8020,
                public_host="",
                conf_dir=tmpdir,
                store_path=store_path,
                registry_path=registry_path,
                bridge_caller=fake_bridge,
                proxy_caller=proxy_empty,
            )
            self.assertEqual(st, 200)
            self.assertIsNone(ov_empty["oauth"]["earliest_pending_expires_at"])
            self.assertEqual(ov_empty["oauth"]["pending_ttl_seconds"], 300)

            # 3. Offline store fallback also populates earliest_pending_expires_at
            with open(store_path, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "clients": {},
                        "codes": {},
                        "access": {},
                        "refresh": {},
                        "pending": {
                            "off_1": {
                                "client_id": "c1",
                                "status": "pending",
                                "created_at": now - 50,
                                "expires_at": now + 130,
                            }
                        },
                    },
                    f,
                )

            def proxy_offline(method, path, **kwargs):
                return None, None, "connection refused"

            def fake_http_offline(port, method, path, **kwargs):
                return None, {}, b"", "connection refused"

            st, ov_off = logs_service.get_overview(
                bind_host="127.0.0.1",
                bound_port=8030,
                bridge_port=8010,
                proxy_port=8020,
                public_host="",
                conf_dir=tmpdir,
                store_path=store_path,
                registry_path=registry_path,
                bridge_caller=fake_bridge,
                proxy_caller=proxy_offline,
                http_request=fake_http_offline,
            )
            self.assertEqual(st, 200)
            self.assertEqual(ov_off["oauth"]["source"], "offline_store")
            self.assertEqual(ov_off["oauth"]["pending_count"], 1)
            self.assertAlmostEqual(ov_off["oauth"]["earliest_pending_expires_at"], now + 130, places=3)
            self.assertEqual(ov_off["oauth"]["pending_ttl_seconds"], 180)
            registry_mod.clear_cache()


class TestAdminMcpTester(unittest.TestCase):
    def test_validation_and_guaranteed_delete_cleanup_on_failure(self):
        # Unconfirmed tools/call rejected
        st, err = mcp_tester.run_mcp_test(
            {"target": "bridge", "tool_name": "echo", "confirm_tool_call": False},
            bridge_port=8010,
            proxy_port=8020,
            bridge_token="btok",
            master_bearer="mbearer",
            known_secrets=("btok", "mbearer"),
        )
        self.assertEqual(st, 400)
        self.assertEqual(err["error"], "confirmation_required")

        # Simulated failure during tools/list still executes DELETE cleanup in finally
        calls = []

        def fake_http(port, method, path, *, headers=None, body=None, timeout=15.0):
            calls.append((method, path, headers))
            if method == "DELETE":
                return 200, {"Content-Type": "application/json"}, b'{"ok":true}', None
            req_obj = json.loads(body.decode("utf-8"))
            rpc_method = req_obj["method"]
            if rpc_method == "initialize":
                return (
                    200,
                    {"Content-Type": "application/json", "Mcp-Session-Id": "sess-unit-1"},
                    json.dumps({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": {"protocolVersion": "2025-03-26", "serverInfo": {"name": "unit"}},
                    }).encode("utf-8"),
                    None,
                )
            if rpc_method == "notifications/initialized":
                return 202, {"Content-Type": "application/json"}, b"{}", None
            return (
                500,
                {"Content-Type": "application/json"},
                b'{"jsonrpc":"2.0","id":2,"error":{"code":-32000,"message":"boom"}}',
                None,
            )

        st, res = mcp_tester.run_mcp_test(
            {"target": "bridge", "server_id": "alpha"},
            bridge_port=8010,
            proxy_port=8020,
            bridge_token="secret-bridge-tok",
            master_bearer="secret-master-bearer",
            known_secrets=("secret-bridge-tok", "secret-master-bearer"),
            http_request=fake_http,
        )
        self.assertEqual(st, 200)
        self.assertFalse(res["ok"])
        self.assertTrue(res["session_cleaned"])
        self.assertEqual([s["step"] for s in res["steps"]], [
            "initialize",
            "notifications/initialized",
            "tools/list",
            "cleanup (DELETE)",
        ])
        self.assertEqual(calls[-1][0], "DELETE")
        self.assertEqual(calls[-1][2]["Mcp-Session-Id"], "sess-unit-1")
        self.assertNotIn("secret-bridge-tok", json.dumps(res))


class TestAdminWave8BFeatures(unittest.TestCase):
    def setUp(self):
        registry_mod.clear_cache()
        self.tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmpdir.cleanup)
        self.addCleanup(registry_mod.clear_cache)
        self.reg_path = os.path.join(self.tmpdir.name, "mcp_servers.json")
        self.lock = threading.RLock()
        self.bridge_calls = []
        registry_mod.save_registry(
            {
                "version": 1,
                "default_server": "alpha",
                "aggregate_mode": "aggregated",
                "servers": {
                    "alpha": {
                        "command": "python3",
                        "args": ["-m", "alpha"],
                        "env": {"ALPHA_SECRET": "ghp_NeverLeakAlphaSecret123456"},
                        "description": "Alpha server",
                    },
                    "beta": {
                        "command": "python3",
                        "args": ["-m", "beta"],
                        "description": "Beta server",
                    },
                },
            },
            path=self.reg_path,
        )

    def _bridge_caller(self, method, path, body=None, timeout=5.0):
        self.bridge_calls.append((method, path))
        return 200, {"reloaded": True}, None

    def test_validate_server_no_disk_write_and_structured_errors(self):
        with open(self.reg_path, "r", encoding="utf-8") as f:
            before = f.read()
        # Invalid spec -> 200 ok=False with structured errors[]
        st, res = servers_service.validate_server(
            {"id": "BAD ID!", "command": ""},
            registry_path=self.reg_path,
            registry_lock=self.lock,
        )
        self.assertEqual(st, 200)
        self.assertFalse(res["ok"])
        self.assertFalse(res["valid"])
        self.assertTrue(res["errors"])
        self.assertTrue(any(e.get("field") in ("id", "command", "") for e in res["errors"]))

        # Valid spec with preflight warnings -> 200 ok=True, warnings[], zero secret leak
        secret = "ghp_ValidateSecretValue000111222"
        st, res = servers_service.validate_server(
            {
                "id": "gamma",
                "command": "nonexistent-binary-wave8b",
                "cwd": os.path.join(self.tmpdir.name, "does_not_exist"),
                "env": {"GH_TOKEN": secret},
            },
            registry_path=self.reg_path,
            registry_lock=self.lock,
        )
        self.assertEqual(st, 200)
        self.assertTrue(res["ok"])
        self.assertTrue(res["valid"])
        codes = [w["code"] for w in res["warnings"]]
        self.assertIn("command_not_found", codes)
        self.assertIn("cwd_not_found", codes)
        self.assertIn("plaintext_secret", codes)
        self.assertNotIn(secret, json.dumps(res))
        with open(self.reg_path, "r", encoding="utf-8") as f:
            self.assertEqual(f.read(), before)

    def test_import_enriched_diff_and_replace_confirmation_guard(self):
        import_payload = {
            "mcpServers": {
                "Alpha": {
                    "command": "python3",
                    "args": ["-m", "alpha_v2"],
                },
                "New Tool": {
                    "command": "nonexistent-wave8b-tool",
                    "args": ["--serve"],
                },
            }
        }
        # Dry run in replace mode shows added, overwritten (with changed_fields), removed, renamed_ids, warnings
        st, dry = servers_service.import_servers(
            {"config": import_payload, "mode": "replace", "dry_run": True},
            registry_path=self.reg_path,
            registry_lock=self.lock,
            bridge_caller=self._bridge_caller,
        )
        self.assertEqual(st, 200)
        self.assertTrue(dry["ok"])
        self.assertTrue(dry["dry_run"])
        self.assertEqual(dry["added"], ["new-tool"])
        self.assertEqual(dry["removed"], ["beta"])
        self.assertEqual(len(dry["overwritten"]), 1)
        self.assertEqual(dry["overwritten"][0]["id"], "alpha")
        self.assertIn("args", dry["overwritten"][0]["changed_fields"])
        self.assertIn("New Tool", dry["renamed_ids"])
        self.assertTrue(dry["warnings"])

        # Applying replace mode without confirm_replace=True -> HTTP 409 confirmation_required
        st, guard = servers_service.import_servers(
            {"config": import_payload, "mode": "replace", "dry_run": False},
            registry_path=self.reg_path,
            registry_lock=self.lock,
            bridge_caller=self._bridge_caller,
        )
        self.assertEqual(st, 409)
        self.assertEqual(guard.get("error"), "confirmation_required")
        self.assertEqual(guard["removed"], ["beta"])
        self.assertIsNotNone(registry_mod.get_server("beta", path=self.reg_path))

        # Applying replace mode WITH confirm_replace=True -> HTTP 200
        st, applied = servers_service.import_servers(
            {"config": import_payload, "mode": "replace", "dry_run": False, "confirm_replace": True},
            registry_path=self.reg_path,
            registry_lock=self.lock,
            bridge_caller=self._bridge_caller,
        )
        self.assertEqual(st, 200)
        self.assertTrue(applied["ok"])
        self.assertFalse(applied["dry_run"])
        self.assertIsNone(registry_mod.get_server("beta", path=self.reg_path))
        self.assertIsNotNone(registry_mod.get_server("new-tool", path=self.reg_path))

    def test_multi_mcp_fields_bundles_crud_and_snippets(self):
        # Create server with multi-MCP fields
        st, created = servers_service.create_server(
            {
                "id": "fs",
                "command": "python3",
                "args": ["-m", "fs"],
                "host_alias": "fs-sub",
                "include_tools": ["read_*"],
                "exclude_tools": ["read_secret"],
                "tool_prefix": "fs_",
                "session_isolation": "exclusive",
                "recycle_on_close": True,
            },
            registry_path=self.reg_path,
            registry_lock=self.lock,
            proxy_port=8020,
            public_host="mcp.example.com",
            public_base_domain="mcp.example.com",
            bridge_caller=self._bridge_caller,
        )
        self.assertEqual(st, 201, created)
        srv = created["server"]
        self.assertEqual(srv["host_alias"], "fs-sub")
        self.assertEqual(srv["include_tools"], ["read_*"])
        self.assertEqual(srv["exclude_tools"], ["read_secret"])
        self.assertEqual(srv["tool_prefix"], "fs_")
        self.assertEqual(srv["session_isolation"], "exclusive")
        self.assertTrue(srv["recycle_on_close"])
        self.assertEqual(srv["subdomain_url"], "https://fs-sub.mcp.example.com/mcp")

        # Create, list, update, delete virtual bundle
        st, b_created = servers_service.create_bundle(
            {"id": "dev-bundle", "servers": ["alpha", "fs"], "description": "Dev tools"},
            registry_path=self.reg_path,
            registry_lock=self.lock,
            proxy_port=8020,
            public_host="mcp.example.com",
            bridge_caller=self._bridge_caller,
        )
        self.assertEqual(st, 201, b_created)
        self.assertEqual(b_created["bundle"]["public_url"], "https://mcp.example.com/mcp/dev-bundle")

        st, b_updated = servers_service.update_bundle(
            "dev-bundle",
            {"servers": ["alpha", "fs", "beta"], "description": "Updated dev"},
            registry_path=self.reg_path,
            registry_lock=self.lock,
            proxy_port=8020,
            public_host="mcp.example.com",
            bridge_caller=self._bridge_caller,
        )
        self.assertEqual(st, 200, b_updated)
        self.assertEqual(b_updated["bundle"]["servers"], ["alpha", "fs", "beta"])

        # Deleting server "fs" cleans up bundle member reference
        st, _ = servers_service.delete_server(
            "fs",
            registry_path=self.reg_path,
            registry_lock=self.lock,
            bridge_caller=self._bridge_caller,
        )
        self.assertEqual(st, 200)
        st, b_list = servers_service.list_bundles(
            self.reg_path, proxy_port=8020, public_host="mcp.example.com"
        )
        self.assertEqual(st, 200)
        self.assertEqual(b_list["bundles"][0]["servers"], ["alpha", "beta"])

        # Delete bundle
        st, b_del = servers_service.delete_bundle(
            "dev-bundle",
            registry_path=self.reg_path,
            registry_lock=self.lock,
            bridge_caller=self._bridge_caller,
        )
        self.assertEqual(st, 200, b_del)
        _, b_empty = servers_service.list_bundles(self.reg_path, proxy_port=8020, public_host="")
        self.assertEqual(b_empty["bundles"], [])

        # Client snippets 200 & 404 (zero secret leakage)
        st, snip = servers_service.get_server_snippets(
            "alpha",
            registry_path=self.reg_path,
            proxy_port=8020,
            public_host="mcp.example.com",
            public_base_domain="mcp.example.com",
        )
        self.assertEqual(st, 200)
        self.assertEqual(snip["server_id"], "alpha")
        self.assertIn("gemini_web", snip["snippets"])
        self.assertNotIn("ghp_NeverLeakAlphaSecret123456", json.dumps(snip))

        st, missing = servers_service.get_server_snippets(
            "unknown-id",
            registry_path=self.reg_path,
            proxy_port=8020,
            public_host="",
        )
        self.assertEqual(st, 404)
        self.assertIn("error", missing)


class TestWave8CDiagnosticsAndTesterHints(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.conf_dir = self.tmpdir.name
        self.reg_path = os.path.join(self.conf_dir, "mcp_servers.json")

    def tearDown(self):
        registry_mod.clear_cache()
        self.tmpdir.cleanup()

    def test_diagnostics_service_cache_refresh_redaction_and_no_self_deadlock(self):
        secret_val = "sk_super_secret_owner_code_999"
        calls = []
        probed_urls = []
        clock = [100.0]

        def fake_local_get(url, timeout):
            probed_urls.append(url)
            return 200, b'{"ok":true}', None

        def fake_run_diagnostics(**kwargs):
            calls.append(kwargs)
            # Exercise local_http_get_fn against admin /api/health to verify in-process interception
            getter = kwargs["local_http_get_fn"]
            st_admin, body_admin, err_admin = getter("http://127.0.0.1:8030/api/health", 2.0)
            self.assertEqual(st_admin, 200)
            self.assertIsNone(err_admin)
            self.assertIn(b'"admin"', body_admin)
            # Non-admin URL still delegates to base getter
            getter("http://127.0.0.1:8010/healthz", 2.0)

            return {
                "ok": False,
                "summary": {"total": 3, "pass": 1, "warn": 1, "fail": 1, "skip": 0},
                "checks": [
                    {
                        "id": "admin_health",
                        "status": "pass",
                        "message": "Local Admin GUI healthy at http://127.0.0.1:8030/api/health.",
                    },
                    {
                        "id": "public_host_config",
                        "status": "warn",
                        "message": f"Missing host; leaked={secret_val}",
                        "remediation": f"Set MCP_PUBLIC_HOST (do not use {secret_val})",
                    },
                    {
                        "id": "bridge_health",
                        "status": "fail",
                        "message": "Bridge unreachable",
                        "remediation": "Run `python3 src/bridge.py`",
                    },
                ],
            }

        cache_store = {}
        cache_lock = threading.Lock()
        common_kwargs = dict(
            bind_host="127.0.0.1",
            bound_port=8030,
            bridge_port=8010,
            proxy_port=8020,
            conf_dir=self.conf_dir,
            registry_path=self.reg_path,
            public_host="",
            known_secrets=(secret_val,),
            cache_store=cache_store,
            cache_lock=cache_lock,
            cache_ttl=10.0,
            now_fn=lambda: clock[0],
            run_diagnostics_fn=fake_run_diagnostics,
            local_http_get_fn=fake_local_get,
        )

        # First call executes runner and redacts secret
        st1, d1 = diagnostics_service.get_diagnostics("local_only=1", **common_kwargs)
        self.assertEqual(st1, 200)
        self.assertEqual(len(calls), 1)
        self.assertTrue(d1["local_only"])
        self.assertFalse(d1["cached"])
        self.assertEqual(d1["overall_status"], "ECLIPSE")
        self.assertFalse(d1["context"]["public_host_configured"])
        self.assertTrue(d1["context"]["registry_synthetic"])
        self.assertNotIn(secret_val, json.dumps(d1))
        # Admin /api/health was intercepted in-process, never passed to fake_local_get
        self.assertEqual(probed_urls, ["http://127.0.0.1:8010/healthz"])

        # Second call within TTL returns cached result
        clock[0] = 105.0
        st2, d2 = diagnostics_service.get_diagnostics("local_only=1", **common_kwargs)
        self.assertEqual(st2, 200)
        self.assertEqual(len(calls), 1)
        self.assertTrue(d2["cached"])

        # ?refresh=1 bypasses cache
        st3, d3 = diagnostics_service.get_diagnostics("local_only=1&refresh=1", **common_kwargs)
        self.assertEqual(st3, 200)
        self.assertEqual(len(calls), 2)
        self.assertFalse(d3["cached"])

    def test_inprocess_local_getter_forwards_headers_to_delegate(self):
        from doctor_pkg.probes import _call_local_http_get

        seen = []

        def fake_local_get(url, timeout, headers=None):
            seen.append((url, dict(headers or {})))
            if "/internal/logs" in url:
                tok = (headers or {}).get("X-Bridge-Token")
                return (200 if tok == "bridge-token-123" else 401), b"", None
            return 200, b'{"ok":true}', None

        getter = diagnostics_service._build_inprocess_local_getter(
            "127.0.0.1", 8030, base_getter=fake_local_get
        )
        # Admin self-probe still short-circuits without calling the delegate.
        st_admin, body_admin, err_admin = getter("http://127.0.0.1:8030/api/health", 2.0)
        self.assertEqual(st_admin, 200)
        self.assertIsNone(err_admin)
        self.assertIn(b'"admin"', body_admin)
        self.assertEqual(seen, [])

        # Bridge token probe must keep its X-Bridge-Token header through the wrapper.
        st_bridge, _body, _err = _call_local_http_get(
            getter,
            "http://127.0.0.1:8010/internal/logs?limit=1",
            2.0,
            headers={"X-Bridge-Token": "bridge-token-123"},
        )
        self.assertEqual(st_bridge, 200, seen)
        self.assertEqual(seen[-1][1], {"X-Bridge-Token": "bridge-token-123"})

        # Without the header (legacy 2-arg probe), the delegate's 401 is preserved.
        st_legacy, _body2, _err2 = getter("http://127.0.0.1:8010/internal/logs?limit=1", 2.0)
        self.assertEqual(st_legacy, 401)

    def test_mcp_tester_recovery_hints_and_redaction(self):
        secret = "tok_secret_value_abc123"

        # 1. missing_master_bearer returns actionable hint
        st, err = mcp_tester.run_mcp_test(
            {"target": "proxy", "server_id": "alpha"},
            bridge_port=8010,
            proxy_port=8020,
            bridge_token="btok",
            master_bearer="",
            known_secrets=(secret,),
        )
        self.assertEqual(st, 400)
        self.assertEqual(err["error"], "missing_master_bearer")
        self.assertIn("hint", err)
        self.assertIn("server.py", err["hint"])

        # 2. Connection refused hint
        def refused_http(*args, **kwargs):
            return None, {}, b"", f"[Errno 111] Connection refused secret={secret}"

        st, res = mcp_tester.run_mcp_test(
            {"target": "bridge", "server_id": "alpha"},
            bridge_port=8010,
            proxy_port=8020,
            bridge_token="btok",
            master_bearer="mb",
            known_secrets=(secret,),
            http_request=refused_http,
        )
        self.assertEqual(st, 200)
        self.assertFalse(res["ok"])
        self.assertIn("unreachable", res["hint"].lower())
        self.assertIn("bridge.py", res["hint"])
        self.assertNotIn(secret, json.dumps(res))

        # 3. HTTP 404 hint
        def not_found_http(*args, **kwargs):
            return 404, {"Content-Type": "application/json"}, b'{"error":"not_found"}', None

        st, res404 = mcp_tester.run_mcp_test(
            {"target": "bridge", "server_id": "missing"},
            bridge_port=8010,
            proxy_port=8020,
            bridge_token="btok",
            master_bearer="mb",
            known_secrets=(secret,),
            http_request=not_found_http,
        )
        self.assertFalse(res404["ok"])
        self.assertIn("404", res404["hint"])
        self.assertIn("Reload Bridge", res404["hint"])

        # 4. JSON-RPC -32602 invalid params hint
        def invalid_params_http(*args, **kwargs):
            body = json.dumps({"jsonrpc": "2.0", "id": 1, "error": {"code": -32602, "message": f"bad arg {secret}"}}).encode()
            return 200, {"Content-Type": "application/json"}, body, None

        st, res_rpc = mcp_tester.run_mcp_test(
            {"target": "bridge", "server_id": "alpha"},
            bridge_port=8010,
            proxy_port=8020,
            bridge_token="btok",
            master_bearer="mb",
            known_secrets=(secret,),
            http_request=invalid_params_http,
        )
        self.assertFalse(res_rpc["ok"])
        self.assertIn("-32602", res_rpc["hint"])
        self.assertIn("Input Schema", res_rpc["hint"])
        self.assertNotIn(secret, json.dumps(res_rpc))

    def test_diagnostics_check_metadata_covers_all_doctor_checks(self):
        import doctor as doctor_mod

        def fake_http_get(url, timeout):
            return 200, b'{"ok":true}', None

        report = doctor_mod.run_diagnostics(
            conf_dir=self.conf_dir,
            local_only=True,
            local_http_get_fn=fake_http_get,
            remote_http_get_fn=fake_http_get,
        )
        emitted_ids = [c["id"] for c in report.get("checks", [])]
        self.assertGreaterEqual(len(emitted_ids), 15)

        valid_categories = {cat_id for cat_id, _ in diagnostics_service._CATEGORY_ORDER}
        missing = [cid for cid in emitted_ids if cid not in diagnostics_service._CHECK_METADATA]
        self.assertEqual(missing, [], f"Doctor check IDs missing from _CHECK_METADATA: {missing}")

        for cid in emitted_ids:
            category, label = diagnostics_service._CHECK_METADATA[cid]
            self.assertIn(category, valid_categories)
            self.assertTrue(label.strip())

        self.assertEqual(
            diagnostics_service._CHECK_METADATA["virtual_bundles"],
            ("runtime_registry", "Virtual Bundles"),
        )
        self.assertEqual(
            diagnostics_service._CHECK_METADATA["gemini_multi_mcp_readiness"],
            ("public_exposure", "Gemini Web Multi-MCP Readiness"),
        )
        self.assertEqual(
            diagnostics_service._CHECK_METADATA["subdomain_oauth_metadata"],
            ("public_exposure", "Subdomain OAuth Metadata"),
        )

    def test_mcp_tester_structured_hints_preserved_and_redacted(self):
        secret = "tok_structured_hint_secret_xyz789"

        # 1. JSON-RPC error.data.hint (e.g. Bridge -32004 exclusive_pool_exhausted on HTTP 503)
        def pool_exhausted_http(*args, **kwargs):
            body = json.dumps({
                "jsonrpc": "2.0",
                "id": 1,
                "error": {
                    "code": -32004,
                    "message": "exclusive pool exhausted",
                    "data": {
                        "reason": "exclusive_pool_exhausted",
                        "hint": f"Close an existing session (DELETE) or increase pool.pool_size (secret={secret})",
                        "retryable": True,
                    },
                },
            }).encode("utf-8")
            return 503, {"Content-Type": "application/json"}, body, None

        st, res_pool = mcp_tester.run_mcp_test(
            {"target": "bridge", "server_id": "alpha"},
            bridge_port=8010,
            proxy_port=8020,
            bridge_token="btok",
            master_bearer="mb",
            known_secrets=(secret,),
            http_request=pool_exhausted_http,
        )
        self.assertEqual(st, 200)
        self.assertFalse(res_pool["ok"])
        self.assertIn("Close an existing session (DELETE) or increase pool.pool_size", res_pool["hint"])
        self.assertIn("[REDACTED]", res_pool["hint"])
        self.assertNotIn(secret, json.dumps(res_pool))

        # 2. HTTP JSON top-level hint (e.g. Proxy HTTP 401/429 canonical error payload)
        def proxy_http_hint(*args, **kwargs):
            body = json.dumps({
                "error": "too_many_requests",
                "error_description": "Rate limit exceeded.",
                "hint": f"Wait for Retry-After before retrying with token {secret}.",
                "retryable": True,
            }).encode("utf-8")
            return 429, {"Content-Type": "application/json"}, body, None

        st, res_http = mcp_tester.run_mcp_test(
            {"target": "proxy", "server_id": "alpha"},
            bridge_port=8010,
            proxy_port=8020,
            bridge_token="btok",
            master_bearer="mb",
            known_secrets=(secret,),
            http_request=proxy_http_hint,
        )
        self.assertEqual(st, 200)
        self.assertFalse(res_http["ok"])
        self.assertIn("Wait for Retry-After before retrying", res_http["hint"])
        self.assertIn("[REDACTED]", res_http["hint"])
        self.assertNotIn(secret, json.dumps(res_http))

        # 3. Blank/whitespace structured hint falls back to heuristic hint
        fallback_hint = mcp_tester.build_step_hint(
            step_name="initialize",
            target="proxy",
            target_port=8020,
            mcp_path="/mcp/alpha",
            status=401,
            err_msg=None,
            parsed_resp={"error": "unauthorized", "hint": "   "},
            known_secrets=(secret,),
        )
        self.assertIsNotNone(fallback_hint)
        self.assertIn("Authentication rejected (HTTP 401)", fallback_hint)


class TestAdminErrorEnrichment(unittest.TestCase):
    def test_enrich_admin_error_known_unknown_and_preservation(self):
        from admin_pkg import http_helpers

        # Known error codes populate detail, hint, retryable without mutating caller dict
        src = {"error": "unauthorized"}
        enriched = http_helpers._enrich_admin_error(401, src)
        self.assertEqual(src, {"error": "unauthorized"})
        self.assertEqual(enriched["error"], "unauthorized")
        self.assertTrue(enriched["detail"])
        self.assertTrue(enriched["hint"])
        self.assertIs(enriched["retryable"], True)

        for status, code, expected_retry in (
            (403, "forbidden_origin", False),
            (403, "invalid_csrf_token", True),
            (401, "invalid_credentials", False),
            (400, "invalid_json", False),
            (400, "invalid_query", False),
            (405, "method_not_allowed", False),
            (429, "too_many_requests", True),
            (500, "internal_server_error", True),
        ):
            res = http_helpers._enrich_admin_error(status, {"error": code})
            self.assertEqual(res["error"], code)
            self.assertTrue(isinstance(res["detail"], str) and res["detail"].strip())
            self.assertTrue(isinstance(res["hint"], str) and res["hint"].strip())
            self.assertIs(res["retryable"], expected_retry)

        # Preserves caller-supplied detail, hint, and explicit retryable=False
        custom = {
            "error": "unauthorized",
            "detail": "Custom detail",
            "hint": "Custom hint",
            "retryable": False,
        }
        res_custom = http_helpers._enrich_admin_error(401, custom)
        self.assertEqual(res_custom["detail"], "Custom detail")
        self.assertEqual(res_custom["hint"], "Custom hint")
        self.assertIs(res_custom["retryable"], False)

        # Empty/whitespace detail and hint are filled with defaults
        res_blank = http_helpers._enrich_admin_error(
            400, {"error": "invalid_json", "detail": "   ", "hint": ""}
        )
        self.assertTrue(res_blank["detail"].strip())
        self.assertTrue(res_blank["hint"].strip())
        self.assertIs(res_blank["retryable"], False)

        # Unknown error codes fall back cleanly
        res_unk_4xx = http_helpers._enrich_admin_error(418, {"error": "custom_teapot_fault"})
        self.assertEqual(res_unk_4xx["detail"], "custom teapot fault")
        self.assertTrue(res_unk_4xx["hint"])
        self.assertIs(res_unk_4xx["retryable"], False)

        res_unk_5xx = http_helpers._enrich_admin_error(504, {"error": "custom_gateway_timeout"})
        self.assertIs(res_unk_5xx["retryable"], True)

        # Non-error statuses, non-dict payloads, and dicts without string error pass through unchanged
        ok_payload = {"ok": True, "error": "ignored"}
        self.assertIs(http_helpers._enrich_admin_error(200, ok_payload), ok_payload)
        self.assertEqual(http_helpers._enrich_admin_error(400, ["not", "a", "dict"]), ["not", "a", "dict"])
        no_err = {"message": "hello"}
        self.assertIs(http_helpers._enrich_admin_error(400, no_err), no_err)

    def test_send_json_error_includes_boolean_retryable(self):
        import io
        from admin_pkg import http_helpers

        class FakeHandler:
            def __init__(self) -> None:
                self.command = "GET"
                self.request_version = "HTTP/1.1"
                self.close_connection = False
                self._response_sent = False
                self.status_code = 0
                self.headers_sent = []
                self.wfile = io.BytesIO()

            def send_response(self, code: int, message=None) -> None:
                self.status_code = code

            def send_header(self, k: str, v: str) -> None:
                self.headers_sent.append((k, v))

            def end_headers(self) -> None:
                pass

        for code, expected_retry in ((400, False), (429, True), (500, True)):
            h = FakeHandler()
            http_helpers.send_json_error(h, code)
            self.assertEqual(h.status_code, code)
            data = json.loads(h.wfile.getvalue().decode("utf-8"))
            self.assertIn("error", data)
            self.assertTrue(data["detail"])
            self.assertTrue(data["hint"])
            self.assertIs(data["retryable"], expected_retry)


if __name__ == "__main__":
    unittest.main()
