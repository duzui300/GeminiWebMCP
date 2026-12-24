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


if __name__ == "__main__":
    unittest.main()
