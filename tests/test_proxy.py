#!/usr/bin/env python3
"""Focused unit tests for src/proxy/ submodules and facade compatibility."""

import ast
import email.message
import importlib
import io
import os
import pathlib
import stat
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from proxy import config, mcp_proxy, oauth, routing, security, store  # noqa: E402


def _make_headers(pairs):
    msg = email.message.Message()
    for k, v in pairs:
        msg.add_header(k, v)
    return msg


class _FakeHandler:
    def __init__(self, headers=(), peer="127.0.0.1", body=b""):
        self.headers = _make_headers(headers)
        self.client_address = (peer, 12345)
        self.rfile = io.BytesIO(body)
        self.close_connection = False

    def _read_chunked(self, max_bytes=None):
        return mcp_proxy.read_chunked_body(self, max_bytes=max_bytes)


class ProxyConfigTests(unittest.TestCase):
    def test_reload_config_parses_custom_env_and_clamps_bounds(self):
        with tempfile.TemporaryDirectory() as td:
            custom_env = {
                "MCP_PROXY_CONF": td,
                "MCP_PUBLIC_HOST": "MyProxy.Example.TS.NET.",
                "MCP_UPSTREAM_PATH": "custom/mcp",
                "MCP_PROXY_PORT": "99999",
                "MCP_ACCESS_TTL": "10",
                "MCP_REFRESH_TTL": "7200",
                "MCP_REFRESH_ROTATE": "1",
                "MCP_TRUSTED_REDIRECT_HOSTS": "A.Example, b.example ",
                "MCP_MAX_CONNECTIONS": "1",
            }
            orig_env = dict(os.environ)
            try:
                vals = config.reload_config(env=custom_env)
                self.assertEqual(vals["CONF_DIR"], td)
                self.assertEqual(vals["PUBLIC_HOST"], "myproxy.example.ts.net")
                self.assertEqual(vals["PUBLIC_BASE"], "https://myproxy.example.ts.net")
                self.assertEqual(vals["RESOURCE_URL"], "https://myproxy.example.ts.net/mcp")
                self.assertEqual(vals["UPSTREAM_PATH"], "/custom/mcp")
                self.assertEqual(vals["LISTEN_PORT"], 65535)
                self.assertEqual(vals["ACCESS_TTL"], 60)
                self.assertEqual(vals["REFRESH_TTL"], 7200)
                self.assertTrue(vals["REFRESH_ROTATE"])
                self.assertEqual(vals["TRUSTED_REDIRECT_HOSTS"], {"a.example", "b.example"})
                self.assertEqual(vals["MAX_CONNECTIONS"], 4)
            finally:
                config.reload_config(env=orig_env)

    def test_get_setting_respects_config_and_facade_patches(self):
        import server as srv_mod

        importlib.reload(srv_mod)
        with mock.patch.object(srv_mod, "REFRESH_ROTATE", True):
            self.assertTrue(config.get_setting("REFRESH_ROTATE"))
        with mock.patch.object(config, "REFRESH_ROTATE", True):
            self.assertTrue(config.get_setting("REFRESH_ROTATE"))


class ProxyStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmpdir.cleanup)
        self.store_file = os.path.join(self.tmpdir.name, "store.json")

    def test_store_file_lock_reentrant_and_atomic_save_load(self):
        with store.store_file_lock(self.tmpdir.name):
            with store.store_file_lock(self.tmpdir.name):
                data = store._empty_store()
                data["clients"]["c1"] = {"name": "demo", "redirect_uris": ["https://gemini.google.com/cb"]}
                store._save_store(data, store_file=self.store_file)

        loaded = store._load_store(store_file=self.store_file)
        self.assertIn("c1", loaded["clients"])
        if os.name == "posix":
            mode = stat.S_IMODE(os.stat(self.store_file).st_mode)
            self.assertEqual(mode, 0o600)

    def test_corrupt_store_raises_store_corrupt_error(self):
        with open(self.store_file, "w", encoding="utf-8") as f:
            f.write("{bad json")
        with self.assertRaises(store.StoreCorruptError):
            store._load_store_readonly(store_file=self.store_file)

        with open(self.store_file, "w", encoding="utf-8") as f:
            f.write('{"clients": []}')
        with self.assertRaises(store.StoreCorruptError):
            store._load_store_readonly(store_file=self.store_file)

    def test_purge_expired_preserves_non_expiring_refresh(self):
        now = 1700000000.0
        data = store._empty_store()
        data["codes"]["c_old"] = {"exp": now - 1}
        data["codes"]["c_ok"] = {"exp": now + 60}
        data["access"]["a_old"] = {"exp": now - 1}
        data["refresh"]["r_nonexp"] = {"exp": now - 1, "non_expiring": True}
        data["pending"]["p_old"] = {"expires_at": now - 1}
        changed = store._purge_expired(data, now=now)
        self.assertTrue(changed)
        self.assertNotIn("c_old", data["codes"])
        self.assertIn("c_ok", data["codes"])
        self.assertNotIn("a_old", data["access"])
        self.assertIn("r_nonexp", data["refresh"])
        self.assertNotIn("p_old", data["pending"])

    def test_build_sanitized_oauth_state_refresh_ttl_zero_guard(self):
        now = 1700000000.0
        far_future = now + 100 * 365 * 86400
        data = store._empty_store()
        data["refresh"]["mcp_rt_far_future_token_123456"] = {
            "client_id": "cli1",
            "scope": "mcp:read",
            "exp": far_future,
            "created": now - 10,
        }
        state_zero = store.build_sanitized_oauth_state(
            data, now=now, refresh_ttl=0, default_resource="https://example.ts.net/mcp"
        )
        self.assertEqual(len(state_zero["tokens"]), 1)
        self.assertTrue(state_zero["tokens"][0]["non_expiring"])
        self.assertEqual(state_zero["tokens"][0]["expires_at"], 0)

        state_finite = store.build_sanitized_oauth_state(
            data, now=now, refresh_ttl=3600, default_resource="https://example.ts.net/mcp"
        )
        self.assertEqual(len(state_finite["tokens"]), 1)
        self.assertFalse(state_finite["tokens"][0]["non_expiring"])
        self.assertEqual(state_finite["tokens"][0]["expires_at"], far_future)

    def test_revoke_helpers_client_single_token_and_all_tokens(self):
        data = store._empty_store()
        data["clients"]["c1"] = {"name": "n1"}
        data["codes"]["k1"] = {"client_id": "c1"}
        data["access"]["tok_a1"] = {"client_id": "c1"}
        data["refresh"]["tok_r1"] = {"client_id": "c2"}
        data["pending"]["p1"] = {"client_id": "c1"}

        counts = store.revoke_client_in_store(data, "c1")
        self.assertEqual(counts, {"codes": 1, "access": 1, "refresh": 0, "pending": 1})
        self.assertIsNone(store.revoke_client_in_store(data, "missing"))

        rt_id = store._token_id("refresh", "tok_r1")
        self.assertEqual(store.revoke_token_by_id_in_store(data, rt_id), "refresh")
        self.assertIsNone(store.revoke_token_by_id_in_store(data, rt_id))

        data["access"]["tok_a2"] = {"client_id": "c2"}
        data["refresh"]["tok_r2"] = {"client_id": "c2"}
        all_counts = store.revoke_all_tokens_in_store(data)
        self.assertEqual(all_counts, {"codes": 0, "access": 1, "refresh": 1})
        self.assertEqual(data["access"], {})
        self.assertEqual(data["refresh"], {})


class ProxySecurityRoutingAndMcpTests(unittest.TestCase):
    def test_security_host_origin_ip_and_rate_limits(self):
        security.reset_state()
        h_ok = _FakeHandler(headers=[("Host", "127.0.0.1:8020"), ("X-Forwarded-For", "1.2.3.4, 5.6.7.8")])
        self.assertTrue(security._valid_host(h_ok))
        self.assertEqual(security._client_ip(h_ok), "5.6.7.8")

        h_bad_origin = _FakeHandler(headers=[("Origin", "https://evil.example")])
        self.assertFalse(security._valid_authorize_origin(h_bad_origin))
        self.assertFalse(security._valid_machine_origin(h_bad_origin))

        with mock.patch.object(config, "AUTH_FAIL_MAX", 2):
            security._record_auth_fail("10.0.0.1")
            self.assertFalse(security._auth_rate_limited("10.0.0.1")[0])
            security._record_auth_fail("10.0.0.1")
            self.assertTrue(security._auth_rate_limited("10.0.0.1")[0])
            security._clear_auth_fails("10.0.0.1")
            self.assertFalse(security._auth_rate_limited("10.0.0.1")[0])

    def test_routing_scopes_and_read_only_checks(self):
        self.assertEqual(routing._normalize_scope("mcp:read mcp:read"), "mcp:read")
        self.assertIsNone(routing._normalize_scope("mcp:unknown"))
        self.assertTrue(routing._valid_redirect("https://gemini.google.com/cb"))
        self.assertFalse(routing._valid_redirect("https://evil.example;x/cb"))
        self.assertIsNone(routing._mcp_scope_error("POST", b'{"method":"tools/list"}', {"mcp:read"}))
        self.assertEqual(
            routing._mcp_scope_error("POST", b'{"method":"tools/call"}', {"mcp:read"}),
            "mcp:write",
        )

    def test_oauth_token_eviction_and_chunked_body_reader(self):
        data = store._empty_store()
        with mock.patch.object(config, "MAX_ACCESS_PER_CLIENT", 2):
            t1 = oauth.issue_access_token(data, "c1", "mcp:read")
            t2 = oauth.issue_access_token(data, "c1", "mcp:read")
            t3 = oauth.issue_access_token(data, "c1", "mcp:read")
        self.assertEqual(len(data["access"]), 2)
        self.assertNotIn(t1, data["access"])
        self.assertIn(t2, data["access"])
        self.assertIn(t3, data["access"])

        h_chunked = _FakeHandler(
            headers=[("Transfer-Encoding", "chunked")],
            body=b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n",
        )
        raw, err = mcp_proxy.read_request_body(h_chunked, max_bytes=64)
        self.assertEqual((raw, err), (b"hello world", 0))

        h_too_big = _FakeHandler(
            headers=[("Transfer-Encoding", "chunked")],
            body=b"a\r\n0123456789\r\n0\r\n\r\n",
        )
        raw2, err2 = mcp_proxy.read_request_body(h_too_big, max_bytes=4)
        self.assertEqual((raw2, err2), (None, 413))

    def test_modularity_line_counts_and_type_annotations(self):
        server_path = ROOT / "src" / "server.py"
        server_lines = server_path.read_text(encoding="utf-8").splitlines()
        self.assertLess(len(server_lines), 250)

        targets = [server_path] + sorted((ROOT / "src" / "proxy").glob("*.py"))
        for path in targets:
            src = path.read_text(encoding="utf-8")
            if path != server_path:
                self.assertLess(len(src.splitlines()), 450, f"{path} exceeds 450 lines")
            tree = ast.parse(src, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    span = (node.end_lineno or node.lineno) - node.lineno + 1
                    self.assertLessEqual(span, 60, f"{path}:{node.name} is {span} lines")
                    self.assertIsNotNone(node.returns, f"{path}:{node.name} missing return type")
                    args = node.args.posonlyargs + node.args.args + node.args.kwonlyargs
                    if node.args.vararg:
                        args.append(node.args.vararg)
                    if node.args.kwarg:
                        args.append(node.args.kwarg)
                    for a in args:
                        if a.arg not in ("self", "cls"):
                            self.assertIsNotNone(
                                a.annotation, f"{path}:{node.name} arg {a.arg} missing type"
                            )


if __name__ == "__main__":
    unittest.main()
