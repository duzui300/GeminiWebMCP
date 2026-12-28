"""Wave 21A multi-instance ProxyRuntime isolation and approve_pkg unit tests."""
from __future__ import annotations

import http.client
import json
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any, Dict, Optional, Tuple
from unittest import mock

SRC_DIR = Path(__file__).resolve().parent.parent / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from approve_pkg import log_parser as approve_log_parser  # noqa: E402
from approve_pkg import target_host as approve_target_host  # noqa: E402
from proxy.http_handler import Handler  # noqa: E402
from proxy.runtime import ProxyRuntime, ProxyServer  # noqa: E402


def _http_req(
    port: int,
    method: str,
    path: str,
    *,
    headers: Optional[Dict[str, str]] = None,
    body: Optional[bytes] = None,
) -> Tuple[int, Dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        raw = resp.read()
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, hdrs, raw
    finally:
        conn.close()


class Wave21AProxyRuntimeIsolationTests(unittest.TestCase):
    """Verify two concurrent ProxyServer instances with distinct ProxyRuntime objects are fully isolated."""

    def setUp(self) -> None:
        self._tmp_a = tempfile.TemporaryDirectory()
        self._tmp_b = tempfile.TemporaryDirectory()
        self.conf_a = self._tmp_a.name
        self.conf_b = self._tmp_b.name
        (Path(self.conf_a) / "bridge_token").write_text("tok_alpha_secret_123456", encoding="utf-8")
        (Path(self.conf_b) / "bridge_token").write_text("tok_beta_secret_654321", encoding="utf-8")
        (Path(self.conf_a) / "owner_code").write_text("owner_alpha_1234", encoding="utf-8")
        (Path(self.conf_b) / "owner_code").write_text("owner_beta_5678", encoding="utf-8")

        self.rt_a = ProxyRuntime.from_env(env={
            "MCP_PROXY_CONF": self.conf_a,
            "MCP_PUBLIC_HOST": "alpha.example.com",
            "MCP_DCR_MAX_PER_WINDOW": "2",
            "MCP_DCR_GLOBAL_MAX_PER_WINDOW": "2",
            "MCP_TRUSTED_REDIRECT_HOSTS": "gemini.google.com",
        })
        self.rt_b = ProxyRuntime.from_env(env={
            "MCP_PROXY_CONF": self.conf_b,
            "MCP_PUBLIC_HOST": "beta.example.com",
            "MCP_DCR_MAX_PER_WINDOW": "2",
            "MCP_DCR_GLOBAL_MAX_PER_WINDOW": "2",
            "MCP_TRUSTED_REDIRECT_HOSTS": "gemini.google.com",
        })
        self.srv_a = ProxyServer(("127.0.0.1", 0), Handler, runtime=self.rt_a)
        self.srv_b = ProxyServer(("127.0.0.1", 0), Handler, runtime=self.rt_b)
        self.port_a = int(self.srv_a.server_address[1])
        self.port_b = int(self.srv_b.server_address[1])
        self._t_a = threading.Thread(target=self.srv_a.serve_forever, daemon=True)
        self._t_b = threading.Thread(target=self.srv_b.serve_forever, daemon=True)
        self._t_a.start()
        self._t_b.start()

    def tearDown(self) -> None:
        self.srv_a.shutdown()
        self.srv_a.server_close()
        self.srv_b.shutdown()
        self.srv_b.server_close()
        self._t_a.join(timeout=2)
        self._t_b.join(timeout=2)
        self._tmp_a.cleanup()
        self._tmp_b.cleanup()

    def test_concurrent_runtimes_isolate_config_store_rate_limits_and_logs(self) -> None:
        # 1. Config isolation: each proxy advertises its own public issuer URL.
        st_a, _, raw_a = _http_req(
            self.port_a, "GET", "/.well-known/oauth-authorization-server",
            headers={"Host": "alpha.example.com"},
        )
        st_b, _, raw_b = _http_req(
            self.port_b, "GET", "/.well-known/oauth-authorization-server",
            headers={"Host": "beta.example.com"},
        )
        self.assertEqual(st_a, 200)
        self.assertEqual(st_b, 200)
        self.assertEqual(json.loads(raw_a)["issuer"], "https://alpha.example.com")
        self.assertEqual(json.loads(raw_b)["issuer"], "https://beta.example.com")

        # 2. Rate-limiter & OAuthStore isolation: exhaust DCR limit (2) on Server A,
        # verify 3rd DCR on Server A returns 429 while Server B still allows DCR (201).
        dcr_payload = json.dumps({
            "client_name": "IsoClient",
            "redirect_uris": ["https://gemini.google.com/cb"],
        }).encode("utf-8")
        dcr_hdrs_a = {"Host": "alpha.example.com", "Content-Type": "application/json"}
        dcr_hdrs_b = {"Host": "beta.example.com", "Content-Type": "application/json"}

        r1 = _http_req(self.port_a, "POST", "/oauth/register", headers=dcr_hdrs_a, body=dcr_payload)
        r2 = _http_req(self.port_a, "POST", "/oauth/register", headers=dcr_hdrs_a, body=dcr_payload)
        r3 = _http_req(self.port_a, "POST", "/oauth/register", headers=dcr_hdrs_a, body=dcr_payload)
        self.assertEqual(r1[0], 201)
        self.assertEqual(r2[0], 201)
        self.assertEqual(r3[0], 429)

        rb1 = _http_req(self.port_b, "POST", "/oauth/register", headers=dcr_hdrs_b, body=dcr_payload)
        self.assertEqual(rb1[0], 201)

        # Verify store contents on A vs B do not bleed into each other.
        client_a_id = json.loads(r1[2])["client_id"]
        client_b_id = json.loads(rb1[2])["client_id"]
        st_sa, _, raw_sa = _http_req(
            self.port_a, "GET", "/internal/oauth/state",
            headers={"Host": f"127.0.0.1:{self.port_a}", "X-Bridge-Token": "tok_alpha_secret_123456"},
        )
        st_sb, _, raw_sb = _http_req(
            self.port_b, "GET", "/internal/oauth/state",
            headers={"Host": f"127.0.0.1:{self.port_b}", "X-Bridge-Token": "tok_beta_secret_654321"},
        )
        self.assertEqual(st_sa, 200)
        self.assertEqual(st_sb, 200)
        ids_a = {c["client_id"] for c in json.loads(raw_sa)["clients"]}
        ids_b = {c["client_id"] for c in json.loads(raw_sb)["clients"]}
        self.assertIn(client_a_id, ids_a)
        self.assertNotIn(client_b_id, ids_a)
        self.assertIn(client_b_id, ids_b)
        self.assertNotIn(client_a_id, ids_b)

        # 3. LogRingBuffer isolation: logs emitted on A do not appear in B's /internal/logs.
        self.rt_a.log_buffer.append("alpha-only-marker", level="INFO", service="proxy", sanitize=False)
        st_la, _, raw_la = _http_req(
            self.port_a, "GET", "/internal/logs?limit=50",
            headers={"Host": f"127.0.0.1:{self.port_a}", "X-Bridge-Token": "tok_alpha_secret_123456"},
        )
        st_lb, _, raw_lb = _http_req(
            self.port_b, "GET", "/internal/logs?limit=50",
            headers={"Host": f"127.0.0.1:{self.port_b}", "X-Bridge-Token": "tok_beta_secret_654321"},
        )
        self.assertEqual(st_la, 200)
        self.assertEqual(st_lb, 200)
        msgs_a = [e.get("message", "") for e in json.loads(raw_la)["entries"]]
        msgs_b = [e.get("message", "") for e in json.loads(raw_lb)["entries"]]
        self.assertTrue(any("alpha-only-marker" in m for m in msgs_a))
        self.assertFalse(any("alpha-only-marker" in m for m in msgs_b))

    def test_isolated_runtime_internal_reload_updates_rate_limiter_and_store(self) -> None:
        # Populate store cache before reload.
        dcr_payload = json.dumps({
            "client_name": "ReloadClient",
            "redirect_uris": ["https://gemini.google.com/cb"],
        }).encode("utf-8")
        st_pre, _, _ = _http_req(
            self.port_a, "POST", "/oauth/register",
            headers={"Host": "alpha.example.com", "Content-Type": "application/json"},
            body=dcr_payload,
        )
        self.assertEqual(st_pre, 201)
        self.assertIsNotNone(self.rt_a.store.cache)

        # Write updated env file raising DCR limit from 2 -> 5 and changing public host.
        (Path(self.conf_a) / "env").write_text(
            "MCP_PUBLIC_HOST=alpha-reloaded.example.com\n"
            "MCP_DCR_MAX_PER_WINDOW=5\n"
            "MCP_DCR_GLOBAL_MAX_PER_WINDOW=5\n"
            "MCP_TRUSTED_REDIRECT_HOSTS=gemini.google.com\n",
            encoding="utf-8",
        )
        st_rel, _, raw_rel = _http_req(
            self.port_a, "POST", "/internal/reload",
            headers={
                "Host": f"127.0.0.1:{self.port_a}",
                "X-Bridge-Token": "tok_alpha_secret_123456",
            },
        )
        self.assertEqual(st_rel, 200)
        rel_body = json.loads(raw_rel)
        self.assertTrue(rel_body["ok"])
        self.assertTrue(rel_body["reloaded"])
        self.assertEqual(rel_body["public_host"], "alpha-reloaded.example.com")

        # Verify config, rate_limiter, and store all reference the reloaded ProxyConfig
        # and that the store cache was invalidated on reload.
        self.assertEqual(self.rt_a.config.dcr_max_per_window, 5)
        self.assertIs(self.rt_a.rate_limiter._cfg(), self.rt_a.config)
        self.assertEqual(self.rt_a.rate_limiter._cfg().dcr_max_per_window, 5)
        self.assertIs(self.rt_a.store._cfg(), self.rt_a.config)
        self.assertIsNone(self.rt_a.store.cache)

        # 1 DCR already recorded before reload; 4 more must succeed (total 5) and 6th must 429.
        statuses = [
            _http_req(
                self.port_a, "POST", "/oauth/register",
                headers={"Host": "alpha-reloaded.example.com", "Content-Type": "application/json"},
                body=dcr_payload,
            )[0]
            for _ in range(5)
        ]
        self.assertEqual(statuses, [201, 201, 201, 201, 429])

        # Server B remains completely isolated on its original config and limits.
        self.assertEqual(self.rt_b.config.public_host, "beta.example.com")
        self.assertEqual(self.rt_b.rate_limiter._cfg().dcr_max_per_window, 2)

    def test_runtime_reload_config_switches_store_path_and_resets_cache(self) -> None:
        # Populate store cache from conf_a.
        dcr_payload = json.dumps({
            "client_name": "OldDirClient",
            "redirect_uris": ["https://gemini.google.com/cb"],
        }).encode("utf-8")
        st_old, _, raw_old = _http_req(
            self.port_a, "POST", "/oauth/register",
            headers={"Host": "alpha.example.com", "Content-Type": "application/json"},
            body=dcr_payload,
        )
        self.assertEqual(st_old, 201)
        old_cid = json.loads(raw_old)["client_id"]
        self.assertIsNotNone(self.rt_a.store.cache)

        # Switch runtime A to a new conf_dir containing a distinct store.json.
        with tempfile.TemporaryDirectory() as new_conf:
            (Path(new_conf) / "bridge_token").write_text("tok_alpha_secret_123456", encoding="utf-8")
            (Path(new_conf) / "store.json").write_text(
                json.dumps({
                    "clients": {
                        "cid_from_new_dir": {
                            "client_id": "cid_from_new_dir",
                            "client_name": "NewDirClient",
                            "redirect_uris": ["https://gemini.google.com/cb"],
                            "created_at": 1000.0,
                        }
                    },
                    "codes": {},
                    "access": {},
                    "refresh": {},
                    "pending": {},
                }),
                encoding="utf-8",
            )
            reloaded = self.rt_a.reload_config(env={
                "MCP_PROXY_CONF": new_conf,
                "MCP_PUBLIC_HOST": "alpha2.example.com",
                "MCP_DCR_MAX_PER_WINDOW": "4",
                "MCP_DCR_GLOBAL_MAX_PER_WINDOW": "4",
                "MCP_TRUSTED_REDIRECT_HOSTS": "gemini.google.com",
            })
            self.assertEqual(reloaded.store_file, os.path.join(new_conf, "store.json"))
            self.assertIs(self.rt_a.store._cfg(), reloaded)
            self.assertIs(self.rt_a.rate_limiter._cfg(), reloaded)
            self.assertEqual(self.rt_a.rate_limiter._cfg().dcr_max_per_window, 4)
            self.assertIsNone(self.rt_a.store.cache)

            st_state, _, raw_state = _http_req(
                self.port_a, "GET", "/internal/oauth/state",
                headers={
                    "Host": f"127.0.0.1:{self.port_a}",
                    "X-Bridge-Token": "tok_alpha_secret_123456",
                },
            )
            self.assertEqual(st_state, 200)
            client_ids = {c["client_id"] for c in json.loads(raw_state)["clients"]}
            self.assertIn("cid_from_new_dir", client_ids)
            self.assertNotIn(old_cid, client_ids)


class Wave21AApprovePkgTests(unittest.TestCase):
    """Direct unit tests for approve_pkg submodules, including locked store lookup."""

    def test_lookup_pending_record_acquires_store_file_lock(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store_path = os.path.join(td, "store.json")
            with open(store_path, "w", encoding="utf-8") as fh:
                json.dump({
                    "clients": {},
                    "codes": {},
                    "access": {},
                    "refresh": {},
                    "pending": {
                        "mcp_req_locktest": {
                            "status": "pending",
                            "client_id": "cid1",
                            "redirect_uri": "https://gemini.google.com/cb",
                            "state": "st1",
                            "code_challenge": "ch1",
                            "origin_host": "sub.mcp.example.com",
                            "created_at": 100.0,
                        }
                    },
                }, fh)
            lock_entered = []
            orig_lock = approve_target_host._proxy_store.store_file_lock

            from contextlib import contextmanager

            @contextmanager
            def spy_lock(conf_dir: Optional[str] = None) -> Any:
                lock_entered.append(conf_dir)
                with orig_lock(conf_dir):
                    yield

            with mock.patch.object(approve_target_host._proxy_store, "store_file_lock", side_effect=spy_lock):
                req_id, host = approve_target_host._lookup_pending_record(
                    td,
                    {
                        "client_id": "cid1",
                        "redirect_uri": "https://gemini.google.com/cb",
                        "state": "st1",
                        "code_challenge": "ch1",
                    },
                )
            self.assertEqual(req_id, "mcp_req_locktest")
            self.assertEqual(host, "sub.mcp.example.com")
            self.assertEqual(lock_entered, [td])

    def test_log_parser_extracts_latest_trusted_query(self) -> None:
        log_text = (
            '2026-12-28 01:00:00 127.0.0.1 "GET /oauth/authorize?client_id=c1&redirect_uri=https%3A%2F%2Fgemini.google.com%2Fcb&state=s1 HTTP/1.1" 200 -\n'
            '2026-12-28 01:01:00 127.0.0.1 "GET /oauth/authorize?client_id=c2&redirect_uri=https%3A%2F%2Fevil.example%2Fcb&state=s2 HTTP/1.1" 200 -\n'
        )
        params = approve_log_parser.extract_latest_authorize_params(log_text, trusted_hosts={"gemini.google.com"})
        self.assertIsNotNone(params)
        assert params is not None
        self.assertEqual(params["client_id"], "c1")
        self.assertEqual(params["state"], "s1")


if __name__ == "__main__":
    unittest.main()
