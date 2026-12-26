#!/usr/bin/env python3
"""Unit and security tests for src/server.py."""

import base64
import email.message
import gzip
import hashlib
import http.client
import importlib
import io
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))


def _s256(verifier):
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


class ServerUnitTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmpdir.cleanup)
        self.conf_dir = self.tmpdir.name

        # Start a tiny mock upstream MCP HTTP server.
        upstream_seen = []

        class MockUpstream(BaseHTTPRequestHandler):
            def do_GET(self):
                upstream_seen.append({
                    "method": "GET",
                    "path": self.path,
                    "bridge_token": self.headers.get("X-Bridge-Token"),
                    "origin": self.headers.get("Origin"),
                })
                cl = self.headers.get("Content-Length")
                body = json.dumps({"method": "GET", "cl": cl}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                upstream_seen.append({
                    "method": "POST",
                    "path": self.path,
                    "bridge_token": self.headers.get("X-Bridge-Token"),
                    "origin": self.headers.get("Origin"),
                })
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length) if length else b""
                if self.path == "/mcp?bad_status=1":
                    self.connection.sendall(b"NOT_HTTP\r\n\r\n")
                    return
                body = json.dumps({"echo_len": len(raw), "path": self.path}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_DELETE(self):
                upstream_seen.append({
                    "method": "DELETE",
                    "path": self.path,
                    "bridge_token": self.headers.get("X-Bridge-Token"),
                    "origin": self.headers.get("Origin"),
                })
                body = json.dumps({"ok": True}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.upstream_seen = upstream_seen

        self.upstream = ThreadingHTTPServer(("127.0.0.1", 0), MockUpstream)
        self.upstream.daemon_threads = True
        threading.Thread(target=self.upstream.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        self.addCleanup(lambda: (self.upstream.shutdown(), self.upstream.server_close()))

        self._old_env = {}
        env_updates = {
            "MCP_PUBLIC_HOST": "test.example.ts.net",
            "MCP_PROXY_CONF": self.conf_dir,
            "MCP_UPSTREAM_HOST": "127.0.0.1",
            "MCP_UPSTREAM_PORT": str(self.upstream.server_address[1]),
            "MCP_AUTH_FAIL_DELAY": "0",
            "MCP_DCR_MAX_CLIENTS": "4",
        }
        for k, v in env_updates.items():
            self._old_env[k] = os.environ.get(k)
            os.environ[k] = v
        self.addCleanup(self._restore_env)

        import server as srv_mod
        self.server_mod = importlib.reload(srv_mod)

        # Initialize secrets
        self.owner_code = "owner_secret_test_value_123456"
        self.master_bearer = "master_bearer_test_value_123456"
        self.bridge_token = "bridge_secret_test_value_123456"
        self.server_mod._write_secret_file(self.server_mod.OWNER_CODE_FILE, self.owner_code)
        self.server_mod._write_secret_file(self.server_mod.MASTER_BEARER_FILE, self.master_bearer)
        self.server_mod._write_secret_file(self.server_mod.COOKIE_SECRET_FILE, "cookie_secret_123456")
        self.server_mod._write_secret_file(self.server_mod.BRIDGE_TOKEN_FILE, self.bridge_token)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), self.server_mod.Handler)
        self.httpd.daemon_threads = True
        threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        self.addCleanup(lambda: (self.httpd.shutdown(), self.httpd.server_close()))
        self.port = self.httpd.server_address[1]

    def _restore_env(self):
        for k, v in self._old_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def _req(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        hdrs = dict(headers or {})
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        out_hdrs = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        return resp.status, out_hdrs, data

    def _raw_http(self, request_bytes):
        s = socket.create_connection(("127.0.0.1", self.port), timeout=5)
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

    @staticmethod
    def _status_line(response_bytes):
        return response_bytes.split(b"\r\n", 1)[0]

    def _dcr(self, redirect_uri="https://gemini.google.com/cb", auth_method="client_secret_post"):
        payload = json.dumps({
            "client_name": "test-client",
            "redirect_uris": [redirect_uri],
            "token_endpoint_auth_method": auth_method,
        }).encode("utf-8")
        st, _, data = self._req("POST", "/oauth/register", body=payload,
                                headers={"Content-Type": "application/json"})
        self.assertEqual(st, 201, data)
        return json.loads(data)

    def _approve(self, client_id, redirect_uri, challenge, scope="mcp:read mcp:write"):
        form = urllib.parse.urlencode({
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "state": "s1",
            "scope": scope,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "owner_code": self.owner_code,
        }).encode("utf-8")
        st, hdrs, data = self._req(
            "POST", "/oauth/authorize", body=form,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(st, 302, data)
        qs = urllib.parse.parse_qs(urllib.parse.urlsplit(hdrs["location"]).query)
        return qs["code"][0]

    def test_valid_redirect_blocks_csp_injection_chars(self):
        """M2: Semicolon and quote characters in redirect_uri are rejected."""
        self.assertFalse(self.server_mod._valid_redirect("https://evil.example;sandbox/cb"))
        self.assertFalse(self.server_mod._valid_redirect("https://evil.example/cb;foo"))
        self.assertFalse(self.server_mod._valid_redirect("https://evil.example/cb'x"))
        self.assertTrue(self.server_mod._valid_redirect("https://gemini.google.com/cb"))

    def test_pkce_failure_invalidates_code_single_attempt(self):
        """M3: Wrong PKCE verifier deletes the authorization code immediately."""
        cli = self._dcr()
        verifier = "correct_verifier_value_0123456789abcdef"
        code = self._approve(cli["client_id"], "https://gemini.google.com/cb", _s256(verifier))

        bad_form = urllib.parse.urlencode({
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "https://gemini.google.com/cb",
            "client_id": cli["client_id"],
            "client_secret": cli["client_secret"],
            "code_verifier": "wrong_verifier",
        }).encode("utf-8")
        st, _, _ = self._req("POST", "/oauth/token", body=bad_form,
                             headers={"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(st, 400)

        # Retrying with the correct verifier must now fail because code was consumed.
        good_form = urllib.parse.urlencode({
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "https://gemini.google.com/cb",
            "client_id": cli["client_id"],
            "client_secret": cli["client_secret"],
            "code_verifier": verifier,
        }).encode("utf-8")
        st2, _, _ = self._req("POST", "/oauth/token", body=good_form,
                              headers={"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(st2, 400)

    def test_scope_validation_and_refresh_resource_validation(self):
        """M3: Unknown scopes are rejected; refresh_token rejects invalid RFC 8707 resource."""
        cli = self._dcr()
        verifier = "verifier_for_scope_and_refresh_0123456789"
        chal = _s256(verifier)

        # GET /oauth/authorize rejects unknown scope
        qs = urllib.parse.urlencode({
            "response_type": "code",
            "client_id": cli["client_id"],
            "redirect_uri": "https://gemini.google.com/cb",
            "scope": "mcp:read admin:all",
            "code_challenge": chal,
            "code_challenge_method": "S256",
        })
        st, _, data = self._req("GET", f"/oauth/authorize?{qs}")
        self.assertEqual(st, 400)
        self.assertEqual(json.loads(data)["error"], "invalid_scope")

        # Valid flow -> obtain refresh_token
        code = self._approve(cli["client_id"], "https://gemini.google.com/cb", chal)
        tok_form = urllib.parse.urlencode({
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "https://gemini.google.com/cb",
            "client_id": cli["client_id"],
            "client_secret": cli["client_secret"],
            "code_verifier": verifier,
        }).encode("utf-8")
        st, _, data = self._req("POST", "/oauth/token", body=tok_form,
                                headers={"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(st, 200)
        rt = json.loads(data)["refresh_token"]

        # Refresh with invalid resource -> 400 invalid_target
        ref_form = urllib.parse.urlencode({
            "grant_type": "refresh_token",
            "refresh_token": rt,
            "client_id": cli["client_id"],
            "client_secret": cli["client_secret"],
            "resource": "https://other.example/mcp",
        }).encode("utf-8")
        st, _, data = self._req("POST", "/oauth/token", body=ref_form,
                                headers={"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(st, 400)
        self.assertEqual(json.loads(data)["error"], "invalid_target")

    def test_token_endpoint_auth_method_enforced(self):
        """Low: client_secret_basic rejects form-body client_secret."""
        cli = self._dcr(auth_method="client_secret_basic")
        verifier = "verifier_basic_auth_test_0123456789abcdef"
        code = self._approve(cli["client_id"], "https://gemini.google.com/cb", _s256(verifier))

        # Sending secret in POST body must fail for client_secret_basic.
        body_form = urllib.parse.urlencode({
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "https://gemini.google.com/cb",
            "client_id": cli["client_id"],
            "client_secret": cli["client_secret"],
            "code_verifier": verifier,
        }).encode("utf-8")
        st, _, _ = self._req("POST", "/oauth/token", body=body_form,
                             headers={"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(st, 400)

        # Sending via Basic header succeeds.
        basic_tok = base64.b64encode(
            f"{cli['client_id']}:{cli['client_secret']}".encode("utf-8")
        ).decode("ascii")
        basic_form = urllib.parse.urlencode({
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "https://gemini.google.com/cb",
            "code_verifier": verifier,
        }).encode("utf-8")
        st2, _, _ = self._req(
            "POST", "/oauth/token", body=basic_form,
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Authorization": f"Basic {basic_tok}",
            },
        )
        self.assertEqual(st2, 200)

    def test_store_corrupt_bucket_and_ino_signature(self):
        """M4: Non-dict bucket raises StoreCorruptError; _store_sig includes st_ino."""
        with open(self.server_mod.STORE_FILE, "w", encoding="utf-8") as f:
            json.dump({"clients": [], "codes": {}, "access": {}, "refresh": {}}, f)
        self.server_mod._store_cache = None
        self.server_mod._store_sig = None
        with self.assertRaises(self.server_mod.StoreCorruptError):
            self.server_mod._load_store_readonly()

        # Valid save populates 3-tuple signature including st_ino
        self.server_mod._save_store(self.server_mod._empty_store())
        self.assertEqual(len(self.server_mod._store_sig), 3)

    def test_proxy_preserves_content_length_and_handles_http_exception(self):
        """M1 & Low: Preserves Content-Length, omits Content-Length on GET, handles BadStatusLine."""
        hdrs = {"Authorization": f"Bearer {self.master_bearer}"}
        st, resp_hdrs, data = self._req("GET", "/mcp", headers=hdrs)
        self.assertEqual(st, 200)
        self.assertIn("content-length", resp_hdrs)
        parsed = json.loads(data)
        self.assertIsNone(parsed["cl"])

        # Upstream returning invalid HTTP status line -> 502 instead of crash.
        st2, _, _ = self._req("POST", "/mcp?bad_status=1", body=b"{}", headers=hdrs)
        self.assertEqual(st2, 502)

    def test_log_message_escapes_nul_bytes(self):
        """H7b: Handler.log_message escapes NUL bytes so logs cannot be poisoned."""
        buf = io.StringIO()
        old_stdout = sys.stdout
        sys.stdout = buf
        try:
            dummy = object.__new__(self.server_mod.Handler)
            dummy.address_string = lambda: "127.0.0.1"
            dummy.log_message("%s", "GET /\x00foo HTTP/1.1", "404", "-")
        finally:
            sys.stdout = old_stdout
        out = buf.getvalue()
        self.assertNotIn("\x00", out)
        self.assertIn("\\x00", out)

    def test_c1_host_origin_and_bridge_token_forwarding(self):
        """C1: Rejects spoofed Host & cross-origin /oauth/authorize; injects X-Bridge-Token & strips Origin."""
        st, _, _ = self._req("GET", "/healthz", headers={"Host": "evil.example"})
        self.assertEqual(st, 403)
        st, _, _ = self._req("GET", "/healthz", headers={"Host": "test.example.ts.net"})
        self.assertEqual(st, 200)

        cli = self._dcr()
        qs = urllib.parse.urlencode({
            "response_type": "code",
            "client_id": cli["client_id"],
            "redirect_uri": "https://gemini.google.com/cb",
            "scope": "mcp:read",
            "code_challenge": _s256("verifier_origin_test_0123456789"),
            "code_challenge_method": "S256",
        })
        st, _, _ = self._req("GET", f"/oauth/authorize?{qs}", headers={"Origin": "https://evil.example"})
        self.assertEqual(st, 403)
        st, _, _ = self._req("GET", f"/oauth/authorize?{qs}", headers={"Origin": "https://test.example.ts.net"})
        self.assertEqual(st, 200)

        # /mcp injects X-Bridge-Token and strips client Origin & spoofed X-Bridge-Token
        self.upstream_seen.clear()
        hdrs = {
            "Authorization": f"Bearer {self.master_bearer}",
            "Origin": "https://gemini.google.com",
            "X-Bridge-Token": "spoofed",
        }
        st, _, _ = self._req("POST", "/mcp", body=b'{"jsonrpc":"2.0","id":1,"method":"ping"}', headers=hdrs)
        self.assertEqual(st, 200)
        self.assertEqual(len(self.upstream_seen), 1)
        self.assertEqual(self.upstream_seen[0]["bridge_token"], self.bridge_token)
        self.assertIsNone(self.upstream_seen[0]["origin"])

    def test_h1_scope_display_and_mcp_enforcement(self):
        """H1: Approval page shows scope; mcp:read allows probes only, tools/call requires mcp:write."""
        cli = self._dcr()
        verifier = "verifier_scope_enforcement_0123456789"
        chal = _s256(verifier)

        qs = urllib.parse.urlencode({
            "response_type": "code",
            "client_id": cli["client_id"],
            "redirect_uri": "https://gemini.google.com/cb",
            "scope": "mcp:read",
            "code_challenge": chal,
            "code_challenge_method": "S256",
        })
        st, _, page = self._req("GET", f"/oauth/authorize?{qs}")
        self.assertEqual(st, 200)
        self.assertIn(b"Requested scopes: <code>mcp:read</code>", page)

        code = self._approve(cli["client_id"], "https://gemini.google.com/cb", chal, scope="mcp:read")
        tok_form = urllib.parse.urlencode({
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "https://gemini.google.com/cb",
            "client_id": cli["client_id"],
            "client_secret": cli["client_secret"],
            "code_verifier": verifier,
        }).encode("utf-8")
        st, _, data = self._req("POST", "/oauth/token", body=tok_form,
                                headers={"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(st, 200)
        read_token = json.loads(data)["access_token"]

        read_hdrs = {"Authorization": f"Bearer {read_token}", "Content-Type": "application/json"}
        for method in ("initialize", "notifications/initialized", "ping", "tools/list",
                       "resources/list", "resources/read", "resources/templates/list",
                       "prompts/list", "prompts/get", "completion/complete"):
            payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method}).encode("utf-8")
            st, _, _ = self._req("POST", "/mcp", body=payload, headers=read_hdrs)
            self.assertEqual(st, 200, f"mcp:read should allow {method}")

        call_payload = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "x"}}).encode("utf-8")
        st, resp_hdrs, body = self._req("POST", "/mcp", body=call_payload, headers=read_hdrs)
        self.assertEqual(st, 403)
        err_obj = json.loads(body)["error"]
        self.assertEqual(err_obj["code"], -32003)
        self.assertEqual(err_obj["data"]["reason"], "insufficient_scope")
        self.assertIn('error="insufficient_scope"', resp_hdrs.get("www-authenticate", ""))

        # Master bearer (has mcp:write) succeeds on tools/call
        st2, _, _ = self._req("POST", "/mcp", body=call_payload,
                              headers={"Authorization": f"Bearer {self.master_bearer}", "Content-Type": "application/json"})
        self.assertEqual(st2, 200)

    def test_m3_m4_per_source_auth_fail_and_dcr_rate_limiting(self):
        """M3/M4: Per-source owner_code failures do not lock out another source IP; DCR enforces per-IP + global caps."""
        cli = self._dcr()
        bad_form = urllib.parse.urlencode({
            "client_id": cli["client_id"],
            "redirect_uri": "https://gemini.google.com/cb",
            "state": "s1",
            "scope": "mcp:read",
            "code_challenge": _s256("verifier_rl_test_0123456789abcdef"),
            "code_challenge_method": "S256",
            "owner_code": "wrong_code",
        }).encode("utf-8")
        for _ in range(self.server_mod.AUTH_FAIL_MAX):
            st, _, _ = self._req("POST", "/oauth/authorize", body=bad_form, headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "X-Forwarded-For": "203.0.113.10",
            })
            self.assertEqual(st, 403)

        # Attacker IP is now rate-limited (429)
        st, _, _ = self._req("POST", "/oauth/authorize", body=bad_form, headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "X-Forwarded-For": "203.0.113.10",
        })
        self.assertEqual(st, 429)

        # Legitimate owner from a different IP still succeeds with valid owner_code
        good_form = urllib.parse.urlencode({
            "client_id": cli["client_id"],
            "redirect_uri": "https://gemini.google.com/cb",
            "state": "s1",
            "scope": "mcp:read",
            "code_challenge": _s256("verifier_rl_test_0123456789abcdef"),
            "code_challenge_method": "S256",
            "owner_code": self.owner_code,
        }).encode("utf-8")
        st_ok, _, _ = self._req("POST", "/oauth/authorize", body=good_form, headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "X-Forwarded-For": "198.51.100.20",
        })
        self.assertEqual(st_ok, 302)

        # DCR per-source bucket + global cap
        old_per = self.server_mod.DCR_MAX_PER_WINDOW
        old_glob = self.server_mod.DCR_GLOBAL_MAX_PER_WINDOW
        try:
            self.server_mod.DCR_MAX_PER_WINDOW = 2
            self.server_mod.DCR_GLOBAL_MAX_PER_WINDOW = 3
            with self.server_mod._rate_lock:
                self.server_mod._dcr_times_by_ip.clear()
                self.server_mod._dcr_times_global.clear()
            self.assertTrue(self.server_mod._check_dcr_rate("10.0.0.1")[0])
            self.assertTrue(self.server_mod._check_dcr_rate("10.0.0.1")[0])
            self.assertFalse(self.server_mod._check_dcr_rate("10.0.0.1")[0])
            self.assertTrue(self.server_mod._check_dcr_rate("10.0.0.2")[0])
            # Global cap (3) now reached even for a brand-new IP
            self.assertFalse(self.server_mod._check_dcr_rate("10.0.0.3")[0])
        finally:
            self.server_mod.DCR_MAX_PER_WINDOW = old_per
            self.server_mod.DCR_GLOBAL_MAX_PER_WINDOW = old_glob

    def test_m8_l1_l5_l9_l10_hardening(self):
        """M8, L1, L5, L9, L10: Loopback bind guard, MCP_UPSTREAM_PATH, numeric floors, log rotation, refresh cap."""
        # M8: remote bind refused unless allowed
        with self.assertRaises(SystemExit):
            self.server_mod._validate_bind_host("0.0.0.0", allow_remote=False)
        self.server_mod._validate_bind_host("0.0.0.0", allow_remote=True)

        # L1: custom UPSTREAM_PATH forwarded to upstream
        old_up = self.server_mod.UPSTREAM_PATH
        try:
            self.server_mod.UPSTREAM_PATH = "/custom-mcp"
            self.upstream_seen.clear()
            st, _, _ = self._req("POST", "/mcp", body=b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
                                 headers={"Authorization": f"Bearer {self.master_bearer}"})
            self.assertEqual(st, 200)
            self.assertEqual(self.upstream_seen[0]["path"], "/custom-mcp")
        finally:
            self.server_mod.UPSTREAM_PATH = old_up

        # L5: numeric env flooring
        os.environ["_SRV_TEST_ZERO"] = "0"
        try:
            self.assertEqual(self.server_mod._env_int("_SRV_TEST_ZERO", 10, minimum=1), 1)
        finally:
            os.environ.pop("_SRV_TEST_ZERO", None)

        # L9: rotating log stream
        log_path = os.path.join(self.conf_dir, "proxy_rot.log")
        rot = self.server_mod._RotatingLogStream(log_path, max_bytes=1024)
        try:
            rot.write("X" * 700 + "\n")
            rot.write("Y" * 700 + "\n")
        finally:
            rot.close()
        self.assertTrue(os.path.isfile(log_path + ".1"))

        # L10: per-client refresh token cap evicts oldest
        cli = self._dcr()
        data = self.server_mod._empty_store()
        handler = object.__new__(self.server_mod.Handler)
        issued = []
        for _ in range(self.server_mod.MAX_REFRESH_PER_CLIENT + 2):
            issued.append(handler._issue_refresh(data, cli["client_id"], "mcp:read mcp:write"))
        self.assertEqual(len(data["refresh"]), self.server_mod.MAX_REFRESH_PER_CLIENT)
        self.assertNotIn(issued[0], data["refresh"])
        self.assertIn(issued[-1], data["refresh"])

    def test_m6_l7_docs_constants_match_code(self):
        """M6 & L7: Lock docs/SECURITY.md and docs/ARCHITECTURE.md env names/defaults to code constants."""
        import bridge as bridge_mod
        with open(os.path.join(ROOT, "docs", "SECURITY.md"), "r", encoding="utf-8") as f:
            sec_doc = f.read()
        with open(os.path.join(ROOT, "docs", "ARCHITECTURE.md"), "r", encoding="utf-8") as f:
            arch_doc = f.read()

        # Verify server.py defaults match docs/SECURITY.md
        self.assertIn("MCP_DCR_MAX_PER_WINDOW=30", sec_doc)
        self.assertIn("MCP_DCR_MAX_REDIRECT_URIS=10", sec_doc)
        self.assertIn("MCP_DCR_MAX_CLIENTS=200", sec_doc)
        self.assertIn("MCP_AUTH_FAIL_DELAY=0", sec_doc)
        self.assertIn("MCP_BRIDGE_CLIENT_TIMEOUT=30", sec_doc)
        self.assertIn("MCP_MAX_REFRESH_PER_CLIENT=5", sec_doc)
        self.assertIn("MCP_DC_VERSION=0.3.6", sec_doc)
        self.assertNotIn("MCP_DCR_RATE_LIMIT", sec_doc)

        # Verify docs/ARCHITECTURE.md uses MCP_BRIDGE_CLIENT_TIMEOUT (30s) rather than stale 60s
        self.assertIn("MCP_BRIDGE_CLIENT_TIMEOUT", arch_doc)
        self.assertNotIn("default `60s`", arch_doc)

        # Verify code defaults match the documented defaults (independent of test env overrides)
        self.assertEqual(self.server_mod.DCR_MAX_PER_WINDOW, 30)
        self.assertEqual(self.server_mod.DCR_MAX_REDIRECT_URIS, 10)
        self.assertEqual(self.server_mod.AUTH_FAIL_DELAY, 0.0)
        self.assertEqual(self.server_mod.MAX_REFRESH_PER_CLIENT, 5)
        self.assertEqual(bridge_mod.CLIENT_SOCKET_TIMEOUT, 30.0)
        self.assertEqual(bridge_mod.DC_VERSION, "0.3.6")

    def test_review_fixes_scope_legacy_refresh_body_limit_and_atomic_secret(self):
        """High-1/High-2/Medium-1/Medium-3/Medium-5/Low-2 regression suite."""
        # High-2 + PUT/PATCH 405: mcp:read allows GET, blocks DELETE (403); PUT/PATCH -> 405
        read_tok = "mcp_at_read_only_non_post"
        with self.server_mod._lock:
            data = self.server_mod._load_store()
            data["access"][read_tok] = {
                "client_id": "cli_ro",
                "scope": "mcp:read",
                "exp": time.time() + 3600,
            }
            self.server_mod._save_store(data)
        st_get, _, _ = self._req("GET", "/mcp", headers={"Authorization": f"Bearer {read_tok}"})
        self.assertEqual(st_get, 200)
        st_del_ro, _, _ = self._req("DELETE", "/mcp", headers={"Authorization": f"Bearer {read_tok}"})
        self.assertEqual(st_del_ro, 403)
        st_del_rw, _, _ = self._req("DELETE", "/mcp", headers={"Authorization": f"Bearer {self.master_bearer}"})
        self.assertEqual(st_del_rw, 200)
        for bad_method in ("PUT", "PATCH"):
            st_m, _, _ = self._req(bad_method, "/mcp", headers={"Authorization": f"Bearer {self.master_bearer}"})
            self.assertEqual(st_m, 405)

        # Medium-3: legacy refresh tokens (no created, future exp) evicted before new tokens
        cli = self._dcr()
        data = self.server_mod._empty_store()
        far_future = time.time() + 100 * 365 * 86400
        legacy_keys = [f"mcp_rt_legacy_{i}" for i in range(self.server_mod.MAX_REFRESH_PER_CLIENT)]
        for k in legacy_keys:
            data["refresh"][k] = {"client_id": cli["client_id"], "scope": "mcp:read mcp:write", "exp": far_future}
        handler = object.__new__(self.server_mod.Handler)
        new_keys = [handler._issue_refresh(data, cli["client_id"], "mcp:read mcp:write") for _ in range(3)]
        self.assertEqual(len(data["refresh"]), self.server_mod.MAX_REFRESH_PER_CLIENT)
        for nk in new_keys:
            self.assertIn(nk, data["refresh"])
        surviving_legacy = [k for k in legacy_keys if k in data["refresh"]]
        self.assertEqual(len(surviving_legacy), self.server_mod.MAX_REFRESH_PER_CLIENT - 3)

        # Medium-5: MCP_MAX_BODY_BYTES enforced in server.py
        old_max = self.server_mod.MAX_BODY_BYTES
        try:
            self.server_mod.MAX_BODY_BYTES = 1024
            st_big, _, _ = self._req(
                "POST", "/mcp",
                body=b"x" * 2048,
                headers={"Authorization": f"Bearer {self.master_bearer}", "Content-Type": "application/json"},
            )
            self.assertEqual(st_big, 413)
        finally:
            self.server_mod.MAX_BODY_BYTES = old_max

        # High-1 + missing parent dir: atomic _ensure_secret_file converges across threads
        nested_secret = os.path.join(self.conf_dir, "nested_sec", "bridge_token")
        barrier = threading.Barrier(4)
        seen = []
        lock = threading.Lock()

        def _create():
            barrier.wait()
            val, _ = self.server_mod._ensure_secret_file(nested_secret)
            with lock:
                seen.append(val)

        ts = [threading.Thread(target=_create) for _ in range(4)]
        for t in ts:
            t.start()
        for t in ts:
            t.join(timeout=5)
        self.assertEqual(len(set(seen)), 1)

        # Low-2: _env_float rejects nan/inf
        for bad in ("nan", "inf", "-inf"):
            os.environ["_SRV_TEST_BAD_FLT"] = bad
            try:
                with self.assertRaises(ValueError):
                    self.server_mod._env_float("_SRV_TEST_BAD_FLT", 1.0, minimum=0.0)
            finally:
                os.environ.pop("_SRV_TEST_BAD_FLT", None)

        # Medium-1: locked log backup preserves actual _size
        lock_log = os.path.join(self.conf_dir, "proxy_locked.log")
        rot = self.server_mod._RotatingLogStream(lock_log, max_bytes=1024)
        try:
            rot.write("X" * 700 + "\n")
            orig_replace = self.server_mod.os.replace
            try:
                def _fail_replace(*_a, **_kw):
                    raise PermissionError("locked")
                self.server_mod.os.replace = _fail_replace
                rot.write("Y" * 700 + "\n")
            finally:
                self.server_mod.os.replace = orig_replace
            self.assertGreaterEqual(rot._size, 1400)
        finally:
            rot.close()

    def test_machine_endpoints_reject_cross_origin(self):
        for path in ("/oauth/register", "/oauth/token"):
            for origin in ("https://evil.example", "http://127.0.0.1:5173", "null"):
                st, _, _ = self._req(
                    "POST", path,
                    headers={"Content-Type": "application/json", "Origin": origin},
                )
                self.assertEqual(st, 403, f"{path} accepted Origin {origin}")

        dcr_body = json.dumps({"redirect_uris": ["https://gemini.google.com/cb"]}).encode()
        st, _, _ = self._req(
            "POST", "/oauth/register", body=dcr_body,
            headers={"Content-Type": "application/json",
                     "Origin": "https://test.example.ts.net"},
        )
        self.assertEqual(st, 201)
        st, _, _ = self._req(
            "POST", "/oauth/token", body=b"grant_type=authorization_code",
            headers={"Content-Type": "application/x-www-form-urlencoded",
                     "Origin": "https://test.example.ts.net"},
        )
        self.assertNotEqual(st, 403)

    def test_machine_endpoint_options_have_no_cors(self):
        for path in ("/oauth/register", "/oauth/token"):
            st, hdrs, _ = self._req("OPTIONS", path)
            self.assertEqual(st, 204)
            self.assertNotIn("access-control-allow-origin", hdrs, path)
        st, hdrs, _ = self._req("OPTIONS", "/mcp")
        self.assertEqual(st, 204)
        self.assertEqual(hdrs.get("access-control-allow-origin"), "*")

    def test_dcr_requires_json_content_type(self):
        st, hdrs, _ = self._req("POST", "/oauth/register", body=b"{}",
                                headers={"Content-Type": "text/plain"})
        self.assertEqual(st, 415)
        self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")

    def test_malformed_http_inputs_return_4xx(self):
        host = f"127.0.0.1:{self.port}"
        long_cl = (
            f"POST /oauth/register HTTP/1.1\r\nHost: {host}\r\n"
            "Content-Type: application/json\r\nContent-Length: "
            + "9" * 5000
            + "\r\nConnection: close\r\n\r\n"
        ).encode()
        resp = self._raw_http(long_cl)
        self.assertIn(b" 400", self._status_line(resp))

        deep = b"[" * 5000 + b"]" * 5000
        deep_req = (
            f"POST /oauth/register HTTP/1.1\r\nHost: {host}\r\n"
            "Content-Type: application/json\r\n"
            f"Content-Length: {len(deep)}\r\nConnection: close\r\n\r\n"
        ).encode() + deep
        resp = self._raw_http(deep_req)
        self.assertIn(b" 400", self._status_line(resp))

        bad_path = (
            f"GET http://[::1 HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
        ).encode()
        resp = self._raw_http(bad_path)
        self.assertIn(b" 400", self._status_line(resp))

    def test_chunked_dcr_body_is_dechunked(self):
        payload = json.dumps({
            "redirect_uris": ["https://gemini.google.com/cb"],
            "token_endpoint_auth_method": "none",
        }).encode()
        chunked = f"{len(payload):x}\r\n".encode() + payload + b"\r\n0\r\n\r\n"
        req = (
            f"POST /oauth/register HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\n"
            "Content-Type: application/json\r\nTransfer-Encoding: chunked\r\n"
            "Connection: close\r\n\r\n"
        ).encode() + chunked
        resp = self._raw_http(req)
        self.assertIn(b" 201", self._status_line(resp))

    def test_upstream_timeout_default_exceeds_bridge_rpc(self):
        import bridge as bridge_mod
        self.assertEqual(self.server_mod.UPSTREAM_TIMEOUT, 135.0)
        self.assertGreater(self.server_mod.UPSTREAM_TIMEOUT, bridge_mod.RPC_TIMEOUT)

    def test_multi_header_xff_extraction_and_rate_limiting(self):
        """Multi-header X-Forwarded-For combines all headers and uses the proxy-appended tail IP."""
        headers = email.message.Message()
        headers.add_header("X-Forwarded-For", "198.51.100.1, 198.51.100.2")
        headers.add_header("X-Forwarded-For", "203.0.113.55")
        dummy = object.__new__(self.server_mod.Handler)
        dummy.client_address = ("127.0.0.1", 54321)
        dummy.headers = headers
        self.assertEqual(self.server_mod._client_ip(dummy), "203.0.113.55")

        # Attacker rotating a spoofed first X-Forwarded-For header cannot bypass /oauth/authorize rate limit.
        cli = self._dcr()
        host = f"127.0.0.1:{self.port}"
        bad_form = urllib.parse.urlencode({
            "client_id": cli["client_id"],
            "redirect_uri": "https://gemini.google.com/cb",
            "state": "s1",
            "scope": "mcp:read",
            "code_challenge": _s256("verifier_xff_rl_test_0123456789abc"),
            "code_challenge_method": "S256",
            "owner_code": "wrong_code",
        }).encode("utf-8")
        for i in range(self.server_mod.AUTH_FAIL_MAX):
            raw_req = (
                f"POST /oauth/authorize HTTP/1.1\r\nHost: {host}\r\n"
                "Content-Type: application/x-www-form-urlencoded\r\n"
                f"X-Forwarded-For: 198.51.100.{i + 1}\r\n"
                "X-Forwarded-For: 203.0.113.77\r\n"
                f"Content-Length: {len(bad_form)}\r\nConnection: close\r\n\r\n"
            ).encode("ascii") + bad_form
            resp = self._raw_http(raw_req)
            self.assertIn(b" 403", self._status_line(resp))

        raw_req_limited = (
            f"POST /oauth/authorize HTTP/1.1\r\nHost: {host}\r\n"
            "Content-Type: application/x-www-form-urlencoded\r\n"
            "X-Forwarded-For: 198.51.100.200\r\n"
            "X-Forwarded-For: 203.0.113.77\r\n"
            f"Content-Length: {len(bad_form)}\r\nConnection: close\r\n\r\n"
        ).encode("ascii") + bad_form
        resp_limited = self._raw_http(raw_req_limited)
        self.assertIn(b" 429", self._status_line(resp_limited))

        # Attacker rotating a spoofed first X-Forwarded-For header cannot bypass /oauth/register per-IP rate limit.
        old_per = self.server_mod.DCR_MAX_PER_WINDOW
        try:
            self.server_mod.DCR_MAX_PER_WINDOW = 2
            with self.server_mod._rate_lock:
                self.server_mod._dcr_times_by_ip.clear()
                self.server_mod._dcr_times_global.clear()
            dcr_body = json.dumps({
                "client_name": "xff-dcr",
                "redirect_uris": ["https://gemini.google.com/cb"],
                "token_endpoint_auth_method": "none",
            }).encode("utf-8")
            for i in range(2):
                raw_dcr = (
                    f"POST /oauth/register HTTP/1.1\r\nHost: {host}\r\n"
                    "Content-Type: application/json\r\n"
                    f"X-Forwarded-For: 192.0.2.{i + 10}\r\n"
                    "X-Forwarded-For: 203.0.113.88\r\n"
                    f"Content-Length: {len(dcr_body)}\r\nConnection: close\r\n\r\n"
                ).encode("ascii") + dcr_body
                resp = self._raw_http(raw_dcr)
                self.assertIn(b" 201", self._status_line(resp))

            raw_dcr_limited = (
                f"POST /oauth/register HTTP/1.1\r\nHost: {host}\r\n"
                "Content-Type: application/json\r\n"
                "X-Forwarded-For: 192.0.2.99\r\n"
                "X-Forwarded-For: 203.0.113.88\r\n"
                f"Content-Length: {len(dcr_body)}\r\nConnection: close\r\n\r\n"
            ).encode("ascii") + dcr_body
            resp_dcr_limited = self._raw_http(raw_dcr_limited)
            self.assertIn(b" 429", self._status_line(resp_dcr_limited))
        finally:
            self.server_mod.DCR_MAX_PER_WINDOW = old_per

    def test_mcp_scope_error_bom_content_encoding_and_malformed_json(self):
        """Restricted mcp:read tokens fail closed on Content-Encoding, UTF-8 BOM write calls, and malformed JSON."""
        read_tok = "mcp_at_read_only_hardening"
        with self.server_mod._lock:
            data = self.server_mod._load_store()
            data["access"][read_tok] = {
                "client_id": "cli_ro_hardening",
                "scope": "mcp:read",
                "exp": time.time() + 3600,
            }
            self.server_mod._save_store(data)
        read_hdrs = {
            "Authorization": f"Bearer {read_tok}",
            "Content-Type": "application/json",
        }

        # UTF-8 BOM + tools/call must be rejected (not fail open on JSONDecodeError).
        bom_write = b"\xef\xbb\xbf" + json.dumps({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "x"},
        }).encode("utf-8")
        st, _, body = self._req("POST", "/mcp", body=bom_write, headers=read_hdrs)
        self.assertEqual(st, 403)
        self.assertEqual(json.loads(body)["error"]["data"]["reason"], "insufficient_scope")

        # UTF-8 BOM + read-only ping is parsed cleanly and allowed.
        bom_ping = b"\xef\xbb\xbf" + json.dumps({
            "jsonrpc": "2.0", "id": 2, "method": "ping",
        }).encode("utf-8")
        st, _, _ = self._req("POST", "/mcp", body=bom_ping, headers=read_hdrs)
        self.assertEqual(st, 200)

        # Content-Encoding: gzip must fail closed for mcp:read tokens (both write and read payloads).
        gz_write = gzip.compress(json.dumps({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "x"},
        }).encode("utf-8"))
        gz_hdrs = dict(read_hdrs, **{"Content-Encoding": "gzip"})
        st, _, body = self._req("POST", "/mcp", body=gz_write, headers=gz_hdrs)
        self.assertEqual(st, 403)
        self.assertEqual(json.loads(body)["error"]["data"]["reason"], "insufficient_scope")

        gz_ping = gzip.compress(json.dumps({
            "jsonrpc": "2.0", "id": 4, "method": "ping",
        }).encode("utf-8"))
        st, _, body = self._req("POST", "/mcp", body=gz_ping, headers=gz_hdrs)
        self.assertEqual(st, 403)
        self.assertEqual(json.loads(body)["error"]["data"]["reason"], "insufficient_scope")

        # Tokens with mcp:write still succeed with Content-Encoding: gzip.
        write_gz_hdrs = {
            "Authorization": f"Bearer {self.master_bearer}",
            "Content-Type": "application/json",
            "Content-Encoding": "gzip",
        }
        st, _, _ = self._req("POST", "/mcp", body=gz_write, headers=write_gz_hdrs)
        self.assertEqual(st, 200)

        # Malformed JSON, invalid UTF-8, and non-object JSON fail closed for mcp:read tokens.
        for bad_payload in (b"{not-valid-json", b"\xff\xfe\x00", b"123", b'["ping"]'):
            st, _, body = self._req("POST", "/mcp", body=bad_payload, headers=read_hdrs)
            self.assertEqual(st, 403, f"expected 403 for payload {bad_payload!r}")
            self.assertEqual(json.loads(body)["error"]["data"]["reason"], "insufficient_scope")

    def test_grant_refresh_scope_narrowing_and_widening_rejection(self):
        """RFC 6749 §6: refresh_token allows narrowing, preserves omitted scope, rejects widening/unknown."""
        cli = self._dcr()

        # 1. Obtain a refresh token with both mcp:read and mcp:write.
        verifier_rw = "verifier_refresh_scope_rw_0123456789abcdef"
        code_rw = self._approve(
            cli["client_id"], "https://gemini.google.com/cb",
            _s256(verifier_rw), scope="mcp:read mcp:write",
        )
        tok_form = urllib.parse.urlencode({
            "grant_type": "authorization_code",
            "code": code_rw,
            "redirect_uri": "https://gemini.google.com/cb",
            "client_id": cli["client_id"],
            "client_secret": cli["client_secret"],
            "code_verifier": verifier_rw,
        }).encode("utf-8")
        st, _, data = self._req("POST", "/oauth/token", body=tok_form,
                                headers={"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(st, 200)
        rt_rw = json.loads(data)["refresh_token"]

        # Omitted scope preserves original scopes.
        ref_omit = urllib.parse.urlencode({
            "grant_type": "refresh_token",
            "refresh_token": rt_rw,
            "client_id": cli["client_id"],
            "client_secret": cli["client_secret"],
        }).encode("utf-8")
        st, _, data = self._req("POST", "/oauth/token", body=ref_omit,
                                headers={"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(data)["scope"], "mcp:read mcp:write")

        # Narrowing to mcp:read succeeds and issues a read-only access token.
        ref_narrow = urllib.parse.urlencode({
            "grant_type": "refresh_token",
            "refresh_token": rt_rw,
            "client_id": cli["client_id"],
            "client_secret": cli["client_secret"],
            "scope": "mcp:read",
        }).encode("utf-8")
        st, _, data = self._req("POST", "/oauth/token", body=ref_narrow,
                                headers={"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(st, 200)
        narrowed = json.loads(data)
        self.assertEqual(narrowed["scope"], "mcp:read")
        narrow_hdrs = {
            "Authorization": f"Bearer {narrowed['access_token']}",
            "Content-Type": "application/json",
        }
        st_ping, _, _ = self._req(
            "POST", "/mcp",
            body=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}).encode("utf-8"),
            headers=narrow_hdrs,
        )
        self.assertEqual(st_ping, 200)
        st_call, _, call_body = self._req(
            "POST", "/mcp",
            body=json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "x"}}).encode("utf-8"),
            headers=narrow_hdrs,
        )
        self.assertEqual(st_call, 403)
        self.assertEqual(json.loads(call_body)["error"]["data"]["reason"], "insufficient_scope")

        # Unknown or whitespace-only scope is rejected with invalid_scope.
        for bad_scope in ("mcp:read admin:all", "   "):
            ref_bad = urllib.parse.urlencode({
                "grant_type": "refresh_token",
                "refresh_token": rt_rw,
                "client_id": cli["client_id"],
                "client_secret": cli["client_secret"],
                "scope": bad_scope,
            }).encode("utf-8")
            st, _, data = self._req("POST", "/oauth/token", body=ref_bad,
                                    headers={"Content-Type": "application/x-www-form-urlencoded"})
            self.assertEqual(st, 400)
            self.assertEqual(json.loads(data)["error"], "invalid_scope")

        # 2. Obtain a refresh token with only mcp:read and verify widening is rejected.
        verifier_ro = "verifier_refresh_scope_ro_0123456789abcdef"
        code_ro = self._approve(
            cli["client_id"], "https://gemini.google.com/cb",
            _s256(verifier_ro), scope="mcp:read",
        )
        tok_form_ro = urllib.parse.urlencode({
            "grant_type": "authorization_code",
            "code": code_ro,
            "redirect_uri": "https://gemini.google.com/cb",
            "client_id": cli["client_id"],
            "client_secret": cli["client_secret"],
            "code_verifier": verifier_ro,
        }).encode("utf-8")
        st, _, data = self._req("POST", "/oauth/token", body=tok_form_ro,
                                headers={"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(st, 200)
        rt_ro = json.loads(data)["refresh_token"]

        for widened in ("mcp:read mcp:write", "mcp:write"):
            ref_widen = urllib.parse.urlencode({
                "grant_type": "refresh_token",
                "refresh_token": rt_ro,
                "client_id": cli["client_id"],
                "client_secret": cli["client_secret"],
                "scope": widened,
            }).encode("utf-8")
            st, _, data = self._req("POST", "/oauth/token", body=ref_widen,
                                    headers={"Content-Type": "application/x-www-form-urlencoded"})
            self.assertEqual(st, 400, f"widening to {widened!r} should fail")
            self.assertEqual(json.loads(data)["error"], "invalid_scope")

        # Omitting scope on the mcp:read refresh token still preserves mcp:read.
        ref_ro_omit = urllib.parse.urlencode({
            "grant_type": "refresh_token",
            "refresh_token": rt_ro,
            "client_id": cli["client_id"],
            "client_secret": cli["client_secret"],
        }).encode("utf-8")
        st, _, data = self._req("POST", "/oauth/token", body=ref_ro_omit,
                                headers={"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(data)["scope"], "mcp:read")

    def test_eviction_tie_breaking_uses_insertion_order(self):
        """Identical timestamps (e.g. coarse Windows clock) still evict oldest-issued tokens."""
        from unittest import mock

        cli = self._dcr()
        data = self.server_mod._empty_store()
        handler = object.__new__(self.server_mod.Handler)

        refresh_total = self.server_mod.MAX_REFRESH_PER_CLIENT + 2
        # Reverse lexicographical order so key-based tie-breaking would keep the oldest token.
        refresh_ids = [f"mcp_rt_{chr(ord('z') - i)}" for i in range(refresh_total)]
        with mock.patch.object(self.server_mod.time, "time", return_value=1700000000.0), \
             mock.patch.object(self.server_mod, "_new_id", side_effect=refresh_ids):
            issued_rt = [
                handler._issue_refresh(data, cli["client_id"], "mcp:read mcp:write")
                for _ in range(refresh_total)
            ]
        self.assertEqual(
            list(data["refresh"].keys()),
            issued_rt[-self.server_mod.MAX_REFRESH_PER_CLIENT:],
        )

        old_max_access = self.server_mod.MAX_ACCESS_PER_CLIENT
        try:
            self.server_mod.MAX_ACCESS_PER_CLIENT = 3
            access_ids = [f"mcp_at_{chr(ord('z') - i)}" for i in range(5)]
            with mock.patch.object(self.server_mod.time, "time", return_value=1700000000.0), \
                 mock.patch.object(self.server_mod, "_new_id", side_effect=access_ids):
                issued_at = [
                    handler._issue_access(data, cli["client_id"], "mcp:read mcp:write")
                    for _ in range(5)
                ]
            self.assertEqual(list(data["access"].keys()), issued_at[-3:])
        finally:
            self.server_mod.MAX_ACCESS_PER_CLIENT = old_max_access

    def _write_registry(self, servers, default_server="alpha"):
        payload = {
            "version": 1,
            "default_server": default_server,
            "servers": servers,
        }
        reg_path = self.server_mod.REGISTRY_FILE
        with open(reg_path, "w", encoding="utf-8") as f:
            json.dump(payload, f)
        if self.server_mod._registry_mod is not None:
            self.server_mod._registry_mod.clear_cache()

    def _approve_with_resource(
        self,
        client_id,
        redirect_uri,
        challenge,
        scope="mcp:read mcp:write",
        resource=None,
    ):
        fields = {
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "state": "s1",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "owner_code": self.owner_code,
        }
        if scope is not None:
            fields["scope"] = scope
        if resource is not None:
            fields["resource"] = resource
        form = urllib.parse.urlencode(fields).encode("utf-8")
        st, hdrs, data = self._req(
            "POST", "/oauth/authorize", body=form,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(st, 302, data)
        qs = urllib.parse.parse_qs(urllib.parse.urlsplit(hdrs["location"]).query)
        return qs["code"][0], hdrs.get("set-cookie", "")

    def _exchange_code(self, cli, code, verifier, redirect_uri="https://gemini.google.com/cb", resource=None):
        fields = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "client_id": cli["client_id"],
            "client_secret": cli["client_secret"],
            "code_verifier": verifier,
        }
        if resource is not None:
            fields["resource"] = resource
        form = urllib.parse.urlencode(fields).encode("utf-8")
        return self._req(
            "POST", "/oauth/token", body=form,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )

    def test_multi_mcp_routing_and_404_validation(self):
        """Registry-backed /mcp/<id> routing forwards GET/POST/DELETE and fails fast with 404 on invalid IDs."""
        self._write_registry(
            {
                "alpha": {"command": "node", "args": ["alpha.js"], "enabled": True},
                "beta": {"command": "node", "args": ["beta.js"], "enabled": True},
                "disabled-srv": {"command": "node", "args": ["off.js"], "enabled": False},
            },
            default_server="alpha",
        )
        auth = {
            "Authorization": f"Bearer {self.master_bearer}",
            "Origin": "https://gemini.google.com",
            "X-Bridge-Token": "spoofed",
            "Connection": "keep-alive",
        }

        # GET, POST, DELETE on /mcp/beta?foo=bar forward to upstream /mcp/beta?foo=bar
        self.upstream_seen.clear()
        st, _, _ = self._req("GET", "/mcp/beta?foo=bar", headers=auth)
        self.assertEqual(st, 200)
        st, _, data = self._req(
            "POST", "/mcp/beta?foo=bar",
            body=b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
            headers=dict(auth, **{"Content-Type": "application/json"}),
        )
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(data)["path"], "/mcp/beta?foo=bar")
        st, _, _ = self._req("DELETE", "/mcp/beta?session=1", headers=auth)
        self.assertEqual(st, 200)
        self.assertEqual(
            [(r["method"], r["path"]) for r in self.upstream_seen],
            [
                ("GET", "/mcp/beta?foo=bar"),
                ("POST", "/mcp/beta?foo=bar"),
                ("DELETE", "/mcp/beta?session=1"),
            ],
        )
        for rec in self.upstream_seen:
            self.assertEqual(rec["bridge_token"], self.bridge_token)
            self.assertIsNone(rec["origin"])

        # Bare /mcp auto-aggregates when >=2 servers are enabled and aggregate_mode is omitted (aligned with bridge)
        self.upstream_seen.clear()
        st, _, _ = self._req("GET", "/mcp?q=1", headers=auth)
        self.assertEqual(st, 200)
        self.assertEqual(self.upstream_seen[0]["path"], "/mcp?q=1")

        # When aggregate_mode="default", bare /mcp forwards to /mcp/<default_server>
        self.upstream_seen.clear()
        with mock.patch.object(self.server_mod, "AGGREGATE_MODE", "default"):
            st, _, _ = self._req("GET", "/mcp?q=1", headers=auth)
            self.assertEqual(st, 200)
            self.assertEqual(self.upstream_seen[0]["path"], "/mcp/alpha?q=1")

        # Unknown, disabled, reserved, and malformed paths return 404 BEFORE auth and without upstream call
        self.upstream_seen.clear()
        bad_paths = [
            "/mcp/unknown",
            "/mcp/disabled-srv",
            "/mcp/healthz",
            "/mcp/../secret",
            "/mcp/a/b",
            "/mcp/BAD%2FID",
            "/mcp/Alpha",
            "/mcp/alpha/",
            "/mcp/",
        ]
        for bad_path in bad_paths:
            for method in ("GET", "POST", "DELETE", "HEAD"):
                st, hdrs, _ = self._req(method, bad_path)
                self.assertEqual(st, 404, f"{method} {bad_path} expected 404, got {st}")
                self.assertNotIn("www-authenticate", hdrs, f"{method} {bad_path} must not challenge")
        self.assertEqual(self.upstream_seen, [])

    def test_rfc9728_per_server_discovery_head_options_and_health(self):
        """Per-server RFC 9728 discovery, endpoint-specific WWW-Authenticate, HEAD/OPTIONS, /health, live reload."""
        self._write_registry(
            {
                "alpha": {
                    "command": "node",
                    "args": ["alpha.js"],
                    "env": {"TOP_SECRET_API_KEY": "super_secret_do_not_leak"},
                    "enabled": True,
                },
                "notes": {
                    "command": "node",
                    "args": ["notes.js"],
                    "enabled": True,
                    "auth": {"scopes": ["mcp:read"]},
                },
                "disabled-srv": {
                    "command": "node",
                    "args": ["off.js"],
                    "enabled": False,
                },
            },
            default_server="alpha",
        )
        base = self.server_mod.PUBLIC_BASE

        # Per-server RFC 9728 discovery
        st, hdrs, data = self._req("GET", "/.well-known/oauth-protected-resource/mcp/alpha")
        self.assertEqual(st, 200)
        self.assertEqual(hdrs.get("access-control-allow-origin"), "*")
        meta_alpha = json.loads(data)
        self.assertEqual(meta_alpha["resource"], f"{base}/mcp/alpha")
        self.assertEqual(meta_alpha["authorization_servers"], [base])
        self.assertEqual(meta_alpha["scopes_supported"], ["mcp:read", "mcp:write"])
        self.assertEqual(meta_alpha["bearer_methods_supported"], ["header"])

        st, _, data = self._req("GET", "/.well-known/oauth-protected-resource/mcp/notes")
        self.assertEqual(st, 200)
        meta_notes = json.loads(data)
        self.assertEqual(meta_notes["resource"], f"{base}/mcp/notes")
        self.assertEqual(meta_notes["scopes_supported"], ["mcp:read"])

        # Root and /mcp discovery preserve backwards-compatible RESOURCE_URL
        for disc_path in (
            "/.well-known/oauth-protected-resource",
            "/.well-known/oauth-protected-resource/mcp",
        ):
            st, _, data = self._req("GET", disc_path)
            self.assertEqual(st, 200)
            self.assertEqual(json.loads(data)["resource"], f"{base}/mcp")

        # Unknown / disabled / malformed discovery paths -> 404
        for bad_disc in (
            "/.well-known/oauth-protected-resource/mcp/unknown",
            "/.well-known/oauth-protected-resource/mcp/disabled-srv",
            "/.well-known/oauth-protected-resource/mcp/../secret",
            "/.well-known/oauth-protected-resource/mcp/a/b",
            "/.well-known/oauth-protected-resource/mcp/BAD%2FID",
        ):
            st, _, _ = self._req("GET", bad_disc)
            self.assertEqual(st, 404, bad_disc)

        # Unauthenticated HEAD/GET/POST/DELETE to /mcp/alpha -> 401 with per-server resource_metadata
        expected_meta_hdr = f'Bearer resource_metadata="{base}/.well-known/oauth-protected-resource/mcp/alpha"'
        for method in ("HEAD", "GET", "POST", "DELETE"):
            st, hdrs, _ = self._req(method, "/mcp/alpha")
            self.assertEqual(st, 401, f"{method} /mcp/alpha")
            self.assertEqual(hdrs.get("www-authenticate"), expected_meta_hdr)

        # Unauthenticated HEAD /mcp -> 401 with root resource_metadata
        st, hdrs, _ = self._req("HEAD", "/mcp")
        self.assertEqual(st, 401)
        self.assertEqual(
            hdrs.get("www-authenticate"),
            f'Bearer resource_metadata="{base}/.well-known/oauth-protected-resource"',
        )

        # Authenticated HEAD /mcp/alpha -> 200 with CORS
        st, hdrs, _ = self._req(
            "HEAD", "/mcp/alpha",
            headers={"Authorization": f"Bearer {self.master_bearer}"},
        )
        self.assertEqual(st, 200)
        self.assertEqual(hdrs.get("access-control-allow-origin"), "*")

        # OPTIONS /mcp/alpha -> 204 with CORS
        st, hdrs, _ = self._req("OPTIONS", "/mcp/alpha")
        self.assertEqual(st, 204)
        self.assertEqual(hdrs.get("access-control-allow-origin"), "*")

        # /healthz returns 200 ok; /health returns JSON without secrets/commands
        st, _, body = self._req("GET", "/healthz")
        self.assertEqual(st, 200)
        self.assertEqual(body, b"ok")

        st, _, body = self._req("GET", "/health")
        self.assertEqual(st, 200)
        health = json.loads(body)
        self.assertTrue(health["ok"])
        self.assertEqual(health["default_server"], "alpha")
        self.assertEqual(sorted(health["servers"]), ["alpha", "notes"])
        self.assertNotIn("disabled-srv", health["servers"])
        self.assertNotIn(b"super_secret_do_not_leak", body)
        self.assertNotIn(b"alpha.js", body)

        # Live reload via stat-signature cache when mcp_servers.json changes
        self._write_registry(
            {
                "alpha": {"command": "node", "args": ["alpha.js"], "enabled": True},
                "gamma": {"command": "node", "args": ["gamma.js"], "enabled": True},
            },
            default_server="alpha",
        )
        st, _, data = self._req("GET", "/.well-known/oauth-protected-resource/mcp/gamma")
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(data)["resource"], f"{base}/mcp/gamma")

    def test_oauth_resource_isolation_and_approval_page(self):
        """RFC 8707: tokens are bound to exact canonical resource; cross-MCP reuse and refresh mismatch fail."""
        self._write_registry(
            {
                "alpha": {"command": "node", "args": ["alpha.js"], "enabled": True},
                "beta": {"command": "node", "args": ["beta.js"], "enabled": True},
                "disabled-srv": {"command": "node", "args": ["off.js"], "enabled": False},
            },
            default_server="alpha",
        )
        base = self.server_mod.PUBLIC_BASE
        cli = self._dcr()
        verifier_a = "verifier_alpha_isolation_0123456789abcdef"
        chal_a = _s256(verifier_a)

        # Approval form renders server ID and canonical resource URL
        qs = urllib.parse.urlencode({
            "response_type": "code",
            "client_id": cli["client_id"],
            "redirect_uri": "https://gemini.google.com/cb",
            "scope": "mcp:read mcp:write",
            "code_challenge": chal_a,
            "code_challenge_method": "S256",
            "resource": f"{base}/mcp/alpha",
        })
        st, _, page = self._req("GET", f"/oauth/authorize?{qs}")
        self.assertEqual(st, 200)
        self.assertIn(b"alpha", page)
        self.assertIn(f"{base}/mcp/alpha".encode("utf-8"), page)

        # PUBLIC_BASE normalizes to default /mcp in approval form
        qs_base = urllib.parse.urlencode({
            "response_type": "code",
            "client_id": cli["client_id"],
            "redirect_uri": "https://gemini.google.com/cb",
            "code_challenge": chal_a,
            "code_challenge_method": "S256",
            "resource": base,
        })
        st, _, page_base = self._req("GET", f"/oauth/authorize?{qs_base}")
        self.assertEqual(st, 200)
        self.assertIn(f'value="{base}/mcp"'.encode("utf-8"), page_base)

        # Unknown / disabled / foreign targets rejected with 400 invalid_target
        for bad_target in (
            f"{base}/mcp/unknown",
            f"{base}/mcp/disabled-srv",
            "https://other.example/mcp",
            f"{base}/mcp/../secret",
        ):
            qs_bad = urllib.parse.urlencode({
                "response_type": "code",
                "client_id": cli["client_id"],
                "redirect_uri": "https://gemini.google.com/cb",
                "code_challenge": chal_a,
                "code_challenge_method": "S256",
                "resource": bad_target,
            })
            st, _, body = self._req("GET", f"/oauth/authorize?{qs_bad}")
            self.assertEqual(st, 400, bad_target)
            self.assertEqual(json.loads(body)["error"], "invalid_target")

        # Authorize for /mcp/alpha
        code_a, _ = self._approve_with_resource(
            cli["client_id"], "https://gemini.google.com/cb", chal_a,
            resource=f"{base}/mcp/alpha",
        )

        # Token exchange with mismatched resource -> 400 invalid_target (code not consumed on target mismatch)
        st_bad, _, body_bad = self._exchange_code(
            cli, code_a, verifier_a, resource=f"{base}/mcp/beta"
        )
        self.assertEqual(st_bad, 400)
        self.assertEqual(json.loads(body_bad)["error"], "invalid_target")

        # Token exchange with matching resource -> 200
        st_ok, _, body_ok = self._exchange_code(
            cli, code_a, verifier_a, resource=f"{base}/mcp/alpha"
        )
        self.assertEqual(st_ok, 200)
        tok_a = json.loads(body_ok)
        at_a, rt_a = tok_a["access_token"], tok_a["refresh_token"]

        # Access token for /mcp/alpha succeeds on /mcp/alpha, fails 401 on /mcp/beta and /mcp
        hdr_a = {"Authorization": f"Bearer {at_a}"}
        st, _, _ = self._req("GET", "/mcp/alpha", headers=hdr_a)
        self.assertEqual(st, 200)
        st, _, _ = self._req("HEAD", "/mcp/alpha", headers=hdr_a)
        self.assertEqual(st, 200)

        st, hdrs, _ = self._req("GET", "/mcp/beta", headers=hdr_a)
        self.assertEqual(st, 401)
        self.assertEqual(
            hdrs.get("www-authenticate"),
            f'Bearer resource_metadata="{base}/.well-known/oauth-protected-resource/mcp/beta"',
        )
        st, hdrs, _ = self._req("HEAD", "/mcp/beta", headers=hdr_a)
        self.assertEqual(st, 401)
        self.assertEqual(
            hdrs.get("www-authenticate"),
            f'Bearer resource_metadata="{base}/.well-known/oauth-protected-resource/mcp/beta"',
        )
        st, hdrs, _ = self._req("GET", "/mcp", headers=hdr_a)
        self.assertEqual(st, 401)
        self.assertEqual(
            hdrs.get("www-authenticate"),
            f'Bearer resource_metadata="{base}/.well-known/oauth-protected-resource"',
        )

        # Refresh token for /mcp/alpha rejects /mcp/beta with 400 invalid_target
        ref_bad = urllib.parse.urlencode({
            "grant_type": "refresh_token",
            "refresh_token": rt_a,
            "client_id": cli["client_id"],
            "client_secret": cli["client_secret"],
            "resource": f"{base}/mcp/beta",
        }).encode("utf-8")
        st, _, body = self._req(
            "POST", "/oauth/token", body=ref_bad,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(st, 400)
        self.assertEqual(json.loads(body)["error"], "invalid_target")

        # Refresh token for /mcp/alpha succeeds with omitted resource and keeps /mcp/alpha binding
        ref_ok = urllib.parse.urlencode({
            "grant_type": "refresh_token",
            "refresh_token": rt_a,
            "client_id": cli["client_id"],
            "client_secret": cli["client_secret"],
        }).encode("utf-8")
        st, _, body = self._req(
            "POST", "/oauth/token", body=ref_ok,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(st, 200)
        at_a2 = json.loads(body)["access_token"]
        st, _, _ = self._req("GET", "/mcp/alpha", headers={"Authorization": f"Bearer {at_a2}"})
        self.assertEqual(st, 200)
        st, _, _ = self._req("GET", "/mcp/beta", headers={"Authorization": f"Bearer {at_a2}"})
        self.assertEqual(st, 401)

    def test_csrf_v3_blocks_resource_and_scope_tampering(self):
        """One-click cookie approval binds canonical resource and normalized scope into csrf-v3 HMAC."""
        self._write_registry(
            {
                "alpha": {"command": "node", "args": ["alpha.js"], "enabled": True},
                "beta": {"command": "node", "args": ["beta.js"], "enabled": True},
            },
            default_server="alpha",
        )
        base = self.server_mod.PUBLIC_BASE
        cli = self._dcr(redirect_uri="https://gemini.google.com/cb")
        chal = _s256("verifier_csrf_v3_test_0123456789abcdef")

        # First approval via owner_code to obtain valid owner login cookie
        _, set_cookie = self._approve_with_resource(
            cli["client_id"], "https://gemini.google.com/cb", chal,
            scope="mcp:read", resource=f"{base}/mcp/alpha",
        )
        cookie_hdr = {"Cookie": set_cookie.split(";", 1)[0]}

        # Fetch one-click approval page for /mcp/alpha with scope=mcp:read
        qs = urllib.parse.urlencode({
            "response_type": "code",
            "client_id": cli["client_id"],
            "redirect_uri": "https://gemini.google.com/cb",
            "state": "st1",
            "scope": "mcp:read",
            "code_challenge": chal,
            "code_challenge_method": "S256",
            "resource": f"{base}/mcp/alpha",
        })
        st, _, page = self._req("GET", f"/oauth/authorize?{qs}", headers=cookie_hdr)
        self.assertEqual(st, 200)
        m = self.server_mod.re.search(rb'name="csrf_token"\s+value="([^"]+)"', page)
        self.assertIsNotNone(m)
        csrf_tok = m.group(1).decode("ascii")

        base_fields = {
            "client_id": cli["client_id"],
            "redirect_uri": "https://gemini.google.com/cb",
            "state": "st1",
            "scope": "mcp:read",
            "code_challenge": chal,
            "code_challenge_method": "S256",
            "resource": f"{base}/mcp/alpha",
            "csrf_token": csrf_tok,
        }

        # Tampering with resource -> 403 invalid_csrf
        tamper_res = dict(base_fields, resource=f"{base}/mcp/beta")
        st, _, body = self._req(
            "POST", "/oauth/authorize",
            body=urllib.parse.urlencode(tamper_res).encode("utf-8"),
            headers=dict(cookie_hdr, **{"Content-Type": "application/x-www-form-urlencoded"}),
        )
        self.assertEqual(st, 403)
        self.assertEqual(json.loads(body)["error"], "invalid_csrf")

        # Tampering with scope -> 403 invalid_csrf
        tamper_scope = dict(base_fields, scope="mcp:read mcp:write")
        st, _, body = self._req(
            "POST", "/oauth/authorize",
            body=urllib.parse.urlencode(tamper_scope).encode("utf-8"),
            headers=dict(cookie_hdr, **{"Content-Type": "application/x-www-form-urlencoded"}),
        )
        self.assertEqual(st, 403)
        self.assertEqual(json.loads(body)["error"], "invalid_csrf")

        # Unmodified submission succeeds with 302
        st, _, _ = self._req(
            "POST", "/oauth/authorize",
            body=urllib.parse.urlencode(base_fields).encode("utf-8"),
            headers=dict(cookie_hdr, **{"Content-Type": "application/x-www-form-urlencoded"}),
        )
        self.assertEqual(st, 302)

    def test_per_client_resource_eviction_across_six_servers(self):
        """Token caps apply per (client_id, resource) so 6+ servers under one client stay active."""
        servers = {
            f"srv{i}": {"command": "node", "args": [f"srv{i}.js"], "enabled": True}
            for i in range(1, 7)
        }
        self._write_registry(servers, default_server="srv1")
        base = self.server_mod.PUBLIC_BASE
        cli = self._dcr()

        tokens_by_srv = {}
        for i in range(1, 7):
            sid = f"srv{i}"
            verifier = f"verifier_evict_{sid}_0123456789abcdef"
            code, _ = self._approve_with_resource(
                cli["client_id"], "https://gemini.google.com/cb", _s256(verifier),
                resource=f"{base}/mcp/{sid}",
            )
            st, _, body = self._exchange_code(cli, code, verifier, resource=f"{base}/mcp/{sid}")
            self.assertEqual(st, 200)
            tokens_by_srv[sid] = json.loads(body)

        # All 6 access tokens and all 6 refresh tokens remain active despite MAX_*_PER_CLIENT=5
        for sid, tok in tokens_by_srv.items():
            st, _, _ = self._req(
                "GET", f"/mcp/{sid}",
                headers={"Authorization": f"Bearer {tok['access_token']}"},
            )
            self.assertEqual(st, 200, f"token for {sid} was unexpectedly evicted")

        with self.server_mod._lock:
            store = self.server_mod._load_store_readonly()
            self.assertEqual(len(store["access"]), 6)
            self.assertEqual(len(store["refresh"]), 6)

        # Issuing MAX_ACCESS_PER_CLIENT+1 extra tokens for srv1 only evicts srv1 tokens
        with self.server_mod._lock:
            data = self.server_mod._load_store()
            handler = object.__new__(self.server_mod.Handler)
            for _ in range(self.server_mod.MAX_ACCESS_PER_CLIENT + 1):
                handler._issue_access(
                    data, cli["client_id"], "mcp:read mcp:write",
                    resource=f"{base}/mcp/srv1",
                )
            self.server_mod._save_store(data)

        for i in range(2, 7):
            sid = f"srv{i}"
            st, _, _ = self._req(
                "GET", f"/mcp/{sid}",
                headers={"Authorization": f"Bearer {tokens_by_srv[sid]['access_token']}"},
            )
            self.assertEqual(st, 200, f"srv1 eviction should not affect {sid}")

    def test_legacy_token_fallback_and_per_server_scopes(self):
        """Legacy tokens without resource work only on /mcp; per-server scopes enforced; master bearer overrides."""
        self._write_registry(
            {
                "alpha": {"command": "node", "args": ["alpha.js"], "enabled": True},
                "notes": {
                    "command": "node",
                    "args": ["notes.js"],
                    "enabled": True,
                    "auth": {"scopes": ["mcp:read"]},
                },
            },
            default_server="alpha",
        )
        base = self.server_mod.PUBLIC_BASE
        cli = self._dcr()

        # 1. Pre-upgrade legacy tokens (no 'resource' key) work strictly on /mcp only
        legacy_at = "mcp_at_legacy_pre_upgrade_token"
        legacy_rt = "mcp_rt_legacy_pre_upgrade_token"
        with self.server_mod._lock:
            data = self.server_mod._load_store()
            data["access"][legacy_at] = {
                "client_id": cli["client_id"],
                "scope": "mcp:read mcp:write",
                "exp": time.time() + 3600,
            }
            data["refresh"][legacy_rt] = {
                "client_id": cli["client_id"],
                "scope": "mcp:read mcp:write",
                "exp": time.time() + 3600,
                "created": time.time(),
            }
            self.server_mod._save_store(data)

        st, _, _ = self._req("GET", "/mcp", headers={"Authorization": f"Bearer {legacy_at}"})
        self.assertEqual(st, 200)
        st, _, _ = self._req("GET", "/mcp/alpha", headers={"Authorization": f"Bearer {legacy_at}"})
        self.assertEqual(st, 401)

        # Legacy refresh token rejects /mcp/alpha with 400 invalid_target, succeeds on /mcp
        ref_alpha = urllib.parse.urlencode({
            "grant_type": "refresh_token",
            "refresh_token": legacy_rt,
            "client_id": cli["client_id"],
            "client_secret": cli["client_secret"],
            "resource": f"{base}/mcp/alpha",
        }).encode("utf-8")
        st, _, body = self._req(
            "POST", "/oauth/token", body=ref_alpha,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(st, 400)
        self.assertEqual(json.loads(body)["error"], "invalid_target")

        ref_default = urllib.parse.urlencode({
            "grant_type": "refresh_token",
            "refresh_token": legacy_rt,
            "client_id": cli["client_id"],
            "client_secret": cli["client_secret"],
        }).encode("utf-8")
        st, _, body = self._req(
            "POST", "/oauth/token", body=ref_default,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(st, 200)
        refreshed_at = json.loads(body)["access_token"]
        st, _, _ = self._req("GET", "/mcp", headers={"Authorization": f"Bearer {refreshed_at}"})
        self.assertEqual(st, 200)
        st, _, _ = self._req("GET", "/mcp/alpha", headers={"Authorization": f"Bearer {refreshed_at}"})
        self.assertEqual(st, 401)

        # 2. Per-server allowed scopes: notes allows only mcp:read
        verifier_n = "verifier_notes_scope_0123456789abcdef"
        chal_n = _s256(verifier_n)
        qs_write = urllib.parse.urlencode({
            "response_type": "code",
            "client_id": cli["client_id"],
            "redirect_uri": "https://gemini.google.com/cb",
            "scope": "mcp:read mcp:write",
            "code_challenge": chal_n,
            "code_challenge_method": "S256",
            "resource": f"{base}/mcp/notes",
        })
        st, _, body = self._req("GET", f"/oauth/authorize?{qs_write}")
        self.assertEqual(st, 400)
        self.assertEqual(json.loads(body)["error"], "invalid_scope")

        # Omitting scope defaults to notes's allowed scopes (mcp:read)
        code_n, _ = self._approve_with_resource(
            cli["client_id"], "https://gemini.google.com/cb", chal_n,
            scope=None, resource=f"{base}/mcp/notes",
        )
        st, _, body = self._exchange_code(cli, code_n, verifier_n, resource=f"{base}/mcp/notes")
        self.assertEqual(st, 200)
        tok_n = json.loads(body)
        self.assertEqual(tok_n["scope"], "mcp:read")

        notes_hdrs = {
            "Authorization": f"Bearer {tok_n['access_token']}",
            "Content-Type": "application/json",
        }
        ping_body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}).encode("utf-8")
        call_body = json.dumps({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "edit"},
        }).encode("utf-8")

        st, _, _ = self._req("POST", "/mcp/notes", body=ping_body, headers=notes_hdrs)
        self.assertEqual(st, 200)
        st, _, body = self._req("POST", "/mcp/notes", body=call_body, headers=notes_hdrs)
        self.assertEqual(st, 403)
        self.assertEqual(json.loads(body)["error"]["data"]["reason"], "insufficient_scope")

        # Master bearer acts as explicit admin override even on restricted-scope servers
        st, _, _ = self._req(
            "POST", "/mcp/notes", body=call_body,
            headers={
                "Authorization": f"Bearer {self.master_bearer}",
                "Content-Type": "application/json",
            },
        )
        self.assertEqual(st, 200)

    def _internal_headers(self, extra=None):
        hdrs = {"X-Bridge-Token": self.bridge_token}
        if extra:
            hdrs.update(extra)
        return hdrs

    def test_concurrent_save_store_unique_tmp_and_no_corruption(self):
        """Wave 3A-2: Concurrent _save_store uses unique temp files, locks safely, and never corrupts store.json."""
        seen_tmps = []
        seen_lock = threading.Lock()
        orig_write_secret = self.server_mod._write_secret_file

        def _spy_write_secret(path, text):
            if path.endswith(".tmp"):
                with seen_lock:
                    seen_tmps.append(os.path.basename(path))
            return orig_write_secret(path, text)

        errors = []
        barrier = threading.Barrier(6)

        def _worker(idx):
            try:
                barrier.wait()
                for j in range(5):
                    payload = self.server_mod._empty_store()
                    payload["clients"][f"cli_{idx}_{j}"] = {
                        "secret": "",
                        "auth_method": "none",
                        "redirect_uris": ["https://gemini.google.com/cb"],
                        "name": f"worker-{idx}-{j}",
                        "created": int(time.time()),
                    }
                    self.server_mod._save_store(payload)
            except Exception as exc:
                errors.append(exc)

        with mock.patch.object(self.server_mod, "_write_secret_file", side_effect=_spy_write_secret):
            threads = [threading.Thread(target=_worker, args=(i,)) for i in range(6)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=15)

        self.assertEqual(errors, [])
        self.assertEqual(len(seen_tmps), 30)
        self.assertEqual(len(set(seen_tmps)), 30)
        for name in seen_tmps:
            self.assertRegex(name, r"^store\.json\.\d+\.\d+\.[0-9a-f]+\.tmp$")

        # No leftover .tmp files and store.json parses cleanly
        leftover_tmps = [f for f in os.listdir(self.conf_dir) if f.endswith(".tmp")]
        self.assertEqual(leftover_tmps, [])
        with open(self.server_mod.STORE_FILE, "r", encoding="utf-8") as f:
            parsed = json.load(f)
        self.assertIsInstance(parsed, dict)
        self.assertIn("clients", parsed)
        self.assertIn("pending", parsed)

        # store_file_lock is re-entrant within the same thread and compatible with external atomic writers
        with self.server_mod.store_file_lock(self.conf_dir):
            with self.server_mod.store_file_lock(self.conf_dir):
                ext_data = self.server_mod._empty_store()
                ext_data["clients"]["ext_cli"] = {
                    "secret": "",
                    "auth_method": "none",
                    "redirect_uris": ["https://gemini.google.com/cb"],
                    "name": "external-writer",
                    "created": int(time.time()),
                }
                ext_tmp = os.path.join(self.conf_dir, "store.json.external.tmp")
                with open(ext_tmp, "w", encoding="utf-8") as f:
                    json.dump(ext_data, f)
                os.replace(ext_tmp, self.server_mod.STORE_FILE)
        reloaded = self.server_mod._load_store_readonly()
        self.assertIn("ext_cli", reloaded["clients"])

    def test_log_ring_buffer_redaction_and_internal_logs_cursor(self):
        """Wave 3A-2: Log ring buffer redacts secrets, escapes control chars, caps length/count, and supports cursor polling."""
        st0, _, body0 = self._req("GET", "/internal/logs?after=0&limit=500", headers=self._internal_headers())
        self.assertEqual(st0, 200)
        start_seq = json.loads(body0)["next_seq"]

        self.server_mod._log("normal event alpha")
        self.server_mod._log("Authorization: Bearer super_secret_token_123")
        self.server_mod._log("raw token mcp_at_should_never_leak_999")
        self.server_mod._log("ctrl\x00line\r\nbreak")
        self.server_mod._log("A" * 3000)

        st1, _, body1 = self._req(
            "GET", f"/internal/logs?after={start_seq}&limit=2",
            headers=self._internal_headers(),
        )
        self.assertEqual(st1, 200)
        page1 = json.loads(body1)
        self.assertEqual(len(page1["entries"]), 2)
        self.assertEqual(page1["entries"][0]["service"], "proxy")
        self.assertEqual(page1["entries"][0]["level"], "INFO")
        self.assertTrue(page1["entries"][0]["ts"].endswith("Z"))
        self.assertEqual(page1["entries"][0]["message"], "normal event alpha")
        self.assertIn("[REDACTED]", page1["entries"][1]["message"])
        self.assertNotIn("super_secret_token_123", page1["entries"][1]["message"])

        st2, _, body2 = self._req(
            "GET", f"/internal/logs?after={page1['next_seq']}&limit=10",
            headers=self._internal_headers(),
        )
        self.assertEqual(st2, 200)
        page2 = json.loads(body2)
        self.assertEqual(len(page2["entries"]), 3)
        self.assertIn("[REDACTED]", page2["entries"][0]["message"])
        self.assertNotIn("mcp_at_should_never_leak_999", page2["entries"][0]["message"])
        self.assertEqual(page2["entries"][1]["message"], "ctrl\\x00line\\x0d\\x0abreak")
        self.assertEqual(len(page2["entries"][2]["message"]), self.server_mod.LOG_RING_MAX_LINE_LEN)

        # Polling again with next_seq does not self-echo GET /internal/logs entries
        st3, _, body3 = self._req(
            "GET", f"/internal/logs?after={page2['next_seq']}&limit=10",
            headers=self._internal_headers(),
        )
        self.assertEqual(st3, 200)
        page3 = json.loads(body3)
        self.assertEqual(page3["entries"], [])
        self.assertEqual(page3["next_seq"], page2["next_seq"])

        # Bounded to 500 entries
        for i in range(520):
            self.server_mod._append_log_ring(f"burst-{i}")
        with self.server_mod._log_ring_lock:
            self.assertEqual(len(self.server_mod._log_ring), 500)

    def test_pending_oauth_status_approve_exchange_and_deny(self):
        """Wave 3A-2: Pending OAuth creation, status polling, internal approve+exchange, and deny flows."""
        cli = self._dcr(redirect_uri="https://gemini.google.com/cb")
        verifier = "verifier_pending_approve_flow_0123456789"
        chal = _s256(verifier)

        qs = urllib.parse.urlencode({
            "response_type": "code",
            "client_id": cli["client_id"],
            "redirect_uri": "https://gemini.google.com/cb",
            "state": "st_pending_1",
            "scope": "mcp:read mcp:write",
            "code_challenge": chal,
            "code_challenge_method": "S256",
        })
        st, _, page = self._req("GET", f"/oauth/authorize?{qs}")
        self.assertEqual(st, 200)
        m = self.server_mod.re.search(rb'name="request_id"\s+value="([^"]+)"', page)
        self.assertIsNotNone(m)
        req_id = m.group(1).decode("ascii")

        # Status is pending and must not expose redirect_url yet
        st, _, body = self._req("GET", f"/oauth/authorize/status?id={req_id}")
        self.assertEqual(st, 200)
        status_obj = json.loads(body)
        self.assertEqual(status_obj, {"status": "pending"})

        # Visible in /internal/oauth/state
        st, _, body = self._req("GET", "/internal/oauth/state", headers=self._internal_headers())
        self.assertEqual(st, 200)
        state_obj = json.loads(body)
        pending_ids = [p["request_id"] for p in state_obj["pending"]]
        self.assertIn(req_id, pending_ids)
        p_rec = next(p for p in state_obj["pending"] if p["request_id"] == req_id)
        self.assertEqual(p_rec["client_id"], cli["client_id"])
        self.assertTrue(p_rec["redirect_host_trusted"])
        self.assertEqual(p_rec["status"], "pending")
        self.assertNotIn("code_challenge", p_rec)

        # Approve via internal endpoint
        st, _, body = self._req(
            "POST", f"/internal/oauth/pending/{req_id}/approve",
            headers=self._internal_headers(),
        )
        self.assertEqual(st, 200, body)
        appr = json.loads(body)
        self.assertTrue(appr["ok"])
        self.assertEqual(appr["status"], "approved")
        redirect_url = appr["redirect_url"]
        self.assertTrue(redirect_url.startswith("https://gemini.google.com/cb?"))

        # Polling status now returns approved + redirect_url
        st, _, body = self._req("GET", f"/oauth/authorize/status?id={req_id}")
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(body), {"status": "approved", "redirect_url": redirect_url})

        # Re-approving returns 409
        st, _, _ = self._req(
            "POST", f"/internal/oauth/pending/{req_id}/approve",
            headers=self._internal_headers(),
        )
        self.assertEqual(st, 409)

        # Exchange the issued authorization code for a working token
        rqs = urllib.parse.parse_qs(urllib.parse.urlsplit(redirect_url).query)
        self.assertEqual(rqs["state"][0], "st_pending_1")
        code = rqs["code"][0]
        tok_form = urllib.parse.urlencode({
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "https://gemini.google.com/cb",
            "client_id": cli["client_id"],
            "client_secret": cli["client_secret"],
            "code_verifier": verifier,
        }).encode("utf-8")
        st, _, body = self._req(
            "POST", "/oauth/token", body=tok_form,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(st, 200, body)
        at = json.loads(body)["access_token"]
        st, _, _ = self._req("GET", "/mcp", headers={"Authorization": f"Bearer {at}"})
        self.assertEqual(st, 200)

        # Deny flow
        st, _, page2 = self._req("GET", f"/oauth/authorize?{qs}")
        self.assertEqual(st, 200)
        m2 = self.server_mod.re.search(rb'name="request_id"\s+value="([^"]+)"', page2)
        self.assertIsNotNone(m2)
        req_id2 = m2.group(1).decode("ascii")

        st, _, body = self._req(
            "POST", f"/internal/oauth/pending/{req_id2}/deny",
            headers=self._internal_headers(),
        )
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(body), {"ok": True, "status": "denied"})

        st, _, body = self._req("GET", f"/oauth/authorize/status?id={req_id2}")
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(body), {"status": "denied"})

        # Unknown / expired id
        st, _, body = self._req("GET", "/oauth/authorize/status?id=mcp_req_does_not_exist")
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(body), {"status": "expired"})

    def test_internal_oauth_state_sanitization_and_revocations(self):
        """Wave 3A-2: Sanitized OAuth state, single/all token revocation, and cascading client revocation."""
        cli1 = self._dcr(redirect_uri="https://gemini.google.com/cb", auth_method="client_secret_post")
        cli2 = self._dcr(redirect_uri="https://gemini.google.com/cb", auth_method="none")

        v1 = "verifier_revoke_cli1_0123456789abcdef"
        c1 = self._approve(cli1["client_id"], "https://gemini.google.com/cb", _s256(v1))
        st, _, b1 = self._req(
            "POST", "/oauth/token",
            body=urllib.parse.urlencode({
                "grant_type": "authorization_code",
                "code": c1,
                "redirect_uri": "https://gemini.google.com/cb",
                "client_id": cli1["client_id"],
                "client_secret": cli1["client_secret"],
                "code_verifier": v1,
            }).encode("utf-8"),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(st, 200, b1)
        t1 = json.loads(b1)

        v2 = "verifier_revoke_cli2_0123456789abcdef"
        c2 = self._approve(cli2["client_id"], "https://gemini.google.com/cb", _s256(v2))
        st, _, b2 = self._req(
            "POST", "/oauth/token",
            body=urllib.parse.urlencode({
                "grant_type": "authorization_code",
                "code": c2,
                "redirect_uri": "https://gemini.google.com/cb",
                "client_id": cli2["client_id"],
                "code_verifier": v2,
            }).encode("utf-8"),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(st, 200, b2)
        t2 = json.loads(b2)

        # Create a pending request for cli1 to verify cascading delete of pending requests
        qs_p1 = urllib.parse.urlencode({
            "response_type": "code",
            "client_id": cli1["client_id"],
            "redirect_uri": "https://gemini.google.com/cb",
            "code_challenge": _s256(v1),
            "code_challenge_method": "S256",
        })
        st, _, page_p1 = self._req("GET", f"/oauth/authorize?{qs_p1}")
        self.assertEqual(st, 200)
        req_p1 = self.server_mod.re.search(rb'name="request_id"\s+value="([^"]+)"', page_p1).group(1).decode("ascii")

        # Inspect /internal/oauth/state and verify secrets/raw tokens are never leaked
        st, _, raw_state = self._req("GET", "/internal/oauth/state", headers=self._internal_headers())
        self.assertEqual(st, 200)
        state_text = raw_state.decode("utf-8")
        self.assertNotIn(cli1["client_secret"], state_text)
        self.assertNotIn(t1["access_token"], state_text)
        self.assertNotIn(t1["refresh_token"], state_text)
        self.assertNotIn(t2["access_token"], state_text)
        self.assertNotIn(t2["refresh_token"], state_text)

        state = json.loads(state_text)
        clients_by_id = {c["client_id"]: c for c in state["clients"]}
        self.assertTrue(clients_by_id[cli1["client_id"]]["has_secret"])
        self.assertFalse(clients_by_id[cli2["client_id"]]["has_secret"])
        self.assertNotIn("secret", clients_by_id[cli1["client_id"]])

        cli2_at = next(t for t in state["tokens"] if t["client_id"] == cli2["client_id"] and t["type"] == "access")
        cli2_rt = next(t for t in state["tokens"] if t["client_id"] == cli2["client_id"] and t["type"] == "refresh")
        self.assertFalse(cli2_at["non_expiring"])
        self.assertTrue(cli2_rt["non_expiring"])
        self.assertEqual(cli2_rt["expires_at"], 0)
        self.assertIn("...", cli2_at["token_preview"])

        # Single access token revocation immediately causes 401 on /mcp for cli2 only
        st, _, _ = self._req(
            "POST", "/internal/oauth/tokens/revoke",
            body=json.dumps({"token_id": cli2_at["token_id"]}).encode("utf-8"),
            headers=self._internal_headers({"Content-Type": "application/json"}),
        )
        self.assertEqual(st, 200)
        st, _, _ = self._req("GET", "/mcp", headers={"Authorization": f"Bearer {t2['access_token']}"})
        self.assertEqual(st, 401)
        st, _, _ = self._req("GET", "/mcp", headers={"Authorization": f"Bearer {t1['access_token']}"})
        self.assertEqual(st, 200)

        # Single refresh token revocation immediately causes 400 on /oauth/token
        st, _, _ = self._req(
            "POST", "/internal/oauth/tokens/revoke",
            body=json.dumps({"token_id": cli2_rt["token_id"]}).encode("utf-8"),
            headers=self._internal_headers({"Content-Type": "application/json"}),
        )
        self.assertEqual(st, 200)
        st, _, _ = self._req(
            "POST", "/oauth/token",
            body=urllib.parse.urlencode({
                "grant_type": "refresh_token",
                "refresh_token": t2["refresh_token"],
                "client_id": cli2["client_id"],
            }).encode("utf-8"),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(st, 400)

        # Client cascading revocation removes cli1, its access/refresh tokens, and its pending request
        st, _, body = self._req(
            "POST", f"/internal/oauth/clients/{cli1['client_id']}/revoke",
            headers=self._internal_headers(),
        )
        self.assertEqual(st, 200, body)
        st, _, _ = self._req("GET", "/mcp", headers={"Authorization": f"Bearer {t1['access_token']}"})
        self.assertEqual(st, 401)
        st, _, _ = self._req(
            "POST", "/oauth/token",
            body=urllib.parse.urlencode({
                "grant_type": "refresh_token",
                "refresh_token": t1["refresh_token"],
                "client_id": cli1["client_id"],
                "client_secret": cli1["client_secret"],
            }).encode("utf-8"),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(st, 400)
        st, _, body = self._req("GET", f"/oauth/authorize/status?id={req_p1}")
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(body), {"status": "expired"})

        # Revoke ALL tokens immediately invalidates access, refresh, and pending auth codes
        v3 = "verifier_revoke_all_0123456789abcdef"
        c3 = self._approve(cli2["client_id"], "https://gemini.google.com/cb", _s256(v3))
        st, _, b3 = self._req(
            "POST", "/oauth/token",
            body=urllib.parse.urlencode({
                "grant_type": "authorization_code",
                "code": c3,
                "redirect_uri": "https://gemini.google.com/cb",
                "client_id": cli2["client_id"],
                "code_verifier": v3,
            }).encode("utf-8"),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(st, 200)
        t3 = json.loads(b3)
        c3_unused = self._approve(cli2["client_id"], "https://gemini.google.com/cb", _s256(v3))

        st, _, body = self._req(
            "POST", "/internal/oauth/tokens/revoke",
            body=json.dumps({"all": True}).encode("utf-8"),
            headers=self._internal_headers({"Content-Type": "application/json"}),
        )
        self.assertEqual(st, 200, body)
        self.assertTrue(json.loads(body)["revoked_all"])

        st, _, _ = self._req("GET", "/mcp", headers={"Authorization": f"Bearer {t3['access_token']}"})
        self.assertEqual(st, 401)
        st, _, _ = self._req(
            "POST", "/oauth/token",
            body=urllib.parse.urlencode({
                "grant_type": "refresh_token",
                "refresh_token": t3["refresh_token"],
                "client_id": cli2["client_id"],
            }).encode("utf-8"),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(st, 400)
        st, _, _ = self._req(
            "POST", "/oauth/token",
            body=urllib.parse.urlencode({
                "grant_type": "authorization_code",
                "code": c3_unused,
                "redirect_uri": "https://gemini.google.com/cb",
                "client_id": cli2["client_id"],
                "code_verifier": v3,
            }).encode("utf-8"),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(st, 400)

    def test_internal_endpoints_strict_tunnel_and_auth_isolation(self):
        """Wave 3A-2: /internal/* rejects public/tunnel hosts (404), browser Origins (403), and bad/missing token (401)."""
        for method, path in (
            ("GET", "/internal/logs"),
            ("GET", "/internal/oauth/state"),
            ("POST", "/internal/oauth/tokens/revoke"),
        ):
            # Public tunnel Host -> 404 even with valid X-Bridge-Token
            st, _, _ = self._req(
                method, path,
                headers=self._internal_headers({"Host": "test.example.ts.net"}),
            )
            self.assertEqual(st, 404, f"{method} {path} should return 404 for public Host")

            # Tunnel forwarding headers -> 404 even with loopback Host and valid X-Bridge-Token
            for hdr, val in (
                ("X-Forwarded-For", "203.0.113.5"),
                ("X-Forwarded-Host", "test.example.ts.net"),
                ("CF-Connecting-IP", "203.0.113.5"),
                ("Forwarded", "for=203.0.113.5;proto=https"),
            ):
                st, _, _ = self._req(
                    method, path,
                    headers=self._internal_headers({hdr: val}),
                )
                self.assertEqual(st, 404, f"{method} {path} should return 404 with {hdr}")

            # Browser Origin on loopback -> 403
            for origin in ("http://127.0.0.1:8030", "https://evil.example", "null"):
                st, _, _ = self._req(
                    method, path,
                    headers=self._internal_headers({"Origin": origin}),
                )
                self.assertEqual(st, 403, f"{method} {path} should return 403 for Origin {origin}")

            # Missing or invalid X-Bridge-Token -> 401
            st, _, _ = self._req(method, path)
            self.assertEqual(st, 401, f"{method} {path} should return 401 without X-Bridge-Token")
            st, _, _ = self._req(method, path, headers={"X-Bridge-Token": "wrong_token"})
            self.assertEqual(st, 401, f"{method} {path} should return 401 with bad X-Bridge-Token")

        # OPTIONS on /internal/* enforces the same guard and emits no CORS
        st, _, _ = self._req(
            "OPTIONS", "/internal/oauth/state",
            headers=self._internal_headers({"Host": "test.example.ts.net"}),
        )
        self.assertEqual(st, 404)
        st, _, _ = self._req(
            "OPTIONS", "/internal/oauth/state",
            headers=self._internal_headers({"Origin": "http://127.0.0.1:8030"}),
        )
        self.assertEqual(st, 403)
        st, _, _ = self._req("OPTIONS", "/internal/oauth/state")
        self.assertEqual(st, 401)
        st, hdrs, _ = self._req("OPTIONS", "/internal/oauth/state", headers=self._internal_headers())
        self.assertEqual(st, 204)
        self.assertNotIn("access-control-allow-origin", hdrs)

    def test_proxy_server_max_connections_semaphore_enforcement(self):
        """ProxyServer enforces MAX_CONNECTIONS semaphore cap, recovers on release, and releases on error."""
        entered = threading.Event()
        release = threading.Event()
        active = 0
        active_lock = threading.Lock()

        class BlockingHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                nonlocal active
                with active_lock:
                    active += 1
                    if active >= 2:
                        entered.set()
                release.wait(timeout=5)
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *args):
                pass

        srv = self.server_mod.ProxyServer(("127.0.0.1", 0), BlockingHandler, max_connections=2)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        self.addCleanup(lambda: (release.set(), srv.shutdown(), srv.server_close()))

        results = []

        def fetch():
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
                    s.sendall(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                    chunks = []
                    while True:
                        part = s.recv(4096)
                        if not part:
                            break
                        chunks.append(part)
                    results.append(b"".join(chunks))
            except OSError as exc:
                results.append(exc)

        workers = [threading.Thread(target=fetch) for _ in range(2)]
        for w in workers:
            w.start()
        self.assertTrue(entered.wait(timeout=5), "Expected 2 concurrent connections")

        # 3rd concurrent connection exceeds max_connections=2 and receives HTTP 503 + Retry-After + JSON
        raw_503 = b""
        with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
            s.settimeout(2)
            s.sendall(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            while True:
                part = s.recv(4096)
                if not part:
                    break
                raw_503 += part
        self.assertIn(b"503 Service Unavailable", raw_503)
        self.assertIn(b"Retry-After:", raw_503)
        _, _, body_503 = raw_503.partition(b"\r\n\r\n")
        parsed_503 = json.loads(body_503.decode("utf-8"))
        self.assertEqual(parsed_503["error"], "server_busy")
        self.assertTrue(parsed_503["retryable"])
        self.assertIn("hint", parsed_503)

        release.set()
        for w in workers:
            w.join(timeout=5)
        self.assertEqual(len(results), 2)
        for r in results:
            self.assertIsInstance(r, bytes)
            self.assertIn(b"200 OK", r)

        # Subsequent connection succeeds once slots are freed
        with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
            s.sendall(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            self.assertIn(b"200 OK", s.recv(4096))

        # Semaphore is released if super().process_request raises
        srv_err = self.server_mod.ProxyServer(("127.0.0.1", 0), BlockingHandler, max_connections=1)
        self.addCleanup(srv_err.server_close)
        with mock.patch.object(ThreadingHTTPServer, "process_request", side_effect=RuntimeError("boom")):
            with self.assertRaises(RuntimeError):
                srv_err.process_request(None, ("127.0.0.1", 12345))
        self.assertTrue(srv_err._conn_sem.acquire(blocking=False))
        srv_err._conn_sem.release()

    def test_owner_cookie_and_csrf_validation_paths(self):
        """Cover owner cookie parsing/expiry/missing-secret and CSRF token validation + one-click flow."""
        sm = self.server_mod
        cookie_val = sm._owner_cookie_value()

        def _fake_handler(cookie_headers):
            msg = email.message.Message()
            for c in cookie_headers:
                msg.add_header("Cookie", c)
            return mock.Mock(headers=msg)

        # Valid cookie + multiple Cookie headers
        h_ok = _fake_handler(["other=1; bad=2", f"{sm.OWNER_COOKIE_NAME}={cookie_val}"])
        self.assertEqual(sm._get_valid_owner_cookie(h_ok), cookie_val)
        self.assertTrue(sm._valid_owner_cookie(h_ok))

        # Malformed, non-int exp, expired, and tampered signatures are rejected
        bad_cookies = [
            f"{sm.OWNER_COOKIE_NAME}=nodot",
            f"{sm.OWNER_COOKIE_NAME}=notanint.sig",
            f"{sm.OWNER_COOKIE_NAME}=1.deadbeef",
            f"{sm.OWNER_COOKIE_NAME}={int(time.time()) + 3600}.wrongsig",
        ]
        for bc in bad_cookies:
            self.assertIsNone(sm._get_valid_owner_cookie(_fake_handler([bc])))
            self.assertFalse(sm._valid_owner_cookie(_fake_handler([bc])))

        # Missing cookie secret file returns None / False cleanly
        with mock.patch.object(sm, "COOKIE_SECRET_FILE", os.path.join(self.conf_dir, "missing_secret")):
            self.assertIsNone(sm._get_valid_owner_cookie(h_ok))
            self.assertFalse(sm._valid_csrf_token("9999999999.nonce.sig", cookie_val, "c", "https://gemini.google.com/cb"))

        # CSRF validation edge cases
        tok = sm._csrf_token(cookie_val, "cid1", "https://gemini.google.com/cb", resource=sm.RESOURCE_URL, scope="mcp:read")
        self.assertTrue(sm._valid_csrf_token(tok, cookie_val, "cid1", "https://gemini.google.com/cb", resource=sm.RESOURCE_URL, scope="mcp:read"))
        self.assertFalse(sm._valid_csrf_token("", cookie_val, "cid1", "https://gemini.google.com/cb"))
        self.assertFalse(sm._valid_csrf_token("only.two", cookie_val, "cid1", "https://gemini.google.com/cb"))
        self.assertFalse(sm._valid_csrf_token("badint.nonce.sig", cookie_val, "cid1", "https://gemini.google.com/cb"))
        self.assertFalse(sm._valid_csrf_token("1.nonce.sig", cookie_val, "cid1", "https://gemini.google.com/cb"))
        # Mismatched bindings fail
        self.assertFalse(sm._valid_csrf_token(tok, "other_cookie", "cid1", "https://gemini.google.com/cb", resource=sm.RESOURCE_URL, scope="mcp:read"))
        self.assertFalse(sm._valid_csrf_token(tok, cookie_val, "cid2", "https://gemini.google.com/cb", resource=sm.RESOURCE_URL, scope="mcp:read"))
        self.assertFalse(sm._valid_csrf_token(tok, cookie_val, "cid1", "https://gemini.google.com/other", resource=sm.RESOURCE_URL, scope="mcp:read"))
        self.assertFalse(sm._valid_csrf_token(tok, cookie_val, "cid1", "https://gemini.google.com/cb", resource=sm.RESOURCE_URL, scope="mcp:write"))

        # End-to-end cookie-only one-click authorize for trusted redirect
        cli = self._dcr(redirect_uri="https://gemini.google.com/cb")
        chal = _s256("csrf_verifier_0123456789abcdefghij")
        cookie_hdr = {"Cookie": f"{sm.OWNER_COOKIE_NAME}={cookie_val}"}
        qs = urllib.parse.urlencode({
            "response_type": "code",
            "client_id": cli["client_id"],
            "redirect_uri": "https://gemini.google.com/cb",
            "state": "st_csrf",
            "scope": "mcp:read mcp:write",
            "code_challenge": chal,
            "code_challenge_method": "S256",
        })
        st, _, body = self._req("GET", f"/oauth/authorize?{qs}", headers=cookie_hdr)
        self.assertEqual(st, 200)
        html = body.decode("utf-8")
        self.assertIn("already signed in", html)
        import re as _re
        m = _re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
        self.assertIsNotNone(m)
        csrf_val = m.group(1)

        # Missing CSRF -> 403; valid CSRF -> 302
        base_form = {
            "client_id": cli["client_id"],
            "redirect_uri": "https://gemini.google.com/cb",
            "state": "st_csrf",
            "scope": "mcp:read mcp:write",
            "code_challenge": chal,
            "code_challenge_method": "S256",
        }
        st_no_csrf, _, _ = self._req(
            "POST", "/oauth/authorize",
            body=urllib.parse.urlencode(base_form).encode("utf-8"),
            headers={"Content-Type": "application/x-www-form-urlencoded", **cookie_hdr},
        )
        self.assertEqual(st_no_csrf, 403)
        st_ok, hdrs_ok, _ = self._req(
            "POST", "/oauth/authorize",
            body=urllib.parse.urlencode(dict(base_form, csrf_token=csrf_val)).encode("utf-8"),
            headers={"Content-Type": "application/x-www-form-urlencoded", **cookie_hdr},
        )
        self.assertEqual(st_ok, 302)
        self.assertIn("code=", hdrs_ok.get("location", ""))

    def test_all_four_well_known_discovery_endpoints_and_per_server_metadata(self):
        """Verify all four /.well-known/* discovery endpoints plus per-server /mcp/<id> metadata."""
        reg_path = os.path.join(self.conf_dir, "mcp_servers.json")
        with open(reg_path, "w", encoding="utf-8") as f:
            json.dump({
                "version": 1,
                "default_server": "alpha",
                "servers": {
                    "alpha": {
                        "command": sys.executable,
                        "args": ["-c", "pass"],
                        "auth": {"scopes": ["mcp:read", "mcp:write"]},
                    },
                    "beta": {
                        "command": sys.executable,
                        "args": ["-c", "pass"],
                        "auth": {"scopes": ["mcp:read"]},
                    },
                },
            }, f)

        for path in ("/.well-known/oauth-authorization-server", "/.well-known/openid-configuration"):
            st, hdrs, raw = self._req("GET", path)
            self.assertEqual(st, 200, path)
            self.assertEqual(hdrs.get("access-control-allow-origin"), "*")
            doc = json.loads(raw)
            self.assertEqual(doc["issuer"], self.server_mod.PUBLIC_BASE)
            self.assertIn("authorization_endpoint", doc)
            self.assertIn("token_endpoint", doc)
            self.assertIn("registration_endpoint", doc)

        for path, expected_res in (
            ("/.well-known/oauth-protected-resource", f"{self.server_mod.PUBLIC_BASE}/mcp"),
            ("/.well-known/oauth-protected-resource/mcp", f"{self.server_mod.PUBLIC_BASE}/mcp"),
            ("/.well-known/oauth-protected-resource/mcp/alpha", f"{self.server_mod.PUBLIC_BASE}/mcp/alpha"),
            ("/.well-known/oauth-protected-resource/mcp/beta", f"{self.server_mod.PUBLIC_BASE}/mcp/beta"),
        ):
            st, hdrs, raw = self._req("GET", path)
            self.assertEqual(st, 200, path)
            self.assertEqual(hdrs.get("access-control-allow-origin"), "*")
            doc = json.loads(raw)
            self.assertEqual(doc["resource"], expected_res)
            self.assertEqual(doc["authorization_servers"], [self.server_mod.PUBLIC_BASE])

    def test_do_head_all_status_paths(self):
        """Cover do_HEAD: 403 bad host, 400 malformed URL, 200 /healthz, 404 unknown, 401/200/403/500 /mcp."""
        # Bad Host -> 403
        st, _, _ = self._req("HEAD", "/healthz", headers={"Host": "evil.example"})
        self.assertEqual(st, 403)

        # Malformed URL -> 400
        raw = self._raw_http(b"HEAD http://[::1 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        self.assertIn(b" 400", self._status_line(raw))

        # /healthz -> 200 with Content-Length: 2
        st, hdrs, body = self._req("HEAD", "/healthz")
        self.assertEqual(st, 200)
        self.assertEqual(hdrs.get("content-length"), "2")
        self.assertEqual(body, b"")

        # Unknown path -> 404
        st, _, _ = self._req("HEAD", "/no-such-route")
        self.assertEqual(st, 404)

        # Unauth /mcp -> 401 + WWW-Authenticate
        st, hdrs, _ = self._req("HEAD", "/mcp")
        self.assertEqual(st, 401)
        self.assertIn("resource_metadata=", hdrs.get("www-authenticate", ""))

        # Auth /mcp -> 200
        st, _, _ = self._req("HEAD", "/mcp", headers={"Authorization": f"Bearer {self.master_bearer}"})
        self.assertEqual(st, 200)

        # StoreCorruptError -> 500
        with mock.patch.object(
            self.server_mod, "_check_mcp_auth",
            side_effect=self.server_mod.StoreCorruptError("corrupt"),
        ):
            st, _, _ = self._req("HEAD", "/mcp", headers={"Authorization": f"Bearer {self.master_bearer}"})
            self.assertEqual(st, 500)

        # _RegistryError -> 500
        with mock.patch.object(
            self.server_mod, "_resolve_mcp_route",
            side_effect=self.server_mod._RegistryError("bad registry"),
        ):
            st, _, _ = self._req("HEAD", "/mcp", headers={"Authorization": f"Bearer {self.master_bearer}"})
            self.assertEqual(st, 500)

        # Insufficient scope on HEAD -> 403
        with mock.patch.object(
            self.server_mod, "_check_mcp_auth",
            return_value=(True, "cli_1", set()),
        ):
            st, hdrs, _ = self._req("HEAD", "/mcp", headers={"Authorization": "Bearer dummy"})
            self.assertEqual(st, 403)
            self.assertIn("insufficient_scope", hdrs.get("www-authenticate", ""))

    def test_refresh_rotate_enabled_revokes_old_and_issues_new_token(self):
        """When REFRESH_ROTATE=True, refresh_token rotates to a new token and invalidates the old one."""
        cli = self._dcr()
        verifier = "rotate_verifier_0123456789abcdefghijk"
        code = self._approve(cli["client_id"], "https://gemini.google.com/cb", _s256(verifier))

        st, _, raw = self._req(
            "POST", "/oauth/token",
            body=urllib.parse.urlencode({
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": "https://gemini.google.com/cb",
                "client_id": cli["client_id"],
                "client_secret": cli["client_secret"],
                "code_verifier": verifier,
            }).encode("utf-8"),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(st, 200)
        rt1 = json.loads(raw)["refresh_token"]

        with mock.patch.object(self.server_mod, "REFRESH_ROTATE", True):
            st, _, raw2 = self._req(
                "POST", "/oauth/token",
                body=urllib.parse.urlencode({
                    "grant_type": "refresh_token",
                    "refresh_token": rt1,
                    "client_id": cli["client_id"],
                    "client_secret": cli["client_secret"],
                }).encode("utf-8"),
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            self.assertEqual(st, 200)
            rt2 = json.loads(raw2)["refresh_token"]
            self.assertNotEqual(rt2, rt1)

            # Replaying old rt1 fails with 400 invalid_grant
            st_old, _, raw_old = self._req(
                "POST", "/oauth/token",
                body=urllib.parse.urlencode({
                    "grant_type": "refresh_token",
                    "refresh_token": rt1,
                    "client_id": cli["client_id"],
                    "client_secret": cli["client_secret"],
                }).encode("utf-8"),
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            self.assertEqual(st_old, 400)
            self.assertEqual(json.loads(raw_old)["error"], "invalid_grant")

            # New rt2 succeeds and rotates again
            st_new, _, raw3 = self._req(
                "POST", "/oauth/token",
                body=urllib.parse.urlencode({
                    "grant_type": "refresh_token",
                    "refresh_token": rt2,
                    "client_id": cli["client_id"],
                    "client_secret": cli["client_secret"],
                }).encode("utf-8"),
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            self.assertEqual(st_new, 200)
            self.assertNotEqual(json.loads(raw3)["refresh_token"], rt2)

    def test_dcr_client_eviction_and_active_client_limit(self):
        """At DCR_MAX_CLIENTS, oldest inactive client is evicted; when all clients are active, DCR returns 429."""
        # setUp configures MCP_DCR_MAX_CLIENTS=4
        c1 = self._dcr()
        c2 = self._dcr()
        c3 = self._dcr()
        c4 = self._dcr()
        chal = _s256("evict_verifier_0123456789abcdefghijk")

        # Mark c2, c3, c4 active via issued authorization codes; leave c1 inactive
        for c in (c2, c3, c4):
            self._approve(c["client_id"], "https://gemini.google.com/cb", chal)

        # 5th registration evicts inactive c1 and succeeds
        c5 = self._dcr()
        with self.server_mod._lock:
            store = self.server_mod._load_store_readonly()
        self.assertNotIn(c1["client_id"], store["clients"])
        self.assertIn(c5["client_id"], store["clients"])

        # Now make c5 active too so all 4 clients are active -> 6th registration returns 429
        self._approve(c5["client_id"], "https://gemini.google.com/cb", chal)
        payload = json.dumps({
            "client_name": "overflow-client",
            "redirect_uris": ["https://gemini.google.com/cb"],
        }).encode("utf-8")
        st, _, raw = self._req("POST", "/oauth/register", body=payload, headers={"Content-Type": "application/json"})
        self.assertEqual(st, 429)
        self.assertEqual(json.loads(raw)["error"], "too_many_requests")

    def test_chunked_mcp_request_bodies_valid_trailer_oversized_and_malformed(self):
        """Cover _read_chunked via POST /mcp: valid multi-chunk, trailers, 413 oversized, and 400 malformed."""
        part1 = b'{"jsonrpc":"2.0","id":1,'
        part2 = b'"method":"tools/list","params":{}}'
        chunked_valid = (
            f"{len(part1):x}\r\n".encode() + part1 + b"\r\n"
            + f"{len(part2):x}\r\n".encode() + part2 + b"\r\n"
            + b"0\r\nX-Trailer: ok\r\n\r\n"
        )
        req_valid = (
            f"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\n"
            f"Authorization: Bearer {self.master_bearer}\r\n"
            "Content-Type: application/json\r\nTransfer-Encoding: chunked\r\n"
            "Connection: close\r\n\r\n"
        ).encode() + chunked_valid
        raw = self._raw_http(req_valid)
        self.assertIn(b" 200", self._status_line(raw))
        _, _, resp_body = raw.partition(b"\r\n\r\n")
        self.assertEqual(json.loads(resp_body)["echo_len"], len(part1) + len(part2))

        # Oversized chunked body -> 413
        with mock.patch.object(self.server_mod, "MAX_BODY_BYTES", 16):
            big = b"x" * 32
            chunked_big = f"{len(big):x}\r\n".encode() + big + b"\r\n0\r\n\r\n"
            req_big = (
                f"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\n"
                f"Authorization: Bearer {self.master_bearer}\r\n"
                "Content-Type: application/json\r\nTransfer-Encoding: chunked\r\n"
                "Connection: close\r\n\r\n"
            ).encode() + chunked_big
            raw_big = self._raw_http(req_big)
            self.assertIn(b" 413", self._status_line(raw_big))

        # Malformed chunk hex size -> 400
        req_bad_hex = (
            f"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\n"
            f"Authorization: Bearer {self.master_bearer}\r\n"
            "Content-Type: application/json\r\nTransfer-Encoding: chunked\r\n"
            "Connection: close\r\n\r\nZZ\r\nabc\r\n0\r\n\r\n"
        ).encode()
        raw_bad = self._raw_http(req_bad_hex)
        self.assertIn(b" 400", self._status_line(raw_bad))

    def test_server_log_control_char_and_unicode_line_separator_escaping(self):
        """_sanitize_log_message and _log escape C0/C1 controls and U+2028/U+2029, redact secrets, and truncate."""
        sm = self.server_mod
        raw = "line1\r\nline2\x00\x1b[31m\x7f\x85\u2028sep\u2029end"
        sanitized = sm._sanitize_log_message(raw)
        self.assertIn(r"\x0d\x0a", sanitized)
        self.assertIn(r"\x00", sanitized)
        self.assertIn(r"\x1b[31m", sanitized)
        self.assertIn(r"\x7f", sanitized)
        self.assertIn(r"\x85", sanitized)
        self.assertIn(r"\u2028", sanitized)
        self.assertIn(r"\u2029", sanitized)
        self.assertNotIn("\n", sanitized)
        self.assertNotIn("\u2028", sanitized)
        self.assertNotIn("\u2029", sanitized)

        # Secret redaction and length cap (value-scoped)
        self.assertEqual(sm._sanitize_log_message("owner_code=mysecret"), "owner_code=[REDACTED]")
        self.assertEqual(len(sm._sanitize_log_message("A" * 500, max_len=64)), 64)

        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            sm._log("safe\u2028msg\x00ok", record_ring=False)
        printed = buf.getvalue()
        self.assertIn(r"\u2028", printed)
        self.assertIn(r"\x00", printed)


if __name__ == "__main__":
    unittest.main()
