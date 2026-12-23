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
        threading.Thread(target=self.upstream.serve_forever, daemon=True).start()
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
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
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
        self.assertEqual(json.loads(body)["error"], "insufficient_scope")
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
        self.assertEqual(json.loads(body)["error"], "insufficient_scope")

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
        self.assertEqual(json.loads(body)["error"], "insufficient_scope")

        gz_ping = gzip.compress(json.dumps({
            "jsonrpc": "2.0", "id": 4, "method": "ping",
        }).encode("utf-8"))
        st, _, body = self._req("POST", "/mcp", body=gz_ping, headers=gz_hdrs)
        self.assertEqual(st, 403)
        self.assertEqual(json.loads(body)["error"], "insufficient_scope")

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
            self.assertEqual(json.loads(body)["error"], "insufficient_scope")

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
        self.assertEqual(json.loads(call_body)["error"], "insufficient_scope")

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


if __name__ == "__main__":
    unittest.main()
