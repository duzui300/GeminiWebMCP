#!/usr/bin/env python3
"""Unit and security tests for src/approve_latest.py and src/approve_redirect.py."""

import importlib
import io
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

import approve_latest  # noqa: E402
import approve_redirect  # noqa: E402


class HelperSecurityTests(unittest.TestCase):
    def test_approve_latest_ignores_400_and_untrusted_sandbox_hosts(self):
        """H7a: Only HTTP 200 authorize lines for default trusted hosts match."""
        log = "\n".join([
            '127.0.0.1 GET /oauth/authorize?client_id=good&redirect_uri=https%3A%2F%2Fgemini.google.com%2Fcb&state=ok HTTP/1.1 200 -',
            '127.0.0.1 GET /oauth/authorize?client_id=spoof&redirect_uri=https%3A%2F%2Fgemini.google.com%2Fcb&state=bad HTTP/1.1 400 -',
            '127.0.0.1 GET /oauth/authorize?client_id=sandbox&redirect_uri=https%3A%2F%2Foauth-redirect-sandbox.googleusercontent.com%2Fcb&state=sbx HTTP/1.1 200 -',
        ])
        params = approve_latest.extract_latest_authorize_params(log)
        self.assertIsNotNone(params)
        self.assertEqual(params["client_id"], "good")
        self.assertEqual(params["state"], "ok")

    def test_approve_latest_rejects_duplicate_query_parameters(self):
        """Reject duplicate query parameters (HTTP parameter pollution) deterministically."""
        good_line = (
            '2026-12-23 09:45:58 127.0.0.1 GET '
            '/oauth/authorize?client_id=good&redirect_uri=https%3A%2F%2Fgemini.google.com%2Fcb&state=s1 '
            'HTTP/1.1 200 -'
        )
        dup_untrusted_first = (
            '2026-12-23 09:45:59 127.0.0.1 GET '
            '/oauth/authorize?client_id=evil1&redirect_uri=https%3A%2F%2Fevil.example%2Fcb'
            '&redirect_uri=https%3A%2F%2Fgemini.google.com%2Fcb HTTP/1.1 200 -'
        )
        dup_trusted_first = (
            '2026-12-23 09:46:00 127.0.0.1 GET '
            '/oauth/authorize?client_id=evil2&redirect_uri=https%3A%2F%2Fgemini.google.com%2Fcb'
            '&redirect_uri=https%3A%2F%2Fevil.example%2Fcb HTTP/1.1 200 -'
        )
        dup_client_id = (
            '2026-12-23 09:46:01 127.0.0.1 GET '
            '/oauth/authorize?client_id=a&client_id=b&redirect_uri=https%3A%2F%2Fgemini.google.com%2Fcb '
            'HTTP/1.1 200 -'
        )
        dup_blank_redirect = (
            '2026-12-23 09:46:02 127.0.0.1 GET '
            '/oauth/authorize?client_id=evil3&redirect_uri=&redirect_uri=https%3A%2F%2Fgemini.google.com%2Fcb '
            'HTTP/1.1 200 -'
        )

        # Duplicate-only logs must return None.
        for bad in (dup_untrusted_first, dup_trusted_first, dup_client_id, dup_blank_redirect):
            self.assertIsNone(approve_latest.extract_latest_authorize_params(bad))

        # When preceded by a legitimate line, duplicates are ignored and the legitimate line wins.
        combined = "\n".join([
            good_line,
            dup_untrusted_first,
            dup_trusted_first,
            dup_client_id,
            dup_blank_redirect,
        ])
        params = approve_latest.extract_latest_authorize_params(combined)
        self.assertIsNotNone(params)
        self.assertEqual(params["client_id"], "good")
        self.assertEqual(params["state"], "s1")

    def test_approve_latest_anchors_http_200_and_rejects_crafted_400_lines(self):
        """Anchored regex rejects crafted HTTP 400 and unanchored spoof lines while accepting real formats."""
        spoof_lines = [
            # Crafted HTTP 400 request line embedding "HTTP/1.1 200 -" before trailing "400 -"
            '2026-12-23 09:45:58 127.0.0.1 GET /oauth/authorize?client_id=spoof1&redirect_uri=https%3A%2F%2Fgemini.google.com%2Fcb HTTP/1.1 200 - 400 -',
            # BaseHTTPRequestHandler log_error format for 400 Bad Request syntax
            "2026-12-23 09:45:58 127.0.0.1 code 400, message Bad request syntax ('GET /oauth/authorize?client_id=spoof2&redirect_uri=https%3A%2F%2Fgemini.google.com%2Fcb HTTP/1.1 200 -')",
            # Quoted 400 line containing embedded 200
            '127.0.0.1 "GET /oauth/authorize?client_id=spoof3&redirect_uri=https%3A%2F%2Fgemini.google.com%2Fcb HTTP/1.1 200 -" 400 -',
            # Unanchored prefix with extra request tokens before GET
            '127.0.0.1 POST /other GET /oauth/authorize?client_id=spoof4&redirect_uri=https%3A%2F%2Fgemini.google.com%2Fcb HTTP/1.1 200 -',
            # Non-200 status with 200 prefix
            '127.0.0.1 GET /oauth/authorize?client_id=spoof5&redirect_uri=https%3A%2F%2Fgemini.google.com%2Fcb HTTP/1.1 2000 -',
        ]
        for line in spoof_lines:
            self.assertIsNone(
                approve_latest.extract_latest_authorize_params(line),
                f"Expected spoof line to be rejected: {line}",
            )

        # Legitimate server.py, journalctl, and CLF formats must still match.
        valid_cases = [
            (
                '2026-12-23 09:45:58 127.0.0.1 GET /oauth/authorize?client_id=srv&redirect_uri=https%3A%2F%2Fgemini.google.com%2Fcb HTTP/1.1 200 -',
                "srv",
            ),
            (
                'Dec 23 09:45:58 myhost python3[1234]: 2026-12-23 09:45:58 127.0.0.1 GET /oauth/authorize?client_id=jctl&redirect_uri=https%3A%2F%2Fchatgpt.com%2Fcb HTTP/1.1 200 -',
                "jctl",
            ),
            (
                '127.0.0.1 - - [23/Dec/2026 09:45:58] "GET /oauth/authorize?client_id=clf&redirect_uri=https%3A%2F%2Foauth-redirect.googleusercontent.com%2Fcb HTTP/1.1" 200 512',
                "clf",
            ),
        ]
        for line, expected_cid in valid_cases:
            params = approve_latest.extract_latest_authorize_params(line)
            self.assertIsNotNone(params, f"Expected valid line to match: {line}")
            self.assertEqual(params["client_id"], expected_cid)

    def test_load_log_text_linux_journalctl_empty_falls_back_to_proxy_log(self):
        """Linux fallback: empty journalctl output falls back to default proxy.log."""
        with tempfile.TemporaryDirectory() as tmpdir:
            proxy_log = os.path.join(tmpdir, "proxy.log")
            expected_line = (
                "2026-12-23 09:45:58 127.0.0.1 GET "
                "/oauth/authorize?client_id=fallback_cid&redirect_uri=https%3A%2F%2Fgemini.google.com%2Fcb "
                "HTTP/1.1 200 -\n"
            )
            with open(proxy_log, "w", encoding="utf-8") as f:
                f.write(expected_line)

            for jctl_stdout in ("", "   \n", "-- No entries --\n"):
                fake_proc = subprocess.CompletedProcess(
                    args=["journalctl"], returncode=0, stdout=jctl_stdout, stderr=""
                )
                with mock.patch.object(approve_latest.subprocess, "run", return_value=fake_proc):
                    out = approve_latest._load_log_text(
                        log_file="", platform="linux", conf_dir=tmpdir, unit="gemini-web-mcp-proxy"
                    )
                params = approve_latest.extract_latest_authorize_params(out)
                self.assertIsNotNone(params)
                self.assertEqual(params["client_id"], "fallback_cid")

            # When journalctl returns real output, it is used directly.
            jctl_line = (
                "Dec 23 09:45:58 host python3[1]: 127.0.0.1 GET "
                "/oauth/authorize?client_id=from_jctl&redirect_uri=https%3A%2F%2Fgemini.google.com%2Fcb "
                "HTTP/1.1 200 -\n"
            )
            fake_proc = subprocess.CompletedProcess(
                args=["journalctl"], returncode=0, stdout=jctl_line, stderr=""
            )
            with mock.patch.object(approve_latest.subprocess, "run", return_value=fake_proc):
                out = approve_latest._load_log_text(
                    log_file="", platform="linux", conf_dir=tmpdir, unit="gemini-web-mcp-proxy"
                )
            params = approve_latest.extract_latest_authorize_params(out)
            self.assertEqual(params["client_id"], "from_jctl")

    def test_build_local_opener_bypasses_ambient_http_proxy(self):
        """Loopback requests bypass HTTP_PROXY/HTTPS_PROXY and do not follow 302 redirects."""
        class RedirectHandler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(length)
                self.send_response(302)
                self.send_header("Location", "https://gemini.google.com/cb?code=abc")
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args):
                pass

        srv = ThreadingHTTPServer(("127.0.0.1", 0), RedirectHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        t.start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)

        proxy_env = {
            "HTTP_PROXY": "http://127.0.0.1:1",
            "HTTPS_PROXY": "http://127.0.0.1:1",
            "http_proxy": "http://127.0.0.1:1",
            "https_proxy": "http://127.0.0.1:1",
        }
        with mock.patch.dict(os.environ, proxy_env, clear=False):
            opener = approve_latest._build_local_opener()
            proxy_handlers = [
                h for h in opener.handlers if isinstance(h, urllib.request.ProxyHandler)
            ]
            # ProxyHandler({}) registers no proxy *_open methods, so no ProxyHandler is active.
            self.assertEqual(proxy_handlers, [])

            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/oauth/authorize",
                data=b"owner_code=secret",
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                opener.open(req, timeout=5)
            self.assertEqual(ctx.exception.code, 302)
            self.assertEqual(
                ctx.exception.headers.get("Location"),
                "https://gemini.google.com/cb?code=abc",
            )
            ctx.exception.close()

    def test_approve_redirect_bounded_server_enforces_connection_cap(self):
        """BoundedRedirectServer caps concurrent connections and recovers when slots free."""
        entered = threading.Event()
        release = threading.Event()
        active_count = 0
        count_lock = threading.Lock()

        class BlockingHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                nonlocal active_count
                with count_lock:
                    active_count += 1
                    if active_count >= 2:
                        entered.set()
                release.wait(timeout=5)
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *args):
                pass

        srv = approve_redirect.BoundedRedirectServer(("127.0.0.1", 0), BlockingHandler, max_connections=2)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        t.start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        self.addCleanup(release.set)

        results = []

        def send_req():
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
                    s.sendall(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                    chunks = []
                    while True:
                        chunk = s.recv(4096)
                        if not chunk:
                            break
                        chunks.append(chunk)
                    results.append(b"".join(chunks))
            except OSError as exc:
                results.append(exc)

        workers = [threading.Thread(target=send_req) for _ in range(2)]
        for w in workers:
            w.start()
        self.assertTrue(entered.wait(timeout=5), "Expected 2 concurrent handlers to be active")

        # 3rd concurrent connection exceeds max_connections=2 and must be closed immediately.
        rejected = False
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
                s.settimeout(2)
                s.sendall(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                data = s.recv(4096)
                rejected = (data == b"")
        except OSError:
            rejected = True
        self.assertTrue(rejected, "Expected 3rd concurrent connection to be rejected when cap is reached")

        # Release the 2 held handlers and verify both completed cleanly.
        release.set()
        for w in workers:
            w.join(timeout=5)
        self.assertEqual(len(results), 2)
        for res in results:
            self.assertIsInstance(res, bytes)
            self.assertIn(b"200 OK", res)

        # Once slots are freed, a subsequent connection succeeds.
        with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
            s.sendall(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            resp = s.recv(4096)
        self.assertIn(b"200 OK", resp)

    def test_read_log_tail_resists_single_nul_byte_in_utf8(self):
        """H7b: Single stray NUL byte in UTF-8 log does not trigger UTF-16LE corruption."""
        with tempfile.NamedTemporaryFile(delete=False) as tf:
            tf.write(b"127.0.0.1 GET /oauth/authorize?client_id=c1&redirect_uri=https%3A%2F%2Fgemini.google.com%2Fcb HTTP/1.1 200 -\n")
            tf.write(b"127.0.0.1 GET /\x00bad HTTP/1.1 404 -\n")
            path = tf.name
        self.addCleanup(lambda: os.unlink(path))
        text = approve_latest._read_log_tail(path)
        self.assertIn("client_id=c1", text)
        params = approve_latest.extract_latest_authorize_params(text)
        self.assertEqual(params["client_id"], "c1")

    def test_read_log_tail_still_handles_legacy_utf16_plus_utf8(self):
        """H7b: Genuine UTF-16LE prefix followed by UTF-8 suffix decodes cleanly."""
        with tempfile.NamedTemporaryFile(delete=False) as tf:
            tf.write("legacy header line\n".encode("utf-16"))
            tf.write(b"127.0.0.1 GET /oauth/authorize?client_id=c2&redirect_uri=https%3A%2F%2Fchatgpt.com%2Fcb HTTP/1.1 200 -\n")
            path = tf.name
        self.addCleanup(lambda: os.unlink(path))
        text = approve_latest._read_log_tail(path)
        params = approve_latest.extract_latest_authorize_params(text)
        self.assertIsNotNone(params)
        self.assertEqual(params["client_id"], "c2")

    def test_approve_redirect_validate_location(self):
        """Low: Reject malformed IPv6, empty host, non-https, and control characters."""
        self.assertTrue(approve_redirect.validate_location("https://gemini.google.com/cb?code=1"))
        self.assertFalse(approve_redirect.validate_location("https:///only-path"))
        self.assertFalse(approve_redirect.validate_location("https://[::1/bad"))
        self.assertFalse(approve_redirect.validate_location("http://gemini.google.com/cb"))
        self.assertFalse(approve_redirect.validate_location("https://gemini.google.com/cb\r\nX: 1"))

    def test_m5_approve_latest_darwin_default_log_path(self):
        """M5: macOS (darwin) defaults to ~/Library/Logs/mcp-auth-proxy.log."""
        mac_path = approve_latest._default_log_path(platform="darwin", conf_dir="/tmp/conf")
        self.assertEqual(mac_path, os.path.expanduser("~/Library/Logs/mcp-auth-proxy.log"))
        win_path = approve_latest._default_log_path(platform="win32", conf_dir="/tmp/conf")
        self.assertEqual(win_path, os.path.join("/tmp/conf", "proxy.log"))

    def test_approve_latest_load_log_text_all_fallback_branches(self):
        """Cover explicit log_file, darwin present/missing, journalctl FileNotFoundError and non-zero exit."""
        sample_line = (
            "2026-12-23 09:45:58 127.0.0.1 GET "
            "/oauth/authorize?client_id=cid_x&redirect_uri=https%3A%2F%2Fgemini.google.com%2Fcb HTTP/1.1 200 -\n"
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            explicit_log = os.path.join(tmpdir, "explicit.log")
            with open(explicit_log, "w", encoding="utf-8") as f:
                f.write(sample_line)

            # 1) Explicit log_file path
            out = approve_latest._load_log_text(log_file=explicit_log, platform="linux", conf_dir=tmpdir)
            self.assertIn("client_id=cid_x", out)

            # 2) darwin when default log exists vs missing
            mac_log = os.path.join(tmpdir, "mac-proxy.log")
            with mock.patch.object(approve_latest, "_default_log_path", return_value=mac_log):
                with self.assertRaises(SystemExit):
                    approve_latest._load_log_text(log_file="", platform="darwin", conf_dir=tmpdir)
                with open(mac_log, "w", encoding="utf-8") as f:
                    f.write(sample_line)
                out_mac = approve_latest._load_log_text(log_file="", platform="darwin", conf_dir=tmpdir)
                self.assertIn("client_id=cid_x", out_mac)

            # 3) journalctl FileNotFoundError without proxy.log -> SystemExit
            empty_conf = os.path.join(tmpdir, "empty_conf")
            os.makedirs(empty_conf, exist_ok=True)
            with mock.patch.object(approve_latest.subprocess, "run", side_effect=FileNotFoundError("journalctl")):
                with self.assertRaises(SystemExit):
                    approve_latest._load_log_text(log_file="", platform="linux", conf_dir=empty_conf)

            # 4) journalctl FileNotFoundError with proxy.log -> falls back to proxy.log
            proxy_log = os.path.join(tmpdir, "proxy.log")
            with open(proxy_log, "w", encoding="utf-8") as f:
                f.write(sample_line)
            with mock.patch.object(approve_latest.subprocess, "run", side_effect=FileNotFoundError("journalctl")):
                out_fnf = approve_latest._load_log_text(log_file="", platform="linux", conf_dir=tmpdir)
            self.assertIn("client_id=cid_x", out_fnf)

            # 5) journalctl non-zero exit with empty stdout -> falls back to proxy.log
            fail_proc = subprocess.CompletedProcess(
                args=["journalctl"], returncode=1, stdout="", stderr="Failed to get journal"
            )
            with mock.patch.object(approve_latest.subprocess, "run", return_value=fail_proc):
                out_nz = approve_latest._load_log_text(log_file="", platform="linux", conf_dir=tmpdir)
            self.assertIn("client_id=cid_x", out_nz)

            # 6) journalctl returns non-matching lines -> extract_latest_authorize_params returns None
            noise_proc = subprocess.CompletedProcess(
                args=["journalctl"], returncode=0, stdout="127.0.0.1 GET /healthz HTTP/1.1 200 -\n", stderr=""
            )
            with mock.patch.object(approve_latest.subprocess, "run", return_value=noise_proc):
                out_noise = approve_latest._load_log_text(log_file="", platform="linux", conf_dir=tmpdir)
            self.assertIsNone(approve_latest.extract_latest_authorize_params(out_noise))

    def test_approve_latest_encoding_and_redirect_helpers(self):
        """Cover _looks_utf16, _decode_utf16_slice, UTF-8 BOM, pure UTF-16LE, odd seek, and bad redirect URL."""
        self.assertFalse(approve_latest._looks_utf16(b""))
        self.assertFalse(approve_latest._looks_utf16(b"short"))
        self.assertTrue(approve_latest._looks_utf16(b"\xff\xfeA\x00"))
        self.assertTrue(approve_latest._looks_utf16(b"\xfe\xff\x00A"))

        # UTF-16BE without BOM (odd NUL parity) triggers slice alignment branch
        be_no_bom = "hello world\n".encode("utf-16-be")
        self.assertTrue(approve_latest._looks_utf16(be_no_bom))
        self.assertIn("hello world", approve_latest._decode_utf16_slice(be_no_bom))

        # Invalid URL in _is_trusted_redirect returns False cleanly
        self.assertFalse(
            approve_latest._is_trusted_redirect("client_id=c1&redirect_uri=https%3A%2F%2F%5B%3A%3A1%2Fcb")
        )
        self.assertFalse(
            approve_latest._is_trusted_redirect("client_id=c1&redirect_uri=http%3A%2F%2Fgemini.google.com%2Fcb")
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            # UTF-8 with BOM + odd file size exceeding max_bytes
            bom_path = os.path.join(tmpdir, "utf8_bom.log")
            with open(bom_path, "wb") as f:
                f.write(b"\xef\xbb\xbf127.0.0.1 GET /healthz HTTP/1.1 200 -\n")
            self.assertTrue(approve_latest._read_log_tail(bom_path).startswith("127.0.0.1"))

            odd_path = os.path.join(tmpdir, "odd.log")
            with open(odd_path, "wb") as f:
                f.write(b"x" * 33 + b"\nline2\n")
            tail = approve_latest._read_log_tail(odd_path, max_bytes=10)
            self.assertIn("line2", tail)

            # Pure UTF-16LE file with no UTF-8 suffix
            u16_path = os.path.join(tmpdir, "pure_u16.log")
            with open(u16_path, "wb") as f:
                f.write("127.0.0.1 GET /oauth/authorize?client_id=u16&redirect_uri=https%3A%2F%2Fgemini.google.com%2Fcb HTTP/1.1 200 -\n".encode("utf-16"))
            u16_text = approve_latest._read_log_tail(u16_path)
            params = approve_latest.extract_latest_authorize_params(u16_text)
            self.assertIsNotNone(params)
            self.assertEqual(params["client_id"], "u16")

    def test_approve_latest_main_end_to_end_and_error_modes(self):
        """Exercise approve_latest.main() for 302 Location, 403 error body, unexpected 200, and missing log match."""
        received = []
        mode = {"status": 302}

        class MockProxy(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length).decode("utf-8")
                received.append((self.path, urllib.parse.parse_qs(raw, keep_blank_values=True)))
                st = mode["status"]
                if st == 302:
                    self.send_response(302)
                    self.send_header("Location", "https://gemini.google.com/cb?code=issued_code&state=st_1")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                elif st == 200:
                    body = b"unexpected ok"
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    body = b"invalid owner code"
                    self.send_response(403)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

            def log_message(self, *args):
                pass

        srv = ThreadingHTTPServer(("127.0.0.1", 0), MockProxy)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close()))

        with tempfile.TemporaryDirectory() as tmpdir:
            owner_file = os.path.join(tmpdir, "owner_code")
            with open(owner_file, "w", encoding="utf-8") as f:
                f.write("secret_owner_code_999\n")

            log_file = os.path.join(tmpdir, "proxy.log")
            qs = urllib.parse.urlencode({
                "response_type": "code",
                "client_id": "mcp_cli_test1",
                "redirect_uri": "https://gemini.google.com/cb",
                "state": "st_1",
                "scope": "mcp:read mcp:write",
                "code_challenge": "chal_abc",
                "code_challenge_method": "S256",
                "resource": "https://test.example.ts.net/mcp",
            })
            with open(log_file, "w", encoding="utf-8") as f:
                f.write(f"2026-12-23 10:00:00 127.0.0.1 GET /oauth/authorize?{qs} HTTP/1.1 200 -\n")

            base_url = f"http://127.0.0.1:{port}"
            with mock.patch.object(approve_latest, "CONF", tmpdir), \
                 mock.patch.object(approve_latest, "LOG_FILE", log_file), \
                 mock.patch.object(approve_latest, "BASE", base_url):
                # 1) Normal 302 redirect response prints client_id and LOCATION
                buf = io.StringIO()
                with mock.patch("sys.stdout", buf):
                    rc = approve_latest.main([])
                self.assertEqual(rc, 0)
                out = buf.getvalue()
                self.assertIn("client_id: mcp_cli_test1", out)
                self.assertIn("status: 302", out)
                self.assertIn("LOCATION: https://gemini.google.com/cb?code=issued_code&state=st_1", out)
                self.assertEqual(received[-1][0], "/oauth/authorize")
                posted = received[-1][1]
                self.assertEqual(posted["owner_code"], ["secret_owner_code_999"])
                self.assertEqual(posted["client_id"], ["mcp_cli_test1"])
                self.assertEqual(posted["code_challenge"], ["chal_abc"])
                self.assertEqual(posted["scope"], ["mcp:read mcp:write"])
                self.assertEqual(posted["resource"], ["https://test.example.ts.net/mcp"])

                # 2) Error 403 without Location prints body and returns non-zero
                mode["status"] = 403
                buf = io.StringIO()
                err_buf = io.StringIO()
                with mock.patch("sys.stdout", buf), mock.patch("sys.stderr", err_buf):
                    rc = approve_latest.main([])
                self.assertEqual(rc, 1)
                self.assertIn("status: 403", buf.getvalue())
                self.assertIn("body: invalid owner code", buf.getvalue())

                # 3) Unexpected 200 status prints UNEXPECTED STATUS and returns non-zero
                mode["status"] = 200
                buf = io.StringIO()
                err_buf = io.StringIO()
                with mock.patch("sys.stdout", buf), mock.patch("sys.stderr", err_buf):
                    rc = approve_latest.main([])
                self.assertEqual(rc, 1)
                self.assertIn("UNEXPECTED STATUS 200", buf.getvalue())

            # 4) Log with no matching authorize line returns non-zero
            empty_log = os.path.join(tmpdir, "empty.log")
            with open(empty_log, "w", encoding="utf-8") as f:
                f.write("2026-12-23 10:00:00 127.0.0.1 GET /healthz HTTP/1.1 200 -\n")
            with mock.patch.object(approve_latest, "CONF", tmpdir), \
                 mock.patch.object(approve_latest, "LOG_FILE", empty_log), \
                 mock.patch.object(approve_latest, "BASE", base_url):
                err_buf = io.StringIO()
                with mock.patch("sys.stderr", err_buf):
                    self.assertEqual(approve_latest.main([]), 1)

    def test_approve_redirect_env_int_validate_and_semaphore_error_release(self):
        """Cover _env_int, validate_location edge cases, and BoundedRedirectServer error semaphore release."""
        with mock.patch.dict(os.environ, {"_AR_INT": ""}, clear=False):
            self.assertEqual(approve_redirect._env_int("_AR_INT", 32, minimum=1), 32)
        with mock.patch.dict(os.environ, {"_AR_INT": "notanint"}, clear=False):
            self.assertEqual(approve_redirect._env_int("_AR_INT", 32, minimum=1), 32)
        with mock.patch.dict(os.environ, {"_AR_INT": "0"}, clear=False):
            self.assertEqual(approve_redirect._env_int("_AR_INT", 32, minimum=1), 1)
        with mock.patch.dict(os.environ, {"_AR_INT": "12"}, clear=False):
            self.assertEqual(approve_redirect._env_int("_AR_INT", 32, minimum=1), 12)

        self.assertFalse(approve_redirect.validate_location(None))
        self.assertFalse(approve_redirect.validate_location(""))
        self.assertFalse(approve_redirect.validate_location("https://gemini.google.com\\evil"))
        self.assertFalse(approve_redirect.validate_location("https://user:pass@gemini.google.com/cb"))
        self.assertFalse(approve_redirect.validate_location("https://gemini.google.com/cb\u2028x"))
        self.assertFalse(approve_redirect.validate_location("https://gemini.google.com:99999/cb"))

        # If super().process_request raises, semaphore slot is released immediately
        srv = approve_redirect.BoundedRedirectServer(("127.0.0.1", 0), BaseHTTPRequestHandler, max_connections=1)
        self.addCleanup(srv.server_close)
        with mock.patch.object(ThreadingHTTPServer, "process_request", side_effect=RuntimeError("boom")):
            with self.assertRaises(RuntimeError):
                srv.process_request(None, ("127.0.0.1", 12345))
        # Semaphore must still be acquirable
        self.assertTrue(srv._conn_sem.acquire(blocking=False))
        srv._conn_sem.release()

    def test_approve_redirect_main_valid_wrong_token_replay_and_invalid_location(self):
        """Exercise approve_redirect.main() Handler: wrong token 404, valid 302, replay 404, and invalid location."""
        with tempfile.TemporaryDirectory() as tmpdir:
            # 1) Invalid location returns non-zero exit code
            bad_loc = os.path.join(tmpdir, "bad_loc.txt")
            with open(bad_loc, "w", encoding="utf-8") as f:
                f.write("http://insecure.example/cb\n")
            err_buf = io.StringIO()
            with mock.patch("sys.stderr", err_buf):
                self.assertEqual(approve_redirect.main([bad_loc, "0", "5"]), 1)

            # 2) Valid one-shot redirect + wrong token 404 + deterministic replay 404
            loc_file = os.path.join(tmpdir, "loc.txt")
            target_url = "https://gemini.google.com/cb?code=one_shot_code&state=s123"
            with open(loc_file, "w", encoding="utf-8") as f:
                f.write(target_url + "\n")

            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(("127.0.0.1", 0))
                port = s.getsockname()[1]

            url_ready = threading.Event()
            captured_lines = []

            class CaptureStdout:
                def write(self, data):
                    captured_lines.append(data)
                    if "http://127.0.0.1:" in "".join(captured_lines):
                        url_ready.set()
                    return len(data)

                def flush(self):
                    pass

            allow_shutdown = threading.Event()
            orig_shutdown = approve_redirect.BoundedRedirectServer.shutdown

            def gated_shutdown(self_srv):
                allow_shutdown.wait(timeout=5)
                return orig_shutdown(self_srv)

            err_box = []

            def run_main():
                try:
                    approve_redirect.main([loc_file, str(port), "10"])
                except BaseException as exc:
                    err_box.append(exc)

            with mock.patch("sys.stdout", CaptureStdout()), \
                 mock.patch.object(approve_redirect.BoundedRedirectServer, "shutdown", gated_shutdown):
                t = threading.Thread(target=run_main, daemon=True)
                t.start()
                self.addCleanup(allow_shutdown.set)
                self.assertTrue(url_ready.wait(timeout=5), "approve_redirect did not print URL in time")
                printed = "".join(captured_lines)
                m = re.search(r"http://127\.0\.0\.1:(\d+)/(go-[A-Za-z0-9_-]+)", printed)
                self.assertIsNotNone(m, f"Unexpected stdout: {printed!r}")
                token_path = "/" + m.group(2)

                opener = approve_latest._build_local_opener()

                # Wrong token -> 404
                with self.assertRaises(urllib.error.HTTPError) as ctx_bad:
                    opener.open(f"http://127.0.0.1:{port}/go-wrong-token", timeout=5)
                self.assertEqual(ctx_bad.exception.code, 404)
                ctx_bad.exception.close()

                # Valid token -> 302 with security headers
                with self.assertRaises(urllib.error.HTTPError) as ctx_ok:
                    opener.open(f"http://127.0.0.1:{port}{token_path}", timeout=5)
                self.assertEqual(ctx_ok.exception.code, 302)
                self.assertEqual(ctx_ok.exception.headers.get("Location"), target_url)
                self.assertEqual(ctx_ok.exception.headers.get("Cache-Control"), "no-store")
                self.assertEqual(ctx_ok.exception.headers.get("Referrer-Policy"), "no-referrer")
                ctx_ok.exception.close()

                # Replay with the exact same token while shutdown is gated -> 404
                with self.assertRaises(urllib.error.HTTPError) as ctx_replay:
                    opener.open(f"http://127.0.0.1:{port}{token_path}", timeout=5)
                self.assertEqual(ctx_replay.exception.code, 404)
                ctx_replay.exception.close()

                allow_shutdown.set()
                t.join(timeout=5)
                self.assertFalse(t.is_alive(), "approve_redirect.main() did not exit after serving one-shot redirect")
                self.assertEqual(err_box, [])

    def test_approve_redirect_ttl_shutdown_and_client_timeout_env(self):
        """Verify TTL auto-shutdown and invalid/zero MCP_CLIENT_TIMEOUT handling."""
        with tempfile.TemporaryDirectory() as tmpdir:
            loc_file = os.path.join(tmpdir, "loc.txt")
            with open(loc_file, "w", encoding="utf-8") as f:
                f.write("https://gemini.google.com/cb?code=ttl_test\n")

            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(("127.0.0.1", 0))
                port = s.getsockname()[1]

            # Short TTL shuts down automatically without any request
            with mock.patch("sys.stdout", io.StringIO()), \
                 mock.patch.object(approve_redirect, "CLIENT_SOCKET_TIMEOUT", 0.0):
                t0 = time.monotonic()
                approve_redirect.main([loc_file, str(port), "1"])
                elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 5.0)

        # Deferred MCP_CLIENT_TIMEOUT validation: module reload and --help succeed even with invalid env;
        # main() cleanly rejects non-numeric / non-finite / negative values.
        orig_env = os.environ.get("MCP_CLIENT_TIMEOUT")

        def _restore():
            if orig_env is None:
                os.environ.pop("MCP_CLIENT_TIMEOUT", None)
            else:
                os.environ["MCP_CLIENT_TIMEOUT"] = orig_env
            importlib.reload(approve_redirect)

        self.addCleanup(_restore)

        os.environ["MCP_CLIENT_TIMEOUT"] = "not-a-float"
        reloaded_bad = importlib.reload(approve_redirect)
        with mock.patch("sys.stdout", io.StringIO()):
            with self.assertRaises(SystemExit) as help_cm:
                reloaded_bad.main(["--help"])
        self.assertEqual(help_cm.exception.code, 0)

        err_buf = io.StringIO()
        with mock.patch("sys.stderr", err_buf):
            rc_bad = reloaded_bad.main(["/tmp/unused_loc.txt", "19999", "1"])
        self.assertEqual(rc_bad, 1)
        self.assertIn("MCP_CLIENT_TIMEOUT", err_buf.getvalue())

        os.environ["MCP_CLIENT_TIMEOUT"] = "nan"
        reloaded_nan = importlib.reload(approve_redirect)
        err_nan = io.StringIO()
        with mock.patch("sys.stderr", err_nan):
            rc_nan = reloaded_nan.main(["/tmp/unused_loc.txt", "19999", "1"])
        self.assertEqual(rc_nan, 1)

        os.environ["MCP_CLIENT_TIMEOUT"] = "30"
        reloaded_ok = importlib.reload(approve_redirect)
        self.assertEqual(reloaded_ok._resolve_client_timeout(), 30.0)


if __name__ == "__main__":
    unittest.main()
