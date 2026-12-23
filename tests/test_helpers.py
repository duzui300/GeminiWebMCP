#!/usr/bin/env python3
"""Unit and security tests for src/approve_latest.py and src/approve_redirect.py."""

import os
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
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
        t = threading.Thread(target=srv.serve_forever, daemon=True)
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
        t = threading.Thread(target=srv.serve_forever, daemon=True)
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


if __name__ == "__main__":
    unittest.main()
