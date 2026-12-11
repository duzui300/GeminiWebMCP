#!/usr/bin/env python3
"""Unit and security tests for src/approve_latest.py and src/approve_redirect.py."""

import os
import sys
import tempfile
import unittest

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
