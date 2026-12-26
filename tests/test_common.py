#!/usr/bin/env python3
"""Unit tests for the src/common/ shared utilities subpackage (stdlib-only)."""

import ast
import http.client
import json
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC_DIR = ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import common  # noqa: E402
from common import child_cmd, env, files, http_server, logging as common_logging, net  # noqa: E402


class CommonEnvTests(unittest.TestCase):
    def test_env_int_clamping_strict_bounds_and_invalid(self):
        test_env = {
            "GOOD": "42",
            "EMPTY": "   ",
            "LOW": "0",
            "HIGH": "999",
            "BAD": "not-an-int",
        }
        self.assertEqual(env.env_int("GOOD", 10, minimum=1, maximum=100, env=test_env), 42)
        self.assertEqual(env.env_int("EMPTY", 10, minimum=1, maximum=100, env=test_env), 10)
        self.assertEqual(env.env_int("MISSING", 10, minimum=1, maximum=100, env=test_env), 10)
        self.assertEqual(env.env_int("LOW", 10, minimum=1, maximum=100, env=test_env), 1)
        self.assertEqual(env.env_int("HIGH", 10, minimum=1, maximum=100, env=test_env), 100)

        with self.assertRaises(ValueError):
            env.env_int("BAD", 10, env=test_env)
        self.assertEqual(env.env_int("BAD", 10, minimum=1, env=test_env, on_invalid="default"), 10)

        with self.assertRaises(ValueError):
            env.env_int("LOW", 10, minimum=1, maximum=100, env=test_env, strict_bounds=True)
        with self.assertRaises(ValueError):
            env.env_int("HIGH", 10, minimum=1, maximum=100, env=test_env, strict_bounds=True)
        self.assertEqual(
            env.env_int("EMPTY", 10, minimum=1, maximum=100, env=test_env, strict_bounds=True),
            10,
        )

    def test_env_float_clamping_and_non_finite_rejection(self):
        test_env = {"OK": "2.5", "LOW": "-3.0", "NAN": "nan", "INF": "inf", "NINF": "-inf", "BAD": "abc"}
        self.assertEqual(env.env_float("OK", 1.0, minimum=0.0, maximum=5.0, env=test_env), 2.5)
        self.assertEqual(env.env_float("LOW", 1.0, minimum=0.0, env=test_env), 0.0)
        self.assertEqual(env.env_float("MISSING", 3.5, env=test_env), 3.5)
        for key in ("NAN", "INF", "NINF", "BAD"):
            with self.assertRaises(ValueError):
                env.env_float(key, 1.0, env=test_env)

    def test_resolve_conf_dir_precedence(self):
        test_env = {"MCP_CONF_DIR": "/tmp/conf-a", "MCP_PROXY_CONF": "/tmp/conf-b"}
        self.assertEqual(env.resolve_conf_dir("/tmp/explicit", env=test_env), "/tmp/explicit")
        self.assertEqual(
            env.resolve_conf_dir(env=test_env, env_keys=("MCP_CONF_DIR", "MCP_PROXY_CONF")),
            "/tmp/conf-a",
        )
        self.assertEqual(env.resolve_conf_dir(env=test_env), "/tmp/conf-b")
        self.assertEqual(
            env.resolve_conf_dir(env={}),
            os.path.expanduser(env.DEFAULT_CONF_DIR),
        )


class CommonNetTests(unittest.TestCase):
    def test_ct_eq_types_ascii_non_ascii_and_surrogates(self):
        self.assertTrue(net.ct_eq("secret-123", "secret-123"))
        self.assertFalse(net.ct_eq("secret-123", "secret-124"))
        self.assertTrue(net.ct_eq(b"bytes-ok", b"bytes-ok"))
        self.assertTrue(net.ct_eq("héllo-🔐", "héllo-🔐"))
        self.assertFalse(net.ct_eq("héllo-🔐", "héllo-🔑"))
        self.assertTrue(net.ct_eq("surrogate\ud800val", "surrogate\ud800val"))
        self.assertFalse(net.ct_eq("abc", None))
        self.assertFalse(net.ct_eq(None, "abc"))
        self.assertFalse(net.ct_eq(123, "123"))
        self.assertFalse(net.ct_eq(["a"], ["a"]))

    def test_loopback_validation_and_host_headers(self):
        for good in ("127.0.0.1", "127.0.0.42", "localhost", "::1", "[::1]", " LOCALHOST "):
            self.assertTrue(net.is_loopback_host(good), good)
        for bad in ("0.0.0.0", "192.168.1.1", "example.com", "", None, 123):
            self.assertFalse(net.is_loopback_host(bad), repr(bad))

        self.assertEqual(net.validate_bind_host("[::1]"), "::1")
        with self.assertRaises(SystemExit):
            net.validate_bind_host("0.0.0.0", allow_remote=False, service_name="bridge")
        with self.assertRaises(ValueError):
            net.validate_bind_host("0.0.0.0", allow_remote=False, service_name="admin", exc_cls=ValueError)
        self.assertEqual(net.validate_bind_host("0.0.0.0", allow_remote=True), "0.0.0.0")

        self.assertEqual(net.host_header_hostname("127.0.0.1.:8010"), "127.0.0.1")
        self.assertEqual(net.host_header_hostname("bad host:8010"), "")
        self.assertEqual(net.host_header_hostname("user@127.0.0.1:8010"), "")
        self.assertEqual(net.host_header_hostname("127.0.0.1:8010/path"), "")

        self.assertTrue(net.is_loopback_host_header("127.0.0.1:8010", expected_port=8010))
        self.assertFalse(net.is_loopback_host_header("127.0.0.1:9999", expected_port=8010))
        self.assertFalse(net.is_loopback_host_header("bridge.internal:8010", expected_port=8010))
        self.assertTrue(
            net.is_loopback_host_header(
                "bridge.internal:8010",
                expected_port=8010,
                allow_remote=True,
                allowed_hosts={"bridge.internal"},
            )
        )


class CommonFilesTests(unittest.TestCase):
    def test_write_and_ensure_secret_file(self):
        with tempfile.TemporaryDirectory() as td:
            nested = os.path.join(td, "sub", "secret.txt")
            files.write_secret_file(nested, "top-secret")
            self.assertEqual(pathlib.Path(nested).read_text(encoding="utf-8"), "top-secret")
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(os.stat(nested).st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(os.stat(os.path.dirname(nested)).st_mode), 0o700)

            secret_path = os.path.join(td, "atomic_secret")
            val1, created1 = files.ensure_secret_file(secret_path, factory=lambda: "gen-token-1")
            val2, created2 = files.ensure_secret_file(secret_path, factory=lambda: "gen-token-2")
            self.assertEqual((val1, created1), ("gen-token-1", True))
            self.assertEqual((val2, created2), ("gen-token-1", False))

    def test_atomic_write_json_retries_at_least_five_times_and_cleans_up_on_failure(self):
        with tempfile.TemporaryDirectory() as td:
            target = os.path.join(td, "data.json")
            real_replace = os.replace
            calls = []

            def flaky_replace(src, dst):
                calls.append((src, dst))
                if len(calls) < 5:
                    raise PermissionError("simulated Windows lock")
                return real_replace(src, dst)

            with mock.patch("os.replace", side_effect=flaky_replace), mock.patch("time.sleep"):
                files.atomic_write_json(target, {"ok": True}, retries=1, indent=2, trailing_newline=True)

            self.assertEqual(len(calls), 5)
            self.assertEqual(json.loads(pathlib.Path(target).read_text(encoding="utf-8")), {"ok": True})

            # Permanent failure cleans up the temporary file
            target_fail = os.path.join(td, "fail.json")
            with mock.patch("os.replace", side_effect=PermissionError("locked forever")), mock.patch("time.sleep"):
                with self.assertRaises(PermissionError):
                    files.atomic_write_json(target_fail, {"ok": False}, retries=5)
            leftovers = [f for f in os.listdir(td) if f.endswith(".tmp")]
            self.assertEqual(leftovers, [])


class CommonLoggingTests(unittest.TestCase):
    def test_rotating_log_stream_rotates_to_backup(self):
        with tempfile.TemporaryDirectory() as td:
            log_path = os.path.join(td, "service.log")
            stream = common_logging._RotatingLogStream(log_path, max_bytes=1024)
            try:
                stream.write("A" * 700 + "\n")
                stream.write("B" * 700 + "\n")
            finally:
                stream.close()
            self.assertTrue(os.path.isfile(log_path + ".1"))
            self.assertIn("A" * 100, pathlib.Path(log_path + ".1").read_text(encoding="utf-8"))
            self.assertIn("B" * 100, pathlib.Path(log_path).read_text(encoding="utf-8"))

    def test_redaction_and_control_char_escaping_including_del_c1_and_unicode_seps(self):
        raw = (
            "Authorization: Bearer tok_secret_123, "
            "X-Bridge-Token: br_secret_456, "
            "Cookie: mcp_owner=xyz, "
            "owner_code=my_pass, "
            "mcp_at_rawtoken999 "
            "ctrl\x00\x1b[31m\x7f\x85\x9f\u2028sep\u2029end"
        )
        sanitized = common_logging.sanitize_log_message(raw)
        for leaked in ("tok_secret_123", "br_secret_456", "mcp_owner=xyz", "my_pass", "mcp_at_rawtoken999"):
            self.assertNotIn(leaked, sanitized)
        for esc in (r"\x00", r"\x1b", r"\x7f", r"\x85", r"\x9f", r"\u2028", r"\u2029"):
            self.assertIn(esc, sanitized)
        self.assertNotIn("\u2028", sanitized)
        self.assertNotIn("\u2029", sanitized)

        # redact_text preserves \n and \t while escaping DEL, C1, \r, and U+2028/U+2029
        multi = "line1\n\tsecret=mysecretval\r\x7f\x85\u2028\u2029custom-secret-val"
        redacted_multi = common_logging.redact_text(multi, extra_secrets=("custom-secret-val",))
        self.assertIn("\n\t", redacted_multi)
        self.assertNotIn("mysecretval", redacted_multi)
        self.assertNotIn("custom-secret-val", redacted_multi)
        for esc in (r"\x0d", r"\x7f", r"\x85", r"\u2028", r"\u2029"):
            self.assertIn(esc, redacted_multi)

    def test_log_ring_buffer_bounds_and_cursor(self):
        buf = common_logging.LogRingBuffer(max_entries=3, max_chars=64, service="testsvc")
        for i in range(5):
            buf.append(f"msg-{i}-" + "X" * 100)
        res = buf.query(after=0, limit=10)
        self.assertEqual([e["seq"] for e in res["entries"]], [3, 4, 5])
        self.assertEqual(res["next_seq"], 5)
        self.assertEqual(res["entries"][0]["service"], "testsvc")
        self.assertTrue(len(res["entries"][0]["message"]) <= 64)
        self.assertEqual(buf.query(after=5, limit=10)["entries"], [])
        buf.clear()
        self.assertEqual(buf.query(after=0, limit=10)["entries"], [])


class CommonHttpServerTests(unittest.TestCase):
    def test_bounded_threading_http_server_enforces_cap_and_releases_on_error(self):
        entered = threading.Event()
        release = threading.Event()

        class BlockingHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                entered.set()
                release.wait(timeout=5)
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *args):
                pass

        srv = http_server.BoundedThreadingHTTPServer(("127.0.0.1", 0), BlockingHandler, max_connections=1)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        t.start()
        try:
            c1 = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            c1.request("GET", "/one")
            self.assertTrue(entered.wait(timeout=3))

            # Second concurrent request receives HTTP 503 JSON with Retry-After and Connection: close
            c2 = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
            c2.request("GET", "/two")
            r2 = c2.getresponse()
            body2 = r2.read()
            self.assertEqual(r2.status, 503)
            self.assertEqual(r2.getheader("Connection"), "close")
            self.assertEqual(r2.getheader("X-Content-Type-Options"), "nosniff")
            self.assertTrue(r2.getheader("Retry-After"))
            self.assertIn("application/json", (r2.getheader("Content-Type") or "").lower())
            parsed2 = json.loads(body2.decode("utf-8"))
            self.assertEqual(parsed2["error"], "server_busy")
            self.assertIn("detail", parsed2)
            self.assertIn("hint", parsed2)
            self.assertTrue(parsed2["retryable"])
            c2.close()

            release.set()
            r1 = c1.getresponse()
            self.assertEqual(r1.status, 200)
            self.assertEqual(r1.read(), b"ok")
            c1.close()

            # Wait for the handler thread to release the semaphore slot
            self.assertTrue(srv._conn_sem.acquire(timeout=3))
            srv._conn_sem.release()

            # Error path in process_request releases semaphore
            srv_err = http_server.BoundedThreadingHTTPServer(("127.0.0.1", 0), BlockingHandler, max_connections=1)
            try:
                with mock.patch("http.server.ThreadingHTTPServer.process_request", side_effect=RuntimeError("boom")):
                    with self.assertRaises(RuntimeError):
                        srv_err.process_request(object(), ("127.0.0.1", 12345))
                # Semaphore is still acquirable after error
                self.assertTrue(srv_err._conn_sem.acquire(blocking=False))
                srv_err._conn_sem.release()
            finally:
                srv_err.server_close()
        finally:
            release.set()
            srv.shutdown()
            srv.server_close()

    def test_format_http_host_edge_cases(self):
        from common.net import format_http_host

        self.assertEqual(format_http_host(""), "")
        self.assertEqual(format_http_host("   "), "")
        self.assertEqual(format_http_host("127.0.0.1"), "127.0.0.1")
        self.assertEqual(format_http_host("localhost"), "localhost")
        self.assertEqual(format_http_host("::1"), "[::1]")
        self.assertEqual(format_http_host("[::1]"), "[::1]")
        self.assertEqual(format_http_host(" [::1] "), "[::1]")
        self.assertEqual(format_http_host("fe80::1"), "[fe80::1]")
        self.assertEqual(format_http_host("[localhost]"), "localhost")

    def test_validate_body_framing_shared_helper(self):
        import email.message
        from common.http_body import validate_body_framing

        def _hdrs(items):
            msg = email.message.Message()
            for k, v in items:
                msg[k] = v
            return msg

        # Valid Content-Length
        self.assertEqual(validate_body_framing(_hdrs([("Content-Length", "42")]), 1024), (42, False, None))
        self.assertEqual(validate_body_framing(_hdrs([]), 1024), (0, False, None))

        # Chunked allowed vs disallowed
        self.assertEqual(
            validate_body_framing(_hdrs([("Transfer-Encoding", "chunked")]), 1024, allow_chunked=True),
            (None, True, None),
        )
        self.assertEqual(
            validate_body_framing(_hdrs([("Transfer-Encoding", "chunked")]), 1024, allow_chunked=False),
            (None, False, (400, "unsupported_transfer_encoding")),
        )

        # Conflicting TE + CL
        self.assertEqual(
            validate_body_framing(
                _hdrs([("Transfer-Encoding", "chunked"), ("Content-Length", "5")]),
                1024,
                allow_chunked=True,
            ),
            (None, False, (400, "invalid_framing")),
        )

        # Duplicate Content-Length headers are strictly rejected (RFC 9112 smuggling defense)
        self.assertEqual(
            validate_body_framing(_hdrs([("Content-Length", "10"), ("Content-Length", "10")]), 1024),
            (None, False, (400, "invalid_content_length")),
        )
        self.assertEqual(
            validate_body_framing(_hdrs([("Content-Length", "10"), ("Content-Length", "12")]), 1024),
            (None, False, (400, "invalid_content_length")),
        )

        # >16 digits and oversized
        self.assertEqual(
            validate_body_framing(_hdrs([("Content-Length", "1" * 17)]), 1024),
            (None, False, (400, "invalid_content_length")),
        )
        self.assertEqual(
            validate_body_framing(_hdrs([("Content-Length", "2048")]), 1024),
            (None, False, (413, "payload_too_large")),
        )

    def test_bounded_http_server_overload_opt_out_and_custom_handler(self):
        import approve_redirect

        self.assertTrue(http_server.BoundedThreadingHTTPServer.send_overload_503_response)
        self.assertFalse(approve_redirect.BoundedRedirectServer.send_overload_503_response)

        class SilentHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

        # Opt-out subclass closes socket without writing a 503 response
        class OptOutServer(http_server.BoundedThreadingHTTPServer):
            send_overload_503_response = False

        srv_optout = OptOutServer(("127.0.0.1", 0), SilentHandler, max_connections=1)
        try:
            self.assertTrue(srv_optout._conn_sem.acquire(blocking=False))
            fake_sock = mock.MagicMock()
            srv_optout.process_request(fake_sock, ("127.0.0.1", 12345))
            fake_sock.sendall.assert_not_called()
            fake_sock.close.assert_called_once()
        finally:
            srv_optout._conn_sem.release()
            srv_optout.server_close()

        # Custom overload_handler callback is invoked when saturated
        called = []

        def _custom_overload(srv, sock):
            called.append((srv, sock))
            sock.close()

        srv_custom = http_server.BoundedThreadingHTTPServer(
            ("127.0.0.1", 0),
            SilentHandler,
            max_connections=1,
            overload_handler=_custom_overload,
        )
        try:
            self.assertTrue(srv_custom._conn_sem.acquire(blocking=False))
            fake_sock = mock.MagicMock()
            srv_custom.process_request(fake_sock, ("127.0.0.1", 12346))
            self.assertEqual(called, [(srv_custom, fake_sock)])
            fake_sock.close.assert_called_once()
        finally:
            srv_custom._conn_sem.release()
            srv_custom.server_close()


class CommonChildCmdTests(unittest.TestCase):
    def test_split_package_version_and_resolve_child_argv(self):
        self.assertEqual(child_cmd.split_child_cmd('python3 -u "my script.py"'), ["python3", "-u", "my script.py"])

        with tempfile.TemporaryDirectory() as td:
            pkg_root = pathlib.Path(td) / "desktop-commander"
            dist_dir = pkg_root / "dist"
            dist_dir.mkdir(parents=True)
            entry = dist_dir / "index.js"
            entry.write_text("console.log('ok');\n", encoding="utf-8")
            (pkg_root / "package.json").write_text('{"version": "0.3.6"}', encoding="utf-8")
            self.assertEqual(child_cmd.dc_package_version(str(entry)), "0.3.6")

        # Override takes precedence
        self.assertEqual(
            child_cmd.resolve_child_argv(env={"MCP_CHILD_CMD": "python3 -u custom.py"}),
            ["python3", "-u", "custom.py"],
        )

        # Cached entrypoint used when node + cached entry exist
        with mock.patch("shutil.which", return_value="/usr/bin/node"):
            argv = child_cmd.resolve_child_argv(
                env={},
                find_cached_fn=lambda ver, env=None: "/cache/dist/index.js",
                which_fn=lambda name: None,
            )
        self.assertEqual(argv, ["/usr/bin/node", "/cache/dist/index.js"])

        # Fallback to npx with pinned version
        with mock.patch("shutil.which", return_value=None):
            argv = child_cmd.resolve_child_argv(
                dc_version="0.3.6",
                env={},
                find_cached_fn=lambda ver, env=None: None,
                which_fn=lambda name: "/usr/bin/npx" if name == "npx" else None,
            )
        self.assertEqual(argv, ["/usr/bin/npx", "-y", "@wonderwhy-er/desktop-commander@0.3.6"])

        # Unverified fallback vs RuntimeError
        with mock.patch("shutil.which", return_value=None):
            self.assertEqual(
                child_cmd.resolve_child_argv(
                    dc_version="0.3.6",
                    env={},
                    allow_unverified_npx_fallback=True,
                    find_cached_fn=lambda ver, env=None: None,
                    which_fn=lambda name: None,
                ),
                ["npx", "-y", "@wonderwhy-er/desktop-commander@0.3.6"],
            )
            with self.assertRaises(RuntimeError):
                child_cmd.resolve_child_argv(
                    dc_version="0.3.6",
                    env={},
                    allow_unverified_npx_fallback=False,
                    find_cached_fn=lambda ver, env=None: None,
                    which_fn=lambda name: None,
                )


class CommonIntegrationAndDeduplicationTests(unittest.TestCase):
    def test_no_duplicate_helper_definitions_across_top_level_src_modules(self):
        """Top-level src/*.py modules must not redefine extracted common helpers."""
        forbidden_defs = {
            "_RotatingLogStream",
            "_write_secret_file",
            "_write_file_0600",
            "_ct_eq",
            "_dc_package_version",
            "_split_child_cmd",
            "_which_executable",
        }
        for py_file in sorted(SRC_DIR.glob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in tree.body:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    self.assertNotIn(
                        node.name,
                        forbidden_defs,
                        f"Duplicate definition of '{node.name}' found in {py_file.name}",
                    )

    def test_common_package_exports_and_direct_script_cli_help(self):
        self.assertTrue(hasattr(common, "BoundedThreadingHTTPServer"))
        self.assertTrue(hasattr(common, "LogRingBuffer"))
        self.assertTrue(hasattr(common, "atomic_write_json"))

        # Verify CLI entrypoints run directly as scripts (python src/<script>.py --help)
        for script in ("admin.py", "doctor.py", "registry.py"):
            res = subprocess.run(
                [sys.executable, str(SRC_DIR / script), "--help"],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(
                res.returncode,
                0,
                f"Running src/{script} --help failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}",
            )


if __name__ == "__main__":
    unittest.main()
