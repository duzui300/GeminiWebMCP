#!/usr/bin/env python3
"""Direct unit tests covering validation, import, serialization, error, and edge-case
branches across src/admin_pkg/ and src/admin.py (Wave 15B)."""

from __future__ import annotations

import email.message
import http.client
import io
import json
import os
import sys
import tempfile
import threading
import unittest
from typing import Any, Dict, List, Optional, Tuple

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_SRC_DIR = os.path.join(_REPO_ROOT, "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

import admin as admin_mod  # noqa: E402
from admin_pkg import (  # noqa: E402
    bundles_service,
    config as admin_config,
    diagnostics_service,
    http_helpers,
    logs_service,
    servers_import,
    servers_payload,
    servers_serializers,
    servers_service,
)


def _noop_bridge(method: str, path: str, **kwargs: Any) -> Tuple[int, Dict[str, Any], None]:
    return 200, {"reloaded": True, "servers": 1}, None


def _failing_bridge(method: str, path: str, **kwargs: Any) -> Tuple[None, None, str]:
    return None, None, "connection refused"


def _write_registry(path: str, servers: Dict[str, Any], *, default_server: str = "alpha", bundles: Optional[Dict[str, Any]] = None) -> None:
    payload: Dict[str, Any] = {
        "version": 1,
        "default_server": default_server,
        "servers": servers,
    }
    if bundles is not None:
        payload["bundles"] = bundles
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh)


class _FakeHttpHandler:
    """Minimal request handler double for admin_pkg.http_helpers unit tests."""

    def __init__(self, body: bytes = b"", headers: Optional[Dict[str, str]] = None, *, command: str = "POST") -> None:
        self.command = command
        self.rfile = io.BytesIO(body)
        self.wfile = io.BytesIO()
        msg = email.message.Message()
        for k, v in (headers or {}).items():
            msg[k] = v
        self.headers = msg
        self.close_connection = False
        self._body_consumed = False
        self._response_sent = False
        self.sent_status: Optional[int] = None
        self.sent_headers: List[Tuple[str, str]] = []

    def send_response(self, code: int, message: Optional[str] = None) -> None:
        self.sent_status = code

    def send_header(self, k: str, v: str) -> None:
        self.sent_headers.append((k, v))

    def end_headers(self) -> None:
        return

    def _validate_body_framing(self) -> Tuple[Optional[int], Optional[Tuple[int, str]]]:
        return http_helpers.validate_body_framing(self.headers, max_body_bytes=1024 * 1024)

    def _prepare_connection_for_response(self, status: int) -> None:
        http_helpers.prepare_connection_for_response(self, status)


class TestServersPayloadAndSerializers(unittest.TestCase):
    def test_extract_server_payload_validation_edge_cases(self) -> None:
        # Missing command & bad args/pool/tools/env types
        parsed, errs = servers_payload.extract_server_payload_detailed(
            {
                "id": "alpha",
                "command": "",
                "args": "not-a-list",
                "pool": {"pool_size": "bad", "isolation": "bogus"},
                "tools": {"allow": "not-a-list"},
                "env": "not-a-dict",
            }
        )
        self.assertIsNone(parsed)
        fields = {e.get("field") for e in errs}
        self.assertIn("command", fields)
        self.assertIn("pool_size", fields)
        self.assertIn("session_isolation", fields)
        self.assertIn("env", fields)

        # Invalid pool bounds & isolation
        parsed, errs = servers_payload.extract_server_payload_detailed(
            {
                "id": "alpha",
                "command": sys.executable,
                "pool": {"pool_size": 999, "idle_ttl": -5, "isolation": "unknown"},
            }
        )
        self.assertIsNone(parsed)
        self.assertTrue(len(errs) >= 1)

        # Legacy wrapper extract_server_payload returns error string on invalid input
        val, err_str = servers_payload.extract_server_payload({"command": ""})
        self.assertIsNone(val)
        self.assertIsInstance(err_str, str)

    def test_merge_env_entries_preserves_masked_and_rejects_new_masked_placeholder(self) -> None:
        existing = {"API_KEY": "real-secret-value", "KEEP_ME": "val2"}
        merged, err = servers_payload._merge_env_entries(
            {
                "env": {
                    "API_KEY": servers_service.MASKED_ENV_PLACEHOLDER,
                    "NEW_SECRET": "plain-new",
                }
            },
            existing,
        )
        self.assertIsNone(err)
        self.assertEqual(merged, {"API_KEY": "real-secret-value", "NEW_SECRET": "plain-new"})

        # Providing masked placeholder for an unknown key fails closed
        merged2, err2 = servers_payload._merge_env_entries(
            {"env": {"BRAND_NEW_MASKED": servers_service.MASKED_ENV_PLACEHOLDER}},
            existing,
        )
        self.assertIsNone(merged2)
        self.assertIsInstance(err2, str)

    def test_serializers_subdomain_urls_and_error_parsing(self) -> None:
        self.assertEqual(
            servers_serializers._compute_subdomain_url("alpha", "mcp.example.com"),
            "https://alpha.mcp.example.com/mcp",
        )
        self.assertEqual(servers_serializers._compute_subdomain_url("", "mcp.example.com"), "")
        self.assertEqual(servers_serializers._compute_subdomain_url("alpha", ""), "")

        parsed = servers_serializers.parse_validation_errors(
            ["servers.alpha.command: must be non-empty"]
        )
        self.assertEqual(parsed[0]["field"], "command")
        self.assertEqual(parsed[0]["server_id"], "alpha")

        # trigger_bridge_reload handles error tuple
        res = servers_serializers.trigger_bridge_reload(_failing_bridge)
        self.assertFalse(res["reloaded"])
        self.assertIn("connection refused", res["error"])


class TestServersImportAndBundlesService(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.reg_path = os.path.join(self.tmp.name, "mcp_servers.json")
        self.lock = threading.Lock()
        _write_registry(
            self.reg_path,
            {
                "alpha": {"command": sys.executable, "args": ["-c", "pass"], "enabled": True},
                "beta": {"command": sys.executable, "args": ["-c", "pass"], "enabled": True},
            },
            default_server="alpha",
            bundles={
                "dev": {"servers": ["alpha", "beta"], "description": "Dev bundle"},
            },
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_import_servers_invalid_payloads_and_diff_helpers(self) -> None:
        self.assertEqual(
            servers_import._diff_server_fields({"command": "a", "args": [1]}, {"command": "b", "args": [1]}),
            ["command"],
        )

        # Non-dict body
        st, body = servers_import.import_servers(
            "bad", registry_path=self.reg_path, registry_lock=self.lock, bridge_caller=_noop_bridge
        )
        self.assertEqual(st, 400)
        self.assertEqual(body["error"], "invalid_request")

        # Invalid mode
        st, body = servers_import.import_servers(
            {"config": {"mcpServers": {"g": {"command": sys.executable}}}, "mode": "bogus"},
            registry_path=self.reg_path,
            registry_lock=self.lock,
            bridge_caller=_noop_bridge,
        )
        self.assertEqual(st, 400)
        self.assertEqual(body["error"], "invalid_mode")

        # Empty mcpServers
        st, body = servers_import.import_servers(
            {"config": {"mcpServers": {}}, "mode": "merge", "dry_run": True},
            registry_path=self.reg_path,
            registry_lock=self.lock,
            bridge_caller=_noop_bridge,
        )
        self.assertEqual(st, 400)

    def test_bundles_service_validation_crud_and_snippets_errors(self) -> None:
        # Unknown member server -> 400
        st, body = bundles_service.create_bundle(
            {"id": "badb", "servers": ["nonexistent"]},
            registry_path=self.reg_path,
            registry_lock=self.lock,
            proxy_port=8020,
            public_host="mcp.example.com",
            bridge_caller=_noop_bridge,
        )
        self.assertEqual(st, 400)

        # Duplicate bundle ID -> 409
        st, body = bundles_service.create_bundle(
            {"id": "dev", "servers": ["alpha"]},
            registry_path=self.reg_path,
            registry_lock=self.lock,
            proxy_port=8020,
            public_host="mcp.example.com",
            bridge_caller=_noop_bridge,
        )
        self.assertEqual(st, 409)

        # Update missing bundle -> 404
        st, body = bundles_service.update_bundle(
            "missing",
            {"servers": ["alpha"]},
            registry_path=self.reg_path,
            registry_lock=self.lock,
            proxy_port=8020,
            public_host="mcp.example.com",
            bridge_caller=_noop_bridge,
        )
        self.assertEqual(st, 404)

        # Delete missing bundle -> 404
        st, body = bundles_service.delete_bundle(
            "missing",
            registry_path=self.reg_path,
            registry_lock=self.lock,
            bridge_caller=_noop_bridge,
        )
        self.assertEqual(st, 404)

        # Snippets for missing bundle & missing server -> 404
        st_b, _ = bundles_service.get_bundle_snippets(
            "missing", registry_path=self.reg_path, proxy_port=8020, public_host="mcp.example.com"
        )
        self.assertEqual(st_b, 404)
        st_s, _ = bundles_service.get_server_snippets(
            "missing", registry_path=self.reg_path, proxy_port=8020, public_host="mcp.example.com"
        )
        self.assertEqual(st_s, 404)

        # Reload servers propagates error when bridge is unreachable
        st_r, r_body = bundles_service.reload_servers(_failing_bridge)
        self.assertEqual(st_r, 503)
        self.assertFalse(r_body["reloaded"])

    def test_servers_service_edge_cases(self) -> None:
        # Delete missing server -> 404
        st, _ = servers_service.delete_server(
            "ghost", registry_path=self.reg_path, registry_lock=self.lock, bridge_caller=_noop_bridge
        )
        self.assertEqual(st, 404)

        # Create duplicate server -> 409
        st, _ = servers_service.create_server(
            {"id": "alpha", "command": sys.executable, "args": ["-c", "pass"]},
            registry_path=self.reg_path,
            registry_lock=self.lock,
            proxy_port=8020,
            public_host="mcp.example.com",
            bridge_caller=_noop_bridge,
        )
        self.assertEqual(st, 409)

        # Update missing server -> 404
        st, _ = servers_service.update_server(
            "ghost",
            {"command": sys.executable},
            registry_path=self.reg_path,
            registry_lock=self.lock,
            proxy_port=8020,
            public_host="mcp.example.com",
            bridge_caller=_noop_bridge,
        )
        self.assertEqual(st, 404)


class TestLogsDiagnosticsConfigAndHttpHelpers(unittest.TestCase):
    def test_logs_service_restart_reset_and_deferred_window_cursor(self) -> None:
        # Simulate bridge epoch change (restart) with after=50 -> retries from after=0
        seen_paths: List[str] = []

        def restarting_bridge(method: str, path: str, **kwargs: Any) -> Tuple[int, Dict[str, Any], None]:
            seen_paths.append(path)
            if "after=50" in path:
                return 200, {"epoch": "new-ep", "next_seq": 3, "entries": []}, None
            return 200, {
                "epoch": "new-ep",
                "next_seq": 3,
                "entries": [
                    {"seq": 1, "ts": "2026-01-01T00:00:01Z", "level": "INFO", "message": "one"},
                    {"seq": 2, "ts": "2026-01-01T00:00:02Z", "level": "WARN", "message": "two"},
                    {"seq": 3, "ts": "2026-01-01T00:00:03Z", "level": "ERR", "message": "three"},
                ],
            }, None

        st, body = logs_service.get_logs(
            "source=bridge&after=50&bridge_epoch=old-ep&limit=2",
            known_secrets=(),
            bridge_caller=restarting_bridge,
            proxy_caller=_failing_bridge,
        )
        self.assertEqual(st, 200)
        self.assertEqual(seen_paths, ["/internal/logs?after=50&limit=2", "/internal/logs?after=0&limit=2"])
        self.assertEqual(len(body["entries"]), 2)
        # Deferred seq 3 means bridge_next_seq stops at 2
        self.assertEqual(body["bridge_next_seq"], 2)
        self.assertEqual(body["bridge_epoch"], "new-ep")

    def test_diagnostics_helpers_query_and_status(self) -> None:
        self.assertEqual(diagnostics_service.parse_diagnostics_query("refresh=1&local_only=true"), (True, True))
        self.assertEqual(diagnostics_service.parse_diagnostics_query("refresh=0&local_only=no"), (False, False))
        self.assertEqual(diagnostics_service._format_host_for_url("::1"), "[::1]")
        self.assertEqual(diagnostics_service._format_host_for_url("127.0.0.1"), "127.0.0.1")
        self.assertEqual(diagnostics_service._compute_overall_status({"fail": 1, "warn": 0}), "ECLIPSE")
        self.assertEqual(diagnostics_service._compute_overall_status({"fail": 0, "warn": 2}), "DEGRADED")
        self.assertEqual(diagnostics_service._compute_overall_status({"fail": 0, "warn": 0}), "SEALED")

    def test_admin_config_validation_and_timeout_edges(self) -> None:
        self.assertEqual(admin_config.validate_bind_host("127.0.0.1"), "127.0.0.1")
        self.assertEqual(admin_config.validate_bind_host("::1"), "::1")
        with self.assertRaises(ValueError):
            admin_config.validate_bind_host("0.0.0.0")
        with self.assertRaises(ValueError):
            admin_config.validate_bind_host("192.168.1.5")

        self.assertEqual(admin_config._env_int("MCP_ADMIN_PORT", 8030, env={}), 8030)
        with self.assertRaises(ValueError):
            admin_config._env_int("MCP_ADMIN_PORT", 8030, env={"MCP_ADMIN_PORT": "notanint"})
        with self.assertRaises(ValueError):
            admin_config._env_int("MCP_ADMIN_PORT", 8030, env={"MCP_ADMIN_PORT": "70000"})

        self.assertEqual(admin_config._resolve_client_socket_timeout(None, env={"MCP_CLIENT_TIMEOUT": "15"}), 15.0)
        self.assertEqual(
            admin_config._resolve_client_socket_timeout(None, env={"MCP_CLIENT_TIMEOUT": "0"}),
            admin_config.DEFAULT_CLIENT_SOCKET_TIMEOUT,
        )
        self.assertEqual(
            admin_config._resolve_client_socket_timeout(None, env={"MCP_CLIENT_TIMEOUT": "abc"}),
            admin_config.DEFAULT_CLIENT_SOCKET_TIMEOUT,
        )

    def test_http_helpers_framing_json_and_error_responses(self) -> None:
        def _hdrs(mapping: Dict[str, str]) -> email.message.Message:
            msg = email.message.Message()
            for k, v in mapping.items():
                msg[k] = v
            return msg

        # Conflicting TE + CL -> 400
        cl, err = http_helpers.validate_body_framing(
            _hdrs({"Transfer-Encoding": "chunked", "Content-Length": "4"}), max_body_bytes=1024
        )
        self.assertIsNone(cl)
        self.assertEqual(err, (400, "invalid_framing"))

        # Unsupported TE -> 400
        cl, err = http_helpers.validate_body_framing(_hdrs({"Transfer-Encoding": "gzip"}), max_body_bytes=1024)
        self.assertIsNone(cl)
        self.assertEqual(err, (400, "unsupported_transfer_encoding"))

        # Oversized CL -> 413
        cl, err = http_helpers.validate_body_framing(_hdrs({"Content-Length": "2048"}), max_body_bytes=1024)
        self.assertIsNone(cl)
        self.assertEqual(err, (413, "payload_too_large"))

        # Negative / invalid CL -> 400
        cl, err = http_helpers.validate_body_framing(_hdrs({"Content-Length": "-1"}), max_body_bytes=1024)
        self.assertIsNone(cl)
        self.assertEqual(err, (400, "invalid_content_length"))

        # Chunked TE is rejected on Admin (allow_chunked=False)
        cl, err = http_helpers.validate_body_framing(_hdrs({"Transfer-Encoding": "chunked"}), max_body_bytes=1024)
        self.assertIsNone(cl)
        self.assertEqual(err, (400, "unsupported_transfer_encoding"))

        # >16-digit Content-Length -> 400
        cl, err = http_helpers.validate_body_framing(_hdrs({"Content-Length": "9" * 17}), max_body_bytes=1024)
        self.assertIsNone(cl)
        self.assertEqual(err, (400, "invalid_content_length"))

        # Duplicate Content-Length headers are strictly rejected (RFC 9112 smuggling defense)
        dup_same = email.message.Message()
        dup_same["Content-Length"] = "12"
        dup_same["Content-Length"] = "12"
        self.assertEqual(
            http_helpers.validate_body_framing(dup_same, max_body_bytes=1024),
            (None, (400, "invalid_content_length")),
        )

        dup_bad = email.message.Message()
        dup_bad["Content-Length"] = "12"
        dup_bad["Content-Length"] = "15"
        self.assertEqual(
            http_helpers.validate_body_framing(dup_bad, max_body_bytes=1024),
            (None, (400, "invalid_content_length")),
        )

        # read_json_body empty returns {}
        h_empty = _FakeHttpHandler(b"", {"Content-Length": "0"})
        body, r_err = http_helpers.read_json_body(h_empty)
        self.assertEqual(body, {})
        self.assertIsNone(r_err)

        # read_json_body invalid JSON returns 400
        h_bad = _FakeHttpHandler(b"{bad", {"Content-Length": "4"})
        body, r_err = http_helpers.read_json_body(h_bad)
        self.assertIsNone(body)
        self.assertEqual(r_err, (400, "invalid_json"))

        # send_json_error writes structured JSON with security headers
        h_err = _FakeHttpHandler(command="GET")
        http_helpers.send_json_error(h_err, 405)
        self.assertEqual(h_err.sent_status, 405)
        payload = json.loads(h_err.wfile.getvalue().decode("utf-8"))
        self.assertEqual(payload["error"], "method_not_allowed")

    def test_admin_http_404_and_405_routing_edges(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            for name, val in (
                ("owner_code", "edge-owner"),
                ("cookie_secret", "edge-cookie"),
                ("bridge_token", "edge-bridge"),
            ):
                with open(os.path.join(td, name), "w", encoding="utf-8") as fh:
                    fh.write(val)
            srv = admin_mod.AdminServer(("127.0.0.1", 0), conf_dir=td, bridge_port=1, proxy_port=1)
            port = srv.bound_port
            t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            t.start()
            try:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                try:
                    # Unknown static file -> 404
                    conn.request("GET", "/static/js/does_not_exist.js", headers={"Host": f"127.0.0.1:{port}"})
                    r = conn.getresponse()
                    _ = r.read()
                    self.assertEqual(r.status, 404)

                    # POST to /api/health -> 405
                    conn.request(
                        "POST",
                        "/api/health",
                        headers={
                            "Host": f"127.0.0.1:{port}",
                            "Origin": f"http://127.0.0.1:{port}",
                        },
                    )
                    r = conn.getresponse()
                    _ = r.read()
                    self.assertEqual(r.status, 405)

                    # POST to /static/app.js -> 405
                    conn.request(
                        "POST",
                        "/static/app.js",
                        headers={
                            "Host": f"127.0.0.1:{port}",
                            "Origin": f"http://127.0.0.1:{port}",
                        },
                    )
                    r = conn.getresponse()
                    _ = r.read()
                    self.assertEqual(r.status, 405)
                finally:
                    conn.close()
            finally:
                srv.shutdown()
                srv.server_close()


if __name__ == "__main__":
    unittest.main()
