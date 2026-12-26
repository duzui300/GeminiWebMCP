#!/usr/bin/env python3
"""Comprehensive unit tests for src/doctor.py."""

from __future__ import annotations

import contextlib
import http.server
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from types import SimpleNamespace
from unittest import mock

_ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_SRC_DIR = os.path.join(_ROOT_DIR, "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

import doctor  # noqa: E402
from common import win_acl  # noqa: E402


class _MockLocalHTTPServer:
    """Ephemeral loopback HTTP server for testing local health probes."""

    def __init__(self, routes):
        self.routes = routes
        self.requests = []
        outer = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                outer.requests.append(self.path)
                entry = outer.routes.get(self.path)
                if entry is None:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                code, body, content_type = entry
                raw = body.encode("utf-8") if isinstance(body, str) else body
                self.send_response(code)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, fmt, *args):
                pass

        self._httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.port = self._httpd.server_address[1]
        self._thread = threading.Thread(target=self._httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self._thread.start()

    def close(self):
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=3)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()


def _write_file(path: str, content: str, mode: int = 0o600) -> None:
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
    if os.name != "nt":
        os.chmod(path, mode)


def _make_healthy_conf_dir(base_dir: str, public_host: str = "my-box.tailnet.ts.net") -> str:
    conf_dir = os.path.join(base_dir, "conf")
    os.makedirs(conf_dir, mode=0o700, exist_ok=True)
    if os.name != "nt":
        os.chmod(conf_dir, 0o700)
    else:
        win_acl.harden_windows_acl(conf_dir, is_dir=True)
    _write_file(os.path.join(conf_dir, "bridge_token"), "bt_secret_value_12345\n", 0o600)
    _write_file(os.path.join(conf_dir, "owner_code"), "owner_secret_pass_67890\n", 0o600)
    _write_file(os.path.join(conf_dir, "master_bearer"), "mb_secret_token_abcde\n", 0o600)
    _write_file(os.path.join(conf_dir, "cookie_secret"), "ck_secret_hmac_fghij\n", 0o600)
    _write_file(
        os.path.join(conf_dir, "store.json"),
        json.dumps(
            {
                "clients": {
                    "cli_1": {"client_secret": "oauth_client_secret_xyz999"}
                },
                "access_tokens": {
                    "at_super_secret_access_tok_111": {"client_id": "cli_1"}
                },
                "refresh_tokens": {
                    "rt_super_secret_refresh_tok_222": {"client_id": "cli_1"}
                },
            }
        ),
        0o600,
    )
    if public_host:
        _write_file(os.path.join(conf_dir, "public_host"), public_host + "\n", 0o600)
    return conf_dir


def _checks_by_id(report):
    return {c["id"]: c for c in report["checks"]}


class DoctorUnitTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="doctor_test_")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    # ------------------------------------------------------------------
    # 1. Python version check
    # ------------------------------------------------------------------
    def test_python_version_pass_and_fail(self):
        ok = doctor.check_python_version((3, 9, 0))
        self.assertEqual(ok.status, "pass")
        self.assertIn("3.9.0", ok.message)

        bad = doctor.check_python_version((3, 8, 18))
        self.assertEqual(bad.status, "fail")
        self.assertIsNotNone(bad.remediation)

    # ------------------------------------------------------------------
    # 2. Node.js / npx prerequisite check
    # ------------------------------------------------------------------
    def test_node_npx_pass_when_node_20_plus_and_npx_present(self):
        fake_which = lambda name: f"/usr/bin/{name}"
        fake_run = lambda cmd, **kw: SimpleNamespace(returncode=0, stdout="v22.11.0\n", stderr="")
        res = doctor.check_node_npx(None, {}, which_fn=fake_which, run_fn=fake_run)
        self.assertEqual(res.status, "pass")
        self.assertIn("v22.11.0", res.message)

    def test_node_npx_fail_when_node_below_20(self):
        fake_which = lambda name: f"/usr/bin/{name}"
        fake_run = lambda cmd, **kw: SimpleNamespace(returncode=0, stdout="v18.19.1\n", stderr="")
        res = doctor.check_node_npx(None, {}, which_fn=fake_which, run_fn=fake_run)
        self.assertEqual(res.status, "fail")
        self.assertIn("v18.19.1", res.message)

    def test_node_npx_fail_when_npx_missing(self):
        fake_which = lambda name: "/usr/bin/node" if name == "node" else None
        fake_run = lambda cmd, **kw: SimpleNamespace(returncode=0, stdout="v20.10.0\n", stderr="")
        res = doctor.check_node_npx(None, {}, which_fn=fake_which, run_fn=fake_run)
        self.assertEqual(res.status, "fail")
        self.assertIn("npx", res.message)

    def test_node_npx_skipped_for_non_node_registry_servers_without_npx(self):
        conf_dir = _make_healthy_conf_dir(self.tmp)
        reg_path = os.path.join(conf_dir, "mcp_servers.json")
        _write_file(
            reg_path,
            json.dumps(
                {
                    "version": 1,
                    "default_server": "py-mcp",
                    "servers": {
                        "py-mcp": {
                            "command": sys.executable,
                            "args": ["-m", "my_mcp_server"],
                            "enabled": True,
                        }
                    },
                }
            ),
            0o600,
        )
        known = set()
        reg_res, snapshot = doctor.check_registry_validity(conf_dir, {}, known)
        self.assertEqual(reg_res.status, "pass")
        # Neither node nor npx exists on PATH
        node_res = doctor.check_node_npx(snapshot, {}, which_fn=lambda _: None)
        self.assertEqual(node_res.status, "skip")
        self.assertIn("non-Node", node_res.message)

    def test_node_npx_skipped_for_non_node_child_cmd_without_npx(self):
        res = doctor.check_node_npx(
            None,
            {"MCP_CHILD_CMD": "python3 /opt/custom_mcp.py"},
            which_fn=lambda _: None,
        )
        self.assertEqual(res.status, "skip")
        self.assertIn("non-Node", res.message)

    # ------------------------------------------------------------------
    # 3. Registry validity check
    # ------------------------------------------------------------------
    def test_registry_missing_reports_fallback_pass(self):
        conf_dir = _make_healthy_conf_dir(self.tmp)
        res, snap = doctor.check_registry_validity(conf_dir, {}, set())
        self.assertEqual(res.status, "pass")
        self.assertIsNone(snap)
        self.assertIn("fallback", res.message)

    def test_registry_corrupt_json_fails(self):
        conf_dir = _make_healthy_conf_dir(self.tmp)
        _write_file(os.path.join(conf_dir, "mcp_servers.json"), "{not-valid-json", 0o600)
        res, snap = doctor.check_registry_validity(conf_dir, {}, set())
        self.assertEqual(res.status, "fail")
        self.assertIsNone(snap)

    def test_registry_schema_invalid_fails(self):
        conf_dir = _make_healthy_conf_dir(self.tmp)
        _write_file(
            os.path.join(conf_dir, "mcp_servers.json"),
            json.dumps({"version": 99, "default_server": "nope", "servers": {}}),
            0o600,
        )
        res, snap = doctor.check_registry_validity(conf_dir, {}, set())
        self.assertEqual(res.status, "fail")
        self.assertIsNone(snap)

    # ------------------------------------------------------------------
    # 4. Config dir hygiene, POSIX permissions, secret files, public_host
    # ------------------------------------------------------------------
    def test_config_dir_missing_fails(self):
        missing = os.path.join(self.tmp, "does_not_exist")
        res = doctor.check_config_dir_hygiene(missing)
        self.assertEqual(res.status, "fail")

    @unittest.skipIf(os.name == "nt", "POSIX permission bits are not enforced on Windows")
    def test_posix_permissions_pass_and_fail(self):
        conf_dir = _make_healthy_conf_dir(self.tmp)
        ok = doctor.check_config_dir_hygiene(conf_dir, is_windows=False)
        self.assertEqual(ok.status, "pass")

        # Make directory world-readable -> fail
        os.chmod(conf_dir, 0o755)
        bad_dir = doctor.check_config_dir_hygiene(conf_dir, is_windows=False)
        self.assertEqual(bad_dir.status, "fail")
        self.assertIn("0o755", bad_dir.message)

        # Fix dir, make owner_code 0644 -> fail
        os.chmod(conf_dir, 0o700)
        os.chmod(os.path.join(conf_dir, "owner_code"), 0o644)
        bad_file = doctor.check_config_dir_hygiene(conf_dir, is_windows=False)
        self.assertEqual(bad_file.status, "fail")
        self.assertIn("owner_code", bad_file.message)
        self.assertIn("0o644", bad_file.message)

    def test_windows_skips_posix_permission_check(self):
        conf_dir = _make_healthy_conf_dir(self.tmp)

        def fake_clean_icacls(cmd, **kwargs):
            target = cmd[-1]
            if "whoami" in str(cmd[0]).lower():
                return SimpleNamespace(
                    returncode=0,
                    stdout='"HOST\\alice","S-1-5-21-100-200-300-1001"\n',
                    stderr="",
                )
            return SimpleNamespace(
                returncode=0,
                stdout=(
                    f"{target} HOST\\alice:(OI)(CI)(F)\n"
                    "          NT AUTHORITY\\SYSTEM:(OI)(CI)(F)\n"
                    "Successfully processed 1 files; Failed processing 0 files\n"
                ),
                stderr="",
            )

        res = doctor.check_config_dir_hygiene(
            conf_dir, is_windows=True, run_fn=fake_clean_icacls
        )
        self.assertEqual(res.status, "pass")
        self.assertIn("Windows", res.message)

        def fake_broad_icacls(cmd, **kwargs):
            target = cmd[-1]
            if "whoami" in str(cmd[0]).lower():
                return SimpleNamespace(
                    returncode=0,
                    stdout='"HOST\\alice","S-1-5-21-100-200-300-1001"\n',
                    stderr="",
                )
            return SimpleNamespace(
                returncode=0,
                stdout=(
                    f"{target} Everyone:(OI)(CI)(F)\n"
                    "Successfully processed 1 files; Failed processing 0 files\n"
                ),
                stderr="",
            )

        bad = doctor.check_config_dir_hygiene(
            conf_dir, is_windows=True, run_fn=fake_broad_icacls
        )
        self.assertEqual(bad.status, "fail")
        self.assertIn("icacls", bad.remediation or "")

    def test_secret_files_presence_missing_and_corrupt_store(self):
        conf_dir = os.path.join(self.tmp, "empty_conf")
        os.makedirs(conf_dir, mode=0o700)
        res = doctor.check_secret_files_presence(conf_dir, {}, set())
        self.assertEqual(res.status, "fail")
        self.assertIn("bridge_token", res.message)
        self.assertIn("owner_code", res.message)

        _write_file(os.path.join(conf_dir, "bridge_token"), "bt_ok_val", 0o600)
        _write_file(os.path.join(conf_dir, "owner_code"), "oc_ok_val", 0o600)
        _write_file(os.path.join(conf_dir, "store.json"), "{bad json", 0o600)
        res2 = doctor.check_secret_files_presence(conf_dir, {}, set())
        self.assertEqual(res2.status, "fail")
        self.assertIn("store.json", res2.message)

    def test_public_host_sources_and_placeholder(self):
        conf_dir = os.path.join(self.tmp, "pub_conf")
        os.makedirs(conf_dir, mode=0o700)

        # Unset -> fail
        r_unset, host = doctor.check_public_host_config(conf_dir, {})
        self.assertEqual(r_unset.status, "fail")
        self.assertEqual(host, "")

        # Placeholder -> fail
        r_ph, _ = doctor.check_public_host_config(conf_dir, {"MCP_PUBLIC_HOST": "mcp.example.com"})
        self.assertEqual(r_ph.status, "fail")
        self.assertIn("mcp.example.com", r_ph.message)

        # From public_host file -> pass
        _write_file(os.path.join(conf_dir, "public_host"), "box.tail.ts.net\n", 0o600)
        r_file, host = doctor.check_public_host_config(conf_dir, {})
        self.assertEqual(r_file.status, "pass")
        self.assertEqual(host, "box.tail.ts.net")

        # From <conf_dir>/env via run_diagnostics -> pass
        os.unlink(os.path.join(conf_dir, "public_host"))
        _write_file(os.path.join(conf_dir, "env"), 'MCP_PUBLIC_HOST="envbox.tail.ts.net"\n', 0o600)
        safe_env, _ = doctor._parse_env_file(os.path.join(conf_dir, "env"))
        r_env, host = doctor.check_public_host_config(conf_dir, safe_env)
        self.assertEqual(r_env.status, "pass")
        self.assertEqual(host, "envbox.tail.ts.net")

    # ------------------------------------------------------------------
    # 5. Config parity
    # ------------------------------------------------------------------
    def test_config_parity_pass_and_failures(self):
        self.assertEqual(doctor.check_config_parity({}).status, "pass")

        bad_path = doctor.check_config_parity(
            {"MCP_BRIDGE_PATH": "/mcp", "MCP_UPSTREAM_PATH": "/other"}
        )
        self.assertEqual(bad_path.status, "fail")
        self.assertIn("MCP_UPSTREAM_PATH", bad_path.message)

        bad_timeout = doctor.check_config_parity(
            {"MCP_RPC_TIMEOUT": "120", "MCP_UPSTREAM_TIMEOUT": "120"}
        )
        self.assertEqual(bad_timeout.status, "fail")
        self.assertIn("MCP_UPSTREAM_TIMEOUT", bad_timeout.message)

        good_custom = doctor.check_config_parity(
            {
                "MCP_BRIDGE_PATH": "/custom",
                "MCP_UPSTREAM_PATH": "custom",
                "MCP_RPC_TIMEOUT": "60",
                "MCP_UPSTREAM_TIMEOUT": "90",
            }
        )
        self.assertEqual(good_custom.status, "pass")

    # ------------------------------------------------------------------
    # 6. Loopback-only binding & local HTTP probes (real ephemeral ports)
    # ------------------------------------------------------------------
    def test_local_http_probes_on_ephemeral_loopback_ports(self):
        bridge_payload = json.dumps(
            {
                "ok": True,
                "alive_workers": 0,
                "pool_size": 8,
                "state": "idle",
                "default_server": "default",
                "servers": {
                    "default": {
                        "ok": True,
                        "enabled": True,
                        "state": "idle",
                        "alive_workers": 0,
                    }
                },
            }
        )
        with _MockLocalHTTPServer(
            {"/healthz": (200, bridge_payload, "application/json")}
        ) as bridge_srv, _MockLocalHTTPServer(
            {"/healthz": (200, "ok", "text/plain")}
        ) as proxy_srv, _MockLocalHTTPServer(
            {"/": (200, "<html>Admin</html>", "text/html")}
        ) as admin_srv:
            env = {
                "MCP_BRIDGE_HOST": "127.0.0.1",
                "MCP_BRIDGE_PORT": str(bridge_srv.port),
                "MCP_PROXY_HOST": "127.0.0.1",
                "MCP_PROXY_PORT": str(proxy_srv.port),
                "MCP_UPSTREAM_HOST": "127.0.0.1",
                "MCP_UPSTREAM_PORT": str(bridge_srv.port),
                "MCP_ADMIN_HOST": "127.0.0.1",
                "MCP_ADMIN_PORT": str(admin_srv.port),
            }
            # Ensure ambient HTTP_PROXY cannot hijack loopback probes!
            with mock.patch.dict(os.environ, {"HTTP_PROXY": "http://192.0.2.1:9999", "http_proxy": "http://192.0.2.1:9999"}):
                b_res = doctor.check_bridge_health(env, timeout=2.0)
                p_res = doctor.check_proxy_health(env, timeout=2.0)
                a_res = doctor.check_admin_health(env, timeout=2.0)

            self.assertEqual(b_res.status, "pass")
            self.assertIn("idle", b_res.message)
            self.assertEqual(p_res.status, "pass")
            self.assertEqual(a_res.status, "pass")
            self.assertIn("/healthz", bridge_srv.requests)
            self.assertIn("/healthz", proxy_srv.requests)
            self.assertIn("/api/health", admin_srv.requests)
            self.assertIn("/", admin_srv.requests)

    def test_admin_api_health_200_passes_directly(self):
        with _MockLocalHTTPServer(
            {"/api/health": (200, '{"ok": true}', "application/json")}
        ) as admin_srv:
            res = doctor.check_admin_health(
                {"MCP_ADMIN_HOST": "127.0.0.1", "MCP_ADMIN_PORT": str(admin_srv.port)},
                timeout=2.0,
            )
            self.assertEqual(res.status, "pass")
            self.assertEqual(admin_srv.requests, ["/api/health"])

    def test_admin_not_running_warns_not_fails(self):
        # Grab an unused ephemeral port by binding & closing immediately.
        with _MockLocalHTTPServer({}) as closed_srv:
            unused_port = closed_srv.port
        res = doctor.check_admin_health(
            {"MCP_ADMIN_HOST": "127.0.0.1", "MCP_ADMIN_PORT": str(unused_port)},
            timeout=1.0,
        )
        self.assertEqual(res.status, "warn")

    def test_non_loopback_hosts_fail_for_bridge_proxy_admin(self):
        self.assertEqual(
            doctor.check_bridge_health({"MCP_BRIDGE_HOST": "0.0.0.0"}).status,
            "fail",
        )
        self.assertEqual(
            doctor.check_proxy_health({"MCP_PROXY_HOST": "0.0.0.0"}).status,
            "fail",
        )
        self.assertEqual(
            doctor.check_admin_health({"MCP_ADMIN_HOST": "0.0.0.0"}).status,
            "fail",
        )

    def test_bridge_unhealthy_json_fails(self):
        bad_payload = json.dumps({"ok": False, "alive_workers": 0})
        with _MockLocalHTTPServer(
            {"/healthz": (200, bad_payload, "application/json")}
        ) as bridge_srv:
            res = doctor.check_bridge_health(
                {"MCP_BRIDGE_HOST": "127.0.0.1", "MCP_BRIDGE_PORT": str(bridge_srv.port)},
                timeout=2.0,
            )
            self.assertEqual(res.status, "fail")

    # ------------------------------------------------------------------
    # 7. Public HTTPS & Tailscale checks + --local-only
    # ------------------------------------------------------------------
    def test_public_https_and_tailscale_skipped_with_local_only(self):
        res_pub = doctor.check_public_https_reachability("box.tail.ts.net", local_only=True)
        res_ts = doctor.check_tailscale_funnel(local_only=True)
        self.assertEqual(res_pub.status, "skip")
        self.assertEqual(res_ts.status, "skip")

    def test_public_https_probe_pass_and_mismatch_fail(self):
        def ok_get(url, timeout):
            body = json.dumps(
                {
                    "resource": "https://box.tail.ts.net/mcp",
                    "authorization_servers": ["https://box.tail.ts.net"],
                }
            ).encode("utf-8")
            return 200, body, None

        res_ok = doctor.check_public_https_reachability(
            "box.tail.ts.net", local_only=False, http_get_fn=ok_get
        )
        self.assertEqual(res_ok.status, "pass")

        def bad_get(url, timeout):
            body = json.dumps({"resource": "https://wrong.example.com/mcp"}).encode("utf-8")
            return 200, body, None

        res_bad = doctor.check_public_https_reachability(
            "box.tail.ts.net", local_only=False, http_get_fn=bad_get
        )
        self.assertEqual(res_bad.status, "fail")

    def test_tailscale_funnel_skip_pass_warn(self):
        res_skip = doctor.check_tailscale_funnel(which_fn=lambda _: None)
        self.assertEqual(res_skip.status, "skip")

        res_pass = doctor.check_tailscale_funnel(
            which_fn=lambda _: "/usr/bin/tailscale",
            run_fn=lambda cmd, **kw: SimpleNamespace(
                returncode=0,
                stdout="https://box.tail.ts.net (Funnel on)\n|-- / proxy http://127.0.0.1:8020\n",
                stderr="",
            ),
        )
        self.assertEqual(res_pass.status, "pass")

        res_warn = doctor.check_tailscale_funnel(
            which_fn=lambda _: "/usr/bin/tailscale",
            run_fn=lambda cmd, **kw: SimpleNamespace(
                returncode=0, stdout="No serve config\n", stderr=""
            ),
        )
        self.assertEqual(res_warn.status, "warn")

    # ------------------------------------------------------------------
    # 8. End-to-end CLI (--json, --local-only, --conf-dir), exit codes,
    #    secret redaction, and strict read-only guarantee
    # ------------------------------------------------------------------
    def test_full_run_json_exit_code_secret_redaction_and_readonly(self):
        conf_dir = _make_healthy_conf_dir(self.tmp, public_host="box.tail.ts.net")
        per_server_secret = "GH_PAT_SUPER_SECRET_TOKEN_987654321"
        env_file_secret = "EXTRA_ENV_SECRET_XYZ_55555"
        _write_file(
            os.path.join(conf_dir, "mcp_servers.json"),
            json.dumps(
                {
                    "version": 1,
                    "default_server": "custom-py",
                    "servers": {
                        "custom-py": {
                            "command": sys.executable,
                            "args": ["-c", "pass"],
                            "env": {"GITHUB_TOKEN": per_server_secret},
                            "enabled": True,
                        }
                    },
                }
            ),
            0o600,
        )
        _write_file(
            os.path.join(conf_dir, "env"),
            f"MCP_PUBLIC_HOST=box.tail.ts.net\nSOME_API_SECRET={env_file_secret}\n",
            0o600,
        )

        # Snapshot all file contents and mtimes before running doctor.
        before_files = {}
        for name in sorted(os.listdir(conf_dir)):
            p = os.path.join(conf_dir, name)
            with open(p, "rb") as f:
                before_files[name] = (os.stat(p).st_mtime_ns, f.read())

        bridge_payload = json.dumps({"ok": True, "alive_workers": 0, "pool_size": 8, "state": "idle"})
        with _MockLocalHTTPServer(
            {"/healthz": (200, bridge_payload, "application/json")}
        ) as bridge_srv, _MockLocalHTTPServer(
            {"/healthz": (200, "ok", "text/plain")}
        ) as proxy_srv, _MockLocalHTTPServer(
            {"/": (200, "<html>Admin</html>", "text/html")}
        ) as admin_srv:
            test_env = {
                "MCP_BRIDGE_HOST": "127.0.0.1",
                "MCP_BRIDGE_PORT": str(bridge_srv.port),
                "MCP_PROXY_HOST": "127.0.0.1",
                "MCP_PROXY_PORT": str(proxy_srv.port),
                "MCP_UPSTREAM_HOST": "127.0.0.1",
                "MCP_UPSTREAM_PORT": str(bridge_srv.port),
                "MCP_ADMIN_HOST": "127.0.0.1",
                "MCP_ADMIN_PORT": str(admin_srv.port),
            }

            with mock.patch.dict(os.environ, test_env, clear=True):
                # JSON mode via main()
                buf_json = io.StringIO()
                with contextlib.redirect_stdout(buf_json):
                    rc_json = doctor.main(["--json", "--local-only", "--conf-dir", conf_dir])
                json_out = buf_json.getvalue()

                # Text mode via main()
                buf_text = io.StringIO()
                with contextlib.redirect_stdout(buf_text):
                    rc_text = doctor.main(["--local-only", "--conf-dir", conf_dir])
                text_out = buf_text.getvalue()

        self.assertEqual(rc_json, 0, msg=json_out)
        self.assertEqual(rc_text, 0, msg=text_out)

        parsed = json.loads(json_out)
        self.assertTrue(parsed["ok"])
        self.assertIn("summary", parsed)
        self.assertEqual(parsed["summary"]["fail"], 0)
        self.assertIn("checks", parsed)
        by_id = _checks_by_id(parsed)
        self.assertEqual(by_id["public_https_reachability"]["status"], "skip")
        self.assertEqual(by_id["tailscale_funnel"]["status"], "skip")
        self.assertEqual(by_id["node_npx_prerequisite"]["status"], "skip")

        # Secret redaction assertions across BOTH text and JSON outputs
        all_secrets = [
            "bt_secret_value_12345",
            "owner_secret_pass_67890",
            "mb_secret_token_abcde",
            "ck_secret_hmac_fghij",
            "oauth_client_secret_xyz999",
            "at_super_secret_access_tok_111",
            "rt_super_secret_refresh_tok_222",
            per_server_secret,
            env_file_secret,
        ]
        for sec in all_secrets:
            self.assertNotIn(sec, json_out, f"Secret leaked in JSON output: {sec}")
            self.assertNotIn(sec, text_out, f"Secret leaked in text output: {sec}")

        # Strictly read-only assertions: no files added, deleted, or modified
        after_files = {}
        for name in sorted(os.listdir(conf_dir)):
            p = os.path.join(conf_dir, name)
            with open(p, "rb") as f:
                after_files[name] = (os.stat(p).st_mtime_ns, f.read())
        self.assertEqual(before_files, after_files)

    def test_cli_returns_nonzero_when_any_check_fails(self):
        missing_dir = os.path.join(self.tmp, "nonexistent_conf")
        buf = io.StringIO()
        with mock.patch.dict(os.environ, {}, clear=True):
            with contextlib.redirect_stdout(buf):
                rc = doctor.main(["--json", "--local-only", "--conf-dir", missing_dir])
        self.assertEqual(rc, 1)
        parsed = json.loads(buf.getvalue())
        self.assertFalse(parsed["ok"])
        self.assertGreater(parsed["summary"]["fail"], 0)


if __name__ == "__main__":
    unittest.main()
