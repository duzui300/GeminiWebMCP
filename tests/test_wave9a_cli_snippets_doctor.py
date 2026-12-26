#!/usr/bin/env python3
"""Wave 9A tests: standardized CLI ergonomics, registry snippets, and doctor multi-MCP checks."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)

import doctor  # noqa: E402
import registry as mcp_registry  # noqa: E402


def _run_cli(script: str, args: list[str], env_overrides: dict[str, str] | None = None, timeout: float = 10.0):
    env = os.environ.copy()
    for k in (
        "MCP_PROXY_CONF",
        "MCP_CONF_DIR",
        "MCP_REGISTRY_FILE",
        "MCP_PUBLIC_HOST",
        "MCP_PUBLIC_BASE_DOMAIN",
        "MCP_PROXY_PORT",
        "MCP_BRIDGE_PORT",
        "MCP_ADMIN_PORT",
        "MCP_UPSTREAM_PORT",
        "MCP_BRIDGE_HOST",
        "MCP_PROXY_HOST",
        "MCP_ADMIN_HOST",
        "MCP_ALLOW_REMOTE",
        "MCP_AGGREGATE_MODE",
        "MCP_CLIENT_TIMEOUT",
        "MCP_PROXY_LOG",
    ):
        env.pop(k, None)
    if env_overrides:
        env.update(env_overrides)
    return subprocess.run(
        [sys.executable, os.path.join(SRC, script), *args],
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def _write_json(path: str, data: dict) -> str:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
    return path


class TestCliHelpContract(unittest.TestCase):
    """Every CLI entrypoint must exit 0 on --help with zero side effects even with bad numeric env vars."""

    def test_all_six_entrypoints_help_exits_zero_with_invalid_numeric_env(self):
        scripts = [
            "registry.py",
            "approve_latest.py",
            "approve_redirect.py",
            "bridge.py",
            "server.py",
            "admin.py",
        ]
        with tempfile.TemporaryDirectory() as tmpdir:
            conf_dir = os.path.join(tmpdir, "conf")
            bad_env = {
                "MCP_PROXY_CONF": conf_dir,
                "MCP_CONF_DIR": conf_dir,
                "MCP_ADMIN_PORT": "notaport",
                "MCP_BRIDGE_PORT": "notaport",
                "MCP_PROXY_PORT": "notaport",
                "MCP_UPSTREAM_PORT": "notaport",
                "MCP_CLIENT_TIMEOUT": "notanum",
                "MCP_RPC_TIMEOUT": "notanum",
                "MCP_CHILD_POOL_SIZE": "notanint",
            }
            for script in scripts:
                with self.subTest(script=script):
                    env_for_script = dict(bad_env)
                    if script == "approve_redirect.py":
                        env_for_script.pop("MCP_CLIENT_TIMEOUT", None)
                    t0 = time.monotonic()
                    proc = _run_cli(script, ["--help"], env_overrides=env_for_script)
                    elapsed = time.monotonic() - t0
                    self.assertEqual(proc.returncode, 0, msg=f"{script} stderr: {proc.stderr}")
                    self.assertIn("usage:", proc.stdout.lower())
                    self.assertLess(elapsed, 5.0)
                    self.assertFalse(
                        os.path.exists(conf_dir),
                        f"{script} --help must not create conf_dir or secret files",
                    )


class TestRegistryJsonAndSnippetsCli(unittest.TestCase):
    def _sample_registry(self, conf_dir: str) -> str:
        reg_path = os.path.join(conf_dir, "mcp_servers.json")
        return _write_json(
            reg_path,
            {
                "version": 1,
                "default_server": "alpha",
                "aggregate_mode": "auto",
                "servers": {
                    "alpha": {
                        "command": sys.executable,
                        "args": ["-c", "pass"],
                        "env": {
                            "API_TOKEN": "SUPER_SECRET_ALPHA_TOKEN_12345",
                            "Z_KEY": "ANOTHER_SECRET_999",
                        },
                        "enabled": True,
                        "host_alias": "alpha-mcp",
                        "description": "Alpha server",
                    },
                    "beta": {
                        "command": sys.executable,
                        "args": ["-c", "pass"],
                        "env": {"BETA_SECRET": "SUPER_SECRET_BETA_VALUE"},
                        "enabled": True,
                        "description": "Beta server",
                    },
                    "gamma": {
                        "command": sys.executable,
                        "args": ["-c", "pass"],
                        "enabled": False,
                        "description": "Disabled server",
                    },
                },
                "bundles": {
                    "dev": {
                        "servers": ["alpha", "beta"],
                        "description": "Dev bundle",
                    }
                },
            },
        )

    def test_registry_list_validate_import_json_and_secret_redaction(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            reg_path = self._sample_registry(tmpdir)

            # list --json
            proc = _run_cli("registry.py", ["list", "-f", reg_path, "--all", "--json"])
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertNotIn("SUPER_SECRET_ALPHA_TOKEN_12345", proc.stdout)
            self.assertNotIn("ANOTHER_SECRET_999", proc.stdout)
            self.assertNotIn("SUPER_SECRET_BETA_VALUE", proc.stdout)
            data = json.loads(proc.stdout)
            self.assertTrue(data["ok"])
            self.assertEqual(data["command"], "list")
            self.assertEqual(data["default_server"], "alpha")
            alpha = next(s for s in data["servers"] if s["id"] == "alpha")
            self.assertEqual(alpha["env_keys"], ["API_TOKEN", "Z_KEY"])
            self.assertEqual(alpha["env_count"], 2)
            self.assertNotIn("env", alpha)

            # validate --json (valid)
            proc_val = _run_cli("registry.py", ["validate", "-f", reg_path, "--json"])
            self.assertEqual(proc_val.returncode, 0, proc_val.stderr)
            val_data = json.loads(proc_val.stdout)
            self.assertTrue(val_data["ok"])
            self.assertTrue(val_data["valid"])
            self.assertEqual(val_data["total_servers"], 3)
            self.assertEqual(val_data["enabled_servers"], 2)
            self.assertEqual(val_data["bundles"], 1)

            # validate --json (missing file -> non-zero + JSON error)
            missing = os.path.join(tmpdir, "does_not_exist.json")
            proc_miss = _run_cli("registry.py", ["validate", "-f", missing, "--json"])
            self.assertNotEqual(proc_miss.returncode, 0)
            miss_data = json.loads(proc_miss.stdout)
            self.assertFalse(miss_data["ok"])
            self.assertFalse(miss_data["valid"])
            self.assertTrue(miss_data["error"])

            # validate --json (corrupt file -> non-zero + JSON error)
            corrupt = os.path.join(tmpdir, "corrupt.json")
            with open(corrupt, "w", encoding="utf-8") as fh:
                fh.write("{not valid json")
            proc_bad = _run_cli("registry.py", ["validate", "-f", corrupt, "--json"])
            self.assertNotEqual(proc_bad.returncode, 0)
            bad_data = json.loads(proc_bad.stdout)
            self.assertFalse(bad_data["ok"])
            self.assertFalse(bad_data["valid"])

            # import --json --dry-run
            imp_src = _write_json(
                os.path.join(tmpdir, "claude.json"),
                {
                    "mcpServers": {
                        "My Tool": {
                            "command": sys.executable,
                            "args": ["-c", "pass"],
                            "env": {"SECRET_KEY": "NEVER_PRINT_THIS_SECRET"},
                        }
                    }
                },
            )
            out_reg = os.path.join(tmpdir, "imported.json")
            proc_imp = _run_cli(
                "registry.py",
                ["import", imp_src, "-o", out_reg, "--dry-run", "--json"],
            )
            self.assertEqual(proc_imp.returncode, 0, proc_imp.stderr)
            self.assertNotIn("NEVER_PRINT_THIS_SECRET", proc_imp.stdout)
            imp_data = json.loads(proc_imp.stdout)
            self.assertTrue(imp_data["ok"])
            self.assertTrue(imp_data["dry_run"])
            self.assertFalse(imp_data["written"])
            self.assertEqual(imp_data["imported_ids"], ["my-tool"])
            self.assertEqual(imp_data["renamed_ids"], {"My Tool": "my-tool"})
            self.assertFalse(os.path.exists(out_reg))

            # import --json (missing source -> non-zero + JSON error)
            proc_imp_err = _run_cli(
                "registry.py",
                ["import", os.path.join(tmpdir, "missing_src.json"), "--json"],
            )
            self.assertNotEqual(proc_imp_err.returncode, 0)
            imp_err = json.loads(proc_imp_err.stdout)
            self.assertFalse(imp_err["ok"])
            self.assertEqual(imp_err["command"], "import")

    def test_registry_snippets_text_json_bundles_subdomains_and_fallback(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            reg_path = self._sample_registry(tmpdir)
            # Put a secret in <conf_dir>/env alongside MCP_PUBLIC_HOST to ensure it is never leaked
            with open(os.path.join(tmpdir, "env"), "w", encoding="utf-8") as fh:
                fh.write("MCP_PUBLIC_HOST=box.tailnet.ts.net\n")
                fh.write("MCP_PROXY_PORT=8025\n")
                fh.write("MCP_BRIDGE_TOKEN=TOP_SECRET_BRIDGE_TOK_999\n")

            # All enabled servers + aggregated + bundles in JSON (resolving from <conf_dir>/env)
            proc_all = _run_cli(
                "registry.py",
                ["snippets", "-f", reg_path, "--conf-dir", tmpdir, "--json"],
            )
            self.assertEqual(proc_all.returncode, 0, proc_all.stderr)
            self.assertNotIn("SUPER_SECRET_ALPHA_TOKEN_12345", proc_all.stdout)
            self.assertNotIn("TOP_SECRET_BRIDGE_TOK_999", proc_all.stdout)
            payload = json.loads(proc_all.stdout)
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["public_host"], "box.tailnet.ts.net")
            self.assertEqual(payload["proxy_port"], 8025)
            kinds_ids = [(t["kind"], t["server_id"]) for t in payload["targets"]]
            self.assertIn(("aggregated", "aggregated"), kinds_ids)
            self.assertIn(("server", "alpha"), kinds_ids)
            self.assertIn(("server", "beta"), kinds_ids)
            self.assertIn(("bundle", "dev"), kinds_ids)
            self.assertNotIn(("server", "gamma"), kinds_ids)

            # Specific server with --base-domain and --client filter
            proc_one = _run_cli(
                "registry.py",
                [
                    "snippets",
                    "alpha",
                    "-f",
                    reg_path,
                    "--base-domain",
                    "mcp.example.org",
                    "--client",
                    "cursor",
                    "--format",
                    "json",
                ],
            )
            self.assertEqual(proc_one.returncode, 0, proc_one.stderr)
            one_data = json.loads(proc_one.stdout)
            target = one_data["target"]
            self.assertEqual(target["subdomain_url"], "https://alpha-mcp.mcp.example.org/mcp")
            self.assertEqual(target["primary_url"], "https://alpha-mcp.mcp.example.org/mcp")
            self.assertEqual(len(target["clients"]), 1)
            self.assertEqual(target["clients"][0]["id"], "cursor")
            self.assertIn("<ACCESS_TOKEN>", target["clients"][0]["snippet"])

            # Bundle target in text format with unset public host (fallback to local URL)
            empty_conf = os.path.join(tmpdir, "empty_conf")
            os.makedirs(empty_conf, exist_ok=True)
            proc_txt = _run_cli(
                "registry.py",
                [
                    "snippets",
                    "dev",
                    "-f",
                    reg_path,
                    "--conf-dir",
                    empty_conf,
                    "--port",
                    "8099",
                    "--client",
                    "curl",
                ],
            )
            self.assertEqual(proc_txt.returncode, 0, proc_txt.stderr)
            self.assertIn("http://127.0.0.1:8099/mcp/dev", proc_txt.stdout)
            self.assertIn("MCP_PUBLIC_HOST is unset", proc_txt.stdout)
            self.assertIn("Bearer <ACCESS_TOKEN>", proc_txt.stdout)

            # Unknown server ID -> exit 1 with JSON error
            proc_unk = _run_cli(
                "registry.py",
                ["snippets", "nonexistent", "-f", reg_path, "--json"],
            )
            self.assertNotEqual(proc_unk.returncode, 0)
            unk_data = json.loads(proc_unk.stdout)
            self.assertFalse(unk_data["ok"])

    def test_bundle_host_alias_snippets_unit_and_cli(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            reg_path = _write_json(
                os.path.join(tmpdir, "mcp_servers.json"),
                {
                    "version": 1,
                    "default_server": "alpha",
                    "servers": {
                        "alpha": {
                            "command": sys.executable,
                            "args": ["-c", "pass"],
                            "enabled": True,
                        }
                    },
                    "bundles": {
                        "dev_kit": {"servers": ["alpha"], "host_alias": "dev-kit"},
                        "coding-tools": {"servers": ["alpha"], "host_alias": "dev"},
                        "plain-pack": {"servers": ["alpha"]},
                        "raw_pack": {"servers": ["alpha"]},
                    },
                },
            )
            snap = mcp_registry.load_registry(reg_path)

            # 1. Underscored bundle ID with host_alias uses alias for subdomain_url
            res_dk = mcp_registry.build_bundle_snippets(
                snap.bundles["dev_kit"],
                snapshot=snap,
                public_host="mcp.example.org",
                proxy_port=8020,
                public_base_domain="mcp.example.org",
            )
            self.assertEqual(res_dk["host_alias"], "dev-kit")
            self.assertEqual(res_dk["subdomain_url"], "https://dev-kit.mcp.example.org/mcp")
            self.assertEqual(res_dk["primary_url"], "https://dev-kit.mcp.example.org/mcp")
            self.assertEqual(res_dk["endpoint_path"], "/mcp/dev_kit")
            self.assertEqual(res_dk["public_url"], "https://mcp.example.org/mcp/dev_kit")
            self.assertEqual(res_dk["local_url"], "http://127.0.0.1:8020/mcp/dev_kit")
            self.assertEqual(res_dk["cli_command"], "python3 src/registry.py snippets dev_kit")

            # 2. DNS-valid bundle ID with custom host_alias uses alias instead of ID
            res_ct = mcp_registry.build_bundle_snippets(
                snap.bundles["coding-tools"],
                snapshot=snap,
                public_host="mcp.example.org",
                proxy_port=8020,
                public_base_domain="mcp.example.org",
            )
            self.assertEqual(res_ct["host_alias"], "dev")
            self.assertEqual(res_ct["subdomain_url"], "https://dev.mcp.example.org/mcp")
            self.assertEqual(res_ct["primary_url"], "https://dev.mcp.example.org/mcp")
            self.assertEqual(res_ct["endpoint_path"], "/mcp/coding-tools")

            # 3. Bundles without host_alias: DNS-valid gets subdomain, underscored falls back to public_url
            res_plain = mcp_registry.build_bundle_snippets(
                snap.bundles["plain-pack"],
                snapshot=snap,
                public_host="mcp.example.org",
                proxy_port=8020,
                public_base_domain="mcp.example.org",
            )
            self.assertIsNone(res_plain["host_alias"])
            self.assertEqual(res_plain["subdomain_url"], "https://plain-pack.mcp.example.org/mcp")

            res_raw = mcp_registry.build_bundle_snippets(
                snap.bundles["raw_pack"],
                snapshot=snap,
                public_host="mcp.example.org",
                proxy_port=8020,
                public_base_domain="mcp.example.org",
            )
            self.assertIsNone(res_raw["host_alias"])
            self.assertEqual(res_raw["subdomain_url"], "")
            self.assertEqual(res_raw["primary_url"], "https://mcp.example.org/mcp/raw_pack")

            # 4. Empty public_base_domain yields empty subdomain_url
            res_no_base = mcp_registry.build_bundle_snippets(
                snap.bundles["dev_kit"],
                snapshot=snap,
                public_host="mcp.example.org",
                proxy_port=8020,
                public_base_domain="",
            )
            self.assertEqual(res_no_base["subdomain_url"], "")
            self.assertEqual(res_no_base["primary_url"], "https://mcp.example.org/mcp/dev_kit")

            # 5. CLI snippets JSON output honors bundle host_alias
            for bid, expected_sub in (
                ("dev_kit", "https://dev-kit.mcp.example.org/mcp"),
                ("coding-tools", "https://dev.mcp.example.org/mcp"),
            ):
                proc = _run_cli(
                    "registry.py",
                    ["snippets", bid, "-f", reg_path, "--base-domain", "mcp.example.org", "--json"],
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                tgt = json.loads(proc.stdout)["target"]
                self.assertEqual(tgt["subdomain_url"], expected_sub)
                self.assertEqual(tgt["primary_url"], expected_sub)
                self.assertEqual(tgt["endpoint_path"], f"/mcp/{bid}")


class TestApproveHelpersCli(unittest.TestCase):
    def test_approve_latest_json_success_and_error_paths(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            log_file = os.path.join(tmpdir, "proxy.log")
            with open(log_file, "w", encoding="utf-8") as fh:
                fh.write(
                    "2026-12-23 09:45:58 127.0.0.1 GET "
                    "/oauth/authorize?client_id=cid_123&redirect_uri=https%3A%2F%2Fgemini.google.com%2Fcb&state=st1 "
                    "HTTP/1.1 200 -\n"
                )

            # Missing owner_code -> exit 1 + JSON error, no traceback
            proc_no_oc = _run_cli(
                "approve_latest.py",
                ["--conf-dir", tmpdir, "--log-file", log_file, "--json"],
            )
            self.assertNotEqual(proc_no_oc.returncode, 0)
            self.assertNotIn("Traceback", proc_no_oc.stderr)
            err_data = json.loads(proc_no_oc.stdout)
            self.assertFalse(err_data["ok"])
            self.assertEqual(err_data["client_id"], "cid_123")
            self.assertIn("owner_code", err_data["error"])

            # Write owner_code
            with open(os.path.join(tmpdir, "owner_code"), "w", encoding="utf-8") as fh:
                fh.write("SECRET_OWNER_CODE_XYZ\n")

            # Start local mock proxy server supporting 302 and 403
            mode = {"status": 403}

            class MockProxyHandler(BaseHTTPRequestHandler):
                def do_POST(self):
                    length = int(self.headers.get("Content-Length", "0"))
                    _ = self.rfile.read(length)
                    if mode["status"] == 302:
                        self.send_response(302)
                        self.send_header("Location", "https://gemini.google.com/cb?code=abc&state=st1")
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                    else:
                        body = b"forbidden owner_code"
                        self.send_response(403)
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)

                def log_message(self, *args):
                    pass

            srv = ThreadingHTTPServer(("127.0.0.1", 0), MockProxyHandler)
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            t.start()
            self.addCleanup(srv.server_close)
            self.addCleanup(srv.shutdown)

            # HTTP 403 -> non-zero exit + JSON ok=False
            proc_403 = _run_cli(
                "approve_latest.py",
                ["--conf-dir", tmpdir, "--log-file", log_file, "--port", str(port), "--json"],
            )
            self.assertNotEqual(proc_403.returncode, 0)
            self.assertNotIn("SECRET_OWNER_CODE_XYZ", proc_403.stdout)
            d403 = json.loads(proc_403.stdout)
            self.assertFalse(d403["ok"])
            self.assertEqual(d403["status"], 403)
            self.assertIsNone(d403["location"])

            # HTTP 302 + Location -> exit 0 + JSON ok=True
            mode["status"] = 302
            proc_302 = _run_cli(
                "approve_latest.py",
                ["--conf-dir", tmpdir, "--log-file", log_file, "--port", str(port), "--json"],
            )
            self.assertEqual(proc_302.returncode, 0, proc_302.stderr)
            self.assertNotIn("SECRET_OWNER_CODE_XYZ", proc_302.stdout)
            d302 = json.loads(proc_302.stdout)
            self.assertTrue(d302["ok"])
            self.assertEqual(d302["status"], 302)
            self.assertEqual(d302["location"], "https://gemini.google.com/cb?code=abc&state=st1")
            self.assertIsNone(d302["error"])

    def test_approve_redirect_errors_and_oneshot_json(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            # Missing file -> non-zero, JSON error, no traceback
            proc_miss = _run_cli(
                "approve_redirect.py",
                [os.path.join(tmpdir, "missing.txt"), "0", "5", "--json"],
            )
            self.assertNotEqual(proc_miss.returncode, 0)
            self.assertNotIn("Traceback", proc_miss.stderr)
            self.assertFalse(json.loads(proc_miss.stdout)["ok"])

            # Invalid port -> non-zero, JSON error
            loc_path = os.path.join(tmpdir, "loc.txt")
            with open(loc_path, "w", encoding="utf-8") as fh:
                fh.write("https://gemini.google.com/cb?code=123\n")
            proc_bad_port = _run_cli(
                "approve_redirect.py",
                [loc_path, "notaport", "5", "--json"],
            )
            self.assertNotEqual(proc_bad_port.returncode, 0)
            self.assertFalse(json.loads(proc_bad_port.stdout)["ok"])

            # Valid one-shot JSON startup + HTTP redirect + clean exit
            proc = subprocess.Popen(
                [sys.executable, os.path.join(SRC, "approve_redirect.py"), loc_path, "0", "10", "--json"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                buf = ""
                info = None
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    line = proc.stdout.readline()
                    if not line:
                        break
                    buf += line
                    try:
                        info = json.loads(buf)
                        break
                    except json.JSONDecodeError:
                        continue
                self.assertIsNotNone(info, f"Expected JSON startup info, got: {buf!r}")
                self.assertTrue(info["ok"])
                self.assertTrue(info["url"].startswith("http://127.0.0.1:"))

                class NoRedir(urllib.request.HTTPRedirectHandler):
                    def redirect_request(self, req, fp, code, msg, headers, newurl):
                        return None

                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedir)
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    opener.open(info["url"], timeout=5)
                self.assertEqual(ctx.exception.code, 302)
                self.assertEqual(
                    ctx.exception.headers.get("Location"),
                    "https://gemini.google.com/cb?code=123",
                )
                ctx.exception.close()
                rc = proc.wait(timeout=5)
                self.assertEqual(rc, 0)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)
                if proc.stdout is not None:
                    proc.stdout.close()
                if proc.stderr is not None:
                    proc.stderr.close()


class TestDaemonCheckConfigReadOnly(unittest.TestCase):
    def test_bridge_server_admin_check_config_readonly_valid_and_invalid(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            conf_dir = os.path.join(tmpdir, "nonexistent_conf")

            # Valid configs on all three services: zero files created, exit 0
            for script, svc in (("bridge.py", "bridge"), ("server.py", "proxy"), ("admin.py", "admin")):
                with self.subTest(valid=script):
                    proc = _run_cli(
                        script,
                        ["--check-config", "--json"],
                        env_overrides={"MCP_PROXY_CONF": conf_dir, "MCP_CONF_DIR": conf_dir},
                    )
                    self.assertEqual(proc.returncode, 0, f"{script} stderr: {proc.stderr}\nstdout: {proc.stdout}")
                    data = json.loads(proc.stdout)
                    self.assertTrue(data["ok"])
                    self.assertEqual(data["service"], svc)
                    self.assertEqual(data["errors"], [])
                    self.assertFalse(
                        os.path.exists(conf_dir),
                        f"{script} --check-config must not create conf_dir or secret files",
                    )

            # Invalid configs: non-loopback host or invalid port -> exit non-zero, JSON ok=False
            invalid_cases = [
                ("bridge.py", {"MCP_BRIDGE_HOST": "0.0.0.0", "MCP_ALLOW_REMOTE": "0"}),
                ("bridge.py", {"MCP_BRIDGE_PORT": "notaport"}),
                ("server.py", {"MCP_PROXY_HOST": "0.0.0.0", "MCP_ALLOW_REMOTE": "0"}),
                ("server.py", {"MCP_PROXY_PORT": "99999"}),
                ("admin.py", {"MCP_ADMIN_HOST": "0.0.0.0", "MCP_ALLOW_REMOTE": "1"}),
                ("admin.py", {"MCP_ADMIN_PORT": "notaport"}),
            ]
            for script, bad_env in invalid_cases:
                with self.subTest(invalid=script, env=bad_env):
                    env = {"MCP_PROXY_CONF": conf_dir, "MCP_CONF_DIR": conf_dir, **bad_env}
                    proc = _run_cli(script, ["--check-config", "--json"], env_overrides=env)
                    self.assertNotEqual(proc.returncode, 0)
                    data = json.loads(proc.stdout)
                    self.assertFalse(data["ok"])
                    self.assertTrue(data["errors"])
                    self.assertFalse(os.path.exists(conf_dir))


class TestDoctorMultiMcpAndSubdomainChecks(unittest.TestCase):
    def _make_snapshot(self, *, aggregate_mode=None, bundles=None, servers=None):
        if servers is None:
            servers = {
                "alpha": {"command": sys.executable, "args": ["-c", "pass"], "enabled": True},
                "beta": {"command": sys.executable, "args": ["-c", "pass"], "enabled": True},
            }
        payload = {
            "version": 1,
            "default_server": "alpha",
            "servers": servers,
        }
        if aggregate_mode is not None:
            payload["aggregate_mode"] = aggregate_mode
        if bundles is not None:
            payload["bundles"] = bundles
        return mcp_registry.validate_registry_data(payload)

    def test_gemini_multi_mcp_readiness_detects_dedup_risk_and_mitigations(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            # 2 enabled servers with aggregation disabled (default), no bundles/subdomains -> warn
            snap_risk = self._make_snapshot(aggregate_mode="default")
            res_warn = doctor.check_gemini_multi_mcp_readiness(snap_risk, tmpdir, {})
            self.assertEqual(res_warn.status, "warn")
            self.assertIn("deduplication", res_warn.message.lower())
            self.assertTrue(res_warn.remediation)

            # With aggregate_mode="auto" -> pass
            snap_agg = self._make_snapshot(aggregate_mode="auto")
            res_agg = doctor.check_gemini_multi_mcp_readiness(snap_agg, tmpdir, {})
            self.assertEqual(res_agg.status, "pass")

            # With MCP_AGGREGATE_MODE=auto env override -> pass
            res_env_agg = doctor.check_gemini_multi_mcp_readiness(
                snap_risk, tmpdir, {"MCP_AGGREGATE_MODE": "auto"}
            )
            self.assertEqual(res_env_agg.status, "pass")

            # With distinct subdomains via MCP_PUBLIC_BASE_DOMAIN -> pass
            res_sub = doctor.check_gemini_multi_mcp_readiness(
                snap_risk, tmpdir, {"MCP_PUBLIC_BASE_DOMAIN": "mcp.example.org"}
            )
            self.assertEqual(res_sub.status, "pass")

            # Invalid MCP_AGGREGATE_MODE -> fail
            res_bad = doctor.check_gemini_multi_mcp_readiness(
                snap_risk, tmpdir, {"MCP_AGGREGATE_MODE": "bogus"}
            )
            self.assertEqual(res_bad.status, "fail")

    def test_virtual_bundles_validation(self):
        # Healthy bundle -> pass
        snap_ok = self._make_snapshot(bundles={"dev": {"servers": ["alpha", "beta"]}})
        self.assertEqual(doctor.check_virtual_bundles(snap_ok).status, "pass")

        # Bundle with one disabled server -> warn
        snap_warn = self._make_snapshot(
            servers={
                "alpha": {"command": sys.executable, "args": ["-c", "pass"], "enabled": True},
                "beta": {"command": sys.executable, "args": ["-c", "pass"], "enabled": False},
            },
            bundles={"dev": {"servers": ["alpha", "beta"]}},
        )
        res_w = doctor.check_virtual_bundles(snap_warn)
        self.assertEqual(res_w.status, "warn")
        self.assertIn("beta", res_w.message)

        # Bundle referencing missing server (dict fallback) -> fail
        raw_bad = {
            "servers": {"alpha": {"enabled": True}},
            "bundles": {"broken": {"servers": ["alpha", "ghost"]}},
        }
        res_f = doctor.check_virtual_bundles(raw_bad)
        self.assertEqual(res_f.status, "fail")
        self.assertIn("ghost", res_f.message)

    def test_subdomain_oauth_metadata_checks(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            snap_aliased = self._make_snapshot(
                servers={
                    "alpha": {
                        "command": sys.executable,
                        "args": ["-c", "pass"],
                        "enabled": True,
                        "host_alias": "a1",
                    },
                    "beta": {
                        "command": sys.executable,
                        "args": ["-c", "pass"],
                        "enabled": True,
                        "host_alias": "b2",
                    },
                }
            )

            # host_alias set without MCP_PUBLIC_BASE_DOMAIN -> warn
            res_no_base = doctor.check_subdomain_oauth_metadata(snap_aliased, tmpdir, {})
            self.assertEqual(res_no_base.status, "warn")

            # local_only -> skip gracefully
            res_local = doctor.check_subdomain_oauth_metadata(
                snap_aliased,
                tmpdir,
                {"MCP_PUBLIC_BASE_DOMAIN": "mcp.example.org"},
                local_only=True,
            )
            self.assertEqual(res_local.status, "skip")

            # Remote probe passing for both subdomains
            def ok_get(url: str, _timeout: float):
                if url == "https://a1.mcp.example.org/.well-known/oauth-protected-resource":
                    return (
                        200,
                        json.dumps({
                            "resource": "https://a1.mcp.example.org/mcp",
                            "authorization_servers": ["https://a1.mcp.example.org"],
                        }).encode("utf-8"),
                        None,
                    )
                if url == "https://b2.mcp.example.org/.well-known/oauth-protected-resource":
                    return (
                        200,
                        json.dumps({
                            "resource": "https://b2.mcp.example.org/mcp",
                            "authorization_servers": ["https://b2.mcp.example.org"],
                        }).encode("utf-8"),
                        None,
                    )
                return 404, b"", "HTTP 404"

            res_pass = doctor.check_subdomain_oauth_metadata(
                snap_aliased,
                tmpdir,
                {"MCP_PUBLIC_BASE_DOMAIN": "mcp.example.org"},
                local_only=False,
                http_get_fn=ok_get,
            )
            self.assertEqual(res_pass.status, "pass", res_pass.message)

            # Remote probe with issuer mismatch -> fail
            def bad_issuer_get(url: str, _timeout: float):
                return (
                    200,
                    json.dumps({
                        "resource": "https://a1.mcp.example.org/mcp",
                        "authorization_servers": ["https://wrong.example.org"],
                    }).encode("utf-8"),
                    None,
                )

            res_fail = doctor.check_subdomain_oauth_metadata(
                snap_aliased,
                tmpdir,
                {"MCP_PUBLIC_BASE_DOMAIN": "mcp.example.org"},
                local_only=False,
                http_get_fn=bad_issuer_get,
            )
            self.assertEqual(res_fail.status, "fail")
            self.assertIn("authorization_servers", res_fail.message)

    def test_run_diagnostics_includes_new_checks_in_json_and_human_output_readonly(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            reg_path = os.path.join(tmpdir, "mcp_servers.json")
            _write_json(
                reg_path,
                {
                    "version": 1,
                    "default_server": "alpha",
                    "aggregate_mode": "auto",
                    "servers": {
                        "alpha": {
                            "command": sys.executable,
                            "args": ["-c", "pass"],
                            "env": {"TOKEN": "SUPER_SECRET_DOCTOR_VALUE"},
                            "enabled": True,
                        },
                        "beta": {
                            "command": sys.executable,
                            "args": ["-c", "pass"],
                            "enabled": True,
                        },
                    },
                    "bundles": {
                        "dev": {"servers": ["alpha", "beta"]},
                    },
                },
            )
            before_files = sorted(os.listdir(tmpdir))
            report = doctor.run_diagnostics(
                conf_dir=tmpdir,
                local_only=True,
                env={"MCP_PROXY_CONF": tmpdir},
                local_http_get_fn=lambda url, _t: (
                    (200, b'{"ok": true, "alive_workers": 0, "pool_size": 8}', None)
                    if ":8010/" in url
                    else (200, b"ok", None)
                ),
            )
            after_files = sorted(os.listdir(tmpdir))
            self.assertEqual(before_files, after_files)
            ids = {c["id"] for c in report["checks"]}
            self.assertIn("gemini_multi_mcp_readiness", ids)
            self.assertIn("virtual_bundles", ids)
            self.assertIn("subdomain_oauth_metadata", ids)
            rendered = doctor.format_human_report(report)
            self.assertIn("gemini_multi_mcp_readiness", rendered)
            self.assertIn("virtual_bundles", rendered)
            self.assertIn("subdomain_oauth_metadata", rendered)
            self.assertNotIn("SUPER_SECRET_DOCTOR_VALUE", json.dumps(report))
            self.assertNotIn("SUPER_SECRET_DOCTOR_VALUE", rendered)


if __name__ == "__main__":
    unittest.main()
