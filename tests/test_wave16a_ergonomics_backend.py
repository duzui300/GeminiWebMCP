#!/usr/bin/env python3
"""Wave 16A backend ergonomics tests: unified env bootstrap, daemon startup, and JSON errors."""

from __future__ import annotations

import contextlib
import http.client
import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from typing import Any, Dict, List, Optional, Tuple

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)

from common.cli import emit_startup_error  # noqa: E402
from common.envfile import bootstrap_runtime_env  # noqa: E402


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _clean_env(home_dir: str, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    env = os.environ.copy()
    for k in list(env.keys()):
        if k.startswith("MCP_"):
            env.pop(k, None)
    env["HOME"] = home_dir
    env["USERPROFILE"] = home_dir
    if extra:
        env.update(extra)
    return env


def _wait_http_ok(
    port: int,
    path: str,
    *,
    timeout: float = 10.0,
    proc: Optional[subprocess.Popen[str]] = None,
) -> Tuple[int, bytes]:
    deadline = time.monotonic() + timeout
    last_err: Optional[Exception] = None
    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            out, err = proc.communicate(timeout=2)
            raise AssertionError(
                f"Daemon exited prematurely with rc={proc.returncode}\nstdout={out}\nstderr={err}"
            )
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=1.0)
            try:
                conn.request("GET", path, headers={"Host": f"127.0.0.1:{port}"})
                resp = conn.getresponse()
                body = resp.read()
                return resp.status, body
            finally:
                conn.close()
        except OSError as exc:
            last_err = exc
            time.sleep(0.05)
    raise AssertionError(f"Timed out waiting for http://127.0.0.1:{port}{path}: {last_err}")


def _stop_proc(proc: subprocess.Popen[str]) -> None:
    if proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


class TestSharedRuntimeBootstrapAndStartupErrors(unittest.TestCase):
    def test_bootstrap_runtime_env_precedence_and_secret_safety(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            env_path = os.path.join(tmpdir, "env")
            with open(env_path, "w", encoding="utf-8") as fh:
                fh.write("MCP_BRIDGE_PORT=19010\n")
                fh.write("MCP_PROXY_PORT=19020\n")
                fh.write("MCP_ADMIN_PORT=19030\n")
                fh.write("MCP_PUBLIC_HOST=from-env-file.example.test\n")
                fh.write("MCP_BRIDGE_TOKEN=DO_NOT_COPY_SECRET\n")
                fh.write("OPENAI_API_KEY=sk-secret-value\n")

            orig_environ = dict(os.environ)
            base_env = {
                "MCP_PROXY_PORT": "29020",
                "MCP_BRIDGE_TOKEN": "EXPLICIT_PROC_TOKEN",
            }
            resolved, effective, parsed = bootstrap_runtime_env(
                tmpdir,
                base_env=base_env,
                env_keys=("MCP_CONF_DIR", "MCP_PROXY_CONF"),
                bind_admin_key=True,
            )

            self.assertEqual(resolved, tmpdir)
            self.assertTrue(parsed.exists)
            self.assertEqual(effective["MCP_PROXY_CONF"], tmpdir)
            self.assertEqual(effective["MCP_CONF_DIR"], tmpdir)
            # Env file values are loaded for safe keys
            self.assertEqual(effective["MCP_BRIDGE_PORT"], "19010")
            self.assertEqual(effective["MCP_ADMIN_PORT"], "19030")
            self.assertEqual(effective["MCP_PUBLIC_HOST"], "from-env-file.example.test")
            # Process env overrides env file
            self.assertEqual(effective["MCP_PROXY_PORT"], "29020")
            self.assertEqual(effective["MCP_BRIDGE_TOKEN"], "EXPLICIT_PROC_TOKEN")
            # Secret keys in env file are NOT copied into effective_env
            self.assertNotIn("OPENAI_API_KEY", effective)
            self.assertIn("MCP_BRIDGE_TOKEN", parsed.secret_keys_present)
            self.assertIn("OPENAI_API_KEY", parsed.secret_keys_present)
            # os.environ is never mutated
            self.assertEqual(dict(os.environ), orig_environ)

    def test_emit_startup_error_json_and_text_modes(self) -> None:
        out_buf = io.StringIO()
        err_buf = io.StringIO()
        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            emit_startup_error("bridge", "bad port", as_json=True, prog="bridge.py")
        self.assertEqual(err_buf.getvalue(), "")
        data = json.loads(out_buf.getvalue())
        self.assertEqual(
            data,
            {
                "ok": False,
                "service": "bridge",
                "error": "bad port",
                "errors": ["bad port"],
                "prog": "bridge.py",
            },
        )

        out_buf = io.StringIO()
        err_buf = io.StringIO()
        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            emit_startup_error("proxy", "bind failed", as_json=False, prog="server.py")
        self.assertEqual(out_buf.getvalue(), "")
        self.assertEqual(err_buf.getvalue().strip(), "Error: bind failed")


class TestDaemonStartupConfDirAndJsonErrors(unittest.TestCase):
    def test_all_three_daemons_honor_conf_dir_env_and_never_write_home(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            home_dir = os.path.join(tmpdir, "home")
            conf_dir = os.path.join(tmpdir, "isolated-conf")
            os.makedirs(home_dir, exist_ok=True)
            os.makedirs(conf_dir, exist_ok=True)

            bridge_port = _free_port()
            proxy_port = _free_port()
            admin_port = _free_port()

            with open(os.path.join(conf_dir, "env"), "w", encoding="utf-8") as fh:
                fh.write(f"MCP_BRIDGE_PORT={bridge_port}\n")
                fh.write(f"MCP_PROXY_PORT={proxy_port}\n")
                fh.write(f"MCP_UPSTREAM_PORT={bridge_port}\n")
                fh.write(f"MCP_ADMIN_PORT={admin_port}\n")
                fh.write("MCP_PUBLIC_HOST=isolated.example.test\n")
                fh.write("MCP_PUBLIC_BASE_DOMAIN=mcp.example.test\n")

            # Seed minimal registry so bridge prewarm uses a harmless command
            with open(os.path.join(conf_dir, "mcp_servers.json"), "w", encoding="utf-8") as fh:
                json.dump(
                    {
                        "version": 1,
                        "default_server": "alpha",
                        "servers": {
                            "alpha": {
                                "command": sys.executable,
                                "args": ["-c", "import time; time.sleep(30)"],
                                "enabled": True,
                            }
                        },
                    },
                    fh,
                )

            env = _clean_env(home_dir)

            # 1. Verify --check-config --json matches expected isolated ports
            for script, key, expected_port in (
                ("bridge.py", "listen_port", bridge_port),
                ("server.py", "listen_port", proxy_port),
                ("admin.py", "port", admin_port),
            ):
                chk = subprocess.run(
                    [sys.executable, os.path.join(SRC, script), "--conf-dir", conf_dir, "--check-config", "--json"],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertEqual(chk.returncode, 0, f"{script}: {chk.stdout} {chk.stderr}")
                chk_data = json.loads(chk.stdout)
                self.assertTrue(chk_data["ok"])
                self.assertEqual(chk_data["config"][key], expected_port)
                self.assertEqual(chk_data["config"]["conf_dir"], conf_dir)

            procs: List[subprocess.Popen[str]] = []
            try:
                bridge_proc = subprocess.Popen(
                    [sys.executable, os.path.join(SRC, "bridge.py"), "--conf-dir", conf_dir],
                    env=env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                procs.append(bridge_proc)
                st_b, body_b = _wait_http_ok(bridge_port, "/healthz", proc=bridge_proc)
                self.assertEqual(st_b, 200)
                self.assertTrue(json.loads(body_b)["ok"])

                proxy_proc = subprocess.Popen(
                    [sys.executable, os.path.join(SRC, "server.py"), "--conf-dir", conf_dir],
                    env=env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                procs.append(proxy_proc)
                st_p, body_p = _wait_http_ok(proxy_port, "/healthz", proc=proxy_proc)
                self.assertEqual(st_p, 200)
                self.assertEqual(body_p.strip(), b"ok")

                admin_proc = subprocess.Popen(
                    [sys.executable, os.path.join(SRC, "admin.py"), "--conf-dir", conf_dir],
                    env=env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                procs.append(admin_proc)
                st_a, body_a = _wait_http_ok(admin_port, "/api/health", proc=admin_proc)
                self.assertEqual(st_a, 200)
                health_a = json.loads(body_a)
                self.assertTrue(health_a["ok"])
                self.assertEqual(health_a["bridge_port"], bridge_port)
                self.assertEqual(health_a["proxy_port"], proxy_port)
                self.assertTrue(health_a["owner_code_configured"])

                # All secret/state files must live strictly in conf_dir, never in HOME/.config/mcp-auth-proxy
                for fname in ("bridge_token", "master_bearer", "owner_code", "cookie_secret", "store.json"):
                    self.assertTrue(
                        os.path.isfile(os.path.join(conf_dir, fname)),
                        f"Expected {fname} in {conf_dir}",
                    )
                self.assertFalse(
                    os.path.exists(os.path.join(home_dir, ".config", "mcp-auth-proxy")),
                    "Default HOME/.config/mcp-auth-proxy must not be created when --conf-dir is passed",
                )
            finally:
                for p in procs:
                    _stop_proc(p)

    def test_process_env_overrides_conf_dir_env_on_startup(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            home_dir = os.path.join(tmpdir, "home")
            conf_dir = os.path.join(tmpdir, "conf")
            os.makedirs(home_dir, exist_ok=True)
            os.makedirs(conf_dir, exist_ok=True)

            file_bridge_port = _free_port()
            override_bridge_port = _free_port()
            file_admin_port = _free_port()
            override_admin_port = _free_port()

            with open(os.path.join(conf_dir, "env"), "w", encoding="utf-8") as fh:
                fh.write(f"MCP_BRIDGE_PORT={file_bridge_port}\n")
                fh.write(f"MCP_ADMIN_PORT={file_admin_port}\n")

            env = _clean_env(
                home_dir,
                {
                    "MCP_BRIDGE_PORT": str(override_bridge_port),
                    "MCP_ADMIN_PORT": str(override_admin_port),
                },
            )

            proc = subprocess.Popen(
                [sys.executable, os.path.join(SRC, "admin.py"), "--conf-dir", conf_dir],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                st, body = _wait_http_ok(override_admin_port, "/api/health", proc=proc)
                self.assertEqual(st, 200)
                data = json.loads(body)
                self.assertEqual(data["bridge_port"], override_bridge_port)
            finally:
                _stop_proc(proc)

    def test_json_startup_errors_across_all_three_daemons(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            home_dir = os.path.join(tmpdir, "home")
            conf_dir = os.path.join(tmpdir, "conf")
            log_file = os.path.join(tmpdir, "daemon.log")
            os.makedirs(home_dir, exist_ok=True)
            os.makedirs(conf_dir, exist_ok=True)

            # 1. Invalid port -> JSON on stdout, non-zero exit
            for script, service, port_var in (
                ("bridge.py", "bridge", "MCP_BRIDGE_PORT"),
                ("server.py", "proxy", "MCP_PROXY_PORT"),
                ("admin.py", "admin", "MCP_ADMIN_PORT"),
            ):
                with self.subTest(case="invalid_port", service=service):
                    env = _clean_env(home_dir, {port_var: "99999", "MCP_LOG_FILE": log_file})
                    proc = subprocess.run(
                        [sys.executable, os.path.join(SRC, script), "--conf-dir", conf_dir, "--json"],
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=10,
                    )
                    self.assertNotEqual(proc.returncode, 0)
                    payload = json.loads(proc.stdout)
                    self.assertFalse(payload["ok"])
                    self.assertEqual(payload["service"], service)
                    self.assertTrue(payload["error"])

            # 2. Disallowed non-loopback host -> JSON on stdout, non-zero exit
            for script, service, host_var in (
                ("bridge.py", "bridge", "MCP_BRIDGE_HOST"),
                ("server.py", "proxy", "MCP_PROXY_HOST"),
                ("admin.py", "admin", "MCP_ADMIN_HOST"),
            ):
                with self.subTest(case="disallowed_host", service=service):
                    env = _clean_env(home_dir, {host_var: "0.0.0.0", "MCP_LOG_FILE": log_file})
                    proc = subprocess.run(
                        [sys.executable, os.path.join(SRC, script), "--conf-dir", conf_dir, "--json"],
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=10,
                    )
                    self.assertNotEqual(proc.returncode, 0)
                    payload = json.loads(proc.stdout)
                    self.assertFalse(payload["ok"])
                    self.assertEqual(payload["service"], service)
                    self.assertIn("0.0.0.0", payload["error"])

            # 3. Occupied port -> JSON on stdout even when MCP_LOG_FILE is configured
            blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                blocker.bind(("127.0.0.1", 0))
                blocker.listen(1)
                occupied_port = int(blocker.getsockname()[1])

                for script, service, port_var in (
                    ("bridge.py", "bridge", "MCP_BRIDGE_PORT"),
                    ("server.py", "proxy", "MCP_PROXY_PORT"),
                    ("admin.py", "admin", "MCP_ADMIN_PORT"),
                ):
                    with self.subTest(case="occupied_port", service=service):
                        env = _clean_env(
                            home_dir,
                            {port_var: str(occupied_port), "MCP_LOG_FILE": log_file},
                        )
                        proc = subprocess.run(
                            [sys.executable, os.path.join(SRC, script), "--conf-dir", conf_dir, "--json"],
                            env=env,
                            capture_output=True,
                            text=True,
                            timeout=10,
                        )
                        self.assertNotEqual(proc.returncode, 0)
                        payload = json.loads(proc.stdout)
                        self.assertFalse(payload["ok"])
                        self.assertEqual(payload["service"], service)
                        self.assertIn("Error binding", payload["error"])
            finally:
                blocker.close()


if __name__ == "__main__":
    unittest.main()
