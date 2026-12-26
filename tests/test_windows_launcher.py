#!/usr/bin/env python3
"""Unit and Windows Job Object L1 tests for deploy/windows/run-service.pyw."""

import importlib.machinery
import importlib.util
import os
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LAUNCHER_PATH = os.path.join(ROOT, "deploy", "windows", "run-service.pyw")


def _load_launcher():
    loader = importlib.machinery.SourceFileLoader("run_service_launcher", LAUNCHER_PATH)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


class WindowsLauncherTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = _load_launcher()

    def test_parse_args_rejects_empty_env_key(self):
        with self.assertRaises(SystemExit):
            self.mod._parse_args(["run-service.pyw", "bridge", "--env", "=value"])
        with self.assertRaises(SystemExit):
            self.mod._parse_args(["run-service.pyw", "bridge", "--env", "   =value"])
        svc, ov = self.mod._parse_args(["run-service.pyw", "proxy", "--env", "MCP_PROXY_PORT=18020"])
        self.assertEqual(svc, "proxy")
        self.assertEqual(ov["MCP_PROXY_PORT"], "18020")

    def test_build_env_rejects_whitespace_public_host(self):
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(SystemExit):
                self.mod._build_env("proxy", {"MCP_PROXY_CONF": td, "MCP_PUBLIC_HOST": "   "})
            with open(os.path.join(td, "public_host"), "w", encoding="utf-8") as fh:
                fh.write("  host.example.ts.net \n")
            env, script = self.mod._build_env("proxy", {"MCP_PROXY_CONF": td, "MCP_PUBLIC_HOST": ""})
            self.assertEqual(env["MCP_PUBLIC_HOST"], "host.example.ts.net")
            self.assertEqual(script, "server.py")
            b_env, b_script = self.mod._build_env("bridge", {"MCP_PROXY_CONF": td})
            self.assertEqual(b_env["MCP_PROXY_CONF"], td)
            self.assertEqual(b_script, "bridge.py")

    def test_build_env_defaults_upstream_port_from_bridge_port(self):
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "public_host"), "w", encoding="utf-8") as fh:
                fh.write("host.example.ts.net\n")
            with open(os.path.join(td, "env"), "w", encoding="utf-8") as fh:
                fh.write("MCP_BRIDGE_PORT=9010\n")
            with mock.patch.dict(os.environ, {}, clear=True):
                env, _ = self.mod._build_env("proxy", {"MCP_PROXY_CONF": td})
                self.assertEqual(env["MCP_UPSTREAM_PORT"], "9010")

                # Explicit MCP_UPSTREAM_PORT takes higher priority than MCP_BRIDGE_PORT
                env2, _ = self.mod._build_env(
                    "proxy", {"MCP_PROXY_CONF": td, "MCP_UPSTREAM_PORT": "9999"}
                )
                self.assertEqual(env2["MCP_UPSTREAM_PORT"], "9999")

            # Fallback to 8010 when neither MCP_UPSTREAM_PORT nor MCP_BRIDGE_PORT is set
            with open(os.path.join(td, "env"), "w", encoding="utf-8") as fh:
                fh.write("MCP_BRIDGE_PORT=\n")
            with mock.patch.dict(os.environ, {}, clear=True):
                env3, _ = self.mod._build_env("proxy", {"MCP_PROXY_CONF": td})
                self.assertEqual(env3["MCP_UPSTREAM_PORT"], "8010")

    def test_load_env_file_single_pass_unescaping(self):
        with tempfile.TemporaryDirectory() as td:
            env_path = os.path.join(td, "env")
            with open(env_path, "w", encoding="utf-8") as fh:
                fh.write('DOUBLE="a\\\\\\"b\\\\\\\\c"\n')
                fh.write("SINGLE='a\\\"b\\\\c'\n")
            loaded = self.mod._load_env_file(env_path)
            self.assertEqual(loaded["DOUBLE"], r'a\"b\\c')
            self.assertEqual(loaded["SINGLE"], r'a\"b\\c')

    def test_m1_run_in_job_fails_closed_when_job_creation_fails(self):
        """M1: _run_in_job fails closed (raises OSError) if Job Object creation fails."""
        fake_k32 = mock.MagicMock()
        with mock.patch.object(self.mod, "_setup_kernel32", return_value=fake_k32), \
             mock.patch.object(self.mod, "_create_kill_on_close_job", return_value=None):
            with self.assertRaises(OSError):
                self.mod._run_in_job([sys.executable, "-c", "pass"], os.environ.copy())
            fake_k32.CreateProcessW.assert_not_called()

    def test_m1_run_in_job_fails_closed_and_terminates_when_assign_fails(self):
        """M1: _run_in_job terminates suspended child and raises OSError if AssignProcessToJobObject fails."""
        fake_k32 = mock.MagicMock()
        fake_k32.CreateProcessW.return_value = 1
        fake_k32.AssignProcessToJobObject.return_value = 0
        with mock.patch.object(self.mod, "_setup_kernel32", return_value=fake_k32), \
             mock.patch.object(self.mod, "_create_kill_on_close_job", return_value=1234):
            with self.assertRaises(OSError):
                self.mod._run_in_job([sys.executable, "-c", "pass"], os.environ.copy())
            fake_k32.TerminateProcess.assert_called_once()
            fake_k32.ResumeThread.assert_not_called()

    def test_get_last_error_handles_missing_and_present_ctypes_helper(self):
        """_get_last_error returns 0 on non-Windows ctypes and delegates when present."""
        with mock.patch.object(self.mod, "ctypes", types.SimpleNamespace()):
            self.assertEqual(self.mod._get_last_error(), 0)
        with mock.patch.object(
            self.mod, "ctypes", types.SimpleNamespace(get_last_error=lambda: 5)
        ):
            self.assertEqual(self.mod._get_last_error(), 5)

    def test_run_in_job_closes_job_when_create_process_fails(self):
        """_run_in_job closes job handle and raises OSError when CreateProcessW fails."""
        fake_k32 = mock.MagicMock()
        fake_k32.CreateProcessW.return_value = 0
        with mock.patch.object(self.mod, "_setup_kernel32", return_value=fake_k32), \
             mock.patch.object(self.mod, "_create_kill_on_close_job", return_value=1234):
            with self.assertRaises(OSError):
                self.mod._run_in_job([sys.executable, "-c", "pass"], os.environ.copy())
            fake_k32.CloseHandle.assert_called_once_with(1234)

    def test_run_in_job_terminates_child_when_resume_thread_fails(self):
        """_run_in_job terminates child and raises OSError if ResumeThread returns 0xFFFFFFFF."""
        fake_k32 = mock.MagicMock()
        fake_k32.CreateProcessW.return_value = 1
        fake_k32.AssignProcessToJobObject.return_value = 1
        fake_k32.ResumeThread.return_value = 0xFFFFFFFF
        with mock.patch.object(self.mod, "_setup_kernel32", return_value=fake_k32), \
             mock.patch.object(self.mod, "_create_kill_on_close_job", return_value=1234):
            with self.assertRaises(OSError):
                self.mod._run_in_job([sys.executable, "-c", "pass"], os.environ.copy())
            fake_k32.TerminateProcess.assert_called_once()
            fake_k32.WaitForSingleObject.assert_not_called()

    @unittest.skipUnless(os.name == "nt", "Windows-only Job Object L1 test")
    def test_run_in_job_propagates_nonzero_exit_code(self):
        """H1: Child exit code 42 propagates cleanly instead of being masked as 0."""
        env = os.environ.copy()
        rc = self.mod._run_in_job([sys.executable, "-c", "import sys; sys.exit(42)"], env)
        self.assertEqual(rc, 42)

    @unittest.skipUnless(os.name == "nt", "Windows-only Job Object L1 test")
    def test_run_in_job_kills_grandchild_when_launcher_terminated(self):
        """Killing launcher closes Job Object handle and atomically kills child + grandchild."""
        with tempfile.TemporaryDirectory() as td:
            pid_file = os.path.join(td, "grandchild.pid")
            child_code = (
                "import subprocess, sys, time; "
                "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)']); "
                f"open({pid_file!r}, 'w').write(str(p.pid)); "
                "time.sleep(60)"
            )
            harness_code = (
                f"import importlib.machinery, importlib.util, os, sys; "
                f"l = importlib.machinery.SourceFileLoader('rs', {LAUNCHER_PATH!r}); "
                f"s = importlib.util.spec_from_loader(l.name, l); "
                f"m = importlib.util.module_from_spec(s); l.exec_module(m); "
                f"sys.exit(m._run_in_job([sys.executable, '-c', {child_code!r}], os.environ.copy()))"
            )
            launcher_proc = subprocess.Popen([sys.executable, "-c", harness_code])
            try:
                deadline = time.monotonic() + 10.0
                while time.monotonic() < deadline and not os.path.exists(pid_file):
                    time.sleep(0.1)
                self.assertTrue(os.path.exists(pid_file), "grandchild did not write pid file")
                with open(pid_file, "r", encoding="utf-8") as fh:
                    gc_pid = int(fh.read().strip())
                launcher_proc.terminate()
                launcher_proc.wait(timeout=5)
                time.sleep(0.5)
                # Verify grandchild PID is no longer alive.
                check = subprocess.run(
                    ["tasklist", "/FI", f"PID eq {gc_pid}", "/NH"],
                    capture_output=True, text=True, errors="replace", timeout=5,
                )
                self.assertNotIn(str(gc_pid), check.stdout)
            finally:
                if launcher_proc.poll() is None:
                    launcher_proc.kill()
                    launcher_proc.wait(timeout=5)


if __name__ == "__main__":
    unittest.main()
