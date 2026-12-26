#!/usr/bin/env python3
"""Packaging, installer sync, and CI AST dependency gate tests (stdlib-only)."""

import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
CI_WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"
LAUNCHD_INSTALLER = ROOT / "deploy" / "launchd" / "install.sh"
SYSTEMD_INSTALLER = ROOT / "deploy" / "systemd" / "install.sh"
WINDOWS_INSTALLER = ROOT / "deploy" / "windows" / "install-tasks.ps1"


def _extract_ci_ast_scripts():
    """Extract all inline Python AST check scripts from .github/workflows/ci.yml."""
    text = CI_WORKFLOW.read_text(encoding="utf-8")
    pattern = re.compile(
        r"Zero third-party dependencies check \(src/ and deploy/\).*?"
        r"python - <<'PY'\n(.*?)\n\s*PY\b",
        re.DOTALL,
    )
    scripts = [textwrap.dedent(m.group(1)) for m in pattern.finditer(text)]
    return scripts


def _write_file(path, content="x = 1\n"):
    path = pathlib.Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


class CiAstCheckTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scripts = _extract_ci_ast_scripts()

    def test_both_ci_ast_checks_present_and_macos_not_enabled(self):
        """Both Python 3.9 and Python 3.12 AST checks exist; macos-latest stays disabled."""
        self.assertEqual(
            len(self.scripts),
            2,
            f"Expected 2 CI AST check scripts (py39 + py312), found {len(self.scripts)}",
        )
        self.assertEqual(
            self.scripts[0],
            self.scripts[1],
            "unit-py39 and e2e CI AST check scripts should be identical and Python 3.9+ compatible",
        )
        ci_text = CI_WORKFLOW.read_text(encoding="utf-8")
        # Ensure macos-latest is not present in any non-comment matrix os line.
        for line in ci_text.splitlines():
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            self.assertNotIn("macos-latest", stripped)

    def test_ci_ast_checks_support_python39_without_stdlib_module_names(self):
        """Both CI AST checks work when sys.stdlib_module_names is absent (Python 3.9)."""
        py39_shim = (
            "import sys\n"
            "if hasattr(sys, 'stdlib_module_names'):\n"
            "    delattr(sys, 'stdlib_module_names')\n"
        )
        for idx, script in enumerate(self.scripts):
            res = subprocess.run(
                [sys.executable, "-c", py39_shim + script],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(
                res.returncode,
                0,
                f"CI AST check #{idx} failed in Python 3.9 fallback mode:\n"
                f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}",
            )

        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            _write_file(base / "src" / "server.py", "import requests\n")
            for idx, script in enumerate(self.scripts):
                res = subprocess.run(
                    [sys.executable, "-c", py39_shim + script],
                    cwd=str(base),
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                self.assertNotEqual(
                    res.returncode,
                    0,
                    f"CI AST check #{idx} accepted third-party import in Python 3.9 fallback mode",
                )
                self.assertIn("requests", res.stderr)

    def test_ci_ast_checks_pass_on_real_repo(self):
        """Both CI AST checks succeed on the actual repository tree."""
        for idx, script in enumerate(self.scripts):
            res = subprocess.run(
                [sys.executable, "-c", script],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(
                res.returncode,
                0,
                f"CI AST check #{idx} failed on repo:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}",
            )

    def test_ci_ast_checks_accept_src_subpackages_and_relative_imports(self):
        """AST checks accept regular subpackages, namespace subpackages, and relative imports."""
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            _write_file(
                base / "src" / "server.py",
                "import json\n"
                "import proxy.oauth\n"
                "from proxy.oauth import helper\n"
                "from common import utils\n"
                "from common.nested import deep\n",
            )
            _write_file(base / "src" / "proxy" / "__init__.py", "")
            _write_file(base / "src" / "proxy" / "oauth.py", "def helper():\n    return 1\n")
            _write_file(
                base / "src" / "proxy" / "handler.py",
                "from . import oauth\nfrom ..common import utils\n",
            )
            # Namespace-style subpackage (no __init__.py, contains .py files)
            _write_file(base / "src" / "common" / "utils.py", "VAL = 42\n")
            _write_file(base / "src" / "common" / "nested" / "deep.py", "DEEP = True\n")
            _write_file(base / "src" / "admin_static" / "index.html", "<html></html>\n")

            for idx, script in enumerate(self.scripts):
                res = subprocess.run(
                    [sys.executable, "-c", script],
                    cwd=str(base),
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                self.assertEqual(
                    res.returncode,
                    0,
                    f"CI AST check #{idx} rejected valid subpackage imports:\n{res.stderr}",
                )

    def test_ci_ast_checks_reject_third_party_imports(self):
        """AST checks reject unknown third-party imports (import and from ... import)."""
        cases = [
            ("import requests\n", "requests"),
            ("from flask import Flask\n", "flask"),
            ("import httpx.Client\n", "httpx"),
        ]
        for code, mod in cases:
            with tempfile.TemporaryDirectory() as td:
                base = pathlib.Path(td)
                _write_file(base / "src" / "server.py", code)
                _write_file(base / "src" / "proxy" / "__init__.py", "")
                for idx, script in enumerate(self.scripts):
                    res = subprocess.run(
                        [sys.executable, "-c", script],
                        cwd=str(base),
                        capture_output=True,
                        text=True,
                        timeout=30,
                    )
                    self.assertNotEqual(
                        res.returncode,
                        0,
                        f"CI AST check #{idx} unexpectedly accepted third-party '{mod}'",
                    )
                    self.assertIn(mod, res.stderr)

    def test_ci_ast_checks_reject_non_python_dirs_and_nested_module_shadowing(self):
        """Non-Python dirs (admin_static) and nested module names are not top-level local modules."""
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            _write_file(base / "src" / "admin_static" / "app.js", "console.log('hi');\n")
            _write_file(base / "src" / "server.py", "import admin_static\n")
            for idx, script in enumerate(self.scripts):
                res = subprocess.run(
                    [sys.executable, "-c", script],
                    cwd=str(base),
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                self.assertNotEqual(
                    res.returncode,
                    0,
                    f"CI AST check #{idx} unexpectedly accepted non-Python dir 'admin_static'",
                )

        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            _write_file(base / "src" / "proxy" / "__init__.py", "")
            _write_file(base / "src" / "proxy" / "requests.py", "X = 1\n")
            _write_file(base / "src" / "server.py", "import requests\n")
            for idx, script in enumerate(self.scripts):
                res = subprocess.run(
                    [sys.executable, "-c", script],
                    cwd=str(base),
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                self.assertNotEqual(
                    res.returncode,
                    0,
                    f"CI AST check #{idx} allowed nested module 'proxy/requests.py' to mask top-level 'requests'",
                )


class PosixInstallerSyncTests(unittest.TestCase):
    def _run_installer_sync_scenario(self, installer_src, rel_deploy_path):
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            fake_repo = tmp / "repo"
            fake_home = tmp / "home"
            conf_dir = tmp / "conf"
            fake_home.mkdir()
            conf_dir.mkdir()

            # Stage installer inside fake repo
            dst_installer = fake_repo / rel_deploy_path
            dst_installer.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(installer_src, dst_installer)

            # Populate synthetic src/ tree with nested subpackages, assets, and bytecode junk
            src_dir = fake_repo / "src"
            _write_file(src_dir / "bridge.py", "print('bridge')\n")
            _write_file(src_dir / "server.py", "import proxy.oauth\n")
            _write_file(src_dir / "admin.py", "print('admin')\n")
            _write_file(src_dir / "registry.py", "import registry_pkg\n")
            _write_file(src_dir / "doctor.py", "import doctor_pkg\n")
            _write_file(src_dir / "proxy" / "__init__.py", "")
            _write_file(src_dir / "proxy" / "oauth.py", "TOKEN = 'v2'\n")
            _write_file(src_dir / "proxy" / "nested" / "deep.py", "OK = True\n")
            _write_file(src_dir / "registry_pkg" / "__init__.py", "")
            _write_file(src_dir / "registry_pkg" / "models.py", "OK = True\n")
            _write_file(src_dir / "doctor_pkg" / "__init__.py", "")
            _write_file(src_dir / "doctor_pkg" / "probes.py", "OK = True\n")
            _write_file(src_dir / "proxy" / "__pycache__" / "oauth.cpython-312.pyc", "junk")
            _write_file(src_dir / "proxy" / "temp.pyo", "junk")
            _write_file(src_dir / "__pycache__" / "server.cpython-312.pyc", "junk")
            _write_file(src_dir / "admin_static" / "index.html", "<h1>Admin</h1>\n")
            _write_file(src_dir / "admin_static" / "sub" / "app.js", "console.log(1);\n")

            # Pre-populate existing user config & secrets in conf_dir
            _write_file(conf_dir / "mcp_servers.json", '{"servers": {"demo": {"command": "python3"}}}\n')
            _write_file(conf_dir / "secret.key", "super-secret-value\n")
            _write_file(conf_dir / "env", "CUSTOM_USER_VAR=preserve_me\nMCP_PUBLIC_HOST=old.example.ts.net\n")

            # Pre-populate stale files, stale subpackage, stale bytecode, and shadowing module in SERVICE_DIR
            service_dir = fake_home / "services" / "mcp-auth-proxy"
            _write_file(service_dir / "stale_module.py", "STALE = True\n")
            _write_file(service_dir / "proxy.py", "SHADOW = True\n")
            _write_file(service_dir / "removed_pkg" / "__init__.py", "")
            _write_file(service_dir / "removed_pkg" / "old.py", "OLD = True\n")
            _write_file(service_dir / "__pycache__" / "stale_module.cpython-312.pyc", "junk")
            _write_file(service_dir / "admin_static" / "deleted.css", "body {}\n")

            env = os.environ.copy()
            env["HOME"] = str(fake_home)
            env["MCP_CHILD_CMD"] = "python3 -c pass"

            res = subprocess.run(
                ["bash", str(dst_installer), "--no-start", "--conf-dir", str(conf_dir), "new.example.ts.net"],
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(
                res.returncode,
                0,
                f"Installer {rel_deploy_path} failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}",
            )

            # Verify nested subpackages and assets were copied
            self.assertTrue((service_dir / "bridge.py").is_file())
            self.assertTrue((service_dir / "server.py").is_file())
            self.assertTrue((service_dir / "proxy" / "__init__.py").is_file())
            self.assertEqual((service_dir / "proxy" / "oauth.py").read_text(encoding="utf-8"), "TOKEN = 'v2'\n")
            self.assertTrue((service_dir / "proxy" / "nested" / "deep.py").is_file())
            self.assertTrue((service_dir / "registry.py").is_file())
            self.assertTrue((service_dir / "registry_pkg" / "__init__.py").is_file())
            self.assertTrue((service_dir / "registry_pkg" / "models.py").is_file())
            self.assertTrue((service_dir / "doctor.py").is_file())
            self.assertTrue((service_dir / "doctor_pkg" / "__init__.py").is_file())
            self.assertTrue((service_dir / "doctor_pkg" / "probes.py").is_file())
            self.assertTrue((service_dir / "admin_static" / "index.html").is_file())
            self.assertTrue((service_dir / "admin_static" / "sub" / "app.js").is_file())

            # Verify no __pycache__ or .pyc/.pyo exists anywhere in service_dir
            for p in service_dir.rglob("*"):
                self.assertNotEqual(p.name, "__pycache__", f"Unexpected __pycache__ in {p}")
                self.assertFalse(p.name.lower().endswith((".pyc", ".pyo")), f"Unexpected bytecode file {p}")

            # Verify stale modules, removed subpackages, shadowing file, and removed assets are gone
            self.assertFalse((service_dir / "stale_module.py").exists())
            self.assertFalse((service_dir / "proxy.py").exists())
            self.assertFalse((service_dir / "removed_pkg").exists())
            self.assertFalse((service_dir / "admin_static" / "deleted.css").exists())

            # Verify conf_dir user configuration and secrets are preserved
            self.assertEqual(
                (conf_dir / "mcp_servers.json").read_text(encoding="utf-8"),
                '{"servers": {"demo": {"command": "python3"}}}\n',
            )
            self.assertEqual((conf_dir / "secret.key").read_text(encoding="utf-8"), "super-secret-value\n")
            env_text = (conf_dir / "env").read_text(encoding="utf-8")
            self.assertIn("CUSTOM_USER_VAR=preserve_me", env_text)
            self.assertIn("MCP_PUBLIC_HOST=new.example.ts.net", env_text)

    @unittest.skipIf(os.name == "nt", "POSIX bash installer test")
    def test_launchd_installer_recursive_sync_and_upgrade_cleanup(self):
        """macOS launchd installer recursively syncs src/, excludes bytecode, cleans stale files, preserves conf."""
        self._run_installer_sync_scenario(LAUNCHD_INSTALLER, pathlib.Path("deploy/launchd/install.sh"))

    @unittest.skipIf(os.name == "nt", "POSIX bash installer test")
    def test_systemd_installer_recursive_sync_and_upgrade_cleanup(self):
        """Linux systemd installer recursively syncs src/, excludes bytecode, cleans stale files, preserves conf."""
        self._run_installer_sync_scenario(SYSTEMD_INSTALLER, pathlib.Path("deploy/systemd/install.sh"))

    @unittest.skipIf(os.name == "nt", "POSIX shell syntax test")
    def test_posix_installers_pass_bash_syntax_check(self):
        """bash -n succeeds on launchd and systemd install scripts."""
        res = subprocess.run(
            ["bash", "-n", str(LAUNCHD_INSTALLER), str(SYSTEMD_INSTALLER)],
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(res.returncode, 0, f"bash -n failed:\n{res.stderr}")


class WindowsInstallerAndCiStagingTests(unittest.TestCase):
    def test_windows_installer_uses_recursive_sync_and_preserves_launchers(self):
        """Windows installer recursively syncs src/, excludes bytecode, keeps launchers & process matching."""
        text = WINDOWS_INSTALLER.read_text(encoding="utf-8")
        self.assertIn("function Sync-SrcTree", text)
        self.assertIn("__pycache__", text)
        self.assertIn(".pyc", text)
        self.assertIn(".pyo", text)
        self.assertNotIn('@("bridge.py", "server.py", "registry.py"', text)
        self.assertIn('PreserveFiles @("run-service.pyw", "start-bridge.ps1", "start-proxy.ps1", "start-admin.ps1")', text)
        self.assertIn(
            r'run-service\.pyw|bridge\.py|server\.py|admin\.py|start-(bridge|proxy|admin)\.ps1|run-hidden\.vbs',
            text,
        )

    def test_ci_windows_smoke_test_stages_full_src_tree(self):
        """Windows CI smoke test recursively stages src/ excluding __pycache__ and bytecode."""
        text = CI_WORKFLOW.read_text(encoding="utf-8")
        self.assertNotIn('Copy-Item -Force src\\bridge.py', text)
        self.assertNotIn('Copy-Item -Force src\\server.py', text)
        self.assertIn('Get-ChildItem -LiteralPath $SrcRoot -Recurse -Force', text)
        self.assertIn("if ($parts -contains '__pycache__') { continue }", text)
        self.assertIn("elseif ($item.Extension -notin @('.pyc', '.pyo'))", text)

    @unittest.skipUnless(os.name == "nt", "Windows PowerShell Sync-SrcTree execution test")
    def test_windows_sync_src_tree_execution(self):
        """Execute Sync-SrcTree from install-tasks.ps1 via PowerShell on Windows."""
        ps_text = WINDOWS_INSTALLER.read_text(encoding="utf-8")
        match = re.search(r"(function Sync-SrcTree \{.*?\n\})\n", ps_text, re.DOTALL)
        self.assertIsNotNone(match, "Could not locate Sync-SrcTree function in install-tasks.ps1")
        func_def = match.group(1)

        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            src_dir = tmp / "src"
            dst_dir = tmp / "service"
            _write_file(src_dir / "bridge.py", "print('bridge')\n")
            _write_file(src_dir / "proxy" / "__init__.py", "")
            _write_file(src_dir / "proxy" / "oauth.py", "OK = 1\n")
            _write_file(src_dir / "proxy" / "__pycache__" / "oauth.cpython-312.pyc", "junk")
            _write_file(src_dir / "stale.pyo", "junk")
            _write_file(src_dir / "admin_static" / "index.html", "<h1>ok</h1>\n")

            _write_file(dst_dir / "run-service.pyw", "# launcher\n")
            _write_file(dst_dir / "start-bridge.ps1", "# bridge\n")
            _write_file(dst_dir / "start-proxy.ps1", "# proxy\n")
            _write_file(dst_dir / "obsolete.py", "OLD = 1\n")
            _write_file(dst_dir / "proxy.py", "SHADOW = 1\n")
            _write_file(dst_dir / "old_pkg" / "__init__.py", "")
            _write_file(dst_dir / "__pycache__" / "obsolete.cpython-312.pyc", "junk")

            ps_script = (
                "$ErrorActionPreference = 'Stop'\n"
                + func_def
                + "\n"
                + f"Sync-SrcTree -SourceDir '{src_dir}' -DestinationDir '{dst_dir}' "
                + "-PreserveFiles @('run-service.pyw', 'start-bridge.ps1', 'start-proxy.ps1')\n"
            )
            res = subprocess.run(
                ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_script],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(res.returncode, 0, f"Sync-SrcTree failed:\n{res.stdout}\n{res.stderr}")

            self.assertTrue((dst_dir / "bridge.py").is_file())
            self.assertTrue((dst_dir / "proxy" / "__init__.py").is_file())
            self.assertTrue((dst_dir / "proxy" / "oauth.py").is_file())
            self.assertTrue((dst_dir / "admin_static" / "index.html").is_file())
            self.assertTrue((dst_dir / "run-service.pyw").is_file())
            self.assertTrue((dst_dir / "start-bridge.ps1").is_file())
            self.assertTrue((dst_dir / "start-proxy.ps1").is_file())
            self.assertFalse((dst_dir / "obsolete.py").exists())
            self.assertFalse((dst_dir / "proxy.py").exists())
            self.assertFalse((dst_dir / "old_pkg").exists())
            for p in dst_dir.rglob("*"):
                self.assertNotEqual(p.name, "__pycache__")
                self.assertFalse(p.name.lower().endswith((".pyc", ".pyo")))

    def test_repo_src_contains_expected_subpackages(self):
        """Repository src/ layout includes all expected modular subpackages with __init__.py."""
        expected_packages = (
            "admin_pkg",
            "bridge_pkg",
            "common",
            "doctor_pkg",
            "proxy",
            "registry_pkg",
        )
        for pkg in expected_packages:
            pkg_dir = ROOT / "src" / pkg
            self.assertTrue(pkg_dir.is_dir(), f"Missing expected subpackage directory: {pkg_dir}")
            self.assertTrue(
                (pkg_dir / "__init__.py").is_file(),
                f"Missing __init__.py in subpackage: {pkg_dir}",
            )


if __name__ == "__main__":
    unittest.main()
