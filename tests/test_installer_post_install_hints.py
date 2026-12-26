#!/usr/bin/env python3
"""Tests for cross-OS installer post-install connection hints (stdlib-only, Python 3.9+)."""

import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
REGISTRY_SCRIPT = ROOT / "src" / "registry.py"
REGISTRY_PKG_DIR = ROOT / "src" / "registry_pkg"
COMMON_PKG_DIR = ROOT / "src" / "common"
SYSTEMD_INSTALLER = ROOT / "deploy" / "systemd" / "install.sh"
LAUNCHD_INSTALLER = ROOT / "deploy" / "launchd" / "install.sh"
WINDOWS_INSTALLER = ROOT / "deploy" / "windows" / "install-tasks.ps1"

ALL_INSTALLERS = (
    ("systemd", SYSTEMD_INSTALLER),
    ("launchd", LAUNCHD_INSTALLER),
    ("windows", WINDOWS_INSTALLER),
)

SECRET_NAMES = ("owner_code", "bridge_token", "master_bearer")


def _write_file(path, content="x = 1\n"):
    path = pathlib.Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _extract_next_steps_section(text):
    """Return the portion of an installer script starting from the 'Next Steps:' header."""
    idx = text.find("Next Steps:")
    if idx == -1:
        return ""
    return text[idx:]


class InstallerSyntaxTests(unittest.TestCase):
    @unittest.skipIf(os.name == "nt" or shutil.which("bash") is None, "Requires POSIX bash")
    def test_posix_installers_pass_bash_syntax_check(self):
        """bash -n succeeds on deploy/systemd/install.sh and deploy/launchd/install.sh."""
        res = subprocess.run(
            ["bash", "-n", str(SYSTEMD_INSTALLER), str(LAUNCHD_INSTALLER)],
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(res.returncode, 0, f"bash -n failed:\n{res.stderr}")

    @unittest.skipUnless(os.name == "nt", "Windows PowerShell parser check")
    def test_windows_installer_passes_powershell_syntax_check(self):
        """PowerShell language parser succeeds on deploy/windows/install-tasks.ps1."""
        ps_cmd = (
            "$ErrorActionPreference = 'Stop'; "
            "$tokens = $null; $errors = $null; "
            f"[System.Management.Automation.Language.Parser]::ParseFile('{WINDOWS_INSTALLER}', [ref]$tokens, [ref]$errors) | Out-Null; "
            "if ($errors.Count -gt 0) { $errors | ForEach-Object { Write-Error $_.Message }; exit 1 }"
        )
        res = subprocess.run(
            ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(res.returncode, 0, f"PowerShell syntax check failed:\n{res.stdout}\n{res.stderr}")


class InstallerHintsStaticTests(unittest.TestCase):
    def test_all_installers_include_required_next_steps_hints(self):
        """All three OS installers include Tailscale Funnel, /mcp URL, Admin GUI owner_code path, and registry.py snippets."""
        for label, path in ALL_INSTALLERS:
            with self.subTest(installer=label):
                text = path.read_text(encoding="utf-8")
                next_steps = _extract_next_steps_section(text)
                self.assertTrue(
                    next_steps,
                    f"{path.name} is missing a 'Next Steps:' section",
                )
                self.assertIn("tailscale funnel --bg", next_steps)
                self.assertRegex(next_steps, r"https://[^\s\"']+/mcp")
                self.assertIn("http://127.0.0.1:", next_steps)
                self.assertIn("owner_code", next_steps)
                self.assertIn("snippets", next_steps)
                self.assertTrue(
                    "registry.py" in text and ("registry.py" in next_steps or "$RegistryScript" in next_steps),
                    f"{path.name} Next Steps section must reference registry.py snippets",
                )

    def test_next_steps_never_reads_or_prints_secret_contents(self):
        """None of the installers cat/Get-Content/read owner_code, bridge_token, or master_bearer in Next Steps."""
        forbidden_read_patterns = [
            re.compile(r"\b(cat|head|tail|more|less|sed|awk)\b[^\n]*(owner_code|bridge_token|master_bearer|OWNER_CODE_FILE)", re.IGNORECASE),
            re.compile(r"\$\(\s*<[^\)]*(owner_code|bridge_token|master_bearer|OWNER_CODE_FILE)", re.IGNORECASE),
            re.compile(r"\b(Get-Content|gc|type|ReadAllText|ReadAllLines)\b[^\n]*(owner_code|bridge_token|master_bearer|OwnerCodeFile)", re.IGNORECASE),
        ]
        for label, path in ALL_INSTALLERS:
            with self.subTest(installer=label):
                text = path.read_text(encoding="utf-8")
                next_steps = _extract_next_steps_section(text)
                self.assertTrue(next_steps, f"{path.name} is missing a 'Next Steps:' section")
                for secret in ("bridge_token", "master_bearer"):
                    self.assertNotIn(
                        secret,
                        next_steps,
                        f"{path.name} Next Steps should not reference {secret}",
                    )
                for pat in forbidden_read_patterns:
                    self.assertIsNone(
                        pat.search(next_steps),
                        f"{path.name} Next Steps must not read/dump secret file contents (matched {pat.pattern})",
                    )


class HintedSnippetsCliExecutionTests(unittest.TestCase):
    def test_registry_snippets_cli_executes_successfully_and_never_leaks_secrets(self):
        """Executing the hinted `registry.py snippets` command succeeds cross-platform without leaking secrets."""
        with tempfile.TemporaryDirectory() as td:
            conf_dir = pathlib.Path(td) / "conf"
            conf_dir.mkdir()
            sentinel_secrets = {
                "owner_code": "SENTINEL_OWNER_CODE_CLI_SECRET_XYZ",
                "bridge_token": "SENTINEL_BRIDGE_TOKEN_CLI_SECRET_ABC",
                "master_bearer": "SENTINEL_MASTER_BEARER_CLI_SECRET_123",
            }
            for fname, val in sentinel_secrets.items():
                _write_file(conf_dir / fname, val + "\n")
            _write_file(
                conf_dir / "env",
                "MCP_PUBLIC_HOST=my-host.tailnet.ts.net\n"
                "MCP_PROXY_PORT=8120\n"
                "BRIDGE_TOKEN=SENTINEL_ENV_BRIDGE_SECRET_999\n",
            )

            env = os.environ.copy()
            env["MCP_PROXY_CONF"] = str(conf_dir)
            for key in ("MCP_REGISTRY_FILE", "MCP_PUBLIC_HOST", "MCP_PUBLIC_BASE_DOMAIN", "MCP_PROXY_PORT"):
                env.pop(key, None)

            res = subprocess.run(
                [sys.executable, str(REGISTRY_SCRIPT), "snippets"],
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(
                res.returncode,
                0,
                f"registry.py snippets failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}",
            )
            self.assertIn("https://my-host.tailnet.ts.net/mcp/default", res.stdout)
            self.assertIn("https://my-host.tailnet.ts.net/mcp", res.stdout)
            self.assertIn("Gemini Web & ChatGPT", res.stdout)
            self.assertIn("Claude Desktop", res.stdout)
            self.assertIn("Cursor", res.stdout)
            combined = res.stdout + "\n" + res.stderr
            for name, val in sentinel_secrets.items():
                self.assertNotIn(val, combined, f"Secret {name} leaked into registry.py snippets output")
            self.assertNotIn("SENTINEL_ENV_BRIDGE_SECRET_999", combined)

            res_json = subprocess.run(
                [sys.executable, str(REGISTRY_SCRIPT), "snippets", "--json"],
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(
                res_json.returncode,
                0,
                f"registry.py snippets --json failed:\nSTDOUT:\n{res_json.stdout}\nSTDERR:\n{res_json.stderr}",
            )
            payload = json.loads(res_json.stdout)
            self.assertEqual(payload["server_id"], "default")
            self.assertEqual(payload["public_url"], "https://my-host.tailnet.ts.net/mcp/default")
            self.assertEqual(payload["local_url"], "http://127.0.0.1:8120/mcp/default")
            self.assertEqual(payload["cli_command"], "python3 src/registry.py snippets default")


class PosixInstallerRuntimeHintsTests(unittest.TestCase):
    def _run_posix_installer_and_verify_snippets_cmd(
        self,
        installer_src,
        rel_deploy_path,
        *,
        expected_proxy_port,
        expected_admin_port,
        extra_args=None,
        env_file_content=None,
    ):
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            fake_repo = tmp / "repo"
            fake_home = tmp / "home"
            conf_dir = tmp / "conf"
            fake_home.mkdir()
            conf_dir.mkdir()

            dst_installer = fake_repo / rel_deploy_path
            dst_installer.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(installer_src, dst_installer)

            src_dir = fake_repo / "src"
            _write_file(src_dir / "bridge.py", "print('bridge')\n")
            _write_file(src_dir / "server.py", "print('server')\n")
            _write_file(src_dir / "admin.py", "print('admin')\n")
            # Copy the real registry.py, registry_pkg/, and common/ package so we can execute the hinted command
            shutil.copy2(REGISTRY_SCRIPT, src_dir / "registry.py")
            shutil.copytree(
                REGISTRY_PKG_DIR,
                src_dir / "registry_pkg",
                ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo"),
            )
            shutil.copytree(
                COMMON_PKG_DIR,
                src_dir / "common",
                ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo"),
            )

            # Pre-populate synthetic secrets that must NEVER appear in installer or snippets output
            sentinel_secrets = {
                "owner_code": "SENTINEL_OWNER_CODE_9B_SECRET_XYZ",
                "bridge_token": "SENTINEL_BRIDGE_TOKEN_9B_SECRET_ABC",
                "master_bearer": "SENTINEL_MASTER_BEARER_9B_SECRET_123",
            }
            for fname, val in sentinel_secrets.items():
                _write_file(conf_dir / fname, val + "\n")
            if env_file_content:
                _write_file(conf_dir / "env", env_file_content)

            env = os.environ.copy()
            env["HOME"] = str(fake_home)
            env["MCP_CHILD_CMD"] = "python3 -c pass"

            cmd = ["bash", str(dst_installer), "--no-start", "--conf-dir", str(conf_dir)]
            if extra_args:
                cmd.extend(extra_args)
            cmd.append("my-host.tailnet.ts.net")

            res = subprocess.run(
                cmd,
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

            service_dir = fake_home / "services" / "mcp-auth-proxy"
            installed_registry = service_dir / "registry.py"
            self.assertIn("Next Steps:", res.stdout)
            self.assertIn(f"tailscale funnel --bg {expected_proxy_port}", res.stdout)
            self.assertIn("https://my-host.tailnet.ts.net/mcp", res.stdout)
            self.assertIn(f"http://127.0.0.1:{expected_admin_port}", res.stdout)
            self.assertIn(str(conf_dir / "owner_code"), res.stdout)
            self.assertIn(f'"{installed_registry}" snippets --conf-dir', res.stdout)
            self.assertIn(str(conf_dir), res.stdout)

            combined = res.stdout + "\n" + res.stderr
            for name, val in sentinel_secrets.items():
                self.assertNotIn(val, combined, f"Secret {name} leaked into installer output")

            # Actually execute the hinted `registry.py snippets` command from the installed service dir
            snippets_env = os.environ.copy()
            snippets_env["HOME"] = str(fake_home)
            snippets_env["MCP_PROXY_CONF"] = str(conf_dir)
            for key in ("MCP_REGISTRY_FILE", "MCP_PUBLIC_HOST", "MCP_PUBLIC_BASE_DOMAIN", "MCP_PROXY_PORT"):
                snippets_env.pop(key, None)

            snip_res = subprocess.run(
                [sys.executable, str(installed_registry), "snippets"],
                env=snippets_env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(
                snip_res.returncode,
                0,
                f"Installed registry.py snippets failed:\nSTDOUT:\n{snip_res.stdout}\nSTDERR:\n{snip_res.stderr}",
            )
            self.assertIn("https://my-host.tailnet.ts.net/mcp/default", snip_res.stdout)
            self.assertIn("https://my-host.tailnet.ts.net/mcp", snip_res.stdout)
            self.assertIn("Gemini Web & ChatGPT", snip_res.stdout)
            snip_combined = snip_res.stdout + "\n" + snip_res.stderr
            for name, val in sentinel_secrets.items():
                self.assertNotIn(val, snip_combined, f"Secret {name} leaked into snippets output")

    @unittest.skipIf(os.name == "nt" or shutil.which("bash") is None, "Requires POSIX bash")
    def test_systemd_installer_prints_next_steps_with_custom_ports_and_no_secret_leak(self):
        self._run_posix_installer_and_verify_snippets_cmd(
            SYSTEMD_INSTALLER,
            pathlib.Path("deploy/systemd/install.sh"),
            expected_proxy_port=9020,
            expected_admin_port=9030,
            extra_args=["--proxy-port", "9020", "--admin-port", "9030"],
        )

    @unittest.skipIf(os.name == "nt" or shutil.which("bash") is None, "Requires POSIX bash")
    def test_launchd_installer_prints_next_steps_with_env_ports_and_no_secret_leak(self):
        self._run_posix_installer_and_verify_snippets_cmd(
            LAUNCHD_INSTALLER,
            pathlib.Path("deploy/launchd/install.sh"),
            expected_proxy_port=8120,
            expected_admin_port=8130,
            env_file_content="MCP_PROXY_PORT=8120\nMCP_ADMIN_PORT=8130\n",
        )


if __name__ == "__main__":
    unittest.main()
