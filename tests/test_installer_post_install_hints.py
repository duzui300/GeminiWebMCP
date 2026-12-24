#!/usr/bin/env python3
"""Tests for cross-OS installer post-install connection hints (stdlib-only, Python 3.9+)."""

import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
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


class PosixInstallerRuntimeHintsTests(unittest.TestCase):
    def _run_posix_installer(self, installer_src, rel_deploy_path, extra_args=None, env_file_content=None):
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
            _write_file(src_dir / "registry.py", "print('registry')\n")

            # Pre-populate synthetic secrets that must NEVER appear in installer output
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
            return res.stdout, res.stderr, conf_dir, fake_home / "services" / "mcp-auth-proxy", sentinel_secrets

    @unittest.skipIf(os.name == "nt" or shutil.which("bash") is None, "Requires POSIX bash")
    def test_systemd_installer_prints_next_steps_with_custom_ports_and_no_secret_leak(self):
        stdout, stderr, conf_dir, service_dir, secrets = self._run_posix_installer(
            SYSTEMD_INSTALLER,
            pathlib.Path("deploy/systemd/install.sh"),
            extra_args=["--proxy-port", "9020", "--admin-port", "9030"],
        )
        self.assertIn("Next Steps:", stdout)
        self.assertIn("tailscale funnel --bg 9020", stdout)
        self.assertIn("https://my-host.tailnet.ts.net/mcp", stdout)
        self.assertIn("http://127.0.0.1:9030", stdout)
        self.assertIn(str(conf_dir / "owner_code"), stdout)
        self.assertIn(f'"{service_dir / "registry.py"}" snippets', stdout)

        combined = stdout + "\n" + stderr
        for name, val in secrets.items():
            self.assertNotIn(val, combined, f"Secret {name} leaked into systemd installer output")

    @unittest.skipIf(os.name == "nt" or shutil.which("bash") is None, "Requires POSIX bash")
    def test_launchd_installer_prints_next_steps_with_env_ports_and_no_secret_leak(self):
        stdout, stderr, conf_dir, service_dir, secrets = self._run_posix_installer(
            LAUNCHD_INSTALLER,
            pathlib.Path("deploy/launchd/install.sh"),
            env_file_content="MCP_PROXY_PORT=8120\nMCP_ADMIN_PORT=8130\n",
        )
        self.assertIn("Next Steps:", stdout)
        self.assertIn("tailscale funnel --bg 8120", stdout)
        self.assertIn("https://my-host.tailnet.ts.net/mcp", stdout)
        self.assertIn("http://127.0.0.1:8130", stdout)
        self.assertIn(str(conf_dir / "owner_code"), stdout)
        self.assertIn(f'"{service_dir / "registry.py"}" snippets', stdout)

        combined = stdout + "\n" + stderr
        for name, val in secrets.items():
            self.assertNotIn(val, combined, f"Secret {name} leaked into launchd installer output")


if __name__ == "__main__":
    unittest.main()
