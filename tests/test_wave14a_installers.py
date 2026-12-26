#!/usr/bin/env python3
"""Wave 14A installer hardening & cross-OS CLI parity tests (stdlib-only, Python 3.9+)."""

import os
import pathlib
import plistlib
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
LAUNCHD_INSTALLER = ROOT / "deploy" / "launchd" / "install.sh"
SYSTEMD_INSTALLER = ROOT / "deploy" / "systemd" / "install.sh"
WINDOWS_DIR = ROOT / "deploy" / "windows"
WINDOWS_INSTALLER = WINDOWS_DIR / "install-tasks.ps1"
WINDOWS_UNINSTALLER = WINDOWS_DIR / "uninstall-tasks.ps1"
WINDOWS_START_BRIDGE = WINDOWS_DIR / "start-bridge.ps1"
WINDOWS_START_PROXY = WINDOWS_DIR / "start-proxy.ps1"
WINDOWS_START_ADMIN = WINDOWS_DIR / "start-admin.ps1"


def _write_file(path, content="x = 1\n", mode=None):
    path = pathlib.Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    if mode is not None:
        os.chmod(path, mode)


def _stage_fake_repo(tmp_dir, installer_src, rel_deploy_path):
    fake_repo = tmp_dir / "repo"
    dst_installer = fake_repo / rel_deploy_path
    dst_installer.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(installer_src, dst_installer)
    src_dir = fake_repo / "src"
    _write_file(src_dir / "bridge.py", "print('bridge')\n")
    _write_file(src_dir / "server.py", "print('server')\n")
    _write_file(src_dir / "admin.py", "print('admin')\n")
    _write_file(src_dir / "registry.py", "print('registry')\n")
    return fake_repo, dst_installer


def _make_fake_node_bin(bin_dir, version_str):
    bin_dir = pathlib.Path(bin_dir)
    bin_dir.mkdir(parents=True, exist_ok=True)
    _write_file(
        bin_dir / "node",
        f"#!/bin/sh\necho '{version_str}'\n",
        mode=0o755,
    )
    _write_file(
        bin_dir / "npx",
        "#!/bin/sh\nexit 0\n",
        mode=0o755,
    )
    return bin_dir


@unittest.skipIf(os.name == "nt" or shutil.which("bash") is None, "Requires POSIX bash")
class LaunchdHardeningAndParityTests(unittest.TestCase):
    def test_launchd_atomic_0600_plists_tighten_preexisting_0644_and_unescape_env(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            _, installer = _stage_fake_repo(tmp, LAUNCHD_INSTALLER, "deploy/launchd/install.sh")
            fake_home = tmp / "home"
            conf_dir = tmp / "conf"
            agent_dir = fake_home / "Library" / "LaunchAgents"
            fake_home.mkdir()
            conf_dir.mkdir()
            agent_dir.mkdir(parents=True)

            # Pre-create world-readable 0644 plists to verify upgrade tightening
            plist_names = (
                "com.mcp.desktop-commander-bridge.plist",
                "com.mcp.auth-proxy.plist",
                "com.mcp.admin-gui.plist",
            )
            for name in plist_names:
                _write_file(agent_dir / name, "old-plist\n", mode=0o644)
                self.assertEqual(stat.S_IMODE((agent_dir / name).stat().st_mode), 0o644)

            # Double-quoted with escaped backslash & quote (tests single-pass) + single-quoted literal
            _write_file(
                conf_dir / "env",
                'ESCAPED_SECRET="a\\\\\\"b\\\\\\\\c"\n'
                "SINGLE_LITERAL='a\\\"b\\\\c'\n"
                'MCP_CHILD_CMD="python3 -c \\"print(\'ok\')\\""\n',
            )

            env = os.environ.copy()
            env["HOME"] = str(fake_home)
            env.pop("MCP_CHILD_CMD", None)
            env.pop("MCP_PROXY_CONF", None)

            res = subprocess.run(
                ["bash", str(installer), "--no-start", "--conf-dir", str(conf_dir), "mac.example.ts.net"],
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(res.returncode, 0, f"launchd install failed:\n{res.stdout}\n{res.stderr}")

            # Ensure no temp files left behind
            leftover_tmps = list(agent_dir.glob("*.tmp.*"))
            self.assertEqual(leftover_tmps, [])

            for name in plist_names:
                p = agent_dir / name
                self.assertEqual(
                    stat.S_IMODE(p.stat().st_mode),
                    0o600,
                    f"{name} should be tightened to 0600",
                )
                data = plistlib.loads(p.read_bytes())
                env_vars = data["EnvironmentVariables"]
                self.assertEqual(env_vars["ESCAPED_SECRET"], r'a\"b\\c')
                self.assertEqual(env_vars["SINGLE_LITERAL"], r'a\"b\\c')
                self.assertEqual(env_vars["MCP_CHILD_CMD"], "python3 -c \"print('ok')\"")

            # Verify Admin GUI plist has PATH propagated
            admin_data = plistlib.loads((agent_dir / "com.mcp.admin-gui.plist").read_bytes())
            self.assertIn("PATH", admin_data["EnvironmentVariables"])
            self.assertTrue(admin_data["EnvironmentVariables"]["PATH"])

    def test_launchd_cli_parity_flags_validation_and_hints(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            _, installer = _stage_fake_repo(tmp, LAUNCHD_INSTALLER, "deploy/launchd/install.sh")

            # --help lists all parity flags and exits 0
            help_res = subprocess.run(
                ["bash", str(installer), "--help"],
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(help_res.returncode, 0)
            help_text = help_res.stdout + help_res.stderr
            for flag in ("--bridge-port", "--proxy-port", "--admin-port", "--child-cmd", "--conf-dir", "--no-start"):
                self.assertIn(flag, help_text)

            # Port validation rejects 0, 65536, and non-numeric
            for bad_port in ("0", "65536", "abc"):
                bad_res = subprocess.run(
                    ["bash", str(installer), "--no-start", "--bridge-port", bad_port, "mac.example.ts.net"],
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertNotEqual(bad_res.returncode, 0, f"Expected failure for port {bad_port}")

            # Valid custom ports + --child-cmd + custom conf-dir with space
            fake_home = tmp / "home"
            custom_conf = tmp / "my conf dir"
            fake_home.mkdir()
            env = os.environ.copy()
            env["HOME"] = str(fake_home)
            env.pop("MCP_CHILD_CMD", None)
            env.pop("MCP_PROXY_CONF", None)

            res = subprocess.run(
                [
                    "bash",
                    str(installer),
                    "--no-start",
                    "--conf-dir",
                    str(custom_conf),
                    "--bridge-port",
                    "9110",
                    "--proxy-port",
                    "9120",
                    "--admin-port",
                    "9130",
                    "--child-cmd",
                    "python3 -c pass",
                    "mac.example.ts.net",
                ],
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(res.returncode, 0, f"launchd install failed:\n{res.stdout}\n{res.stderr}")

            env_text = (custom_conf / "env").read_text(encoding="utf-8")
            self.assertIn("MCP_BRIDGE_PORT=9110", env_text)
            self.assertIn("MCP_UPSTREAM_PORT=9110", env_text)
            self.assertIn("MCP_PROXY_PORT=9120", env_text)
            self.assertIn("MCP_ADMIN_PORT=9130", env_text)
            self.assertIn('MCP_CHILD_CMD="python3 -c pass"', env_text)

            proxy_plist = plistlib.loads(
                (fake_home / "Library" / "LaunchAgents" / "com.mcp.auth-proxy.plist").read_bytes()
            )
            self.assertEqual(proxy_plist["EnvironmentVariables"]["MCP_UPSTREAM_PORT"], "9110")
            self.assertEqual(proxy_plist["EnvironmentVariables"]["MCP_PROXY_PORT"], "9120")

            # Step 4 hint includes properly quoted --conf-dir for custom dir
            expected_quoted = shlex.quote(str(custom_conf))
            self.assertIn(f"snippets --conf-dir {expected_quoted}", res.stdout)

            # Default conf dir omits --conf-dir from step 4 hint
            res_default = subprocess.run(
                [
                    "bash",
                    str(installer),
                    "--no-start",
                    "--child-cmd",
                    "python3 -c pass",
                    "mac.example.ts.net",
                ],
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(res_default.returncode, 0, f"launchd default install failed:\n{res_default.stderr}")
            self.assertNotIn("snippets --conf-dir", res_default.stdout)


def _isolate_global_node_dirs(installer_path, fake_std_dir):
    """Replace hardcoded host Homebrew/usr-local lookup dirs in a staged installer copy.

    CI runners (e.g. GitHub Actions Ubuntu) and macOS hosts often preinstall Node 20+
    in /usr/local/bin or Homebrew directories, which would otherwise satisfy
    detect_node_dir() before the test's isolated nvm/fnm/volta fixtures are reached.
    """
    text = installer_path.read_text(encoding="utf-8")
    replaced = False
    for old_line in (
        "  for std_dir in /opt/homebrew/bin /usr/local/bin; do",
        "  for std_dir in /home/linuxbrew/.linuxbrew/bin /opt/homebrew/bin /usr/local/bin; do",
    ):
        if old_line in text:
            text = text.replace(old_line, f'  for std_dir in "{fake_std_dir}"; do', 1)
            replaced = True
    if not replaced:
        raise AssertionError(f"Expected standard Node dir loop not found in {installer_path}")
    installer_path.write_text(text, encoding="utf-8")


@unittest.skipIf(os.name == "nt" or shutil.which("bash") is None, "Requires POSIX bash")
class PosixNodeDetectionAndSemverTests(unittest.TestCase):
    def _run_node_detection_test(self, installer_src, rel_deploy_path, is_systemd):
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            _, installer = _stage_fake_repo(tmp, installer_src, rel_deploy_path)
            _isolate_global_node_dirs(installer, tmp / "empty_std_bin")
            fake_home = tmp / "home"
            conf_dir = tmp / "conf"
            fake_home.mkdir()
            conf_dir.mkdir()

            # Older Node v18 on PATH (must NOT short-circuit!)
            path_bin = _make_fake_node_bin(tmp / "path_bin", "v18.20.4")
            # nvm has v9.11.2 (lexicographically > v22.1.0!) and v20.2.0 and v22.1.0
            nvm_dir = tmp / "nvm"
            _make_fake_node_bin(nvm_dir / "versions" / "node" / "v9.11.2" / "bin", "v9.11.2")
            _make_fake_node_bin(nvm_dir / "versions" / "node" / "v20.2.0" / "bin", "v20.2.0")
            v22_bin = _make_fake_node_bin(nvm_dir / "versions" / "node" / "v22.1.0" / "bin", "v22.1.0")

            # Construct PATH with our fake v18 first, followed by python3/system dirs
            py_dir = os.path.dirname(sys.executable)
            env = os.environ.copy()
            env["HOME"] = str(fake_home)
            env["NVM_DIR"] = str(nvm_dir)
            env["FNM_DIR"] = str(tmp / "empty_fnm")
            env["VOLTA_HOME"] = str(tmp / "empty_volta")
            env["PATH"] = f"{path_bin}:{py_dir}:/usr/bin:/bin"
            env.pop("MCP_CHILD_CMD", None)
            env.pop("MCP_PROXY_CONF", None)

            res = subprocess.run(
                ["bash", str(installer), "--no-start", "--conf-dir", str(conf_dir), "node.example.ts.net"],
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(
                res.returncode,
                0,
                f"{rel_deploy_path} failed to select nvm v22.1.0 over PATH v18 & nvm v9.11.2:\n"
                f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}",
            )

            if is_systemd:
                unit_dir = fake_home / ".config" / "systemd" / "user"
                bridge_unit = (unit_dir / "gemini-web-mcp-bridge.service").read_text(encoding="utf-8")
                admin_unit = (unit_dir / "gemini-web-mcp-admin.service").read_text(encoding="utf-8")
                self.assertIn(f'Environment="PATH={v22_bin}:', bridge_unit)
                self.assertIn(f'Environment="PATH={v22_bin}:', admin_unit)
                # PATH must appear before EnvironmentFile in Admin unit
                self.assertLess(
                    admin_unit.index('Environment="PATH='),
                    admin_unit.index("EnvironmentFile="),
                )
            else:
                agent_dir = fake_home / "Library" / "LaunchAgents"
                bridge_plist = plistlib.loads(
                    (agent_dir / "com.mcp.desktop-commander-bridge.plist").read_bytes()
                )
                admin_plist = plistlib.loads(
                    (agent_dir / "com.mcp.admin-gui.plist").read_bytes()
                )
                self.assertTrue(bridge_plist["EnvironmentVariables"]["PATH"].startswith(f"{v22_bin}:"))
                self.assertTrue(admin_plist["EnvironmentVariables"]["PATH"].startswith(f"{v22_bin}:"))

    def test_launchd_skips_v18_on_path_and_sorts_nvm_semver(self):
        self._run_node_detection_test(LAUNCHD_INSTALLER, "deploy/launchd/install.sh", is_systemd=False)

    def test_systemd_skips_v18_on_path_and_sorts_nvm_semver(self):
        self._run_node_detection_test(SYSTEMD_INSTALLER, "deploy/systemd/install.sh", is_systemd=True)

    def test_posix_installers_report_exact_old_version_when_all_candidates_below_20(self):
        for installer_src, rel_path in (
            (LAUNCHD_INSTALLER, "deploy/launchd/install.sh"),
            (SYSTEMD_INSTALLER, "deploy/systemd/install.sh"),
        ):
            with self.subTest(installer=rel_path), tempfile.TemporaryDirectory() as td:
                tmp = pathlib.Path(td)
                _, installer = _stage_fake_repo(tmp, installer_src, rel_path)
                _isolate_global_node_dirs(installer, tmp / "empty_std_bin")
                fake_home = tmp / "home"
                conf_dir = tmp / "conf"
                fake_home.mkdir()
                conf_dir.mkdir()

                path_bin = _make_fake_node_bin(tmp / "old_node", "v18.19.0")
                py_dir = os.path.dirname(sys.executable)
                env = os.environ.copy()
                env["HOME"] = str(fake_home)
                env["NVM_DIR"] = str(tmp / "no_nvm")
                env["FNM_DIR"] = str(tmp / "no_fnm")
                env["VOLTA_HOME"] = str(tmp / "no_volta")
                env["PATH"] = f"{path_bin}:{py_dir}:/usr/bin:/bin"
                env.pop("MCP_CHILD_CMD", None)
                env.pop("MCP_PROXY_CONF", None)

                res = subprocess.run(
                    ["bash", str(installer), "--no-start", "--conf-dir", str(conf_dir), "old.example.ts.net"],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                self.assertNotEqual(res.returncode, 0)
                self.assertIn("v18.19.0", res.stderr)


@unittest.skipIf(os.name == "nt" or shutil.which("bash") is None, "Requires POSIX bash")
class SystemdHardeningAndQuotingTests(unittest.TestCase):
    def test_systemd_spaced_and_percent_conf_dir_quoting_and_no_new_privileges(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            _, installer = _stage_fake_repo(tmp, SYSTEMD_INSTALLER, "deploy/systemd/install.sh")
            fake_home = tmp / "home"
            fake_home.mkdir()
            conf_dir = tmp / "my conf 100%dir"
            conf_dir.mkdir()
            _write_file(
                conf_dir / "env",
                'MCP_CHILD_CMD="python3 -c \\"print(\'ok\')\\""\n'
                'MCP_PROXY_PORT="9220"\n',
            )

            env = os.environ.copy()
            env["HOME"] = str(fake_home)
            env.pop("MCP_CHILD_CMD", None)
            env.pop("MCP_PROXY_CONF", None)

            res = subprocess.run(
                ["bash", str(installer), "--no-start", "--conf-dir", str(conf_dir), "lin.example.ts.net"],
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(res.returncode, 0, f"systemd install failed:\n{res.stdout}\n{res.stderr}")

            unit_dir = fake_home / ".config" / "systemd" / "user"
            escaped_conf = str(conf_dir).replace("%", "%%")
            for unit_name, script_name in (
                ("gemini-web-mcp-bridge.service", "bridge.py"),
                ("gemini-web-mcp-proxy.service", "server.py"),
                ("gemini-web-mcp-admin.service", "admin.py"),
            ):
                unit_text = (unit_dir / unit_name).read_text(encoding="utf-8")
                self.assertIn("NoNewPrivileges=yes", unit_text, f"{unit_name} missing NoNewPrivileges=yes")
                self.assertIn(f'Environment="MCP_PROXY_CONF={escaped_conf}"', unit_text)
                # EnvironmentFile must remain UNQUOTED with % escaped as %%
                self.assertIn(f"EnvironmentFile=-{escaped_conf}/env", unit_text)
                self.assertNotIn(f'EnvironmentFile="-{escaped_conf}/env"', unit_text)
                self.assertNotIn(f'EnvironmentFile=-"{escaped_conf}/env"', unit_text)
                self.assertIn(f'"%h/services/mcp-auth-proxy/{script_name}"', unit_text)

            proxy_text = (unit_dir / "gemini-web-mcp-proxy.service").read_text(encoding="utf-8")
            self.assertIn('Environment="MCP_PUBLIC_HOST=lin.example.ts.net"', proxy_text)
            self.assertIn("Environment=MCP_PROXY_PORT=9220", proxy_text)

            # Step 4 hint includes properly quoted --conf-dir
            expected_quoted = shlex.quote(str(conf_dir))
            self.assertIn(f"snippets --conf-dir {expected_quoted}", res.stdout)

    def test_systemd_default_conf_dir_preserves_percent_h_and_omits_conf_dir_hint(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            _, installer = _stage_fake_repo(tmp, SYSTEMD_INSTALLER, "deploy/systemd/install.sh")
            fake_home = tmp / "home"
            fake_home.mkdir()

            env = os.environ.copy()
            env["HOME"] = str(fake_home)
            env["MCP_CHILD_CMD"] = "python3 -c pass"
            env.pop("MCP_PROXY_CONF", None)

            res = subprocess.run(
                ["bash", str(installer), "--no-start", "lin.example.ts.net"],
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(res.returncode, 0, f"systemd default install failed:\n{res.stderr}")

            unit_dir = fake_home / ".config" / "systemd" / "user"
            bridge_text = (unit_dir / "gemini-web-mcp-bridge.service").read_text(encoding="utf-8")
            self.assertIn('Environment="MCP_PROXY_CONF=%h/.config/mcp-auth-proxy"', bridge_text)
            self.assertIn("EnvironmentFile=-%h/.config/mcp-auth-proxy/env", bridge_text)
            self.assertNotIn("%%h", bridge_text)
            self.assertNotIn("snippets --conf-dir", res.stdout)

    def test_systemd_rejects_newline_in_conf_dir(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            _, installer = _stage_fake_repo(tmp, SYSTEMD_INSTALLER, "deploy/systemd/install.sh")
            fake_home = tmp / "home"
            fake_home.mkdir()
            env = os.environ.copy()
            env["HOME"] = str(fake_home)
            env["MCP_CHILD_CMD"] = "python3 -c pass"

            res = subprocess.run(
                ["bash", str(installer), "--no-start", "--conf-dir", str(tmp / "bad\nconf"), "lin.example.ts.net"],
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("newline", res.stderr.lower())


class WindowsInstallerAndLauncherContractTests(unittest.TestCase):
    def test_windows_start_admin_ps1_matches_fallback_contract(self):
        self.assertTrue(WINDOWS_START_ADMIN.is_file(), "deploy/windows/start-admin.ps1 must exist")
        text = WINDOWS_START_ADMIN.read_text(encoding="utf-8")
        self.assertIn("[string]$ConfDir", text)
        self.assertIn("McpJobObjectV2", text)
        self.assertIn("MCP_ADMIN_HOST", text)
        self.assertIn("MCP_ADMIN_PORT", text)
        self.assertIn("MCP_BRIDGE_PORT", text)
        self.assertIn("MCP_PROXY_PORT", text)
        self.assertIn("admin.log", text)
        self.assertIn("MCP_LOG_FILE", text)
        self.assertIn("admin.py", text)
        self.assertIn("[Regex]::Replace($v, '\\\\([\"\\\\])', '$1')", text)

    def test_windows_start_bridge_and_proxy_accept_conf_dir_and_upstream_default(self):
        bridge_text = WINDOWS_START_BRIDGE.read_text(encoding="utf-8")
        proxy_text = WINDOWS_START_PROXY.read_text(encoding="utf-8")
        for label, text in (("start-bridge.ps1", bridge_text), ("start-proxy.ps1", proxy_text)):
            with self.subTest(script=label):
                self.assertIn("[string]$ConfDir", text)
                self.assertIn("[Regex]::Replace($v, '\\\\([\"\\\\])', '$1')", text)
        # start-proxy.ps1 defaults MCP_UPSTREAM_PORT from MCP_BRIDGE_PORT
        self.assertIn("MCP_BRIDGE_PORT", proxy_text)
        self.assertIn("MCP_UPSTREAM_PORT", proxy_text)

    def test_windows_install_tasks_cli_parity_wiring_and_sid_acl(self):
        text = WINDOWS_INSTALLER.read_text(encoding="utf-8")
        # Comment-based help for Get-Help
        self.assertIn(".SYNOPSIS", text)
        self.assertIn(".PARAMETER ConfDir", text)
        self.assertIn(".PARAMETER Help", text)
        # CLI parity parameters and optional PublicHost when -Help is passed
        top_param_block = text.split("$ErrorActionPreference", 1)[0]
        self.assertNotIn("[Parameter(Mandatory = $true)]", top_param_block)
        for param in (
            "[string]$PublicHost",
            "[string]$ConfDir",
            "[string]$BridgePort",
            "[string]$ProxyPort",
            "[string]$AdminPort",
            "[string]$ChildCmd",
            "[switch]$NoStart",
            "[switch]$SkipAcl",
            "[switch]$Help",
        ):
            self.assertIn(param, text)
        # Single-pass unescaping in Read-EnvFileMap
        self.assertIn("[Regex]::Replace($v, '\\\\([\"\\\\])', '$1')", text)
        # SID-based icacls covering dir and secret/env files
        self.assertIn("WindowsIdentity]::GetCurrent()", text)
        self.assertIn("User.Value", text)
        self.assertIn('"*${UserSid}:(OI)(CI)F"', text)
        self.assertIn('"*${UserSid}:F"', text)
        self.assertIn("-SkipAcl", text)
        # Service wiring: --env MCP_PROXY_CONF for pythonw, -ConfDir for fallback PS1 launchers
        self.assertIn('bridge --env `"MCP_PROXY_CONF=$ConfDir`"', text)
        self.assertIn('proxy --env `"MCP_PROXY_CONF=$ConfDir`"', text)
        self.assertIn('admin --env `"MCP_PROXY_CONF=$ConfDir`"', text)
        self.assertIn('start-bridge.ps1`" -ConfDir `"$ConfDir`"', text)
        self.assertIn('start-proxy.ps1`" -ConfDir `"$ConfDir`"', text)
        self.assertIn('start-admin.ps1`" -ConfDir `"$ConfDir`"', text)
        # start-admin.ps1 copied and preserved, cleanup regex updated
        self.assertIn('Copy-Item -Force (Join-Path $PSScriptRoot "start-admin.ps1")', text)
        self.assertIn('PreserveFiles @("run-service.pyw", "start-bridge.ps1", "start-proxy.ps1", "start-admin.ps1")', text)
        self.assertIn(r"start-(bridge|proxy|admin)\.ps1", text)
        # Conditional --conf-dir in step 4 hint
        self.assertIn('--conf-dir `"$ConfDir`"', text)

        # Uninstaller cleanup regex also includes start-admin.ps1
        uninstall_text = WINDOWS_UNINSTALLER.read_text(encoding="utf-8")
        self.assertIn(r"start-(bridge|proxy|admin)\.ps1", uninstall_text)

    @unittest.skipUnless(os.name == "nt", "Windows PowerShell execution test")
    def test_windows_install_tasks_help_exits_zero_without_side_effects(self):
        res = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(WINDOWS_INSTALLER),
                "-Help",
            ],
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(res.returncode, 0, f"-Help failed:\n{res.stdout}\n{res.stderr}")
        self.assertIn("-ConfDir", res.stdout)
        self.assertIn("-BridgePort", res.stdout)


if __name__ == "__main__":
    unittest.main()
