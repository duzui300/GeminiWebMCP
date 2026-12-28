#!/usr/bin/env python3
"""Wave 20C cross-OS installer hardening & documentation alignment tests (stdlib-only, Python 3.9+)."""

from __future__ import annotations

import os
import pathlib
import plistlib
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from typing import Optional

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC_ROOT = ROOT / "src"
SYSTEMD_INSTALLER = ROOT / "deploy" / "systemd" / "install.sh"
LAUNCHD_INSTALLER = ROOT / "deploy" / "launchd" / "install.sh"
WINDOWS_INSTALLER = ROOT / "deploy" / "windows" / "install-tasks.ps1"


def _write_file(path: pathlib.Path, content: str = "x = 1\n", mode: Optional[int] = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    if mode is not None:
        os.chmod(path, mode)


def _stage_fake_repo(tmp_dir: pathlib.Path, installer_src: pathlib.Path, rel_deploy_path: str) -> pathlib.Path:
    fake_repo = tmp_dir / "repo"
    dst_installer = fake_repo / rel_deploy_path
    dst_installer.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(installer_src, dst_installer)
    src_dir = fake_repo / "src"
    for name in ("bridge.py", "server.py", "admin.py", "registry.py"):
        _write_file(src_dir / name, f"print({name!r})\n")
    return dst_installer


def _isolate_global_node_dirs(installer_path: pathlib.Path, fake_std_dir: pathlib.Path) -> None:
    text = installer_path.read_text(encoding="utf-8")
    for old_line in (
        "  for std_dir in /opt/homebrew/bin /usr/local/bin; do",
        "  for std_dir in /home/linuxbrew/.linuxbrew/bin /opt/homebrew/bin /usr/local/bin; do",
    ):
        if old_line in text:
            text = text.replace(old_line, f'  for std_dir in "{fake_std_dir}"; do', 1)
    installer_path.write_text(text, encoding="utf-8")


@unittest.skipIf(os.name == "nt" or shutil.which("bash") is None, "Requires POSIX bash")
class SystemdChildCmdPersistenceTests(unittest.TestCase):
    """Verify deploy/systemd/install.sh preserves env MCP_CHILD_CMD and preflight wording."""

    def test_systemd_persists_env_mcp_child_cmd_when_cli_flag_omitted(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            installer = _stage_fake_repo(tmp, SYSTEMD_INSTALLER, "deploy/systemd/install.sh")
            _isolate_global_node_dirs(installer, tmp / "empty_std")
            fake_home = tmp / "home"
            conf_dir = tmp / "conf"
            fake_home.mkdir()

            py_dir = os.path.dirname(sys.executable)
            env = os.environ.copy()
            env["HOME"] = str(fake_home)
            env["PATH"] = f"{py_dir}:/usr/bin:/bin"
            env["NVM_DIR"] = str(tmp / "no_nvm")
            env["FNM_DIR"] = str(tmp / "no_fnm")
            env["VOLTA_HOME"] = str(tmp / "no_volta")
            env["MCP_CHILD_CMD"] = 'python3 -c "print(\'ok\')"'
            env.pop("MCP_PROXY_CONF", None)

            res = subprocess.run(
                ["bash", str(installer), "--no-start", "--conf-dir", str(conf_dir), "lin.example.ts.net"],
                env=env, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(res.returncode, 0, f"systemd install failed:\n{res.stdout}\n{res.stderr}")
            env_text = (conf_dir / "env").read_text(encoding="utf-8")
            self.assertIn('MCP_CHILD_CMD="python3 -c \\"print(\'ok\')\\""', env_text)

    def test_systemd_cli_child_cmd_overrides_env_mcp_child_cmd(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            installer = _stage_fake_repo(tmp, SYSTEMD_INSTALLER, "deploy/systemd/install.sh")
            fake_home = tmp / "home"
            conf_dir = tmp / "conf"
            fake_home.mkdir()

            env = os.environ.copy()
            env["HOME"] = str(fake_home)
            env["MCP_CHILD_CMD"] = "python3 -c env_val"
            env.pop("MCP_PROXY_CONF", None)

            res = subprocess.run(
                [
                    "bash", str(installer), "--no-start",
                    "--conf-dir", str(conf_dir),
                    "--child-cmd", "python3 -c cli_val",
                    "lin.example.ts.net",
                ],
                env=env, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(res.returncode, 0, f"systemd install failed:\n{res.stderr}")
            env_text = (conf_dir / "env").read_text(encoding="utf-8")
            self.assertIn('MCP_CHILD_CMD="python3 -c cli_val"', env_text)
            self.assertNotIn("env_val", env_text)

    def test_systemd_preserves_existing_env_file_child_cmd_when_unset(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            installer = _stage_fake_repo(tmp, SYSTEMD_INSTALLER, "deploy/systemd/install.sh")
            fake_home = tmp / "home"
            conf_dir = tmp / "conf"
            fake_home.mkdir()
            _write_file(conf_dir / "env", 'MCP_CHILD_CMD="python3 -c existing_val"\n')

            env = os.environ.copy()
            env["HOME"] = str(fake_home)
            env.pop("MCP_CHILD_CMD", None)
            env.pop("MCP_PROXY_CONF", None)

            res = subprocess.run(
                ["bash", str(installer), "--no-start", "--conf-dir", str(conf_dir), "lin.example.ts.net"],
                env=env, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(res.returncode, 0, f"systemd install failed:\n{res.stderr}")
            env_text = (conf_dir / "env").read_text(encoding="utf-8")
            self.assertIn('MCP_CHILD_CMD="python3 -c existing_val"', env_text)

    def test_systemd_preflight_error_mentions_mcp_child_cmd(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            installer = _stage_fake_repo(tmp, SYSTEMD_INSTALLER, "deploy/systemd/install.sh")
            _isolate_global_node_dirs(installer, tmp / "empty_std")
            fake_home = tmp / "home"
            conf_dir = tmp / "conf"
            fake_home.mkdir()

            py_dir = os.path.dirname(sys.executable)
            env = os.environ.copy()
            env["HOME"] = str(fake_home)
            env["PATH"] = f"{py_dir}:/usr/bin:/bin"
            env["NVM_DIR"] = str(tmp / "no_nvm")
            env["FNM_DIR"] = str(tmp / "no_fnm")
            env["VOLTA_HOME"] = str(tmp / "no_volta")
            env.pop("MCP_CHILD_CMD", None)
            env.pop("MCP_PROXY_CONF", None)

            # Skip if /usr/bin/node >= 20 exists on PATH
            node_bin = shutil.which("node", path=env["PATH"])
            if node_bin:
                ver = subprocess.run([node_bin, "-v"], capture_output=True, text=True, timeout=5)
                m = re.match(r"v(\d+)", ver.stdout.strip())
                if m and int(m.group(1)) >= 20:
                    self.skipTest("System /usr/bin/node >= 20 present on PATH")

            res = subprocess.run(
                ["bash", str(installer), "--no-start", "--conf-dir", str(conf_dir), "lin.example.ts.net"],
                env=env, capture_output=True, text=True, timeout=30,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("--child-cmd", res.stderr)
            self.assertIn("MCP_CHILD_CMD", res.stderr)


@unittest.skipIf(os.name == "nt" or shutil.which("bash") is None, "Requires POSIX bash")
class PosixConfDirNormalizationTests(unittest.TestCase):
    """Verify Linux systemd and macOS launchd installers normalize relative and trailing-slash --conf-dir."""

    def test_systemd_normalizes_relative_and_trailing_slash_conf_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            installer = _stage_fake_repo(tmp, SYSTEMD_INSTALLER, "deploy/systemd/install.sh")
            fake_home = tmp / "home"
            work_dir = tmp / "work"
            fake_home.mkdir()
            work_dir.mkdir()
            expected_conf = str((work_dir / "rel-conf").resolve())

            env = os.environ.copy()
            env["HOME"] = str(fake_home)
            env["MCP_CHILD_CMD"] = "python3 -c pass"
            env.pop("MCP_PROXY_CONF", None)

            res = subprocess.run(
                ["bash", str(installer), "--no-start", "--conf-dir", "./sub/../rel-conf///", "lin.example.ts.net"],
                cwd=str(work_dir), env=env, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(res.returncode, 0, f"systemd install failed:\n{res.stdout}\n{res.stderr}")

            env_text = (work_dir / "rel-conf" / "env").read_text(encoding="utf-8")
            self.assertIn(f"MCP_PROXY_CONF={expected_conf}\n", env_text)
            self.assertNotIn("rel-conf/", env_text)

            unit_dir = fake_home / ".config" / "systemd" / "user"
            for unit_name in (
                "gemini-web-mcp-bridge.service",
                "gemini-web-mcp-proxy.service",
                "gemini-web-mcp-admin.service",
            ):
                unit_text = (unit_dir / unit_name).read_text(encoding="utf-8")
                self.assertIn(f'Environment="MCP_PROXY_CONF={expected_conf}"', unit_text)
                self.assertIn(f"EnvironmentFile=-{expected_conf}/env", unit_text)
                self.assertNotIn("//env", unit_text)

            self.assertIn(f"snippets --conf-dir {shlex.quote(expected_conf)}", res.stdout)

            # Default conf-dir passed with trailing slash still maps to %h/.config/mcp-auth-proxy
            res_default = subprocess.run(
                [
                    "bash", str(installer), "--no-start",
                    "--conf-dir", "~/.config/mcp-auth-proxy///",
                    "lin.example.ts.net",
                ],
                cwd=str(work_dir), env=env, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(res_default.returncode, 0, f"systemd default install failed:\n{res_default.stderr}")
            bridge_text = (unit_dir / "gemini-web-mcp-bridge.service").read_text(encoding="utf-8")
            self.assertIn('Environment="MCP_PROXY_CONF=%h/.config/mcp-auth-proxy"', bridge_text)
            self.assertIn("EnvironmentFile=-%h/.config/mcp-auth-proxy/env", bridge_text)
            self.assertNotIn("snippets --conf-dir", res_default.stdout)

    def test_launchd_normalizes_relative_and_trailing_slash_conf_dir_and_rejects_newlines(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            installer = _stage_fake_repo(tmp, LAUNCHD_INSTALLER, "deploy/launchd/install.sh")
            fake_home = tmp / "home"
            work_dir = tmp / "work"
            fake_home.mkdir()
            work_dir.mkdir()
            expected_conf = str((work_dir / "mac-conf").resolve())

            env = os.environ.copy()
            env["HOME"] = str(fake_home)
            env["MCP_CHILD_CMD"] = "python3 -c pass"
            env.pop("MCP_PROXY_CONF", None)

            res = subprocess.run(
                ["bash", str(installer), "--no-start", "--conf-dir", "./sub/../mac-conf///", "mac.example.ts.net"],
                cwd=str(work_dir), env=env, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(res.returncode, 0, f"launchd install failed:\n{res.stdout}\n{res.stderr}")

            env_text = (work_dir / "mac-conf" / "env").read_text(encoding="utf-8")
            self.assertIn(f"MCP_PROXY_CONF={expected_conf}\n", env_text)
            self.assertNotIn("mac-conf/", env_text)

            agent_dir = fake_home / "Library" / "LaunchAgents"
            for plist_name in (
                "com.mcp.desktop-commander-bridge.plist",
                "com.mcp.auth-proxy.plist",
                "com.mcp.admin-gui.plist",
            ):
                data = plistlib.loads((agent_dir / plist_name).read_bytes())
                self.assertEqual(data["EnvironmentVariables"]["MCP_PROXY_CONF"], expected_conf)

            self.assertIn(f"snippets --conf-dir {shlex.quote(expected_conf)}", res.stdout)

            # Newline rejection parity with systemd
            bad_res = subprocess.run(
                ["bash", str(installer), "--no-start", "--conf-dir", str(tmp / "bad\nconf"), "mac.example.ts.net"],
                cwd=str(work_dir), env=env, capture_output=True, text=True, timeout=15,
            )
            self.assertNotEqual(bad_res.returncode, 0)
            self.assertIn("newline", bad_res.stderr.lower())


class WindowsConfDirNormalizationTests(unittest.TestCase):
    """Verify deploy/windows/install-tasks.ps1 normalizes relative paths and strips trailing backslashes."""

    def test_windows_installer_normalizes_conf_dir_static_contract(self) -> None:
        text = WINDOWS_INSTALLER.read_text(encoding="utf-8")
        self.assertIn("function Normalize-ConfDirPath", text)
        self.assertIn("CurrentFileSystemLocation.ProviderPath", text)
        self.assertIn("[System.IO.Path]::GetFullPath($p)", text)
        self.assertIn("[System.IO.Path]::GetPathRoot($full)", text)
        self.assertIn("TrimEnd([char[]]@('\\', '/'))", text)
        self.assertIn("must not contain newline characters", text)
        self.assertIn("$ConfDir = Normalize-ConfDirPath -Path $ConfDir", text)
        self.assertIn("$ConfDir = Normalize-ConfDirPath -Path $env:MCP_PROXY_CONF", text)
        self.assertIn("$ConfDir = Normalize-ConfDirPath -Path $DefaultConfDir", text)

    @unittest.skipUnless(os.name == "nt", "Requires Windows PowerShell")
    def test_windows_normalize_conf_dir_live_powershell(self) -> None:
        text = WINDOWS_INSTALLER.read_text(encoding="utf-8")
        m = re.search(r"function Normalize-ConfDirPath \{.*?\n\}", text, re.DOTALL)
        self.assertIsNotNone(m, "Normalize-ConfDirPath function not found")
        assert m is not None
        fn_def = m.group(0)

        with tempfile.TemporaryDirectory() as td:
            td_ps = td.replace("'", "''")
            ps_script = (
                "$ErrorActionPreference = 'Stop'\n"
                f"{fn_def}\n"
                f"Set-Location -LiteralPath '{td_ps}'\n"
                "$a = Normalize-ConfDirPath -Path '.\\sub\\..\\rel-conf\\\\\\'\n"
                "$b = Normalize-ConfDirPath -Path (Join-Path (Get-Location).ProviderPath 'abs-conf/')\n"
                "$c = Normalize-ConfDirPath -Path '~\\tilde-conf\\'\n"
                "Write-Output $a\n"
                "Write-Output $b\n"
                "Write-Output $c\n"
            )
            script_path = os.path.join(td, "check_normalize.ps1")
            pathlib.Path(script_path).write_text(ps_script, encoding="utf-8-sig")
            ps_exe = shutil.which("powershell.exe") or shutil.which("pwsh") or "powershell.exe"
            res = subprocess.run(
                [ps_exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", script_path],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=20,
            )
            self.assertEqual(res.returncode, 0, f"PowerShell check failed:\n{res.stdout}\n{res.stderr}")
            lines = [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]
            self.assertEqual(len(lines), 3)
            resolved_td = os.path.normcase(str(pathlib.Path(td).resolve()))
            self.assertEqual(os.path.normcase(str(pathlib.Path(lines[0]).parent.resolve())), resolved_td)
            self.assertEqual(pathlib.Path(lines[0]).name, "rel-conf")
            self.assertEqual(os.path.normcase(str(pathlib.Path(lines[1]).parent.resolve())), resolved_td)
            self.assertEqual(pathlib.Path(lines[1]).name, "abs-conf")
            self.assertTrue(lines[2].endswith("tilde-conf"))
            for ln in lines:
                self.assertFalse(ln.endswith("\\"), f"Trailing backslash not stripped: {ln!r}")
                self.assertFalse(ln.endswith("/"), f"Trailing slash not stripped: {ln!r}")


class Wave20cDocContractTests(unittest.TestCase):
    """Cross-check runtime schema and launcher flags against docs/SETUP.md and README.md."""

    def test_bundle_host_alias_and_launcher_flags_match_runtime(self) -> None:
        if str(SRC_ROOT) not in sys.path:
            sys.path.insert(0, str(SRC_ROOT))
        from registry_pkg.models import _ALLOWED_BUNDLE_KEYS

        self.assertIn("host_alias", _ALLOWED_BUNDLE_KEYS)
        setup_md = (ROOT / "docs" / "SETUP.md").read_text(encoding="utf-8")
        readme_md = (ROOT / "README.md").read_text(encoding="utf-8")
        for doc_name, doc_text in (("docs/SETUP.md", setup_md), ("README.md", readme_md)):
            with self.subTest(doc=doc_name):
                self.assertIn("src/launch.py", doc_text)
                self.assertIn("Simple / Home mode", doc_text)
                self.assertIn("host_alias", doc_text)


if __name__ == "__main__":
    unittest.main()
