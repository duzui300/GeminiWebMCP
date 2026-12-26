"""Comprehensive unit tests for Wave 14B CLI, doctor, envfile, and ACL hardening."""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_SRC_DIR = os.path.join(_REPO_ROOT, "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

import admin  # noqa: E402
import approve_latest  # noqa: E402
import approve_redirect  # noqa: E402
import doctor  # noqa: E402
import registry  # noqa: E402
from admin_pkg import diagnostics_service  # noqa: E402
from bridge_pkg import cli as bridge_cli  # noqa: E402
from common import cli as common_cli  # noqa: E402
from common import envfile as common_envfile  # noqa: E402
from common import files as common_files  # noqa: E402
from common import win_acl  # noqa: E402
from proxy import cli as proxy_cli  # noqa: E402


def _write_text(path: str, content: str, mode: int = 0o600) -> str:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(content)
    if os.name != "nt":
        os.chmod(path, mode)
    return path


class TestWave14BEnvfileAndCheckConfig(unittest.TestCase):
    """Requirements 1 & 2: shared envfile parser + daemon --check-config parity."""

    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="wave14b_env_")
        if os.name != "nt":
            os.chmod(self.tmp, 0o700)

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_parse_env_file_single_pass_unescaping_and_secret_safety(self) -> None:
        env_path = _write_text(
            os.path.join(self.tmp, "env"),
            (
                "# Comment line\n"
                "\n"
                'export MCP_PUBLIC_HOST="box.tail.ts.net"\n'
                "MCP_CHILD_CMD='echo \"literal\" \\\\stay'\n"
                'MCP_DC_VERSION="v1\\"quoted\\\\end"\n'
                'MCP_CLIENT_IP_HEADER="X-Forwarded-For"\n'
                'MCP_BRIDGE_TOKEN="super_secret_bridge_tok_14b"\n'
                'CUSTOM_SECRET="another_secret_value_14b"\n'
            ),
        )
        parsed = common_envfile.parse_env_file(env_path)
        self.assertTrue(parsed.exists)
        self.assertEqual(parsed.values["MCP_PUBLIC_HOST"], "box.tail.ts.net")
        self.assertEqual(parsed.values["MCP_CHILD_CMD"], 'echo "literal" \\\\stay')
        self.assertEqual(parsed.values["MCP_DC_VERSION"], 'v1"quoted\\end')
        self.assertEqual(parsed.values["MCP_CLIENT_IP_HEADER"], "X-Forwarded-For")
        # Secret keys tracked in metadata, NEVER copied into values
        self.assertNotIn("MCP_BRIDGE_TOKEN", parsed.values)
        self.assertNotIn("CUSTOM_SECRET", parsed.values)
        self.assertIn("MCP_BRIDGE_TOKEN", parsed.secret_keys_present)
        self.assertIn("CUSTOM_SECRET", parsed.secret_keys_present)
        self.assertIn("super_secret_bridge_tok_14b", parsed.secret_values)
        self.assertIn("another_secret_value_14b", parsed.secret_values)

    def test_load_merged_env_precedence_and_no_mutation(self) -> None:
        _write_text(
            os.path.join(self.tmp, "env"),
            "MCP_BRIDGE_PORT=9110\nMCP_PROXY_PORT=9120\nMCP_BRIDGE_TOKEN=hidden_tok\n",
        )
        orig_env = dict(os.environ)
        merged, parsed = common_envfile.load_merged_env(
            self.tmp,
            base_env={"MCP_BRIDGE_PORT": "9222"},
        )
        self.assertEqual(merged["MCP_BRIDGE_PORT"], "9222")
        self.assertEqual(merged["MCP_PROXY_PORT"], "9120")
        self.assertNotIn("MCP_BRIDGE_TOKEN", merged)
        self.assertIn("MCP_BRIDGE_TOKEN", parsed.secret_keys_present)
        self.assertEqual(dict(os.environ), orig_env)

    def test_all_three_check_config_load_env_file_readonly_and_secret_safe(self) -> None:
        conf_dir = os.path.join(self.tmp, "conf")
        os.makedirs(conf_dir, mode=0o700)
        secret_tok = "bridge_secret_never_leak_99999"
        _write_text(
            os.path.join(conf_dir, "env"),
            (
                "MCP_BRIDGE_PORT=9010\n"
                "MCP_PROXY_PORT=9020\n"
                "MCP_ADMIN_PORT=9030\n"
                "MCP_ADMIN_HOST=127.0.0.1\n"
                f"MCP_BRIDGE_TOKEN={secret_tok}\n"
            ),
        )
        _write_text(
            os.path.join(conf_dir, "mcp_servers.json"),
            json.dumps(
                {
                    "version": 1,
                    "default_server": "alpha",
                    "servers": {
                        "alpha": {"command": sys.executable, "args": ["-c", "pass"]},
                    },
                }
            ),
        )
        _write_text(os.path.join(conf_dir, "store.json"), json.dumps({"clients": {}}))

        ok_b, payload_b = bridge_cli.check_bridge_config(conf_dir=conf_dir, env={})
        self.assertTrue(ok_b, payload_b)
        self.assertEqual(payload_b["config"]["listen_port"], 9010)
        self.assertTrue(payload_b["config"]["env_file_exists"])
        self.assertEqual(payload_b["config"]["env_file"], os.path.join(conf_dir, "env"))
        self.assertNotIn(secret_tok, json.dumps(payload_b))

        ok_p, payload_p = proxy_cli.check_proxy_config(conf_dir=conf_dir, env={})
        self.assertTrue(ok_p, payload_p)
        self.assertEqual(payload_p["config"]["listen_port"], 9020)
        self.assertTrue(payload_p["config"]["env_file_exists"])
        self.assertEqual(payload_p["config"]["env_file"], os.path.join(conf_dir, "env"))
        self.assertNotIn(secret_tok, json.dumps(payload_p))

        ok_a, payload_a = admin._check_admin_config(
            None,
            None,
            conf_dir,
            env={},
        )
        self.assertTrue(ok_a, payload_a)
        self.assertEqual(payload_a["config"]["port"], 9030)
        self.assertTrue(payload_a["config"]["env_file_exists"])
        self.assertTrue(payload_a["config"]["registry_exists"])
        self.assertTrue(payload_a["config"]["store_exists"])
        self.assertEqual(payload_a["config"]["store_file"], os.path.join(conf_dir, "store.json"))
        self.assertNotIn(secret_tok, json.dumps(payload_a))

        # Process env overrides <conf_dir>/env
        ok_override, payload_ov = admin._check_admin_config(
            None,
            None,
            conf_dir,
            env={"MCP_ADMIN_PORT": "9039"},
        )
        self.assertTrue(ok_override, payload_ov)
        self.assertEqual(payload_ov["config"]["port"], 9039)

    def test_admin_check_config_rejects_corrupt_registry_and_store_and_conf_precedence(self) -> None:
        dir_proxy = os.path.join(self.tmp, "proxy_conf")
        dir_admin = os.path.join(self.tmp, "admin_conf")
        os.makedirs(dir_proxy, mode=0o700)
        os.makedirs(dir_admin, mode=0o700)
        _write_text(os.path.join(dir_admin, "mcp_servers.json"), "{not-valid-json")
        _write_text(os.path.join(dir_admin, "store.json"), "[]")

        # MCP_CONF_DIR takes precedence over MCP_PROXY_CONF
        ok, payload = admin._check_admin_config(
            None,
            None,
            None,
            env={"MCP_CONF_DIR": dir_admin, "MCP_PROXY_CONF": dir_proxy},
        )
        self.assertFalse(ok)
        self.assertEqual(payload["config"]["conf_dir"], dir_admin)
        err_blob = " ".join(payload["errors"])
        self.assertIn("mcp_servers.json", err_blob.lower())
        self.assertIn("store.json", err_blob.lower())


class TestWave14BWindowsACL(unittest.TestCase):
    """Requirement 3: Windows runtime secret ACL hardening & doctor ACL inspection."""

    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="wave14b_acl_")
        win_acl.clear_win_acl_caches()

    def tearDown(self) -> None:
        win_acl.clear_win_acl_caches()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_harden_windows_acl_uses_sid_and_caches_parent_dir(self) -> None:
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append(cmd)
            if "whoami" in str(cmd[0]).lower():
                return SimpleNamespace(
                    returncode=0,
                    stdout='"HOST\\alice","S-1-5-21-1-2-3-1001"\n',
                    stderr="",
                )
            return SimpleNamespace(returncode=0, stdout="Successfully processed 1 files\n", stderr="")

        target = os.path.join(self.tmp, "secret.txt")
        _write_text(target, "top-secret")
        ok = win_acl.harden_windows_acl(target, is_dir=False, run_fn=fake_run)
        self.assertTrue(ok)
        icacls_cmds = [c for c in calls if "icacls" in str(c[0]).lower()]
        self.assertEqual(len(icacls_cmds), 1)
        self.assertIn("/inheritance:r", icacls_cmds[0])
        self.assertIn("/grant:r", icacls_cmds[0])
        self.assertIn("*S-1-5-21-1-2-3-1001:F", icacls_cmds[0])

    def test_common_files_invokes_windows_acl_when_nt(self) -> None:
        hardened = []

        def fake_harden(path: str, *, is_dir: bool = False, **_kw) -> bool:
            hardened.append((os.path.abspath(path), is_dir))
            return True

        with mock.patch.object(common_files.os, "name", "nt"), \
             mock.patch.object(common_files, "_harden_windows_acl", side_effect=fake_harden):
            common_files.write_secret_file(os.path.join(self.tmp, "s1"), "val1")
            common_files.ensure_secret_file(os.path.join(self.tmp, "s2"), lambda: "val2")
            common_files.atomic_write_json(os.path.join(self.tmp, "s3.json"), {"k": "v"})

        paths = {p for p, _is_dir in hardened}
        self.assertIn(os.path.abspath(self.tmp), paths)
        self.assertIn(os.path.abspath(os.path.join(self.tmp, "s1")), paths)
        self.assertIn(os.path.abspath(os.path.join(self.tmp, "s2")), paths)
        self.assertIn(os.path.abspath(os.path.join(self.tmp, "s3.json")), paths)

    def test_extract_icacls_handles_short_vs_long_windows_path(self) -> None:
        short_target = r"C:\Users\RUNNER~1\AppData\Local\Temp\doctor_test_abc\conf"
        stdout = (
            r"C:\Users\runneradmin\AppData\Local\Temp\doctor_test_abc\conf "
            "NT AUTHORITY\\SYSTEM:(I)(OI)(CI)(F)\n"
            "                                                               "
            "HOST\\runneradmin:(I)(OI)(CI)(F)\n"
            "Successfully processed 1 files; Failed processing 0 files\n"
        )
        entries = win_acl._extract_icacls_principals(stdout, short_target)
        self.assertEqual(
            entries,
            [
                ("NT AUTHORITY\\SYSTEM", "(I)(OI)(CI)(F)"),
                ("HOST\\runneradmin", "(I)(OI)(CI)(F)"),
            ],
        )

    def test_inspect_windows_acl_allows_owner_rights_and_rejects_broad(self) -> None:
        target = os.path.join(self.tmp, "conf")
        os.makedirs(target, exist_ok=True)

        def fake_owner_rights(cmd, **kwargs):
            if "whoami" in str(cmd[0]).lower():
                return SimpleNamespace(
                    returncode=0,
                    stdout='"HOST\\runneradmin","S-1-5-21-100-200-300-1001"\n',
                    stderr="",
                )
            return SimpleNamespace(
                returncode=0,
                stdout=(
                    f"{cmd[-1]} OWNER RIGHTS:(OI)(CI)(F)\n"
                    "          HOST\\runneradmin:(OI)(CI)(F)\n"
                    "          NT AUTHORITY\\SYSTEM:(OI)(CI)(F)\n"
                    "Successfully processed 1 files; Failed processing 0 files\n"
                ),
                stderr="",
            )

        ok, issues = win_acl.inspect_windows_acl(target, run_fn=fake_owner_rights)
        self.assertTrue(ok, issues)
        self.assertEqual(issues, [])

        def fake_broad_users(cmd, **kwargs):
            if "whoami" in str(cmd[0]).lower():
                return SimpleNamespace(
                    returncode=0,
                    stdout='"HOST\\runneradmin","S-1-5-21-100-200-300-1001"\n',
                    stderr="",
                )
            return SimpleNamespace(
                returncode=0,
                stdout=(
                    f"{cmd[-1]} OWNER RIGHTS:(OI)(CI)(F)\n"
                    "          BUILTIN\\Users:(OI)(CI)(RX)\n"
                    "Successfully processed 1 files; Failed processing 0 files\n"
                ),
                stderr="",
            )

        bad_ok, bad_issues = win_acl.inspect_windows_acl(target, run_fn=fake_broad_users)
        self.assertFalse(bad_ok)
        self.assertTrue(any("broad principal" in item and "Users" in item for item in bad_issues), bad_issues)

    def test_inspect_windows_acl_decodes_localized_console_bytes_without_text_mode(self) -> None:
        """Services run with PYTHONUTF8=1; localized icacls bytes must decode without text=True."""
        target = os.path.join(self.tmp, "conf")
        os.makedirs(target, exist_ok=True)
        acct = "TESTHOST\\testuser"
        sid = "S-1-5-21-100-200-300-1001"
        localized_line = "已成功处理 1 个文件; 处理 0 个文件时失败"
        native_enc = "mbcs" if os.name == "nt" else "gbk"
        try:
            icacls_stdout = (
                f"{target} {acct}:(OI)(CI)(F)\r\n"
                f"\r\n{localized_line}\r\n"
            ).encode(native_enc)
            localized_expected = True
        except (UnicodeEncodeError, LookupError):
            # Non-CJK Windows locale: still exercise the bytes decoding path.
            icacls_stdout = (
                f"{target} {acct}:(OI)(CI)(F)\r\n"
                "\r\nSuccessfully processed 1 files; Failed processing 0 files\r\n"
            ).encode("ascii")
            localized_expected = False
        whoami_stdout = f'"{acct}","{sid}"\r\n'.encode("ascii")
        seen_kwargs = []

        def fake_run(cmd, **kwargs):
            seen_kwargs.append(kwargs)
            if "whoami" in str(cmd[0]).lower():
                return SimpleNamespace(returncode=0, stdout=whoami_stdout, stderr=b"")
            return SimpleNamespace(returncode=0, stdout=icacls_stdout, stderr=b"")

        ok, issues = win_acl.inspect_windows_acl(target, run_fn=fake_run)
        self.assertTrue(ok, issues)
        self.assertEqual(issues, [])
        # Output is captured as bytes, never decoded via text=True locale behavior.
        self.assertTrue(all(not kw.get("text") for kw in seen_kwargs), seen_kwargs)

        decoded = win_acl._decode_process_output(icacls_stdout)
        self.assertIn(acct, decoded)
        if localized_expected:
            self.assertIn("已成功处理", decoded)


class TestWave14BDoctorHardening(unittest.TestCase):
    """Requirements 4, 5, 6: doctor custom ports, allow_remote, funnel, services, preflight, tokens, parity, client IP, disabled bundles."""

    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="wave14b_doc_")
        if os.name != "nt":
            os.chmod(self.tmp, 0o700)

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_custom_ports_interpolated_and_allow_remote_honored(self) -> None:
        custom_env = {
            "MCP_BRIDGE_PORT": "9110",
            "MCP_PROXY_PORT": "9120",
            "MCP_ADMIN_PORT": "9130",
            "MCP_UPSTREAM_PORT": "9110",
        }
        unreachable = lambda url, timeout: (None, b"", "connection refused")

        b_res = doctor.check_bridge_health(custom_env, http_get_fn=unreachable)
        self.assertEqual(b_res.status, "fail")
        self.assertIn("9110", b_res.remediation or "")
        self.assertNotIn("8010", b_res.remediation or "")

        p_res = doctor.check_proxy_health(custom_env, http_get_fn=unreachable)
        self.assertEqual(p_res.status, "fail")
        self.assertIn("9120", p_res.remediation or "")
        self.assertNotIn("8020", p_res.remediation or "")

        a_res = doctor.check_admin_health(
            custom_env, http_get_fn=lambda url, timeout: (502, b"", "HTTP 502")
        )
        self.assertEqual(a_res.status, "warn")
        self.assertIn("9130", a_res.remediation or "")
        self.assertNotIn("8030", a_res.remediation or "")

        pub_res = doctor.check_public_https_reachability(
            "box.tail.ts.net",
            http_get_fn=unreachable,
            effective_env=custom_env,
        )
        self.assertEqual(pub_res.status, "fail")
        self.assertIn("9120", pub_res.remediation or "")
        self.assertNotIn("8020", pub_res.remediation or "")

        # MCP_ALLOW_REMOTE=1 probes 127.0.0.1 for 0.0.0.0 and [::1] for ::
        probed_urls = []

        def ok_bridge(url, timeout):
            probed_urls.append(url)
            return 200, json.dumps({"ok": True, "alive_workers": 0, "pool_size": 1}).encode("utf-8"), None

        res_v4 = doctor.check_bridge_health(
            {"MCP_BRIDGE_HOST": "0.0.0.0", "MCP_BRIDGE_PORT": "9110", "MCP_ALLOW_REMOTE": "1"},
            http_get_fn=ok_bridge,
        )
        self.assertEqual(res_v4.status, "pass")
        self.assertEqual(probed_urls[-1], "http://127.0.0.1:9110/healthz")

        res_v6 = doctor.check_proxy_health(
            {
                "MCP_PROXY_HOST": "::",
                "MCP_PROXY_PORT": "9120",
                "MCP_BRIDGE_PORT": "9110",
                "MCP_UPSTREAM_PORT": "9110",
                "MCP_ALLOW_REMOTE": "1",
            },
            http_get_fn=lambda url, timeout: (probed_urls.append(url) or (200, b"ok", None)),
        )
        self.assertEqual(res_v6.status, "pass")
        self.assertEqual(probed_urls[-1], "http://[::1]:9120/healthz")

        # Admin health stays strictly loopback-only even with MCP_ALLOW_REMOTE=1
        res_admin_remote = doctor.check_admin_health(
            {"MCP_ADMIN_HOST": "0.0.0.0", "MCP_ALLOW_REMOTE": "1"}
        )
        self.assertEqual(res_admin_remote.status, "fail")

    def test_tailscale_funnel_route_validation(self) -> None:
        env = {"MCP_BRIDGE_PORT": "9110", "MCP_PROXY_PORT": "9120", "MCP_ADMIN_PORT": "9130"}
        which = lambda _: "/usr/bin/tailscale"

        ok = doctor.check_tailscale_funnel(
            which_fn=which,
            run_fn=lambda cmd, **kw: SimpleNamespace(
                returncode=0,
                stdout="https://box.tail.ts.net (Funnel on)\n|-- / proxy http://localhost:9120\n",
                stderr="",
            ),
            effective_env=env,
        )
        self.assertEqual(ok.status, "pass")

        mismatch = doctor.check_tailscale_funnel(
            which_fn=which,
            run_fn=lambda cmd, **kw: SimpleNamespace(
                returncode=0,
                stdout="https://box.tail.ts.net (Funnel on)\n|-- / proxy http://127.0.0.1:9999\n",
                stderr="",
            ),
            effective_env=env,
        )
        self.assertEqual(mismatch.status, "warn")
        self.assertIn("9120", mismatch.remediation or "")

        exposed_bridge = doctor.check_tailscale_funnel(
            which_fn=which,
            run_fn=lambda cmd, **kw: SimpleNamespace(
                returncode=0,
                stdout="https://box.tail.ts.net (Funnel on)\n|-- / proxy http://127.0.0.1:9110\n",
                stderr="",
            ),
            effective_env=env,
        )
        self.assertEqual(exposed_bridge.status, "fail")
        self.assertIn("9110", exposed_bridge.message)

        exposed_admin = doctor.check_tailscale_funnel(
            which_fn=which,
            run_fn=lambda cmd, **kw: SimpleNamespace(
                returncode=0,
                stdout="https://box.tail.ts.net (Funnel on)\n|-- / proxy http://127.0.0.1:9130\n",
                stderr="",
            ),
            effective_env=env,
        )
        self.assertEqual(exposed_admin.status, "fail")
        self.assertIn("9130", exposed_admin.message)

    def test_service_manager_status_cross_os_and_metadata_registered(self) -> None:
        self.assertEqual(
            diagnostics_service._CHECK_METADATA["service_manager_status"][0],
            "service_health",
        )
        # Linux active
        lin_ok = doctor.check_service_manager_status(
            platform_name="linux",
            which_fn=lambda _: "/usr/bin/systemctl",
            run_fn=lambda cmd, **kw: SimpleNamespace(
                returncode=0,
                stdout=(
                    "Id=gemini-web-mcp-bridge.service\nLoadState=loaded\nActiveState=active\nSubState=running\n\n"
                    "Id=gemini-web-mcp-proxy.service\nLoadState=loaded\nActiveState=active\nSubState=running\n\n"
                    "Id=gemini-web-mcp-admin.service\nLoadState=not-found\nActiveState=inactive\nSubState=dead\n"
                ),
                stderr="",
            ),
        )
        self.assertEqual(lin_ok.status, "pass")

        # macOS stopped -> warn
        mac_warn = doctor.check_service_manager_status(
            platform_name="darwin",
            which_fn=lambda _: "/bin/launchctl",
            run_fn=lambda cmd, **kw: SimpleNamespace(
                returncode=0,
                stdout="1234\t0\tcom.mcp.desktop-commander-bridge\n-\t1\tcom.mcp.auth-proxy\n",
                stderr="",
            ),
        )
        self.assertEqual(mac_warn.status, "warn")

        # Windows ready -> pass
        win_ok = doctor.check_service_manager_status(
            platform_name="win32",
            which_fn=lambda _: "C:\\Windows\\System32\\schtasks.exe",
            run_fn=lambda cmd, **kw: SimpleNamespace(
                returncode=0,
                stdout='"\\DesktopCommanderBridge","N/A","Running"\n"\\McpAuthProxy","N/A","Ready"\n',
                stderr="",
            ),
        )
        self.assertEqual(win_ok.status, "pass")

        # Missing CLI -> skip
        skip_res = doctor.check_service_manager_status(
            platform_name="linux",
            which_fn=lambda _: None,
        )
        self.assertEqual(skip_res.status, "skip")

    def test_service_manager_status_windows_decodes_localized_schtasks_states(self) -> None:
        chinese_csv = (
            '"\\DesktopCommanderBridge","N/A","正在运行"\r\n'
            '"\\McpAuthProxy","N/A","就绪"\r\n'
            '"\\McpAdminGui","N/A","正在运行"\r\n'
        )
        # Localized state-name mapping (string stdout from the fake runner).
        str_res = doctor.check_service_manager_status(
            platform_name="win32",
            which_fn=lambda _: "C:\\Windows\\System32\\schtasks.exe",
            run_fn=lambda cmd, **kw: SimpleNamespace(returncode=0, stdout=chinese_csv, stderr=""),
        )
        self.assertEqual(str_res.status, "pass", str_res.message)
        self.assertIn("正在运行", str_res.message)

        # Bytes stdout is decoded without text=True; use the native codepage when it can
        # represent CJK, otherwise fall back to localized English states in ASCII bytes.
        native_enc = "mbcs" if os.name == "nt" else "gbk"
        try:
            csv_bytes = chinese_csv.encode(native_enc)
            expected_state = "正在运行"
        except (UnicodeEncodeError, LookupError):
            csv_bytes = (
                '"\\DesktopCommanderBridge","N/A","Running"\r\n'
                '"\\McpAuthProxy","N/A","Ready"\r\n'
                '"\\McpAdminGui","N/A","Running"\r\n'
            ).encode("ascii")
            expected_state = "Running"
        seen_kwargs = []

        def fake_run(cmd, **kw):
            seen_kwargs.append(kw)
            return SimpleNamespace(returncode=0, stdout=csv_bytes, stderr=b"")

        res = doctor.check_service_manager_status(
            platform_name="win32",
            which_fn=lambda _: "C:\\Windows\\System32\\schtasks.exe",
            run_fn=fake_run,
        )
        self.assertEqual(res.status, "pass", res.message)
        self.assertIn("DesktopCommanderBridge", res.message)
        self.assertIn(expected_state, res.message)
        self.assertTrue(all(not kw.get("text") for kw in seen_kwargs), seen_kwargs)

    def test_registry_preflight_reports_missing_command_and_cwd(self) -> None:
        reg_path = _write_text(
            os.path.join(self.tmp, "mcp_servers.json"),
            json.dumps(
                {
                    "version": 1,
                    "default_server": "broken",
                    "servers": {
                        "broken": {
                            "command": "definitely-missing-binary-wave14b",
                            "args": [],
                            "cwd": os.path.join(self.tmp, "no_such_cwd"),
                            "enabled": True,
                        },
                        "disabled_broken": {
                            "command": "also-missing-but-disabled",
                            "enabled": False,
                        },
                    },
                }
            ),
        )
        res, snap = doctor.check_registry_validity(self.tmp, {"MCP_REGISTRY_FILE": reg_path}, set())
        self.assertIsNotNone(snap)
        self.assertEqual(res.status, "fail")
        self.assertIn("command_not_found", res.message)
        self.assertIn("cwd_not_found", res.message)
        self.assertNotIn("disabled_broken", res.message)

    def test_bridge_token_env_file_presence_and_alignment(self) -> None:
        secret = "tok_env_file_secret_14b_xyz"
        _write_text(os.path.join(self.tmp, "env"), f"MCP_BRIDGE_TOKEN={secret}\n")
        _write_text(os.path.join(self.tmp, "owner_code"), "owner_secret_14b")

        pres = doctor.check_secret_files_presence(
            self.tmp,
            {},
            set(),
            env_file_secret_keys=frozenset({"MCP_BRIDGE_TOKEN"}),
        )
        self.assertEqual(pres.status, "pass")
        self.assertIn("env_file", pres.message)
        self.assertNotIn(secret, pres.message)

        # Live 401 -> fail without leaking token
        align_401 = doctor.check_bridge_token_alignment(
            self.tmp,
            {},
            set(),
            env_file_secret_keys=frozenset({"MCP_BRIDGE_TOKEN"}),
            bridge_healthy=True,
            http_get_fn=lambda url, timeout, headers=None: (401, b"unauthorized", "HTTP 401"),
        )
        self.assertEqual(align_401.status, "fail")
        self.assertNotIn(secret, align_401.message)

        # Static drift (bridge_token file differs from env file) -> warn
        _write_text(os.path.join(self.tmp, "bridge_token"), "different_file_tok_14b")
        align_drift = doctor.check_bridge_token_alignment(
            self.tmp,
            {},
            set(),
            env_file_secret_keys=frozenset({"MCP_BRIDGE_TOKEN"}),
            bridge_healthy=False,
        )
        self.assertEqual(align_drift.status, "warn")
        self.assertNotIn(secret, align_drift.message)
        self.assertNotIn("different_file_tok_14b", align_drift.message)

    def test_offline_port_parity_and_collision_detection(self) -> None:
        mismatch = doctor.check_config_parity(
            {"MCP_BRIDGE_PORT": "9010", "MCP_UPSTREAM_PORT": "8010"}
        )
        self.assertEqual(mismatch.status, "fail")
        self.assertIn("MCP_UPSTREAM_PORT", mismatch.message)

        collision = doctor.check_config_parity(
            {
                "MCP_BRIDGE_PORT": "9020",
                "MCP_UPSTREAM_PORT": "9020",
                "MCP_PROXY_PORT": "9020",
            }
        )
        self.assertEqual(collision.status, "fail")
        self.assertIn("collision", collision.message.lower())

    def test_client_ip_header_validation(self) -> None:
        bad = doctor.check_client_ip_header(
            self.tmp, {"MCP_CLIENT_IP_HEADER": "Bad Header:Name"}
        )
        self.assertEqual(bad.status, "fail")

        warn_unset = doctor.check_client_ip_header(
            self.tmp, {}, public_host="box.tail.ts.net"
        )
        self.assertEqual(warn_unset.status, "warn")

        ok_live = doctor.check_client_ip_header(
            self.tmp,
            {"MCP_CLIENT_IP_HEADER": "X-Forwarded-For"},
            public_host="box.tail.ts.net",
            proxy_healthy=True,
            http_get_fn=lambda url, timeout, headers=None: (200, b"ok", None),
        )
        self.assertEqual(ok_live.status, "pass")

    def test_subdomain_oauth_metadata_skips_disabled_bundles(self) -> None:
        snapshot = {
            "servers": {
                "alpha": {"enabled": True, "host_alias": "alpha"},
                "beta": {"enabled": False, "host_alias": "beta"},
            },
            "bundles": {
                "active-bundle": {"servers": ["alpha"]},
                "disabled-bundle": {"servers": ["beta"]},
            },
        }
        probed = []

        def fake_remote(url, timeout):
            probed.append(url)
            host = url.split("://", 1)[1].split("/", 1)[0]
            body = json.dumps(
                {
                    "resource": f"https://{host}/mcp",
                    "authorization_servers": [f"https://{host}"],
                }
            ).encode("utf-8")
            return 200, body, None

        res = doctor.check_subdomain_oauth_metadata(
            snapshot,
            self.tmp,
            {"MCP_PUBLIC_BASE_DOMAIN": "mcp.test"},
            http_get_fn=fake_remote,
        )
        self.assertEqual(res.status, "pass")
        self.assertTrue(any("alpha.mcp.test" in u for u in probed))
        self.assertTrue(any("active-bundle.mcp.test" in u for u in probed))
        self.assertFalse(any("disabled-bundle.mcp.test" in u for u in probed))


class TestWave14BRegistryJsonCliAndHelpers(unittest.TestCase):
    """Requirements 7, 8, 9, 10: registry merge/conf-dir, JsonArgumentParser across 7 CLIs, helpers, admin log file."""

    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="wave14b_cli_")
        if os.name != "nt":
            os.chmod(self.tmp, 0o700)

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_import_merge_preserves_aggregate_mode_and_valid_bundles(self) -> None:
        reg_path = _write_text(
            os.path.join(self.tmp, "mcp_servers.json"),
            json.dumps(
                {
                    "version": 1,
                    "default_server": "alpha",
                    "aggregate_mode": "auto",
                    "servers": {
                        "alpha": {"command": sys.executable, "args": ["-c", "pass"]},
                    },
                    "bundles": {
                        "good-bundle": {"servers": ["alpha"]},
                        "collides": {"servers": ["alpha"]},
                    },
                }
            ),
        )
        incoming_path = _write_text(
            os.path.join(self.tmp, "incoming.json"),
            json.dumps(
                {
                    "mcpServers": {
                        "beta": {"command": sys.executable, "args": ["-c", "pass"]},
                        "collides": {"command": sys.executable, "args": ["-c", "pass"]},
                    }
                }
            ),
        )
        registry.import_mcp_servers(incoming_path, target_path=reg_path, mode="merge")
        snap = registry.load_registry(path=reg_path)
        self.assertEqual(snap.aggregate_mode, "auto")
        self.assertIn("good-bundle", snap.bundles)
        self.assertNotIn("collides", snap.bundles)

    def test_registry_conf_dir_precedence_and_all_subcommands(self) -> None:
        cdir = os.path.join(self.tmp, "custom_conf")
        os.makedirs(cdir, mode=0o700)
        # Explicit conf_dir overrides MCP_REGISTRY_FILE
        resolved = registry.get_registry_path(
            conf_dir=cdir,
            env={"MCP_REGISTRY_FILE": "/should/not/win.json"},
        )
        self.assertEqual(resolved, os.path.join(cdir, "mcp_servers.json"))

        src_import = _write_text(
            os.path.join(self.tmp, "in.json"),
            json.dumps({"mcpServers": {"alpha": {"command": sys.executable, "args": ["-c", "pass"]}}}),
        )
        for argv in (
            ["import", "--conf-dir", cdir, "--json", src_import],
            ["validate", "--conf-dir", cdir, "--json"],
            ["list", "--conf-dir", cdir, "--json"],
            ["snippets", "--conf-dir", cdir, "--json"],
        ):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = registry.main(argv)
            self.assertEqual(rc, 0, msg=f"{argv}: {buf.getvalue()}")
            data = json.loads(buf.getvalue())
            self.assertTrue(data["ok"])

    def test_json_argument_parser_across_all_seven_clis(self) -> None:
        self.assertTrue(common_cli.wants_json(["--json", "--bad"]))
        self.assertTrue(common_cli.wants_json(["--format=json", "--bad"]))
        self.assertTrue(common_cli.wants_json(["--format", "json", "--bad"]))
        self.assertFalse(common_cli.wants_json(["--", "--json"]))

        cli_cases = [
            ("admin", admin._build_parser(), ["--json", "--no-such-flag"]),
            ("registry-before", registry._build_arg_parser(), ["--json", "list", "--no-such-flag"]),
            ("registry-after", registry._build_arg_parser(), ["list", "--json", "--no-such-flag"]),
            ("doctor", doctor._build_parser(), ["--json", "--no-such-flag"]),
            ("proxy", proxy_cli.build_parser(), ["--json", "--no-such-flag"]),
            ("bridge", bridge_cli.build_parser(), ["--json", "--no-such-flag"]),
            ("approve_latest", approve_latest._build_parser(), ["--json", "--no-such-flag"]),
            ("approve_redirect", approve_redirect._build_parser(), ["--json", "--no-such-flag"]),
        ]
        for label, parser, argv in cli_cases:
            out_buf = io.StringIO()
            err_buf = io.StringIO()
            with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                with self.assertRaises(SystemExit) as cm:
                    parser.parse_args(argv)
            self.assertEqual(cm.exception.code, 2, msg=label)
            self.assertEqual(err_buf.getvalue(), "", msg=label)
            payload = json.loads(out_buf.getvalue())
            self.assertFalse(payload["ok"], msg=label)
            self.assertIn("error", payload, msg=label)
            self.assertIsInstance(payload["errors"], list, msg=label)
            self.assertIn("prog", payload, msg=label)

    def test_admin_startup_validation_error_routes_to_json(self) -> None:
        out_buf = io.StringIO()
        err_buf = io.StringIO()
        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            rc = admin.main(["--json", "--host", "0.0.0.0"])
        self.assertEqual(rc, 2)
        self.assertEqual(err_buf.getvalue(), "")
        payload = json.loads(out_buf.getvalue())
        self.assertFalse(payload["ok"])
        self.assertIn("loopback", payload["error"].lower())

    def test_approve_redirect_conf_dir_and_json_timeout_error(self) -> None:
        self.assertEqual(
            approve_redirect._common_resolve_conf_dir(self.tmp),
            self.tmp,
        )
        out_buf = io.StringIO()
        err_buf = io.StringIO()
        with mock.patch.dict(os.environ, {"MCP_CLIENT_TIMEOUT": "-5"}, clear=False):
            with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                rc = approve_redirect.main(["--json", "--conf-dir", self.tmp, os.path.join(self.tmp, "loc.txt"), "19999", "1"])
        self.assertEqual(rc, 1)
        self.assertEqual(err_buf.getvalue(), "")
        payload = json.loads(out_buf.getvalue())
        self.assertFalse(payload["ok"])
        self.assertIn("MCP_CLIENT_TIMEOUT", payload["error"])

    def test_approve_latest_env_fallback_ipv6_and_loopback_validation(self) -> None:
        _write_text(
            os.path.join(self.tmp, "env"),
            "MCP_PROXY_HOST=::1\nMCP_PROXY_PORT=9220\n",
        )
        self.assertEqual(approve_latest._format_http_host("::1"), "[::1]")
        self.assertEqual(f"http://{approve_latest._format_http_host('::1')}:9220", "http://[::1]:9220")

        # Non-loopback host rejected cleanly in JSON mode
        out_buf = io.StringIO()
        err_buf = io.StringIO()
        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            rc = approve_latest.main(["--json", "--conf-dir", self.tmp, "--host", "0.0.0.0"])
        self.assertEqual(rc, 1)
        self.assertEqual(err_buf.getvalue(), "")
        payload = json.loads(out_buf.getvalue())
        self.assertFalse(payload["ok"])

    def test_admin_mcp_log_file_wiring_and_cleanup(self) -> None:
        log_path = os.path.join(self.tmp, "admin.log")
        orig_stdout = sys.stdout
        orig_stderr = sys.stderr
        with mock.patch.dict(os.environ, {"MCP_LOG_FILE": log_path}, clear=False):
            # Startup validation errors emit before redirecting stdout/stderr to MCP_LOG_FILE
            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf):
                rc_err = admin.main(["--conf-dir", self.tmp, "--port", "99999"])
            self.assertEqual(rc_err, 2)
            self.assertIn("99999", err_buf.getvalue())
            self.assertIs(sys.stdout, orig_stdout)
            self.assertIs(sys.stderr, orig_stderr)

            # Successful bind wires MCP_LOG_FILE and restores stdout/stderr in finally
            with mock.patch.object(admin.AdminServer, "serve_forever", return_value=None):
                rc_ok = admin.main(["--conf-dir", self.tmp, "--port", "0"])
        self.assertEqual(rc_ok, 0)
        self.assertIs(sys.stdout, orig_stdout)
        self.assertIs(sys.stderr, orig_stderr)
        self.assertTrue(os.path.isfile(log_path))


if __name__ == "__main__":
    unittest.main()
