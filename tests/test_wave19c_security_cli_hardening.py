#!/usr/bin/env python3
"""Comprehensive unit & security regression tests for Wave 19C hardening.

Covers all 6 Wave 19C issues using Python 3.9+ standard library only:
  1. Windows batch shim (.cmd/.bat) cmd.exe argument injection hardening.
  2. POSIX symlink protection, unpredictable temp files, Windows ACL error propagation,
     RotatingLogStream ACLs, and locale-independent win_acl.py inspection.
  3. approve_latest.py preserving and posting request_id from store.json.
  4. Structured --json error payloads (no raw tracebacks) in approve_latest, doctor, registry.
  5. Registry CLI env-file loading and --conf-dir before/after subcommand placement.
  6. Locale-independent, targeted Windows Scheduled Task checks in doctor.
"""
from __future__ import annotations

import contextlib
import http.server
import io
import json
import os
import shutil
import socketserver
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.parse
from types import SimpleNamespace
from unittest import mock

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_SRC = os.path.join(_ROOT, "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

import approve_latest  # noqa: E402
import doctor  # noqa: E402
import registry  # noqa: E402
from common import child_cmd, files as common_files, logging as common_logging, win_acl  # noqa: E402


class TestIssue1WindowsBatchShimInjection(unittest.TestCase):
    """Issue 1: prepare_child_argv blocks cmd.exe metacharacters on .cmd/.bat shims."""

    def test_rejects_cmd_metacharacters_in_arguments(self) -> None:
        payloads = [
            "ok&calc.exe",
            "ok|whoami",
            "ok<in.txt",
            "ok>out.txt",
            "ok^&calc",
            "%COMSPEC%",
            "!PATH!",
            'foo" & calc.exe',
            "line1\n&calc.exe",
            "line1\r&calc.exe",
            "nul\x00byte",
        ]
        for bad_arg in payloads:
            with self.subTest(bad_arg=bad_arg):
                with self.assertRaises(ValueError):
                    child_cmd.prepare_child_argv(
                        [r"C:\tools\npx.cmd", "-y", bad_arg],
                        is_windows=True,
                        env={"COMSPEC": r"C:\Windows\System32\cmd.exe"},
                    )

    def test_rejects_cmd_metacharacters_in_shim_path(self) -> None:
        with self.assertRaises(ValueError):
            child_cmd.prepare_child_argv(
                [r"C:\tools\bad&name.bat", "--flag"],
                is_windows=True,
                env={"COMSPEC": r"C:\Windows\System32\cmd.exe"},
            )

    def test_allows_safe_batch_args_and_non_batch_executables(self) -> None:
        wrapped = child_cmd.prepare_child_argv(
            [r"C:\Program Files (x86)\nodejs\npx.cmd", "-y", "@wonderwhy-er/desktop-commander@0.3.6", "--port=8080"],
            is_windows=True,
            env={"COMSPEC": r"C:\Windows\System32\cmd.exe"},
        )
        self.assertEqual(
            wrapped,
            [
                r"C:\Windows\System32\cmd.exe",
                "/d",
                "/c",
                "call",
                r"C:\Program Files (x86)\nodejs\npx.cmd",
                "-y",
                "@wonderwhy-er/desktop-commander@0.3.6",
                "--port=8080",
            ],
        )
        # Non-batch .exe is not wrapped in cmd.exe and is unaffected.
        exe_argv = child_cmd.prepare_child_argv(
            [r"C:\tools\mcp.exe", "--query", "a=1&b=2"],
            is_windows=True,
        )
        self.assertEqual(exe_argv, [r"C:\tools\mcp.exe", "--query", "a=1&b=2"])


class TestIssue2SecretFilesSymlinksAndWinAcl(unittest.TestCase):
    """Issue 2: Symlink protection, unpredictable temps, Windows ACL propagation, locale-neutral ACLs."""

    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="wave19c_sec_")
        win_acl.clear_win_acl_caches()

    def tearDown(self) -> None:
        win_acl.clear_win_acl_caches()
        shutil.rmtree(self.tmp, ignore_errors=True)

    @unittest.skipIf(os.name == "nt", "POSIX symlink test")
    def test_posix_symlink_rejected_in_secret_writers_and_rotating_log(self) -> None:
        victim = os.path.join(self.tmp, "victim.txt")
        with open(victim, "w", encoding="utf-8") as fh:
            fh.write("original-content")

        link_secret = os.path.join(self.tmp, "owner_code")
        os.symlink(victim, link_secret)

        with self.assertRaises(OSError):
            common_files.write_secret_file(link_secret, "overwritten")
        with self.assertRaises(OSError):
            common_files.ensure_secret_file(link_secret, lambda: "new-secret")
        with self.assertRaises(OSError):
            common_files.atomic_write_json(link_secret, {"a": 1})

        link_log = os.path.join(self.tmp, "proxy.log")
        os.symlink(victim, link_log)
        with self.assertRaises(OSError):
            common_logging.RotatingLogStream(link_log)

        with open(victim, "r", encoding="utf-8") as fh:
            self.assertEqual(fh.read(), "original-content")

    def test_ensure_secret_file_empty_fallback_uses_unpredictable_temp_name(self) -> None:
        target = os.path.join(self.tmp, "empty_secret")
        with open(target, "w", encoding="utf-8") as fh:
            fh.write("")

        seen_tmp_paths = []

        def fake_writer(tmp_path: str, text: str) -> None:
            seen_tmp_paths.append(tmp_path)
            common_files.write_secret_file(tmp_path, text)

        with mock.patch.object(common_files.time, "sleep", return_value=None):
            val, created = common_files.ensure_secret_file(
                target,
                lambda: "generated-token-123",
                writer=fake_writer,
            )

        self.assertTrue(created)
        self.assertEqual(val, "generated-token-123")
        self.assertEqual(len(seen_tmp_paths), 1)
        predictable = f"{target}.tmp.{os.getpid()}.{threading.get_ident()}"
        self.assertNotEqual(seen_tmp_paths[0], predictable)
        self.assertTrue(seen_tmp_paths[0].endswith(".tmp"))

    def test_ensure_secret_file_empty_fallback_default_mkstemp(self) -> None:
        target = os.path.join(self.tmp, "empty_default")
        with open(target, "w", encoding="utf-8") as fh:
            fh.write("")

        with mock.patch.object(common_files.time, "sleep", return_value=None):
            val, created = common_files.ensure_secret_file(target, lambda: "mkstemp-secret")

        self.assertTrue(created)
        self.assertEqual(val, "mkstemp-secret")
        with open(target, "r", encoding="utf-8") as fh:
            self.assertEqual(fh.read(), "mkstemp-secret")

    def test_windows_acl_failure_not_silently_discarded(self) -> None:
        target = os.path.join(self.tmp, "secret_win")
        with mock.patch.object(common_files.os, "name", "nt"), \
             mock.patch.object(common_files, "_harden_windows_acl", return_value=False):
            with self.assertRaises(PermissionError):
                common_files.write_secret_file(target, "val")

        with mock.patch.object(common_files.os, "name", "nt"), \
             mock.patch.object(common_files, "_harden_windows_acl", side_effect=OSError("icacls broken")):
            with self.assertRaises(OSError):
                common_files.write_secret_file(target, "val")

    def test_rotating_log_stream_hardens_windows_acl_and_propagates_failure(self) -> None:
        log_path = os.path.join(self.tmp, "logs", "bridge.log")
        hardened = []

        def fake_harden(path: str, *, is_dir: bool = False, **_kw) -> bool:
            hardened.append((os.path.abspath(path), is_dir))
            return True

        with mock.patch.object(common_logging.os, "name", "nt"), \
             mock.patch.object(common_logging, "_harden_windows_acl", side_effect=fake_harden):
            stream = common_logging.RotatingLogStream(log_path, max_bytes=2048)
            try:
                stream.write("hello\n")
            finally:
                stream.close()

        self.assertIn((os.path.abspath(os.path.dirname(log_path)), True), hardened)
        self.assertIn((os.path.abspath(log_path), False), hardened)

        fail_log = os.path.join(self.tmp, "logs", "fail.log")
        with mock.patch.object(common_logging.os, "name", "nt"), \
             mock.patch.object(common_logging, "_harden_windows_acl", return_value=False):
            with self.assertRaises(PermissionError):
                common_logging.RotatingLogStream(fail_log)

    def test_win_acl_sddl_inspection_is_locale_independent(self) -> None:
        user_sid = "S-1-5-21-111-222-333-1001"
        good_sddl = f"D:P(A;OICI;FA;;;{user_sid})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)"
        ok, issues = win_acl.inspect_sddl_acl(good_sddl, "owner_code", current_sid=user_sid)
        self.assertTrue(ok, issues)
        self.assertEqual(issues, [])

        # Deny ACEs for Everyone (WD) should be ignored, while Allow ACE for Users (BU) fails.
        deny_only_sddl = f"D:P(D;;FA;;;WD)(A;;FA;;;{user_sid})"
        ok_deny, issues_deny = win_acl.inspect_sddl_acl(deny_only_sddl, "owner_code", current_sid=user_sid)
        self.assertTrue(ok_deny, issues_deny)

        broad_sddl = f"D:P(A;;FA;;;{user_sid})(A;;FR;;;BU)(A;;FR;;;WD)"
        bad_ok, bad_issues = win_acl.inspect_sddl_acl(broad_sddl, "owner_code", current_sid=user_sid)
        self.assertFalse(bad_ok)
        self.assertEqual(len(bad_issues), 2)
        self.assertTrue(all("broad principal" in item for item in bad_issues))

        # Live Windows path (os.name == "nt", run_fn=None) uses SDDL without invoking icacls.
        with mock.patch.object(win_acl.os, "name", "nt"), \
             mock.patch.object(win_acl, "get_current_user_identity", return_value=("HOST\\u", user_sid)), \
             mock.patch.object(win_acl, "_read_windows_sddl", return_value=good_sddl):
            sddl_ok, sddl_issues = win_acl.inspect_windows_acl(os.path.join(self.tmp, "owner_code"))
            self.assertTrue(sddl_ok, sddl_issues)

    def test_win_acl_sddl_accepts_local_admin_la_and_flags_local_guest_lg(self) -> None:
        # Built-in Local Administrator (RID 500) is abbreviated as 'LA' in Win32 SDDL.
        admin_sid = "S-1-5-21-111-222-333-500"
        la_sddl = "D:PAI(A;OICI;FA;;;LA)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
        ok, issues = win_acl.inspect_sddl_acl(la_sddl, "owner_code", current_sid=admin_sid)
        self.assertTrue(ok, issues)
        self.assertEqual(issues, [])

        # Built-in Local Guest (RID 501) is abbreviated as 'LG' and must be flagged as broad.
        lg_sddl = "D:PAI(A;OICI;FA;;;LA)(A;OICI;FR;;;LG)"
        bad_ok, bad_issues = win_acl.inspect_sddl_acl(lg_sddl, "owner_code", current_sid=admin_sid)
        self.assertFalse(bad_ok)
        self.assertEqual(len(bad_issues), 1)
        self.assertIn("broad principal", bad_issues[0])
        self.assertIn("LG", bad_issues[0])

        # DENY ACE for Local Guest should not be flagged as a broad grant.
        deny_lg_sddl = "D:PAI(D;;FA;;;LG)(A;;FA;;;LA)"
        ok_deny, issues_deny = win_acl.inspect_sddl_acl(deny_lg_sddl, "owner_code", current_sid=admin_sid)
        self.assertTrue(ok_deny, issues_deny)

    def test_win_acl_localized_icacls_german_and_french_no_false_positives(self) -> None:
        target = os.path.join(self.tmp, "conf")
        os.makedirs(target, exist_ok=True)
        de_sid_map = {
            "nt-autorität\\system": "s-1-5-18",
            "vordefiniert\\administratoren": "s-1-5-32-544",
            "jeder": "s-1-1-0",
            "vordefiniert\\benutzer": "s-1-5-32-545",
        }
        de_good = (
            f"{target} NT-AUTORITÄT\\SYSTEM:(OI)(CI)(F)\n"
            "          VORDEFINIERT\\Administratoren:(OI)(CI)(F)\n"
            "          HOST\\alice:(OI)(CI)(F)\n"
            "Ergebnis: 1 Datei(en) erfolgreich verarbeitet; bei 0 Datei(en) ist ein Verarbeitungsfehler aufgetreten.\n"
        )

        def fake_de_good(cmd, **_kw):
            if "whoami" in str(cmd[0]).lower():
                return SimpleNamespace(returncode=0, stdout='"HOST\\alice","S-1-5-21-1-2-3-1001"\n', stderr="")
            return SimpleNamespace(returncode=0, stdout=de_good, stderr="")

        ok, issues = win_acl.inspect_windows_acl(target, run_fn=fake_de_good, localized_sid_map=de_sid_map)
        self.assertTrue(ok, issues)

        de_broad = (
            f"{target} HOST\\alice:(OI)(CI)(F)\n"
            "          Jeder:(OI)(CI)(RX)\n"
        )

        def fake_de_broad(cmd, **_kw):
            if "whoami" in str(cmd[0]).lower():
                return SimpleNamespace(returncode=0, stdout='"HOST\\alice","S-1-5-21-1-2-3-1001"\n', stderr="")
            return SimpleNamespace(returncode=0, stdout=de_broad, stderr="")

        bad_ok, bad_issues = win_acl.inspect_windows_acl(target, run_fn=fake_de_broad, localized_sid_map=de_sid_map)
        self.assertFalse(bad_ok)
        self.assertTrue(any("broad principal" in i and "Jeder" in i for i in bad_issues), bad_issues)


class TestIssue3ApproveLatestRequestId(unittest.TestCase):
    """Issue 3: approve_latest.py preserves and posts request_id from store.json."""

    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="wave19c_approve_")

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_lookup_pending_record_preserves_request_id_without_origin_host(self) -> None:
        store_data = {
            "pending": {
                "mcp_req_old": {
                    "status": "pending",
                    "client_id": "mcp_cli_1",
                    "redirect_uri": "https://gemini.google.com/cb",
                    "state": "st1",
                    "code_challenge": "ch1",
                    "created_at": 100.0,
                },
                "mcp_req_latest": {
                    "status": "pending",
                    "client_id": "mcp_cli_1",
                    "redirect_uri": "https://gemini.google.com/cb",
                    "state": "st1",
                    "code_challenge": "ch1",
                    "created_at": 200.0,
                },
                "mcp_req_approved": {
                    "status": "approved",
                    "client_id": "mcp_cli_1",
                    "redirect_uri": "https://gemini.google.com/cb",
                    "state": "st1",
                    "code_challenge": "ch1",
                    "created_at": 300.0,
                },
            }
        }
        with open(os.path.join(self.tmp, "store.json"), "w", encoding="utf-8") as fh:
            json.dump(store_data, fh)

        req_id, host = approve_latest._lookup_pending_record(
            self.tmp,
            {
                "client_id": "mcp_cli_1",
                "redirect_uri": "https://gemini.google.com/cb",
                "state": "st1",
                "code_challenge": "ch1",
            },
        )
        self.assertEqual(req_id, "mcp_req_latest")
        self.assertIsNone(host)

    def test_main_includes_request_id_in_authorize_post(self) -> None:
        captured_forms = []

        class _Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length).decode("utf-8")
                captured_forms.append(urllib.parse.parse_qs(raw))
                self.send_response(302)
                self.send_header("Location", "https://gemini.google.com/cb?code=abc&state=st1")
                self.end_headers()

            def log_message(self, format: str, *args: object) -> None:
                return

        class _ReuseTCPServer(socketserver.TCPServer):
            allow_reuse_address = True

        with _ReuseTCPServer(("127.0.0.1", 0), _Handler) as httpd:
            port = httpd.server_address[1]
            t = threading.Thread(target=httpd.serve_forever, daemon=True)
            t.start()
            try:
                with open(os.path.join(self.tmp, "owner_code"), "w", encoding="utf-8") as fh:
                    fh.write("secret-owner-code\n")
                with open(os.path.join(self.tmp, "store.json"), "w", encoding="utf-8") as fh:
                    json.dump(
                        {
                            "pending": {
                                "mcp_req_live_99": {
                                    "status": "pending",
                                    "client_id": "mcp_cli_demo",
                                    "redirect_uri": "https://gemini.google.com/cb",
                                    "state": "st1",
                                    "code_challenge": "ch1",
                                    "created_at": 500.0,
                                }
                            }
                        },
                        fh,
                    )
                log_path = os.path.join(self.tmp, "proxy.log")
                with open(log_path, "w", encoding="utf-8") as fh:
                    fh.write(
                        '127.0.0.1 - - [28/Dec/2026 00:00:00] "GET /oauth/authorize?'
                        "client_id=mcp_cli_demo&redirect_uri=https%3A%2F%2Fgemini.google.com%2Fcb"
                        '&state=st1&code_challenge=ch1&code_challenge_method=S256 HTTP/1.1" 200 -\n'
                    )

                out_buf = io.StringIO()
                with contextlib.redirect_stdout(out_buf):
                    rc = approve_latest.main([
                        "--conf-dir", self.tmp,
                        "--log-file", log_path,
                        "--port", str(port),
                        "--json",
                    ])
                self.assertEqual(rc, 0, out_buf.getvalue())
                payload = json.loads(out_buf.getvalue())
                self.assertTrue(payload["ok"])
                self.assertEqual(len(captured_forms), 1)
                self.assertEqual(captured_forms[0].get("request_id"), ["mcp_req_live_99"])
                self.assertEqual(captured_forms[0].get("owner_code"), ["secret-owner-code"])
            finally:
                httpd.shutdown()


class TestIssue4StructuredJsonErrors(unittest.TestCase):
    """Issue 4: --json CLI commands emit structured JSON errors without raw tracebacks."""

    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="wave19c_jsonerr_")

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _run_cli(self, script: str, args: list[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, os.path.join(_SRC, script), *args],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )

    def test_approve_latest_json_handles_corrupt_env_and_owner_code(self) -> None:
        # Invalid UTF-8 in env file
        with open(os.path.join(self.tmp, "env"), "wb") as fh:
            fh.write(b"\xff\xfe\x80\x81")
        res = self._run_cli("approve_latest.py", ["--conf-dir", self.tmp, "--json"])
        self.assertNotEqual(res.returncode, 0)
        self.assertNotIn("Traceback", res.stderr)
        data = json.loads(res.stdout)
        self.assertFalse(data["ok"])
        self.assertTrue(data["error"])

        # Valid env, invalid UTF-8 in owner_code
        os.unlink(os.path.join(self.tmp, "env"))
        log_path = os.path.join(self.tmp, "proxy.log")
        with open(log_path, "w", encoding="utf-8") as fh:
            fh.write(
                '127.0.0.1 - - [28/Dec/2026 00:00:00] "GET /oauth/authorize?'
                'client_id=c1&redirect_uri=https%3A%2F%2Fgemini.google.com%2Fcb HTTP/1.1" 200 -\n'
            )
        with open(os.path.join(self.tmp, "owner_code"), "wb") as fh:
            fh.write(b"\xff\xfe\x80\x81")
        res2 = self._run_cli("approve_latest.py", ["--conf-dir", self.tmp, "--log-file", log_path, "--json"])
        self.assertNotEqual(res2.returncode, 0)
        self.assertNotIn("Traceback", res2.stderr)
        data2 = json.loads(res2.stdout)
        self.assertFalse(data2["ok"])
        self.assertIn("owner_code", data2["error"])

    def test_doctor_json_handles_corrupt_env_and_store(self) -> None:
        with open(os.path.join(self.tmp, "env"), "wb") as fh:
            fh.write(b"\xff\xfe\x80\x81")
        res = self._run_cli("doctor.py", ["--local-only", "--conf-dir", self.tmp, "--json"])
        self.assertNotEqual(res.returncode, 0)
        self.assertNotIn("Traceback", res.stderr)
        data = json.loads(res.stdout)
        self.assertFalse(data["ok"])
        self.assertTrue(data.get("error"))

        # Corrupt binary store.json should also return clean JSON without traceback
        os.unlink(os.path.join(self.tmp, "env"))
        with open(os.path.join(self.tmp, "store.json"), "wb") as fh:
            fh.write(b"\xff\xfe\x80\x81")
        res2 = self._run_cli("doctor.py", ["--local-only", "--conf-dir", self.tmp, "--json"])
        self.assertNotEqual(res2.returncode, 0)
        self.assertNotIn("Traceback", res2.stderr)
        data2 = json.loads(res2.stdout)
        self.assertFalse(data2["ok"])

    def test_registry_json_handles_corrupt_utf8_and_oserror(self) -> None:
        # Invalid UTF-8 in mcp_servers.json
        with open(os.path.join(self.tmp, "mcp_servers.json"), "wb") as fh:
            fh.write(b"\xff\xfe\x80\x81")
        for cmd in (
            ["validate", "--conf-dir", self.tmp, "--json"],
            ["list", "--conf-dir", self.tmp, "--json"],
            ["snippets", "--conf-dir", self.tmp, "--json"],
        ):
            res = self._run_cli("registry.py", cmd)
            self.assertNotEqual(res.returncode, 0, cmd)
            self.assertNotIn("Traceback", res.stderr, cmd)
            data = json.loads(res.stdout)
            self.assertFalse(data["ok"])
            self.assertTrue(data["error"])

        # Invalid UTF-8 in import source
        bad_src = os.path.join(self.tmp, "bad_import.json")
        with open(bad_src, "wb") as fh:
            fh.write(b"\xff\xfe\x80\x81")
        res_imp = self._run_cli("registry.py", ["import", bad_src, "--conf-dir", self.tmp, "--json"])
        self.assertNotEqual(res_imp.returncode, 0)
        self.assertNotIn("Traceback", res_imp.stderr)
        data_imp = json.loads(res_imp.stdout)
        self.assertFalse(data_imp["ok"])

        # OSError during save_registry (simulated in-process)
        os.unlink(os.path.join(self.tmp, "mcp_servers.json"))
        good_src = os.path.join(self.tmp, "good_import.json")
        with open(good_src, "w", encoding="utf-8") as fh:
            json.dump({"mcpServers": {"demo": {"command": "python3", "args": ["-V"]}}}, fh)
        out_buf = io.StringIO()
        err_buf = io.StringIO()
        with mock.patch("registry_pkg.importers.save_registry", side_effect=PermissionError("read-only fs")), \
             contextlib.redirect_stdout(out_buf), \
             contextlib.redirect_stderr(err_buf):
            rc = registry.main(["import", good_src, "--conf-dir", self.tmp, "--json"])
        self.assertEqual(rc, 1)
        self.assertEqual(err_buf.getvalue(), "")
        payload = json.loads(out_buf.getvalue())
        self.assertFalse(payload["ok"])
        self.assertIn("read-only fs", payload["error"])


class TestIssue5RegistryCliEnvAndConfDirPlacement(unittest.TestCase):
    """Issue 5: registry CLI loads <conf-dir>/env and accepts --conf-dir before/after subcommand."""

    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="wave19c_regenv_")

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_conf_dir_before_and_after_subcommand_and_env_file_settings(self) -> None:
        custom_reg = os.path.join(self.tmp, "custom_registry.json")
        with open(custom_reg, "w", encoding="utf-8") as fh:
            json.dump(
                {
                    "version": 1,
                    "default_server": "alpha",
                    "servers": {
                        "alpha": {"command": "python3", "args": ["-V"], "enabled": True},
                        "beta": {"command": "python3", "args": ["-V"], "enabled": True},
                    },
                },
                fh,
            )
        with open(os.path.join(self.tmp, "env"), "w", encoding="utf-8") as fh:
            fh.write(
                f"MCP_REGISTRY_FILE={custom_reg}\n"
                "MCP_CHILD_POOL_SIZE=4\n"
                "MCP_CHILD_IDLE_TTL=900\n"
                "MCP_AGGREGATE_MODE=off\n"
                "MCP_PUBLIC_HOST=envbox.example.ts.net\n"
            )

        clean_env = {k: v for k, v in os.environ.items() if not k.startswith("MCP_")}

        # 1. --conf-dir BEFORE subcommand (validate)
        res_val = subprocess.run(
            [sys.executable, os.path.join(_SRC, "registry.py"), "--conf-dir", self.tmp, "validate", "--json"],
            capture_output=True,
            text=True,
            env=clean_env,
            timeout=15,
            check=False,
        )
        self.assertEqual(res_val.returncode, 0, res_val.stdout + res_val.stderr)
        val_data = json.loads(res_val.stdout)
        self.assertTrue(val_data["ok"])
        self.assertEqual(val_data["path"], custom_reg)
        self.assertEqual(val_data["total_servers"], 2)

        # 2. --conf-dir BEFORE subcommand (list) respects pool settings from env file
        res_list = subprocess.run(
            [sys.executable, os.path.join(_SRC, "registry.py"), "--conf-dir", self.tmp, "list", "--json"],
            capture_output=True,
            text=True,
            env=clean_env,
            timeout=15,
            check=False,
        )
        self.assertEqual(res_list.returncode, 0, res_list.stdout + res_list.stderr)
        list_data = json.loads(res_list.stdout)
        self.assertTrue(list_data["ok"])
        alpha = next(s for s in list_data["servers"] if s["id"] == "alpha")
        self.assertEqual(alpha["pool"]["pool_size"], 4)
        self.assertEqual(alpha["pool"]["idle_ttl"], 900)

        # 3. --conf-dir AFTER subcommand (snippets) respects MCP_AGGREGATE_MODE=off and MCP_PUBLIC_HOST
        res_snip = subprocess.run(
            [sys.executable, os.path.join(_SRC, "registry.py"), "snippets", "--conf-dir", self.tmp, "--json"],
            capture_output=True,
            text=True,
            env=clean_env,
            timeout=15,
            check=False,
        )
        self.assertEqual(res_snip.returncode, 0, res_snip.stdout + res_snip.stderr)
        snip_data = json.loads(res_snip.stdout)
        self.assertTrue(snip_data["ok"])
        self.assertEqual(snip_data["public_host"], "envbox.example.ts.net")
        target_kinds = [t["kind"] for t in snip_data["targets"]]
        self.assertNotIn("aggregated", target_kinds)


class TestIssue6WindowsServiceCheckLocaleIndependent(unittest.TestCase):
    """Issue 6: Windows scheduled task check is locale-independent and queries only GeminiWebMCP tasks."""

    def test_powershell_numeric_state_codes_locale_independent(self) -> None:
        seen_cmds = []

        def fake_run(cmd, **kw):
            seen_cmds.append(cmd)
            return SimpleNamespace(
                returncode=0,
                stdout=json.dumps([
                    {"TaskName": "DesktopCommanderBridge", "State": 4},
                    {"TaskName": "McpAuthProxy", "State": 3},
                    {"TaskName": "McpAdminGui", "State": 4},
                ]),
                stderr="",
            )

        res = doctor.check_service_manager_status(
            platform_name="win32",
            which_fn=lambda name: r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
            if name == "powershell"
            else None,
            run_fn=fake_run,
        )
        self.assertEqual(res.status, "pass", res.message)
        self.assertIn("DesktopCommanderBridge (Running)", res.message)
        self.assertIn("McpAuthProxy (Ready)", res.message)
        self.assertEqual(len(seen_cmds), 1)
        self.assertIn("DesktopCommanderBridge", seen_cmds[0][-1])
        self.assertIn("Get-ScheduledTask -TaskName", seen_cmds[0][-1])

    def test_powershell_single_task_disabled_warns_and_empty_skips(self) -> None:
        # Single object JSON with Disabled (1) -> warn
        res_warn = doctor.check_service_manager_status(
            platform_name="win32",
            which_fn=lambda name: r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
            if name == "powershell"
            else None,
            run_fn=lambda cmd, **kw: SimpleNamespace(
                returncode=0,
                stdout=json.dumps({"TaskName": "DesktopCommanderBridge", "State": 1}),
                stderr="",
            ),
        )
        self.assertEqual(res_warn.status, "warn", res_warn.message)
        self.assertIn("Disabled", res_warn.message)

        # Empty stdout -> skip
        res_skip = doctor.check_service_manager_status(
            platform_name="win32",
            which_fn=lambda name: r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
            if name == "powershell"
            else None,
            run_fn=lambda cmd, **kw: SimpleNamespace(returncode=0, stdout="", stderr=""),
        )
        self.assertEqual(res_skip.status, "skip", res_skip.message)

    def test_schtasks_fallback_queries_only_named_tasks_and_handles_partial_install(self) -> None:
        seen_cmds = []

        def fake_run(cmd, **kw):
            seen_cmds.append(cmd)
            tn = cmd[cmd.index("/TN") + 1]
            if tn == "DesktopCommanderBridge":
                return SimpleNamespace(returncode=0, stdout='"\\DesktopCommanderBridge","N/A","Running"\r\n', stderr="")
            if tn == "McpAuthProxy":
                return SimpleNamespace(returncode=0, stdout='"\\McpAuthProxy","N/A","Ready"\r\n', stderr="")
            return SimpleNamespace(returncode=1, stdout="", stderr="ERROR: The system cannot find the file specified.")

        res = doctor.check_service_manager_status(
            platform_name="win32",
            which_fn=lambda name: r"C:\Windows\System32\schtasks.exe" if name == "schtasks" else None,
            run_fn=fake_run,
        )
        self.assertEqual(res.status, "pass", res.message)
        self.assertEqual(len(seen_cmds), 3)
        self.assertTrue(all("/TN" in c for c in seen_cmds))


if __name__ == "__main__":
    unittest.main()
