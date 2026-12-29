#!/usr/bin/env python3
"""Wave 20A regression tests: unified config source, hot reload, home, quick-add, health."""

from __future__ import annotations

import io
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import threading
import unittest
from typing import Optional
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from admin_pkg import health_check_service, home_service, settings_service  # noqa: E402
from common import config_source  # noqa: E402
from proxy import internal_api  # noqa: E402


def _write_registry(path: str, servers: dict[str, dict], *, mode: str = "default") -> None:
    payload = {
        "version": 1,
        "default_server": next(iter(servers)),
        "aggregate_mode": mode,
        "servers": servers,
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh)


def _base_servers() -> dict[str, dict]:
    return {
        "alpha": {
            "command": sys.executable,
            "args": ["-c", "pass"],
            "enabled": True,
            "env": {"DEMO_API_KEY": "super-secret-xyz"},
        },
        "beta": {
            "command": sys.executable,
            "args": ["-c", "pass"],
            "enabled": True,
            "description": "Beta tools",
        },
    }


class _FakeReloadCalls:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []

    def bridge(self, method: str, path: str, **kwargs: object) -> tuple[int, dict, None]:
        self.calls.append(("bridge", f"{method} {path}"))
        if method == "GET" and path == "/healthz":
            return 200, {
                "ok": True,
                "servers": {
                    "alpha": {"state": "ready", "enabled": True},
                    "beta": {"state": "ready", "enabled": True},
                },
            }, None
        return 200, {"ok": True, "servers": ["alpha", "beta"], "default_server": "alpha"}, None

    def proxy(self, method: str, path: str, **kwargs: object) -> tuple[int, dict, None]:
        self.calls.append(("proxy", f"{method} {path}"))
        if path == "/healthz":
            return 200, {"ok": True}, None
        if path == "/internal/oauth/state":
            return 200, {"pending": [], "clients": [], "tokens": [], "proxy_reachable": True}, None
        return 200, {"ok": True, "reloaded": True}, None


class ConfigSourceTests(unittest.TestCase):
    def test_normalize_host_and_atomic_env_write_preserves_secret_lines(self) -> None:
        self.assertEqual(config_source.normalize_public_host(" Box.Tail.TS.Net. "), "box.tail.ts.net")
        for bad in ("https://x.example", "x.example/mcp", "bad host", "x:8020"):
            with self.assertRaises(ValueError):
                config_source.normalize_public_host(bad)

        with tempfile.TemporaryDirectory() as td:
            env_path = os.path.join(td, "env")
            with open(env_path, "w", encoding="utf-8") as fh:
                fh.write("# keep this comment\nSOME_API_SECRET=do-not-touch\nMCP_PUBLIC_HOST=old.example.test\n")
            config_source.write_env_updates(
                td, {"MCP_PUBLIC_HOST": "new.example.test", "MCP_BRIDGE_PORT": "9010"}
            )
            raw = pathlib.Path(env_path).read_text(encoding="utf-8")
            self.assertIn("# keep this comment", raw)
            self.assertIn("SOME_API_SECRET=do-not-touch", raw)
            self.assertIn("MCP_PUBLIC_HOST=new.example.test", raw)
            self.assertIn("MCP_BRIDGE_PORT=9010", raw)
            self.assertNotIn("old.example.test", raw)
            with self.assertRaises(ValueError):
                config_source.write_env_updates(td, {"SECRET_KEY": "x"})

            config_source.write_public_host_settings(td, public_host="box.tail.ts.net")
            self.assertEqual(
                pathlib.Path(td, "public_host").read_text(encoding="utf-8").strip(),
                "box.tail.ts.net",
            )
            host, source = config_source.resolve_live_public_host(td, base_env={})
            self.assertEqual((host, source), ("box.tail.ts.net", "env_file"))

    def test_launcher_check_is_read_only_and_reports_services(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            conf = os.path.join(td, "not-created")
            env = os.environ.copy()
            env.update({
                "MCP_CONF_DIR": conf,
                "MCP_PROXY_CONF": conf,
                "MCP_PUBLIC_HOST": "launch.example.ts.net",
            })
            proc = subprocess.run(
                [sys.executable, str(SRC / "launch.py"), "--check", "--json", "--conf-dir", conf],
                cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=20, check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            data = json.loads(proc.stdout)
            self.assertTrue(data["ok"])
            self.assertEqual(data["service"], "launcher")
            self.assertEqual(data["public_host"], "launch.example.ts.net")
            self.assertEqual(data["ports"], {"bridge": 8010, "proxy": 8020, "admin": 8030})
            self.assertEqual([s["name"] for s in data["services"]], ["bridge", "proxy", "admin"])
            self.assertFalse(os.path.exists(conf), "launcher --check must not create config dir")

    def test_launcher_persists_detected_host_and_keeps_child_env_free_of_stale_host(self) -> None:
        import launch

        with tempfile.TemporaryDirectory() as td:
            plan = {
                "conf_dir": td,
                "env": {},
                "public_host": "",
                "public_host_source": "unset",
                "detected_public_host": "",
            }
            updated = launch._persist_detected_host(
                td, plan, public_host_arg=None, detect_fn=lambda: "box.tail.ts.net"
            )
            self.assertEqual(updated["public_host"], "box.tail.ts.net")
            self.assertEqual(updated["public_host_source"], "tailscale_detected")
            self.assertIn("MCP_PUBLIC_HOST=box.tail.ts.net", pathlib.Path(td, "env").read_text(encoding="utf-8"))
            self.assertEqual(pathlib.Path(td, "public_host").read_text(encoding="utf-8").strip(), "box.tail.ts.net")
            # Launcher children bootstrap the env file themselves instead of inheriting a stale env var.
            os.environ.pop("MCP_PUBLIC_HOST", None)
            with mock.patch.dict(os.environ, {"MCP_PUBLIC_HOST": ""}, clear=False):
                resolved = launch._resolve_plan(td, base_env={})
            self.assertNotIn("MCP_PUBLIC_HOST", resolved["env"])


class SettingsServiceTests(unittest.TestCase):
    def test_get_update_writes_unified_files_reloads_and_preserves_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as td, mock.patch.dict(
            os.environ, {"MCP_PUBLIC_HOST": "", "MCP_PUBLIC_BASE_DOMAIN": ""}, clear=False
        ):
            reg = os.path.join(td, "mcp_servers.json")
            _write_registry(reg, _base_servers(), mode="default")
            with open(os.path.join(td, "env"), "w", encoding="utf-8") as fh:
                fh.write("# config\nMY_SECRET=keep\nMCP_PUBLIC_HOST=old.tail.ts.net\n")
            fake = _FakeReloadCalls()
            kwargs = {
                "conf_dir": td,
                "registry_path": reg,
                "registry_lock": threading.RLock(),
                "bridge_port": 8010,
                "proxy_port": 8020,
                "admin_port": 8030,
                "bridge_caller": fake.bridge,
                "proxy_caller": fake.proxy,
            }
            get_kwargs = {
                "conf_dir": td, "registry_path": reg, "bridge_port": 8010,
                "proxy_port": 8020, "admin_port": 8030,
            }
            status, data = settings_service.get_settings(**get_kwargs)
            self.assertEqual(status, 200)
            self.assertEqual(data["public_host"], "old.tail.ts.net")
            self.assertEqual(data["aggregate_mode"], "default")

            status, data = settings_service.update_settings(
                {
                    "public_host": "New.Tail.TS.Net.",
                    "public_base_domain": "tail.ts.net",
                    "aggregate_mode": "aggregated",
                },
                **kwargs,
            )
            self.assertEqual(status, 200, data)
            self.assertEqual(data["public_host"], "new.tail.ts.net")
            self.assertEqual(data["aggregate_mode"], "aggregated")
            self.assertEqual(data["effective_aggregate_mode"], "aggregated")
            self.assertTrue(data["reload"]["bridge"]["reloaded"])
            self.assertTrue(data["reload"]["proxy"]["reloaded"])
            self.assertIn("bridge", [c[0] for c in fake.calls])
            self.assertIn("proxy", [c[0] for c in fake.calls])

            env_text = pathlib.Path(td, "env").read_text(encoding="utf-8")
            self.assertIn("MY_SECRET=keep", env_text)
            self.assertIn("MCP_PUBLIC_HOST=new.tail.ts.net", env_text)
            self.assertIn("MCP_PUBLIC_BASE_DOMAIN=tail.ts.net", env_text)
            snap = json.loads(pathlib.Path(reg).read_text(encoding="utf-8"))
            self.assertEqual(snap["aggregate_mode"], "aggregated")
            _, settings2 = settings_service.get_settings(**get_kwargs)
            self.assertEqual(settings2["public_host"], "new.tail.ts.net")

            status, bad = settings_service.update_settings({"public_host": "https://evil/x"}, **kwargs)
            self.assertEqual(status, 400)
            self.assertEqual(bad["error"], "validation_error")
            status, bad = settings_service.update_settings({"aggregate_mode": "bogus"}, **kwargs)
            self.assertEqual(status, 400)

            status, auto = settings_service.update_settings(
                {"auto_detect_host": True}, detect_fn=lambda: "detected.tail.ts.net", **kwargs
            )
            self.assertEqual(status, 200)
            self.assertEqual(auto["public_host"], "detected.tail.ts.net")

    def test_admin_server_public_host_reads_live_env_file(self) -> None:
        import admin as admin_mod

        with tempfile.TemporaryDirectory() as td:
            srv = admin_mod.AdminServer(
                ("127.0.0.1", 0), conf_dir=td, bridge_port=1, proxy_port=1, env={}
            )
            self.addCleanup(srv.server_close)
            config_source.write_public_host_settings(td, public_host="first.tail.ts.net")
            self.assertEqual(srv.get_public_host(), "first.tail.ts.net")
            config_source.write_public_host_settings(td, public_host="second.tail.ts.net")
            self.assertEqual(srv.get_public_host(), "second.tail.ts.net")


class HomeAndHealthTests(unittest.TestCase):
    def _setup(self, td: str, servers: dict[str, dict], *, mode: str = "default") -> tuple[str, _FakeReloadCalls]:
        reg = os.path.join(td, "mcp_servers.json")
        _write_registry(reg, servers, mode=mode)
        return reg, _FakeReloadCalls()

    def test_home_statuses_urls_and_human_tool_labels(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            servers = _base_servers()
            servers["alpha"]["env"] = {"DEMO_API_KEY": "YOUR_API_KEY"}
            reg, fake = self._setup(td, servers)
            cache = {"beta": {"ok": True, "tool_count": 12}}
            _, home = home_service.get_home(
                conf_dir=td, registry_path=reg, proxy_port=8020,
                public_host="box.tail.ts.net", public_base_domain="",
                bridge_caller=fake.bridge, proxy_caller=fake.proxy,
                probe_cache=cache, detect_fn=lambda: "",
            )
            self.assertEqual(home["status"], "needs_action")
            self.assertEqual(home["status_label"], "Needs attention")
            self.assertEqual(home["gemini_url"], "https://box.tail.ts.net/mcp")
            by_id = {s["id"]: s for s in home["servers"]}
            self.assertEqual(by_id["alpha"]["status"], "needs_key")
            self.assertEqual(by_id["alpha"]["status_label"], "Missing API key (click to fill)")
            self.assertEqual(by_id["alpha"]["missing_env"], ["DEMO_API_KEY"])
            self.assertEqual(by_id["beta"]["status_label"], "Connected · 12 tools")
            self.assertNotIn("super-secret-xyz", json.dumps(home))

            servers["alpha"]["env"] = {"DEMO_API_KEY": "real-value-do-not-leak"}
            _write_registry(reg, servers)
            cache["alpha"] = {"ok": True, "tool_count": 3}
            orig_state = fake.proxy

            def proxy_with_pending(method: str, path: str, **kwargs: object) -> tuple[int, dict, None]:
                if path == "/internal/oauth/state":
                    return 200, {
                        "pending": [{
                            "request_id": "req-1", "client_id": "cid", "client_name": "Gemini Web",
                            "resource": "/mcp", "scope": "mcp:read", "expires_at": 9999999999,
                        }],
                        "clients": [], "tokens": [], "proxy_reachable": True,
                    }, None
                return orig_state(method, path, **kwargs)

            _, home_pending = home_service.get_home(
                conf_dir=td, registry_path=reg, proxy_port=8020,
                public_host="box.tail.ts.net", public_base_domain="",
                bridge_caller=fake.bridge, proxy_caller=proxy_with_pending,
                probe_cache=cache, detect_fn=lambda: "",
            )
            self.assertEqual(home_pending["status"], "waiting_auth")
            self.assertEqual(home_pending["status_label"], "Waiting for authorization")
            self.assertEqual(home_pending["pending"][0]["request_id"], "req-1")
            self.assertNotIn("real-value-do-not-leak", json.dumps(home_pending))

            _, home_ready = home_service.get_home(
                conf_dir=td, registry_path=reg, proxy_port=8020,
                public_host="box.tail.ts.net", public_base_domain="",
                bridge_caller=fake.bridge, proxy_caller=fake.proxy,
                probe_cache=cache, detect_fn=lambda: "",
            )
            self.assertEqual(home_ready["status"], "ready")
            self.assertEqual(home_ready["status_label"], "Ready")

            _, home_local = home_service.get_home(
                conf_dir=td, registry_path=reg, proxy_port=8020,
                public_host="", public_base_domain="",
                bridge_caller=fake.bridge, proxy_caller=fake.proxy,
                probe_cache=cache, detect_fn=lambda: "",
            )
            self.assertEqual(home_local["gemini_url"], "http://127.0.0.1:8020/mcp")
            self.assertEqual(home_local["status"], "needs_action")
            _, home_detected = home_service.get_home(
                conf_dir=td, registry_path=reg, proxy_port=8020,
                public_host="", public_base_domain="",
                bridge_caller=fake.bridge, proxy_caller=fake.proxy,
                probe_cache=cache, detect_fn=lambda: "det.tail.ts.net",
            )
            self.assertEqual(home_detected["public_host_source"], "tailscale_detected")
            self.assertEqual(home_detected["gemini_url"], "https://det.tail.ts.net/mcp")

    def test_quick_add_command_json_and_rejects_shell_meta(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            reg, fake = self._setup(td, _base_servers())
            kwargs = {
                "registry_path": reg, "registry_lock": threading.RLock(),
                "proxy_port": 8020, "public_host": "box.tail.ts.net",
                "public_base_domain": "", "bridge_caller": fake.bridge,
            }
            status, data = home_service.quick_add_tool(
                {"input": "npx -y @modelcontextprotocol/server-filesystem C:\\data"}, **kwargs
            )
            self.assertEqual(status, 201, data)
            self.assertEqual(data["created_ids"], ["server-filesystem"])
            snap = json.loads(pathlib.Path(reg).read_text(encoding="utf-8"))
            self.assertEqual(snap["servers"]["server-filesystem"]["command"], "npx")
            self.assertEqual(snap["servers"]["server-filesystem"]["args"][0], "-y")
            self.assertEqual(snap["servers"]["server-filesystem"]["args"][-1], "C:\\data")

            status, data = home_service.quick_add_tool(
                {"input": 'npx -y @acme/server-docs "C:\\Users\\Alice\\Docs"'}, **kwargs
            )
            self.assertEqual(status, 201, data)
            snap = json.loads(pathlib.Path(reg).read_text(encoding="utf-8"))
            self.assertEqual(snap["servers"]["server-docs"]["args"][-1], "C:\\Users\\Alice\\Docs")

            # Single-server JSON without id containing &, parentheses, and apostrophes
            special_json = {
                "command": sys.executable,
                "args": ["-c", "print('a&b (test)')", "https://example.com/?a=1&b=2"],
            }
            status, data = home_service.quick_add_tool({"input": json.dumps(special_json)}, **kwargs)
            self.assertEqual(status, 201, data)
            self.assertEqual(len(data["created_ids"]), 1)

            # Single-server JSON without id and non-list/non-str args -> HTTP 400 validation_error (never 500)
            for bad_args in (123, {"k": "v"}, True):
                status, bad = home_service.quick_add_tool(
                    {"input": json.dumps({"command": sys.executable, "args": bad_args})}, **kwargs
                )
                self.assertEqual(status, 400, bad)
                self.assertEqual(bad["error"], "validation_error")

            payload = {"mcpServers": {"gamma": {"command": sys.executable, "args": ["-c", "pass"]}}}
            status, data = home_service.quick_add_tool({"input": json.dumps(payload)}, **kwargs)
            self.assertEqual(status, 200, data)
            self.assertEqual(data["created_ids"], ["gamma"])

            status, bad = home_service.quick_add_tool({"input": "npx -y foo; rm -rf /"}, **kwargs)
            self.assertEqual(status, 400)
            self.assertEqual(bad["error"], "invalid_command")
            status, bad = home_service.quick_add_tool({"input": '{"not": "mcp"}'}, **kwargs)
            self.assertEqual(status, 400)

    def test_health_check_reports_human_issues_and_repair_actions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            reg, fake = self._setup(td, _base_servers())
            cache: dict[str, dict] = {}
            probes: dict[str, tuple[int, dict]] = {
                "alpha": (200, {"ok": True, "tools": [{"name": "a"}, {"name": "b"}], "steps": []}),
                "beta": (200, {"ok": True, "tools": [{"name": "x"}], "steps": []}),
            }
            kwargs = {
                "conf_dir": td, "registry_path": reg, "bridge_port": 8010, "proxy_port": 8020,
                "public_host": "box.tail.ts.net", "public_base_domain": "",
                "bridge_caller": fake.bridge, "proxy_caller": fake.proxy,
                "probe_cache": cache,
                "mcp_probe_fn": lambda sid: probes[sid],
                "https_probe_fn": lambda url, timeout: (True, "HTTPS reachable " + url),
            }
            status, data = health_check_service.run_health_check(**kwargs)
            self.assertEqual(status, 200)
            self.assertTrue(data["ok"], data)
            self.assertEqual(data["status"], "ready")
            ids = [c["id"] for c in data["checks"]]
            for expected in ("bridge", "proxy", "public_https", "oauth", "mcp_tools"):
                self.assertIn(expected, ids)
            self.assertEqual({s["id"]: s["tool_count"] for s in data["servers"]}, {"alpha": 2, "beta": 1})
            self.assertEqual(cache["alpha"]["tool_count"], 2)

            probes["beta"] = (200, {"ok": False, "hint": "worker failed", "steps": []})
            _, data_fail = health_check_service.run_health_check(**kwargs)
            self.assertFalse(data_fail["ok"])
            issue = next(i for i in data_fail["issues"] if i["code"] == "server_start_failed")
            self.assertEqual(issue["server_id"], "beta")
            self.assertIn("failed to start", issue["title"])

            def https_fail(url: str, timeout: float) -> tuple[bool, str]:
                return False, "timeout"

            kwargs["https_probe_fn"] = https_fail
            kwargs["proxy_port"] = 9443
            _, data_https = health_check_service.run_health_check(**kwargs)
            https_issue = next(i for i in data_https["issues"] if i["code"] == "public_https_unreachable")
            self.assertIn("port 9443", https_issue["detail"])
            self.assertNotIn("port 8020", https_issue["detail"])

            _, data_host = health_check_service.run_health_check(
                conf_dir=td, registry_path=reg, bridge_port=8010, proxy_port=8020,
                public_host="", public_base_domain="", bridge_caller=fake.bridge,
                proxy_caller=fake.proxy, probe_cache=cache,
                mcp_probe_fn=lambda sid: (200, {"ok": True, "tools": [], "steps": []}),
                https_probe_fn=lambda url, timeout: (True, "ok"),
                detect_fn=lambda: "",
            )
            host_issue = next(i for i in data_host["issues"] if i["code"] == "public_host_missing")
            self.assertEqual(host_issue["action"]["id"], "detect_public_host")

            repair_kwargs = {
                "conf_dir": td, "registry_path": reg, "registry_lock": threading.RLock(),
                "bridge_port": 8010, "proxy_port": 8020, "admin_port": 8030,
                "bridge_caller": fake.bridge, "proxy_caller": fake.proxy,
                "detect_fn": lambda: "auto.tail.ts.net",
            }
            r_status, repaired = health_check_service.repair_health(
                {"action": "detect_public_host"}, **repair_kwargs
            )
            self.assertEqual(r_status, 200, repaired)
            self.assertEqual(repaired["public_host"], "auto.tail.ts.net")
            _, reload_payload = health_check_service.repair_health(
                {"action": "reload_stack"}, **repair_kwargs
            )
            self.assertTrue(reload_payload["ok"])
            r_status, bad_action = health_check_service.repair_health(
                {"action": "nope"}, **repair_kwargs
            )
            self.assertEqual(r_status, 400)
            self.assertEqual(bad_action["error"], "invalid_action")


class ProxyInternalReloadTests(unittest.TestCase):
    def test_reload_rereads_env_file_and_writes_json(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            config_source.write_public_host_settings(td, public_host="reload.tail.ts.net")
            captured: dict[str, object] = {}

            def fake_reload_config(env: Optional[dict] = None) -> dict:
                captured.update(env or {})
                return {
                    "PUBLIC_HOST": captured.get("MCP_PUBLIC_HOST", ""),
                    "PUBLIC_BASE_DOMAIN": "",
                    "AGGREGATE_MODE": "",
                }

            class _Handler:
                command = "POST"
                wfile = io.BytesIO()
                close_connection = False

                def address_string(self) -> str:
                    return "127.0.0.1"

                def send_response(self, code: int) -> None:
                    self.status = code

                def send_header(self, key: str, value: str) -> None:
                    return

                def end_headers(self) -> None:
                    return

            handler = _Handler()
            with mock.patch.object(internal_api.config, "get_setting", return_value=td), \
                    mock.patch.object(internal_api.config, "reload_config", side_effect=fake_reload_config):
                internal_api.handle_internal_reload(handler)
            self.assertEqual(captured.get("MCP_PUBLIC_HOST"), "reload.tail.ts.net")
            body = json.loads(handler.wfile.getvalue().decode("utf-8"))
            self.assertTrue(body["ok"])
            self.assertEqual(body["public_host"], "reload.tail.ts.net")


if __name__ == "__main__":
    unittest.main()
