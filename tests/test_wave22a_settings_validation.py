"""Wave 22A unit tests: env validation, writer newline guards, fresh-install settings, and error contracts."""
from __future__ import annotations

import io
import json
import os
import pathlib
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from types import SimpleNamespace
from typing import Any, Dict, List, Optional, Tuple

ROOT_DIR = pathlib.Path(__file__).resolve().parent.parent
SRC_DIR = ROOT_DIR / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import approve_redirect
from admin_pkg import http_helpers, settings_service
from bridge_pkg import http_endpoints, http_sse
from common import config_source, env_validation
from doctor_pkg import checks_config, probes
from proxy import cli as proxy_cli, errors as proxy_errors


def _ok_caller(method: str, path: str, **kwargs: Any) -> Tuple[int, Dict[str, Any], None]:
    return 200, {"ok": True}, None


def _write_registry(path: str, servers: Dict[str, Dict[str, Any]], aggregate_mode: str = "auto") -> None:
    payload = {
        "version": 1,
        "default_server": next(iter(servers.keys())),
        "aggregate_mode": aggregate_mode,
        "servers": servers,
    }
    pathlib.Path(path).write_text(json.dumps(payload), encoding="utf-8")


class TestEnvValidationAndWriterGuards(unittest.TestCase):
    def test_write_env_updates_and_format_reject_control_chars(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env_path = pathlib.Path(td) / "env"
            env_path.write_text("MCP_BRIDGE_TOKEN=secret-keep\nMCP_PROXY_PORT=8020\n", encoding="utf-8")

            for bad_val in ("8020\nMCP_BRIDGE_TOKEN=pwn", "8020\r", "8020\x00", "8020\r\nMCP_UPSTREAM_HOST=evil"):
                with self.assertRaises(ValueError):
                    config_source._format_env_value(bad_val)
                with self.assertRaises(ValueError):
                    config_source.write_env_updates(td, {"MCP_PROXY_PORT": bad_val})

            for bad_key in ("MCP_PROXY_PORT\n", "MCP_PROXY_PORT\r", "MCP_PROXY_PORT\x00"):
                with self.assertRaises(ValueError):
                    config_source.write_env_updates(td, {bad_key: "8020"})
                with self.assertRaises(ValueError):
                    config_source.write_env_updates(td, {}, remove_keys=(bad_key,))

            self.assertEqual(
                env_path.read_text(encoding="utf-8"),
                "MCP_BRIDGE_TOKEN=secret-keep\nMCP_PROXY_PORT=8020\n",
            )

    def test_settings_update_rejects_injection_types_bounds_and_parity(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            reg = os.path.join(td, "mcp_servers.json")
            env_path = pathlib.Path(td) / "env"
            env_path.write_text("MCP_BRIDGE_TOKEN=keep-secret\n", encoding="utf-8")
            kwargs: Dict[str, Any] = {
                "conf_dir": td,
                "registry_path": reg,
                "registry_lock": threading.RLock(),
                "bridge_port": 8010,
                "proxy_port": 8020,
                "admin_port": 8030,
                "bridge_caller": _ok_caller,
                "proxy_caller": _ok_caller,
                "env": {},
                "process_env": {},
            }

            invalid_cases: List[Tuple[Dict[str, Any], str]] = [
                ({"MCP_PROXY_PORT": "8021\nMCP_BRIDGE_TOKEN=evil"}, "MCP_PROXY_PORT"),
                ({"MCP_PROXY_PORT": "8021\r"}, "MCP_PROXY_PORT"),
                ({"MCP_PROXY_PORT": "8021\x00"}, "MCP_PROXY_PORT"),
                ({"MCP_PROXY_PORT": [8021]}, "MCP_PROXY_PORT"),
                ({"MCP_PROXY_PORT": {"port": 8021}}, "MCP_PROXY_PORT"),
                ({"MCP_PROXY_PORT": None}, "MCP_PROXY_PORT"),
                ({"MCP_PROXY_PORT": True}, "MCP_PROXY_PORT"),
                ({"MCP_PROXY_PORT": 0}, "MCP_PROXY_PORT"),
                ({"MCP_PROXY_PORT": 65536}, "MCP_PROXY_PORT"),
                ({"MCP_PROXY_PORT": "abc"}, "MCP_PROXY_PORT"),
                ({"MCP_ALLOW_REMOTE": "maybe"}, "MCP_ALLOW_REMOTE"),
                ({"MCP_TRUST_FORWARDED_HOST": 2}, "MCP_TRUST_FORWARDED_HOST"),
                ({"MCP_UPSTREAM_TIMEOUT": "NaN"}, "MCP_UPSTREAM_TIMEOUT"),
                ({"MCP_UPSTREAM_TIMEOUT": "inf"}, "MCP_UPSTREAM_TIMEOUT"),
                ({"MCP_UPSTREAM_TIMEOUT": "-5"}, "MCP_UPSTREAM_TIMEOUT"),
                ({"MCP_UPSTREAM_TIMEOUT": 0.5}, "MCP_UPSTREAM_TIMEOUT"),
                ({"MCP_UPSTREAM_SSE_TIMEOUT": "not-a-number"}, "MCP_UPSTREAM_SSE_TIMEOUT"),
                # Cross-field parity failures
                ({"MCP_PROXY_PORT": 8010}, "MCP_PROXY_PORT"),
                ({"MCP_ADMIN_PORT": 8020}, "MCP_ADMIN_PORT"),
                ({"MCP_UPSTREAM_TIMEOUT": 120}, "MCP_UPSTREAM_TIMEOUT"),
                ({"MCP_UPSTREAM_TIMEOUT": 60}, "MCP_UPSTREAM_TIMEOUT"),
            ]
            for env_payload, expected_field in invalid_cases:
                status, data = settings_service.update_settings(
                    {"public_host": "valid.example.ts.net", "env": env_payload},
                    **kwargs,
                )
                self.assertEqual(status, 400, f"expected 400 for {env_payload!r}, got {status}: {data}")
                self.assertEqual(data.get("field"), expected_field, data)
                self.assertIn("detail", data)

            # No partial writes occurred
            self.assertFalse((pathlib.Path(td) / "public_host").exists())
            self.assertEqual(env_path.read_text(encoding="utf-8"), "MCP_BRIDGE_TOKEN=keep-secret\n")

    def test_settings_update_normalizes_booleans_and_valid_values(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            reg = os.path.join(td, "mcp_servers.json")
            status, data = settings_service.update_settings(
                {
                    "env": {
                        "MCP_ALLOW_REMOTE": True,
                        "MCP_TRUST_FORWARDED_HOST": "no",
                        "MCP_PROXY_PORT": 8025,
                        "MCP_UPSTREAM_TIMEOUT": "150.5",
                        "MCP_UPSTREAM_SSE_TIMEOUT": 600,
                    }
                },
                conf_dir=td,
                registry_path=reg,
                registry_lock=threading.RLock(),
                bridge_port=8010,
                proxy_port=8020,
                admin_port=8030,
                bridge_caller=_ok_caller,
                proxy_caller=_ok_caller,
                env={},
                process_env={},
            )
            self.assertEqual(status, 200, data)
            env_text = (pathlib.Path(td) / "env").read_text(encoding="utf-8")
            self.assertIn("MCP_ALLOW_REMOTE=1", env_text)
            self.assertIn("MCP_TRUST_FORWARDED_HOST=0", env_text)
            self.assertIn("MCP_PROXY_PORT=8025", env_text)
            self.assertIn("MCP_UPSTREAM_TIMEOUT=150.5", env_text)
            self.assertIn("MCP_UPSTREAM_SSE_TIMEOUT=600", env_text)

    def test_shared_validation_used_by_doctor_and_proxy_cli(self) -> None:
        self.assertEqual(probes._parse_port("8080", 8020), (8080, None))
        self.assertIsNone(probes._parse_port("70000", 8020)[0])
        self.assertIsNone(probes._parse_float("nan", 10.0)[0])
        res = checks_config.check_config_parity({"MCP_PROXY_PORT": "8010", "MCP_BRIDGE_PORT": "8010"})
        self.assertEqual(res.status, "fail")
        self.assertIn("port collision", res.message)

        with tempfile.TemporaryDirectory() as td:
            ok, payload = proxy_cli.check_proxy_config(conf_dir=td, env={"MCP_PROXY_PORT": "70000"})
            self.assertFalse(ok)
            self.assertTrue(any("MCP_PROXY_PORT" in e for e in payload["errors"]))


class TestFreshInstallSyntheticRegistrySettings(unittest.TestCase):
    def test_fresh_install_host_save_and_aggregate_mode_env_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            reg = os.path.join(td, "mcp_servers.json")
            lock = threading.RLock()
            common_kwargs: Dict[str, Any] = {
                "conf_dir": td,
                "registry_path": reg,
                "registry_lock": lock,
                "bridge_port": 8010,
                "proxy_port": 8020,
                "admin_port": 8030,
                "bridge_caller": _ok_caller,
                "proxy_caller": _ok_caller,
                "env": {},
                "process_env": {},
            }

            # Fresh install: saving public_host + public_base_domain + aggregate_mode="auto" succeeds (no 409)
            st, data = settings_service.update_settings(
                {
                    "public_host": "fresh.tail.ts.net",
                    "public_base_domain": "tail.ts.net",
                    "aggregate_mode": "auto",
                },
                **common_kwargs,
            )
            self.assertEqual(st, 200, data)
            self.assertEqual((pathlib.Path(td) / "public_host").read_text(encoding="utf-8").strip(), "fresh.tail.ts.net")
            self.assertEqual((pathlib.Path(td) / "public_base_domain").read_text(encoding="utf-8").strip(), "tail.ts.net")
            env_text = (pathlib.Path(td) / "env").read_text(encoding="utf-8")
            self.assertIn("MCP_PUBLIC_HOST=fresh.tail.ts.net", env_text)
            self.assertNotIn("MCP_AGGREGATE_MODE=", env_text)
            self.assertFalse(os.path.exists(reg))

            # Explicit aggregate_mode="aggregated" persists to conf/env and shows up in GET /api/settings
            st2, data2 = settings_service.update_settings({"aggregate_mode": "aggregated"}, **common_kwargs)
            self.assertEqual(st2, 200, data2)
            self.assertEqual(data2["effective_aggregate_mode"], "aggregated")
            self.assertIn("MCP_AGGREGATE_MODE=aggregated", (pathlib.Path(td) / "env").read_text(encoding="utf-8"))

            st_get, get_data = settings_service.get_settings(
                conf_dir=td,
                registry_path=reg,
                bridge_port=8010,
                proxy_port=8020,
                admin_port=8030,
                process_env={},
            )
            self.assertEqual(st_get, 200)
            self.assertEqual(get_data["effective_aggregate_mode"], "aggregated")
            self.assertEqual(get_data["aggregate_mode_source"], "env")

            # Switching to default updates conf/env; switching back to auto removes MCP_AGGREGATE_MODE
            st3, data3 = settings_service.update_settings({"aggregate_mode": "default"}, **common_kwargs)
            self.assertEqual(st3, 200, data3)
            self.assertEqual(data3["effective_aggregate_mode"], "default")
            st4, data4 = settings_service.update_settings({"aggregate_mode": "auto"}, **common_kwargs)
            self.assertEqual(st4, 200, data4)
            self.assertNotIn("MCP_AGGREGATE_MODE=", (pathlib.Path(td) / "env").read_text(encoding="utf-8"))

    def test_invalid_aggregate_mode_or_host_writes_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            reg = os.path.join(td, "mcp_servers.json")
            st, data = settings_service.update_settings(
                {"public_host": "good.tail.ts.net", "aggregate_mode": "bogus"},
                conf_dir=td,
                registry_path=reg,
                registry_lock=threading.RLock(),
                bridge_port=8010,
                proxy_port=8020,
                admin_port=8030,
                bridge_caller=_ok_caller,
                proxy_caller=_ok_caller,
                env={},
                process_env={},
            )
            self.assertEqual(st, 400)
            self.assertEqual(data["field"], "aggregate_mode")
            self.assertFalse((pathlib.Path(td) / "public_host").exists())
            self.assertFalse((pathlib.Path(td) / "env").exists())

    def test_non_synthetic_registry_updates_json_and_clears_env_override(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            reg = os.path.join(td, "mcp_servers.json")
            _write_registry(reg, {"alpha": {"command": sys.executable, "args": ["-c", "pass"]}})
            config_source.write_env_updates(td, {"MCP_AGGREGATE_MODE": "default"})
            st, data = settings_service.update_settings(
                {"aggregate_mode": "aggregated"},
                conf_dir=td,
                registry_path=reg,
                registry_lock=threading.RLock(),
                bridge_port=8010,
                proxy_port=8020,
                admin_port=8030,
                bridge_caller=_ok_caller,
                proxy_caller=_ok_caller,
                env={},
                process_env={},
            )
            self.assertEqual(st, 200, data)
            reg_obj = json.loads(pathlib.Path(reg).read_text(encoding="utf-8"))
            self.assertEqual(reg_obj["aggregate_mode"], "aggregated")
            self.assertNotIn("MCP_AGGREGATE_MODE=", (pathlib.Path(td) / "env").read_text(encoding="utf-8"))


class TestErrorContractsWave22A(unittest.TestCase):
    def test_bridge_internal_reload_canonical_codes_and_enrichment(self) -> None:
        sent: List[Tuple[int, Dict[str, Any]]] = []

        class _FakeBridgeHandler:
            def __init__(self, exc: Exception) -> None:
                self._exc = exc
                self.server = SimpleNamespace(
                    config=SimpleNamespace(conf_dir=""),
                    registry=SimpleNamespace(reload=self._fail),
                )

            def _fail(self) -> None:
                raise self._exc

            def _read_body(self) -> Tuple[bytes, int]:
                return b"{}", 0

            def _send_json(self, status: int, obj: Dict[str, Any]) -> None:
                sent.append((status, http_sse._enrich_bridge_error(status, obj)))

        http_endpoints.handle_internal_reload(_FakeBridgeHandler(ValueError("bad registry")))  # type: ignore[arg-type]
        http_endpoints.handle_internal_reload(_FakeBridgeHandler(RuntimeError("io boom")))  # type: ignore[arg-type]

        st_400, body_400 = sent[0]
        self.assertEqual(st_400, 400)
        self.assertEqual(body_400["error"], "reload_config_error")
        self.assertEqual(body_400["detail"], "bad registry")
        self.assertFalse(body_400["retryable"])
        self.assertIn("mcp_servers.json", body_400["hint"])

        st_500, body_500 = sent[1]
        self.assertEqual(st_500, 500)
        self.assertEqual(body_500["error"], "reload_failed")
        self.assertEqual(body_500["detail"], "io boom")
        self.assertTrue(body_500["retryable"])
        self.assertIn("bridge logs", body_500["hint"].lower())

    def test_proxy_reload_error_codes_enriched(self) -> None:
        unset = proxy_errors.enrich_http_error_obj(400, {"error": "conf_dir_unset"})
        self.assertEqual(unset["error"], "conf_dir_unset")
        self.assertIn("MCP_PROXY_CONF", unset["hint"])
        self.assertFalse(unset["retryable"])

        failed = proxy_errors.enrich_http_error_obj(400, {"error": "reload_failed", "detail": "bad timeout"})
        self.assertEqual(failed["error"], "reload_failed")
        self.assertEqual(failed["detail"], "bad timeout")
        self.assertIn("env", failed["hint"].lower())
        self.assertFalse(failed["retryable"])

    def test_admin_call_reload_forwards_detail_and_error_description(self) -> None:
        r1 = settings_service._call_reload(
            lambda m, p, **kw: (400, {"error": "reload_config_error", "detail": "bad json"}, None),
            "bridge",
        )
        self.assertEqual(r1["error"], "reload_config_error")
        self.assertEqual(r1["detail"], "bad json")

        r2 = settings_service._call_reload(
            lambda m, p, **kw: (400, {"error": "conf_dir_unset", "error_description": "conf dir missing"}, None),
            "proxy",
        )
        self.assertEqual(r2["error"], "conf_dir_unset")
        self.assertEqual(r2["detail"], "conf dir missing")

        r3 = settings_service._call_reload(
            lambda m, p, **kw: (500, {"error": "reload_failed", "detail": "   "}, None),
            "bridge",
        )
        self.assertEqual(r3["error"], "reload_failed")
        self.assertNotIn("detail", r3)

        r4 = settings_service._call_reload(lambda m, p, **kw: (502, "bad gateway", None), "bridge")
        self.assertEqual(r4["error"], "HTTP 502")
        self.assertNotIn("detail", r4)

    def test_admin_error_meta_registers_simple_mode_codes(self) -> None:
        for code, expected_retryable in (
            ("config_write_error", True),
            ("detected_host_unavailable", False),
            ("invalid_action", False),
            ("invalid_command", False),
        ):
            self.assertIn(code, http_helpers._ADMIN_ERROR_META)
            enriched = http_helpers._enrich_admin_error(400, {"error": code})
            self.assertEqual(enriched["retryable"], expected_retryable)
            self.assertNotEqual(enriched["hint"], http_helpers._HTTP_ERROR_MAP[400][2])

    def test_approve_redirect_json_handles_non_utf8_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bad_file = pathlib.Path(td) / "loc.txt"
            bad_file.write_bytes(b"\xff\xfe\x80invalid-utf8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = approve_redirect.main(["--json", str(bad_file)])
            self.assertEqual(rc, 1)
            payload = json.loads(buf.getvalue())
            self.assertFalse(payload["ok"])
            self.assertIn("failed to read location file", payload["error"])


if __name__ == "__main__":
    unittest.main()
