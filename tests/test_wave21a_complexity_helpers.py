"""Unit tests for helpers extracted during Wave 21A complexity decomposition."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path
from types import MappingProxyType
from typing import Any, Dict, List, Mapping, Optional, Tuple

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from admin_pkg.servers_import import _filter_bundles_for_import
from admin_pkg.servers_payload import (
    _merge_env_entries,
    _resolve_preserved_env_secret,
)
from admin_pkg.servers_serializers import MASKED_ENV_PLACEHOLDER
from doctor_pkg.service_managers import (
    parse_launchctl_list_output,
    parse_systemd_show_output,
    parse_windows_powershell_tasks,
)
from registry_pkg.models import (
    AuthConfig,
    BundleSpec,
    PoolConfig,
    RegistrySnapshot,
    ServerSpec,
)
from registry_pkg.validation_helpers import (
    validate_default_server_ref,
    validate_host_alias_collisions,
    validate_root_fields,
)


def _make_server(
    sid: str,
    *,
    enabled: bool = True,
    host_alias: Optional[str] = None,
) -> ServerSpec:
    return ServerSpec(
        id=sid,
        command="python3",
        args=("-m", "demo"),
        env=MappingProxyType({}),
        cwd=None,
        enabled=enabled,
        description="",
        pool=PoolConfig(),
        auth=AuthConfig(),
        tools=None,
        host_alias=host_alias,
        synthetic=False,
    )


def _make_bundle(
    bid: str,
    servers: Tuple[str, ...],
    *,
    host_alias: Optional[str] = None,
) -> BundleSpec:
    return BundleSpec(
        id=bid,
        servers=servers,
        description="",
        host_alias=host_alias,
        auth=None,
        tools=MappingProxyType({}),
    )


class TestDoctorServiceManagerParsers(unittest.TestCase):
    def test_parse_systemd_show_output_multiple_blocks(self) -> None:
        raw = (
            "Id=gemini-web-mcp-bridge.service\n"
            "LoadState=loaded\n"
            "ActiveState=active\n\n"
            "Id=gemini-web-mcp-proxy.service\n"
            "LoadState=not-found\n"
            "ActiveState=inactive\n"
        )
        units = parse_systemd_show_output(raw)
        self.assertEqual(len(units), 2)
        self.assertEqual(units[0]["Id"], "gemini-web-mcp-bridge.service")
        self.assertEqual(units[0]["ActiveState"], "active")
        self.assertEqual(units[1]["LoadState"], "not-found")

    def test_parse_launchctl_list_output(self) -> None:
        raw = (
            "PID\tStatus\tLabel\n"
            "1234\t0\tcom.mcp.desktop-commander-bridge\n"
            "-\t0\tcom.mcp.auth-proxy\n"
            "567\t0\tcom.apple.unrelated\n"
        )
        found = parse_launchctl_list_output(raw)
        self.assertEqual(found, {
            "com.mcp.desktop-commander-bridge": ("1234", "0"),
            "com.mcp.auth-proxy": ("-", "0"),
        })

    def test_parse_windows_powershell_tasks_numeric_and_localized(self) -> None:
        raw_numeric = (
            '[{"TaskName":"DesktopCommanderBridge","State":4},'
            '{"TaskName":"McpAuthProxy","State":3},'
            '{"TaskName":"McpAdminGui","State":1},'
            '{"TaskName":"OtherTask","State":4}]'
        )
        parsed = parse_windows_powershell_tasks(raw_numeric)
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed["DesktopCommanderBridge"], ("Running", True))
        self.assertEqual(parsed["McpAuthProxy"], ("Ready", True))
        self.assertEqual(parsed["McpAdminGui"], ("Disabled", False))
        self.assertNotIn("OtherTask", parsed)

        raw_localized = '{"TaskName":"\\\\McpAuthProxy","State":"正在运行"}'
        parsed_loc = parse_windows_powershell_tasks(raw_localized)
        self.assertEqual(parsed_loc, {"McpAuthProxy": ("正在运行", True)})

        self.assertEqual(parse_windows_powershell_tasks("   "), {})
        self.assertIsNone(parse_windows_powershell_tasks("{not json"))


class TestAdminEnvAndBundleHelpers(unittest.TestCase):
    def test_resolve_preserved_env_secret_and_merge(self) -> None:
        prev = {"API_KEY": "super-secret-value", "OLD_TOKEN": "tok-123"}
        val, err = _resolve_preserved_env_secret("API_KEY", "", prev)
        self.assertEqual((val, err), ("super-secret-value", None))

        val2, err2 = _resolve_preserved_env_secret("NEW_TOKEN", "OLD_TOKEN", prev)
        self.assertEqual((val2, err2), ("tok-123", None))

        val3, err3 = _resolve_preserved_env_secret("UNKNOWN", "", prev)
        self.assertIsNone(val3)
        self.assertIn("UNKNOWN", err3 or "")

        merged, merge_err = _merge_env_entries(
            {
                "env_entries": [
                    {"key": "API_KEY", "value": MASKED_ENV_PLACEHOLDER, "keep": True},
                    {"key": "RENAMED_TOKEN", "original_key": "OLD_TOKEN", "keep": True},
                    {"key": "PLAIN", "value": "hello"},
                ]
            },
            prev,
        )
        self.assertIsNone(merge_err)
        self.assertEqual(
            merged,
            {"API_KEY": "super-secret-value", "RENAMED_TOKEN": "tok-123", "PLAIN": "hello"},
        )

    def test_filter_bundles_for_import_collisions_and_missing_members(self) -> None:
        s_alpha = _make_server("alpha", host_alias="work")
        s_beta = _make_server("beta")
        bundles = {
            "valid-bundle": _make_bundle("valid-bundle", ("alpha",), host_alias="team"),
            "alpha": _make_bundle("alpha", ("alpha",)),  # collides with server ID
            "work": _make_bundle("work", ("alpha",)),  # collides with server host_alias
            "alias-hit": _make_bundle("alias-hit", ("alpha",), host_alias="work"),
            "orphan": _make_bundle("orphan", ("alpha", "removed-srv")),
        }
        snap = RegistrySnapshot(
            version=1,
            default_server="alpha",
            servers=MappingProxyType({"alpha": s_alpha, "beta": s_beta}),
            bundles=MappingProxyType(bundles),
        )
        merged_servers: Dict[str, Dict[str, Any]] = {
            "alpha": dict(s_alpha.to_dict()),
            "beta": dict(s_beta.to_dict()),
        }
        warnings: List[Mapping[str, Any]] = []
        preserved, dropped = _filter_bundles_for_import(snap, merged_servers, warnings)
        self.assertEqual(list(preserved.keys()), ["valid-bundle"])
        dropped_by_id = {d["id"]: d["reason"] for d in dropped}
        self.assertEqual(
            dropped_by_id,
            {
                "alpha": "id_collision",
                "work": "host_alias_collision",
                "alias-hit": "host_alias_collision",
                "orphan": "missing_members",
            },
        )
        self.assertEqual(len(warnings), 4)


class TestRegistryValidationHelpers(unittest.TestCase):
    def test_validate_root_fields_and_default_server_ref(self) -> None:
        errors: List[str] = []
        version, agg = validate_root_fields(
            {"version": 1, "aggregate_mode": "auto", "extra": True},
            errors,
        )
        self.assertEqual((version, agg), (1, "auto"))
        self.assertEqual(errors, ["extra: unknown root field"])

        ref_errors: List[str] = []
        servers = {
            "enabled-srv": _make_server("enabled-srv", enabled=True),
            "disabled-srv": _make_server("disabled-srv", enabled=False),
        }
        self.assertEqual(
            validate_default_server_ref({"default_server": "enabled-srv"}, servers, ref_errors),
            "enabled-srv",
        )
        self.assertEqual(ref_errors, [])
        validate_default_server_ref({"default_server": "disabled-srv"}, servers, ref_errors)
        self.assertTrue(any("disabled server" in e for e in ref_errors))

    def test_validate_host_alias_collisions_across_servers_and_bundles(self) -> None:
        servers = {
            "srv-a": _make_server("srv-a", enabled=True, host_alias="shared"),
            "srv-b": _make_server("srv-b", enabled=True, host_alias="shared"),
            "srv-c": _make_server("srv-c", enabled=False, host_alias="shared"),  # disabled: no dup error
            "srv-d": _make_server("srv-d", enabled=True, host_alias="bun-1"),  # shadows bundle ID
        }
        bundles = {
            "bun-1": _make_bundle("bun-1", ("srv-a",), host_alias="srv-b"),  # shadows server ID
            "bun-2": _make_bundle("bun-2", ("srv-a",), host_alias="shared"),  # duplicates enabled server alias
        }
        errors: List[str] = []
        validate_host_alias_collisions(servers, bundles, errors)
        joined = "\n".join(errors)
        self.assertIn("servers.srv-b.host_alias", joined)
        self.assertNotIn("servers.srv-c.host_alias", joined)
        self.assertIn("servers.srv-d.host_alias", joined)
        self.assertIn("shadows existing bundle ID 'bun-1'", joined)
        self.assertIn("bundles.bun-1.host_alias", joined)
        self.assertIn("shadows existing server ID 'srv-b'", joined)
        self.assertIn("bundles.bun-2.host_alias", joined)
        self.assertIn("duplicates host_alias", joined)


if __name__ == "__main__":
    unittest.main()
