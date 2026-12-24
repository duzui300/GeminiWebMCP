#!/usr/bin/env python3
"""Unit tests for src/registry.py."""

import contextlib
import dataclasses
import io
import json
import os
import stat
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

import registry  # noqa: E402


def _sample_registry_dict(**overrides):
    data = {
        "version": 1,
        "default_server": "alpha",
        "servers": {
            "alpha": {
                "command": "python3",
                "args": ["-m", "alpha_mcp"],
                "env": {"API_KEY": "super-secret-alpha-token"},
                "cwd": "/tmp",
                "enabled": True,
                "description": "Alpha MCP server",
                "pool": {"pool_size": 4, "idle_ttl": 120.5},
                "auth": {"scopes": ["mcp:read", "mcp:write"]},
            },
            "beta_2": {
                "command": "npx",
                "args": ["-y", "@example/beta"],
                "enabled": False,
                "description": "Disabled beta server",
                "pool": {"pool_size": 2, "idle_ttl": 0},
                "auth": {"scopes": ["mcp:read"]},
            },
        },
    }
    data.update(overrides)
    return data


class RegistryCoreTests(unittest.TestCase):
    def setUp(self):
        registry.clear_cache()
        self.tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmpdir.cleanup)
        self.addCleanup(registry.clear_cache)

    def _reg_path(self, name="mcp_servers.json"):
        return os.path.join(self.tmpdir.name, name)

    def test_path_resolution_precedence(self):
        env = {
            "MCP_PROXY_CONF": os.path.join(self.tmpdir.name, "conf"),
            "MCP_REGISTRY_FILE": os.path.join(self.tmpdir.name, "override.json"),
        }
        # 1. Explicit path beats MCP_REGISTRY_FILE
        explicit = os.path.join(self.tmpdir.name, "explicit.json")
        self.assertEqual(registry.get_registry_path(explicit, env=env), explicit)
        # 2. MCP_REGISTRY_FILE beats MCP_PROXY_CONF
        self.assertEqual(registry.get_registry_path(env=env), env["MCP_REGISTRY_FILE"])
        # 3. MCP_PROXY_CONF/mcp_servers.json
        env_conf_only = {"MCP_PROXY_CONF": env["MCP_PROXY_CONF"]}
        self.assertEqual(
            registry.get_registry_path(env=env_conf_only),
            os.path.join(env["MCP_PROXY_CONF"], "mcp_servers.json"),
        )
        # 4. Default ~/.config/mcp-auth-proxy/mcp_servers.json
        self.assertEqual(
            registry.get_registry_path(env={}),
            os.path.join(os.path.expanduser("~/.config/mcp-auth-proxy"), "mcp_servers.json"),
        )

    def test_valid_load_immutability_and_readonly_interface(self):
        path = self._reg_path()
        registry.save_registry(_sample_registry_dict(), path=path)

        snap = registry.load_registry(path=path)
        self.assertFalse(snap.synthetic)
        self.assertEqual(snap.version, 1)
        self.assertEqual(snap.default_server, "alpha")
        self.assertEqual(snap.source_path, path)

        default_spec = registry.get_default_server(path=path)
        self.assertEqual(default_spec.id, "alpha")
        self.assertEqual(default_spec.argv, ("python3", "-m", "alpha_mcp"))
        self.assertEqual(default_spec.cwd, "/tmp")
        self.assertEqual(default_spec.env["API_KEY"], "super-secret-alpha-token")
        self.assertEqual(default_spec.pool.pool_size, 4)
        self.assertEqual(default_spec.pool.idle_ttl, 120.5)
        self.assertEqual(default_spec.auth.scopes, ("mcp:read", "mcp:write"))

        # get_server & list helpers
        self.assertIsNotNone(registry.get_server("beta_2", path=path))
        self.assertIsNone(registry.get_server("beta_2", path=path, enabled_only=True))
        self.assertIsNone(registry.get_server("nonexistent", path=path))

        enabled = registry.list_enabled_servers(path=path)
        self.assertEqual([s.id for s in enabled], ["alpha"])
        all_specs = registry.list_servers(path=path)
        self.assertEqual([s.id for s in all_specs], ["alpha", "beta_2"])

        # Immutability checks
        with self.assertRaises(dataclasses.FrozenInstanceError):
            default_spec.command = "evil"
        with self.assertRaises(TypeError):
            default_spec.env["API_KEY"] = "mutated"
        with self.assertRaises(TypeError):
            snap.servers["injected"] = default_spec
        with self.assertRaises(dataclasses.FrozenInstanceError):
            default_spec.pool.pool_size = 99

    def test_stat_signature_cache_hit_and_reload_on_change(self):
        path = self._reg_path()
        data = _sample_registry_dict()
        registry.save_registry(data, path=path)
        registry.clear_cache()

        reg = registry.ServerRegistry(path=path)
        real_open = open
        open_calls = []

        def counting_open(file, *args, **kwargs):
            if os.path.abspath(str(file)) == os.path.abspath(path):
                open_calls.append(file)
            return real_open(file, *args, **kwargs)

        with mock.patch("builtins.open", side_effect=counting_open):
            snap1 = reg.load()
            snap2 = reg.load()
            self.assertIs(snap1, snap2)
            self.assertEqual(len(open_calls), 1)

            # Update file with different content & size so stat signature changes.
            updated = _sample_registry_dict()
            updated["servers"]["alpha"]["description"] = "Updated Alpha description with more text"
            with real_open(path, "w", encoding="utf-8") as f:
                json.dump(updated, f)
            # Ensure mtime_ns also advances on coarse-granularity filesystems.
            st = os.stat(path)
            os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000))

            snap3 = reg.load()
            self.assertIsNot(snap1, snap3)
            self.assertEqual(snap3.get_default_server().description, updated["servers"]["alpha"]["description"])
            self.assertEqual(len(open_calls), 2)

            # Deleting the file clears cache and returns synthetic fallback.
            os.unlink(path)
            snap4 = reg.load()
            self.assertTrue(snap4.synthetic)

    def test_atomic_save_0600_permissions_and_cleanup(self):
        nested_dir = os.path.join(self.tmpdir.name, "nested", "conf")
        path = os.path.join(nested_dir, "mcp_servers.json")
        registry.save_registry(_sample_registry_dict(), path=path)

        self.assertTrue(os.path.isfile(path))
        # No leftover temporary files
        leftovers = [n for n in os.listdir(nested_dir) if ".tmp." in n]
        self.assertEqual(leftovers, [])

        if os.name != "nt":
            file_mode = stat.S_IMODE(os.stat(path).st_mode)
            dir_mode = stat.S_IMODE(os.stat(nested_dir).st_mode)
            self.assertEqual(file_mode, 0o600)
            self.assertEqual(dir_mode, 0o700)

        # Round-trip reload from fresh ServerRegistry
        reloaded = registry.ServerRegistry(path=path).load()
        self.assertEqual(reloaded.default_server, "alpha")
        self.assertEqual(reloaded.get_server("alpha").env["API_KEY"], "super-secret-alpha-token")

    def test_invalid_save_does_not_create_file(self):
        path = self._reg_path("should_not_exist.json")
        bad = _sample_registry_dict(default_server="missing")
        with self.assertRaises(registry.RegistryValidationError):
            registry.save_registry(bad, path=path)
        self.assertFalse(os.path.exists(path))


class RegistryValidationTests(unittest.TestCase):
    def setUp(self):
        registry.clear_cache()
        self.tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmpdir.cleanup)
        self.addCleanup(registry.clear_cache)

    def test_invalid_and_reserved_server_ids_rejected(self):
        bad_ids = [
            "",
            "Uppercase",
            "-leading-hyphen",
            "_leading_underscore",
            "has space",
            "has.dot",
            "has/slash",
            "a" * 65,
            "trailing-newline\n",
            ".",
            "..",
            ".well-known",
            "well-known",
            "healthz",
            "oauth",
            "mcp",
            "approve",
            "register",
            "authorize",
            "token",
        ]
        for bad_id in bad_ids:
            with self.subTest(server_id=bad_id):
                with self.assertRaises(registry.RegistryValidationError):
                    registry.validate_server_id(bad_id)

        # Valid boundary cases
        for good_id in ("a", "0", "a-b_c-1", "x" * 64):
            self.assertEqual(registry.validate_server_id(good_id), good_id)

    def test_default_server_must_exist_and_be_enabled(self):
        # Missing default_server
        d1 = _sample_registry_dict()
        del d1["default_server"]
        with self.assertRaises(registry.RegistryValidationError) as ctx:
            registry.validate_registry_data(d1)
        self.assertIn("default_server", str(ctx.exception))

        # Unknown default_server
        d2 = _sample_registry_dict(default_server="ghost")
        with self.assertRaises(registry.RegistryValidationError) as ctx:
            registry.validate_registry_data(d2)
        self.assertIn("ghost", str(ctx.exception))

        # Disabled default_server
        d3 = _sample_registry_dict(default_server="beta_2")
        with self.assertRaises(registry.RegistryValidationError) as ctx:
            registry.validate_registry_data(d3)
        self.assertIn("disabled", str(ctx.exception))

    def test_version_and_unknown_fields_validation(self):
        for bad_ver in (None, 0, 2, "1", True):
            with self.subTest(version=bad_ver):
                with self.assertRaises(registry.RegistryValidationError):
                    registry.validate_registry_data(_sample_registry_dict(version=bad_ver))

        # Unknown root key
        d_root = _sample_registry_dict(extra_root=123)
        with self.assertRaises(registry.RegistryValidationError) as ctx:
            registry.validate_registry_data(d_root)
        self.assertIn("extra_root", str(ctx.exception))

        # Unknown server key
        d_srv = _sample_registry_dict()
        d_srv["servers"]["alpha"]["bogus"] = True
        with self.assertRaises(registry.RegistryValidationError) as ctx:
            registry.validate_registry_data(d_srv)
        self.assertIn("servers.alpha.bogus", str(ctx.exception))

        # Unknown pool/auth key
        d_pool = _sample_registry_dict()
        d_pool["servers"]["alpha"]["pool"]["poolSize"] = 4
        with self.assertRaises(registry.RegistryValidationError) as ctx:
            registry.validate_registry_data(d_pool)
        self.assertIn("poolSize", str(ctx.exception))

    def test_field_level_validation_and_secret_hygiene(self):
        # Empty / whitespace command
        for bad_cmd in ("", "   ", 123, "bin\x00evil"):
            d = _sample_registry_dict()
            d["servers"]["alpha"]["command"] = bad_cmd
            with self.assertRaises(registry.RegistryValidationError):
                registry.validate_registry_data(d)

        # Bad args
        for bad_args in ("not-a-list", [123], ["ok", "bad\x00arg"]):
            d = _sample_registry_dict()
            d["servers"]["alpha"]["args"] = bad_args
            with self.assertRaises(registry.RegistryValidationError):
                registry.validate_registry_data(d)

        # Non-string env values must fail WITHOUT leaking raw value
        secret_int = 987654321
        d_env = _sample_registry_dict()
        d_env["servers"]["alpha"]["env"] = {"MY_SECRET_NUM": secret_int}
        with self.assertRaises(registry.RegistryValidationError) as ctx:
            registry.validate_registry_data(d_env)
        err_text = str(ctx.exception)
        self.assertIn("servers.alpha.env.MY_SECRET_NUM", err_text)
        self.assertIn("int", err_text)
        self.assertNotIn(str(secret_int), err_text)

        # Invalid env key with '=' or NUL
        for bad_key in ("", "BAD=KEY", "BAD\x00KEY"):
            d = _sample_registry_dict()
            d["servers"]["alpha"]["env"] = {bad_key: "val"}
            with self.assertRaises(registry.RegistryValidationError):
                registry.validate_registry_data(d)

        # Invalid cwd
        for bad_cwd in ("", "   ", 42, "/tmp\x00bad"):
            d = _sample_registry_dict()
            d["servers"]["alpha"]["cwd"] = bad_cwd
            with self.assertRaises(registry.RegistryValidationError):
                registry.validate_registry_data(d)

        # Invalid pool limits (including bools and NaN/inf)
        for bad_size in (0, -2, True, 2.5, "4"):
            d = _sample_registry_dict()
            d["servers"]["alpha"]["pool"]["pool_size"] = bad_size
            with self.assertRaises(registry.RegistryValidationError):
                registry.validate_registry_data(d)

        for bad_ttl in (-0.1, float("nan"), float("inf"), False, "30"):
            d = _sample_registry_dict()
            d["servers"]["alpha"]["pool"]["idle_ttl"] = bad_ttl
            with self.assertRaises(registry.RegistryValidationError):
                registry.validate_registry_data(d)

        # Invalid auth scopes
        for bad_scopes in ([], "mcp:read", [""], ["bad scope"], ['bad"scope'], [123]):
            d = _sample_registry_dict()
            d["servers"]["alpha"]["auth"]["scopes"] = bad_scopes
            with self.assertRaises(registry.RegistryValidationError):
                registry.validate_registry_data(d)

        # repr(ServerSpec) never leaks env values
        snap = registry.validate_registry_data(_sample_registry_dict())
        rep = repr(snap.get_default_server())
        self.assertIn("API_KEY", rep)
        self.assertNotIn("super-secret-alpha-token", rep)

    def test_corrupt_or_invalid_explicit_file_fails_explicitly(self):
        # Malformed JSON must raise RegistryCorruptError, NOT fall back to MCP_CHILD_CMD
        corrupt_path = os.path.join(self.tmpdir.name, "corrupt.json")
        with open(corrupt_path, "w", encoding="utf-8") as f:
            f.write("{not valid json")

        env = {"MCP_CHILD_CMD": "python3 -m fallback_server"}
        with self.assertRaises(registry.RegistryCorruptError):
            registry.load_registry(path=corrupt_path, env=env)

        # Non-object JSON root
        list_path = os.path.join(self.tmpdir.name, "list.json")
        with open(list_path, "w", encoding="utf-8") as f:
            f.write("[]")
        with self.assertRaises(registry.RegistryCorruptError):
            registry.load_registry(path=list_path, env=env)

        # Schema-invalid JSON raises RegistryValidationError, NOT fallback
        invalid_path = os.path.join(self.tmpdir.name, "invalid.json")
        with open(invalid_path, "w", encoding="utf-8") as f:
            json.dump({"version": 1, "default_server": "nope", "servers": {}}, f)
        with self.assertRaises(registry.RegistryValidationError):
            registry.load_registry(path=invalid_path, env=env)


class RegistryFallbackTests(unittest.TestCase):
    def setUp(self):
        registry.clear_cache()
        self.tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmpdir.cleanup)
        self.addCleanup(registry.clear_cache)

    def test_missing_file_synthesizes_from_mcp_child_cmd(self):
        missing = os.path.join(self.tmpdir.name, "does_not_exist.json")
        env = {
            "MCP_CHILD_CMD": 'python3 -u -c "print(\'hello world\')" --flag',
            "MCP_CHILD_POOL_SIZE": "12",
            "MCP_CHILD_IDLE_TTL": "45.5",
        }
        snap = registry.load_registry(path=missing, env=env)
        self.assertTrue(snap.synthetic)
        self.assertEqual(snap.default_server, registry.DEFAULT_SERVER_ID)
        spec = snap.get_default_server()
        self.assertTrue(spec.synthetic)
        self.assertEqual(spec.command, "python3")
        self.assertEqual(spec.args, ("-u", "-c", "print('hello world')", "--flag"))
        self.assertEqual(spec.pool.pool_size, 12)
        self.assertEqual(spec.pool.idle_ttl, 45.5)
        self.assertEqual(spec.auth.scopes, ("mcp:read", "mcp:write"))

    def test_missing_file_desktop_commander_fallback_chain(self):
        missing = os.path.join(self.tmpdir.name, "does_not_exist.json")

        # 1. Cached Desktop Commander entrypoint + node
        with mock.patch("registry.shutil.which", return_value="/usr/bin/node"), mock.patch(
            "registry._find_cached_dc_entrypoint",
            return_value="/cache/desktop-commander/dist/index.js",
        ):
            snap = registry.load_registry(path=missing, env={"MCP_DC_VERSION": "0.3.6"})
            self.assertEqual(
                snap.get_default_server().argv,
                ("/usr/bin/node", "/cache/desktop-commander/dist/index.js"),
            )

        # 2. npx fallback
        with mock.patch("registry.shutil.which", return_value=None), mock.patch(
            "registry._find_cached_dc_entrypoint", return_value=None
        ), mock.patch(
            "registry._which_executable",
            side_effect=lambda name: "/usr/bin/npx" if name == "npx" else None,
        ):
            snap = registry.load_registry(path=missing, env={"MCP_DC_VERSION": "0.4.0"})
            self.assertEqual(
                snap.get_default_server().argv,
                ("/usr/bin/npx", "-y", "@wonderwhy-er/desktop-commander@0.4.0"),
            )

        # 3. desktop-commander binary fallback
        with mock.patch("registry.shutil.which", return_value=None), mock.patch(
            "registry._find_cached_dc_entrypoint", return_value=None
        ), mock.patch(
            "registry._which_executable",
            side_effect=lambda name: "/usr/local/bin/desktop-commander"
            if name == "desktop-commander"
            else None,
        ):
            snap = registry.load_registry(path=missing, env={})
            self.assertEqual(
                snap.get_default_server().argv,
                ("/usr/local/bin/desktop-commander",),
            )

        # 4. Graceful default when nothing is on PATH
        with mock.patch("registry.shutil.which", return_value=None), mock.patch(
            "registry._find_cached_dc_entrypoint", return_value=None
        ), mock.patch("registry._which_executable", return_value=None):
            snap = registry.load_registry(path=missing, env={})
            self.assertEqual(
                snap.get_default_server().argv,
                ("npx", "-y", f"@wonderwhy-er/desktop-commander@{registry.DEFAULT_DC_VERSION}"),
            )


class RegistryImporterAndCLITests(unittest.TestCase):
    def setUp(self):
        registry.clear_cache()
        self.tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmpdir.cleanup)
        self.addCleanup(registry.clear_cache)

    def _write_json(self, name, payload):
        p = os.path.join(self.tmpdir.name, name)
        with open(p, "w", encoding="utf-8") as f:
            json.dump(payload, f)
        return p

    def test_import_claude_cursor_mcp_servers_with_normalization(self):
        source = self._write_json(
            "claude_desktop_config.json",
            {
                "mcpServers": {
                    "Filesystem Server": {
                        "command": "npx",
                        "args": ["-y", "@modelcontextprotocol/server-filesystem", "/workspace"],
                        "env": {"FS_TOKEN": "secret-fs-value-123"},
                        "cwd": "/workspace",
                    },
                    "github": {
                        "command": "npx",
                        "args": ["-y", "@modelcontextprotocol/server-github"],
                        "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": "ghp_secret_value_456"},
                    },
                    "Legacy Tool": {
                        "command": "python3",
                        "args": ["legacy.py"],
                        "disabled": True,
                    },
                }
            },
        )
        target = os.path.join(self.tmpdir.name, "mcp_servers.json")

        result = registry.import_mcp_servers(source, target_path=target, mode="replace")
        self.assertTrue(result.written)
        self.assertEqual(result.default_server, "filesystem-server")
        self.assertEqual(result.total_servers, 3)
        self.assertEqual(
            dict(result.renamed_ids),
            {"Filesystem Server": "filesystem-server", "Legacy Tool": "legacy-tool"},
        )

        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(os.stat(target).st_mode), 0o600)

        snap = registry.load_registry(path=target)
        fs_spec = snap.get_server("filesystem-server")
        self.assertIsNotNone(fs_spec)
        self.assertEqual(fs_spec.cwd, "/workspace")
        self.assertEqual(fs_spec.env["FS_TOKEN"], "secret-fs-value-123")
        self.assertEqual(snap.get_server("github").env["GITHUB_PERSONAL_ACCESS_TOKEN"], "ghp_secret_value_456")
        self.assertFalse(snap.get_server("legacy-tool").enabled)

    def test_import_detects_normalization_collisions_and_reserved_ids(self):
        collision_src = self._write_json(
            "collision.json",
            {
                "mcpServers": {
                    "My Server": {"command": "echo", "args": ["1"]},
                    "my-server": {"command": "echo", "args": ["2"]},
                }
            },
        )
        target = os.path.join(self.tmpdir.name, "out.json")
        with self.assertRaises(registry.RegistryValidationError) as ctx:
            registry.import_mcp_servers(collision_src, target_path=target)
        self.assertIn("collision", str(ctx.exception).lower())
        self.assertFalse(os.path.exists(target))

        reserved_src = self._write_json(
            "reserved.json",
            {"mcpServers": {"healthz": {"command": "echo", "args": ["hi"]}}},
        )
        with self.assertRaises(registry.RegistryValidationError) as ctx:
            registry.import_mcp_servers(reserved_src, target_path=target)
        self.assertIn("reserved", str(ctx.exception).lower())

    def test_import_merge_vs_replace_and_dry_run(self):
        target = os.path.join(self.tmpdir.name, "mcp_servers.json")
        registry.save_registry(_sample_registry_dict(), path=target)

        extra_src = self._write_json(
            "extra.json",
            {
                "mcpServers": {
                    "gamma": {"command": "python3", "args": ["-m", "gamma"]},
                }
            },
        )

        # Dry run must not modify target
        dry = registry.import_mcp_servers(extra_src, target_path=target, mode="merge", dry_run=True)
        self.assertFalse(dry.written)
        self.assertEqual(dry.total_servers, 3)
        self.assertIsNone(registry.get_server("gamma", path=target))

        # Merge keeps existing alpha/beta_2 and existing default_server ('alpha')
        merged = registry.import_mcp_servers(extra_src, target_path=target, mode="merge")
        self.assertTrue(merged.written)
        self.assertEqual(merged.default_server, "alpha")
        self.assertEqual(merged.total_servers, 3)
        self.assertIsNotNone(registry.get_server("alpha", path=target))
        self.assertIsNotNone(registry.get_server("gamma", path=target))

        # Replace drops previous servers and switches default_server to gamma
        replaced = registry.import_mcp_servers(extra_src, target_path=target, mode="replace")
        self.assertEqual(replaced.default_server, "gamma")
        self.assertEqual(replaced.total_servers, 1)
        self.assertIsNone(registry.get_server("alpha", path=target))

    def test_cli_import_validate_list_never_logs_env_values(self):
        secret_value = "TOP_SECRET_DO_NOT_PRINT_XYZ987"
        source = self._write_json(
            "cursor.json",
            {
                "mcpServers": {
                    "docs": {
                        "command": "python3",
                        "args": ["docs_mcp.py"],
                        "env": {"DOCS_API_KEY": secret_value},
                    }
                }
            },
        )
        target = os.path.join(self.tmpdir.name, "cli_registry.json")

        # 1. CLI import
        out_buf, err_buf = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            rc = registry.main(["import", source, "--output", target, "--mode", "replace"])
        self.assertEqual(rc, 0, err_buf.getvalue())
        self.assertIn("docs", out_buf.getvalue())
        self.assertNotIn(secret_value, out_buf.getvalue())
        self.assertNotIn(secret_value, err_buf.getvalue())

        # 2. CLI validate
        out_buf, err_buf = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            rc = registry.main(["validate", "--file", target])
        self.assertEqual(rc, 0, err_buf.getvalue())
        self.assertIn("Valid registry", out_buf.getvalue())

        # 3. CLI list
        out_buf, err_buf = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            rc = registry.main(["list", "--file", target])
        self.assertEqual(rc, 0, err_buf.getvalue())
        self.assertIn("docs", out_buf.getvalue())
        self.assertIn("env_keys=1", out_buf.getvalue())
        self.assertNotIn(secret_value, out_buf.getvalue())

        # 4. CLI validate on missing file returns non-zero
        out_buf, err_buf = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            rc = registry.main(["validate", "--file", os.path.join(self.tmpdir.name, "missing.json")])
        self.assertEqual(rc, 1)
        self.assertIn("not found", err_buf.getvalue())


class Wave7ARegistrySchemaTests(unittest.TestCase):
    def setUp(self):
        registry.clear_cache()
        self.tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmpdir.cleanup)
        self.addCleanup(registry.clear_cache)

    def test_valid_tools_host_alias_pool_isolation_aggregate_mode_and_bundles_roundtrip(self):
        data = {
            "version": 1,
            "default_server": "alpha",
            "aggregate_mode": "aggregated",
            "servers": {
                "alpha": {
                    "command": "python3",
                    "args": ["-m", "alpha"],
                    "host_alias": "alpha-host",
                    "pool": {"pool_size": 2, "isolation": "exclusive"},
                    "auth": {"scopes": ["mcp:read"]},
                    "tools": {"allow": ["read_*"], "deny": ["read_secret"], "prefix": "a_"},
                },
                "beta": {
                    "command": "python3",
                    "args": ["-m", "beta"],
                    "host_alias": "beta1",
                    "pool": {"pool_size": 4, "isolation": "shared", "recycle_on_close": False},
                    "auth": {"scopes": ["mcp:write"]},
                },
            },
            "bundles": {
                "dev": {
                    "servers": ["alpha", "beta"],
                    "description": "Developer bundle",
                    "tools": {"beta": {"deny": ["drop_*"], "prefix": "b_"}},
                },
                "readonly": {
                    "servers": ["alpha"],
                    "auth": {"scopes": ["custom:ro"]},
                },
            },
        }
        path = os.path.join(self.tmpdir.name, "mcp_servers.json")
        snap = registry.save_registry(data, path=path)
        reloaded = registry.load_registry(path=path)

        self.assertEqual(reloaded.aggregate_mode, "aggregated")
        alpha = reloaded.get_server("alpha")
        self.assertIsNotNone(alpha)
        self.assertEqual(alpha.host_alias, "alpha-host")
        self.assertEqual(alpha.pool.isolation, "exclusive")
        self.assertTrue(alpha.pool.recycle_on_close)  # default True for exclusive
        self.assertEqual(alpha.tools.allow, ("read_*",))
        self.assertEqual(alpha.tools.deny, ("read_secret",))
        self.assertEqual(alpha.tools.prefix, "a_")

        self.assertIs(reloaded.get_server_by_host_alias("alpha-host", enabled_only=True), alpha)
        self.assertIsNone(reloaded.get_server_by_host_alias("missing"))

        dev = reloaded.get_bundle("dev")
        self.assertIsNotNone(dev)
        self.assertEqual(dev.servers, ("alpha", "beta"))
        self.assertEqual(dev.tools["beta"].deny, ("drop_*",))
        self.assertEqual(reloaded.get_bundle_scopes("dev"), ("mcp:read", "mcp:write"))
        self.assertEqual(reloaded.get_bundle_scopes("readonly"), ("custom:ro",))
        self.assertEqual(len(snap.list_bundles()), 2)

    def test_rejects_invalid_isolation_host_alias_tools_aggregate_mode_and_bundles(self):
        # Reject per_client isolation and non-bool recycle_on_close
        d = _sample_registry_dict()
        d["servers"]["alpha"]["pool"]["isolation"] = "per_client"
        with self.assertRaises(registry.RegistryValidationError):
            registry.validate_registry_data(d)

        d = _sample_registry_dict()
        d["servers"]["alpha"]["pool"]["recycle_on_close"] = "yes"
        with self.assertRaises(registry.RegistryValidationError):
            registry.validate_registry_data(d)

        # Reject invalid/reserved/duplicate host_alias
        for bad_alias in ("UPPER", "-bad", "bad-", "has_underscore", "healthz", "a" * 64):
            d = _sample_registry_dict()
            d["servers"]["alpha"]["host_alias"] = bad_alias
            with self.subTest(host_alias=bad_alias):
                with self.assertRaises(registry.RegistryValidationError):
                    registry.validate_registry_data(d)

        d = _sample_registry_dict()
        d["servers"]["beta_2"]["enabled"] = True
        d["servers"]["alpha"]["host_alias"] = "same-host"
        d["servers"]["beta_2"]["host_alias"] = "same-host"
        with self.assertRaises(registry.RegistryValidationError) as ctx:
            registry.validate_registry_data(d)
        self.assertIn("duplicates", str(ctx.exception))

        # Reject unknown tools key
        d = _sample_registry_dict()
        d["servers"]["alpha"]["tools"] = {"allow": ["*"], "extra": 1}
        with self.assertRaises(registry.RegistryValidationError):
            registry.validate_registry_data(d)

        # Reject invalid aggregate_mode
        d = _sample_registry_dict()
        d["aggregate_mode"] = "invalid_mode"
        with self.assertRaises(registry.RegistryValidationError):
            registry.validate_registry_data(d)

        # Reject bundle colliding with server ID, reserved ID, unknown member, unknown key, unknown tool override
        d = _sample_registry_dict()
        d["bundles"] = {"alpha": {"servers": ["alpha"]}}
        with self.assertRaises(registry.RegistryValidationError):
            registry.validate_registry_data(d)

        d = _sample_registry_dict()
        d["bundles"] = {"healthz": {"servers": ["alpha"]}}
        with self.assertRaises(registry.RegistryValidationError):
            registry.validate_registry_data(d)

        d = _sample_registry_dict()
        d["bundles"] = {"dev": {"servers": ["nonexistent"]}}
        with self.assertRaises(registry.RegistryValidationError):
            registry.validate_registry_data(d)

        d = _sample_registry_dict()
        d["bundles"] = {"dev": {"servers": ["alpha"], "bogus": True}}
        with self.assertRaises(registry.RegistryValidationError):
            registry.validate_registry_data(d)

        d = _sample_registry_dict()
        d["bundles"] = {"dev": {"servers": ["alpha"], "tools": {"beta_2": {"allow": ["*"]}}}}
        with self.assertRaises(registry.RegistryValidationError):
            registry.validate_registry_data(d)


class Wave8BPreflightAndSnippetsTests(unittest.TestCase):
    def setUp(self):
        registry.clear_cache()
        self.tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmpdir.cleanup)
        self.addCleanup(registry.clear_cache)

    def test_preflight_server_spec_warns_without_leaking_secrets(self):
        secret_tok = "ghp_SuperSecretTokenValue9876543210"
        missing_cwd = os.path.join(self.tmpdir.name, "missing_dir")
        env_map = {
            "GITHUB_TOKEN": secret_tok,
            "SAFE_REF": "${GITHUB_TOKEN}",
            "PLACEHOLDER": "<ACCESS_TOKEN>",
            "NORMAL_FLAG": "true",
        }
        warnings = registry.preflight_server_spec(
            "github",
            "definitely-not-a-real-binary-xyz-999",
            cwd=missing_cwd,
            env=env_map,
        )
        codes = [w["code"] for w in warnings]
        self.assertIn("command_not_found", codes)
        self.assertIn("cwd_not_found", codes)
        self.assertIn("plaintext_secret", codes)
        # Only GITHUB_TOKEN should trigger the plaintext secret warning
        env_warnings = [w for w in warnings if w["code"] == "plaintext_secret"]
        self.assertEqual(len(env_warnings), 1)
        self.assertEqual(env_warnings[0]["field"], "env.GITHUB_TOKEN")
        # Raw secret must NEVER appear in serialized warnings
        self.assertNotIn(secret_tok, json.dumps(warnings))

        # preflight_servers_map attaches server_id
        mapped = registry.preflight_servers_map(
            {
                "github": {
                    "command": "definitely-not-a-real-binary-xyz-999",
                    "cwd": missing_cwd,
                    "env": env_map,
                }
            }
        )
        self.assertTrue(mapped)
        self.assertTrue(all(w.get("server_id") == "github" for w in mapped))
        self.assertNotIn(secret_tok, json.dumps(mapped))

    def test_build_client_snippets_with_and_without_public_host(self):
        secret_tok = "sk-ant-api03-very-secret-key-99999"
        spec = registry.ServerSpec(
            id="filesystem",
            command="npx",
            args=("-y", "@modelcontextprotocol/server-filesystem"),
            env={"API_SECRET": secret_tok},
            host_alias="fs-host",
            description="Local FS",
        )

        configured = registry.build_client_snippets(
            spec,
            public_host="mcp.example.com",
            public_base_domain="mcp.example.com",
        )
        self.assertTrue(configured["public_host_configured"])
        self.assertEqual(configured["public_url"], "https://mcp.example.com/mcp/filesystem")
        self.assertEqual(configured["aggregated_url"], "https://mcp.example.com/mcp")
        self.assertEqual(configured["subdomain_url"], "https://fs-host.mcp.example.com/mcp")
        self.assertEqual(
            {c["id"] for c in configured["clients"]},
            {"gemini_web", "claude_desktop", "cursor", "mcp_inspector", "curl"},
        )
        serialized = json.dumps(configured)
        self.assertIn("<ACCESS_TOKEN>", serialized)
        self.assertNotIn(secret_tok, serialized)

        unconfigured = registry.build_client_snippets(
            spec,
            public_host="",
            public_base_domain="",
        )
        self.assertFalse(unconfigured["public_host_configured"])
        self.assertEqual(unconfigured["primary_url"], unconfigured["local_url"])
        self.assertIn("MCP_PUBLIC_HOST is not set", unconfigured["snippets"]["gemini_web"])

    def test_cli_snippets_default_explicit_json_env_fallback_and_errors(self):
        secret_tok = "ghp_SnippetsCliSecretValue1234567890"
        reg_path = os.path.join(self.tmpdir.name, "mcp_servers.json")
        with open(reg_path, "w", encoding="utf-8") as fh:
            json.dump(
                {
                    "version": 1,
                    "default_server": "alpha",
                    "servers": {
                        "alpha": {
                            "command": "python3",
                            "args": ["-m", "alpha"],
                            "env": {"ALPHA_TOKEN": secret_tok},
                        },
                        "beta": {
                            "command": "python3",
                            "args": ["-m", "beta"],
                            "host_alias": "beta-alias",
                        },
                    },
                },
                fh,
            )

        # Write a <MCP_PROXY_CONF>/env file with public host/port + a fake secret that must never leak
        env_file = os.path.join(self.tmpdir.name, "env")
        with open(env_file, "w", encoding="utf-8") as fh:
            fh.write(
                "MCP_PUBLIC_HOST=my-host.tailnet.ts.net\n"
                "MCP_PROXY_PORT=8120\n"
                "BRIDGE_TOKEN=SHOULD_NEVER_BE_READ_OR_PRINTED\n"
            )

        # 1. Default server (no server_id arg) reads public host from <MCP_PROXY_CONF>/env
        out_buf, err_buf = io.StringIO(), io.StringIO()
        saved_env = {
            k: os.environ.get(k)
            for k in ("MCP_PROXY_CONF", "MCP_PUBLIC_HOST", "MCP_PUBLIC_BASE_DOMAIN", "MCP_PROXY_PORT")
        }
        try:
            os.environ["MCP_PROXY_CONF"] = self.tmpdir.name
            for k in ("MCP_PUBLIC_HOST", "MCP_PUBLIC_BASE_DOMAIN", "MCP_PROXY_PORT"):
                os.environ.pop(k, None)
            with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                rc = registry.main(["snippets", "--file", reg_path])
        finally:
            for k, v in saved_env.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

        self.assertEqual(rc, 0, err_buf.getvalue())
        out_text = out_buf.getvalue()
        self.assertIn("Client snippets for server: alpha (default)", out_text)
        self.assertIn("https://my-host.tailnet.ts.net/mcp/alpha", out_text)
        self.assertIn("https://my-host.tailnet.ts.net/mcp", out_text)
        self.assertIn("Gemini Web & ChatGPT", out_text)
        self.assertIn("Claude Desktop", out_text)
        self.assertIn("Cursor", out_text)
        self.assertIn("MCP Inspector", out_text)
        self.assertIn("curl Smoke Test", out_text)
        self.assertNotIn(secret_tok, out_text)
        self.assertNotIn("SHOULD_NEVER_BE_READ_OR_PRINTED", out_text)

        # 2. Explicit server_id + --json + explicit flags
        out_buf, err_buf = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            rc = registry.main(
                [
                    "snippets",
                    "beta",
                    "--file",
                    reg_path,
                    "--public-host",
                    "mcp.example.com",
                    "--public-base-domain",
                    "mcp.example.com",
                    "--proxy-port",
                    "9020",
                    "--json",
                ]
            )
        self.assertEqual(rc, 0, err_buf.getvalue())
        parsed = json.loads(out_buf.getvalue())
        self.assertEqual(parsed["server_id"], "beta")
        self.assertFalse(parsed["is_default"])
        self.assertEqual(parsed["primary_url"], "https://beta-alias.mcp.example.com/mcp")
        self.assertEqual(parsed["local_url"], "http://127.0.0.1:9020/mcp/beta")
        self.assertEqual(parsed["cli_command"], "python3 src/registry.py snippets beta")
        self.assertNotIn(secret_tok, out_buf.getvalue())

        # 3. Unknown server_id returns exit code 1 with helpful stderr
        out_buf, err_buf = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            rc = registry.main(["snippets", "does-not-exist", "--file", reg_path])
        self.assertEqual(rc, 1)
        self.assertIn("does-not-exist", err_buf.getvalue())
        self.assertIn("alpha", err_buf.getvalue())

        # 4. Invalid --proxy-port returns exit code 1
        out_buf, err_buf = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            rc = registry.main(["snippets", "--file", reg_path, "--proxy-port", "70000"])
        self.assertEqual(rc, 1)
        self.assertIn("--proxy-port", err_buf.getvalue())


if __name__ == "__main__":
    unittest.main()
