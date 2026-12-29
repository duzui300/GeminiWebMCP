#!/usr/bin/env python3
"""Targeted unit tests for Wave 15A modularity, deduplication, and typing boundaries."""

from __future__ import annotations

import ast
import dataclasses
import email.message
import io
import os
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC_DIR = ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))


class _FakeRequestHandler:
    """Minimal HTTP request handler double for common.http_body tests."""

    def __init__(self, body: bytes, headers: dict) -> None:
        self.rfile = io.BytesIO(body)
        msg = email.message.Message()
        for k, v in headers.items():
            msg[k] = v
        self.headers = msg
        self.close_connection = False


class Wave15AModularityInvariantsTests(unittest.TestCase):
    def test_all_src_python_files_under_600_lines(self):
        """Every Python module under src/ must remain strictly under 600 lines."""
        oversized = []
        for path in sorted(SRC_DIR.rglob("*.py")):
            line_count = len(path.read_text(encoding="utf-8").splitlines())
            if line_count >= 600:
                oversized.append((str(path.relative_to(ROOT)), line_count))
        self.assertEqual(
            oversized,
            [],
            f"Found Python module(s) under src/ with >= 600 lines: {oversized}",
        )

    def test_no_dead_type_ignore_no_redef_shims_in_src(self):
        """No dead '# type: ignore[no-redef]' import shims should remain in src/."""
        offenders = []
        for path in sorted(SRC_DIR.rglob("*.py")):
            text = path.read_text(encoding="utf-8")
            if "type: ignore[no-redef]" in text:
                offenders.append(str(path.relative_to(ROOT)))
        self.assertEqual(offenders, [], f"Unexpected no-redef shims in: {offenders}")

    def test_proxy_origin_has_no_import_of_proxy_routing(self):
        """src/proxy/origin.py and registry_loader.py must not import proxy.routing."""
        for rel in ("proxy/origin.py", "proxy/registry_loader.py"):
            tree = ast.parse((SRC_DIR / rel).read_text(encoding="utf-8"), filename=rel)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn("routing", alias.name.split("."), f"{rel} imports {alias.name}")
                elif isinstance(node, ast.ImportFrom):
                    mod = node.module or ""
                    self.assertNotIn("routing", mod.split("."), f"{rel} imports from {mod}")
                    for alias in node.names:
                        self.assertNotEqual(alias.name, "routing", f"{rel} imports routing")

    def test_no_python_import_cycles_in_src(self):
        """Non-__init__.py modules under src/ must form an acyclic import graph (including lazy imports)."""
        modules = {}
        for path in sorted(SRC_DIR.rglob("*.py")):
            if path.name == "__init__.py":
                continue
            rel = path.relative_to(SRC_DIR)
            mod_name = ".".join(rel.with_suffix("").parts)
            modules[mod_name] = path

        graph = {m: set() for m in modules}

        def _resolve_target(current_mod: str, level: int, module: str | None) -> str:
            if level == 0:
                return module or ""
            pkg_parts = current_mod.split(".")[:-level]
            if module:
                pkg_parts.extend(module.split("."))
            return ".".join(pkg_parts)

        for mod_name, path in modules.items():
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name in modules and alias.name != mod_name:
                            graph[mod_name].add(alias.name)
                elif isinstance(node, ast.ImportFrom):
                    base = _resolve_target(mod_name, node.level, node.module)
                    if base in modules and base != mod_name:
                        graph[mod_name].add(base)
                    for alias in node.names:
                        cand = f"{base}.{alias.name}" if base else alias.name
                        if cand in modules and cand != mod_name:
                            graph[mod_name].add(cand)

        # Tarjan's strongly connected components algorithm
        index = 0
        stack = []
        on_stack = set()
        indices = {}
        lowlink = {}
        sccs = []

        def strongconnect(v: str) -> None:
            nonlocal index
            indices[v] = index
            lowlink[v] = index
            index += 1
            stack.append(v)
            on_stack.add(v)

            for w in sorted(graph[v]):
                if w not in indices:
                    strongconnect(w)
                    lowlink[v] = min(lowlink[v], lowlink[w])
                elif w in on_stack:
                    lowlink[v] = min(lowlink[v], indices[w])

            if lowlink[v] == indices[v]:
                comp = []
                while True:
                    w = stack.pop()
                    on_stack.remove(w)
                    comp.append(w)
                    if w == v:
                        break
                if len(comp) > 1:
                    sccs.append(sorted(comp))

        for v in sorted(graph):
            if v not in indices:
                strongconnect(v)

        self.assertEqual(
            sccs,
            [],
            f"Found Python import cycle(s) among non-__init__.py src/ modules: {sccs}",
        )

    def test_admin_facade_and_pool_boundaries(self):
        """src/admin.py < 200 lines, admin_pkg/config.py has no admin back-import, bridge_pkg/pool.py has no PoolRegistry."""
        admin_lines = len((SRC_DIR / "admin.py").read_text(encoding="utf-8").splitlines())
        self.assertLess(admin_lines, 200, f"src/admin.py has {admin_lines} lines (must be < 200)")

        cfg_source = (SRC_DIR / "admin_pkg" / "config.py").read_text(encoding="utf-8")
        self.assertLess(len(cfg_source.splitlines()), 250)
        self.assertNotIn("import admin", cfg_source)
        self.assertNotIn('sys.modules.get("admin")', cfg_source)
        self.assertNotIn("_default_handler_class", cfg_source)

        pool_source = (SRC_DIR / "bridge_pkg" / "pool.py").read_text(encoding="utf-8")
        self.assertNotIn("pool_registry", pool_source)
        self.assertNotIn("PoolRegistry", pool_source)

    def test_wave21a_proxy_and_approve_facade_boundaries(self):
        """src/server.py & src/approve_latest.py are thin static shims (< 200 lines, 0 globals()); oauth_service has no server import."""
        server_src = (SRC_DIR / "server.py").read_text(encoding="utf-8")
        self.assertLess(len(server_src.splitlines()), 200, "src/server.py must be < 200 lines")
        self.assertNotIn("globals()", server_src)
        server_tree = ast.parse(server_src, filename="src/server.py")
        top_defs = [
            n.name for n in server_tree.body
            if isinstance(n, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
        ]
        self.assertEqual(top_defs, [], f"src/server.py must not define top-level classes/functions: {top_defs}")

        approve_src = (SRC_DIR / "approve_latest.py").read_text(encoding="utf-8")
        self.assertLess(len(approve_src.splitlines()), 200, "src/approve_latest.py must be < 200 lines")
        self.assertNotIn("globals()", approve_src)

        oauth_svc_src = (SRC_DIR / "admin_pkg" / "oauth_service.py").read_text(encoding="utf-8")
        oauth_svc_tree = ast.parse(oauth_svc_src, filename="src/admin_pkg/oauth_service.py")
        imported_server = False
        for node in ast.walk(oauth_svc_tree):
            if isinstance(node, ast.Import):
                if any(a.name == "server" for a in node.names):
                    imported_server = True
            elif isinstance(node, ast.ImportFrom) and node.module == "server":
                imported_server = True
        self.assertFalse(imported_server, "src/admin_pkg/oauth_service.py must not import server facade")

    def test_wave21a_cyclomatic_complexity_guardrails(self):
        """Refactored target functions & helper modules stay CC <= 20; no function under src/ exceeds CC 24."""
        def _mccabe_cc(func_node: ast.AST) -> int:
            score = 1

            def _walk(node: ast.AST) -> None:
                nonlocal score
                for child in ast.iter_child_nodes(node):
                    if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                        continue
                    if isinstance(child, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler, ast.IfExp)):
                        score += 1
                    elif isinstance(child, ast.BoolOp):
                        score += len(child.values) - 1
                    elif isinstance(child, ast.comprehension):
                        score += 1 + len(child.ifs)
                    _walk(child)

            _walk(func_node)
            return score

        targets = [
            ("doctor_pkg/checks_services.py", "check_service_manager_status"),
            ("doctor_pkg/checks_multimcp.py", "check_subdomain_oauth_metadata"),
            ("doctor_pkg/checks_runtime.py", "check_registry_validity"),
            ("admin_pkg/servers_payload.py", "_parse_pool_config"),
            ("admin_pkg/servers_payload.py", "_parse_tools_config"),
            ("admin_pkg/servers_payload.py", "_merge_env_entries"),
            ("admin_pkg/servers_payload.py", "extract_server_payload_detailed"),
            ("admin_pkg/servers_import.py", "import_servers"),
            ("admin_pkg/servers_service.py", "validate_server"),
            ("admin_pkg/bundles_service.py", "_extract_bundle_payload"),
            ("registry_pkg/validation.py", "validate_registry_data"),
            # Wave 23A refactored targets (CC <= 20)
            ("admin_pkg/health_check_service.py", "run_health_check"),
            ("admin_pkg/mcp_tester.py", "build_step_hint"),
            ("admin_pkg/home_service.py", "get_home"),
            ("admin_pkg/settings_service.py", "update_settings"),
            ("admin_pkg/api_router.py", "_dispatch_api"),
            ("bridge_pkg/multiplex_reconcile.py", "reconcile_one_session_locked"),
            ("doctor_pkg/checks_config.py", "check_bridge_token_alignment"),
            ("doctor_pkg/checks_config.py", "check_config_parity"),
            ("doctor_pkg/checks_network.py", "check_tailscale_funnel"),
            ("registry_pkg/importers.py", "import_mcp_servers"),
            ("registry_pkg/importers.py", "preflight_server_spec"),
            ("registry_pkg/cli.py", "main"),
            ("registry_pkg/validation.py", "_validate_server_entry"),
            ("registry_pkg/validation.py", "_validate_bundles"),
            ("common/win_acl.py", "inspect_windows_acl"),
            ("approve_pkg/target_host.py", "_lookup_pending_record"),
            ("proxy/security.py", "_valid_authorize_origin"),
            ("proxy/internal_api.py", "handle_internal"),
        ]
        target_violations = []
        for rel_path, func_name in targets:
            tree = ast.parse((SRC_DIR / rel_path).read_text(encoding="utf-8"), filename=rel_path)
            matched = [
                n for n in ast.walk(tree)
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == func_name
            ]
            self.assertTrue(matched, f"Expected function {rel_path}:{func_name} not found")
            for fn in matched:
                score = _mccabe_cc(fn)
                if score > 20:
                    target_violations.append(f"{rel_path}:{func_name} CC={score}")
                if rel_path == "admin_pkg/api_router.py" and func_name == "_dispatch_api":
                    self.assertLessEqual(score, 12, f"_dispatch_api CC={score} must be <= 12")
        self.assertEqual(target_violations, [], f"Target functions exceeded CC <= 20: {target_violations}")

        helper_violations = []
        for rel_path in (
            "doctor_pkg/service_managers.py",
            "registry_pkg/validation_helpers.py",
            "bridge_pkg/multiplex_reconcile.py",
            "admin_pkg/static_assets.py",
            "admin_pkg/api_router.py",
            "registry_pkg/cli_parser.py",
            "common/win_acl_eval.py",
        ):
            tree = ast.parse((SRC_DIR / rel_path).read_text(encoding="utf-8"), filename=rel_path)
            for fn in ast.walk(tree):
                if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    score = _mccabe_cc(fn)
                    if score > 20:
                        helper_violations.append(f"{rel_path}:{fn.name} CC={score}")
        self.assertEqual(helper_violations, [], f"Helper module functions exceeded CC <= 20: {helper_violations}")

        repo_violations = []
        for py_path in sorted(SRC_DIR.rglob("*.py")):
            tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
            for fn in ast.walk(tree):
                if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    score = _mccabe_cc(fn)
                    if score > 24:
                        rel = py_path.relative_to(SRC_DIR)
                        repo_violations.append(f"{rel}:{fn.name} CC={score}")
        self.assertEqual(repo_violations, [], f"Functions under src/ exceeded CC <= 24 ceiling: {repo_violations}")

    def test_wave23a_headroom_and_oauth_typing_guardrails(self):
        """Wave 23A extracted modules keep strict line headroom and zero OAuth # type: ignore."""
        line_budgets = [
            ("bridge_pkg/multiplex_sessions.py", 400),
            ("bridge_pkg/multiplex_reconcile.py", 400),
            ("admin_pkg/http_handler.py", 300),
            ("admin_pkg/static_assets.py", 400),
            ("admin_pkg/api_router.py", 400),
        ]
        for rel_path, budget in line_budgets:
            lines = len((SRC_DIR / rel_path).read_text(encoding="utf-8").splitlines())
            self.assertLess(lines, budget, f"src/{rel_path} has {lines} lines (must be < {budget})")

        zero_ignore_files = (
            "proxy/oauth.py",
            "proxy/oauth_consent.py",
            "proxy/internal_api.py",
            "proxy/store.py",
            "proxy/oauth_authorize.py",
            "common/oauth_store.py",
        )
        for rel_path in zero_ignore_files:
            text = (SRC_DIR / rel_path).read_text(encoding="utf-8")
            self.assertNotIn("# type: ignore", text, f"Unexpected '# type: ignore' in src/{rel_path}")


class Wave15ADoctorAndDiagnosticsBoundaryTests(unittest.TestCase):
    def test_doctor_public_api_and_metadata_canonical(self):
        """doctor exposes public http_get_local, canonical CHECK_METADATA, and PLACEHOLDER_PUBLIC_HOST."""
        import doctor
        import doctor_pkg

        self.assertIs(doctor.http_get_local, doctor_pkg.http_get_local)
        self.assertEqual(doctor.PLACEHOLDER_PUBLIC_HOST, "mcp.example.com")
        self.assertNotIn("node_npx", doctor.CHECK_METADATA)
        self.assertIn("python_version", doctor.CHECK_METADATA)
        self.assertTrue(len(doctor.CATEGORY_ORDER) >= 4)

    def test_diagnostics_service_uses_public_doctor_boundaries(self):
        """admin_pkg.diagnostics_service uses doctor public APIs instead of private _http_get_local."""
        diag_path = SRC_DIR / "admin_pkg" / "diagnostics_service.py"
        source = diag_path.read_text(encoding="utf-8")
        self.assertNotIn("_http_get_local", source)
        self.assertIn("http_get_local", source)
        self.assertIn("PLACEHOLDER_PUBLIC_HOST", source)


class Wave15ACommonHttpBodyTests(unittest.TestCase):
    def test_invalid_transfer_encoding_sets_close_connection(self):
        from common.http_body import read_request_body

        handler = _FakeRequestHandler(b"hello", {"Transfer-Encoding": "gzip"})
        body, status = read_request_body(handler, max_bytes=1024, timeout=5.0)
        self.assertIsNone(body)
        self.assertEqual(status, 400)
        self.assertTrue(handler.close_connection)

    def test_conflicting_cl_and_te_sets_close_connection(self):
        from common.http_body import read_request_body

        handler = _FakeRequestHandler(
            b"0\r\n\r\n",
            {"Transfer-Encoding": "chunked", "Content-Length": "5"},
        )
        body, status = read_request_body(handler, max_bytes=1024, timeout=5.0)
        self.assertIsNone(body)
        self.assertEqual(status, 400)
        self.assertTrue(handler.close_connection)

    def test_oversized_content_length_sets_close_connection(self):
        from common.http_body import read_request_body

        handler = _FakeRequestHandler(b"abcdef", {"Content-Length": "6"})
        body, status = read_request_body(handler, max_bytes=4, timeout=5.0)
        self.assertIsNone(body)
        self.assertEqual(status, 413)
        self.assertTrue(handler.close_connection)

    def test_oversized_chunked_body_sets_close_connection(self):
        from common.http_body import read_request_body

        handler = _FakeRequestHandler(
            b"6\r\nabcdef\r\n0\r\n\r\n",
            {"Transfer-Encoding": "chunked"},
        )
        body, status = read_request_body(handler, max_bytes=4, timeout=5.0)
        self.assertIsNone(body)
        self.assertEqual(status, 413)
        self.assertTrue(handler.close_connection)

    def test_valid_chunked_body_reads_cleanly(self):
        from common.http_body import read_request_body

        handler = _FakeRequestHandler(
            b"5\r\nhello\r\n0\r\n\r\n",
            {"Transfer-Encoding": "chunked"},
        )
        body, status = read_request_body(handler, max_bytes=1024, timeout=5.0)
        self.assertEqual(body, b"hello")
        self.assertEqual(status, 0)
        self.assertFalse(handler.close_connection)


class Wave15ACommonOAuthStoreAndConfigsTests(unittest.TestCase):
    def test_common_oauth_store_sanitize_and_revoke_flow(self):
        from common.oauth_store import (
            build_sanitized_oauth_state,
            revoke_all_tokens_in_store,
            revoke_client_in_store,
            revoke_token_by_id_in_store,
            token_id,
        )

        store = {
            "clients": {
                "cid-1": {"name": "Demo Client", "redirect_uris": ["https://a.example/cb"]},
                "cid-2": {"name": "Other Client", "redirect_uris": ["https://b.example/cb"]},
            },
            "access": {
                "tok-secret-1": {"client_id": "cid-1", "exp": 2000.0},
                "tok-secret-2": {"client_id": "cid-2", "exp": 2000.0},
            },
            "refresh": {
                "ref-secret-1": {"client_id": "cid-1", "created": 1000.0},
            },
            "codes": {
                "code-1": {"client_id": "cid-1", "exp": 2000.0},
            },
            "pending": {
                "pend-1": {"client_id": "cid-1", "exp": 2000.0},
            },
        }

        state = build_sanitized_oauth_state(store, now=1500.0, refresh_ttl=3600)
        self.assertEqual(len(state["clients"]), 2)
        self.assertEqual(len(state["tokens"]), 3)
        serialized = str(state)
        self.assertNotIn("tok-secret-1", serialized)
        self.assertNotIn("ref-secret-1", serialized)

        # Revoke single token by its opaque token_id
        tid2 = token_id("access", "tok-secret-2")
        self.assertEqual(revoke_token_by_id_in_store(store, tid2), "access")
        self.assertNotIn("tok-secret-2", store["access"])

        # Cascading client revocation
        counts = revoke_client_in_store(store, "cid-1")
        self.assertEqual(
            counts,
            {"codes": 1, "access": 1, "refresh": 1, "pending": 1},
        )
        self.assertNotIn("cid-1", store["clients"])
        self.assertIsNone(revoke_client_in_store(store, "missing-client"))

        # Revoke all remaining tokens
        store["access"]["tok-3"] = {"client_id": "cid-2", "exp": 2000.0}
        revoked_all = revoke_all_tokens_in_store(store)
        self.assertEqual(revoked_all["access"], 1)
        self.assertEqual(store["access"], {})

    def test_proxy_get_config_returns_frozen_snapshot(self):
        from proxy import config as proxy_config

        cfg = proxy_config.get_config()
        self.assertIsInstance(cfg, proxy_config.ProxyConfig)
        self.assertTrue(dataclasses.is_dataclass(cfg))
        self.assertEqual(cfg.listen_port, proxy_config.LISTEN_PORT)
        self.assertEqual(cfg.public_host, proxy_config.PUBLIC_HOST)
        self.assertEqual(cfg.listen_host, proxy_config.LISTEN_HOST)
        with self.assertRaises(dataclasses.FrozenInstanceError):
            cfg.listen_port = 9999  # type: ignore[misc]

    def test_admin_resolve_admin_config_defaults_and_overrides(self):
        from admin_pkg.config import AdminConfig, resolve_admin_config

        conf_dir = os.path.join(tempfile.gettempdir(), "conf-test")
        cfg = resolve_admin_config(
            conf_dir=conf_dir,
            bridge_port=9110,
            proxy_port=9120,
            env={"MCP_CLIENT_TIMEOUT": "15"},
        )
        self.assertIsInstance(cfg, AdminConfig)
        self.assertEqual(cfg.conf_dir, conf_dir)
        self.assertEqual(cfg.bridge_port, 9110)
        self.assertEqual(cfg.proxy_port, 9120)
        self.assertEqual(cfg.client_socket_timeout, 15.0)
        self.assertEqual(cfg.store_file, os.path.join(conf_dir, "store.json"))
        self.assertEqual(cfg.registry_path, os.path.join(conf_dir, "mcp_servers.json"))
        self.assertEqual(cfg.bridge_token_file, os.path.join(conf_dir, "bridge_token"))


if __name__ == "__main__":
    unittest.main()
