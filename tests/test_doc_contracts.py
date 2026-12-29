#!/usr/bin/env python3
"""Stdlib-only documentation contract & drift tests (Python 3.9+).

Recursively scans ``src/**/*.py`` via ``ast`` to extract active ``MCP_*``
environment variables and HTTP routes, then verifies that ``docs/SETUP.md``,
``AGENTS.md``, and core documentation stay aligned with the runtime.
"""

from __future__ import annotations

import ast
import http.client
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import threading
import unittest
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC_ROOT = REPO_ROOT / "src"

_MCP_ENV_RE = re.compile(r"\AMCP_[A-Z0-9_]+\Z")

# Non-env constants, child-env strip/redaction prefixes, and internal attribute names
# that appear as string literals in src/ but are NOT user-facing MCP_* env vars.
_EXCLUDED_MCP_STRINGS: Set[str] = {
    "MCP_PATH", "MCP_READ_ONLY_METHODS", "MCP_TEST_STEP_TIMEOUT", "MCP_SECRET", "MCP_TOKEN",
}
_ENV_READ_FUNCS: Set[str] = {
    "get", "getenv", "env_int", "env_float", "_env_int", "_env_float", "_common_env_int",
}
# Route prefix checks that are only dispatch guards (not standalone endpoints).
_ROUTE_DISPATCH_GUARDS: Set[str] = {"/internal/", "/api/", "/static/"}


def _iter_src_py_files(src_root: pathlib.Path = SRC_ROOT) -> List[pathlib.Path]:
    return sorted(
        p for p in src_root.rglob("*.py")
        if p.is_file()
        and not any(part.startswith(".") or part == "__pycache__" for part in p.relative_to(src_root).parts)
    )


def _is_active_mcp_env_name(name: str) -> bool:
    if not _MCP_ENV_RE.match(name) or name.endswith("_") or name in _EXCLUDED_MCP_STRINGS:
        return False
    return True


def _extract_str_constants(node: ast.AST) -> List[str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value]
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        return [e.value for e in node.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
    return []


def extract_active_mcp_env_vars(src_root: pathlib.Path = SRC_ROOT) -> Set[str]:
    """Extract all active MCP_* environment variable names read across src/**/*.py."""
    found: Set[str] = set()
    for path in _iter_src_py_files(src_root):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                fn_name = (
                    node.func.attr if isinstance(node.func, ast.Attribute)
                    else node.func.id if isinstance(node.func, ast.Name) else ""
                )
                if fn_name in _ENV_READ_FUNCS and node.args:
                    first = node.args[0]
                    if isinstance(first, ast.Constant) and isinstance(first.value, str):
                        if _is_active_mcp_env_name(first.value):
                            found.add(first.value)
                for kw in node.keywords:
                    if kw.arg == "env_keys":
                        for val in _extract_str_constants(kw.value):
                            if _is_active_mcp_env_name(val):
                                found.add(val)
            elif isinstance(node, ast.Subscript):
                sl = node.slice
                if isinstance(sl, ast.Constant) and isinstance(sl.value, str) and _is_active_mcp_env_name(sl.value):
                    found.add(sl.value)
            elif isinstance(node, ast.FunctionDef) and node.name == "resolve_conf_dir":
                for default in list(node.args.defaults) + [d for d in node.args.kw_defaults if d is not None]:
                    for val in _extract_str_constants(default):
                        if _is_active_mcp_env_name(val):
                            found.add(val)
            elif isinstance(node, ast.For):
                for val in _extract_str_constants(node.iter):
                    if _is_active_mcp_env_name(val):
                        found.add(val)
    return found


def _extract_path_routes_from_tree(tree: ast.AST) -> Set[str]:
    """Extract literal HTTP routes from path comparisons and parts == [...] checks."""
    routes: Set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Compare) and len(node.ops) == 1 and len(node.comparators) == 1:
            left, op, right = node.left, node.ops[0], node.comparators[0]
            if isinstance(left, ast.Name) and left.id == "path" and isinstance(op, (ast.Eq, ast.In)):
                for val in _extract_str_constants(right):
                    if val.startswith("/") and val not in _ROUTE_DISPATCH_GUARDS:
                        routes.add(val)
            if isinstance(left, ast.Name) and left.id == "parts" and isinstance(op, ast.Eq):
                segs = _extract_str_constants(right)
                if segs and segs[0] in ("api", "internal"):
                    routes.add("/" + "/".join(segs))

        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "startswith"
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "path"
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
        ):
            prefix = node.args[0].value
            if prefix.startswith("/") and prefix not in _ROUTE_DISPATCH_GUARDS:
                routes.add(prefix + "<id>")

        if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.And):
            joined = ast.dump(node)
            if "'pending'" in joined and "'approve'" in joined and "'deny'" in joined:
                base = "/internal" if "'internal'" in joined else "/api"
                routes.update({f"{base}/oauth/pending/<id>/approve", f"{base}/oauth/pending/<id>/deny"})
            if "'clients'" in joined and "'revoke'" in joined:
                base = "/internal" if "'internal'" in joined else "/api"
                routes.add(f"{base}/oauth/clients/<id>/revoke")
            if "'snippets'" in joined:
                routes.add("/api/servers/<id>/snippets")

        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "_STATIC_FILES" and isinstance(node.value, ast.Dict):
                    for key in node.value.keys:
                        if isinstance(key, ast.Constant) and isinstance(key.value, str) and key.value.startswith("/"):
                            routes.add(key.value)

        if isinstance(node, ast.FunctionDef) and node.name == "_dispatch_servers":
            routes.add("/api/servers/<id>")
        if isinstance(node, ast.FunctionDef) and node.name == "_dispatch_bundles":
            routes.add("/api/bundles/<id>")
    return routes


def extract_http_routes(src_root: pathlib.Path = SRC_ROOT) -> Dict[str, Set[str]]:
    """Extract documented HTTP routes grouped by service ('proxy', 'bridge', 'admin')."""
    service_files: Dict[str, Sequence[pathlib.Path]] = {
        "proxy": (
            src_root / "server.py",
            src_root / "proxy" / "http_handler.py",
            src_root / "proxy" / "mcp_proxy.py",
            src_root / "proxy" / "internal_api.py",
            src_root / "proxy" / "routing.py",
        ),
        "bridge": (
            src_root / "bridge.py",
            src_root / "bridge_pkg" / "http_handler.py",
            src_root / "bridge_pkg" / "http_endpoints.py",
        ),
        "admin": (
            src_root / "admin.py",
            src_root / "admin_pkg" / "http_handler.py",
            src_root / "admin_pkg" / "api_router.py",
            src_root / "admin_pkg" / "simple_api.py",
            src_root / "admin_pkg" / "static_assets.py",
        ),
    }
    extracted: Dict[str, Set[str]] = {"proxy": set(), "bridge": set(), "admin": set()}
    for service, files in service_files.items():
        for path in files:
            if path.is_file():
                tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
                extracted[service].update(_extract_path_routes_from_tree(tree))

    routing_path = src_root / "proxy" / "routing.py"
    if routing_path.is_file() and "/.well-known/oauth-protected-resource" in routing_path.read_text(encoding="utf-8"):
        extracted["proxy"].update({
            "/.well-known/oauth-protected-resource",
            "/.well-known/oauth-protected-resource/mcp",
            "/.well-known/oauth-protected-resource/mcp/<id>",
        })
    if (src_root / "bridge_pkg" / "http_handler.py").is_file():
        extracted["bridge"].update({"/mcp", "/mcp/<id>"})
    return extracted


def find_missing_env_vars(env_vars: Iterable[str], doc_text: str) -> List[str]:
    """Return sorted MCP_* env var names not present in *doc_text*."""
    return [v for v in sorted(set(env_vars)) if not re.search(rf"\b{re.escape(v)}\b", doc_text)]


def find_missing_routes(routes: Iterable[str], doc_text: str) -> List[str]:
    """Return sorted HTTP routes not present in *doc_text*."""
    return [r for r in sorted(set(routes)) if f"`{r}`" not in doc_text and r not in doc_text]


class TestDocContracts(unittest.TestCase):
    """Verify repository documentation matches active runtime env vars, routes, and contracts."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.agents_md = (REPO_ROOT / "AGENTS.md").read_text(encoding="utf-8")
        cls.readme_md = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        cls.setup_md = (REPO_ROOT / "docs" / "SETUP.md").read_text(encoding="utf-8")
        cls.agent_setup_md = (REPO_ROOT / "docs" / "AGENT_SETUP.md").read_text(encoding="utf-8")
        cls.architecture_md = (REPO_ROOT / "docs" / "ARCHITECTURE.md").read_text(encoding="utf-8")
        cls.security_md = (REPO_ROOT / "docs" / "SECURITY.md").read_text(encoding="utf-8")

    def test_all_active_mcp_env_vars_documented_in_setup_md(self) -> None:
        active_vars = extract_active_mcp_env_vars()
        self.assertGreaterEqual(len(active_vars), 50, "Expected at least 50 active MCP_* env vars in src/")
        for expected in ("MCP_CONF_DIR", "MCP_PROXY_CONF", "MCP_PUBLIC_BASE_DOMAIN", "MCP_AGGREGATE_MODE"):
            self.assertIn(expected, active_vars)
        self.assertNotIn("MCP_BRIDGE_", active_vars)
        self.assertNotIn("MCP_SECRET", active_vars)

        missing = find_missing_env_vars(active_vars, self.setup_md)
        self.assertEqual(missing, [], msg=f"Undocumented active MCP_* env var(s) in docs/SETUP.md: {missing}")

    def test_all_http_routes_documented_in_agents_md(self) -> None:
        routes_by_service = extract_http_routes()
        self.assertIn("/oauth/authorize/status", routes_by_service["proxy"])
        self.assertIn("/internal/oauth/tokens/revoke", routes_by_service["proxy"])
        self.assertIn("/healthz/<id>", routes_by_service["bridge"])
        self.assertIn("/internal/reload", routes_by_service["bridge"])
        self.assertIn("/api/servers/<id>/snippets", routes_by_service["admin"])
        self.assertIn("/api/bundles/<id>", routes_by_service["admin"])

        for service, routes in routes_by_service.items():
            with self.subTest(service=service):
                missing = find_missing_routes(routes, self.agents_md)
                self.assertEqual(missing, [], msg=f"Undocumented {service} HTTP route(s) in AGENTS.md: {missing}")

    def test_agents_md_required_safety_and_self_check_contracts(self) -> None:
        required_snippets = [
            'python -m unittest discover -s tests -p "test_*.py" -v',
            "mypy src/", "node --input-type=module --check", "node --test tests/js/*.test.mjs",
            "src/doctor.py", "src/bridge.py --check-config", "src/server.py --check-config",
            "src/admin.py --check-config", "src/launch.py --check --json", "tests/flow_test.py",
            "owner_code", "master_bearer", "cookie_secret", "bridge_token",
            "store.json", "mcp_servers.json", "8010", "8020", "8030",
        ]
        for item in required_snippets:
            with self.subTest(item=item):
                self.assertIn(item, self.agents_md, f"AGENTS.md missing required item: {item}")

    def test_readme_unified_env_path_and_src_packages(self) -> None:
        self.assertIn("<MCP_PROXY_CONF>/env", self.readme_md)
        self.assertNotIn("`.env`", self.readme_md, "README.md should reference <MCP_PROXY_CONF>/env instead of `.env`")
        for pkg in ("admin_pkg/", "bridge_pkg/", "registry_pkg/", "doctor_pkg/", "approve_pkg/"):
            with self.subTest(pkg=pkg):
                self.assertIn(pkg, self.readme_md, f"README.md Repository Layout missing {pkg}")

    def test_setup_md_schema_precedence_and_gemini_web_multi_mcp(self) -> None:
        required_snippets = [
            "SCHEMA_VERSION", "SERVER_ID_RE", "RESERVED_SERVER_IDS", "HOST_ALIAS_RE", "host_alias",
            "bundles", "aggregate_mode", "isolation", "recycle_on_close", "MCP_CONF_DIR",
            "MCP_PROXY_CONF", "deduplicat", "/mcp/<bundle>", "src/registry.py snippets",
        ]
        for item in required_snippets:
            with self.subTest(item=item):
                self.assertIn(item, self.setup_md, f"docs/SETUP.md missing required item: {item}")

        self.assertRegex(
            self.setup_md,
            r"MCP_CONF_DIR.{0,80}MCP_PROXY_CONF",
            msg="docs/SETUP.md must explain MCP_CONF_DIR precedence before MCP_PROXY_CONF",
        )

    def test_setup_and_readme_document_bundle_host_alias_collisions_and_launcher_onboarding(self) -> None:
        # 1. Virtual bundle host_alias schema key & bundle subdomain routing in docs/SETUP.md
        bundle_section = re.search(
            r"Allowed bundle keys \(`_ALLOWED_BUNDLE_KEYS`\)\*\*:(.*?)(?:\n- \*\*|\n## )",
            self.setup_md,
            re.DOTALL,
        )
        self.assertIsNotNone(bundle_section, "docs/SETUP.md missing _ALLOWED_BUNDLE_KEYS section")
        assert bundle_section is not None
        self.assertIn("`host_alias`", bundle_section.group(1))
        self.assertRegex(
            self.setup_md,
            r"bundles[\s\S]{0,400}\"host_alias\"\s*:",
            msg="docs/SETUP.md mcp_servers.json example must include host_alias on a bundle",
        )
        self.assertRegex(
            self.setup_md,
            r"(?i)bundle.{0,80}subdomain|subdomain.{0,80}bundle",
            msg="docs/SETUP.md must document subdomain routing for virtual bundles",
        )

        # 2. Full host_alias uniqueness and ID-shadowing / cross-server & cross-bundle collision rules
        self.assertRegex(
            self.setup_md,
            r"(?i)cross-server\s*&\s*cross-bundle|enabled servers.{0,40}virtual bundles",
            msg="docs/SETUP.md must document cross-server and cross-bundle host_alias uniqueness",
        )
        self.assertRegex(
            self.setup_md,
            r"(?i)ID-shadowing|cannot shadow.{0,80}server.{0,80}bundle",
            msg="docs/SETUP.md must document host_alias ID-shadowing rules",
        )
        self.assertRegex(
            self.setup_md,
            r"HOST_ALIAS_RE[\s\S]{0,160}RESERVED_SERVER_IDS",
            msg="docs/SETUP.md must document that host_alias cannot use RESERVED_SERVER_IDS",
        )

        # 3. src/launch.py one-command launcher & Simple / Home mode onboarding in docs/SETUP.md
        for item in (
            "src/launch.py", "--public-host", "--conf-dir", "--no-open", "--check --json",
            "Simple / Home mode", "My Tools", "One-click health check", "Advanced settings",
        ):
            with self.subTest(doc="SETUP.md", item=item):
                self.assertIn(item, self.setup_md, f"docs/SETUP.md missing {item}")

        # 4. README.md alignment for bundle host_alias, collision rules, and launcher + Simple/Home mode
        self.assertRegex(
            self.readme_md,
            r"(?i)per-bundle subdomain|bundle\s+`host_alias`",
            msg="README.md must document virtual bundle host_alias subdomain routing",
        )
        self.assertRegex(
            self.readme_md,
            r"(?i)ID shadowing|globally unique across enabled servers and bundles",
            msg="README.md must summarize host_alias uniqueness and ID-shadowing rules",
        )
        for item in (
            "src/launch.py", "--public-host", "--conf-dir", "--no-open", "--check --json",
            "Simple / Home mode", "My Tools", "One-click health check", "Advanced settings",
        ):
            with self.subTest(doc="README.md", item=item):
                self.assertIn(item, self.readme_md, f"README.md missing {item}")

    def test_core_docs_reconciled_to_three_service_architecture(self) -> None:
        for name, text in (
            ("README.md", self.readme_md), ("docs/AGENT_SETUP.md", self.agent_setup_md),
            ("docs/ARCHITECTURE.md", self.architecture_md), ("docs/SECURITY.md", self.security_md),
        ):
            with self.subTest(doc=name):
                for marker in ("8010", "8020", "8030", "admin.py", "mcp_servers.json"):
                    self.assertIn(marker, text)

        for name, text in (
            ("README.md", self.readme_md), ("docs/AGENT_SETUP.md", self.agent_setup_md),
            ("docs/SETUP.md", self.setup_md),
        ):
            with self.subTest(doc=name):
                self.assertIn("./deploy/systemd/install.sh", text)
                self.assertIn("doctor.py", text)

        for item in ("mcp_admin", "X-CSRF-Token", "MCP_ALLOW_REMOTE=1", "bridge_token"):
            self.assertIn(item, self.security_md, f"docs/SECURITY.md missing {item}")
        for item in ("bridge_token", "mcp_servers.json", "8030"):
            self.assertIn(item, self.agent_setup_md, f"docs/AGENT_SETUP.md missing {item}")

    def test_contract_helpers_detect_removed_env_var_or_route(self) -> None:
        stripped_setup = self.setup_md.replace("MCP_UPSTREAM_SSE_TIMEOUT", "")
        self.assertEqual(
            find_missing_env_vars(["MCP_UPSTREAM_SSE_TIMEOUT", "MCP_PROXY_PORT"], stripped_setup),
            ["MCP_UPSTREAM_SSE_TIMEOUT"],
        )
        stripped_agents = self.agents_md.replace("/internal/reload", "")
        self.assertEqual(
            find_missing_routes(["/internal/reload", "/healthz"], stripped_agents),
            ["/internal/reload"],
        )


class TestCliAndLogsRuntimeContracts(unittest.TestCase):
    """Verify real CLI flag/output behavior and /api/logs source/after filtering contracts."""

    def _run_cli(
        self, script_name: str, args: Sequence[str], *, env_extra: Optional[Dict[str, str]] = None
    ) -> subprocess.CompletedProcess:
        env = os.environ.copy()
        if env_extra:
            env.update(env_extra)
        return subprocess.run(
            [sys.executable, str(SRC_ROOT / script_name), *args],
            cwd=str(REPO_ROOT), env=env, capture_output=True, text=True, timeout=20, check=False,
        )

    def test_all_eight_cli_entrypoints_support_help_without_side_effects(self) -> None:
        scripts = (
            "bridge.py", "server.py", "admin.py", "launch.py",
            "registry.py", "doctor.py", "approve_latest.py", "approve_redirect.py",
        )
        with tempfile.TemporaryDirectory() as td:
            nonexistent_conf = os.path.join(td, "no_conf")
            for script in scripts:
                with self.subTest(script=script):
                    proc = self._run_cli(
                        script, ["--help"],
                        env_extra={"MCP_PROXY_CONF": nonexistent_conf, "MCP_CONF_DIR": nonexistent_conf},
                    )
                    self.assertEqual(proc.returncode, 0, f"{script} --help failed: {proc.stderr}")
                    self.assertIn("usage:", proc.stdout.lower())
                    self.assertFalse(os.path.exists(nonexistent_conf))

    def test_read_only_check_config_and_diagnostics_json_contracts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            conf_dir = os.path.join(td, "readonly_conf")
            env_extra = {
                "MCP_PROXY_CONF": conf_dir,
                "MCP_CONF_DIR": conf_dir,
                "MCP_PUBLIC_HOST": "contract-test.example.ts.net",
            }
            for script, expected_service in (("bridge.py", "bridge"), ("server.py", "proxy"), ("admin.py", "admin")):
                with self.subTest(script=script):
                    proc = self._run_cli(script, ["--check-config", "--json", "--conf-dir", conf_dir], env_extra=env_extra)
                    self.assertEqual(proc.returncode, 0, f"{script} --check-config --json failed: {proc.stderr}")
                    payload = json.loads(proc.stdout)
                    self.assertTrue(payload["ok"])
                    self.assertEqual(payload["service"], expected_service)
                    self.assertFalse(os.path.exists(conf_dir))

            launch_proc = self._run_cli(
                "launch.py",
                ["--check", "--json", "--conf-dir", conf_dir, "--public-host", "contract-test.example.ts.net"],
                env_extra=env_extra,
            )
            self.assertEqual(launch_proc.returncode, 0, f"launch.py --check --json failed: {launch_proc.stderr}")
            launch_payload = json.loads(launch_proc.stdout)
            self.assertTrue(launch_payload["ok"])
            self.assertEqual(launch_payload["service"], "launcher")
            self.assertFalse(os.path.exists(conf_dir))

            doc_proc = self._run_cli("doctor.py", ["--local-only", "--json", "--conf-dir", conf_dir], env_extra=env_extra)
            self.assertIn(doc_proc.returncode, (0, 1))
            self.assertIn("checks", json.loads(doc_proc.stdout))
            self.assertFalse(os.path.exists(conf_dir))

            reg_path = os.path.join(td, "mcp_servers.json")
            with open(reg_path, "w", encoding="utf-8") as fh:
                json.dump(
                    {
                        "version": 1, "default_server": "alpha",
                        "servers": {"alpha": {"command": sys.executable, "args": ["-c", "pass"], "enabled": True}},
                    },
                    fh,
                )
            for subcmd in ("list", "validate"):
                with self.subTest(subcmd=subcmd):
                    reg_proc = self._run_cli("registry.py", [subcmd, "--file", reg_path, "--json"], env_extra=env_extra)
                    self.assertEqual(reg_proc.returncode, 0, f"registry.py {subcmd} failed: {reg_proc.stderr}")
                    self.assertTrue(isinstance(json.loads(reg_proc.stdout), dict))

    def test_helper_clis_emit_structured_json_errors_when_prereqs_missing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            missing_conf = os.path.join(td, "missing_conf")
            missing_loc = os.path.join(td, "missing_loc.txt")
            p_latest = self._run_cli("approve_latest.py", ["--json", "--conf-dir", missing_conf])
            self.assertNotEqual(p_latest.returncode, 0)
            latest_obj = json.loads(p_latest.stdout)
            self.assertFalse(latest_obj["ok"])
            self.assertTrue(latest_obj.get("error"))
            self.assertFalse(os.path.exists(missing_conf))

            p_redir = self._run_cli("approve_redirect.py", [missing_loc, "0", "1", "--json"])
            self.assertNotEqual(p_redir.returncode, 0)
            redir_obj = json.loads(p_redir.stdout)
            self.assertFalse(redir_obj["ok"])
            self.assertTrue(redir_obj.get("error"))

    def test_api_logs_source_and_after_query_contract_http(self) -> None:
        if str(SRC_ROOT) not in sys.path:
            sys.path.insert(0, str(SRC_ROOT))
        import admin as admin_mod
        from admin_pkg import logs_service

        calls: List[Tuple[str, str]] = []

        def fake_bridge(method: str, path: str, **kwargs: Any) -> Tuple[int, Dict[str, Any], None]:
            calls.append(("bridge", path))
            return 200, {
                "epoch": "b-ep", "next_seq": 12,
                "entries": [
                    {"seq": 11, "ts": "2026-01-01T00:00:01Z", "level": "INFO", "message": "bridge eleven"},
                    {"seq": 12, "ts": "2026-01-01T00:00:03Z", "level": "WARNING", "message": "bridge twelve"},
                ],
            }, None

        def fake_proxy(method: str, path: str, **kwargs: Any) -> Tuple[int, Dict[str, Any], None]:
            calls.append(("proxy", path))
            return 200, {
                "epoch": "p-ep", "next_seq": 12,
                "entries": [{"seq": 11, "ts": "2026-01-01T00:00:02Z", "level": "ERROR", "message": "proxy eleven"}],
            }, None

        st, body = logs_service.get_logs(
            "source=bridge&after=10&limit=5", known_secrets=(), bridge_caller=fake_bridge, proxy_caller=fake_proxy
        )
        self.assertEqual(st, 200)
        self.assertEqual(calls, [("bridge", "/internal/logs?after=10&limit=5")])
        self.assertEqual([e["service"] for e in body["entries"]], ["bridge", "bridge"])

        calls.clear()
        st, body = logs_service.get_logs(
            "source=proxy&after=10&limit=5", known_secrets=(), bridge_caller=fake_bridge, proxy_caller=fake_proxy
        )
        self.assertEqual(st, 200)
        self.assertEqual(calls, [("proxy", "/internal/logs?after=10&limit=5")])
        self.assertEqual([e["service"] for e in body["entries"]], ["proxy"])

        st, err_body = logs_service.get_logs(
            "source=bridge&after=notanint", known_secrets=(), bridge_caller=fake_bridge, proxy_caller=fake_proxy
        )
        self.assertEqual(st, 400)
        self.assertEqual(err_body["error"], "invalid_query")

        with tempfile.TemporaryDirectory() as td:
            for name, val in (
                ("owner_code", "doc-contract-owner"),
                ("cookie_secret", "doc-contract-cookie"),
                ("bridge_token", "doc-contract-bridge"),
            ):
                (pathlib.Path(td) / name).write_text(val, encoding="utf-8")
            srv = admin_mod.AdminServer(("127.0.0.1", 0), conf_dir=td, bridge_port=1, proxy_port=1)
            port = srv.bound_port
            t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            t.start()
            try:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                try:
                    conn.request(
                        "POST", "/api/auth/login",
                        body=json.dumps({"owner_code": "doc-contract-owner"}).encode("utf-8"),
                        headers={
                            "Host": f"127.0.0.1:{port}", "Origin": f"http://127.0.0.1:{port}",
                            "Content-Type": "application/json",
                        },
                    )
                    login_resp = conn.getresponse()
                    _ = login_resp.read()
                    self.assertEqual(login_resp.status, 200)
                    cookie = login_resp.getheader("Set-Cookie", "").split(";", 1)[0]

                    conn.request(
                        "GET", "/api/logs?source=bridge&after=5&limit=10",
                        headers={"Host": f"127.0.0.1:{port}", "Cookie": cookie},
                    )
                    resp = conn.getresponse()
                    data = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(resp.status, 200)
                    self.assertEqual(data["bridge_next_seq"], 5)
                    self.assertEqual(data["proxy_next_seq"], 5)

                    conn.request(
                        "GET", "/api/logs?source=bridge&after=abc",
                        headers={"Host": f"127.0.0.1:{port}", "Cookie": cookie},
                    )
                    bad_resp = conn.getresponse()
                    bad_data = json.loads(bad_resp.read().decode("utf-8"))
                    self.assertEqual(bad_resp.status, 400)
                    self.assertEqual(bad_data["error"], "invalid_query")
                finally:
                    conn.close()
            finally:
                srv.shutdown()
                srv.server_close()


if __name__ == "__main__":
    unittest.main()
