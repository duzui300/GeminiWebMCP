#!/usr/bin/env python3
"""Stdlib-only documentation contract & drift tests (Python 3.9+).

Recursively scans ``src/**/*.py`` via ``ast`` to extract active ``MCP_*``
environment variables and HTTP routes, then verifies that ``docs/SETUP.md``,
``AGENTS.md``, and core documentation stay aligned with the runtime.
"""

from __future__ import annotations

import ast
import pathlib
import re
import unittest
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC_ROOT = REPO_ROOT / "src"

_MCP_ENV_RE = re.compile(r"\AMCP_[A-Z0-9_]+\Z")

# Non-env constants, child-env strip/redaction prefixes, and internal attribute names
# that appear as string literals in src/ but are NOT user-facing MCP_* env vars.
_EXCLUDED_MCP_STRINGS: Set[str] = {
    "MCP_PATH",
    "MCP_READ_ONLY_METHODS",
    "MCP_TEST_STEP_TIMEOUT",
    "MCP_SECRET",
    "MCP_TOKEN",
}

_ENV_READ_FUNCS: Set[str] = {
    "get",
    "getenv",
    "env_int",
    "env_float",
    "_env_int",
    "_env_float",
    "_common_env_int",
}

# Route prefix checks that are only dispatch guards (not standalone endpoints).
_ROUTE_DISPATCH_GUARDS: Set[str] = {
    "/internal/",
    "/api/",
    "/static/",
}


def _iter_src_py_files(src_root: pathlib.Path = SRC_ROOT) -> List[pathlib.Path]:
    return sorted(
        p
        for p in src_root.rglob("*.py")
        if p.is_file()
        and not any(part.startswith(".") or part == "__pycache__" for part in p.relative_to(src_root).parts)
    )


def _is_active_mcp_env_name(name: str) -> bool:
    if not _MCP_ENV_RE.match(name):
        return False
    if name.endswith("_"):
        # Strip/redaction prefixes such as MCP_BRIDGE_, MCP_PROXY_, MCP_OAUTH_.
        return False
    if name in _EXCLUDED_MCP_STRINGS:
        return False
    return True


def _extract_str_constants(node: ast.AST) -> List[str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value]
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        out: List[str] = []
        for elt in node.elts:
            if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                out.append(elt.value)
        return out
    return []


def extract_active_mcp_env_vars(src_root: pathlib.Path = SRC_ROOT) -> Set[str]:
    """Extract all active MCP_* environment variable names read across src/**/*.py."""
    found: Set[str] = set()
    for path in _iter_src_py_files(src_root):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                fn_name = ""
                if isinstance(node.func, ast.Attribute):
                    fn_name = node.func.attr
                elif isinstance(node.func, ast.Name):
                    fn_name = node.func.id

                # Direct env reader calls: env.get("MCP_*"), os.getenv("MCP_*"), _env_int("MCP_*", ...)
                if fn_name in _ENV_READ_FUNCS and node.args:
                    first = node.args[0]
                    if isinstance(first, ast.Constant) and isinstance(first.value, str):
                        if _is_active_mcp_env_name(first.value):
                            found.add(first.value)

                # resolve_conf_dir(..., env_keys=("MCP_CONF_DIR", "MCP_PROXY_CONF"))
                for kw in node.keywords:
                    if kw.arg == "env_keys":
                        for val in _extract_str_constants(kw.value):
                            if _is_active_mcp_env_name(val):
                                found.add(val)

            elif isinstance(node, ast.Subscript):
                # os.environ["MCP_*"] or env_map["MCP_*"]
                sl = node.slice
                if isinstance(sl, ast.Constant) and isinstance(sl.value, str):
                    if _is_active_mcp_env_name(sl.value):
                        found.add(sl.value)

            elif isinstance(node, ast.FunctionDef) and node.name == "resolve_conf_dir":
                # Default tuple values for env_keys parameter in common/env.py
                for default in list(node.args.defaults) + [d for d in node.args.kw_defaults if d is not None]:
                    for val in _extract_str_constants(default):
                        if _is_active_mcp_env_name(val):
                            found.add(val)

            elif isinstance(node, ast.For):
                # Loop over tuple of env var names, e.g. for port_key in ("MCP_PROXY_PORT", "MCP_UPSTREAM_PORT"):
                for val in _extract_str_constants(node.iter):
                    if _is_active_mcp_env_name(val):
                        found.add(val)

    return found


def _extract_path_routes_from_tree(tree: ast.AST) -> Set[str]:
    """Extract literal HTTP routes from path comparisons and parts == [...] checks."""
    routes: Set[str] = set()

    for node in ast.walk(tree):
        # 1. path == "/..." or path in ("/...", "/...")
        if isinstance(node, ast.Compare) and len(node.ops) == 1 and len(node.comparators) == 1:
            left = node.left
            op = node.ops[0]
            right = node.comparators[0]

            if isinstance(left, ast.Name) and left.id == "path":
                if isinstance(op, (ast.Eq, ast.In)):
                    for val in _extract_str_constants(right):
                        if val.startswith("/") and val not in _ROUTE_DISPATCH_GUARDS:
                            routes.add(val)

            # 2. parts == ["internal", "logs"] or parts == ["api", "overview"]
            if isinstance(left, ast.Name) and left.id == "parts" and isinstance(op, ast.Eq):
                segs = _extract_str_constants(right)
                if segs and segs[0] in ("api", "internal"):
                    routes.add("/" + "/".join(segs))

        # 3. path.startswith("/healthz/") or path.startswith("/mcp/")
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if (
                node.func.attr == "startswith"
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "path"
                and node.args
                and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)
            ):
                prefix = node.args[0].value
                if prefix.startswith("/") and prefix not in _ROUTE_DISPATCH_GUARDS:
                    routes.add(prefix + "<id>")

        # 4. Dynamic parameterized routes in internal_api.py and admin.py
        if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.And):
            joined = ast.dump(node)
            if "'pending'" in joined and "'approve'" in joined and "'deny'" in joined:
                if "'internal'" in joined:
                    routes.add("/internal/oauth/pending/<id>/approve")
                    routes.add("/internal/oauth/pending/<id>/deny")
                else:
                    routes.add("/api/oauth/pending/<id>/approve")
                    routes.add("/api/oauth/pending/<id>/deny")
            if "'clients'" in joined and "'revoke'" in joined:
                if "'internal'" in joined:
                    routes.add("/internal/oauth/clients/<id>/revoke")
                else:
                    routes.add("/api/oauth/clients/<id>/revoke")
            if "'snippets'" in joined:
                routes.add("/api/servers/<id>/snippets")

        # 5. _STATIC_FILES dictionary keys in src/admin.py
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "_STATIC_FILES":
                    if isinstance(node.value, ast.Dict):
                        for key in node.value.keys:
                            if isinstance(key, ast.Constant) and isinstance(key.value, str) and key.value.startswith("/"):
                                routes.add(key.value)

        # 6. Sub-resource handlers in _dispatch_servers / _dispatch_bundles (len(parts) == 3)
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
            src_root / "proxy" / "mcp_proxy.py",
            src_root / "proxy" / "internal_api.py",
            src_root / "proxy" / "routing.py",
        ),
        "bridge": (
            src_root / "bridge.py",
            src_root / "bridge_pkg" / "http_handler.py",
        ),
        "admin": (
            src_root / "admin.py",
        ),
    }

    extracted: Dict[str, Set[str]] = {"proxy": set(), "bridge": set(), "admin": set()}
    for service, files in service_files.items():
        for path in files:
            if not path.is_file():
                continue
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            extracted[service].update(_extract_path_routes_from_tree(tree))

    # Proxy serves RFC 9728 protected-resource metadata via _resolve_protected_resource_route
    routing_path = src_root / "proxy" / "routing.py"
    if routing_path.is_file():
        routing_text = routing_path.read_text(encoding="utf-8")
        if "/.well-known/oauth-protected-resource" in routing_text:
            extracted["proxy"].update({
                "/.well-known/oauth-protected-resource",
                "/.well-known/oauth-protected-resource/mcp",
                "/.well-known/oauth-protected-resource/mcp/<id>",
            })

    # Bridge serves /mcp and /mcp/<id> via _resolve_request_mcp_route
    bridge_handler = src_root / "bridge_pkg" / "http_handler.py"
    if bridge_handler.is_file():
        extracted["bridge"].update({"/mcp", "/mcp/<id>"})

    return extracted


def find_missing_env_vars(env_vars: Iterable[str], doc_text: str) -> List[str]:
    """Return sorted MCP_* env var names not present in *doc_text*."""
    missing: List[str] = []
    for var in sorted(set(env_vars)):
        if not re.search(rf"\b{re.escape(var)}\b", doc_text):
            missing.append(var)
    return missing


def find_missing_routes(routes: Iterable[str], doc_text: str) -> List[str]:
    """Return sorted HTTP routes not present in *doc_text*."""
    missing: List[str] = []
    for route in sorted(set(routes)):
        if f"`{route}`" not in doc_text and route not in doc_text:
            missing.append(route)
    return missing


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
        # Sanity check: ensure AST extraction actually found the runtime env vars
        self.assertGreaterEqual(len(active_vars), 50, "Expected at least 50 active MCP_* env vars in src/")
        self.assertIn("MCP_CONF_DIR", active_vars)
        self.assertIn("MCP_PROXY_CONF", active_vars)
        self.assertIn("MCP_PUBLIC_BASE_DOMAIN", active_vars)
        self.assertIn("MCP_AGGREGATE_MODE", active_vars)
        self.assertNotIn("MCP_BRIDGE_", active_vars)
        self.assertNotIn("MCP_SECRET", active_vars)

        missing = find_missing_env_vars(active_vars, self.setup_md)
        self.assertEqual(
            missing,
            [],
            msg=f"Undocumented active MCP_* env var(s) in docs/SETUP.md: {missing}",
        )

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
                self.assertEqual(
                    missing,
                    [],
                    msg=f"Undocumented {service} HTTP route(s) in AGENTS.md: {missing}",
                )

    def test_agents_md_required_safety_and_self_check_contracts(self) -> None:
        required_snippets = [
            'python -m unittest discover -s tests -p "test_*.py" -v',
            "src/doctor.py",
            "src/bridge.py --check-config",
            "src/server.py --check-config",
            "src/admin.py --check-config",
            "tests/flow_test.py",
            "owner_code",
            "master_bearer",
            "cookie_secret",
            "bridge_token",
            "store.json",
            "mcp_servers.json",
            "8010",
            "8020",
            "8030",
        ]
        for item in required_snippets:
            with self.subTest(item=item):
                self.assertIn(item, self.agents_md, f"AGENTS.md missing required item: {item}")

    def test_setup_md_schema_precedence_and_gemini_web_multi_mcp(self) -> None:
        required_snippets = [
            "SCHEMA_VERSION",
            "SERVER_ID_RE",
            "RESERVED_SERVER_IDS",
            "HOST_ALIAS_RE",
            "host_alias",
            "bundles",
            "aggregate_mode",
            "isolation",
            "recycle_on_close",
            "MCP_CONF_DIR",
            "MCP_PROXY_CONF",
            "deduplicat",
            "/mcp/<bundle>",
            "src/registry.py snippets",
        ]
        for item in required_snippets:
            with self.subTest(item=item):
                self.assertIn(item, self.setup_md, f"docs/SETUP.md missing required item: {item}")

        # Verify MCP_CONF_DIR precedence over MCP_PROXY_CONF is explicitly explained
        self.assertRegex(
            self.setup_md,
            r"MCP_CONF_DIR.{0,80}MCP_PROXY_CONF",
            msg="docs/SETUP.md must explain MCP_CONF_DIR precedence before MCP_PROXY_CONF",
        )

    def test_core_docs_reconciled_to_three_service_architecture(self) -> None:
        for name, text in (
            ("README.md", self.readme_md),
            ("docs/AGENT_SETUP.md", self.agent_setup_md),
            ("docs/ARCHITECTURE.md", self.architecture_md),
            ("docs/SECURITY.md", self.security_md),
        ):
            with self.subTest(doc=name):
                self.assertIn("8010", text)
                self.assertIn("8020", text)
                self.assertIn("8030", text)
                self.assertIn("admin.py", text)
                self.assertIn("mcp_servers.json", text)

        for name, text in (
            ("README.md", self.readme_md),
            ("docs/AGENT_SETUP.md", self.agent_setup_md),
            ("docs/SETUP.md", self.setup_md),
        ):
            with self.subTest(doc=name):
                self.assertIn("./deploy/systemd/install.sh", text)
                self.assertIn("doctor.py", text)

        # Security doc must cover Admin GUI loopback, cookie, and CSRF controls
        for item in ("mcp_admin", "X-CSRF-Token", "MCP_ALLOW_REMOTE=1", "bridge_token"):
            self.assertIn(item, self.security_md, f"docs/SECURITY.md missing {item}")

        # Agent setup must include bridge_token and mcp_servers.json in secret redaction
        for item in ("bridge_token", "mcp_servers.json", "8030"):
            self.assertIn(item, self.agent_setup_md, f"docs/AGENT_SETUP.md missing {item}")

    def test_contract_helpers_detect_removed_env_var_or_route(self) -> None:
        # Removing a documented env var must trigger a clear failure list
        stripped_setup = self.setup_md.replace("MCP_UPSTREAM_SSE_TIMEOUT", "")
        missing_vars = find_missing_env_vars(["MCP_UPSTREAM_SSE_TIMEOUT", "MCP_PROXY_PORT"], stripped_setup)
        self.assertEqual(missing_vars, ["MCP_UPSTREAM_SSE_TIMEOUT"])

        # Removing a documented route must trigger a clear failure list
        stripped_agents = self.agents_md.replace("/internal/reload", "")
        missing_routes = find_missing_routes(["/internal/reload", "/healthz"], stripped_agents)
        self.assertEqual(missing_routes, ["/internal/reload"])


if __name__ == "__main__":
    unittest.main()
