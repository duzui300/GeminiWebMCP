#!/usr/bin/env python3
"""Wave 16B regression tests: clear custom OAuth scopes & surface proxy_auth_error in Admin UI."""

from __future__ import annotations

import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from typing import Any, Dict, Tuple

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_SRC_DIR = os.path.join(_REPO_ROOT, "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

import registry as registry_mod  # noqa: E402
from admin_pkg import servers_service  # noqa: E402

_STATIC_DIR = pathlib.Path(_REPO_ROOT) / "src" / "admin_static"
_JS_DIR = _STATIC_DIR / "js"


def _noop_bridge(method: str, path: str, **kwargs: Any) -> Tuple[int, Dict[str, Any], None]:
    return 200, {"reloaded": True, "servers": 1}, None


class TestWave16BServerScopesContract(unittest.TestCase):
    """Verify scopes: [] clears custom scopes to DEFAULT_SCOPES while omitted scopes preserves them."""

    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.reg_path = os.path.join(self.tmpdir.name, "mcp_servers.json")
        self.lock = threading.RLock()
        initial = {
            "version": 1,
            "default_server": "alpha",
            "servers": {
                "alpha": {
                    "command": sys.executable,
                    "args": ["-c", "pass"],
                    "auth": {"scopes": ["mcp:custom:read", "mcp:custom:write"]},
                    "enabled": True,
                }
            },
        }
        with open(self.reg_path, "w", encoding="utf-8") as fh:
            json.dump(initial, fh)

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_validate_and_update_with_empty_scopes_resets_to_default_scopes(self) -> None:
        body = {
            "id": "alpha",
            "command": sys.executable,
            "args": ["-c", "pass"],
            "scopes": [],
            "enabled": True,
            "is_default": True,
            "is_edit": True,
        }
        v_status, v_data = servers_service.validate_server(
            body,
            registry_path=self.reg_path,
            registry_lock=self.lock,
        )
        self.assertEqual(v_status, 200)
        self.assertTrue(v_data.get("valid"))

        u_status, u_data = servers_service.update_server(
            "alpha",
            body,
            registry_path=self.reg_path,
            registry_lock=self.lock,
            proxy_port=8020,
            public_host="mcp.example.com",
            bridge_caller=_noop_bridge,
        )
        self.assertEqual(u_status, 200)
        self.assertEqual(
            list(u_data["server"]["scopes"]),
            list(registry_mod.DEFAULT_SCOPES),
        )
        snap = registry_mod.load_registry(self.reg_path)
        self.assertEqual(list(snap.servers["alpha"].auth.scopes), list(registry_mod.DEFAULT_SCOPES))

    def test_update_with_omitted_scopes_preserves_existing_custom_scopes(self) -> None:
        body = {
            "id": "alpha",
            "command": sys.executable,
            "args": ["-c", "pass"],
            "enabled": True,
            "is_default": True,
            "is_edit": True,
        }
        u_status, u_data = servers_service.update_server(
            "alpha",
            body,
            registry_path=self.reg_path,
            registry_lock=self.lock,
            proxy_port=8020,
            public_host="mcp.example.com",
            bridge_caller=_noop_bridge,
        )
        self.assertEqual(u_status, 200)
        self.assertEqual(
            list(u_data["server"]["scopes"]),
            ["mcp:custom:read", "mcp:custom:write"],
        )


class TestWave16BAdminStaticInvariants(unittest.TestCase):
    """Static markup, CSP, line-count, and JS unit-test verification for Wave 16B."""

    def test_oauth_error_banner_markup_present(self) -> None:
        html = (_STATIC_DIR / "index.html").read_text(encoding="utf-8")
        self.assertIn('id="oauth-error-banner"', html)
        self.assertIn('class="banner is-error hidden mono"', html)
        self.assertIn('role="alert"', html)

    def test_all_admin_js_modules_strictly_under_600_lines_and_csp_safe(self) -> None:
        targets = [_STATIC_DIR / "app.js", *sorted(_JS_DIR.glob("*.js"))]
        for js_path in targets:
            content = js_path.read_text(encoding="utf-8")
            line_count = len(content.splitlines())
            self.assertLess(
                line_count,
                600,
                f"{js_path.name} has {line_count} lines (must be strictly < 600)",
            )
            self.assertNotIn("innerHTML", content, f"{js_path.name} must not use innerHTML")
            self.assertNotIn(".style.", content, f"{js_path.name} must not mutate .style.")

    def test_js_module_syntax_and_unit_tests(self) -> None:
        node = shutil.which("node")
        if not node:
            self.skipTest("node not installed in this environment")
        modified = [
            _JS_DIR / "servers_form.js",
            _JS_DIR / "overview.js",
            _JS_DIR / "astrolabe.js",
            _JS_DIR / "api.js",
            _JS_DIR / "oauth.js",
        ]
        for js_path in modified:
            res = subprocess.run(
                [node, "--input-type=module", "--check"],
                input=js_path.read_text(encoding="utf-8"),
                encoding="utf-8",
                errors="replace",
                capture_output=True,
                check=False,
            )
            self.assertEqual(
                res.returncode,
                0,
                f"ESM syntax check failed for {js_path.name}: {res.stderr}",
            )
        test_res = subprocess.run(
            [node, "--test", os.path.join(_REPO_ROOT, "tests", "js", "ui_logic.test.mjs")],
            encoding="utf-8",
            errors="replace",
            capture_output=True,
            check=False,
        )
        self.assertEqual(
            test_res.returncode,
            0,
            f"JS unit tests failed:\n{test_res.stdout}\n{test_res.stderr}",
        )


if __name__ == "__main__":
    unittest.main()
