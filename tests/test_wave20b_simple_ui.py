#!/usr/bin/env python3
"""Wave 20B static contracts for the Simple Mode Astrolabe UI."""

from __future__ import annotations

import pathlib
import re
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

import admin as admin_mod  # noqa: E402

STATIC = ROOT / "src" / "admin_static"
JS = STATIC / "js"


class SimpleModeStaticContracts(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.html = (STATIC / "index.html").read_text(encoding="utf-8")
        cls.css = "\n".join(
            (STATIC / "css" / mod).read_text(encoding="utf-8")
            for mod in admin_mod._CSS_MODULES
        )
        cls.app_js = (STATIC / "app.js").read_text(encoding="utf-8")
        cls.auth_js = (JS / "auth.js").read_text(encoding="utf-8")

    def test_simple_workspace_markup_is_default_and_advanced_is_folded(self) -> None:
        required_ids = (
            "simple-workspace",
            "simple-status-pill",
            "simple-status-dot",
            "simple-status-text",
            "mode-toggle-btn",
            "simple-pending-card",
            "simple-pending-list",
            "simple-gemini-url",
            "simple-copy-url-btn",
            "simple-host-hint",
            "simple-host-fix-row",
            "simple-host-fix-btn",
            "simple-add-input",
            "simple-add-btn",
            "simple-tools-list",
            "simple-test-btn",
            "simple-health-summary",
            "simple-health-results",
            "simple-open-advanced-btn",
            "advanced-console",
            "advanced-simple-toggle-btn",
            "unified-settings-card",
            "settings-public-host",
            "settings-base-domain",
            "settings-aggregate-mode",
            "btn-settings-save",
            "btn-settings-detect",
        )
        for element_id in required_ids:
            self.assertIn(f'id="{element_id}"', self.html, f"Missing Simple UI id {element_id}")
        for label in (
            "Connect Gemini in 30 seconds",
            "Approve connection",
            "My Tools (MCP Servers)",
            "One-click health check &amp; repair",
            "Copy Gemini URL",
            "Test connection",
            "Advanced settings",
        ):
            self.assertIn(label, self.html)
        self.assertRegex(self.html, r'id="advanced-console" class="advanced-console hidden"')
        self.assertIn('id="simple-workspace" class="simple-workspace"', self.html)
        # Unified tab bar includes Home / Quick Connect plus the 5 advanced tabs (hidden by default).
        tab_bar_start = self.html.index('id="admin-tab-bar"')
        self.assertGreater(self.html.index('id="tab-home"'), tab_bar_start)
        for tab_id in ("tab-workers", "tab-servers", "tab-oauth", "tab-tester", "tab-diagnostics"):
            self.assertGreater(self.html.index(f'id="{tab_id}"'), tab_bar_start)
            self.assertRegex(self.html, rf'id="{tab_id}" class="tab-btn tab-btn-advanced ceremonial hidden"')
        # No inline styles/scripts or external URLs introduced.
        self.assertIsNone(re.search(r"\bstyle\s*=", self.html, re.I))
        self.assertNotIn("https://", self.html)
        self.assertNotIn("https://", self.css)

    def test_simple_modules_registered_and_bounded(self) -> None:
        modules = set(admin_mod._JS_MODULES)
        for name in (
            "simple_dom.js",
            "simple_logic.js",
            "simple_home.js",
            "simple_tools.js",
            "simple_health.js",
            "simple_settings.js",
            "simple.js",
        ):
            self.assertIn(name, modules)
            text = (JS / name).read_text(encoding="utf-8")
            self.assertLess(len(text.splitlines()), 600)
            self.assertNotIn("innerHTML", text)
            self.assertNotIn(".style.", text)
            self.assertNotIn("https://", text)
        self.assertIn("initSimpleMode", self.app_js)
        self.assertIn("startSimplePolling", self.auth_js)
        self.assertIn("stopSimplePolling", self.auth_js)

    def test_simple_css_keeps_astrolabe_theme_and_responsive_rules(self) -> None:
        for token in (
            ".simple-workspace",
            ".simple-pending",
            ".simple-tool-card",
            ".simple-key-form",
            ".simple-health-issue",
            "@keyframes simple-pending-glow",
            "grid-template-columns: repeat(auto-fit",
            "prefers-reduced-motion: reduce",
            "--topbar-height",
            "--sticky-gap",
            "scroll-margin-top",
        ):
            self.assertIn(token, self.css)
        self.assertNotIn("data:", self.css.lower())
        self.assertIsNone(re.search(r"\bstyle\s*=", self.html, re.I))


if __name__ == "__main__":
    unittest.main()
