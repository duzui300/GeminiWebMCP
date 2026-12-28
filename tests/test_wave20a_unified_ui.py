"""Wave 20A Unified Astrolabe Shell & 12 Frontend Quality Contract Tests."""

from __future__ import annotations

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
STATIC = ROOT / "src" / "admin_static"
JS = STATIC / "js"


class Wave20AUnifiedUiContracts(unittest.TestCase):
    def setUp(self) -> None:
        import sys
        if str(ROOT / "src") not in sys.path:
            sys.path.insert(0, str(ROOT / "src"))
        import admin as admin_mod

        self.html = (STATIC / "index.html").read_text(encoding="utf-8")
        self.css = "\n".join(
            (STATIC / "css" / mod).read_text(encoding="utf-8")
            for mod in admin_mod._CSS_MODULES
        )
        self.app_js = (STATIC / "app.js").read_text(encoding="utf-8")
        self.auth_js = (JS / "auth.js").read_text(encoding="utf-8")
        self.simple_js = (JS / "simple.js").read_text(encoding="utf-8")
        self.servers_js = (JS / "servers.js").read_text(encoding="utf-8")
        self.diagnostics_js = (JS / "diagnostics.js").read_text(encoding="utf-8")

    def test_single_persistent_astrolabe_shell_no_shell_hiding_css(self) -> None:
        self.assertNotIn(".workspace.simple-mode .pane-left", self.css)
        self.assertNotIn(".app-shell.simple-mode .topbar-center", self.css)
        self.assertNotIn(".app-shell.simple-mode .topbar-server-wrap", self.css)
        self.assertNotIn(".app-shell.simple-mode .status-drawer-toggle", self.css)
        self.assertNotIn(".workspace.simple-mode {", self.css)

    def test_unified_tab_bar_and_tarot_covenant_pending_card(self) -> None:
        tab_bar_idx = self.html.index('id="admin-tab-bar"')
        self.assertGreater(self.html.index('id="tab-home"'), tab_bar_idx)
        for tab_id in ("tab-workers", "tab-servers", "tab-oauth", "tab-tester", "tab-diagnostics"):
            self.assertGreater(self.html.index(f'id="{tab_id}"'), tab_bar_idx)
        self.assertIn('id="panel-home"', self.html)
        self.assertIn("simple-pending-covenant", self.html)
        self.assertIn("covenant-star", self.html)
        self.assertIn("is-status-waiting", self.css)
        self.assertIn("is-status-needs-action", self.css)

    def test_consolidated_polling_loop_in_auth_js(self) -> None:
        self.assertIn("refreshSimpleHome", self.auth_js)
        self.assertNotIn("setTimeout", self.simple_js)
        self.assertNotIn("scheduleSimplePoll", self.simple_js)

    def test_tablet_topbar_breakpoint_prevents_overlap(self) -> None:
        self.assertIn("@media (max-width: 800px)", self.css)
        self.assertIn("@media (min-width: 801px) and (max-width: 1080px)", self.css)
        m800 = self.css.index("@media (max-width: 800px)")
        m640 = self.css.index("@media (max-width: 640px)")
        self.assertIn(".status-drawer-toggle", self.css[m800:m640])

    def test_accessibility_modal_labels_and_describedby_contracts(self) -> None:
        self.assertRegex(self.html, r'id="login-gate"[^>]*aria-modal="true"')
        self.assertIn('for="import-json-input"', self.html)
        self.assertIn('id="import-json-input"', self.html)
        for field_id in (
            "srv-id",
            "srv-command",
            "srv-args",
            "srv-cwd",
            "srv-description",
            "srv-pool-size",
            "srv-idle-ttl",
            "srv-session-isolation",
            "srv-tool-prefix",
            "srv-include-tools",
            "srv-exclude-tools",
            "srv-host-alias",
            "srv-scopes",
        ):
            self.assertRegex(
                self.html,
                rf'id="{field_id}"[^>]*aria-describedby="err-{field_id}',
                f"Field {field_id} missing aria-describedby linking to err-{field_id}",
            )
        self.assertIn('setAttribute("aria-label", "Environment variable name")', self.servers_js)
        self.assertIn('"Environment variable value"', self.servers_js)

    def test_wcag_aa_contrast_brass_labels_in_astrolabe_and_almanac(self) -> None:
        self.assertNotIn('fill="#7D755C" class="svg-corner-label"', self.html)
        self.assertNotIn('fill="#7D755C" class="svg-horizon-label"', self.html)
        self.assertIn('fill="#B8A258" class="svg-corner-label"', self.html)
        self.assertIn('fill="#B8A258" class="svg-horizon-label"', self.html)

    def test_diagnostics_race_guard_and_servers_edit_repopulate(self) -> None:
        self.assertIn("diagnosticsReqSeq", self.diagnostics_js)
        self.assertIn("populateServerForm(res.data.server)", self.servers_js)
        self.assertIn("server-disabled-warning", self.servers_js)
        self.assertIn("server-disabled-warning", self.css)

    def test_strict_csp_and_zero_external_urls(self) -> None:
        self.assertIsNone(re.search(r"\bstyle\s*=", self.html, re.I))
        self.assertNotIn("https://", self.html)
        self.assertNotIn("https://", self.css)
        self.assertNotIn("data:", self.css)


if __name__ == "__main__":
    unittest.main()
