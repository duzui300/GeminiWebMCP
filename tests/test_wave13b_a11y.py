"""Wave 13B automated WCAG 2.1 AA contrast regression & static contract tests."""

from pathlib import Path
import re
import unittest

ROOT_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = ROOT_DIR / "src" / "admin_static"
JS_DIR = STATIC_DIR / "js"


def _hex_to_rgb(hex_color: str) -> tuple[float, float, float]:
    h = hex_color.strip().lstrip("#")
    if len(h) == 3:
        h = "".join(ch * 2 for ch in h)
    if len(h) != 6:
        raise ValueError(f"Unsupported hex color: {hex_color}")
    return tuple(int(h[i : i + 2], 16) / 255.0 for i in (0, 2, 4))


def _relative_luminance(hex_color: str) -> float:
    def _linearize(channel: float) -> float:
        return channel / 12.92 if channel <= 0.03928 else ((channel + 0.055) / 1.055) ** 2.4

    r, g, b = (_linearize(c) for c in _hex_to_rgb(hex_color))
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def _contrast_ratio(fg_hex: str, bg_hex: str) -> float:
    l1 = _relative_luminance(fg_hex)
    l2 = _relative_luminance(bg_hex)
    lighter, darker = max(l1, l2), min(l1, l2)
    return (lighter + 0.05) / (darker + 0.05)


def _parse_root_vars(css_text: str) -> dict[str, str]:
    match = re.search(r":root\s*\{([^}]+)\}", css_text, re.DOTALL)
    if not match:
        return {}
    return {
        k.strip(): v.strip()
        for k, v in re.findall(r"(--[a-zA-Z0-9_-]+)\s*:\s*([^;]+);", match.group(1))
    }


import sys
if str(ROOT_DIR / "src") not in sys.path:
    sys.path.insert(0, str(ROOT_DIR / "src"))

import admin as admin_mod  # noqa: E402

CSS_DIR = STATIC_DIR / "css"


class TestWave13BContrastAndA11y(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
        cls.css_files = {
            mod: (CSS_DIR / mod).read_text(encoding="utf-8")
            for mod in admin_mod._CSS_MODULES
        }
        cls.css = "\n".join(cls.css_files[mod] for mod in admin_mod._CSS_MODULES)
        cls.app_js = (STATIC_DIR / "app.js").read_text(encoding="utf-8")
        cls.js_files = {
            p.name: p.read_text(encoding="utf-8")
            for p in sorted(JS_DIR.glob("*.js"))
        }
        cls.root_vars = _parse_root_vars(cls.css_files["tokens.css"])

    def test_modular_css_manifest_parity_and_hygiene(self) -> None:
        disk_css = sorted(p.name for p in CSS_DIR.glob("*.css"))
        self.assertEqual(set(disk_css), set(admin_mod._CSS_MODULES))
        self.assertEqual(admin_mod._CSS_MODULES[0], "tokens.css")
        self.assertEqual(admin_mod._CSS_MODULES[-1], "responsive.css")
        links = re.findall(r'<link\s+rel="stylesheet"\s+href="/static/css/([^"]+)"\s*/?>', self.html)
        self.assertEqual(tuple(links), tuple(admin_mod._CSS_MODULES))
        for mod, content in self.css_files.items():
            self.assertNotIn("https://", content, f"External URL in css/{mod}")
            self.assertNotIn("data:", content.lower(), f"data: URI in css/{mod}")
            self.assertNotIn("@import", content.lower(), f"@import chain in css/{mod}")
        self.assertEqual(
            len(re.findall(r"@media\s*\(max-width:\s*720px\)", self.css)),
            1,
            "Expected consolidated single @media (max-width: 720px) block",
        )
        self.assertNotIn(".almanac-sigil.is-muted", self.css)
        self.assertNotIn(".log-lvl-err", self.css)

    def test_wcag_aa_eclipse_text_contrast(self) -> None:
        eclipse_text = self.root_vars.get("--eclipse-text", "")
        self.assertTrue(eclipse_text.startswith("#"), "Expected --eclipse-text hex token in :root")
        for bg_token in ("--bg-obsidian", "--bg-basalt", "--bg-terminal", "--eclipse-bg"):
            bg_hex = self.root_vars[bg_token]
            ratio = _contrast_ratio(eclipse_text, bg_hex)
            self.assertGreaterEqual(
                ratio,
                4.5,
                f"--eclipse-text ({eclipse_text}) on {bg_token} ({bg_hex}) contrast {ratio:.2f}:1 < 4.5:1",
            )

    def test_wcag_aa_eclipse_fill_badge_contrast(self) -> None:
        eclipse_fill = self.root_vars.get("--eclipse-fill", "")
        self.assertTrue(eclipse_fill.startswith("#"), "Expected --eclipse-fill hex token in :root")
        for fg_name, fg_hex in (("#FFFFFF", "#FFFFFF"), ("--text-starlight", self.root_vars["--text-starlight"])):
            ratio = _contrast_ratio(fg_hex, eclipse_fill)
            self.assertGreaterEqual(
                ratio,
                4.5,
                f"{fg_name} ({fg_hex}) on --eclipse-fill ({eclipse_fill}) contrast {ratio:.2f}:1 < 4.5:1",
            )

    def test_no_low_contrast_eclipse_red_text_or_solid_badge_fills(self) -> None:
        # Small alert text must use --eclipse-text, never --eclipse-red
        self.assertNotRegex(
            self.css,
            r"(?<![a-zA-Z0-9-])color:\s*var\(--eclipse-red\)",
            "Found low-contrast color: var(--eclipse-red) in admin CSS modules; use var(--eclipse-text)",
        )
        # Solid red badges and armed confirm buttons must use --eclipse-fill, not --eclipse-red
        for selector in (r"\.pill-count\.is-eclipse", r"\.diag-pill-fail", r"\.btn-armed-confirm"):
            m = re.search(selector + r"[^{]*\{([^}]+)\}", self.css, re.DOTALL)
            self.assertIsNotNone(m, f"Missing selector {selector}")
            self.assertIn("var(--eclipse-fill)", m.group(1), f"{selector} should use var(--eclipse-fill)")
            self.assertNotIn("var(--eclipse-red)", m.group(1), f"{selector} should not use var(--eclipse-red)")

    def test_svg_alert_text_fills_meet_wcag_aa(self) -> None:
        svg_js = (
            self.js_files["overview.js"]
            + "\n"
            + self.js_files["astrolabe.js"]
            + "\n"
            + self.js_files["astrolabe_runes.js"]
        )
        self.assertIn("#F87171", svg_js)
        self.assertNotRegex(
            svg_js,
            r'(sublabel|coreState|label)\.setAttribute\("fill",\s*"#DC2626"\)',
            "SVG alert text fills must use #F87171 rather than #DC2626",
        )
        ratio = _contrast_ratio("#F87171", self.root_vars["--bg-basalt"])
        self.assertGreaterEqual(ratio, 4.5)

    def test_z_index_layering_tokens(self) -> None:
        z_topbar = int(self.root_vars["--z-topbar"])
        z_backdrop = int(self.root_vars["--z-drawer-backdrop"])
        z_drawer = int(self.root_vars["--z-drawer"])
        z_toast = int(self.root_vars["--z-toast"])
        self.assertLess(z_topbar, z_backdrop)
        self.assertLess(z_backdrop, z_drawer)
        self.assertLess(z_drawer, z_toast)
        self.assertIn("z-index: var(--z-toast);", self.css)
        self.assertIn("z-index: var(--z-drawer);", self.css)
        self.assertIn("z-index: var(--z-drawer-backdrop);", self.css)

    def test_exact_ten_file_js_allowlist_and_strict_csp(self) -> None:
        import sys
        src_dir = str(Path(__file__).resolve().parent.parent / "src")
        if src_dir not in sys.path:
            sys.path.insert(0, src_dir)
        import admin as admin_mod

        expected = set(admin_mod._JS_MODULES)
        self.assertEqual(set(self.js_files.keys()), expected)

        all_js = [self.app_js] + list(self.js_files.values())
        for text in all_js:
            self.assertNotRegex(text, r"\.style\.", "Inline .style. mutation violates strict CSP policy")
            self.assertNotRegex(text, r"https://", "External https:// URL found in JS")
            self.assertNotRegex(text, r"data:[a-zA-Z]+/", "data: URI found in JS")
        self.assertNotIn("style=", self.html)
        self.assertNotIn("https://", self.css)
        self.assertNotRegex(self.css, r"data:[a-zA-Z]+/", "data: URI found in CSS")

    def test_wave13b_structural_and_a11y_contracts(self) -> None:
        # Responsive chrome & pinned filigree corners
        self.assertIn('class="pane-left-scroll"', self.html)
        self.assertRegex(self.css, r"\.pane-left\s*\{[^}]*position:\s*sticky;")
        self.assertRegex(self.css, r"\.pane-left\s*\{[^}]*overflow:\s*hidden;")
        self.assertIn(".pane-left-scroll {", self.css)
        self.assertRegex(self.css, r"\.state-pill\s*\{[^}]*white-space:\s*nowrap;")

        # Astrolabe SVG transform-box & HTML popover
        for ring_id in ("#ring-outer-filigree", "#ring-inner-guide", "#ring-sacred-reticle"):
            self.assertRegex(self.css, re.escape(ring_id) + r"\s*\{[^}]*transform-box:\s*view-box;")
        self.assertIn('id="astrolabe-rune-popover"', self.html)
        self.assertIn(".astrolabe-rune-popover {", self.css)

        # Shared a11y/reconciliation helpers in ui_helpers.js
        ui_helpers_js = self.js_files["ui_helpers.js"]
        for fn in (
            "export function registerEscapeHandler",
            "export function updateTabBarOverflow",
            "export function createFocusTrap",
            "export function initRovingTablist",
            "export function reconcileKeyedRows",
        ):
            self.assertIn(fn, ui_helpers_js)

        # Reduced-motion covers all transition selectors
        rm_match = re.search(r"@media\s*\(prefers-reduced-motion:\s*reduce\)\s*\{(.*)\}\s*$", self.css, re.DOTALL)
        self.assertIsNotNone(rm_match)
        rm_block = rm_match.group(1)
        for sel in (
            ".toast-close",
            "#svg-handshake-nodes circle",
            ".data-table tbody tr",
            ".almanac-sigil",
            ".astrolabe-rune-popover",
        ):
            self.assertIn(sel, rm_block)


if __name__ == "__main__":
    unittest.main()
