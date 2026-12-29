#!/usr/bin/env python3
"""Wave 17B static, CSP, ESM cross-module identifier guard, and UI contract tests."""

from __future__ import annotations

from pathlib import Path
import re
import unittest

ROOT_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = ROOT_DIR / "src" / "admin_static"
JS_DIR = STATIC_DIR / "js"


def _strip_js_comments_and_strings(source: str) -> str:
    """Replace JS comments, strings, and regex literals with spaces, preserving template ${...}."""
    out: list[str] = []
    i = 0
    n = len(source)
    template_expr_depths: list[int] = []
    brace_depth = 0
    prev_non_ws = ""

    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""

        # Line comment
        if ch == "/" and nxt == "/":
            i += 2
            while i < n and source[i] != "\n":
                i += 1
            out.append(" ")
            continue

        # Block comment
        if ch == "/" and nxt == "*":
            i += 2
            while i + 1 < n and not (source[i] == "*" and source[i + 1] == "/"):
                if source[i] == "\n":
                    out.append("\n")
                i += 1
            i += 2
            out.append(" ")
            continue

        # Single or double quoted string
        if ch in ("'", '"'):
            quote = ch
            i += 1
            out.append(" ")
            while i < n:
                if source[i] == "\\":
                    i += 2
                    continue
                if source[i] == quote:
                    i += 1
                    break
                i += 1
            prev_non_ws = quote
            continue

        # Template literal start
        if ch == "`":
            i += 1
            out.append(" ")
            while i < n:
                if source[i] == "\\":
                    i += 2
                    continue
                if source[i] == "`":
                    i += 1
                    break
                if source[i] == "$" and i + 1 < n and source[i + 1] == "{":
                    template_expr_depths.append(brace_depth)
                    brace_depth += 1
                    out.append(" ( ")
                    i += 2
                    break
                if source[i] == "\n":
                    out.append("\n")
                i += 1
            prev_non_ws = "`"
            continue

        # Closing brace of a template ${...} expression resumes template scanning
        if ch == "}" and template_expr_depths and brace_depth - 1 == template_expr_depths[-1]:
            template_expr_depths.pop()
            brace_depth -= 1
            out.append(" ) ")
            i += 1
            while i < n:
                if source[i] == "\\":
                    i += 2
                    continue
                if source[i] == "`":
                    i += 1
                    break
                if source[i] == "$" and i + 1 < n and source[i + 1] == "{":
                    template_expr_depths.append(brace_depth)
                    brace_depth += 1
                    out.append(" ( ")
                    i += 2
                    break
                if source[i] == "\n":
                    out.append("\n")
                i += 1
            prev_non_ws = "`"
            continue

        # Regex literal heuristic (after operator / punctuation / keyword start)
        if ch == "/" and prev_non_ws in ("", "(", "[", "{", ",", ";", "=", ":", "!", "?", "&", "|", "+", "-", "*", "%", "^", "~", "<", ">"):
            j = i + 1
            in_class = False
            closed = False
            while j < n and source[j] != "\n":
                if source[j] == "\\":
                    j += 2
                    continue
                if source[j] == "[":
                    in_class = True
                elif source[j] == "]":
                    in_class = False
                elif source[j] == "/" and not in_class:
                    closed = True
                    j += 1
                    while j < n and source[j].isalpha():
                        j += 1
                    break
                j += 1
            if closed:
                out.append(" ")
                i = j
                prev_non_ws = ")"
                continue

        if ch == "{":
            brace_depth += 1
        elif ch == "}":
            brace_depth = max(0, brace_depth - 1)

        out.append(ch)
        if not ch.isspace():
            prev_non_ws = ch
        i += 1

    return "".join(out)


def _extract_top_level_private_decls(stripped: str) -> set[str]:
    """Return module-private (non-exported) top-level let/const/function identifiers."""
    privates: set[str] = set()
    depth = 0
    for line in stripped.splitlines():
        if depth == 0:
            s = line.strip()
            if s and not s.startswith("export "):
                m_fn = re.match(r"^(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\b", s)
                if m_fn:
                    privates.add(m_fn.group(1))
                m_var = re.match(r"^(?:let|const)\s+([A-Za-z_$][A-Za-z0-9_$]*)\b", s)
                if m_var:
                    privates.add(m_var.group(1))
        depth += line.count("{") - line.count("}")
        if depth < 0:
            depth = 0
    return privates


def _extract_declared_or_imported_idents(stripped: str) -> set[str]:
    """Return identifiers declared or imported anywhere in a JS module."""
    idents: set[str] = set()

    # Imports: import { a, b as c } from ...; import foo from ...; import * as ns from ...
    for m in re.finditer(r"\bimport\s+([^;]+?)\s+from\b", stripped, re.DOTALL):
        clause = m.group(1)
        brace_m = re.search(r"\{([^}]*)\}", clause, re.DOTALL)
        if brace_m:
            for part in brace_m.group(1).split(","):
                part = part.strip()
                if not part:
                    continue
                if " as " in part:
                    idents.add(part.split(" as ", 1)[1].strip())
                else:
                    idents.add(part)
            clause = clause[: brace_m.start()] + " " + clause[brace_m.end() :]
        for ns in re.findall(r"\*\s+as\s+([A-Za-z_$][A-Za-z0-9_$]*)", clause):
            idents.add(ns)
        clause = re.sub(r"\*\s+as\s+[A-Za-z_$][A-Za-z0-9_$]*", " ", clause)
        for default_id in re.findall(r"\b([A-Za-z_$][A-Za-z0-9_$]*)\b", clause):
            idents.add(default_id)

    # Function and class declarations
    for name in re.findall(r"\b(?:function|class)\s+([A-Za-z_$][A-Za-z0-9_$]*)", stripped):
        idents.add(name)

    # let / const / var simple and destructured declarations
    for name in re.findall(r"\b(?:let|const|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)", stripped):
        idents.add(name)
    for destruct in re.findall(r"\b(?:let|const|var)\s*[\{\[]([^\]\}]+)[\}\]]", stripped):
        for part in destruct.split(","):
            part = part.strip().split("=")[0].strip()
            if ":" in part:
                part = part.split(":", 1)[1].strip()
            part = part.lstrip(".")
            if re.match(r"^[A-Za-z_$][A-Za-z0-9_$]*$", part):
                idents.add(part)

    # Function parameters and catch bindings
    for params in re.findall(r"\bfunction\s*[A-Za-z0-9_$]*\s*\(([^)]*)\)", stripped):
        for name in re.findall(r"\b([A-Za-z_$][A-Za-z0-9_$]*)\b", params):
            idents.add(name)
    for params in re.findall(r"\(([^()]*)\)\s*=>", stripped):
        for name in re.findall(r"\b([A-Za-z_$][A-Za-z0-9_$]*)\b", params):
            idents.add(name)
    for single in re.findall(r"\b([A-Za-z_$][A-Za-z0-9_$]*)\s*=>", stripped):
        idents.add(single)
    for catch_id in re.findall(r"\bcatch\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\)", stripped):
        idents.add(catch_id)

    return idents


def _find_undeclared_sibling_private_refs(modules: dict[str, str]) -> list[str]:
    """Scan ESM modules for undeclared references to sibling private identifiers."""
    stripped_map = {name: _strip_js_comments_and_strings(src) for name, src in modules.items()}
    privates_map = {name: _extract_top_level_private_decls(s) for name, s in stripped_map.items()}
    declared_map = {name: _extract_declared_or_imported_idents(s) for name, s in stripped_map.items()}

    violations: list[str] = []
    for mod_name, stripped in stripped_map.items():
        local_known = declared_map[mod_name] | privates_map[mod_name]
        sibling_privates: dict[str, list[str]] = {}
        for other_name, other_privs in privates_map.items():
            if other_name == mod_name:
                continue
            for ident in other_privs:
                if ident not in local_known:
                    sibling_privates.setdefault(ident, []).append(other_name)

        if not sibling_privates:
            continue

        for m in re.finditer(r"(?<![A-Za-z0-9_$.])([A-Za-z_$][A-Za-z0-9_$]*)\b", stripped):
            ident = m.group(1)
            if ident not in sibling_privates:
                continue
            # Ignore object literal keys like `{ ident: value }`
            after = stripped[m.end() :].lstrip()
            before = stripped[: m.start()].rstrip()
            if after.startswith(":") and (not before or before[-1] in ("{", ",")):
                continue
            owners = ", ".join(sorted(sibling_privates[ident]))
            line_no = stripped.count("\n", 0, m.start()) + 1
            violations.append(
                f"{mod_name}:{line_no} references sibling private identifier '{ident}' (defined in {owners})"
            )
    return violations


class TestWave17BAdminUI(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        import sys
        if str(ROOT_DIR / "src") not in sys.path:
            sys.path.insert(0, str(ROOT_DIR / "src"))
        import admin as admin_mod

        cls.html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
        cls.css = "\n".join(
            (STATIC_DIR / "css" / mod).read_text(encoding="utf-8")
            for mod in admin_mod._CSS_MODULES
        )
        cls.modules: dict[str, str] = {
            "app.js": (STATIC_DIR / "app.js").read_text(encoding="utf-8"),
        }
        for js_path in sorted(JS_DIR.glob("*.js")):
            cls.modules[f"js/{js_path.name}"] = js_path.read_text(encoding="utf-8")

    # ---- Part 1: Static ESM Cross-Module Identifier Guard ----

    def test_esm_cross_module_private_identifier_guard(self) -> None:
        violations = _find_undeclared_sibling_private_refs(self.modules)
        self.assertEqual(
            violations,
            [],
            "Undeclared references to sibling module private identifiers detected:\n"
            + "\n".join(violations),
        )

    def test_esm_guard_detects_synthetic_private_leak_and_ignores_comments_strings_props(self) -> None:
        fake_modules = {
            "js/connect.js": "let reloadBannerCallback = null;\nexport function hasReloadBannerCallback() { return Boolean(reloadBannerCallback); }\n",
            "js/bad.js": "export function save() { if (reloadBannerCallback) return 1; }\n",
            "js/good.js": (
                "// reloadBannerCallback in comment\n"
                "const s = 'reloadBannerCallback';\n"
                "export function ok(obj) { return obj.reloadBannerCallback + ({ reloadBannerCallback: 1 }).reloadBannerCallback; }\n"
            ),
        }
        violations = _find_undeclared_sibling_private_refs(fake_modules)
        self.assertEqual(len(violations), 1)
        self.assertIn("js/bad.js", violations[0])
        self.assertIn("reloadBannerCallback", violations[0])

    def test_bundles_js_uses_hasReloadBannerCallback(self) -> None:
        bundles_js = self.modules["js/bundles.js"]
        self.assertIn("if (hasReloadBannerCallback())", bundles_js)
        self.assertNotIn("if (reloadBannerCallback)", bundles_js)

    # ---- Part 2: Astrolabe Rune Popover & Fault Click Contracts ----

    def test_astrolabe_popover_css_selectors_and_no_orphans(self) -> None:
        for selector in (".rune-popover-head", ".rune-popover-slot", ".rune-popover-grid"):
            self.assertIn(selector, self.css, f"Missing expected popover CSS selector {selector}")
        self.assertIn(".astrolabe-rune-popover.is-fault .rune-popover-slot", self.css)
        self.assertNotIn(
            ".astrolabe-popover-",
            self.css,
            "Found orphaned .astrolabe-popover-* selector in admin CSS modules",
        )

    def test_astrolabe_js_imports_jumpToFaultLogs_and_toggles_is_fault(self) -> None:
        overview_js = self.modules["js/overview.js"]
        astrolabe_runes_js = self.modules["js/astrolabe_runes.js"]
        self.assertRegex(
            overview_js,
            r'import\s*\{[^}]*\bjumpToFaultLogs\b[^}]*\}\s*from\s*["\']\./logs\.js["\']',
        )
        self.assertIn("setAstrolabeHandlers(", overview_js)
        self.assertIn("jumpToFaultLogs", overview_js)
        self.assertIn("jumpToFaultLogsHandler(", astrolabe_runes_js)
        m = re.search(
            r"function\s+updateRunePopoverContent\s*\([^)]*\)\s*\{(?P<body>.*?)\n\}",
            astrolabe_runes_js,
            re.DOTALL,
        )
        self.assertIsNotNone(m, "updateRunePopoverContent() not found in astrolabe_runes.js")
        body = m.group("body")
        self.assertIn('classList.toggle("is-fault"', body)
        self.assertIn('g.dataset.fault === "1"', body)
        self.assertIn('g.classList.contains("is-fault")', body)

    # ---- Part 3: Subdomain URLs, Disabled Bundles, & Resolved Aggregate Mode ----

    def test_part3_dom_utils_and_drawer_warning_contracts(self) -> None:
        dom_utils_js = self.modules["js/dom_utils.js"]
        self.assertIn("export function getPrimaryEndpointUrl", dom_utils_js)
        self.assertIn("export function isSharedHostUrl", dom_utils_js)

        self.assertIn('id="connect-drawer-warning-banner"', self.html)
        self.assertRegex(
            self.html,
            r'id="connect-drawer-warning-banner"[^>]*class="banner is-error hidden mono"',
        )
        self.assertIn('id="connect-aggregated-inactive-banner"', self.html)

        drawer_js = self.modules["js/connect_drawer.js"]
        self.assertIn("connect-drawer-warning-banner", drawer_js)
        self.assertIn("has_enabled_member === false", drawer_js)

        overview_js = self.modules["js/overview.js"]
        self.assertIn("ov.aggregate_active", overview_js)

    # ---- Global CSP & Modularity Invariants ----

    def test_strict_csp_and_module_line_limits(self) -> None:
        for name, content in self.modules.items():
            line_count = len(content.splitlines())
            self.assertLess(line_count, 600, f"{name} has {line_count} lines (must be < 600)")
            self.assertNotIn(".style.", content, f"{name} mutates .style.")
            self.assertNotRegex(content, r"data:[a-zA-Z]+/", f"{name} contains data: URI")
            self.assertNotIn("https://", content, f"{name} contains external https:// URL")
        self.assertIsNone(re.search(r"\bstyle\s*=", self.html, re.I))
        self.assertNotIn("https://", self.css)
        self.assertNotRegex(self.css, r"data:[a-zA-Z]+/")


if __name__ == "__main__":
    unittest.main()
