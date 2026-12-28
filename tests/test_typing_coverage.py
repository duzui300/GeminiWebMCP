"""Stdlib AST typing coverage and Python 3.9 compatibility gate for src/.

Enforces:
1. Every non-empty Python module under src/ includes
   ``from __future__ import annotations``.
2. Every function, async function, and method under src/ has complete parameter
   annotations (excluding ``self``/``cls`` on methods) and a return annotation.
3. No Python 3.10+ PEP 604 union syntax (``X | Y``) is used in annotations or
   ``isinstance``/``issubclass`` calls.
4. ``ServerPoolConfig`` remains a frozen, hashable dataclass with explicit
   typed optional fields (no ``object`` field annotations).
"""
from __future__ import annotations

import ast
import dataclasses
import pathlib
import sys
import typing
import unittest
from typing import List, Optional, Tuple


REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC_ROOT = REPO_ROOT / "src"

if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))


def _iter_src_python_files() -> List[pathlib.Path]:
    files = [
        p
        for p in SRC_ROOT.rglob("*.py")
        if p.is_file()
        and not any(
            part.startswith(".") or part == "__pycache__"
            for part in p.relative_to(SRC_ROOT).parts
        )
    ]
    return sorted(files)


def _has_future_annotations(tree: ast.Module) -> bool:
    for node in tree.body:
        if (
            isinstance(node, ast.ImportFrom)
            and node.level == 0
            and node.module == "__future__"
            and any(alias.name == "annotations" for alias in node.names)
        ):
            return True
    return False


def _has_bitor(node: Optional[ast.AST]) -> bool:
    if node is None:
        return False
    return any(
        isinstance(sub, ast.BinOp) and isinstance(sub.op, ast.BitOr)
        for sub in ast.walk(node)
    )


def _collect_function_violations(
    tree: ast.Module, rel_path: str
) -> Tuple[int, List[str]]:
    checked = 0
    violations: List[str] = []

    def visit_block(
        stmts: List[ast.stmt],
        *,
        in_class: bool,
        prefix: str,
    ) -> None:
        nonlocal checked
        for node in stmts:
            if isinstance(node, ast.ClassDef):
                cls_prefix = f"{prefix}.{node.name}" if prefix else node.name
                visit_block(node.body, in_class=True, prefix=cls_prefix)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                checked += 1
                qual = f"{prefix}.{node.name}" if prefix else node.name
                missing: List[str] = []

                positional = list(node.args.posonlyargs) + list(node.args.args)
                for idx, arg in enumerate(positional):
                    if in_class and idx == 0 and arg.arg in ("self", "cls"):
                        continue
                    if arg.annotation is None:
                        missing.append(arg.arg)

                for arg in node.args.kwonlyargs:
                    if arg.annotation is None:
                        missing.append(arg.arg)

                if node.args.vararg is not None and node.args.vararg.annotation is None:
                    missing.append(f"*{node.args.vararg.arg}")

                if node.args.kwarg is not None and node.args.kwarg.annotation is None:
                    missing.append(f"**{node.args.kwarg.arg}")

                if node.returns is None:
                    missing.append("-> return")

                if missing:
                    violations.append(
                        f"{rel_path}:{node.lineno}: {qual} missing annotations: {', '.join(missing)}"
                    )

                # Recurse into nested classes/functions inside this function body.
                visit_nested(node.body, prefix=qual)
            else:
                visit_nested(ast.iter_child_nodes(node), prefix=prefix)

    def visit_nested(nodes: typing.Iterable[ast.AST], *, prefix: str) -> None:
        for child in nodes:
            if isinstance(child, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                visit_block([child], in_class=False, prefix=prefix)
            else:
                visit_nested(ast.iter_child_nodes(child), prefix=prefix)

    visit_block(tree.body, in_class=False, prefix="")
    return checked, violations


class TestSrcTypingCoverage(unittest.TestCase):
    def test_all_src_modules_have_future_annotations(self) -> None:
        files = _iter_src_python_files()
        self.assertGreater(len(files), 0, "Expected Python modules under src/")

        missing: List[str] = []
        for path in files:
            text = path.read_text(encoding="utf-8")
            if not text.strip():
                continue
            tree = ast.parse(text, filename=str(path))
            if not _has_future_annotations(tree):
                missing.append(str(path.relative_to(REPO_ROOT)))

        self.assertEqual(
            missing,
            [],
            "Modules under src/ missing 'from __future__ import annotations':\n"
            + "\n".join(missing),
        )

    def test_all_src_functions_and_methods_are_fully_typed(self) -> None:
        files = _iter_src_python_files()
        total_checked = 0
        violations: List[str] = []

        for path in files:
            text = path.read_text(encoding="utf-8")
            tree = ast.parse(text, filename=str(path))
            rel = str(path.relative_to(REPO_ROOT))
            count, file_violations = _collect_function_violations(tree, rel)
            total_checked += count
            violations.extend(file_violations)

        self.assertGreater(total_checked, 0, "Expected functions under src/")
        self.assertEqual(
            violations,
            [],
            "Untyped functions/methods found under src/:\n" + "\n".join(violations),
        )

    def test_no_python310_union_syntax_in_src(self) -> None:
        violations: List[str] = []
        for path in _iter_src_python_files():
            text = path.read_text(encoding="utf-8")
            tree = ast.parse(text, filename=str(path))
            rel = str(path.relative_to(REPO_ROOT))

            for node in ast.walk(tree):
                if (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Name)
                    and node.func.id in ("isinstance", "issubclass")
                    and len(node.args) >= 2
                    and _has_bitor(node.args[1])
                ):
                    violations.append(
                        f"{rel}:{node.lineno}: Python 3.10+ union syntax in {node.func.id}()"
                    )
                elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    anns: List[Optional[ast.AST]] = [node.returns]
                    for arg in (
                        list(node.args.posonlyargs)
                        + list(node.args.args)
                        + list(node.args.kwonlyargs)
                    ):
                        anns.append(arg.annotation)
                    if node.args.vararg is not None:
                        anns.append(node.args.vararg.annotation)
                    if node.args.kwarg is not None:
                        anns.append(node.args.kwarg.annotation)
                    if any(_has_bitor(ann) for ann in anns):
                        violations.append(
                            f"{rel}:{node.lineno}: Python 3.10+ '|' union in {node.name} annotations"
                        )
                elif isinstance(node, ast.AnnAssign) and _has_bitor(node.annotation):
                    violations.append(
                        f"{rel}:{node.lineno}: Python 3.10+ '|' union in annotated assignment"
                    )

        self.assertEqual(
            violations,
            [],
            "Python 3.10+ PEP 604 union syntax found under src/:\n"
            + "\n".join(violations),
        )

    def test_server_pool_config_optional_types_and_hashable(self) -> None:
        from bridge_pkg.pool import ServerPoolConfig

        self.assertTrue(dataclasses.is_dataclass(ServerPoolConfig))
        params = getattr(ServerPoolConfig, "__dataclass_params__", None)
        self.assertIsNotNone(params)
        self.assertTrue(params.frozen)

        hints = typing.get_type_hints(ServerPoolConfig)
        for field_name in ("cmd_resolver", "cwd", "rpc_timeout", "init_timeout", "tools"):
            self.assertIn(field_name, hints)
            self.assertIsNot(
                hints[field_name],
                object,
                f"ServerPoolConfig.{field_name} must not be typed as object",
            )

        cfg = ServerPoolConfig(id="demo", command=("python3", "-V"))
        self.assertIsInstance(hash(cfg), int)
        with self.assertRaises(dataclasses.FrozenInstanceError):
            setattr(cfg, "cwd", "/tmp")

    def test_common_types_exports_all_referenced_in_src(self) -> None:
        """Every symbol exported in src/common/types.py:__all__ must be referenced elsewhere in src/."""
        import common.types as common_types

        exported = list(getattr(common_types, "__all__", ()))
        self.assertGreater(len(exported), 0, "src/common/types.py must define a non-empty __all__")

        types_path = (SRC_ROOT / "common" / "types.py").resolve()
        referenced: set[str] = set()
        for path in _iter_src_python_files():
            if path.resolve() == types_path:
                continue
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom):
                    for alias in node.names:
                        referenced.add(alias.name)
                elif isinstance(node, ast.Name):
                    referenced.add(node.id)
                elif isinstance(node, ast.Attribute):
                    referenced.add(node.attr)

        unreferenced = [sym for sym in exported if sym not in referenced]
        self.assertEqual(
            unreferenced,
            [],
            f"Unused dead export(s) in src/common/types.py:__all__: {unreferenced}",
        )

    def test_no_cross_package_private_imports_in_src(self) -> None:
        """Non-shim modules under src/ must not import underscore-prefixed names from another package."""
        exempt_shims = {
            "admin.py",
            "approve_latest.py",
            "approve_redirect.py",
            "bridge.py",
            "doctor.py",
            "launch.py",
            "registry.py",
            "server.py",
        }
        local_pkgs = {
            entry.name
            for entry in SRC_ROOT.iterdir()
            if entry.is_dir() and not entry.name.startswith(".") and entry.name != "__pycache__"
        }
        local_mods = {
            entry.stem
            for entry in SRC_ROOT.iterdir()
            if entry.is_file() and entry.suffix == ".py"
        }
        local_roots = local_pkgs | local_mods

        violations: List[str] = []
        for path in _iter_src_python_files():
            rel = path.relative_to(SRC_ROOT)
            if len(rel.parts) == 1 and rel.name in exempt_shims:
                continue
            current_pkg = rel.parts[0] if len(rel.parts) > 1 else rel.stem
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    target_pkg = node.module.split(".")[0]
                    if target_pkg in local_roots and target_pkg != current_pkg:
                        for alias in node.names:
                            if alias.name.startswith("_"):
                                violations.append(
                                    f"src/{rel.as_posix()}:{node.lineno}: "
                                    f"from {node.module} import {alias.name}"
                                )

        self.assertEqual(
            violations,
            [],
            "Cross-package private import(s) found in non-shim src/ modules:\n"
            + "\n".join(violations),
        )

    def test_no_handler_any_annotations_in_src(self) -> None:
        """No function parameter named 'handler' in src/**/*.py may be annotated as Any."""
        violations: List[str] = []
        for path in _iter_src_python_files():
            rel = path.relative_to(SRC_ROOT).as_posix()
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    all_args = list(node.args.posonlyargs) + list(node.args.args) + list(node.args.kwonlyargs)
                    for arg in all_args:
                        if arg.arg == "handler" and isinstance(arg.annotation, ast.Name) and arg.annotation.id == "Any":
                            violations.append(f"src/{rel}:{node.lineno} {node.name}(handler: Any)")
        self.assertEqual(
            violations,
            [],
            "Found forbidden 'handler: Any' annotations in src/:\n" + "\n".join(violations),
        )

    def test_proxy_config_replaces_get_setting_outside_config(self) -> None:
        """Proxy submodules outside src/proxy/config.py must use ProxyConfig instead of get_setting()."""
        from dataclasses import fields
        from proxy import config as proxy_config

        cfg_fields = {f.name.upper() for f in fields(proxy_config.ProxyConfig)}
        self.assertGreaterEqual(len(cfg_fields), 55)
        self.assertIn("LISTEN_HOST", cfg_fields)
        self.assertIn("UPSTREAM_TIMEOUT", cfg_fields)
        self.assertIn("DCR_MAX_CLIENTS", cfg_fields)

        violations: List[str] = []
        for path in sorted((SRC_ROOT / "proxy").glob("*.py")):
            if path.name == "config.py":
                continue
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    fn = node.func
                    if (isinstance(fn, ast.Attribute) and fn.attr == "get_setting") or (
                        isinstance(fn, ast.Name) and fn.id == "get_setting"
                    ):
                        violations.append(f"src/proxy/{path.name}:{node.lineno}")
        self.assertEqual(
            violations,
            [],
            "Found direct get_setting() calls outside src/proxy/config.py:\n" + "\n".join(violations),
        )


if __name__ == "__main__":
    unittest.main()
