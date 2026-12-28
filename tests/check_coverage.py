#!/usr/bin/env python3
"""Zero-dependency stdlib executable-line coverage runner for src/**/*.py."""

from __future__ import annotations

import argparse
import ast
import os
import sys
import threading
import trace
import unittest
from pathlib import Path
from typing import Dict, List, Set, Tuple

ROOT_DIR = Path(__file__).resolve().parent.parent
SRC_DIR = ROOT_DIR / "src"
TESTS_DIR = ROOT_DIR / "tests"


def _executable_lines(py_path: Path) -> Set[int]:
    """Return executable statement line numbers in a Python file using stdlib ast."""
    source = py_path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(py_path))
    lines: Set[int] = set()
    # Collect docstring expr nodes so they aren't counted as executable statements.
    docstring_nodes: Set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            if (
                node.body
                and isinstance(node.body[0], ast.Expr)
                and isinstance(node.body[0].value, ast.Constant)
                and isinstance(node.body[0].value.value, str)
            ):
                docstring_nodes.add(id(node.body[0]))
        if isinstance(node, ast.If):
            # Exclude `if TYPE_CHECKING:` blocks from runtime executable line count.
            test = node.test
            is_tc = (
                (isinstance(test, ast.Name) and test.id == "TYPE_CHECKING")
                or (isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING")
            )
            if is_tc:
                for sub in ast.walk(node):
                    if sub is not node:
                        docstring_nodes.add(id(sub))

    for node in ast.walk(tree):
        if id(node) in docstring_nodes:
            continue
        if isinstance(node, ast.stmt) and hasattr(node, "lineno"):
            # Skip bare `if __name__ == "__main__":` guards
            if isinstance(node, ast.If) and _is_main_guard(node):
                continue
            lines.add(node.lineno)
    return lines


def _is_main_guard(node: ast.If) -> bool:
    test = node.test
    if isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], ast.Eq):
        left = test.left
        right = test.comparators[0]
        if (
            isinstance(left, ast.Name)
            and left.id == "__name__"
            and isinstance(right, ast.Constant)
            and right.value == "__main__"
        ):
            return True
    return False


def _collect_src_files() -> List[Path]:
    return sorted(p.resolve() for p in SRC_DIR.rglob("*.py") if "__pycache__" not in p.parts)


def run_coverage(pattern: str = "test_*.py") -> Tuple[bool, Dict[str, Tuple[int, int]]]:
    """Run unittest discovery under stdlib trace and return (passed, {rel_path: (hit, total)})."""
    if str(ROOT_DIR) not in sys.path:
        sys.path.insert(0, str(ROOT_DIR))
    if str(SRC_DIR) not in sys.path:
        sys.path.insert(0, str(SRC_DIR))

    def _discover_and_run() -> unittest.TestResult:
        loader = unittest.TestLoader()
        suite = loader.discover(start_dir=str(TESTS_DIR), pattern=pattern)
        runner = unittest.TextTestRunner(verbosity=1)
        return runner.run(suite)

    tracer = trace.Trace(count=True, trace=False, ignoredirs=[sys.prefix, sys.exec_prefix])
    threading.settrace(tracer.globaltrace)
    try:
        result = tracer.runfunc(_discover_and_run)
    finally:
        threading.settrace(None)
    counts = tracer.results().counts

    executed_by_file: Dict[Path, Set[int]] = {}
    for (filename, lineno), count in counts.items():
        if count <= 0:
            continue
        try:
            resolved = Path(filename).resolve()
        except OSError:
            continue
        executed_by_file.setdefault(resolved, set()).add(lineno)

    stats: Dict[str, Tuple[int, int]] = {}
    for py_file in _collect_src_files():
        exec_lines = _executable_lines(py_file)
        hit_lines = executed_by_file.get(py_file, set()) & exec_lines
        rel = os.path.relpath(py_file, ROOT_DIR).replace(os.sep, "/")
        stats[rel] = (len(hit_lines), len(exec_lines))

    return result.wasSuccessful(), stats


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Zero-dependency stdlib trace coverage report for src/**/*.py")
    parser.add_argument("--pattern", default="test_*.py", help="unittest discovery filename pattern")
    parser.add_argument("--min-coverage", type=float, default=0.0, help="Fail if overall coverage %% is below this threshold")
    parser.add_argument("--sort", choices=("path", "pct"), default="pct", help="Sort output by path or coverage %%")
    args = parser.parse_args(argv)

    passed, stats = run_coverage(pattern=args.pattern)
    total_hit = sum(h for h, _ in stats.values())
    total_lines = sum(t for _, t in stats.values())
    overall_pct = (100.0 * total_hit / total_lines) if total_lines else 100.0

    rows = []
    for rel, (hit, total) in stats.items():
        pct = (100.0 * hit / total) if total else 100.0
        rows.append((pct, rel, hit, total))
    if args.sort == "pct":
        rows.sort(key=lambda r: (r[0], r[1]))
    else:
        rows.sort(key=lambda r: r[1])

    print("\n=== Executable Line Coverage (src/**/*.py) ===")
    print(f"{'Module':<48} {'Hit':>6} / {'Total':<6} {'Coverage':>8}")
    print("-" * 74)
    for pct, rel, hit, total in rows:
        print(f"{rel:<48} {hit:>6} / {total:<6} {pct:>7.1f}%")
    print("-" * 74)
    print(f"{'TOTAL':<48} {total_hit:>6} / {total_lines:<6} {overall_pct:>7.1f}%")

    if not passed:
        return 1
    if overall_pct < args.min_coverage:
        print(f"FAIL: overall coverage {overall_pct:.1f}% is below threshold {args.min_coverage:.1f}%", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
