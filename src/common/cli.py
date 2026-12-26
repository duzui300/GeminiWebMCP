"""Shared JSON-aware CLI argument parser for GeminiWebMCP entrypoints.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import argparse
import json
import sys
import threading
from typing import Any, Dict, List, NoReturn, Optional, Sequence

_ACTIVE_ARGV = threading.local()


def wants_json(argv: Optional[Sequence[str]] = None) -> bool:
    """Return True if *argv* requests JSON output before a ``--`` terminator."""
    tokens = list(sys.argv[1:] if argv is None else argv)
    idx = 0
    while idx < len(tokens):
        tok = str(tokens[idx])
        if tok == "--":
            break
        if tok == "--json":
            return True
        if tok.startswith("--format="):
            if tok.split("=", 1)[1].strip().lower() == "json":
                return True
        elif tok == "--format" and idx + 1 < len(tokens):
            if str(tokens[idx + 1]).strip().lower() == "json":
                return True
        idx += 1
    return False


class JsonArgumentParser(argparse.ArgumentParser):
    """ArgumentParser that emits structured JSON errors to stdout when JSON mode is requested."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._last_argv: Optional[Sequence[str]] = None

    def parse_known_args(  # type: ignore[override]
        self,
        args: Optional[Sequence[str]] = None,
        namespace: Optional[argparse.Namespace] = None,
    ) -> Any:
        raw_argv = list(sys.argv[1:] if args is None else args)
        self._last_argv = raw_argv
        stack: List[Sequence[str]] = getattr(_ACTIVE_ARGV, "stack", None) or []
        if not hasattr(_ACTIVE_ARGV, "stack"):
            _ACTIVE_ARGV.stack = stack
        stack.append(raw_argv)
        try:
            return super().parse_known_args(args=args, namespace=namespace)
        finally:
            if stack:
                stack.pop()

    def _effective_json_mode(self) -> bool:
        stack: List[Sequence[str]] = getattr(_ACTIVE_ARGV, "stack", None) or []
        if stack and any(wants_json(item) for item in stack):
            return True
        return wants_json(self._last_argv)

    def error(self, message: str) -> NoReturn:
        if self._effective_json_mode():
            payload = {
                "ok": False,
                "error": message,
                "errors": [message],
                "prog": self.prog,
            }
            print(json.dumps(payload, indent=2), file=sys.stdout)
            self.exit(2)
        super().error(message)


def emit_startup_error(
    service: str,
    message: str,
    *,
    as_json: bool,
    prog: str = "",
) -> None:
    """Emit a daemon startup error as structured JSON on stdout or plain text on stderr."""
    if as_json:
        payload: Dict[str, Any] = {
            "ok": False,
            "service": service,
            "error": message,
            "errors": [message],
        }
        if prog:
            payload["prog"] = prog
        print(json.dumps(payload, indent=2), file=sys.stdout)
    else:
        print(f"Error: {message}", file=sys.stderr)


__all__ = [
    "wants_json",
    "JsonArgumentParser",
    "emit_startup_error",
]
