"""Static asset manifest and safe file serving for Astrolabe Local Admin.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import os
from typing import Any, Dict, Optional, Protocol, Sequence, Tuple


class _StaticHandlerProtocol(Protocol):
    def _send_json(
        self,
        status: int,
        payload: Any,
        extra_headers: Optional[Sequence[Tuple[str, str]]] = None,
    ) -> None: ...

    def _send_bytes(
        self,
        status: int,
        body: bytes,
        content_type: str,
        extra_headers: Optional[Sequence[Tuple[str, str]]] = None,
    ) -> None: ...

_SRC_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

_JS_MODULES: Tuple[str, ...] = (
    "state.js",
    "ui_helpers.js",
    "dom_utils.js",
    "api.js",
    "auth.js",
    "almanac.js",
    "astrolabe_runes.js",
    "astrolabe.js",
    "overview.js",
    "logs.js",
    "servers_form.js",
    "servers_import.js",
    "servers.js",
    "bundles.js",
    "connect_drawer.js",
    "connect.js",
    "oauth_covenants.js",
    "oauth.js",
    "tester.js",
    "diagnostics.js",
    "simple_dom.js",
    "simple_logic.js",
    "simple_home.js",
    "simple_tools.js",
    "simple_health.js",
    "simple_settings.js",
    "simple.js",
)

_CSS_MODULES: Tuple[str, ...] = (
    "tokens.css",
    "layout.css",
    "astrolabe.css",
    "components.css",
    "panels.css",
    "diagnostics.css",
    "simple.css",
    "modals.css",
    "responsive.css",
)

_STATIC_DIR = os.path.join(_SRC_DIR, "admin_static")
_STATIC_FILES: Dict[str, Tuple[str, str]] = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/static/app.js": ("app.js", "application/javascript; charset=utf-8"),
    **{f"/static/css/{mod}": (f"css/{mod}", "text/css; charset=utf-8") for mod in _CSS_MODULES},
    **{f"/static/js/{mod}": (f"js/{mod}", "application/javascript; charset=utf-8") for mod in _JS_MODULES},
}


def serve_static_asset(handler: _StaticHandlerProtocol, path: str) -> None:
    """Serve a whitelisted static asset from ``src/admin_static`` with path-traversal guard."""
    filename, content_type = _STATIC_FILES[path]
    full_path = os.path.realpath(os.path.join(_STATIC_DIR, filename))
    static_root = os.path.realpath(_STATIC_DIR)
    if not full_path.startswith(static_root + os.sep):
        handler._send_json(403, {"error": "forbidden"})
        return
    try:
        with open(full_path, "rb") as f:
            data = f.read()
    except OSError:
        handler._send_json(404, {"error": "static_asset_missing"})
        return
    handler._send_bytes(200, data, content_type)


__all__ = [
    "_CSS_MODULES",
    "_JS_MODULES",
    "_STATIC_DIR",
    "_STATIC_FILES",
    "serve_static_asset",
]
