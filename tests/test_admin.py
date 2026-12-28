#!/usr/bin/env python3
"""Comprehensive unit and security tests for src/admin.py and src/admin_static/."""

from __future__ import annotations

import http.client
import http.cookies
import http.server
import json
import os
import re
import stat
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_SRC_DIR = os.path.join(_REPO_ROOT, "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

import admin as admin_mod  # noqa: E402
import registry as registry_mod  # noqa: E402


# ---------------------------------------------------------------------------
# Mock Local Bridge & Proxy Servers
# ---------------------------------------------------------------------------

class _MockBridgeHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):
        return

    def _send(self, code, payload, extra_headers=None):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _record(self):
        self.server.recorded.append({
            "method": self.command,
            "path": self.path,
            "headers": {k.lower(): v for k, v in self.headers.items()},
        })

    def do_GET(self):
        self._record()
        if self.path == "/healthz":
            return self._send(200, {
                "ok": True,
                "default_server": "alpha",
                "pool_size": 2,
                "active_sessions": 1,
                "workers": [
                    {
                        "slot": 0, "pid": 12345, "alive": True, "initialized": True,
                        "in_flight": 1, "active_streams": 0, "pending_inits": 0,
                        "last_rpc_age_s": 0.5, "server_info": {"name": "alpha"},
                        "protocol_version": "2025-03-26", "total_requests": 12,
                        "restarts": 0, "reaps": 0,
                    },
                    {
                        "slot": 1, "pid": 12346, "alive": True, "initialized": True,
                        "in_flight": 0, "active_streams": 0, "pending_inits": 0,
                        "last_rpc_age_s": 14.2, "server_info": {"name": "alpha"},
                        "protocol_version": "2025-03-26", "total_requests": 3,
                        "restarts": 0, "reaps": 0,
                    },
                ],
                "sessions": [
                    {"session_id": "sess_ab...ef", "worker_id": 0, "age_s": 42.0, "idle_s": 0.5, "sse_queues": 0}
                ],
                "servers": {
                    "alpha": {
                        "ok": True, "pool_size": 2, "active_sessions": 1,
                        "workers": [
                            {
                                "slot": 0, "pid": 12345, "alive": True, "initialized": True,
                                "in_flight": 1, "active_streams": 0, "last_rpc_age_s": 0.5,
                                "protocol_version": "2025-03-26", "total_requests": 12, "restarts": 0,
                            },
                        ],
                        "sessions": [],
                    }
                },
            })
        if self.path.startswith("/internal/logs"):
            if self.headers.get("X-Bridge-Token") != self.server.bridge_token:
                return self._send(401, {"error": "unauthorized"})
            if self.headers.get("Origin"):
                return self._send(403, {"error": "forbidden_origin"})
            return self._send(200, {
                "entries": [
                    {
                        "seq": 1,
                        "ts": "2026-12-23T10:00:01.000Z",
                        "service": "bridge",
                        "level": "INFO",
                        "message": f"bridge log with secret={self.server.bridge_token} and bearer supersecret123",
                    }
                ],
                "next_seq": 1,
            })
        self._send(404, {"error": "not_found"})

    def do_POST(self):
        self._record()
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b"{}"
        if self.headers.get("X-Bridge-Token") != self.server.bridge_token:
            return self._send(401, {"error": "unauthorized"})
        if self.headers.get("Origin"):
            return self._send(403, {"error": "forbidden_origin"})

        if self.path == "/internal/reload":
            self.server.reload_count += 1
            return self._send(200, {"ok": True, "servers": ["alpha", "beta"], "default_server": "alpha"})

        if self.path.startswith("/mcp"):
            body = json.loads(raw.decode("utf-8"))
            method = body.get("method")
            if method == "initialize":
                return self._send(
                    200,
                    {
                        "jsonrpc": "2.0",
                        "id": body.get("id"),
                        "result": {
                            "protocolVersion": "2025-03-26",
                            "serverInfo": {"name": "mock-bridge-mcp", "version": "1.0"},
                            "capabilities": {},
                        },
                    },
                    extra_headers={"Mcp-Session-Id": "mock-session-bridge-1"},
                )
            if method == "notifications/initialized":
                return self._send(202, {"ok": True})
            if method == "tools/list":
                if self.server.fail_tools_list:
                    return self._send(500, {"jsonrpc": "2.0", "id": body.get("id"), "error": {"code": -32000, "message": "boom"}})
                return self._send(200, {
                    "jsonrpc": "2.0",
                    "id": body.get("id"),
                    "result": {
                        "tools": [{"name": "echo", "description": "Echo back input"}]
                    },
                })
            if method == "tools/call":
                params = body.get("params") or {}
                return self._send(200, {
                    "jsonrpc": "2.0",
                    "id": body.get("id"),
                    "result": {"content": [{"type": "text", "text": f"called:{params.get('name')}"}], "isError": False},
                })
        self._send(404, {"error": "not_found"})

    def do_DELETE(self):
        self._record()
        if self.headers.get("X-Bridge-Token") != self.server.bridge_token:
            return self._send(401, {"error": "unauthorized"})
        if self.path.startswith("/mcp"):
            self.server.deleted_sessions.append(self.headers.get("Mcp-Session-Id"))
            return self._send(200, {"ok": True})
        self._send(404, {"error": "not_found"})


class _MockProxyHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):
        return

    def _send(self, code, payload, extra_headers=None):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _record(self):
        self.server.recorded.append({
            "method": self.command,
            "path": self.path,
            "headers": {k.lower(): v for k, v in self.headers.items()},
        })

    def do_GET(self):
        self._record()
        if self.path == "/healthz":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")
            return
        if self.headers.get("X-Bridge-Token") != self.server.bridge_token:
            return self._send(401, {"error": "unauthorized"})
        if self.path.startswith("/internal/logs"):
            return self._send(200, {
                "entries": [
                    {
                        "seq": 1,
                        "ts": "2026-12-23T10:00:02.000Z",
                        "service": "proxy",
                        "level": "ERROR",
                        "message": "proxy error on /mcp/alpha",
                    }
                ],
                "next_seq": 1,
            })
        if self.path == "/internal/oauth/state":
            return self._send(200, self.server.oauth_state)
        self._send(404, {"error": "not_found"})

    def do_POST(self):
        self._record()
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b"{}"
        if self.path.startswith("/internal/"):
            if self.headers.get("X-Bridge-Token") != self.server.bridge_token:
                return self._send(401, {"error": "unauthorized"})
            if self.path.endswith("/approve"):
                return self._send(200, {"ok": True, "status": "approved", "redirect_url": "https://gemini.google.com/cb?code=abc"})
            if self.path.endswith("/deny"):
                return self._send(200, {"ok": True, "status": "denied"})
            if self.path.endswith("/revoke") and "/clients/" in self.path:
                return self._send(200, {"ok": True, "client_id": "cli_1", "revoked": {"access": 1, "refresh": 1}})
            if self.path == "/internal/oauth/tokens/revoke":
                body = json.loads(raw.decode("utf-8"))
                return self._send(200, {"ok": True, "received": body})
            return self._send(404, {"error": "not_found"})

        if self.path.startswith("/mcp"):
            expected_auth = f"Bearer {self.server.master_bearer}"
            if self.headers.get("Authorization") != expected_auth:
                return self._send(401, {"error": "unauthorized"})
            body = json.loads(raw.decode("utf-8"))
            method = body.get("method")
            if method == "initialize":
                return self._send(
                    200,
                    {
                        "jsonrpc": "2.0",
                        "id": body.get("id"),
                        "result": {
                            "protocolVersion": "2025-03-26",
                            "serverInfo": {"name": "mock-proxy-mcp", "version": "1.0"},
                        },
                    },
                    extra_headers={"Mcp-Session-Id": "mock-session-proxy-1"},
                )
            if method == "notifications/initialized":
                return self._send(202, {"ok": True})
            if method == "tools/list":
                return self._send(200, {
                    "jsonrpc": "2.0",
                    "id": body.get("id"),
                    "result": {"tools": [{"name": "ping_tool", "description": "Ping"}]},
                })
        self._send(404, {"error": "not_found"})

    def do_DELETE(self):
        self._record()
        if self.path.startswith("/mcp"):
            expected_auth = f"Bearer {self.server.master_bearer}"
            if self.headers.get("Authorization") != expected_auth:
                return self._send(401, {"error": "unauthorized"})
            self.server.deleted_sessions.append(self.headers.get("Mcp-Session-Id"))
            return self._send(200, {"ok": True})
        self._send(404, {"error": "not_found"})


def _start_mock_server(handler_cls, **attrs):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    srv.recorded = []
    srv.deleted_sessions = []
    srv.reload_count = 0
    srv.fail_tools_list = False
    for k, v in attrs.items():
        setattr(srv, k, v)
    t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    t.start()
    return srv, srv.server_address[1]


# ---------------------------------------------------------------------------
# Test Suite
# ---------------------------------------------------------------------------

class TestAdminServer(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.conf_dir = self.tmpdir.name
        self.owner_code = "secret-owner-code-999"
        self.cookie_secret = "cookie-hmac-secret-888"
        self.bridge_token = "bridge-shared-token-777"
        self.master_bearer = "master-bearer-token-666"

        for name, val in (
            ("owner_code", self.owner_code),
            ("cookie_secret", self.cookie_secret),
            ("bridge_token", self.bridge_token),
            ("master_bearer", self.master_bearer),
        ):
            with open(os.path.join(self.conf_dir, name), "w", encoding="utf-8") as f:
                f.write(val)

        # Seed mcp_servers.json with a secret env var
        self.registry_path = os.path.join(self.conf_dir, "mcp_servers.json")
        registry_mod.save_registry(
            {
                "version": 1,
                "default_server": "alpha",
                "servers": {
                    "alpha": {
                        "command": "python3",
                        "args": ["-c", "print('ok')"],
                        "env": {"API_KEY": "super-secret-api-key-123", "OTHER_KEY": "keep-me-456"},
                        "cwd": self.conf_dir,
                        "enabled": True,
                        "description": "Alpha server",
                        "pool": {"pool_size": 2, "idle_ttl": 120},
                    }
                },
            },
            path=self.registry_path,
        )

        self.mock_bridge, self.bridge_port = _start_mock_server(
            _MockBridgeHandler,
            bridge_token=self.bridge_token,
        )
        self.mock_proxy, self.proxy_port = _start_mock_server(
            _MockProxyHandler,
            bridge_token=self.bridge_token,
            master_bearer=self.master_bearer,
            oauth_state={
                "pending": [
                    {
                        "request_id": "req_1",
                        "client_id": "cli_1",
                        "client_name": "Gemini Web",
                        "redirect_uri": "https://gemini.google.com/cb",
                        "redirect_host_trusted": True,
                        "scope": "mcp:read mcp:write",
                        "resource": "https://mcp.example.com/mcp/alpha",
                        "code_challenge_method": "S256",
                        "created_at": int(time.time()) - 10,
                        "expires_at": int(time.time()) + 500,
                        "status": "pending",
                    }
                ],
                "clients": [
                    {
                        "client_id": "cli_1",
                        "client_name": "Gemini Web",
                        "auth_method": "client_secret_post",
                        "redirect_uris": ["https://gemini.google.com/cb"],
                        "has_secret": True,
                        "created_at": int(time.time()) - 100,
                    }
                ],
                "tokens": [
                    {
                        "token_id": "rt_deadbeef",
                        "token_preview": "mcp_rt_123...9999",
                        "type": "refresh",
                        "client_id": "cli_1",
                        "scope": "mcp:read",
                        "resource": "https://mcp.example.com/mcp/alpha",
                        "created_at": int(time.time()) - 50,
                        "expires_at": 0,
                        "non_expiring": True,
                    }
                ],
            },
        )

        self.admin_srv = admin_mod.AdminServer(
            ("127.0.0.1", 0),
            conf_dir=self.conf_dir,
            bridge_port=self.bridge_port,
            proxy_port=self.proxy_port,
            registry_path=self.registry_path,
            public_host="mcp.example.test",
        )
        self.admin_port = self.admin_srv.bound_port
        self.admin_thread = threading.Thread(target=self.admin_srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self.admin_thread.start()

    def tearDown(self):
        self.admin_srv.shutdown()
        self.admin_srv.server_close()
        self.mock_bridge.shutdown()
        self.mock_bridge.server_close()
        self.mock_proxy.shutdown()
        self.mock_proxy.server_close()
        registry_mod.clear_cache()
        self.tmpdir.cleanup()

    def _req(self, method, path, *, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.admin_port, timeout=5)
        req_headers = {"Host": f"127.0.0.1:{self.admin_port}"}
        if headers:
            req_headers.update(headers)
        raw_body = None
        if body is not None:
            raw_body = json.dumps(body).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")
        try:
            conn.request(method, path, body=raw_body, headers=req_headers)
            resp = conn.getresponse()
            data = resp.read()
            hdrs = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, hdrs, data
        finally:
            conn.close()

    def _login(self):
        status, hdrs, raw = self._req(
            "POST",
            "/api/auth/login",
            body={"owner_code": self.owner_code},
            headers={"Origin": f"http://127.0.0.1:{self.admin_port}"},
        )
        self.assertEqual(status, 200)
        parsed = json.loads(raw.decode("utf-8"))
        set_cookie = hdrs.get("set-cookie", "")
        self.assertIn("HttpOnly", set_cookie)
        self.assertIn("SameSite=Strict", set_cookie)
        cookie_pair = set_cookie.split(";", 1)[0]
        return cookie_pair, parsed["csrf_token"]

    # ---- 1. Loopback bind refusal ----

    def test_loopback_bind_refusal_even_with_allow_remote(self):
        with mock.patch.dict(os.environ, {"MCP_ALLOW_REMOTE": "1"}):
            for bad_host in ("0.0.0.0", "192.168.1.10", "::", "example.com"):
                with self.assertRaises(ValueError):
                    admin_mod.AdminServer((bad_host, 0), conf_dir=self.conf_dir)
            rc = admin_mod.main(["--host", "0.0.0.0", "--port", "0", "--conf-dir", self.conf_dir])
            self.assertNotEqual(rc, 0)

    # ---- 2. Security headers & static asset CSP hygiene ----

    def _read_combined_admin_css(self) -> str:
        css_dir = os.path.join(_SRC_DIR, "admin_static", "css")
        parts = []
        for mod in admin_mod._CSS_MODULES:
            with open(os.path.join(css_dir, mod), "r", encoding="utf-8") as fh:
                parts.append(fh.read())
        return "\n".join(parts)

    def test_security_headers_and_zero_external_static_assets(self):
        js_modules = tuple(admin_mod._JS_MODULES)
        css_modules = tuple(admin_mod._CSS_MODULES)
        self.assertEqual(css_modules[0], "tokens.css")
        self.assertEqual(css_modules[-1], "responsive.css")
        static_js_paths = ("/static/app.js",) + tuple(f"/static/js/{m}" for m in js_modules)
        static_css_paths = tuple(f"/static/css/{m}" for m in css_modules)

        for path in ("/", "/api/auth/session") + static_css_paths + static_js_paths:
            status, hdrs, _ = self._req("GET", path)
            self.assertEqual(status, 200, f"GET {path} failed")
            self.assertEqual(hdrs.get("content-security-policy"), "default-src 'self'")
            self.assertEqual(hdrs.get("x-frame-options"), "DENY")
            self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")
            self.assertEqual(hdrs.get("referrer-policy"), "no-referrer")
            self.assertEqual(hdrs.get("cache-control"), "no-store")

        for path in static_css_paths:
            for method in ("GET", "HEAD"):
                status, hdrs, body = self._req(method, path)
                self.assertEqual(status, 200, f"{method} {path} failed")
                self.assertEqual(
                    hdrs.get("content-type"),
                    "text/css; charset=utf-8",
                    f"{method} {path} wrong MIME type",
                )
                if method == "HEAD":
                    self.assertEqual(body, b"")

        # Legacy monolithic /static/app.css must return 404 after modular split
        legacy_status, _, _ = self._req("GET", "/static/app.css")
        self.assertEqual(legacy_status, 404)

        for path in static_js_paths:
            for method in ("GET", "HEAD"):
                status, hdrs, body = self._req(method, path)
                self.assertEqual(status, 200, f"{method} {path} failed")
                self.assertEqual(
                    hdrs.get("content-type"),
                    "application/javascript; charset=utf-8",
                    f"{method} {path} wrong MIME type",
                )
                if method == "HEAD":
                    self.assertEqual(body, b"")

        static_dir = os.path.join(_SRC_DIR, "admin_static")
        js_dir = os.path.join(static_dir, "js")
        css_dir = os.path.join(static_dir, "css")
        disk_js_files = sorted(f for f in os.listdir(js_dir) if f.endswith(".js"))
        disk_css_files = sorted(f for f in os.listdir(css_dir) if f.endswith(".css"))
        self.assertEqual(set(disk_js_files), set(js_modules))
        self.assertEqual(set(disk_css_files), set(css_modules))
        self.assertFalse(os.path.exists(os.path.join(static_dir, "app.css")))

        scan_files = ["index.html", "app.js"] + [
            os.path.join("css", fname) for fname in disk_css_files
        ] + [
            os.path.join("js", fname) for fname in disk_js_files
        ]
        for fname in scan_files:
            with open(os.path.join(static_dir, fname), "r", encoding="utf-8") as f:
                content = f.read()
            self.assertNotIn("fonts.googleapis.com", content)
            self.assertNotIn("fonts.gstatic.com", content)
            self.assertNotIn("cdn.", content)
            self.assertNotIn("https://", content)
            if fname.startswith(f"css{os.sep}"):
                self.assertNotIn("data:", content.lower())
                self.assertNotIn("@import", content.lower())
            if fname == "index.html":
                # Zero inline <script> blocks (only external type="module" src="/static/app.js")
                inline_scripts = re.findall(r"<script(?![^>]*\bsrc=)[^>]*>", content, re.I)
                self.assertEqual(inline_scripts, [])
                self.assertIn('<script type="module" src="/static/app.js"></script>', content)
                # Zero inline style= attributes
                self.assertIsNone(re.search(r'\bstyle\s*=', content, re.I))
                # Exact CSS manifest parity in deterministic cascade order
                css_links = re.findall(
                    r'<link\s+rel="stylesheet"\s+href="(/static/css/[^"]+)"\s*/?>',
                    content,
                )
                self.assertEqual(tuple(css_links), static_css_paths)

    def test_wave8a_static_accessibility_and_animation_contracts(self):
        static_dir = os.path.join(_SRC_DIR, "admin_static")
        with open(os.path.join(static_dir, "index.html"), "r", encoding="utf-8") as f:
            html = f.read()
        css = self._read_combined_admin_css()

        # CSS focus rings, animations, and reduced-motion guards
        self.assertIn(":focus-visible", css)
        self.assertIn("@keyframes", css)
        self.assertIn("prefers-reduced-motion: reduce", css)
        self.assertIn(".covenant-kv-val.text-brass", css)
        self.assertIn(".covenant-kv-val.text-eclipse", css)
        self.assertIn(".covenant-card.is-untrusted", css)

        # WAI-ARIA tab bindings, toggle states, status drawer, and dismissible toast
        for tab_id, panel_id in (
            ("tab-workers", "panel-workers"),
            ("tab-servers", "panel-servers"),
            ("tab-oauth", "panel-oauth"),
            ("tab-tester", "panel-tester"),
        ):
            self.assertIn(f'id="{tab_id}"', html)
            self.assertIn(f'aria-controls="{panel_id}"', html)
            self.assertIn(f'aria-labelledby="{tab_id}"', html)

        self.assertIn('aria-pressed="false"', html)
        self.assertIn('aria-pressed="true"', html)
        self.assertIn('aria-controls="topbar-status-drawer"', html)
        self.assertIn('id="global-toast-close"', html)
        self.assertNotIn("https://", html)
        self.assertNotIn("https://", css)
        self.assertNotIn("cdn.", html)
        self.assertNotIn("cdn.", css)

    def test_astrolabe_polish_layout_svg_and_csp_contracts(self):
        static_dir = os.path.join(_SRC_DIR, "admin_static")
        with open(os.path.join(static_dir, "index.html"), "r", encoding="utf-8") as f:
            html = f.read()
        css = self._read_combined_admin_css()
        with open(os.path.join(static_dir, "js", "astrolabe.js"), "r", encoding="utf-8") as f:
            astrolabe_js = f.read()
        with open(os.path.join(static_dir, "js", "astrolabe_runes.js"), "r", encoding="utf-8") as f:
            astrolabe_js += "\n" + f.read()

        # 1. Decoupled left Astrolabe pane height & sticky positioning
        self.assertRegex(css, r"\.workspace\s*\{[^}]*align-items:\s*start;")
        self.assertRegex(css, r"\.pane-left\s*\{[^}]*position:\s*sticky;")

        # 2. Upgraded inline SVG defs & astronomical/alchemical layers
        for token in (
            'id="dial-plate-bg"',
            'id="core-medallion-bg"',
            'id="brass-bevel"',
            'id="brass-aged"',
            'id="core-shadow"',
            'id="svg-degree-ticks"',
            'id="ring-outer-filigree"',
            'id="ring-orbit-track"',
            'id="ring-sacred-reticle"',
            'id="core-medallion"',
            'id="ring-core-pulse"',
        ):
            self.assertIn(token, html)

        # 3. Keyed worker rune enhancements in astrolabe.js
        for token in (
            "ensureAstrolabeTicks",
            "worker-rune-filament",
            "worker-rune-socket",
            "worker-rune-core",
        ):
            self.assertIn(token, astrolabe_js)

        # 4. Counter-rotating animations and reduced-motion guards
        self.assertIn("@keyframes astrolabe-orbit-ccw", css)
        self.assertIn("@keyframes astrolabe-core-breathe", css)
        self.assertIn("#ring-outer-filigree.is-online", css)
        self.assertIn("#ring-sacred-reticle.is-online", css)

        # 5. Strict CSP: zero data: URIs in CSS/HTML and zero inline style= in JS/HTML
        self.assertNotIn("data:", css.lower())
        self.assertNotIn("data:image", html.lower())
        self.assertIsNone(re.search(r'\bstyle\s*=', html, re.I))
        self.assertNotIn('setAttribute("style"', astrolabe_js)
        self.assertNotIn("setAttribute('style'", astrolabe_js)

    def test_celestial_backdrop_motifs_and_almanac_contracts(self):
        static_dir = os.path.join(_SRC_DIR, "admin_static")
        with open(os.path.join(static_dir, "index.html"), "r", encoding="utf-8") as f:
            html = f.read()
        css = self._read_combined_admin_css()
        with open(os.path.join(static_dir, "js", "almanac.js"), "r", encoding="utf-8") as f:
            almanac_js = f.read()

        # 1. Full-viewport celestial backdrop & four-corner brass brackets + dial motifs
        for token in (
            'id="celestial-backdrop"',
            'id="celestial-backdrop-svg"',
            'class="pane-corner pane-corner-tl"',
            'class="pane-corner pane-corner-tr"',
            'class="pane-corner pane-corner-bl"',
            'class="pane-corner pane-corner-br"',
            'id="svg-corner-motifs"',
            'class="corner-motif-tl"',
            'class="corner-motif-tr"',
            'class="corner-motif-bl"',
            'class="corner-motif-br"',
        ):
            self.assertIn(token, html)

        # 2. Celestial Almanac & Conduit Sigil companion panel inside .pane-left
        for token in (
            'class="almanac-divider"',
            'id="almanac-panel"',
            'id="almanac-lunar-svg"',
            'id="almanac-lunar-lit"',
            'id="almanac-phase-label"',
            'id="almanac-route-sigil"',
            'id="almanac-covenant-sigil"',
            'id="almanac-covenant-meter"',
            'id="almanac-meter-fill"',
            'id="almanac-conduit-sigil"',
            'id="almanac-horizon-svg"',
        ):
            self.assertIn(token, html)

        # 3. CSS layering, widget-mode hiding, and reduced-motion guards
        self.assertRegex(css, r"\.celestial-backdrop\s*\{[^}]*pointer-events:\s*none;")
        self.assertIn(".workspace.widget-mode .almanac-panel", css)
        self.assertIn("@keyframes celestial-star-twinkle", css)
        self.assertIn("@keyframes horizon-pip-glide", css)
        reduced_block = css.split("prefers-reduced-motion: reduce", 1)[1]
        for anim_sel in (".celestial-star", ".horizon-transit-pip", ".horizon-star"):
            self.assertIn(anim_sel, reduced_block)

        # 4. Live Almanac renderer in almanac.js with zero inline style= mutations
        for token in ("computeLunarPhase", "renderCelestialAlmanac", "almanac-lunar-lit", "almanac-meter-fill"):
            self.assertIn(token, almanac_js)
        self.assertNotIn(".style.", almanac_js)
        self.assertNotIn("data:", css.lower())
        self.assertIsNone(re.search(r'\bstyle\s*=', html, re.I))

    def test_static_asset_allowlist_and_traversal_rejected(self):
        for bad_path in (
            "/static/js/../admin.py",
            "/static/js/%2e%2e/admin.py",
            "/static/../admin.py",
            "/static/js/unknown.js",
            "/static/unknown.txt",
        ):
            status, _, _ = self._req("GET", bad_path)
            self.assertIn(status, (403, 404), f"Expected 403/404 for {bad_path}, got {status}")

    # ---- 3. Host, Tunnel headers, Origin, CSRF, Session Auth ----

    def test_host_and_tunnel_forwarding_headers_rejected(self):
        status, _, _ = self._req("GET", "/api/auth/session", headers={"Host": "evil.example.com:8030"})
        self.assertEqual(status, 403)

        for hdr in ("X-Forwarded-For", "X-Forwarded-Host", "CF-Connecting-IP", "Forwarded"):
            status, _, _ = self._req("GET", "/api/auth/session", headers={hdr: "1.2.3.4"})
            self.assertEqual(status, 403, f"Header {hdr} should be rejected")

    def test_favicon_returns_204_with_security_headers_and_enforces_boundary(self):
        for method in ("GET", "HEAD"):
            status, hdrs, body = self._req(method, "/favicon.ico")
            self.assertEqual(status, 204, f"{method} /favicon.ico should return 204")
            self.assertEqual(body, b"")
            self.assertEqual(hdrs.get("content-length"), "0")
            self.assertEqual(hdrs.get("content-security-policy"), "default-src 'self'")
            self.assertEqual(hdrs.get("x-frame-options"), "DENY")
            self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")
            self.assertEqual(hdrs.get("referrer-policy"), "no-referrer")
            self.assertEqual(hdrs.get("cache-control"), "no-store")

        # Non-GET/HEAD rejected with 405
        status, _, _ = self._req(
            "POST",
            "/favicon.ico",
            headers={"Origin": f"http://127.0.0.1:{self.admin_port}"},
        )
        self.assertEqual(status, 405)

        # Non-loopback Host rejected with 403
        status, _, _ = self._req("GET", "/favicon.ico", headers={"Host": "evil.example.com:8030"})
        self.assertEqual(status, 403)

        # Forwarding headers rejected with 403
        for hdr in ("X-Forwarded-For", "X-Forwarded-Host", "CF-Connecting-IP", "Forwarded"):
            status, _, _ = self._req("GET", "/favicon.ico", headers={hdr: "1.2.3.4"})
            self.assertEqual(status, 403, f"Header {hdr} should be rejected on /favicon.ico")

    def test_wave11_static_gui_consistency_contracts(self):
        static_dir = os.path.join(_SRC_DIR, "admin_static")
        with open(os.path.join(static_dir, "index.html"), "r", encoding="utf-8") as f:
            html = f.read()
        with open(os.path.join(static_dir, "js", "servers.js"), "r", encoding="utf-8") as f:
            servers_js = f.read()
        with open(os.path.join(static_dir, "js", "servers_form.js"), "r", encoding="utf-8") as f:
            servers_form_js = f.read()
        with open(os.path.join(static_dir, "js", "logs.js"), "r", encoding="utf-8") as f:
            logs_js = f.read()

        # Pool size defaults aligned to 8
        self.assertIn('id="srv-pool-size" type="number" min="1" max="64" value="8"', html)
        self.assertIn('rawPoolSize === "" ? 8 : Number(rawPoolSize)', servers_form_js)
        self.assertIn('$("srv-pool-size").value = "8";', servers_js)

        # Broken tester-target label fixed & stale counts/comments updated
        self.assertNotIn('for="tester-target"', html)
        self.assertIn('<span id="tester-target-label" class="field-label mono">Target Service</span>', html)
        self.assertIn('aria-labelledby="tester-target-label"', html)
        self.assertIn("all 15 setup readiness checks", html)
        self.assertIn("<!-- Right Pane: 5 Administration Tabs -->", html)

        # Bridge fault-log filter checks worker[<slot>], worker=<slot>, and slot <slot>
        self.assertIn("worker[${slotNum}]", logs_js)
        self.assertIn("worker=${slotNum}", logs_js)
        self.assertIn("slot ${slotNum}", logs_js)

    def test_auth_origin_and_csrf_enforcement(self):
        # Unauthenticated API returns 401
        status, _, _ = self._req("GET", "/api/overview")
        self.assertEqual(status, 401)

        # Login without Origin -> 403
        status, _, _ = self._req("POST", "/api/auth/login", body={"owner_code": self.owner_code})
        self.assertEqual(status, 403)

        # Login with cross-origin Origin -> 403
        status, _, _ = self._req(
            "POST",
            "/api/auth/login",
            body={"owner_code": self.owner_code},
            headers={"Origin": "https://evil.example.com"},
        )
        self.assertEqual(status, 403)

        # Login with wrong owner_code -> 401
        status, _, _ = self._req(
            "POST",
            "/api/auth/login",
            body={"owner_code": "wrong-code"},
            headers={"Origin": f"http://127.0.0.1:{self.admin_port}"},
        )
        self.assertEqual(status, 401)

        # Valid login
        cookie, csrf = self._login()

        # Session endpoint confirms authenticated
        status, _, raw = self._req("GET", "/api/auth/session", headers={"Cookie": cookie})
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(raw)["authenticated"])

        # Mutating call missing CSRF token -> 403
        status, _, _ = self._req(
            "POST",
            "/api/servers/reload",
            body={},
            headers={"Cookie": cookie, "Origin": f"http://127.0.0.1:{self.admin_port}"},
        )
        self.assertEqual(status, 403)

        # Mutating call with valid CSRF token -> 200
        status, _, _ = self._req(
            "POST",
            "/api/servers/reload",
            body={},
            headers={
                "Cookie": cookie,
                "Origin": f"http://127.0.0.1:{self.admin_port}",
                "X-CSRF-Token": csrf,
            },
        )
        self.assertEqual(status, 200)

        # Logout clears cookie
        status, hdrs, _ = self._req(
            "POST",
            "/api/auth/logout",
            body={},
            headers={
                "Cookie": cookie,
                "Origin": f"http://127.0.0.1:{self.admin_port}",
                "X-CSRF-Token": csrf,
            },
        )
        self.assertEqual(status, 200)
        self.assertIn("Max-Age=0", hdrs.get("set-cookie", ""))

    # ---- 4. Overview & Logs with redaction ----

    def test_overview_and_logs_redaction(self):
        cookie, _ = self._login()
        status, _, raw = self._req("GET", "/api/overview", headers={"Cookie": cookie})
        self.assertEqual(status, 200)
        ov = json.loads(raw)
        self.assertTrue(ov["isolation"]["bridge_reachable"])
        self.assertTrue(ov["isolation"]["proxy_reachable"])
        self.assertEqual(ov["oauth"]["pending_count"], 1)
        self.assertIsInstance(ov["oauth"]["earliest_pending_expires_at"], (int, float))
        self.assertGreater(ov["oauth"]["earliest_pending_expires_at"], 0)
        self.assertEqual(ov["oauth"]["pending_ttl_seconds"], 510)
        self.assertEqual(ov["default_server"], "alpha")

        status, _, raw = self._req("GET", "/api/logs?service=all", headers={"Cookie": cookie})
        self.assertEqual(status, 200)
        logs = json.loads(raw)
        self.assertEqual(len(logs["entries"]), 2)
        self.assertEqual(logs["bridge_next_seq"], 1)
        self.assertEqual(logs["proxy_next_seq"], 1)
        serialized = raw.decode("utf-8")
        self.assertNotIn(self.bridge_token, serialized)
        self.assertNotIn("supersecret123", serialized)
        self.assertIn("[REDACTED]", serialized)

    def _seed_offline_store(self):
        store_path = os.path.join(self.conf_dir, "store.json")
        now = int(time.time())
        with open(store_path, "w", encoding="utf-8") as f:
            json.dump({
                "clients": {
                    "offline_cli": {
                        "name": "Offline Client",
                        "secret": "raw-client-secret-must-not-leak",
                        "redirect_uris": ["https://claude.ai/cb"],
                        "created": now - 50,
                    }
                },
                "codes": {"code_1": {"client_id": "offline_cli", "exp": now + 300}},
                "access": {
                    "mcp_at_offline_overview_access_123": {
                        "client_id": "offline_cli",
                        "scope": "mcp:read",
                        "resource": "https://mcp.example.test/mcp/alpha",
                        "created": now - 10,
                        "exp": now + 3600,
                    }
                },
                "refresh": {
                    "mcp_rt_offline_overview_refresh_456": {
                        "client_id": "offline_cli",
                        "scope": "mcp:read",
                        "resource": "https://mcp.example.test/mcp/alpha",
                        "created": now - 10,
                        "exp": 0,
                        "non_expiring": True,
                    }
                },
                "pending": {
                    "offline_req_1": {
                        "client_id": "offline_cli",
                        "client_name": "Offline Client",
                        "redirect_uri": "https://claude.ai/cb",
                        "redirect_host_trusted": True,
                        "scope": "mcp:read",
                        "resource": "https://mcp.example.test/mcp/alpha",
                        "code_challenge_method": "S256",
                        "created_at": now - 5,
                        "expires_at": now + 300,
                        "status": "pending",
                    }
                },
            }, f)
        return store_path

    def test_overview_offline_proxy_fallback(self):
        cookie, _ = self._login()
        self._seed_offline_store()

        # Shut down and close mock proxy socket to simulate an unreachable proxy
        self.mock_proxy.shutdown()
        self.mock_proxy.server_close()

        status, _, raw = self._req("GET", "/api/overview", headers={"Cookie": cookie})
        self.assertEqual(status, 200)
        ov = json.loads(raw)
        self.assertTrue(ov["isolation"]["bridge_reachable"])
        self.assertFalse(ov["isolation"]["proxy_reachable"])
        self.assertEqual(ov["oauth"]["source"], "offline_store")
        self.assertEqual(ov["oauth"]["pending_count"], 1)
        self.assertEqual(ov["oauth"]["clients_count"], 1)
        self.assertEqual(ov["oauth"]["tokens_count"], 2)

    def test_overview_proxy_auth_mismatch_fallback(self):
        cookie, _ = self._login()
        self._seed_offline_store()

        # Proxy /healthz returns 200, while /internal/oauth/state rejects with 401
        self.mock_proxy.bridge_token = "mismatched-bridge-token"

        status, _, raw = self._req("GET", "/api/overview", headers={"Cookie": cookie})
        self.assertEqual(status, 200)
        ov = json.loads(raw)
        self.assertTrue(ov["isolation"]["bridge_reachable"])
        self.assertTrue(ov["isolation"]["proxy_reachable"])
        self.assertEqual(ov["oauth"]["source"], "offline_store")
        self.assertEqual(ov["oauth"]["pending_count"], 1)
        self.assertEqual(ov["oauth"]["clients_count"], 1)
        self.assertEqual(ov["oauth"]["tokens_count"], 2)

    # ---- 5. MCP Server CRUD, env secret masking & preservation, import, reload ----

    def test_servers_crud_masking_and_import(self):
        cookie, csrf = self._login()
        auth_hdrs = {
            "Cookie": cookie,
            "Origin": f"http://127.0.0.1:{self.admin_port}",
            "X-CSRF-Token": csrf,
        }

        # GET /api/servers masks env secrets
        status, _, raw = self._req("GET", "/api/servers", headers={"Cookie": cookie})
        self.assertEqual(status, 200)
        self.assertNotIn("super-secret-api-key-123", raw.decode("utf-8"))
        self.assertNotIn("keep-me-456", raw.decode("utf-8"))
        data = json.loads(raw)
        alpha = data["servers"][0]
        self.assertEqual(alpha["endpoint_path"], "/mcp/alpha")
        self.assertEqual(alpha["public_url"], "https://mcp.example.test/mcp/alpha")

        # PUT /api/servers/alpha preserves unchanged masked env value & updates modified key
        reloads_before = self.mock_bridge.reload_count
        status, _, raw = self._req(
            "PUT",
            "/api/servers/alpha",
            body={
                "command": "python3",
                "args": ["-c", "print('updated')"],
                "pool_size": 3,
                "env": {
                    "API_KEY": admin_mod.MASKED_ENV_PLACEHOLDER,
                    "NEW_KEY": "fresh-value-999",
                },
            },
            headers=auth_hdrs,
        )
        self.assertEqual(status, 200)
        self.assertEqual(self.mock_bridge.reload_count, reloads_before + 1)
        self.assertNotIn("fresh-value-999", raw.decode("utf-8"))

        # Verify on disk: API_KEY preserved, OTHER_KEY removed, NEW_KEY added, permissions 0600
        snap = registry_mod.load_registry(path=self.registry_path)
        self.assertEqual(snap.servers["alpha"].env["API_KEY"], "super-secret-api-key-123")
        self.assertEqual(snap.servers["alpha"].env["NEW_KEY"], "fresh-value-999")
        self.assertNotIn("OTHER_KEY", snap.servers["alpha"].env)
        if os.name != "nt":
            mode = stat.S_IMODE(os.stat(self.registry_path).st_mode)
            self.assertEqual(mode, 0o600)

        # POST /api/servers creates a new server
        status, _, raw = self._req(
            "POST",
            "/api/servers",
            body={"id": "beta", "command": "node", "args": ["server.js"], "pool_size": 2},
            headers=auth_hdrs,
        )
        self.assertEqual(status, 201)

        # POST /api/servers/import imports mcpServers JSON
        status, _, raw = self._req(
            "POST",
            "/api/servers/import",
            body={
                "mcpServers": {
                    "My Gamma": {"command": "npx", "args": ["-y", "gamma-mcp"]},
                }
            },
            headers=auth_hdrs,
        )
        self.assertEqual(status, 200)
        imp = json.loads(raw)
        self.assertIn("my-gamma", imp["imported_ids"])

        # DELETE /api/servers/beta deletes server
        status, _, _ = self._req("DELETE", "/api/servers/beta", headers=auth_hdrs)
        self.assertEqual(status, 200)
        snap = registry_mod.load_registry(path=self.registry_path)
        self.assertNotIn("beta", snap.servers)

    # ---- 6. OAuth live proxy mode + offline store.json fallback ----

    def test_oauth_live_proxy_and_offline_store_fallback(self):
        cookie, csrf = self._login()
        auth_hdrs = {
            "Cookie": cookie,
            "Origin": f"http://127.0.0.1:{self.admin_port}",
            "X-CSRF-Token": csrf,
        }

        # Live proxy mode
        status, _, raw = self._req("GET", "/api/oauth/state", headers={"Cookie": cookie})
        self.assertEqual(status, 200)
        st = json.loads(raw)
        self.assertEqual(st["source"], "proxy")
        self.assertEqual(len(st["pending"]), 1)
        self.assertTrue(st["tokens"][0]["non_expiring"])

        status, _, raw = self._req("POST", "/api/oauth/pending/req_1/approve", body={}, headers=auth_hdrs)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)["status"], "approved")

        status, _, raw = self._req("POST", "/api/oauth/pending/req_1/deny", body={}, headers=auth_hdrs)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)["status"], "denied")

        status, _, raw = self._req("POST", "/api/oauth/clients/cli_1/revoke", body={}, headers=auth_hdrs)
        self.assertEqual(status, 200)

        status, _, raw = self._req("POST", "/api/oauth/tokens/revoke", body={"all": True}, headers=auth_hdrs)
        self.assertEqual(status, 200)

        # Offline store.json fallback (point admin at closed proxy port)
        store_path = os.path.join(self.conf_dir, "store.json")
        now = int(time.time())
        raw_access = "mcp_at_verysecretaccesstoken_123456"
        raw_refresh = "mcp_rt_verysecretrefreshtoken_789012"
        with open(store_path, "w", encoding="utf-8") as f:
            json.dump({
                "clients": {
                    "offline_cli": {
                        "name": "Offline Client",
                        "secret": "raw-client-secret-must-not-leak",
                        "redirect_uris": ["https://claude.ai/cb"],
                        "created": now - 50,
                    }
                },
                "codes": {"code_1": {"client_id": "offline_cli", "exp": now + 300}},
                "access": {
                    raw_access: {
                        "client_id": "offline_cli",
                        "scope": "mcp:read",
                        "resource": "https://mcp.example.test/mcp/alpha",
                        "created": now - 10,
                        "exp": now + 3600,
                    }
                },
                "refresh": {
                    raw_refresh: {
                        "client_id": "offline_cli",
                        "scope": "mcp:read",
                        "resource": "https://mcp.example.test/mcp/alpha",
                        "created": now - 10,
                        "exp": 0,
                        "non_expiring": True,
                    }
                },
                "pending": {},
            }, f)

        # Shut down and close mock proxy socket to force immediate offline fallback
        self.mock_proxy.shutdown()
        self.mock_proxy.server_close()
        status, _, raw = self._req("GET", "/api/oauth/state", headers={"Cookie": cookie})
        self.assertEqual(status, 200)
        raw_text = raw.decode("utf-8")
        self.assertNotIn("raw-client-secret-must-not-leak", raw_text)
        self.assertNotIn(raw_access, raw_text)
        self.assertNotIn(raw_refresh, raw_text)
        offline_state = json.loads(raw_text)
        self.assertEqual(offline_state["source"], "offline_store")
        self.assertTrue(offline_state["clients"][0]["has_secret"])
        self.assertEqual(len(offline_state["tokens"]), 2)

        # Revoke single access token offline
        access_tid = next(t["token_id"] for t in offline_state["tokens"] if t["type"] == "access")
        status, _, raw = self._req(
            "POST",
            "/api/oauth/tokens/revoke",
            body={"token_id": access_tid},
            headers=auth_hdrs,
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)["source"], "offline_store")

        # Cascading client revoke offline removes client, codes, and remaining refresh token
        status, _, raw = self._req(
            "POST",
            "/api/oauth/clients/offline_cli/revoke",
            body={},
            headers=auth_hdrs,
        )
        self.assertEqual(status, 200)
        rev = json.loads(raw)
        self.assertEqual(rev["source"], "offline_store")
        self.assertEqual(rev["revoked"]["codes"], 1)
        self.assertEqual(rev["revoked"]["refresh"], 1)

        with open(store_path, "r", encoding="utf-8") as f:
            updated_store = json.load(f)
        self.assertEqual(updated_store["clients"], {})
        self.assertEqual(updated_store["codes"], {})
        self.assertEqual(updated_store["access"], {})
        self.assertEqual(updated_store["refresh"], {})

    # ---- 7. Interactive MCP Endpoint Tester ----

    def test_mcp_endpoint_tester_bridge_proxy_confirmation_and_cleanup(self):
        cookie, csrf = self._login()
        auth_hdrs = {
            "Cookie": cookie,
            "Origin": f"http://127.0.0.1:{self.admin_port}",
            "X-CSRF-Token": csrf,
        }

        # Unconfirmed tools/call rejected with 400
        status, _, raw = self._req(
            "POST",
            "/api/mcp-test/run",
            body={"target": "bridge", "server_id": "alpha", "tool_name": "echo", "confirm_tool_call": False},
            headers=auth_hdrs,
        )
        self.assertEqual(status, 400)
        self.assertEqual(json.loads(raw)["error"], "confirmation_required")

        # Bridge smoke test + confirmed tools/call
        status, _, raw = self._req(
            "POST",
            "/api/mcp-test/run",
            body={
                "target": "bridge",
                "server_id": "alpha",
                "tool_name": "echo",
                "tool_args": {"msg": "hello"},
                "confirm_tool_call": True,
            },
            headers=auth_hdrs,
        )
        self.assertEqual(status, 200)
        res_text = raw.decode("utf-8")
        self.assertNotIn(self.bridge_token, res_text)
        res = json.loads(res_text)
        self.assertTrue(res["ok"])
        self.assertTrue(res["session_cleaned"])
        self.assertEqual(len(res["tools"]), 1)
        step_names = [s["step"] for s in res["steps"]]
        self.assertEqual(
            step_names,
            ["initialize", "notifications/initialized", "tools/list", "tools/call (echo)", "cleanup (DELETE)"],
        )
        self.assertIn("mock-session-bridge-1", self.mock_bridge.deleted_sessions)
        self.assertEqual(res["steps"][0]["request_headers"].get("X-Bridge-Token"), "[REDACTED]")

        # Proxy smoke test with server-side master_bearer (never leaked)
        status, _, raw = self._req(
            "POST",
            "/api/mcp-test/run",
            body={"target": "proxy", "server_id": "alpha"},
            headers=auth_hdrs,
        )
        self.assertEqual(status, 200)
        res_text = raw.decode("utf-8")
        self.assertNotIn(self.master_bearer, res_text)
        res = json.loads(res_text)
        self.assertTrue(res["ok"])
        self.assertIn("mock-session-proxy-1", self.mock_proxy.deleted_sessions)
        self.assertEqual(res["steps"][0]["request_headers"].get("Authorization"), "[REDACTED]")

        # Guaranteed DELETE cleanup even when tools/list fails
        self.mock_bridge.deleted_sessions.clear()
        self.mock_bridge.fail_tools_list = True
        status, _, raw = self._req(
            "POST",
            "/api/mcp-test/run",
            body={"target": "bridge", "server_id": "alpha"},
            headers=auth_hdrs,
        )
        self.assertEqual(status, 200)
        res = json.loads(raw)
        self.assertFalse(res["ok"])
        self.assertTrue(res["session_cleaned"])
        self.assertIn("mock-session-bridge-1", self.mock_bridge.deleted_sessions)
        self.assertEqual(res["steps"][-1]["step"], "cleanup (DELETE)")

    def test_wave8b_validation_import_guard_bundles_and_snippets(self):
        cookie, csrf = self._login()
        auth_hdrs = {
            "Cookie": cookie,
            "Origin": f"http://127.0.0.1:{self.admin_port}",
            "X-CSRF-Token": csrf,
        }

        # 1. Static connect.js served with strict CSP and zero external assets
        status, hdrs, raw = self._req("GET", "/static/js/connect.js")
        self.assertEqual(status, 200)
        self.assertIn("default-src 'self'", hdrs.get("content-security-policy", ""))
        js_text = raw.decode("utf-8")
        self.assertNotIn("fonts.googleapis.com", js_text)
        self.assertNotIn("cdn.jsdelivr.net", js_text)

        # 2. POST /api/servers/validate (valid with warnings & invalid with errors[])
        status, _, raw = self._req(
            "POST",
            "/api/servers/validate",
            body={
                "id": "preview-srv",
                "command": "missing-cmd-wave8b-test",
                "env": {"API_TOKEN": "ghp_SecretShouldNotEcho123456789"},
            },
            headers=auth_hdrs,
        )
        self.assertEqual(status, 200)
        self.assertNotIn("ghp_SecretShouldNotEcho123456789", raw.decode("utf-8"))
        val_res = json.loads(raw)
        self.assertTrue(val_res["ok"])
        self.assertTrue(val_res["valid"])
        self.assertTrue(any(w["field"] == "command" for w in val_res["warnings"]))

        status, _, raw = self._req(
            "POST",
            "/api/servers/validate",
            body={"id": "INVALID ID", "command": ""},
            headers=auth_hdrs,
        )
        self.assertEqual(status, 200)
        val_err = json.loads(raw)
        self.assertFalse(val_err["ok"])
        self.assertTrue(val_err["errors"])

        # 3. GET /api/servers/<id>/snippets (200 & 404)
        status, _, raw = self._req("GET", "/api/servers/alpha/snippets", headers=auth_hdrs)
        self.assertEqual(status, 200)
        snips = json.loads(raw)
        self.assertEqual(snips["server_id"], "alpha")
        self.assertEqual(
            {c["id"] for c in snips["clients"]},
            {"gemini_web", "claude_desktop", "cursor", "mcp_inspector", "curl"},
        )
        self.assertIn("<ACCESS_TOKEN>", raw.decode("utf-8"))

        status, _, _ = self._req("GET", "/api/servers/does-not-exist/snippets", headers=auth_hdrs)
        self.assertEqual(status, 404)

        # 4. /api/bundles CRUD + /api/overview includes bundles & aggregated_url
        status, _, raw = self._req(
            "POST",
            "/api/bundles",
            body={"id": "work", "servers": ["alpha"], "description": "Work bundle"},
            headers=auth_hdrs,
        )
        self.assertEqual(status, 201, raw.decode("utf-8"))
        self.assertEqual(json.loads(raw)["bundle"]["id"], "work")

        status, _, raw = self._req("GET", "/api/overview", headers=auth_hdrs)
        self.assertEqual(status, 200)
        ov = json.loads(raw)
        self.assertIn("bundles", ov)
        self.assertIn("aggregated_url", ov)
        self.assertEqual(ov["bundles"][0]["id"], "work")

        status, _, raw = self._req(
            "PUT",
            "/api/bundles/work",
            body={"servers": ["alpha"], "description": "Work updated"},
            headers=auth_hdrs,
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)["bundle"]["description"], "Work updated")

        status, _, _ = self._req("DELETE", "/api/bundles/work", headers=auth_hdrs)
        self.assertEqual(status, 200)

        # 5. POST /api/servers/import replace guard (409 without confirm_replace, 200 with confirm_replace)
        status, _, raw = self._req(
            "POST",
            "/api/servers/import",
            body={
                "config": {"mcpServers": {"Fresh Server": {"command": "python3", "args": ["-c", "pass"]}}},
                "mode": "replace",
                "dry_run": False,
            },
            headers=auth_hdrs,
        )
        self.assertEqual(status, 409)
        guard = json.loads(raw)
        self.assertEqual(guard.get("error"), "confirmation_required")
        self.assertIn("alpha", guard["removed"])

        status, _, raw = self._req(
            "POST",
            "/api/servers/import",
            body={
                "config": {"mcpServers": {"Fresh Server": {"command": "python3", "args": ["-c", "pass"]}}},
                "mode": "replace",
                "dry_run": False,
                "confirm_replace": True,
            },
            headers=auth_hdrs,
        )
        self.assertEqual(status, 200)
        applied = json.loads(raw)
        self.assertTrue(applied["ok"])
        self.assertFalse(applied["dry_run"])
        self.assertEqual(applied["added"], ["fresh-server"])

    def test_wave8c_health_diagnostics_doctor_and_static_assets(self):
        import doctor as doctor_mod

        # 1. GET & HEAD /api/health unauthenticated on loopback -> 200, zero secrets leaked
        status, hdrs, raw = self._req("GET", "/api/health")
        self.assertEqual(status, 200)
        self.assertIn("default-src 'self'", hdrs.get("content-security-policy", ""))
        raw_text = raw.decode("utf-8")
        for sec in (self.owner_code, self.cookie_secret, self.bridge_token, self.master_bearer):
            self.assertNotIn(sec, raw_text)
        health = json.loads(raw_text)
        self.assertTrue(health["ok"])
        self.assertEqual(health["status"], "ok")
        self.assertEqual(health["service"], "admin")
        self.assertEqual(health["bridge_port"], self.bridge_port)
        self.assertEqual(health["proxy_port"], self.proxy_port)
        self.assertTrue(health["owner_code_configured"])

        head_status, _, head_body = self._req("HEAD", "/api/health")
        self.assertEqual(head_status, 200)
        self.assertEqual(head_body, b"")

        # Forwarding header or non-loopback Host rejected with 403 on /api/health
        st_fwd, _, _ = self._req("GET", "/api/health", headers={"X-Forwarded-For": "10.0.0.1"})
        self.assertEqual(st_fwd, 403)
        st_host, _, _ = self._req("GET", "/api/health", headers={"Host": "evil.example.com:8030"})
        self.assertEqual(st_host, 403)

        # POST /api/health -> 405
        st_post, _, _ = self._req(
            "POST",
            "/api/health",
            body={},
            headers={"Origin": f"http://127.0.0.1:{self.admin_port}"},
        )
        self.assertEqual(st_post, 405)

        # doctor.check_admin_health passes directly on /api/health without fallback
        doc_res = doctor_mod.check_admin_health(
            {"MCP_ADMIN_HOST": "127.0.0.1", "MCP_ADMIN_PORT": str(self.admin_port)},
            timeout=2.0,
        )
        self.assertEqual(doc_res.status, "pass")
        self.assertIn("/api/health", doc_res.message)

        # 2. GET /api/diagnostics requires authentication
        st_unauth, _, _ = self._req("GET", "/api/diagnostics")
        self.assertEqual(st_unauth, 401)

        cookie, csrf = self._login()
        st_diag, _, raw_diag = self._req(
            "GET",
            "/api/diagnostics?local_only=1",
            headers={"Cookie": cookie},
        )
        self.assertEqual(st_diag, 200)
        diag_text = raw_diag.decode("utf-8")
        for sec in (self.owner_code, self.cookie_secret, self.bridge_token, self.master_bearer):
            self.assertNotIn(sec, diag_text)
        diag = json.loads(diag_text)
        self.assertEqual(len(diag["checks"]), 18)
        self.assertTrue(diag["local_only"])
        self.assertFalse(diag["cached"])
        by_id = {c["id"]: c for c in diag["checks"]}
        self.assertEqual(by_id["admin_health"]["status"], "pass")
        self.assertEqual(by_id["public_https_reachability"]["status"], "skip")
        self.assertEqual(by_id["tailscale_funnel"]["status"], "skip")
        self.assertIn("context", diag)
        self.assertIn("public_host_configured", diag["context"])

        # Cached hit on immediate repeat, bypassed with ?refresh=1
        st_cached, _, raw_cached = self._req(
            "GET",
            "/api/diagnostics?local_only=1",
            headers={"Cookie": cookie},
        )
        self.assertEqual(st_cached, 200)
        self.assertTrue(json.loads(raw_cached)["cached"])

        st_ref, _, raw_ref = self._req(
            "GET",
            "/api/diagnostics?local_only=1&refresh=1",
            headers={"Cookie": cookie},
        )
        self.assertEqual(st_ref, 200)
        self.assertFalse(json.loads(raw_ref)["cached"])

        # 3. Failed tools/list returns recovery hint in /api/mcp-test/run
        auth_hdrs = {
            "Cookie": cookie,
            "Origin": f"http://127.0.0.1:{self.admin_port}",
            "X-CSRF-Token": csrf,
        }
        self.mock_bridge.fail_tools_list = True
        try:
            st_test, _, raw_test = self._req(
                "POST",
                "/api/mcp-test/run",
                body={"target": "bridge", "server_id": "alpha"},
                headers=auth_hdrs,
            )
            self.assertEqual(st_test, 200)
            test_res = json.loads(raw_test)
            self.assertFalse(test_res["ok"])
            self.assertTrue(test_res.get("hint"))
        finally:
            self.mock_bridge.fail_tools_list = False

        # 4. Wave 8C static assets served with strict CSP and zero external dependencies
        for asset_path, marker in (
            ("/static/js/diagnostics.js", "/api/diagnostics"),
            ("/static/js/tester.js", "buildStarterArgsFromSchema"),
            ("/static/js/logs.js", "jumpToFaultLogs"),
            ("/static/js/auth.js", "owner_code_not_configured"),
            ("/", "panel-diagnostics"),
        ):
            st_a, hdrs_a, raw_a = self._req("GET", asset_path)
            self.assertEqual(st_a, 200, asset_path)
            self.assertIn("default-src 'self'", hdrs_a.get("content-security-policy", ""))
            txt = raw_a.decode("utf-8")
            self.assertIn(marker, txt, asset_path)
            self.assertNotIn("fonts.googleapis.com", txt)
            self.assertNotIn("cdn.tailwindcss.com", txt)

    def test_wave16a_enriched_admin_http_error_responses(self):
        def assert_enriched(raw_bytes, expected_error, expected_retryable):
            data = json.loads(raw_bytes.decode("utf-8"))
            self.assertEqual(data.get("error"), expected_error)
            self.assertTrue(isinstance(data.get("detail"), str) and data["detail"].strip())
            self.assertTrue(isinstance(data.get("hint"), str) and data["hint"].strip())
            self.assertIs(data.get("retryable"), expected_retryable)
            return data

        # 1. 401 unauthorized
        st, _, raw = self._req("GET", "/api/overview")
        self.assertEqual(st, 401)
        assert_enriched(raw, "unauthorized", True)

        # 2. 403 forbidden_origin
        st, _, raw = self._req(
            "POST",
            "/api/auth/login",
            body={"owner_code": self.owner_code},
            headers={"Origin": "http://evil.example.com"},
        )
        self.assertEqual(st, 403)
        assert_enriched(raw, "forbidden_origin", False)

        # 3. 401 invalid_credentials
        st, _, raw = self._req(
            "POST",
            "/api/auth/login",
            body={"owner_code": "wrong-code"},
            headers={"Origin": f"http://127.0.0.1:{self.admin_port}"},
        )
        self.assertEqual(st, 401)
        assert_enriched(raw, "invalid_credentials", False)

        # 4. 400 invalid_json
        conn = http.client.HTTPConnection("127.0.0.1", self.admin_port, timeout=5)
        try:
            bad_body = b"{not valid json"
            conn.request(
                "POST",
                "/api/auth/login",
                body=bad_body,
                headers={
                    "Host": f"127.0.0.1:{self.admin_port}",
                    "Origin": f"http://127.0.0.1:{self.admin_port}",
                    "Content-Type": "application/json",
                    "Content-Length": str(len(bad_body)),
                },
            )
            resp = conn.getresponse()
            raw = resp.read()
            self.assertEqual(resp.status, 400)
            assert_enriched(raw, "invalid_json", False)
        finally:
            conn.close()

        # Login for authenticated error checks
        cookie, csrf = self._login()

        # 5. 403 invalid_csrf_token
        st, _, raw = self._req(
            "POST",
            "/api/servers/reload",
            body={},
            headers={
                "Cookie": cookie,
                "Origin": f"http://127.0.0.1:{self.admin_port}",
                "X-CSRF-Token": "wrong-csrf-token",
            },
        )
        self.assertEqual(st, 403)
        assert_enriched(raw, "invalid_csrf_token", True)

        # 6. 400 invalid_query
        st, _, raw = self._req(
            "GET",
            "/api/logs?limit=notanint",
            headers={"Cookie": cookie},
        )
        self.assertEqual(st, 400)
        assert_enriched(raw, "invalid_query", False)

        # 7. 405 method_not_allowed
        st, _, raw = self._req(
            "POST",
            "/api/health",
            body={},
            headers={"Origin": f"http://127.0.0.1:{self.admin_port}"},
        )
        self.assertEqual(st, 405)
        assert_enriched(raw, "method_not_allowed", False)

        # 8. send_error fallback via unsupported method (501 not_implemented)
        st, _, raw = self._req("TRACE", "/api/health")
        self.assertEqual(st, 501)
        assert_enriched(raw, "not_implemented", False)


if __name__ == "__main__":
    unittest.main()
