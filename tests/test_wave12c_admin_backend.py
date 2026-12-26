"""Wave 12C Admin backend fixes — unit & live HTTP integration tests.

Covers all 8 Wave 12C requirements:
1. HTTP/1.1 keep-alive stream sync, client socket timeout, and strict body framing checks.
2. Graceful corrupt mcp_servers.json handling on mutating APIs + replace-mode recovery + top-level exception handler.
3. Preserving omitted auth/tools/pool/bundle fields, masked env secrets & rename guards, and import bundle preservation/warnings.
4. AdminServer IPv6 (::1) and non-default 127.0.0.0/8 loopback binds and allowed_hosts.
5. Route precedence for valid server IDs 'validate', 'import', 'reload'.
6. Extended get_known_secrets redaction (server env + OAuth store) and login brute-force rate limiting (429 + Retry-After).
7. MCP_BRIDGE_TOKEN env var precedence and surfacing Proxy HTTP 401/403 auth errors in OAuth endpoints.
8. Consistent JSON send_error responses with Admin security headers on unsupported HTTP methods and malformed requests.
"""

from __future__ import annotations

import http.client
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
from typing import Any, Dict, List, Optional, Tuple
from unittest import mock

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_SRC_DIR = os.path.join(_REPO_ROOT, "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

import admin as admin_mod  # noqa: E402
import registry as registry_mod  # noqa: E402
from admin_pkg import auth as admin_auth  # noqa: E402
from admin_pkg import oauth_service, servers_service  # noqa: E402


def _write_file(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


def _start_admin_server(
    conf_dir: str,
    *,
    host: str = "127.0.0.1",
    bridge_port: int = 1,
    proxy_port: int = 1,
    max_connections: int = 16,
    client_socket_timeout: Optional[float] = 5.0,
    login_rate_limiter: Optional[admin_auth.LoginRateLimiter] = None,
) -> Tuple[admin_mod.AdminServer, threading.Thread]:
    srv = admin_mod.AdminServer(
        (host, 0),
        conf_dir=conf_dir,
        bridge_port=bridge_port,
        proxy_port=proxy_port,
        max_connections=max_connections,
        client_socket_timeout=client_socket_timeout,
        login_rate_limiter=login_rate_limiter,
    )
    t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    t.start()
    return srv, t


def _recv_all(sock: socket.socket, limit: int = 65536) -> bytes:
    chunks: List[bytes] = []
    total = 0
    while total < limit:
        chunk = sock.recv(4096)
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks)


def _stop_server(srv: admin_mod.AdminServer, t: threading.Thread) -> None:
    srv.shutdown()
    srv.server_close()
    t.join(timeout=3.0)


def _http_req(
    host: str,
    port: int,
    method: str,
    path: str,
    *,
    body: Optional[Any] = None,
    headers: Optional[Dict[str, str]] = None,
    timeout: float = 5.0,
) -> Tuple[int, Dict[str, str], bytes]:
    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        hdrs = dict(headers or {})
        raw_body: Optional[bytes] = None
        if body is not None:
            if isinstance(body, (bytes, bytearray)):
                raw_body = bytes(body)
            else:
                raw_body = json.dumps(body).encode("utf-8")
                hdrs.setdefault("Content-Type", "application/json")
        conn.request(method, path, body=raw_body, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        resp_hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_hdrs, data
    finally:
        conn.close()


def _login_admin(host: str, port: int, owner_code: str) -> Tuple[str, str]:
    host_hdr = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    status, hdrs, raw = _http_req(
        host,
        port,
        "POST",
        "/api/auth/login",
        body={"owner_code": owner_code},
        headers={"Host": host_hdr, "Origin": f"http://{host_hdr}"},
    )
    assert status == 200, f"Login failed: {status} {raw!r}"
    set_cookie = hdrs.get("set-cookie", "")
    cookie_pair = set_cookie.split(";", 1)[0]
    csrf = json.loads(raw)["csrf_token"]
    return cookie_pair, csrf


def _seed_conf_dir(
    conf_dir: str,
    *,
    owner_code: str = "test-owner-code-123",
    bridge_token: str = "file-bridge-token-abc",
    registry_payload: Optional[Dict[str, Any]] = None,
) -> str:
    _write_file(os.path.join(conf_dir, "owner_code"), owner_code)
    _write_file(os.path.join(conf_dir, "cookie_secret"), "cookie-secret-xyz-123456")
    _write_file(os.path.join(conf_dir, "bridge_token"), bridge_token)
    _write_file(os.path.join(conf_dir, "master_bearer"), "master-bearer-xyz-987654")
    reg_path = os.path.join(conf_dir, "mcp_servers.json")
    if registry_payload is not None:
        _write_file(reg_path, json.dumps(registry_payload))
    else:
        _write_file(
            reg_path,
            json.dumps({
                "version": 1,
                "default_server": "alpha",
                "servers": {
                    "alpha": {
                        "command": sys.executable,
                        "args": ["-c", "pass"],
                        "env": {"API_SECRET": "super-secret-env-value-999"},
                        "enabled": True,
                        "description": "Alpha server",
                        "host_alias": "alpha-alias",
                        "pool": {
                            "pool_size": 4,
                            "idle_ttl": 120.0,
                            "isolation": "exclusive",
                            "recycle_on_close": True,
                        },
                        "auth": {"scopes": ["mcp:read"]},
                        "tools": {
                            "allow": ["read_*"],
                            "deny": ["delete_*"],
                            "prefix": "alpha_",
                        },
                    },
                    "beta": {
                        "command": sys.executable,
                        "args": ["-V"],
                        "env": {},
                        "enabled": True,
                    },
                },
                "bundles": {
                    "suite": {
                        "servers": ["alpha", "beta"],
                        "description": "Combined suite",
                        "auth": {"scopes": ["mcp:read"]},
                        "tools": {"alpha": {"allow": ["read_*"]}},
                    }
                },
            }),
        )
    return reg_path


class TestWave12CAdminBackend(unittest.TestCase):
    # ---- Requirement 1: Keep-alive desync, socket timeout, body framing ----

    def test_idle_keep_alive_socket_timeout_releases_worker_slot(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _seed_conf_dir(tmp)
            srv, th = _start_admin_server(
                tmp, max_connections=1, client_socket_timeout=0.25
            )
            try:
                # Hold open an idle keep-alive connection on the only worker slot.
                idle_sock = socket.create_connection(("127.0.0.1", srv.bound_port), timeout=2.0)
                try:
                    req = (
                        f"GET /api/health HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{srv.bound_port}\r\n"
                        f"Connection: keep-alive\r\n\r\n"
                    ).encode("ascii")
                    idle_sock.sendall(req)
                    first_resp = idle_sock.recv(4096)
                    self.assertIn(b"200 OK", first_resp)

                    # Wait slightly longer than client_socket_timeout for slot release.
                    time.sleep(0.45)

                    # A fresh connection must now succeed instead of hanging/failing.
                    status, _, raw = _http_req("127.0.0.1", srv.bound_port, "GET", "/api/health")
                    self.assertEqual(status, 200)
                    self.assertTrue(json.loads(raw)["ok"])
                finally:
                    idle_sock.close()
            finally:
                _stop_server(srv, th)

    def test_strict_body_framing_and_keep_alive_desync_protection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _seed_conf_dir(tmp)
            srv, th = _start_admin_server(tmp)
            try:
                port = srv.bound_port
                cookie, csrf = _login_admin("127.0.0.1", port, "test-owner-code-123")
                origin = f"http://127.0.0.1:{port}"

                # 1) Ambiguous Transfer-Encoding + Content-Length -> 400 + Connection: close
                s1 = socket.create_connection(("127.0.0.1", port), timeout=2.0)
                try:
                    s1.sendall(
                        (
                            f"POST /api/servers HTTP/1.1\r\n"
                            f"Host: 127.0.0.1:{port}\r\n"
                            f"Origin: {origin}\r\n"
                            f"Cookie: {cookie}\r\n"
                            f"X-CSRF-Token: {csrf}\r\n"
                            f"Transfer-Encoding: chunked\r\n"
                            f"Content-Length: 2\r\n\r\n"
                            f"0\r\n\r\n"
                        ).encode("ascii")
                    )
                    resp1 = _recv_all(s1)
                    self.assertIn(b"400 ", resp1)
                    self.assertIn(b"Connection: close", resp1)
                    self.assertIn(b"invalid_framing", resp1)
                finally:
                    s1.close()

                # 2) Unsupported Transfer-Encoding -> 400 + Connection: close
                s2 = socket.create_connection(("127.0.0.1", port), timeout=2.0)
                try:
                    s2.sendall(
                        (
                            f"POST /api/servers HTTP/1.1\r\n"
                            f"Host: 127.0.0.1:{port}\r\n"
                            f"Origin: {origin}\r\n"
                            f"Transfer-Encoding: gzip\r\n\r\n"
                        ).encode("ascii")
                    )
                    resp2 = _recv_all(s2)
                    self.assertIn(b"400 ", resp2)
                    self.assertIn(b"Connection: close", resp2)
                    self.assertIn(b"unsupported_transfer_encoding", resp2)
                finally:
                    s2.close()

                # 3) Duplicate / invalid Content-Length -> 400 + Connection: close
                s3 = socket.create_connection(("127.0.0.1", port), timeout=2.0)
                try:
                    s3.sendall(
                        (
                            f"POST /api/servers HTTP/1.1\r\n"
                            f"Host: 127.0.0.1:{port}\r\n"
                            f"Origin: {origin}\r\n"
                            f"Content-Length: 2\r\n"
                            f"Content-Length: 5\r\n\r\n"
                            f"{{}}"
                        ).encode("ascii")
                    )
                    resp3 = _recv_all(s3)
                    self.assertIn(b"400 ", resp3)
                    self.assertIn(b"Connection: close", resp3)
                    self.assertIn(b"invalid_content_length", resp3)
                finally:
                    s3.close()

                # 4) Early 401 with unread request body sets Connection: close (no desync)
                s4 = socket.create_connection(("127.0.0.1", port), timeout=2.0)
                try:
                    s4.sendall(
                        (
                            f"POST /api/servers HTTP/1.1\r\n"
                            f"Host: 127.0.0.1:{port}\r\n"
                            f"Origin: {origin}\r\n"
                            f"Content-Length: 14\r\n\r\n"
                            f'{{"id":"unauth"}}'
                        ).encode("ascii")
                    )
                    resp4 = _recv_all(s4)
                    self.assertIn(b"401 ", resp4)
                    self.assertIn(b"Connection: close", resp4)
                finally:
                    s4.close()

                # 5) POST /api/auth/logout with {} body on keep-alive does NOT desync next GET
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3.0)
                try:
                    conn.request(
                        "POST",
                        "/api/auth/logout",
                        body=b"{}",
                        headers={
                            "Host": f"127.0.0.1:{port}",
                            "Origin": origin,
                            "Cookie": cookie,
                            "X-CSRF-Token": csrf,
                            "Content-Type": "application/json",
                        },
                    )
                    r1 = conn.getresponse()
                    r1.read()
                    self.assertEqual(r1.status, 200)

                    # Reuse same keep-alive connection for GET /api/health
                    conn.request("GET", "/api/health", headers={"Host": f"127.0.0.1:{port}"})
                    r2 = conn.getresponse()
                    raw2 = r2.read()
                    self.assertEqual(r2.status, 200)
                    self.assertTrue(json.loads(raw2)["ok"])
                finally:
                    conn.close()
            finally:
                _stop_server(srv, th)

    # ---- Requirement 2: Corrupt mcp_servers.json recovery & top-level exception guard ----

    def test_corrupt_registry_returns_structured_json_and_replace_import_recovers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            reg_path = _seed_conf_dir(tmp)
            _write_file(reg_path, "{corrupt json!!!")
            srv, th = _start_admin_server(tmp)
            try:
                port = srv.bound_port
                cookie, csrf = _login_admin("127.0.0.1", port, "test-owner-code-123")
                hdrs = {
                    "Host": f"127.0.0.1:{port}",
                    "Origin": f"http://127.0.0.1:{port}",
                    "Cookie": cookie,
                    "X-CSRF-Token": csrf,
                }

                # Create, update, delete server & bundle, merge-import all return structured JSON 500
                checks = [
                    ("POST", "/api/servers", {"id": "gamma", "command": sys.executable, "args": ["-V"]}),
                    ("PUT", "/api/servers/alpha", {"command": sys.executable, "args": ["-V"]}),
                    ("DELETE", "/api/servers/alpha", None),
                    ("POST", "/api/bundles", {"id": "mybundle", "servers": ["alpha"]}),
                    ("PUT", "/api/bundles/suite", {"servers": ["alpha"]}),
                    ("DELETE", "/api/bundles/suite", None),
                    ("POST", "/api/servers/import", {
                        "mode": "merge",
                        "config": {"mcpServers": {"gamma": {"command": sys.executable, "args": ["-V"]}}},
                    }),
                ]
                for method, path, body in checks:
                    st, resp_hdrs, raw = _http_req("127.0.0.1", port, method, path, body=body, headers=hdrs)
                    self.assertEqual(st, 500, f"{method} {path} returned {st}: {raw!r}")
                    self.assertIn("application/json", resp_hdrs.get("content-type", ""))
                    payload = json.loads(raw)
                    self.assertEqual(payload["error"], "registry_error")
                    self.assertIn("detail", payload)

                # Replace-mode import recovers cleanly and overwrites corrupt mcp_servers.json
                st, _, raw = _http_req(
                    "127.0.0.1",
                    port,
                    "POST",
                    "/api/servers/import",
                    body={
                        "mode": "replace",
                        "confirm_replace": True,
                        "config": {
                            "mcpServers": {
                                "recovered": {"command": sys.executable, "args": ["-V"]},
                            }
                        },
                    },
                    headers=hdrs,
                )
                self.assertEqual(st, 200, f"Replace import failed: {st} {raw!r}")
                imp = json.loads(raw)
                self.assertTrue(imp["ok"])
                self.assertIn("recovered", imp["imported_ids"])
                self.assertTrue(
                    any(w.get("code") == "corrupt_registry_replaced" for w in imp.get("warnings", []))
                )
                snap = registry_mod.load_registry(path=reg_path)
                self.assertIn("recovered", snap.servers)
            finally:
                _stop_server(srv, th)

    def test_top_level_dispatcher_exception_returns_json_500(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _seed_conf_dir(tmp)
            srv, th = _start_admin_server(tmp)
            try:
                port = srv.bound_port
                cookie, _ = _login_admin("127.0.0.1", port, "test-owner-code-123")
                with mock.patch.object(
                    servers_service, "list_servers", side_effect=RuntimeError("boom")
                ):
                    st, hdrs, raw = _http_req(
                        "127.0.0.1",
                        port,
                        "GET",
                        "/api/servers",
                        headers={"Host": f"127.0.0.1:{port}", "Cookie": cookie},
                    )
                self.assertEqual(st, 500)
                self.assertIn("application/json", hdrs.get("content-type", ""))
                self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")
                data = json.loads(raw)
                self.assertEqual(data["error"], "internal_server_error")
                self.assertIn("detail", data)
                self.assertIn("hint", data)
            finally:
                _stop_server(srv, th)

    # ---- Requirement 3: Preserve auth, tools, pool, bundles, masked secrets ----

    def test_update_server_and_bundle_preserve_omitted_fields_and_guard_masked_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            reg_path = _seed_conf_dir(tmp)
            lock = threading.RLock()
            noop_bridge = lambda *a, **kw: (200, {"ok": True}, None)

            # Partial server update omitting auth/scopes, tools, pool, host_alias, env
            st, resp = servers_service.update_server(
                "alpha",
                {"command": sys.executable, "description": "Updated Alpha"},
                registry_path=reg_path,
                registry_lock=lock,
                proxy_port=8020,
                public_host="",
                bridge_caller=noop_bridge,
            )
            self.assertEqual(st, 200, resp)
            snap = registry_mod.load_registry(path=reg_path)
            alpha = snap.servers["alpha"]
            self.assertEqual(alpha.description, "Updated Alpha")
            self.assertEqual(list(alpha.args), ["-c", "pass"])
            self.assertEqual(alpha.host_alias, "alpha-alias")
            self.assertEqual(alpha.pool.pool_size, 4)
            self.assertEqual(alpha.pool.idle_ttl, 120.0)
            self.assertEqual(alpha.pool.isolation, "exclusive")
            self.assertTrue(alpha.pool.recycle_on_close)
            self.assertEqual(list(alpha.auth.scopes), ["mcp:read"])
            self.assertIsNotNone(alpha.tools)
            assert alpha.tools is not None
            self.assertEqual(list(alpha.tools.allow), ["read_*"])
            self.assertEqual(list(alpha.tools.deny), ["delete_*"])
            self.assertEqual(alpha.tools.prefix, "alpha_")
            self.assertEqual(alpha.env["API_SECRET"], "super-secret-env-value-999")

            # Masked sentinel on unknown/renamed key without original_key is rejected (not wiped or saved literally)
            st_bad, resp_bad = servers_service.update_server(
                "alpha",
                {"env": {"RENAMED_SECRET": servers_service.MASKED_ENV_PLACEHOLDER}},
                registry_path=reg_path,
                registry_lock=lock,
                proxy_port=8020,
                public_host="",
                bridge_caller=noop_bridge,
            )
            self.assertEqual(st_bad, 400)
            self.assertIn("unknown env key", resp_bad["detail"])

            # Masked secret rename WITH original_key carries over secret safely
            st_ren, _ = servers_service.update_server(
                "alpha",
                {
                    "env_entries": [
                        {
                            "key": "RENAMED_SECRET",
                            "original_key": "API_SECRET",
                            "value": servers_service.MASKED_ENV_PLACEHOLDER,
                            "keep": True,
                        }
                    ]
                },
                registry_path=reg_path,
                registry_lock=lock,
                proxy_port=8020,
                public_host="",
                bridge_caller=noop_bridge,
            )
            self.assertEqual(st_ren, 200)
            snap2 = registry_mod.load_registry(path=reg_path)
            self.assertEqual(snap2.servers["alpha"].env["RENAMED_SECRET"], "super-secret-env-value-999")

            # Partial bundle update omitting auth/tools/description preserves them
            st_b, _ = servers_service.update_bundle(
                "suite",
                {"servers": ["alpha", "beta"]},
                registry_path=reg_path,
                registry_lock=lock,
                proxy_port=8020,
                public_host="",
                bridge_caller=noop_bridge,
            )
            self.assertEqual(st_b, 200)
            snap3 = registry_mod.load_registry(path=reg_path)
            suite = snap3.bundles["suite"]
            self.assertEqual(suite.description, "Combined suite")
            self.assertIsNotNone(suite.auth)
            assert suite.auth is not None
            self.assertEqual(list(suite.auth.scopes), ["mcp:read"])
            self.assertIn("alpha", suite.tools)

    def test_bulk_import_preserves_valid_bundles_and_warns_on_collisions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            reg_path = _seed_conf_dir(tmp)
            lock = threading.RLock()
            noop_bridge = lambda *a, **kw: (200, {"ok": True}, None)

            # Merge import of a non-colliding server preserves 'suite' bundle
            st, res = servers_service.import_servers(
                {
                    "mode": "merge",
                    "config": {"mcpServers": {"gamma": {"command": sys.executable, "args": ["-V"]}}},
                },
                registry_path=reg_path,
                registry_lock=lock,
                bridge_caller=noop_bridge,
            )
            self.assertEqual(st, 200)
            self.assertEqual(res["preserved_bundles"], ["suite"])
            self.assertEqual(res["dropped_bundles"], [])

            # Merge import of a server named 'suite' reports collision warning instead of silently dropping
            st2, res2 = servers_service.import_servers(
                {
                    "mode": "merge",
                    "config": {"mcpServers": {"suite": {"command": sys.executable, "args": ["-V"]}}},
                },
                registry_path=reg_path,
                registry_lock=lock,
                bridge_caller=noop_bridge,
            )
            self.assertEqual(st2, 200)
            self.assertEqual(res2["preserved_bundles"], [])
            self.assertEqual(len(res2["dropped_bundles"]), 1)
            self.assertEqual(res2["dropped_bundles"][0]["id"], "suite")
            self.assertEqual(res2["dropped_bundles"][0]["reason"], "id_collision")
            self.assertTrue(
                any(w.get("code") == "bundle_collision" for w in res2["warnings"])
            )

    # ---- Requirement 4: IPv6 (::1) and non-default 127.0.0.0/8 loopback binds ----

    def test_alternate_loopback_127_0_0_2_bind_and_allowed_hosts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _seed_conf_dir(tmp)
            try:
                srv, th = _start_admin_server(tmp, host="127.0.0.2")
            except OSError:
                self.skipTest("127.0.0.2 loopback bind not available in this environment")
            try:
                port = srv.bound_port
                self.assertIn(f"127.0.0.2:{port}", srv.allowed_hosts())
                st, _, raw = _http_req(
                    "127.0.0.2",
                    port,
                    "GET",
                    "/api/health",
                    headers={"Host": f"127.0.0.2:{port}"},
                )
                self.assertEqual(st, 200)
                self.assertEqual(json.loads(raw)["admin_bind"], f"127.0.0.2:{port}")
            finally:
                _stop_server(srv, th)

    def test_ipv6_loopback_bind_and_allowed_hosts(self) -> None:
        if not socket.has_ipv6:
            self.skipTest("IPv6 not supported")
        with tempfile.TemporaryDirectory() as tmp:
            _seed_conf_dir(tmp)
            try:
                srv, th = _start_admin_server(tmp, host="::1")
            except OSError:
                self.skipTest("IPv6 ::1 bind not available in this environment")
            try:
                port = srv.bound_port
                self.assertEqual(srv.address_family, socket.AF_INET6)
                self.assertIn(f"[::1]:{port}", srv.allowed_hosts())
                st, _, raw = _http_req(
                    "::1",
                    port,
                    "GET",
                    "/api/health",
                    headers={"Host": f"[::1]:{port}"},
                )
                self.assertEqual(st, 200)
                self.assertEqual(json.loads(raw)["admin_bind"], f"[::1]:{port}")
            finally:
                _stop_server(srv, th)

    # ---- Requirement 5: Route precedence for validate, import, reload ----

    def test_route_precedence_for_validate_import_reload_server_ids(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _seed_conf_dir(tmp)
            srv, th = _start_admin_server(tmp)
            try:
                port = srv.bound_port
                cookie, csrf = _login_admin("127.0.0.1", port, "test-owner-code-123")
                hdrs = {
                    "Host": f"127.0.0.1:{port}",
                    "Origin": f"http://127.0.0.1:{port}",
                    "Cookie": cookie,
                    "X-CSRF-Token": csrf,
                }

                for sid in ("validate", "import", "reload"):
                    # Create server with ID validate/import/reload
                    st_c, _, raw_c = _http_req(
                        "127.0.0.1",
                        port,
                        "POST",
                        "/api/servers",
                        body={"id": sid, "command": sys.executable, "args": ["-V"]},
                        headers=hdrs,
                    )
                    self.assertEqual(st_c, 201, f"Create '{sid}' failed: {raw_c!r}")

                    # PUT /api/servers/{sid} updates the server (not 405!)
                    st_u, _, raw_u = _http_req(
                        "127.0.0.1",
                        port,
                        "PUT",
                        f"/api/servers/{sid}",
                        body={"description": f"Updated {sid}"},
                        headers=hdrs,
                    )
                    self.assertEqual(st_u, 200, f"PUT /api/servers/{sid} failed: {raw_u!r}")
                    self.assertEqual(json.loads(raw_u)["server"]["description"], f"Updated {sid}")

                    # DELETE /api/servers/{sid} deletes the server (not 405!)
                    st_d, _, raw_d = _http_req(
                        "127.0.0.1",
                        port,
                        "DELETE",
                        f"/api/servers/{sid}",
                        headers=hdrs,
                    )
                    self.assertEqual(st_d, 200, f"DELETE /api/servers/{sid} failed: {raw_d!r}")
                    self.assertEqual(json.loads(raw_d)["deleted"], sid)

                # POST /api/servers/validate still works as the validation action route
                st_v, _, raw_v = _http_req(
                    "127.0.0.1",
                    port,
                    "POST",
                    "/api/servers/validate",
                    body={"id": "new-srv", "command": sys.executable, "args": ["-V"]},
                    headers=hdrs,
                )
                self.assertEqual(st_v, 200)
                self.assertTrue(json.loads(raw_v)["valid"])
            finally:
                _stop_server(srv, th)

    # ---- Requirement 6: Secret redaction & login rate limiting ----

    def test_known_secrets_collects_server_env_and_oauth_store_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _seed_conf_dir(tmp)
            _write_file(
                os.path.join(tmp, "store.json"),
                json.dumps({
                    "clients": {"cli_1": {"name": "Test", "secret": "oauth-client-secret-777"}},
                    "codes": {"oauth_code_secret_111": {"client_id": "cli_1", "exp": 9999999999}},
                    "access": {"mcp_at_secret_access_222": {"client_id": "cli_1", "exp": 9999999999}},
                    "refresh": {"mcp_rt_secret_refresh_333": {"client_id": "cli_1", "exp": 0}},
                    "pending": {},
                }),
            )
            srv = admin_mod.AdminServer(("127.0.0.1", 0), conf_dir=tmp)
            try:
                secrets_found = srv.get_known_secrets()
                self.assertIn("super-secret-env-value-999", secrets_found)
                self.assertIn("oauth-client-secret-777", secrets_found)
                self.assertIn("oauth_code_secret_111", secrets_found)
                self.assertIn("mcp_at_secret_access_222", secrets_found)
                self.assertIn("mcp_rt_secret_refresh_333", secrets_found)

                redacted = admin_mod.redact_text(
                    "leaked super-secret-env-value-999 and oauth-client-secret-777",
                    extra_secrets=secrets_found,
                )
                self.assertNotIn("super-secret-env-value-999", redacted)
                self.assertNotIn("oauth-client-secret-777", redacted)
            finally:
                srv.server_close()

    def test_login_rate_limiting_exponential_backoff_and_429_retry_after(self) -> None:
        clock = [1000.0]
        limiter = admin_auth.LoginRateLimiter(
            max_attempts=3,
            base_lockout_seconds=10.0,
            max_lockout_seconds=60.0,
            now_fn=lambda: clock[0],
        )
        with tempfile.TemporaryDirectory() as tmp:
            _seed_conf_dir(tmp, owner_code="correct-owner-code")
            srv, th = _start_admin_server(tmp, login_rate_limiter=limiter)
            try:
                port = srv.bound_port
                hdrs = {
                    "Host": f"127.0.0.1:{port}",
                    "Origin": f"http://127.0.0.1:{port}",
                }
                # 3 failed attempts return 401 and trigger 10s lockout
                for _ in range(3):
                    st, _, _ = _http_req(
                        "127.0.0.1", port, "POST", "/api/auth/login",
                        body={"owner_code": "wrong"}, headers=hdrs,
                    )
                    self.assertEqual(st, 401)

                # 4th attempt during lockout returns 429 with Retry-After
                st4, hdrs4, raw4 = _http_req(
                    "127.0.0.1", port, "POST", "/api/auth/login",
                    body={"owner_code": "correct-owner-code"}, headers=hdrs,
                )
                self.assertEqual(st4, 429)
                self.assertEqual(hdrs4.get("retry-after"), "10")
                self.assertEqual(json.loads(raw4)["error"], "too_many_requests")

                # After lockout expires, another failure triggers 20s exponential backoff
                clock[0] += 11.0
                st5, _, _ = _http_req(
                    "127.0.0.1", port, "POST", "/api/auth/login",
                    body={"owner_code": "wrong"}, headers=hdrs,
                )
                self.assertEqual(st5, 401)
                st6, hdrs6, _ = _http_req(
                    "127.0.0.1", port, "POST", "/api/auth/login",
                    body={"owner_code": "wrong"}, headers=hdrs,
                )
                self.assertEqual(st6, 429)
                self.assertEqual(hdrs6.get("retry-after"), "20")

                # After backoff expires, valid login succeeds and resets counter
                clock[0] += 21.0
                st7, _, raw7 = _http_req(
                    "127.0.0.1", port, "POST", "/api/auth/login",
                    body={"owner_code": "correct-owner-code"}, headers=hdrs,
                )
                self.assertEqual(st7, 200)
                self.assertTrue(json.loads(raw7)["ok"])
                self.assertIsNone(limiter.check("127.0.0.1"))
            finally:
                _stop_server(srv, th)

    # ---- Requirement 7: MCP_BRIDGE_TOKEN env var & Proxy 401/403 surfacing ----

    def test_mcp_bridge_token_env_takes_precedence_over_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _seed_conf_dir(tmp, bridge_token="file-token-123")
            srv = admin_mod.AdminServer(("127.0.0.1", 0), conf_dir=tmp)
            try:
                with mock.patch.dict(os.environ, {"MCP_BRIDGE_TOKEN": ""}, clear=False):
                    self.assertEqual(srv.get_bridge_token(), "file-token-123")
                with mock.patch.dict(os.environ, {"MCP_BRIDGE_TOKEN": "env-override-token-999"}, clear=False):
                    self.assertEqual(srv.get_bridge_token(), "env-override-token-999")
            finally:
                srv.server_close()

    def test_oauth_service_surfaces_proxy_401_403_instead_of_offline_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store_path = os.path.join(tmp, "store.json")
            _write_file(store_path, json.dumps({"clients": {}, "codes": {}, "access": {}, "refresh": {}, "pending": {}}))

            for err_code in (401, 403):
                proxy_caller = lambda method, path, **kw: (err_code, {"error": "unauthorized"}, None)
                st, payload = oauth_service.get_oauth_state(
                    conf_dir=tmp, store_path=store_path, proxy_caller=proxy_caller
                )
                self.assertEqual(st, 502)
                self.assertEqual(payload["error"], "proxy_auth_error")
                self.assertEqual(payload["upstream_status"], err_code)
                self.assertTrue(payload["proxy_reachable"])
                self.assertIn("hint", payload)

                st_rev, payload_rev = oauth_service.revoke_client(
                    "cli_1", conf_dir=tmp, store_path=store_path, proxy_caller=proxy_caller
                )
                self.assertEqual(st_rev, 502)
                self.assertEqual(payload_rev["error"], "proxy_auth_error")

                st_tok, payload_tok = oauth_service.revoke_tokens(
                    {"all": True}, conf_dir=tmp, store_path=store_path, proxy_caller=proxy_caller
                )
                self.assertEqual(st_tok, 502)
                self.assertEqual(payload_tok["error"], "proxy_auth_error")

    # ---- Requirement 8: JSON send_error & security headers ----

    def test_send_error_emits_json_and_security_headers_on_unsupported_method(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _seed_conf_dir(tmp)
            srv, th = _start_admin_server(tmp)
            try:
                port = srv.bound_port
                # Unsupported HTTP method (triggers BaseHTTPRequestHandler -> send_error(501))
                st, hdrs, raw = _http_req(
                    "127.0.0.1",
                    port,
                    "BREW",
                    "/api/health",
                    headers={"Host": f"127.0.0.1:{port}"},
                )
                self.assertEqual(st, 501)
                self.assertIn("application/json", hdrs.get("content-type", ""))
                self.assertEqual(hdrs.get("content-security-policy"), "default-src 'self'")
                self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")
                self.assertEqual(hdrs.get("x-frame-options"), "DENY")
                self.assertEqual(hdrs.get("connection"), "close")
                data = json.loads(raw)
                self.assertEqual(data["error"], "not_implemented")
                self.assertIn("detail", data)
                self.assertIn("hint", data)

                # Malformed HTTP request line (triggers send_error(400))
                sock = socket.create_connection(("127.0.0.1", port), timeout=2.0)
                try:
                    sock.sendall(b"BADREQUESTLINE\r\n\r\n")
                    raw_resp = _recv_all(sock).decode("utf-8", errors="replace")
                    self.assertIn("400 ", raw_resp)
                    self.assertIn("application/json", raw_resp)
                    self.assertIn("Content-Security-Policy: default-src 'self'", raw_resp)
                    self.assertIn('"error":', raw_resp)
                    self.assertIn('"hint":', raw_resp)
                finally:
                    sock.close()
            finally:
                _stop_server(srv, th)


if __name__ == "__main__":
    unittest.main()
