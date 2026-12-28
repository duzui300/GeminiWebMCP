#!/usr/bin/env python3
"""Wave 12A regression tests for proxy OAuth target binding, custom scopes,
auto-aggregate alignment, custom UPSTREAM_PATH, subdomain ports/bundles,
/oauth/authorize DoS & denial bypass prevention, and IP/Origin/overload/slow-client hardening.

Python 3.9+ stdlib only.
"""
from __future__ import annotations

import base64
import hashlib
import http.client
import importlib
import json
import os
import pathlib
import re
import socket
import sys
import tempfile
import threading
import time
import types
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from proxy import config, consent_guard, errors, origin, rate_limit, routing, security, store  # noqa: E402


def _s256(verifier: str) -> str:
    return (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest())
        .rstrip(b"=")
        .decode("ascii")
    )


class _StubUpstreamHandler(BaseHTTPRequestHandler):
    requests_seen = []

    def do_POST(self) -> None:
        n = int(self.headers.get("Content-Length") or "0")
        body = self.rfile.read(n) if n > 0 else b""
        self.requests_seen.append((self.command, self.path, body))
        resp = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"path": self.path}}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(resp)))
        self.end_headers()
        self.wfile.write(resp)

    def do_GET(self) -> None:
        self.requests_seen.append((self.command, self.path, b""))
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args: object) -> None:
        pass


class _MockSpec:
    def __init__(self, server_id: str, scopes=("mcp:read", "mcp:write"), enabled: bool = True, host_alias=None):
        self.id = server_id
        self.enabled = enabled
        self.host_alias = host_alias
        self.auth = types.SimpleNamespace(scopes=tuple(scopes))
        self.synthetic = False


class _MockBundle:
    def __init__(self, bundle_id: str, servers, scopes=None, enabled: bool = True, host_alias=None):
        self.id = bundle_id
        self.servers = tuple(servers)
        self.scopes = tuple(scopes) if scopes is not None else ()
        self.enabled = enabled
        self.host_alias = host_alias


class _MockSnapshot:
    def __init__(self, specs, default_server: str = "alpha", bundles=None, aggregate_mode=None):
        self.servers = {s.id: s for s in specs}
        self.default_server = default_server
        self.synthetic = False
        self.bundles = bundles or {}
        self.aggregate_mode = aggregate_mode

    def get_server(self, server_id: str, *, enabled_only: bool = False):
        spec = self.servers.get(server_id)
        if spec is None or (enabled_only and not spec.enabled):
            return None
        return spec

    def get_default_server(self):
        return self.servers[self.default_server]

    def list_enabled_servers(self):
        return tuple(s for s in self.servers.values() if s.enabled)


class Wave12AProxyOAuthHardeningTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmpdir.cleanup)

        _StubUpstreamHandler.requests_seen = []
        self.upstream = HTTPServer(("127.0.0.1", 0), _StubUpstreamHandler)
        self.upstream_port = self.upstream.server_address[1]
        threading.Thread(target=self.upstream.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        self.addCleanup(lambda: (self.upstream.shutdown(), self.upstream.server_close()))

        self.master_bearer = "master_wave12a_secret_0123456789"
        self.owner_code = "owner_wave12a_secret_0123456789"
        self.cookie_secret = "cookie_wave12a_secret_0123456789"
        self.bridge_token = "bridge_wave12a_secret_0123456789"
        for name, val in (
            ("master_bearer", self.master_bearer),
            ("owner_code", self.owner_code),
            ("cookie_secret", self.cookie_secret),
            ("bridge_token", self.bridge_token),
        ):
            with open(os.path.join(self.tmpdir.name, name), "w", encoding="utf-8") as f:
                f.write(val)

        self._orig_env = dict(os.environ)
        os.environ.update({
            "MCP_PROXY_CONF": self.tmpdir.name,
            "MCP_PUBLIC_HOST": "primary.example.com",
            "MCP_PUBLIC_BASE_DOMAIN": "mcp.example.com",
            "MCP_TRUST_FORWARDED_HOST": "1",
            "MCP_UPSTREAM_HOST": "127.0.0.1",
            "MCP_UPSTREAM_PORT": str(self.upstream_port),
            "MCP_REGISTRY_FILE": os.path.join(self.tmpdir.name, "mcp_servers.json"),
        })
        self.addCleanup(self._restore_env)

        import server as srv_mod
        self.server_mod = importlib.reload(srv_mod)

        self.snapshot = _MockSnapshot(
            specs=[
                _MockSpec("alpha", scopes=("mcp:read", "mcp:write"), host_alias="work"),
                _MockSpec("beta", scopes=("mcp:read", "mcp:write"), enabled=False),
            ],
            default_server="alpha",
            bundles={
                "devpack": _MockBundle(
                    "devpack",
                    servers=("alpha",),
                    scopes=("mcp:read", "mcp:write", "bundle:admin"),
                    host_alias="dev-pack",
                ),
            },
            aggregate_mode=None,
        )
        self._reg_patch = mock.patch.object(
            routing, "_load_registry_readonly", side_effect=lambda: self.snapshot
        )
        self._reg_patch.start()
        self.addCleanup(self._reg_patch.stop)

        self.proxy = self.server_mod.ProxyServer(("127.0.0.1", 0), self.server_mod.Handler)
        self.port = self.proxy.server_address[1]
        threading.Thread(target=self.proxy.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        self.addCleanup(lambda: (self.proxy.shutdown(), self.proxy.server_close()))

    def _restore_env(self) -> None:
        os.environ.clear()
        os.environ.update(self._orig_env)
        config.reload_config()

    def _req(self, method: str, path: str, headers=None, body=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request(method, path, body=body, headers=dict(headers or {}))
            resp = conn.getresponse()
            data = resp.read()
            resp_hdrs = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, resp_hdrs, data
        finally:
            conn.close()

    def _internal_headers(self, extra=None):
        h = {"X-Bridge-Token": self.bridge_token}
        if extra:
            h.update(extra)
        return h

    def _dcr(self, host_headers=None):
        hdrs = {"Content-Type": "application/json"}
        if host_headers:
            hdrs.update(host_headers)
        st, _, raw = self._req(
            "POST", "/oauth/register",
            headers=hdrs,
            body=json.dumps({
                "client_name": "wave12a-client",
                "redirect_uris": ["https://gemini.google.com/cb"],
            }).encode("utf-8"),
        )
        self.assertEqual(st, 201, raw)
        return json.loads(raw)

    def _full_oauth_token(self, cli, *, host="primary.example.com", resource="", scope=None):
        verifier = f"verifier_{time.monotonic_ns()}_0123456789abcdef"
        chal = _s256(verifier)
        params = {
            "response_type": "code",
            "client_id": cli["client_id"],
            "redirect_uri": "https://gemini.google.com/cb",
            "code_challenge": chal,
            "code_challenge_method": "S256",
            "state": "st12",
        }
        if resource:
            params["resource"] = resource
        if scope is not None:
            params["scope"] = scope
        st, _, html_bytes = self._req(
            "GET", f"/oauth/authorize?{urllib.parse.urlencode(params)}",
            headers={"Host": host},
        )
        self.assertEqual(st, 200, html_bytes)
        html = html_bytes.decode("utf-8")
        req_id = re.search(r'name="request_id"\s+value="([^"]+)"', html).group(1)
        form = {
            "request_id": req_id,
            "client_id": cli["client_id"],
            "redirect_uri": "https://gemini.google.com/cb",
            "state": "st12",
            "code_challenge": chal,
            "code_challenge_method": "S256",
            "owner_code": self.owner_code,
        }
        if resource:
            form["resource"] = resource
        if scope is not None:
            form["scope"] = scope
        st2, hdrs2, body2 = self._req(
            "POST", "/oauth/authorize",
            headers={"Host": host, "Content-Type": "application/x-www-form-urlencoded"},
            body=urllib.parse.urlencode(form).encode("utf-8"),
        )
        self.assertEqual(st2, 302, body2)
        code = urllib.parse.parse_qs(urllib.parse.urlsplit(hdrs2["location"]).query)["code"][0]
        tok_form = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "https://gemini.google.com/cb",
            "client_id": cli["client_id"],
            "client_secret": cli["client_secret"],
            "code_verifier": verifier,
        }
        st3, _, raw3 = self._req(
            "POST", "/oauth/token",
            headers={"Host": host, "Content-Type": "application/x-www-form-urlencoded"},
            body=urllib.parse.urlencode(tok_form).encode("utf-8"),
        )
        self.assertEqual(st3, 200, raw3)
        return json.loads(raw3)

    # --- Issue 1: Bind OAuth tokens to approved target identity ---

    def test_issue1_target_binding_blocks_default_server_and_auto_aggregate_escalation(self) -> None:
        cli = self._dcr()
        # Only alpha is enabled -> bare /mcp binds to server alpha
        toks = self._full_oauth_token(cli, host="primary.example.com")
        at, rt = toks["access_token"], toks["refresh_token"]

        st, _, _ = self._req(
            "POST", "/mcp",
            headers={"Host": "primary.example.com", "Authorization": f"Bearer {at}"},
            body=b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
        )
        self.assertEqual(st, 200)

        # Enabling a second server activates auto-aggregate mode -> existing alpha token must NOT escalate!
        self.snapshot.servers["beta"].enabled = True
        st_esc, _, raw_esc = self._req(
            "POST", "/mcp",
            headers={"Host": "primary.example.com", "Authorization": f"Bearer {at}"},
            body=b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
        )
        self.assertEqual(st_esc, 401)
        self.assertEqual(json.loads(raw_esc)["error"]["data"]["reason"], "wrong_resource")

        # Refreshing the old alpha token must also fail with 400 invalid_target
        ref_body = urllib.parse.urlencode({
            "grant_type": "refresh_token",
            "refresh_token": rt,
            "client_id": cli["client_id"],
            "client_secret": cli["client_secret"],
        }).encode("utf-8")
        st_ref, _, raw_ref = self._req(
            "POST", "/oauth/token",
            headers={"Host": "primary.example.com", "Content-Type": "application/x-www-form-urlencoded"},
            body=ref_body,
        )
        self.assertEqual(st_ref, 400)
        self.assertEqual(json.loads(raw_ref)["error"], "invalid_target")

        # Switching default_server from alpha to beta (with aggregate_mode="default") also rejects alpha token
        self.snapshot.aggregate_mode = "default"
        self.snapshot.default_server = "beta"
        st_def, _, _ = self._req(
            "POST", "/mcp",
            headers={"Host": "primary.example.com", "Authorization": f"Bearer {at}"},
            body=b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
        )
        self.assertEqual(st_def, 401)

    def test_issue1_target_binding_blocks_host_alias_reassignment_and_refresh_rotation(self) -> None:
        cli = self._dcr(host_headers={"Host": "work.mcp.example.com"})
        toks = self._full_oauth_token(cli, host="work.mcp.example.com")
        at, rt = toks["access_token"], toks["refresh_token"]

        # Verify refresh rotation preserves target binding
        with mock.patch.object(config, "REFRESH_ROTATE", True):
            st_r, _, raw_r = self._req(
                "POST", "/oauth/token",
                headers={"Host": "work.mcp.example.com", "Content-Type": "application/x-www-form-urlencoded"},
                body=urllib.parse.urlencode({
                    "grant_type": "refresh_token",
                    "refresh_token": rt,
                    "client_id": cli["client_id"],
                    "client_secret": cli["client_secret"],
                }).encode("utf-8"),
            )
            self.assertEqual(st_r, 200, raw_r)
            rotated = json.loads(raw_r)
            at2, rt2 = rotated["access_token"], rotated["refresh_token"]

        # Move host_alias "work" from alpha to beta
        self.snapshot.servers["alpha"].host_alias = None
        self.snapshot.servers["beta"].enabled = True
        self.snapshot.servers["beta"].host_alias = "work"

        # Both original and rotated tokens must be rejected on reassigned subdomain
        for tok in (at, at2):
            st, _, raw = self._req(
                "POST", "/mcp",
                headers={"Host": "work.mcp.example.com", "Authorization": f"Bearer {tok}"},
                body=b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
            )
            self.assertEqual(st, 401)
            self.assertEqual(json.loads(raw)["error"]["data"]["reason"], "wrong_resource")

        # Rotated refresh token also rejected
        st_ref, _, raw_ref = self._req(
            "POST", "/oauth/token",
            headers={"Host": "work.mcp.example.com", "Content-Type": "application/x-www-form-urlencoded"},
            body=urllib.parse.urlencode({
                "grant_type": "refresh_token",
                "refresh_token": rt2,
                "client_id": cli["client_id"],
                "client_secret": cli["client_secret"],
            }).encode("utf-8"),
        )
        self.assertEqual(st_ref, 400)
        self.assertEqual(json.loads(raw_ref)["error"], "invalid_target")

    # --- Issue 2: Enforce and advertise custom per-server and bundle OAuth scopes ---

    def test_issue2_custom_scopes_enforced_and_bundle_scopes_advertised(self) -> None:
        # Discovery and DCR advertise custom bundle scope "bundle:admin"
        st, _, raw = self._req(
            "GET", "/.well-known/oauth-authorization-server",
            headers={"Host": "primary.example.com"},
        )
        self.assertEqual(st, 200)
        self.assertIn("bundle:admin", json.loads(raw)["scopes_supported"])

        cli = self._dcr(host_headers={"Host": "primary.example.com"})
        self.assertIn("bundle:admin", cli["scope"].split(" "))

        # Token with only mcp:read + mcp:write (missing custom bundle:admin) -> 403 insufficient_scope
        toks_missing = self._full_oauth_token(
            cli,
            host="primary.example.com",
            resource="https://primary.example.com/mcp/devpack",
            scope="mcp:read mcp:write",
        )
        st_403, hdrs_403, raw_403 = self._req(
            "POST", "/mcp/devpack",
            headers={"Host": "primary.example.com", "Authorization": f"Bearer {toks_missing['access_token']}"},
            body=b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
        )
        self.assertEqual(st_403, 403)
        self.assertIn('error="insufficient_scope"', hdrs_403.get("www-authenticate", ""))
        self.assertIn('scope="bundle:admin"', hdrs_403.get("www-authenticate", ""))
        self.assertEqual(json.loads(raw_403)["error"]["data"]["required_scope"], "bundle:admin")

        # Token with mcp:read + bundle:admin succeeds on read-only ping, requires mcp:write on tools/call
        toks_ok = self._full_oauth_token(
            cli,
            host="primary.example.com",
            resource="https://primary.example.com/mcp/devpack",
            scope="mcp:read bundle:admin",
        )
        st_200, _, _ = self._req(
            "POST", "/mcp/devpack",
            headers={"Host": "primary.example.com", "Authorization": f"Bearer {toks_ok['access_token']}"},
            body=b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
        )
        self.assertEqual(st_200, 200)
        st_w, _, raw_w = self._req(
            "POST", "/mcp/devpack",
            headers={"Host": "primary.example.com", "Authorization": f"Bearer {toks_ok['access_token']}"},
            body=b'{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"x"}}',
        )
        self.assertEqual(st_w, 403)
        self.assertEqual(json.loads(raw_w)["error"]["data"]["required_scope"], "mcp:write")

    # --- Issue 3: Align bare /mcp auto-aggregate routing with bridge ---

    def test_issue3_aggregate_mode_omitted_defaults_to_auto_and_aggregated_single_server(self) -> None:
        # 1 enabled server, aggregate_mode=None -> routes to default server alpha
        self.assertFalse(origin.is_aggregate_mode_active(self.snapshot))
        r1 = routing._resolve_mcp_route("/mcp")
        self.assertEqual(r1.target_kind, "server")
        self.assertEqual(r1.server_id, "alpha")

        # 1 enabled server, aggregate_mode="aggregated" -> routes to aggregate
        self.snapshot.aggregate_mode = "aggregated"
        self.assertTrue(origin.is_aggregate_mode_active(self.snapshot))
        r2 = routing._resolve_mcp_route("/mcp")
        self.assertEqual(r2.target_kind, "aggregate")
        self.assertEqual(r2.upstream_path, "/mcp")

        # 2 enabled servers, aggregate_mode=None (omitted) -> routes to aggregate with unioned scopes
        self.snapshot.aggregate_mode = None
        self.snapshot.servers["beta"].enabled = True
        self.snapshot.servers["beta"].auth = types.SimpleNamespace(scopes=("mcp:read", "beta:custom"))
        self.assertTrue(origin.is_aggregate_mode_active(self.snapshot))
        r3 = routing._resolve_mcp_route("/mcp")
        self.assertEqual(r3.target_kind, "aggregate")
        self.assertIn("beta:custom", r3.scopes)
        self.assertEqual(r3.target_members, ("alpha", "beta"))

    # --- Issue 4: Honor custom MCP_UPSTREAM_PATH across all multi-MCP routes ---

    def test_issue4_custom_upstream_path_honored_across_all_routes(self) -> None:
        self.snapshot.servers["beta"].enabled = True
        with mock.patch.object(config, "UPSTREAM_PATH", "/custom/upstream"):
            # Aggregated /mcp
            _StubUpstreamHandler.requests_seen.clear()
            st, _, raw = self._req(
                "POST", "/mcp",
                headers={"Host": "primary.example.com", "Authorization": f"Bearer {self.master_bearer}"},
                body=b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
            )
            self.assertEqual(st, 200)
            self.assertEqual(json.loads(raw)["result"]["path"], "/custom/upstream")

            # Direct /mcp/<server_id>
            st, _, raw = self._req(
                "POST", "/mcp/alpha",
                headers={"Host": "primary.example.com", "Authorization": f"Bearer {self.master_bearer}"},
                body=b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
            )
            self.assertEqual(st, 200)
            self.assertEqual(json.loads(raw)["result"]["path"], "/custom/upstream/alpha")

            # Virtual bundle /mcp/<bundle_id>
            st, _, raw = self._req(
                "POST", "/mcp/devpack",
                headers={"Host": "primary.example.com", "Authorization": f"Bearer {self.master_bearer}"},
                body=b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
            )
            self.assertEqual(st, 200)
            self.assertEqual(json.loads(raw)["result"]["path"], "/custom/upstream/devpack")

            # Subdomain server and subdomain bundle
            st, _, raw = self._req(
                "POST", "/mcp",
                headers={"Host": "work.mcp.example.com", "Authorization": f"Bearer {self.master_bearer}"},
                body=b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
            )
            self.assertEqual(st, 200)
            self.assertEqual(json.loads(raw)["result"]["path"], "/custom/upstream/alpha")

            st, _, raw = self._req(
                "POST", "/mcp",
                headers={"Host": "dev-pack.mcp.example.com", "Authorization": f"Bearer {self.master_bearer}"},
                body=b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
            )
            self.assertEqual(st, 200)
            self.assertEqual(json.loads(raw)["result"]["path"], "/custom/upstream/devpack")

    # --- Issue 5: Subdomain routing with ports and virtual bundles ---

    def test_issue5_subdomain_routing_strips_ports_on_host_and_xfh_and_bundles(self) -> None:
        for hdrs in (
            {"Host": "dev-pack.mcp.example.com:443"},
            {"X-Forwarded-Host": "dev-pack.mcp.example.com:8443"},
            {"X-Forwarded-Host": "devpack.mcp.example.com:443"},
        ):
            st, _, raw = self._req("GET", "/.well-known/oauth-protected-resource", headers=hdrs)
            self.assertEqual(st, 200, (hdrs, raw))
            pr = json.loads(raw)
            expected_label = "devpack" if "devpack" in str(hdrs) else "dev-pack"
            self.assertEqual(pr["resource"], f"https://{expected_label}.mcp.example.com/mcp")
            self.assertEqual(pr["authorization_servers"], [f"https://{expected_label}.mcp.example.com"])
            self.assertIn("bundle:admin", pr["scopes_supported"])

    # --- Issue 6: Prevent /oauth/authorize pending-consent DoS and denial bypass ---

    def test_issue6_authorize_get_caps_rate_limit_and_post_denial_replay_blocked(self) -> None:
        cli = self._dcr()
        verifier = "wave12a_issue6_verifier_0123456789abcdef"
        chal = _s256(verifier)

        # Realistic Gemini Web state (~1.2 KB opaque token) must fit the state cap.
        self.assertTrue(consent_guard.validate_authorize_query_lengths(
            "state=" + "x" * 1200,
            client_id=cli["client_id"],
            redirect_uri="https://oauth-redirect.googleusercontent.com/r/example",
            state="x" * 1200, raw_scope="mcp:read mcp:write", challenge=chal,
            method="S256", rtype="code", resource="https://primary.example.com/mcp",
        ))

        # Overly long state rejected with 400 BEFORE touching store._save_store
        with mock.patch.object(store, "_save_store", side_effect=AssertionError("must not write store")):
            st_long, _, _ = self._req(
                "GET",
                "/oauth/authorize?" + urllib.parse.urlencode({
                    "response_type": "code",
                    "client_id": cli["client_id"],
                    "redirect_uri": "https://gemini.google.com/cb",
                    "code_challenge": chal,
                    "code_challenge_method": "S256",
                    "state": "x" * 5000,
                }),
                headers={"Host": "primary.example.com"},
            )
            self.assertEqual(st_long, 400)

        # GET /oauth/authorize rate limit returns 429 with Retry-After and stops store writes
        rate_limit.reset_rate_state()
        qs = urllib.parse.urlencode({
            "response_type": "code",
            "client_id": cli["client_id"],
            "redirect_uri": "https://gemini.google.com/cb",
            "code_challenge": chal,
            "code_challenge_method": "S256",
            "state": "st_ok",
        })
        with mock.patch.object(config, "AUTHORIZE_MAX_PER_WINDOW", 2):
            st1, _, html1 = self._req("GET", f"/oauth/authorize?{qs}", headers={"Host": "primary.example.com"})
            st2, _, html2 = self._req("GET", f"/oauth/authorize?{qs}", headers={"Host": "primary.example.com"})
            st3, hdrs3, _ = self._req("GET", f"/oauth/authorize?{qs}", headers={"Host": "primary.example.com"})
        self.assertEqual(st1, 200)
        self.assertEqual(st2, 200)
        self.assertEqual(st3, 429)
        self.assertIn("retry-after", hdrs3)

        # Admin denies req_id -> POST /oauth/authorize MUST NOT override denial (even with valid owner_code or cookie+CSRF!)
        req_id = re.search(rb'name="request_id"\s+value="([^"]+)"', html1).group(1).decode("ascii")
        st_deny, _, _ = self._req(
            "POST", f"/internal/oauth/pending/{req_id}/deny",
            headers=self._internal_headers(),
        )
        self.assertEqual(st_deny, 200)

        st_bypass, _, raw_bypass = self._req(
            "POST", "/oauth/authorize",
            headers={"Host": "primary.example.com", "Content-Type": "application/x-www-form-urlencoded"},
            body=urllib.parse.urlencode({
                "request_id": req_id,
                "client_id": cli["client_id"],
                "redirect_uri": "https://gemini.google.com/cb",
                "state": "st_ok",
                "code_challenge": chal,
                "code_challenge_method": "S256",
                "owner_code": self.owner_code,
            }).encode("utf-8"),
        )
        self.assertEqual(st_bypass, 409)
        self.assertEqual(json.loads(raw_bypass)["error"], "invalid_state")

        # Also verify one-click CSRF replay (even if request_id is stripped!) is blocked after denial or approval
        rate_limit.reset_rate_state()
        cookie_val = security._owner_cookie_value()
        cookie_hdr = {"Cookie": f"{config.OWNER_COOKIE_NAME}={cookie_val}", "Host": "primary.example.com"}
        st_c, _, html_c = self._req("GET", f"/oauth/authorize?{qs}", headers=cookie_hdr)
        self.assertEqual(st_c, 200)
        csrf_tok = re.search(rb'name="csrf_token"\s+value="([^"]+)"', html_c).group(1).decode("ascii")
        req_id_c = re.search(rb'name="request_id"\s+value="([^"]+)"', html_c).group(1).decode("ascii")

        # Deny via admin, then try submitting CSRF without request_id -> 409!
        self._req("POST", f"/internal/oauth/pending/{req_id_c}/deny", headers=self._internal_headers())
        st_csrf_bypass, _, _ = self._req(
            "POST", "/oauth/authorize",
            headers=dict(cookie_hdr, **{"Content-Type": "application/x-www-form-urlencoded"}),
            body=urllib.parse.urlencode({
                "csrf_token": csrf_tok,
                "client_id": cli["client_id"],
                "redirect_uri": "https://gemini.google.com/cb",
                "state": "st_ok",
                "code_challenge": chal,
                "code_challenge_method": "S256",
            }).encode("utf-8"),
        )
        self.assertEqual(st_csrf_bypass, 409)

        # Regression: expired/purged pending record with request_id stripped must be rejected in one-click flow
        rate_limit.reset_rate_state()
        st_exp, _, html_exp = self._req("GET", f"/oauth/authorize?{qs}", headers=cookie_hdr)
        self.assertEqual(st_exp, 200)
        csrf_exp = re.search(rb'name="csrf_token"\s+value="([^"]+)"', html_exp).group(1).decode("ascii")
        req_id_exp = re.search(rb'name="request_id"\s+value="([^"]+)"', html_exp).group(1).decode("ascii")
        with store._lock, store.store_file_lock():
            data = store._load_store()
            data["pending"][req_id_exp]["expires_at"] = time.time() - 10.0
            store._save_store(data)
            codes_before = set(data.get("codes", {}).keys())

        st_exp_post, _, raw_exp_post = self._req(
            "POST", "/oauth/authorize",
            headers=dict(cookie_hdr, **{"Content-Type": "application/x-www-form-urlencoded"}),
            body=urllib.parse.urlencode({
                "csrf_token": csrf_exp,
                "client_id": cli["client_id"],
                "redirect_uri": "https://gemini.google.com/cb",
                "state": "st_ok",
                "code_challenge": chal,
                "code_challenge_method": "S256",
            }).encode("utf-8"),
        )
        self.assertEqual(st_exp_post, 400)
        self.assertEqual(json.loads(raw_exp_post)["error"], "invalid_request")
        with store._lock:
            self.assertEqual(set(store._load_store_readonly().get("codes", {}).keys()), codes_before)

        # Direct unit check of verify_pending_for_submit for one_click vs direct owner_code
        route = routing._resolve_target_resource("")
        self.assertIsNotNone(route)
        res_oc = consent_guard.verify_pending_for_submit(
            {"pending": {}},
            request_id="", csrf_token="unknown-token", one_click=True,
            client_id=cli["client_id"], redirect_uri="https://gemini.google.com/cb",
            challenge=chal, method="S256", norm_scope="mcp:read", route=route,
        )
        self.assertEqual(res_oc[0], None)
        self.assertEqual(res_oc[1], 400)
        self.assertIsNotNone(res_oc[2])

        res_owner = consent_guard.verify_pending_for_submit(
            {"pending": {}},
            request_id="", csrf_token="", one_click=False,
            client_id=cli["client_id"], redirect_uri="https://gemini.google.com/cb",
            challenge=chal, method="S256", norm_scope="mcp:read", route=route,
        )
        self.assertEqual(res_owner, (None, 0, None))

        # Direct owner_code POST without request_id remains preserved
        st_direct, hdrs_direct, _ = self._req(
            "POST", "/oauth/authorize",
            headers={"Host": "primary.example.com", "Content-Type": "application/x-www-form-urlencoded"},
            body=urllib.parse.urlencode({
                "client_id": cli["client_id"],
                "redirect_uri": "https://gemini.google.com/cb",
                "state": "st_ok",
                "code_challenge": chal,
                "code_challenge_method": "S256",
                "owner_code": self.owner_code,
            }).encode("utf-8"),
        )
        self.assertEqual(st_direct, 302)
        self.assertIn("code=", hdrs_direct.get("location", ""))

    # --- Issue 7: Client IP, global owner_code cap, Origin validation, async 503, slow-client timeout ---

    def test_issue7_client_ip_global_auth_cap_and_strict_origin(self) -> None:
        import email.message

        def _fake(hdrs, peer="127.0.0.1"):
            m = email.message.Message()
            for k, v in hdrs:
                m.add_header(k, v)
            return types.SimpleNamespace(headers=m, client_address=(peer, 12345))

        # Rightmost untrusted IP (skipping loopback hops and never trusting leftmost spoofed entry)
        h_xff = _fake([("X-Forwarded-For", "198.51.100.1, 203.0.113.55, 127.0.0.1")])
        self.assertEqual(security._client_ip(h_xff), "203.0.113.55")
        with mock.patch.object(config, "CLIENT_IP_HEADER", "X-Real-Chain"):
            h_custom = _fake([("X-Real-Chain", "198.51.100.9, 203.0.113.77")])
            self.assertEqual(security._client_ip(h_custom), "203.0.113.77")

        # Global owner_code rate cap across distinct IPs
        rate_limit.reset_rate_state()
        with mock.patch.object(config, "AUTH_FAIL_MAX", 5), mock.patch.object(config, "AUTH_FAIL_GLOBAL_MAX", 3):
            security._record_auth_fail("203.0.113.1")
            security._record_auth_fail("203.0.113.2")
            self.assertFalse(security._auth_rate_limited("203.0.113.3")[0])
            security._record_auth_fail("203.0.113.3")
            limited, retry = security._auth_rate_limited("203.0.113.99")
            self.assertTrue(limited)
            self.assertGreaterEqual(retry, 1)

        # Public Host rejects loopback Origin and cross-port Origin
        self.assertFalse(security._valid_authorize_origin(
            _fake([("Host", "primary.example.com"), ("Origin", "http://127.0.0.1:8020")])
        ))
        self.assertFalse(security._valid_authorize_origin(
            _fake([("Host", "primary.example.com"), ("Origin", "https://primary.example.com:8443")])
        ))
        self.assertTrue(security._valid_authorize_origin(
            _fake([("Host", "primary.example.com"), ("Origin", "https://primary.example.com")])
        ))
        # Opaque-origin POSTs (some browsers/webviews) are allowed to reach owner/CSRF checks;
        # GET with Origin: null stays rejected.
        f_post_null = _fake([("Host", "primary.example.com"), ("Origin", "null")])
        f_post_null.command = "POST"
        self.assertTrue(security._valid_authorize_origin(f_post_null))
        f_get_null = _fake([("Host", "primary.example.com"), ("Origin", "null")])
        f_get_null.command = "GET"
        self.assertFalse(security._valid_authorize_origin(f_get_null))
        # Loopback Host rejects cross-port loopback Origin, accepts matching-port loopback Origin
        self.assertFalse(security._valid_authorize_origin(
            _fake([("Host", "127.0.0.1:8020"), ("Origin", "http://127.0.0.1:9999")])
        ))
        self.assertTrue(security._valid_authorize_origin(
            _fake([("Host", "127.0.0.1:8020"), ("Origin", "http://127.0.0.1:8020")])
        ))

    def test_issue7_overload_503_nonblocking_and_slow_body_read_timeout(self) -> None:
        # 1. Overload dispatch returns immediately without stalling accept loop
        started = threading.Event()
        release = threading.Event()

        def _slow_send(req, **kwargs):
            started.set()
            release.wait(timeout=2.0)

        fake_srv = types.SimpleNamespace(shutdown_request=mock.Mock())
        sem = threading.BoundedSemaphore(2)
        with mock.patch.object(errors, "send_overload_503", side_effect=_slow_send):
            t0 = time.monotonic()
            errors.dispatch_overload_503(fake_srv, object(), sem)
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 0.2)
            self.assertTrue(started.wait(timeout=1.0))
            release.set()

        # 2. Slowloris body read returns 408 Request Timeout within BODY_READ_TIMEOUT
        with mock.patch.object(config, "BODY_READ_TIMEOUT", 0.25):
            with socket.create_connection(("127.0.0.1", self.port), timeout=3) as s:
                s.settimeout(3.0)
                s.sendall(
                    f"POST /mcp HTTP/1.1\r\n"
                    f"Host: primary.example.com\r\n"
                    f"Authorization: Bearer {self.master_bearer}\r\n"
                    f"Content-Length: 100\r\n"
                    f"Connection: close\r\n\r\n"
                    f"{{\"partial\":".encode("ascii")
                )
                raw = b""
                while True:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    raw += chunk
        self.assertIn(b"408", raw.splitlines()[0])
        self.assertIn(b"request_timeout", raw)

    # --- Issue 8: Unified browser/GUI approval state, consent polling, auto-restore, configurable caps ---

    def test_consent_page_polls_status_and_gui_browser_approval_is_idempotent(self) -> None:
        cli = self._dcr()
        verifier = "wave12a_unified_verifier_0123456789abcdef"
        chal = _s256(verifier)
        params = {
            "response_type": "code",
            "client_id": cli["client_id"],
            "redirect_uri": "https://gemini.google.com/cb",
            "scope": "mcp:read mcp:write",
            "code_challenge": chal,
            "code_challenge_method": "S256",
            "state": "st_unified",
        }
        st, hdrs, raw_page = self._req(
            "GET", "/oauth/authorize?" + urllib.parse.urlencode(params),
            headers={"Host": "primary.example.com"},
        )
        self.assertEqual(st, 200, raw_page)
        page = raw_page.decode("utf-8")
        csp = hdrs.get("content-security-policy", "")
        self.assertIn("connect-src 'self'", csp)
        m_nonce = re.search(r"script-src 'nonce-([^']+)'", csp)
        self.assertIsNotNone(m_nonce, csp)
        self.assertIn(f'<script nonce="{m_nonce.group(1)}">', page)
        self.assertIn("/oauth/authorize/status?id=", page)
        self.assertIn('id="covenant-status"', page)
        req_id = re.search(r'name="request_id"\s+value="([^"]+)"', page).group(1)
        csrf = re.search(r'name="csrf_token"\s+value="([^"]+)"', page).group(1)
        self.assertIn(f"var reqId = \"{req_id}\";", page)

        with store._lock:
            codes_before = set(store._load_store_readonly().get("codes", {}).keys())

        # Admin GUI approves first; browser consent page will see approved via polling.
        st_appr, _, body_appr = self._req(
            "POST", f"/internal/oauth/pending/{req_id}/approve",
            headers=self._internal_headers(),
        )
        self.assertEqual(st_appr, 200, body_appr)
        redirect_url = json.loads(body_appr)["redirect_url"]
        st_stat, _, body_stat = self._req("GET", f"/oauth/authorize/status?id={req_id}")
        self.assertEqual(st_stat, 200)
        self.assertEqual(json.loads(body_stat), {"status": "approved", "redirect_url": redirect_url})
        with store._lock:
            rec_admin = store._load_store_readonly()["pending"][req_id]
        self.assertEqual(rec_admin.get("decided_via"), "admin")
        self.assertIsInstance(rec_admin.get("decided_at"), float)
        with store._lock:
            codes_after_admin = set(store._load_store_readonly().get("codes", {}).keys())
        self.assertEqual(len(codes_after_admin - codes_before), 1)

        # Browser button submitted after GUI approval must replay the same redirect (302), not 409.
        form = {
            "request_id": req_id, "csrf_token": csrf,
            "client_id": cli["client_id"], "redirect_uri": "https://gemini.google.com/cb",
            "state": "st_unified", "scope": "mcp:read mcp:write",
            "code_challenge": chal, "code_challenge_method": "S256",
            "resource": "https://primary.example.com/mcp", "owner_code": self.owner_code,
        }
        st_replay, hdrs_replay, body_replay = self._req(
            "POST", "/oauth/authorize",
            headers={"Host": "primary.example.com", "Content-Type": "application/x-www-form-urlencoded"},
            body=urllib.parse.urlencode(form).encode("utf-8"),
        )
        self.assertEqual(st_replay, 302, body_replay)
        self.assertEqual(hdrs_replay.get("location"), redirect_url)
        with store._lock:
            data_after = store._load_store_readonly()
            codes_after_replay = set(data_after.get("codes", {}).keys())
            rec_after = data_after["pending"][req_id]
        self.assertEqual(codes_after_replay, codes_after_admin)
        self.assertEqual(rec_after.get("decided_via"), "admin")

        # The replayed redirect URL still exchanges for a working token.
        code = urllib.parse.parse_qs(urllib.parse.urlsplit(redirect_url).query)["code"][0]
        tok_form = {
            "grant_type": "authorization_code", "code": code,
            "redirect_uri": "https://gemini.google.com/cb", "client_id": cli["client_id"],
            "client_secret": cli["client_secret"], "code_verifier": verifier,
        }
        st_tok, _, raw_tok = self._req(
            "POST", "/oauth/token",
            headers={"Host": "primary.example.com", "Content-Type": "application/x-www-form-urlencoded"},
            body=urllib.parse.urlencode(tok_form).encode("utf-8"),
        )
        self.assertEqual(st_tok, 200, raw_tok)
        self.assertIn("access_token", json.loads(raw_tok))

        # Browser-first approval records its own decision source.
        st_g2, _, page2 = self._req(
            "GET", "/oauth/authorize?" + urllib.parse.urlencode(params),
            headers={"Host": "primary.example.com"},
        )
        self.assertEqual(st_g2, 200)
        html2 = page2.decode("utf-8")
        req2 = re.search(r'name="request_id"\s+value="([^"]+)"', html2).group(1)
        form2 = dict(form, request_id=req2)
        st_b2, hdrs_b2, _ = self._req(
            "POST", "/oauth/authorize",
            headers={"Host": "primary.example.com", "Content-Type": "application/x-www-form-urlencoded"},
            body=urllib.parse.urlencode(form2).encode("utf-8"),
        )
        self.assertEqual(st_b2, 302)
        self.assertIn("code=", hdrs_b2.get("location", ""))
        with store._lock:
            rec_browser = store._load_store_readonly()["pending"][req2]
        self.assertEqual(rec_browser.get("decided_via"), "browser_owner_code")
        self.assertIsInstance(rec_browser.get("decided_at"), float)

    def test_null_origin_authorize_post_still_requires_owner_approval(self) -> None:
        cli = self._dcr()
        verifier = "wave12a_null_origin_verifier_0123456789"
        chal = _s256(verifier)
        params = {
            "response_type": "code",
            "client_id": cli["client_id"],
            "redirect_uri": "https://gemini.google.com/cb",
            "scope": "mcp:read mcp:write",
            "code_challenge": chal,
            "code_challenge_method": "S256",
            "state": "st_null_origin",
        }
        st, _, page = self._req(
            "GET", "/oauth/authorize?" + urllib.parse.urlencode(params),
            headers={"Host": "primary.example.com"},
        )
        self.assertEqual(st, 200)
        html = page.decode("utf-8")
        req_id = re.search(r'name="request_id"\s+value="([^"]+)"', html).group(1)
        csrf = re.search(r'name="csrf_token"\s+value="([^"]+)"', html).group(1)
        form = {
            "request_id": req_id, "csrf_token": csrf,
            "client_id": cli["client_id"], "redirect_uri": "https://gemini.google.com/cb",
            "state": "st_null_origin", "scope": "mcp:read mcp:write",
            "code_challenge": chal, "code_challenge_method": "S256",
            "resource": "https://primary.example.com/mcp", "owner_code": "wrong",
        }
        st_bad, _, raw_bad = self._req(
            "POST", "/oauth/authorize",
            headers={"Host": "primary.example.com", "Origin": "null",
                     "Content-Type": "application/x-www-form-urlencoded"},
            body=urllib.parse.urlencode(form).encode("utf-8"),
        )
        self.assertEqual(st_bad, 403)
        self.assertEqual(json.loads(raw_bad).get("error"), "access_denied")
        form["owner_code"] = self.owner_code
        st_ok, hdrs_ok, _ = self._req(
            "POST", "/oauth/authorize",
            headers={"Host": "primary.example.com", "Origin": "null",
                     "Content-Type": "application/x-www-form-urlencoded"},
            body=urllib.parse.urlencode(form).encode("utf-8"),
        )
        self.assertEqual(st_ok, 302)
        self.assertIn("code=", hdrs_ok.get("location", ""))


    def test_unknown_cached_client_auto_restores_and_fallback_hints_reregistration(self) -> None:
        verifier = "wave12a_restore_verifier_0123456789abcdef"
        chal = _s256(verifier)
        unknown_cid = "mcp_cli_AutoRestoreProbe123"
        params = {
            "response_type": "code",
            "client_id": unknown_cid,
            "redirect_uri": "https://gemini.google.com/cb",
            "scope": "mcp:read mcp:write",
            "code_challenge": chal,
            "code_challenge_method": "S256",
            "state": "st_restore",
        }
        st, _, raw_page = self._req(
            "GET", "/oauth/authorize?" + urllib.parse.urlencode(params),
            headers={"Host": "primary.example.com"},
        )
        self.assertEqual(st, 200, raw_page)
        page = raw_page.decode("utf-8")
        self.assertIn(unknown_cid, page)
        self.assertIn("Restored MCP client", page)
        with store._lock:
            restored = store._load_store_readonly()["clients"].get(unknown_cid)
        self.assertIsNotNone(restored)
        assert restored is not None
        self.assertEqual(restored.get("secret"), "")
        self.assertEqual(restored.get("auth_method"), "client_secret_post")
        self.assertEqual(restored.get("redirect_uris"), ["https://gemini.google.com/cb"])
        req_id = re.search(r'name="request_id"\s+value="([^"]+)"', page).group(1)
        st_appr, _, body_appr = self._req(
            "POST", f"/internal/oauth/pending/{req_id}/approve",
            headers=self._internal_headers(),
        )
        self.assertEqual(st_appr, 200, body_appr)
        redirect_url = json.loads(body_appr)["redirect_url"]
        code = urllib.parse.parse_qs(urllib.parse.urlsplit(redirect_url).query)["code"][0]
        tok_form = {
            "grant_type": "authorization_code", "code": code,
            "redirect_uri": "https://gemini.google.com/cb",
            "client_id": unknown_cid, "code_verifier": verifier,
        }
        st_tok, _, raw_tok = self._req(
            "POST", "/oauth/token",
            headers={"Host": "primary.example.com", "Content-Type": "application/x-www-form-urlencoded"},
            body=urllib.parse.urlencode(tok_form).encode("utf-8"),
        )
        self.assertEqual(st_tok, 200, raw_tok)
        self.assertIn("access_token", json.loads(raw_tok))

        # Invalid redirect syntax, missing PKCE, or malformed cached id must not auto-register.
        for bad_cid, bad_redir, bad_chal in (
            ("mcp_cli_UnknownBadUrl999", "http://untrusted.example.com/cb", chal),
            ("mcp_cli_UnknownNoPkce999", "https://gemini.google.com/cb", ""),
            ("not_a_client_id", "https://gemini.google.com/cb", chal),
        ):
            q = dict(params, client_id=bad_cid, redirect_uri=bad_redir, code_challenge=bad_chal)
            st_bad, _, raw_bad = self._req(
                "GET", "/oauth/authorize?" + urllib.parse.urlencode(q),
                headers={"Host": "primary.example.com"},
            )
            self.assertEqual(st_bad, 400, (bad_cid, raw_bad))
            obj = json.loads(raw_bad)
            self.assertEqual(obj.get("error"), "invalid_client")
            self.assertTrue(obj.get("reregister_required"))
            self.assertTrue(str(obj.get("registration_endpoint", "")).endswith("/oauth/register"))
            self.assertIn("/oauth/register", str(obj.get("hint", "")))
            with store._lock:
                self.assertNotIn(bad_cid, store._load_store_readonly()["clients"])

    def test_authorize_state_and_query_caps_are_configurable_and_reject_with_log(self) -> None:
        cli = self._dcr()
        chal = _s256("wave12a_cap_verifier_0123456789abcdef")
        args = dict(
            client_id=cli["client_id"],
            redirect_uri="https://gemini.google.com/cb",
            raw_scope="mcp:read mcp:write",
            challenge=chal,
            method="S256",
            rtype="code",
            resource="https://primary.example.com/mcp",
        )
        with mock.patch.object(config, "AUTHORIZE_MAX_STATE_LEN", 200):
            self.assertFalse(consent_guard.validate_authorize_query_lengths(
                "state=" + "x" * 300, state="x" * 300, **args
            ))
        with mock.patch.object(config, "AUTHORIZE_MAX_STATE_LEN", 5000):
            self.assertTrue(consent_guard.validate_authorize_query_lengths(
                "state=" + "x" * 4500, state="x" * 4500, **args
            ))
        with mock.patch.object(config, "AUTHORIZE_MAX_QUERY_LEN", 100):
            self.assertFalse(consent_guard.validate_authorize_query_lengths(
                "q=" + "x" * 150, state="s", **args
            ))

        # Endpoint enforces the configured cap and records a length-only rejection log.
        qs = urllib.parse.urlencode({
            "response_type": "code",
            "client_id": cli["client_id"],
            "redirect_uri": "https://gemini.google.com/cb",
            "scope": "mcp:read mcp:write",
            "code_challenge": chal,
            "code_challenge_method": "S256",
            "resource": "https://primary.example.com/mcp",
            "state": "s" * 800,
        })
        with mock.patch.object(config, "AUTHORIZE_MAX_STATE_LEN", 300):
            st, _, raw = self._req(
                "GET", f"/oauth/authorize?{qs}",
                headers={"Host": "primary.example.com"},
            )
        self.assertEqual(st, 400)
        self.assertEqual(json.loads(raw).get("error"), "invalid_request")
        entries = security._get_log_entries(after=0, limit=500).get("entries", [])
        msgs = [str(e.get("message", "")) for e in entries]
        self.assertTrue(any("authorize query rejected: length cap exceeded" in m and "state_len=800" in m for m in msgs), msgs[-10:])


if __name__ == "__main__":
    unittest.main()
