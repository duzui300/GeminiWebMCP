#!/usr/bin/env python3
"""Wave 7B unit and integration tests for proxy subdomain routing, error contracts, and MCP logging."""

import base64
import gzip
import hashlib
import http.client
import importlib
import json
import os
import pathlib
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

from proxy import config, errors, log_summary, origin, routing, security  # noqa: E402


def _s256(verifier: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")


class _StubUpstreamHandler(BaseHTTPRequestHandler):
    requests_seen = []

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or "0")
        body = self.rfile.read(n) if n > 0 else b""
        self.requests_seen.append((self.command, self.path, body))
        resp = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"path": self.path}}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(resp)))
        self.end_headers()
        self.wfile.write(resp)

    def do_GET(self):
        self.requests_seen.append((self.command, self.path, b""))
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):
        pass


class _MockSpec:
    def __init__(self, server_id, scopes=("mcp:read", "mcp:write"), enabled=True, host_alias=None):
        self.id = server_id
        self.enabled = enabled
        self.host_alias = host_alias
        self.auth = types.SimpleNamespace(scopes=tuple(scopes))
        self.synthetic = False


class _MockBundle:
    def __init__(self, bundle_id, servers, scopes=None, enabled=True, host_alias=None):
        self.id = bundle_id
        self.servers = tuple(servers)
        self.scopes = tuple(scopes) if scopes is not None else ()
        self.enabled = enabled
        self.host_alias = host_alias


class _MockSnapshot:
    def __init__(self, specs, default_server="alpha", bundles=None, aggregate_mode=None):
        self.servers = {s.id: s for s in specs}
        self.default_server = default_server
        self.synthetic = False
        self.bundles = bundles or {}
        self.aggregate_mode = aggregate_mode

    def get_server(self, server_id, *, enabled_only=False):
        spec = self.servers.get(server_id)
        if spec is None or (enabled_only and not spec.enabled):
            return None
        return spec

    def get_default_server(self):
        return self.servers[self.default_server]

    def list_enabled_servers(self):
        return tuple(s for s in self.servers.values() if s.enabled)


class Wave7BProxyTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmpdir.cleanup)

        _StubUpstreamHandler.requests_seen = []
        self.upstream = HTTPServer(("127.0.0.1", 0), _StubUpstreamHandler)
        self.upstream_port = self.upstream.server_address[1]
        threading.Thread(target=self.upstream.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        self.addCleanup(lambda: (self.upstream.shutdown(), self.upstream.server_close()))

        self.master_bearer = "master_wave7b_secret_0123456789"
        self.owner_code = "owner_wave7b_secret_0123456789"
        self.cookie_secret = "cookie_wave7b_secret_0123456789"
        self.bridge_token = "bridge_wave7b_secret_0123456789"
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
                _MockSpec("alpha", scopes=("mcp:read", "mcp:write")),
                _MockSpec("desktop_commander", scopes=("mcp:read",), host_alias="desktop-commander"),
                _MockSpec("disabled_srv", scopes=("mcp:read",), enabled=False),
            ],
            default_server="alpha",
            bundles={
                "devpack": _MockBundle("devpack", servers=("alpha", "desktop_commander"), host_alias="dev-pack"),
                "emptybundle": _MockBundle("emptybundle", servers=("disabled_srv",)),
            },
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

    def _restore_env(self):
        os.environ.clear()
        os.environ.update(self._orig_env)
        config.reload_config()

    def _req(self, method, path, headers=None, body=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            hdrs = dict(headers or {})
            conn.request(method, path, body=body, headers=hdrs)
            resp = conn.getresponse()
            data = resp.read()
            resp_hdrs = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, resp_hdrs, data
        finally:
            conn.close()

    def _raw_http(self, raw_bytes):
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as s:
            s.sendall(raw_bytes)
            chunks = []
            while True:
                part = s.recv(4096)
                if not part:
                    break
                chunks.append(part)
        return b"".join(chunks)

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
                "client_name": "wave7b-client",
                "redirect_uris": ["https://gemini.google.com/cb"],
            }).encode("utf-8"),
        )
        self.assertEqual(st, 201, raw)
        return json.loads(raw)

    # --- 1. Subdomain Host routing, host_alias, bundles, aggregate mode & OAuth isolation ---

    def test_subdomain_routing_host_alias_and_per_origin_metadata(self):
        # Direct subdomain via Host header -> alpha
        st, hdrs, raw = self._req("GET", "/.well-known/oauth-authorization-server", headers={"Host": "alpha.mcp.example.com"})
        self.assertEqual(st, 200)
        meta = json.loads(raw)
        self.assertEqual(meta["issuer"], "https://alpha.mcp.example.com")
        self.assertEqual(meta["authorization_endpoint"], "https://alpha.mcp.example.com/oauth/authorize")
        self.assertEqual(meta["token_endpoint"], "https://alpha.mcp.example.com/oauth/token")
        self.assertEqual(meta["scopes_supported"], ["mcp:read", "mcp:write"])

        # Subdomain via host_alias + trusted loopback X-Forwarded-Host -> desktop_commander (read-only scope)
        st, _, raw = self._req(
            "GET", "/.well-known/oauth-authorization-server",
            headers={"X-Forwarded-Host": "desktop-commander.mcp.example.com"},
        )
        self.assertEqual(st, 200)
        dc_meta = json.loads(raw)
        self.assertEqual(dc_meta["issuer"], "https://desktop-commander.mcp.example.com")
        self.assertEqual(dc_meta["scopes_supported"], ["mcp:read"])

        # RFC 9728 protected-resource metadata anchored to subdomain
        st, _, raw = self._req(
            "GET", "/.well-known/oauth-protected-resource",
            headers={"Host": "desktop-commander.mcp.example.com"},
        )
        self.assertEqual(st, 200)
        pr = json.loads(raw)
        self.assertEqual(pr["resource"], "https://desktop-commander.mcp.example.com/mcp")
        self.assertEqual(pr["authorization_servers"], ["https://desktop-commander.mcp.example.com"])
        self.assertEqual(pr["scopes_supported"], ["mcp:read"])

        # Cross-server /mcp/<other_id> returns 404 JSON-RPC on subdomain
        st, _, raw = self._req(
            "POST", "/mcp/alpha",
            headers={"Host": "desktop-commander.mcp.example.com", "Authorization": f"Bearer {self.master_bearer}"},
            body=b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
        )
        self.assertEqual(st, 404)
        err = json.loads(raw)["error"]
        self.assertEqual(err["code"], errors.JSONRPC_NOT_FOUND)
        self.assertEqual(err["data"]["reason"], "cross_server_not_allowed")

        # Valid subdomain /mcp routes to /mcp/desktop_commander upstream
        st, _, raw = self._req(
            "POST", "/mcp",
            headers={"Host": "desktop-commander.mcp.example.com", "Authorization": f"Bearer {self.master_bearer}"},
            body=b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
        )
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(raw)["result"]["path"], "/mcp/desktop_commander")

    def test_host_and_forwarded_host_rejection_cases(self):
        # Duplicate Host -> 403 forbidden_host
        raw = self._raw_http(
            b"GET /healthz HTTP/1.1\r\nHost: alpha.mcp.example.com\r\nHost: alpha.mcp.example.com\r\nConnection: close\r\n\r\n"
        )
        self.assertIn(b"403", raw.splitlines()[0])
        self.assertIn(b"forbidden_host", raw)

        # Duplicate X-Forwarded-Host -> 403
        raw2 = self._raw_http(
            f"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\n"
            "X-Forwarded-Host: alpha.mcp.example.com\r\n"
            "X-Forwarded-Host: alpha.mcp.example.com\r\nConnection: close\r\n\r\n".encode()
        )
        self.assertIn(b"403", raw2.splitlines()[0])

        # Valid explicit :port on X-Forwarded-Host is stripped cleanly and accepted (200)
        st_port, _, _ = self._req("GET", "/healthz", headers={"X-Forwarded-Host": "alpha.mcp.example.com:443"})
        self.assertEqual(st_port, 200)

        # Comma-separated, invalid port, userinfo, nested subdomain, disabled server, unknown label -> all 403
        bad_xfh_values = [
            "alpha.mcp.example.com, primary.example.com",
            "alpha.mcp.example.com:99999",
            "user@alpha.mcp.example.com",
            "a.b.mcp.example.com",
            "disabled_srv.mcp.example.com",
            "unknown.mcp.example.com",
        ]
        for bad in bad_xfh_values:
            st, _, body = self._req("GET", "/healthz", headers={"X-Forwarded-Host": bad})
            self.assertEqual(st, 403, f"expected 403 for X-Forwarded-Host={bad!r}")
            self.assertEqual(json.loads(body)["error"], "forbidden_host")

        # When MCP_TRUST_FORWARDED_HOST=0, X-Forwarded-Host is ignored
        with mock.patch.object(config, "TRUST_FORWARDED_HOST", False):
            st, _, body = self._req(
                "GET", "/.well-known/oauth-authorization-server",
                headers={"X-Forwarded-Host": "alpha.mcp.example.com"},
            )
            self.assertEqual(st, 200)
            self.assertEqual(json.loads(body)["issuer"], "https://primary.example.com")

            st_bad, _, _ = self._req(
                "GET", "/healthz",
                headers={"Host": "evil.example.com", "X-Forwarded-Host": "alpha.mcp.example.com"},
            )
            self.assertEqual(st_bad, 403)

    def test_internal_routes_reject_subdomain_and_forwarded_host_with_404(self):
        st1, _, _ = self._req("GET", "/internal/logs", headers=self._internal_headers({"Host": "alpha.mcp.example.com"}))
        self.assertEqual(st1, 404)
        st2, _, _ = self._req("GET", "/internal/logs", headers=self._internal_headers({"X-Forwarded-Host": "alpha.mcp.example.com"}))
        self.assertEqual(st2, 404)
        st3, _, _ = self._req("OPTIONS", "/internal/logs", headers=self._internal_headers({"Host": "alpha.mcp.example.com"}))
        self.assertEqual(st3, 404)

    def test_subdomain_oauth_full_flow_isolation_and_internal_approve(self):
        cli = self._dcr(host_headers={"Host": "alpha.mcp.example.com"})
        verifier = "wave7b_subdomain_verifier_0123456789abcdef"
        chal = _s256(verifier)

        # GET /oauth/authorize on alpha subdomain (empty resource defaults to https://alpha.mcp.example.com/mcp)
        qs = urllib.parse.urlencode({
            "response_type": "code",
            "client_id": cli["client_id"],
            "redirect_uri": "https://gemini.google.com/cb",
            "code_challenge": chal,
            "code_challenge_method": "S256",
            "state": "st_sub",
        })
        st, _, html_body = self._req("GET", f"/oauth/authorize?{qs}", headers={"Host": "alpha.mcp.example.com"})
        self.assertEqual(st, 200)
        self.assertIn(b"https://alpha.mcp.example.com/mcp", html_body)

        # Cross-origin resource on /oauth/authorize rejected with 400 invalid_target
        qs_bad = urllib.parse.urlencode({
            "response_type": "code",
            "client_id": cli["client_id"],
            "redirect_uri": "https://gemini.google.com/cb",
            "code_challenge": chal,
            "code_challenge_method": "S256",
            "resource": "https://primary.example.com/mcp/alpha",
        })
        st_bad, _, raw_bad = self._req("GET", f"/oauth/authorize?{qs_bad}", headers={"Host": "alpha.mcp.example.com"})
        self.assertEqual(st_bad, 400)
        self.assertEqual(json.loads(raw_bad)["error"], "invalid_target")

        # Approve via loopback /internal/oauth/pending/<id>/approve (validates stored subdomain resource)
        st_state, _, raw_state = self._req("GET", "/internal/oauth/state", headers=self._internal_headers())
        self.assertEqual(st_state, 200)
        pending = json.loads(raw_state)["pending"]
        req_id = pending[0]["request_id"]
        self.assertEqual(pending[0]["resource"], "https://alpha.mcp.example.com/mcp")

        st_app, _, raw_app = self._req(
            "POST", f"/internal/oauth/pending/{req_id}/approve",
            headers=self._internal_headers(),
        )
        self.assertEqual(st_app, 200, raw_app)
        redir_url = json.loads(raw_app)["redirect_url"]
        code = urllib.parse.parse_qs(urllib.parse.urlsplit(redir_url).query)["code"][0]

        # Exchanging code on WRONG origin (primary host) fails with 400 invalid_target
        tok_form = urllib.parse.urlencode({
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "https://gemini.google.com/cb",
            "client_id": cli["client_id"],
            "client_secret": cli["client_secret"],
            "code_verifier": verifier,
        }).encode("utf-8")
        st_wrong_host, _, raw_wh = self._req(
            "POST", "/oauth/token",
            headers={"Host": "primary.example.com", "Content-Type": "application/x-www-form-urlencoded"},
            body=tok_form,
        )
        self.assertEqual(st_wrong_host, 400)
        self.assertEqual(json.loads(raw_wh)["error"], "invalid_target")

        # Exchanging code on matching subdomain succeeds
        st_tok, _, raw_tok = self._req(
            "POST", "/oauth/token",
            headers={"Host": "alpha.mcp.example.com", "Content-Type": "application/x-www-form-urlencoded"},
            body=tok_form,
        )
        self.assertEqual(st_tok, 200, raw_tok)
        toks = json.loads(raw_tok)
        at = toks["access_token"]
        rt = toks["refresh_token"]

        # Token works on alpha.mcp.example.com/mcp
        st_ok, _, _ = self._req(
            "POST", "/mcp",
            headers={"Host": "alpha.mcp.example.com", "Authorization": f"Bearer {at}"},
            body=b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
        )
        self.assertEqual(st_ok, 200)

        # Same token fails on desktop-commander.mcp.example.com/mcp AND primary.example.com/mcp/alpha with wrong_resource
        for host, path in (("desktop-commander.mcp.example.com", "/mcp"), ("primary.example.com", "/mcp/alpha")):
            st_iso, hdrs_iso, raw_iso = self._req(
                "POST", path,
                headers={"Host": host, "Authorization": f"Bearer {at}"},
                body=b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
            )
            self.assertEqual(st_iso, 401)
            err_iso = json.loads(raw_iso)["error"]
            self.assertEqual(err_iso["code"], -32003)
            self.assertEqual(err_iso["data"]["reason"], "wrong_resource")
            self.assertIn(f"https://{host}/", hdrs_iso.get("www-authenticate", ""))

        # Refresh token also fails on wrong origin
        ref_form = urllib.parse.urlencode({
            "grant_type": "refresh_token",
            "refresh_token": rt,
            "client_id": cli["client_id"],
            "client_secret": cli["client_secret"],
        }).encode("utf-8")
        st_ref_bad, _, raw_rb = self._req(
            "POST", "/oauth/token",
            headers={"Host": "primary.example.com", "Content-Type": "application/x-www-form-urlencoded"},
            body=ref_form,
        )
        self.assertEqual(st_ref_bad, 400)
        self.assertEqual(json.loads(raw_rb)["error"], "invalid_target")

        # Owner cookie on POST /oauth/authorize is host-only (no Domain= attribute)
        post_form = urllib.parse.urlencode({
            "client_id": cli["client_id"],
            "redirect_uri": "https://gemini.google.com/cb",
            "code_challenge": chal,
            "code_challenge_method": "S256",
            "owner_code": self.owner_code,
        }).encode("utf-8")
        st_post, hdrs_post, _ = self._req(
            "POST", "/oauth/authorize",
            headers={"Host": "alpha.mcp.example.com", "Content-Type": "application/x-www-form-urlencoded"},
            body=post_form,
        )
        self.assertEqual(st_post, 302)
        self.assertNotIn("domain=", hdrs_post.get("set-cookie", "").lower())

    def test_virtual_bundles_and_aggregate_mode_routing(self):
        # Primary host /mcp/<bundle_id> routes to bundle with unioned member scopes
        st, _, raw = self._req(
            "GET", "/.well-known/oauth-protected-resource/mcp/devpack",
            headers={"Host": "primary.example.com"},
        )
        self.assertEqual(st, 200)
        pr = json.loads(raw)
        self.assertEqual(pr["resource"], "https://primary.example.com/mcp/devpack")
        self.assertEqual(pr["scopes_supported"], ["mcp:read", "mcp:write"])

        # Subdomain bundle via host_alias (dev-pack.mcp.example.com)
        st, _, raw = self._req(
            "POST", "/mcp",
            headers={"Host": "dev-pack.mcp.example.com", "Authorization": f"Bearer {self.master_bearer}"},
            body=b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
        )
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(raw)["result"]["path"], "/mcp/devpack")

        # Bundle with no enabled members returns 404 disabled_server on primary host
        st_dis, _, raw_dis = self._req(
            "POST", "/mcp/emptybundle",
            headers={"Host": "primary.example.com", "Authorization": f"Bearer {self.master_bearer}"},
            body=b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
        )
        self.assertEqual(st_dis, 404)
        self.assertEqual(json.loads(raw_dis)["error"]["data"]["reason"], "disabled_server")

        # Aggregate mode active + >=2 enabled servers -> /mcp forwards directly as /mcp
        with mock.patch.object(config, "AGGREGATE_MODE", "aggregate"):
            st_agg, _, raw_agg = self._req(
                "POST", "/mcp",
                headers={"Host": "primary.example.com", "Authorization": f"Bearer {self.master_bearer}"},
                body=b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
            )
            self.assertEqual(st_agg, 200)
            self.assertEqual(json.loads(raw_agg)["result"]["path"], "/mcp")

    # --- 2. Unified HTTP & MCP Error Recovery Contracts ---

    def test_mcp_error_contracts_401_reasons_404_reasons_405_and_send_error_json(self):
        # 401 missing_token -> -32003
        st, _, raw = self._req("POST", "/mcp", body=b'{"jsonrpc":"2.0","id":1,"method":"ping"}')
        self.assertEqual(st, 401)
        err = json.loads(raw)["error"]
        self.assertEqual(err["code"], -32003)
        self.assertEqual(err["data"]["reason"], "missing_token")
        self.assertTrue(err["data"]["retryable"])
        self.assertIn("hint", err["data"])

        # 401 invalid_token -> -32003
        st, _, raw = self._req(
            "POST", "/mcp",
            headers={"Authorization": "Bearer mcp_at_nonexistent_token"},
            body=b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
        )
        self.assertEqual(st, 401)
        self.assertEqual(json.loads(raw)["error"]["data"]["reason"], "invalid_token")
        self.assertNotIn("mcp_at_nonexistent_token", raw.decode("utf-8"))

        # 401 token_expired -> -32003
        with self.server_mod._lock:
            data = self.server_mod._load_store()
            data["access"]["mcp_at_expired_test"] = {
                "client_id": "cli_exp",
                "scope": "mcp:read",
                "resource": "https://primary.example.com/mcp",
                "exp": time.time() - 10,
            }
            self.server_mod._save_store(data)
        st, _, raw = self._req(
            "POST", "/mcp",
            headers={"Authorization": "Bearer mcp_at_expired_test"},
            body=b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
        )
        self.assertEqual(st, 401)
        self.assertEqual(json.loads(raw)["error"]["data"]["reason"], "token_expired")

        # 404 invalid_server_id, unknown_server, disabled_server
        for path, expected_reason in (
            ("/mcp/BAD!ID", "invalid_server_id"),
            ("/mcp/nonexistent", "unknown_server"),
            ("/mcp/disabled_srv", "disabled_server"),
        ):
            st, _, raw = self._req(
                "POST", path,
                headers={"Authorization": f"Bearer {self.master_bearer}"},
                body=b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
            )
            self.assertEqual(st, 404, path)
            err = json.loads(raw)["error"]
            self.assertEqual(err["code"], errors.JSONRPC_NOT_FOUND)
            self.assertEqual(err["data"]["reason"], expected_reason)
            self.assertIn("hint", err["data"])

        # 405 on /mcp returns JSON-RPC 2.0 envelope
        st, _, raw = self._req(
            "PUT", "/mcp",
            headers={"Authorization": f"Bearer {self.master_bearer}"},
        )
        self.assertEqual(st, 405)
        self.assertEqual(json.loads(raw)["error"]["data"]["reason"], "method_not_allowed")

        # Unhandled HTTP verb (TRACE) triggers Handler.send_error -> JSON (not HTML)
        st, hdrs, raw = self._req("TRACE", "/healthz")
        self.assertEqual(st, 501)
        self.assertEqual(hdrs.get("content-type"), "application/json")
        parsed = json.loads(raw)
        self.assertIn("error", parsed)
        self.assertIn("error_description", parsed)
        self.assertIn("hint", parsed)

    # --- 3. Proxy Log Ring MCP Summaries & Value-Scoped Redaction ---

    def test_mcp_log_summary_value_scoped_redaction_and_client_ip(self):
        st0, _, raw0 = self._req("GET", "/internal/logs?after=0&limit=500", headers=self._internal_headers())
        self.assertEqual(st0, 200)
        start_seq = json.loads(raw0)["next_seq"]

        # Safe tool name containing 'secret' and 'token' must stay visible while arguments are NEVER logged
        sess_id = "session-wave7b-correlation-id"
        expected_sid = log_summary.hash_session_id(sess_id)
        payload = json.dumps({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "get_secret_token_status",
                "arguments": {"api_key": "DO_NOT_LOG_THIS_ARG_VALUE"},
            },
        }).encode("utf-8")
        st, _, _ = self._req(
            "POST", "/mcp/alpha",
            headers={
                "Authorization": f"Bearer {self.master_bearer}",
                "Content-Type": "application/json",
                "Mcp-Session-Id": sess_id,
                "X-Forwarded-For": "203.0.113.42",
            },
            body=payload,
        )
        self.assertEqual(st, 200)

        # Compressed body -> method=unknown
        gz_body = gzip.compress(b'{"jsonrpc":"2.0","id":11,"method":"ping"}')
        st_gz, _, _ = self._req(
            "POST", "/mcp/alpha",
            headers={
                "Authorization": f"Bearer {self.master_bearer}",
                "Content-Type": "application/json",
                "Content-Encoding": "gzip",
            },
            body=gz_body,
        )
        self.assertEqual(st_gz, 200)

        # Batch summary + 96-char truncation unit check
        long_tool = "t" * 150
        batch_summary = log_summary.summarize_jsonrpc_body(
            json.dumps([
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": long_tool, "arguments": {"x": 1}}},
                {"jsonrpc": "2.0", "id": 2, "method": "ping"},
            ]).encode("utf-8")
        )
        self.assertEqual(batch_summary["batch"], 2)
        self.assertEqual(batch_summary["method"], "tools/call")
        self.assertEqual(len(batch_summary["tool"]), 96)

        st_logs, _, raw_logs = self._req(
            "GET", f"/internal/logs?after={start_seq}&limit=50",
            headers=self._internal_headers(),
        )
        self.assertEqual(st_logs, 200)
        msgs = [e["message"] for e in json.loads(raw_logs)["entries"]]
        joined = "\n".join(msgs)

        # MCP summary present with hashed sid, tool name with 'secret'/'token' intact, and NO arguments
        self.assertIn("server=alpha", joined)
        self.assertIn("client=master", joined)
        self.assertIn(f"sid={expected_sid}", joined)
        self.assertIn("method=tools/call", joined)
        self.assertIn("tool=get_secret_token_status", joined)
        self.assertIn("status=200", joined)
        self.assertNotIn("DO_NOT_LOG_THIS_ARG_VALUE", joined)
        self.assertNotIn(sess_id, joined)
        # Compressed body logged as method=unknown
        self.assertIn("method=unknown", joined)
        # Handler.log_message recorded forwarded client IP from _client_ip
        self.assertIn("203.0.113.42", joined)

    def test_send_overload_503_half_closes_and_drains_unread_request(self):
        events = []

        class _FakeSock:
            def __init__(self, chunks):
                self._chunks = list(chunks)
                self.sent = b""

            def settimeout(self, timeout):
                events.append(("timeout", timeout))

            def sendall(self, data):
                self.sent += data
                events.append(("sendall", len(data)))

            def shutdown(self, how):
                events.append(("shutdown", how))

            def recv(self, bufsize):
                events.append(("recv", bufsize))
                return self._chunks.pop(0) if self._chunks else b""

        sock = _FakeSock([b"GET / HTTP/1.1\r\nHost: x\r\n\r\n", b""])
        errors.send_overload_503(sock, retry_after=7, drain_timeout=0.2)

        self.assertIn(b"HTTP/1.1 503 Service Unavailable\r\n", sock.sent)
        self.assertIn(b"X-Content-Type-Options: nosniff\r\n", sock.sent)
        self.assertIn(b"Retry-After: 7\r\n", sock.sent)
        self.assertIn(("shutdown", socket.SHUT_WR), events)
        shutdown_idx = events.index(("shutdown", socket.SHUT_WR))
        sendall_idx = next(i for i, e in enumerate(events) if e[0] == "sendall")
        recv_indices = [i for i, e in enumerate(events) if e[0] == "recv"]
        self.assertLess(sendall_idx, shutdown_idx)
        self.assertEqual(len(recv_indices), 2)
        self.assertGreater(recv_indices[0], shutdown_idx)

        # Verify max_drain_bytes cap prevents unbounded draining
        flood_sock = _FakeSock([b"x" * 4096] * 32)
        errors._drain_overload_socket(flood_sock, drain_timeout=1.0, max_drain_bytes=8192)
        self.assertEqual(len(flood_sock._chunks), 30)

        # Stress-test real loopback socketpair with unread request bytes before close
        for _ in range(20):
            client_sock, server_sock = socket.socketpair()
            try:
                client_sock.settimeout(2.0)
                client_sock.sendall(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")

                def _serve(s=server_sock):
                    try:
                        errors.send_overload_503(s, retry_after=5, drain_timeout=0.5)
                    finally:
                        s.close()

                t = threading.Thread(target=_serve, daemon=True)
                t.start()
                raw = b""
                while True:
                    part = client_sock.recv(4096)
                    if not part:
                        break
                    raw += part
                client_sock.close()
                t.join(timeout=2.0)
                self.assertIn(b"503 Service Unavailable", raw)
                _, _, body = raw.partition(b"\r\n\r\n")
                self.assertEqual(json.loads(body.decode("utf-8"))["error"], "server_busy")
            finally:
                client_sock.close()
                server_sock.close()


if __name__ == "__main__":
    unittest.main()
