#!/usr/bin/env python3
"""End-to-end flow test for the GeminiWebMCP OAuth proxy and bridge.

Runs ON the host (reads owner_code from the conf dir locally, so the secret
never leaves the machine). Backward-compatible default invocation:

    python3 tests/flow_test.py http://127.0.0.1:8020

Optional CLI arguments / environment overrides enable multi-MCP routing,
OAuth resource isolation, refresh rotation, and admin UI verification:

    --mcp-path /mcp                    (env: MCP_FLOW_PATH)
    --extra-mcp-paths /mcp/a,/mcp/b    (env: MCP_FLOW_EXTRA_PATHS)
    --admin-url http://127.0.0.1:8030  (env: MCP_FLOW_ADMIN_URL)
    --bridge-url http://127.0.0.1:8010 (env: MCP_FLOW_BRIDGE_URL)
    --conf-dir ~/.config/mcp-auth-proxy (env: MCP_PROXY_CONF)
    --refresh-rotate                   (env: MCP_REFRESH_ROTATE=1)
"""
import argparse
import base64
import hashlib
import http.client
import json
import os
import re
import secrets
import sys
import urllib.error
import urllib.parse
import urllib.request

REDIRECT = "https://example.com/callback"  # NOT trusted: owner_code always required
# Trusted redirect host (one-click allowed). Must match the server's
# MCP_TRUSTED_REDIRECT_HOSTS (first entry; default
# oauth-redirect.googleusercontent.com).
_TRUSTED_HOST = (
    os.environ.get("MCP_TRUSTED_REDIRECT_HOSTS")
    or "oauth-redirect.googleusercontent.com,gemini.google.com"
).split(",")[0].strip()
# A *.googleusercontent.com subdomain that is NOT in the trusted list:
# the trusted-host check is an exact match, so this must behave as
# untrusted even though it shares the parent domain.
SUBDOMAIN_REDIRECT = "https://unrelated.googleusercontent.com/callback"
TRUSTED_REDIRECT = f"https://{_TRUSTED_HOST}/callback"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)


def req(method, url, data=None, headers=None, raw=False, timeout=30):
    h = dict(headers or {})
    body = None
    if data is not None:
        if raw:
            body = data if isinstance(data, bytes) else data.encode("utf-8")
        else:
            body = urllib.parse.urlencode(data).encode("utf-8") if isinstance(data, dict) else data
            h.setdefault("Content-Type", "application/x-www-form-urlencoded")
    r = urllib.request.Request(url, data=body, method=method, headers=h)
    try:
        with _OPENER.open(r, timeout=timeout) as resp:
            return resp.status, resp.headers, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read().decode("utf-8", "replace")


def _open_http_conn(base_url, timeout=30):
    parts = urllib.parse.urlsplit(base_url)
    host = parts.hostname or "127.0.0.1"
    port = parts.port or (443 if parts.scheme == "https" else 80)
    if parts.scheme == "https":
        return http.client.HTTPSConnection(host, port, timeout=timeout)
    return http.client.HTTPConnection(host, port, timeout=timeout)


def chunked_post(base_url, path, payload_bytes, headers=None, timeout=60):
    """Send a multi-chunk Transfer-Encoding: chunked POST request."""
    conn = _open_http_conn(base_url, timeout=timeout)
    try:
        conn.putrequest("POST", path)
        for k, v in (headers or {}).items():
            if k.lower() == "content-length":
                continue
            conn.putheader(k, v)
        conn.putheader("Transfer-Encoding", "chunked")
        conn.endheaders()
        mid = max(1, len(payload_bytes) // 2)
        for part in (payload_bytes[:mid], payload_bytes[mid:]):
            if part:
                conn.send(f"{len(part):x}\r\n".encode("ascii") + part + b"\r\n")
        conn.send(b"0\r\n\r\n")
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", "replace")
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, hdrs, body
    finally:
        conn.close()


def check_sse_stream(base_url, path, headers=None, timeout=15):
    """Open GET <path> with Accept: text/event-stream and verify the initial frame."""
    conn = _open_http_conn(base_url, timeout=timeout)
    try:
        h = dict(headers or {})
        h["Accept"] = "text/event-stream"
        conn.request("GET", path, headers=h)
        resp = conn.getresponse()
        ctype = (resp.getheader("Content-Type") or "").lower()
        assert resp.status == 200, f"GET {path} SSE failed: {resp.status}"
        assert "text/event-stream" in ctype, f"GET {path} unexpected Content-Type: {ctype}"
        first_line = resp.fp.readline(4096)
        assert first_line.startswith(b":"), f"GET {path} expected SSE comment frame, got {first_line!r}"
        return first_line.decode("utf-8", "replace").strip()
    finally:
        conn.close()


def parse_rpc(text, want_id=None):
    # The SSE stream may carry logging notifications before the result;
    # pick the JSON-RPC message with the matching id.
    fallback = None
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("data:"):
            line = line[5:].strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if want_id is not None and obj.get("id") == want_id:
            return obj
        if fallback is None and ("result" in obj or "error" in obj):
            fallback = obj
    if fallback is not None:
        return fallback
    return json.loads(text)


def _pkce_pair():
    verifier = secrets.token_urlsafe(32)
    chal = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode("ascii")).digest()
    ).rstrip(b"=").decode("ascii")
    return verifier, chal


def _norm_mcp_path(path):
    p = "/" + (path or "/mcp").strip().lstrip("/")
    return p.rstrip("/") or "/mcp"


def _discover_resource(base_url, mcp_path):
    meta_path = "/.well-known/oauth-protected-resource" + mcp_path
    st, _, body = req("GET", base_url + meta_path)
    assert st == 200, f"GET {meta_path} failed ({st}): {body[:200]}"
    doc = json.loads(body)
    res = doc.get("resource", "")
    assert res.endswith(mcp_path), f"unexpected resource metadata for {mcp_path}: {doc}"
    return res, doc


def _obtain_token(base_url, cid, csec, owner_code, scope="mcp:read mcp:write", resource=None):
    verifier, chal = _pkce_pair()
    form = {
        "client_id": cid,
        "redirect_uri": REDIRECT,
        "state": secrets.token_urlsafe(8),
        "scope": scope,
        "code_challenge": chal,
        "code_challenge_method": "S256",
        "owner_code": owner_code,
    }
    if resource:
        form["resource"] = resource
    st, hdrs, body = req("POST", base_url + "/oauth/authorize", data=form)
    assert st == 302, f"authorize submit (scope={scope!r}, resource={resource!r}) -> {st}: {body[:200]}"
    loc = hdrs.get("Location", "")
    code = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query)["code"][0]
    tok_form = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": REDIRECT,
        "client_id": cid,
        "client_secret": csec,
        "code_verifier": verifier,
    }
    if resource:
        tok_form["resource"] = resource
    st, _, body = req("POST", base_url + "/oauth/token", data=tok_form)
    assert st == 200, f"token exchange (resource={resource!r}) -> {st}: {body[:200]}"
    return json.loads(body)


def _mcp_initialize(base_url, mcp_path, access_token, client_name="flow-test"):
    auth = {
        "Authorization": f"Bearer {access_token}",
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
    }
    st, hdrs, body = req(
        "POST",
        base_url + mcp_path,
        data=json.dumps({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": client_name, "version": "1.0"},
            },
        }).encode("utf-8"),
        headers=auth,
        raw=True,
        timeout=120,
    )
    assert st == 200, f"initialize {mcp_path} -> {st}: {body[:200]}"
    sess = hdrs.get("Mcp-Session-Id")
    if sess:
        auth["Mcp-Session-Id"] = sess
    init = parse_rpc(body, want_id=1)
    req(
        "POST",
        base_url + mcp_path,
        data=json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}).encode("utf-8"),
        headers=auth,
        raw=True,
        timeout=60,
    )
    return auth, hdrs, init


def _parse_args(argv=None):
    default_base = os.environ.get("MCP_PROXY_URL", "http://127.0.0.1:8020")
    default_bridge_port = os.environ.get("MCP_UPSTREAM_PORT", "8010")
    default_bridge_url = os.environ.get("MCP_FLOW_BRIDGE_URL", f"http://127.0.0.1:{default_bridge_port}")
    parser = argparse.ArgumentParser(description="GeminiWebMCP E2E flow test")
    parser.add_argument("base_url", nargs="?", default=default_base, help="Proxy base URL (default: http://127.0.0.1:8020)")
    parser.add_argument("--mcp-path", default=os.environ.get("MCP_FLOW_PATH", "/mcp"), help="Primary MCP path (default: /mcp)")
    parser.add_argument(
        "--extra-mcp-paths",
        default=os.environ.get("MCP_FLOW_EXTRA_PATHS", ""),
        help="Comma-separated multi-MCP paths to verify routing & OAuth resource isolation (e.g. /mcp/alpha,/mcp/beta)",
    )
    parser.add_argument("--admin-url", default=os.environ.get("MCP_FLOW_ADMIN_URL", ""), help="Optional admin UI base URL")
    parser.add_argument("--bridge-url", default=default_bridge_url, help="Bridge base URL for /healthz checks")
    parser.add_argument("--conf-dir", default=os.environ.get("MCP_PROXY_CONF", "~/.config/mcp-auth-proxy"), help="Proxy config dir containing owner_code")
    parser.add_argument(
        "--refresh-rotate",
        action="store_true",
        default=(os.environ.get("MCP_REFRESH_ROTATE", "0") == "1"),
        help="Verify REFRESH_ROTATE=1 refresh token rotation semantics",
    )
    parser.add_argument(
        "--check-aggregate",
        action="store_true",
        default=(os.environ.get("MCP_FLOW_CHECK_AGGREGATE", "0") == "1"),
        help="Verify /mcp/__aggregate__ OAuth + MCP initialize/tools/list/DELETE",
    )
    parser.add_argument(
        "--bundle-path",
        default=os.environ.get("MCP_FLOW_BUNDLE_PATH", ""),
        help="Optional virtual bundle MCP path to verify (e.g. /mcp/dev-bundle)",
    )
    parser.add_argument(
        "--subdomain-host",
        default=os.environ.get("MCP_FLOW_SUBDOMAIN_HOST", ""),
        help="Optional Host header value to verify subdomain routing (e.g. alpha.mcp.example.test)",
    )
    parser.add_argument(
        "--check-admin-auth",
        action="store_true",
        default=(os.environ.get("MCP_FLOW_CHECK_ADMIN_AUTH", "0") == "1"),
        help="Verify Admin API login + CSRF-protected mutations (requires --admin-url)",
    )
    parser.add_argument(
        "--check-unified-oauth",
        action="store_true",
        default=(os.environ.get("MCP_FLOW_CHECK_UNIFIED_OAUTH", "0") == "1"),
        help="Verify unified OAuth pending approval via /oauth/authorize/status + Admin approve (requires --admin-url)",
    )
    return parser.parse_args(argv)


class _ScenarioRunner:
    """Runs named E2E scenarios and prints clear PASS/SKIP/FAIL outcomes."""

    def __init__(self):
        self.results = []
        self.index = 0

    def record(self, name, status, detail=""):
        self.index += 1
        self.results.append((name, status, detail))
        suffix = f": {detail}" if detail else ""
        print(f"{self.index}. [{status}] {name}{suffix}", flush=True)

    def run(self, name, fn, required=True):
        try:
            detail = fn()
            self.record(name, "PASS", detail or "")
            return True
        except Exception as exc:
            self.record(name, "FAIL", f"{type(exc).__name__}: {exc}")
            if required:
                raise
            return False

    def skip(self, name, reason):
        self.record(name, "SKIP", reason)

    def summary(self):
        passed = sum(1 for _, s, _ in self.results if s == "PASS")
        skipped = sum(1 for _, s, _ in self.results if s == "SKIP")
        failed = sum(1 for _, s, _ in self.results if s == "FAIL")
        print(f"SUMMARY: {passed} passed, {skipped} skipped, {failed} failed", flush=True)
        return failed == 0


def main(argv=None):
    args = _parse_args(argv)
    base = args.base_url.rstrip("/")
    mcp_path = _norm_mcp_path(args.mcp_path)
    extra_paths = [_norm_mcp_path(p) for p in args.extra_mcp_paths.split(",") if p.strip()]
    conf_dir = os.path.expanduser(args.conf_dir)
    bridge_url = args.bridge_url.rstrip("/")
    admin_url = args.admin_url.rstrip("/")
    refresh_rotate = bool(args.refresh_rotate)
    check_aggregate = bool(args.check_aggregate)
    bundle_path = _norm_mcp_path(args.bundle_path) if args.bundle_path.strip() else ""
    subdomain_host = args.subdomain_host.strip()
    check_admin_auth = bool(args.check_admin_auth)
    check_unified_oauth = bool(args.check_unified_oauth)

    with open(os.path.join(conf_dir, "owner_code"), "r", encoding="utf-8") as f:
        owner = f.read().strip()

    runner = _ScenarioRunner()
    state = {}

    # 1) DCR
    def _step_dcr():
        st, _, body = req(
            "POST",
            base + "/oauth/register",
            data=json.dumps({
                "redirect_uris": [REDIRECT, TRUSTED_REDIRECT, SUBDOMAIN_REDIRECT],
                "client_name": "flow-test",
            }).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            raw=True,
        )
        assert st == 201, f"DCR failed {st}: {body}"
        cli = json.loads(body)
        state["cid"], state["csec"] = cli["client_id"], cli["client_secret"]
        return state["cid"]

    runner.run("DCR", _step_dcr)

    primary_resource = None
    if mcp_path != "/mcp":
        primary_resource, _ = _discover_resource(base, mcp_path)

    # 2) authorize form + owner_code submit (+PKCE)
    verifier, chal = _pkce_pair()
    state["verifier"], state["chal"] = verifier, chal

    def _step_authorize():
        q_params = {
            "response_type": "code",
            "client_id": state["cid"],
            "redirect_uri": REDIRECT,
            "state": "xyz",
            "code_challenge": chal,
            "code_challenge_method": "S256",
            "scope": "mcp:read mcp:write",
        }
        if primary_resource:
            q_params["resource"] = primary_resource
        q = urllib.parse.urlencode(q_params)
        state["untrusted_q"] = q
        st, _, body = req("GET", base + "/oauth/authorize?" + q)
        assert st == 200 and "owner_code" in body, f"authorize form {st}"
        f0, f1 = body.find("<form"), body.find("</form>")
        i0 = body.find('name="owner_code"')
        assert f0 != -1 and f0 < i0 < f1, "owner_code input is outside the form"

        form = {
            "client_id": state["cid"],
            "redirect_uri": REDIRECT,
            "state": "xyz",
            "scope": "mcp:read mcp:write",
            "code_challenge": chal,
            "code_challenge_method": "S256",
            "owner_code": owner,
        }
        if primary_resource:
            form["resource"] = primary_resource
        st, hdrs, body = req("POST", base + "/oauth/authorize", data=form)
        assert st == 302, f"authorize submit {st}: {body}"
        loc = hdrs.get("Location", "")
        state["code"] = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query)["code"][0]
        cookie = hdrs.get("Set-Cookie", "")
        assert "mcp_owner=" in cookie, "login cookie not set"
        state["cookie"] = cookie
        return "code + login cookie issued"

    runner.run("Authorize form & owner_code submit", _step_authorize)

    # 3) token exchange
    def _step_token():
        tok_data = {
            "grant_type": "authorization_code",
            "code": state["code"],
            "redirect_uri": REDIRECT,
            "client_id": state["cid"],
            "client_secret": state["csec"],
            "code_verifier": verifier,
        }
        if primary_resource:
            tok_data["resource"] = primary_resource
        st, _, body = req("POST", base + "/oauth/token", data=tok_data)
        assert st == 200, f"token {st}: {body}"
        tok = json.loads(body)
        state["at"], state["rt"] = tok["access_token"], tok["refresh_token"]
        assert tok.get("expires_in", 0) >= 30 * 86400, "access TTL is not 30 days"
        return f"expires_in={tok.get('expires_in')}"

    runner.run("Token exchange", _step_token)

    # 4) MCP initialize + tools/list + optional Desktop Commander list_directory
    def _step_mcp_core():
        auth, hdrs, init = _mcp_initialize(base, mcp_path, state["at"], client_name="flow-test")
        assert hdrs.get("Access-Control-Allow-Origin") == "*", (
            f"POST {mcp_path} missing CORS Access-Control-Allow-Origin: {hdrs}"
        )
        assert "Mcp-Session-Id" in hdrs.get("Access-Control-Expose-Headers", ""), (
            f"POST {mcp_path} missing CORS Expose-Headers: {hdrs}"
        )
        assert init["result"].get("protocolVersion", "") >= "2025-03-26", (
            f"unexpected downgraded protocolVersion: {init['result'].get('protocolVersion')}"
        )
        state["auth"] = auth
        st, _, body = req(
            "POST",
            base + mcp_path,
            data=json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}).encode("utf-8"),
            headers=auth,
            raw=True,
            timeout=120,
        )
        assert st == 200, f"tools/list {st}: {body[:200]}"
        tools = parse_rpc(body, want_id=2)["result"]["tools"]
        state["tool_names"] = [t["name"] for t in tools]
        return f"{init['result'].get('serverInfo')} ({len(state['tool_names'])} tools)"

    runner.run(f"MCP initialize + tools/list ({mcp_path})", _step_mcp_core)

    if "list_directory" in state.get("tool_names", []):
        def _step_dc_tool():
            st, _, body = req(
                "POST",
                base + mcp_path,
                data=json.dumps({
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "list_directory", "arguments": {"path": os.path.expanduser("~")}},
                }).encode("utf-8"),
                headers=state["auth"],
                raw=True,
                timeout=120,
            )
            assert st == 200, f"tools/call list_directory -> {st}: {body[:200]}"
            res = parse_rpc(body, want_id=3)
            txt = res["result"]["content"][0]["text"]
            return txt.splitlines()[0][:80] if txt else "ok"

        runner.run("Desktop Commander tools/call list_directory", _step_dc_tool)
    else:
        runner.skip("Desktop Commander tools/call list_directory", "list_directory tool not advertised by server")

    # 5) Chunked /mcp request body
    def _step_chunked_mcp():
        payload = json.dumps({"jsonrpc": "2.0", "id": 4, "method": "tools/list", "params": {}}).encode("utf-8")
        st, _, body = chunked_post(base, mcp_path, payload, headers=state["auth"], timeout=60)
        assert st == 200, f"chunked POST {mcp_path} -> {st}: {body[:200]}"
        res = parse_rpc(body, want_id=4)
        assert "tools" in res.get("result", {}), f"unexpected chunked tools/list response: {res}"
        return f"decoded {len(payload)} bytes across 2 chunks"

    runner.run(f"Chunked POST {mcp_path}", _step_chunked_mcp)

    # 6) GET /mcp SSE streaming through the proxy
    def _step_sse_stream():
        frame = check_sse_stream(base, mcp_path, headers=state["auth"], timeout=15)
        return f"received initial SSE frame {frame!r}"

    runner.run(f"GET {mcp_path} SSE streaming", _step_sse_stream)

    # 7) mcp:read vs mcp:write scope enforcement
    def _step_scope_enforcement():
        ro_tok = _obtain_token(base, state["cid"], state["csec"], owner, scope="mcp:read", resource=primary_resource)
        ro_at = ro_tok["access_token"]
        ro_auth, _, _ = _mcp_initialize(base, mcp_path, ro_at, client_name="flow-readonly")
        try:
            st, _, body = req(
                "POST",
                base + mcp_path,
                data=json.dumps({"jsonrpc": "2.0", "id": 10, "method": "tools/list", "params": {}}).encode("utf-8"),
                headers=ro_auth,
                raw=True,
                timeout=60,
            )
            assert st == 200, f"mcp:read tools/list failed ({st}): {body[:200]}"

            st_w, hdrs_w, body_w = req(
                "POST",
                base + mcp_path,
                data=json.dumps({
                    "jsonrpc": "2.0",
                    "id": 11,
                    "method": "tools/call",
                    "params": {"name": "list_directory", "arguments": {"path": "."}},
                }).encode("utf-8"),
                headers=ro_auth,
                raw=True,
                timeout=60,
            )
            assert st_w == 403, f"expected 403 for mcp:read tools/call, got {st_w}: {body_w[:200]}"
            www = hdrs_w.get("WWW-Authenticate", "")
            assert "insufficient_scope" in www and "mcp:write" in www, (
                f"missing insufficient_scope/mcp:write in WWW-Authenticate: {www!r}"
            )
        finally:
            if "Mcp-Session-Id" in ro_auth:
                req("DELETE", base + mcp_path, headers=ro_auth, timeout=15)
        return "mcp:read allowed tools/list (200), blocked tools/call (403 insufficient_scope)"

    runner.run("mcp:read vs mcp:write scope enforcement", _step_scope_enforcement)

    # 8) Refresh token check (REFRESH_ROTATE=1 or non-rotating default)
    def _step_refresh():
        rt = state["rt"]
        if refresh_rotate:
            st, _, body = req("POST", base + "/oauth/token", data={
                "grant_type": "refresh_token",
                "refresh_token": rt,
                "client_id": state["cid"],
                "client_secret": state["csec"],
            })
            assert st == 200, f"rotating refresh #1 -> {st}: {body}"
            rt2 = json.loads(body)["refresh_token"]
            assert rt2 != rt, "REFRESH_ROTATE=1 did not rotate refresh_token"
            st_old, _, _ = req("POST", base + "/oauth/token", data={
                "grant_type": "refresh_token",
                "refresh_token": rt,
                "client_id": state["cid"],
                "client_secret": state["csec"],
            })
            assert st_old == 400, f"replaying rotated refresh_token returned {st_old} (expected 400)"
            st_new, _, body2 = req("POST", base + "/oauth/token", data={
                "grant_type": "refresh_token",
                "refresh_token": rt2,
                "client_id": state["cid"],
                "client_secret": state["csec"],
            })
            assert st_new == 200, f"rotating refresh #2 -> {st_new}: {body2}"
            state["rt"] = json.loads(body2)["refresh_token"]
            return "REFRESH_ROTATE=1 rotated token and rejected replay (400)"
        for i in (1, 2):
            st, _, body = req("POST", base + "/oauth/token", data={
                "grant_type": "refresh_token",
                "refresh_token": rt,
                "client_id": state["cid"],
                "client_secret": state["csec"],
            })
            assert st == 200, f"refresh #{i} {st}: {body}"
        return "same refresh token x2 ok (non-rotating)"

    runner.run("Refresh token flow", _step_refresh)

    # 9) Cookie-only one-click authorize + CSRF check for trusted redirect
    cookie_hdr = {"Cookie": state["cookie"].split(";")[0]}

    def _step_cookie_csrf():
        qt = urllib.parse.urlencode({
            "response_type": "code",
            "client_id": state["cid"],
            "redirect_uri": TRUSTED_REDIRECT,
            "state": "xyz",
            "code_challenge": chal,
            "code_challenge_method": "S256",
            "scope": "mcp:read mcp:write",
        })
        st, _, body = req("GET", base + "/oauth/authorize?" + qt, headers=cookie_hdr)
        assert st == 200 and "already signed in" in body, f"cookie form {st}"
        m = re.search(r'name="csrf_token"\s+value="([^"]+)"', body)
        assert m, "csrf_token missing from authorize form"
        csrf_tok = m.group(1)
        base_form = {
            "client_id": state["cid"],
            "redirect_uri": TRUSTED_REDIRECT,
            "state": "xyz",
            "scope": "mcp:read mcp:write",
            "code_challenge": chal,
            "code_challenge_method": "S256",
        }
        st_bad, _, _ = req("POST", base + "/oauth/authorize", data=base_form, headers=cookie_hdr)
        assert st_bad == 403, f"expected 403 without csrf_token, got {st_bad}"
        st, _, body = req(
            "POST",
            base + "/oauth/authorize",
            data=dict(base_form, csrf_token=csrf_tok),
            headers=cookie_hdr,
        )
        assert st == 302, f"cookie authorize submit {st}: {body}"
        return "trusted redirect one-click + CSRF enforced"

    runner.run("Cookie-only one-click authorize & CSRF", _step_cookie_csrf)

    # 10) Untrusted redirect & unlisted *.googleusercontent.com subdomain
    def _step_untrusted_redirects():
        st, _, body = req("GET", base + "/oauth/authorize?" + state["untrusted_q"], headers=cookie_hdr)
        assert st == 200 and "already signed in" not in body and 'name="owner_code"' in body, (
            "untrusted redirect offered one-click approval"
        )
        assert "MCP_TRUSTED_REDIRECT_HOSTS" in body, "untrusted redirect warning missing"
        m = re.search(r'name="csrf_token"\s+value="([^"]+)"', body)
        ut_form = {
            "client_id": state["cid"],
            "redirect_uri": REDIRECT,
            "state": "xyz",
            "scope": "mcp:read mcp:write",
            "code_challenge": chal,
            "code_challenge_method": "S256",
        }
        st, _, _ = req(
            "POST",
            base + "/oauth/authorize",
            data=dict(ut_form, csrf_token=m.group(1) if m else ""),
            headers=cookie_hdr,
        )
        assert st == 403, f"cookie+csrf approved an untrusted redirect ({st})"
        st, _, _ = req(
            "POST",
            base + "/oauth/authorize",
            data=dict(ut_form, owner_code=owner),
            headers=cookie_hdr,
        )
        assert st == 302, f"owner_code approval of untrusted redirect failed ({st})"

        q_sub = urllib.parse.urlencode({
            "response_type": "code",
            "client_id": state["cid"],
            "redirect_uri": SUBDOMAIN_REDIRECT,
            "state": "xyz",
            "code_challenge": chal,
            "code_challenge_method": "S256",
            "scope": "mcp:read mcp:write",
        })
        st, _, body = req("GET", base + "/oauth/authorize?" + q_sub, headers=cookie_hdr)
        assert st == 200 and "already signed in" not in body and 'name="owner_code"' in body, (
            "unlisted googleusercontent subdomain offered one-click approval"
        )
        m = re.search(r'name="csrf_token"\s+value="([^"]+)"', body)
        sub_form = {
            "client_id": state["cid"],
            "redirect_uri": SUBDOMAIN_REDIRECT,
            "state": "xyz",
            "scope": "mcp:read mcp:write",
            "code_challenge": chal,
            "code_challenge_method": "S256",
        }
        st, _, _ = req(
            "POST",
            base + "/oauth/authorize",
            data=dict(sub_form, csrf_token=m.group(1) if m else ""),
            headers=cookie_hdr,
        )
        assert st == 403, f"cookie+csrf approved a subdomain redirect ({st})"
        return "untrusted host & unlisted subdomain require owner_code"

    runner.run("Untrusted & subdomain redirect guard", _step_untrusted_redirects)

    # 11) Non-ASCII secrets
    def _step_non_ascii():
        ut_form = {
            "client_id": state["cid"],
            "redirect_uri": REDIRECT,
            "state": "xyz",
            "scope": "mcp:read mcp:write",
            "code_challenge": chal,
            "code_challenge_method": "S256",
            "owner_code": "\u00e9",
        }
        st, _, _ = req("POST", base + "/oauth/authorize", data=ut_form)
        assert st == 403, f"non-ASCII owner_code -> {st} (expected 403)"
        st, _, _ = req(
            "POST",
            base + mcp_path,
            data=b"{}",
            raw=True,
            headers={"Authorization": "Bearer \u00e9"},
        )
        assert st == 401, f"non-ASCII bearer -> {st} (expected 401)"
        return "403 / 401"

    runner.run("Non-ASCII owner_code & bearer rejection", _step_non_ascii)

    # 12) Regression checks (well-known, HEAD, CORS, non-dict JSON, DCR caps, public PKCE, q-weight)
    def _step_regressions():
        st, _, _ = req("GET", base + "/.well-known/oauth-protected-resource" + mcp_path)
        assert st == 200, f"path-scoped well-known -> {st}"
        st, _, _ = req("GET", base + "/.well-known/openid-configuration")
        assert st == 200, f"openid-configuration -> {st}"
        st, hdrs, _ = req("OPTIONS", base + mcp_path)
        assert st == 204 and "DELETE" in hdrs.get("Access-Control-Allow-Methods", ""), (
            f"OPTIONS {mcp_path} missing DELETE: {st} {hdrs}"
        )
        assert "MCP-Protocol-Version" in hdrs.get("Access-Control-Allow-Headers", ""), (
            f"OPTIONS {mcp_path} missing MCP-Protocol-Version: {hdrs}"
        )
        st, hdrs, _ = req("HEAD", base + mcp_path)
        assert st == 401 and "WWW-Authenticate" in hdrs, f"unauth HEAD {mcp_path} -> {st}"
        st, _, _ = req("HEAD", base + mcp_path, headers={"Authorization": f"Bearer {state['at']}"})
        assert st == 200, f"auth HEAD {mcp_path} -> {st}"
        for bad_json in (b"[]", b"null", b'"str"'):
            st, _, _ = req(
                "POST",
                base + "/oauth/register",
                data=bad_json,
                headers={"Content-Type": "application/json"},
                raw=True,
            )
            assert st == 400, f"DCR non-dict {bad_json!r} -> {st}"
            st, _, _ = req(
                "POST",
                base + "/oauth/token",
                data=bad_json,
                headers={"Content-Type": "application/json"},
                raw=True,
            )
            assert st == 400, f"token non-dict {bad_json!r} -> {st}"
        too_many = [f"https://example.com/cb{i}" for i in range(25)]
        st, _, _ = req(
            "POST",
            base + "/oauth/register",
            data=json.dumps({"redirect_uris": too_many}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            raw=True,
        )
        assert st == 400, f"DCR excessive redirect_uris -> {st}"
        q_plain = urllib.parse.urlencode({
            "response_type": "code",
            "client_id": state["cid"],
            "redirect_uri": REDIRECT,
            "code_challenge": "plain-chal",
            "code_challenge_method": "plain",
        })
        st, _, _ = req("GET", base + "/oauth/authorize?" + q_plain)
        assert st == 400, f"GET authorize plain PKCE -> {st}"
        st, _, body = req(
            "POST",
            base + "/oauth/register",
            data=json.dumps({
                "redirect_uris": [REDIRECT],
                "client_name": "public-cli",
                "token_endpoint_auth_method": "none",
            }).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            raw=True,
        )
        assert st == 201, f"public DCR failed {st}: {body}"
        pub = json.loads(body)
        assert pub.get("token_endpoint_auth_method") == "none" and "client_secret" not in pub, (
            f"public DCR unexpected payload: {pub}"
        )
        pub_cid = pub["client_id"]
        st, hdrs, body = req("POST", base + "/oauth/authorize", data={
            "client_id": pub_cid,
            "redirect_uri": REDIRECT,
            "state": "pub",
            "scope": "mcp:read mcp:write",
            "code_challenge": chal,
            "code_challenge_method": "S256",
            "owner_code": owner,
        })
        assert st == 302, f"public authorize submit {st}: {body}"
        pub_code = urllib.parse.parse_qs(urllib.parse.urlparse(hdrs.get("Location", "")).query)["code"][0]
        st, _, body = req("POST", base + "/oauth/token", data={
            "grant_type": "authorization_code",
            "code": pub_code,
            "redirect_uri": REDIRECT,
            "client_id": pub_cid,
            "code_verifier": verifier,
        })
        assert st == 200, f"public token exchange failed {st}: {body}"
        st, _, body = req(
            "POST",
            base + "/oauth/token",
            data=json.dumps({
                "grant_type": "refresh_token",
                "refresh_token": state["rt"],
                "client_id": state["cid"],
                "client_secret": state["csec"],
                "resource": None,
            }).encode("utf-8"),
            headers={"Content-Type": "Application/JSON; charset=utf-8"},
            raw=True,
        )
        assert st == 200, f"mixed-case JSON token refresh with null field failed {st}: {body}"
        if refresh_rotate:
            state["rt"] = json.loads(body)["refresh_token"]
        st, _, _ = req(
            "POST",
            base + "/oauth/token",
            data=json.dumps({
                "grant_type": "refresh_token",
                "refresh_token": ["bad"],
                "client_id": state["cid"],
                "client_secret": state["csec"],
            }).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            raw=True,
        )
        assert st == 400, f"nested list in token JSON should return 400, got {st}"
        sse_hdrs = dict(state["auth"], Accept="text/event-stream, application/json;q=0")
        st, hdrs, body = req(
            "POST",
            base + mcp_path,
            data=json.dumps({"jsonrpc": "2.0", "id": 99, "method": "tools/list", "params": {}}).encode("utf-8"),
            headers=sse_hdrs,
            raw=True,
            timeout=60,
        )
        assert st == 200 and "text/event-stream" in hdrs.get("Content-Type", "").lower(), (
            f"q=0 JSON negotiation did not return SSE: {st} {hdrs.get('Content-Type')}"
        )
        return "well-known, HEAD, CORS, non-dict JSON, DCR caps, public PKCE, q-weight"

    runner.run("Protocol & security regression checks", _step_regressions)

    # 13) ChatGPT one-click + parallel bounded-pool sessions + DELETE
    def _step_parallel_and_delete():
        if "MCP_TRUSTED_REDIRECT_HOSTS" not in os.environ:
            cgpt_redirect = "https://chatgpt.com/connector_platform_oauth_redirect"
            st, _, body = req(
                "POST",
                base + "/oauth/register",
                data=json.dumps({
                    "redirect_uris": [cgpt_redirect],
                    "client_name": "chatgpt-test",
                    "token_endpoint_auth_method": "none",
                }).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                raw=True,
            )
            assert st == 201, f"chatgpt DCR failed {st}: {body}"
            cgpt_cid = json.loads(body)["client_id"]
            q_cgpt = urllib.parse.urlencode({
                "response_type": "code",
                "client_id": cgpt_cid,
                "redirect_uri": cgpt_redirect,
                "state": "cgpt",
                "code_challenge": chal,
                "code_challenge_method": "S256",
                "scope": "mcp:read mcp:write",
            })
            st, _, body = req("GET", base + "/oauth/authorize?" + q_cgpt, headers=cookie_hdr)
            assert st == 200 and "already signed in" in body, f"chatgpt.com not trusted for one-click ({st})"
            m = re.search(r'name="csrf_token"\s+value="([^"]+)"', body)
            assert m, "csrf_token missing for chatgpt form"
            st, _, _ = req(
                "POST",
                base + "/oauth/authorize",
                data={
                    "client_id": cgpt_cid,
                    "redirect_uri": cgpt_redirect,
                    "state": "cgpt",
                    "scope": "mcp:read mcp:write",
                    "code_challenge": chal,
                    "code_challenge_method": "S256",
                    "csrf_token": m.group(1),
                },
                headers=cookie_hdr,
            )
            assert st == 302, f"chatgpt one-click authorize failed ({st})"

        st_b, _, b_body = req("GET", f"{bridge_url}/healthz", timeout=5)
        assert st_b == 200, f"bridge /healthz failed ({st_b}): {b_body}"
        b_before = json.loads(b_body)
        assert b_before.get("ok") is True and b_before.get("pool_size", 0) >= 1, f"bad bridge healthz: {b_before}"

        open_headers = []
        for idx in (1, 2):
            h_s, _, _ = _mcp_initialize(base, mcp_path, state["at"], client_name=f"multi-{idx}")
            assert h_s.get("Mcp-Session-Id"), f"multi-session #{idx} missing Mcp-Session-Id"
            st, _, body = req(
                "POST",
                base + mcp_path,
                data=json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}).encode("utf-8"),
                headers=h_s,
                raw=True,
                timeout=60,
            )
            assert st == 200, f"multi-session #{idx} tools/list -> {st}"
            tools = parse_rpc(body, want_id=2)["result"]["tools"]
            assert isinstance(tools, list), f"multi-session #{idx} tools/list invalid: {tools!r}"
            open_headers.append(h_s)

        st_b, _, b_body = req("GET", f"{bridge_url}/healthz", timeout=5)
        assert st_b == 200, f"bridge /healthz post-multi failed ({st_b})"
        b_mid = json.loads(b_body)
        if b_mid.get("pool_size", 1) > 1:
            assert b_mid.get("alive_workers", 0) >= 2, f"expected >=2 alive pool workers, got {b_mid}"

        for h_s in open_headers:
            st_del, _, del_body = req("DELETE", base + mcp_path, headers=h_s, timeout=15)
            assert st_del == 200, f"DELETE {mcp_path} failed ({st_del}): {del_body}"
        if "Mcp-Session-Id" in state["auth"]:
            req("DELETE", base + mcp_path, headers=state["auth"], timeout=15)
        return "2 parallel sessions + DELETE teardown ok"

    runner.run("ChatGPT one-click, parallel sessions & DELETE", _step_parallel_and_delete)

    # 14) Multi-MCP /mcp/<id> routing & OAuth resource isolation
    if extra_paths:
        def _step_multi_mcp_isolation():
            tokens_by_path = {}
            for ep in extra_paths:
                res_url, _ = _discover_resource(base, ep)
                tok = _obtain_token(base, state["cid"], state["csec"], owner, scope="mcp:read mcp:write", resource=res_url)
                ep_at = tok["access_token"]
                tokens_by_path[ep] = (res_url, ep_at)
                ep_auth, _, _ = _mcp_initialize(base, ep, ep_at, client_name=f"multi-mcp-{ep}")
                try:
                    st, _, body = req(
                        "POST",
                        base + ep,
                        data=json.dumps({"jsonrpc": "2.0", "id": 20, "method": "tools/list", "params": {}}).encode("utf-8"),
                        headers=ep_auth,
                        raw=True,
                        timeout=60,
                    )
                    assert st == 200, f"tools/list on {ep} failed ({st}): {body[:200]}"
                finally:
                    if "Mcp-Session-Id" in ep_auth:
                        st_d, _, _ = req("DELETE", base + ep, headers=ep_auth, timeout=15)
                        assert st_d == 200, f"DELETE {ep} failed ({st_d})"

            # Cross-server isolation: token bound to path A must be rejected on path B (401/403)
            isolation_checks = 0
            for path_a, (_, at_a) in tokens_by_path.items():
                for path_b in extra_paths:
                    if path_a == path_b:
                        continue
                    st_post, _, _ = req(
                        "POST",
                        base + path_b,
                        data=json.dumps({"jsonrpc": "2.0", "id": 21, "method": "tools/list", "params": {}}).encode("utf-8"),
                        headers={
                            "Authorization": f"Bearer {at_a}",
                            "Content-Type": "application/json",
                            "Accept": "application/json, text/event-stream",
                        },
                        raw=True,
                        timeout=30,
                    )
                    assert st_post in (401, 403), (
                        f"token for {path_a} was NOT rejected on {path_b} (POST -> {st_post})"
                    )
                    st_head, _, _ = req(
                        "HEAD",
                        base + path_b,
                        headers={"Authorization": f"Bearer {at_a}"},
                        timeout=15,
                    )
                    assert st_head in (401, 403), (
                        f"token for {path_a} was NOT rejected on {path_b} (HEAD -> {st_head})"
                    )
                    isolation_checks += 1
            return f"verified {len(extra_paths)} paths and {isolation_checks} cross-resource rejections"

        runner.run("Multi-MCP routing & OAuth resource isolation", _step_multi_mcp_isolation)
    else:
        runner.skip("Multi-MCP routing & OAuth resource isolation", "no --extra-mcp-paths specified")

    # 15) Optional Admin UI health check
    if admin_url:
        def _step_admin_check():
            st, _, body = req("GET", admin_url + "/", timeout=10)
            assert st == 200, f"GET {admin_url}/ -> {st}: {body[:200]}"
            st_h, _, h_body = req("GET", admin_url + "/api/health", timeout=10)
            assert st_h == 200, f"GET {admin_url}/api/health -> {st_h}: {h_body[:200]}"
            h_data = json.loads(h_body)
            assert h_data.get("ok") is True, f"unexpected /api/health payload: {h_data!r}"
            st_js, _, js_body = req("GET", admin_url + "/static/app.js", timeout=10)
            assert st_js == 200 and "import" in js_body, (
                f"GET {admin_url}/static/app.js -> {st_js}"
            )
            return f"admin UI /, /api/health, /static/app.js ok ({admin_url})"

        runner.run("Admin UI health check", _step_admin_check)
    else:
        runner.skip("Admin UI health check", "no --admin-url specified")

    # Helper to establish an authenticated Admin API session (cookie + CSRF token)
    def _admin_login():
        st_l, hdrs_l, body_l = req(
            "POST",
            admin_url + "/api/auth/login",
            data=json.dumps({"owner_code": owner}).encode("utf-8"),
            headers={"Content-Type": "application/json", "Origin": admin_url},
            raw=True,
            timeout=10,
        )
        assert st_l == 200, f"POST /api/auth/login -> {st_l}: {body_l[:200]}"
        login_data = json.loads(body_l)
        csrf_tok = login_data.get("csrf_token", "")
        assert csrf_tok, f"missing csrf_token in login response: {login_data!r}"
        set_cookies = hdrs_l.get_all("Set-Cookie") or []
        cookie_pairs = [sc.split(";", 1)[0].strip() for sc in set_cookies if "=" in sc]
        assert cookie_pairs, "missing Set-Cookie on /api/auth/login"
        return "; ".join(cookie_pairs), csrf_tok

    # 16) Optional Admin API authenticated login + CSRF-protected mutations
    if admin_url and check_admin_auth:
        def _step_admin_auth_csrf():
            cookie_val, csrf_tok = _admin_login()
            auth_hdrs = {"Cookie": cookie_val, "Content-Type": "application/json", "Origin": admin_url}
            # Session check
            st_s, _, body_s = req("GET", admin_url + "/api/auth/session", headers={"Cookie": cookie_val}, timeout=10)
            assert st_s == 200 and json.loads(body_s).get("authenticated") is True, (
                f"GET /api/auth/session failed: {st_s} {body_s[:200]}"
            )
            # Mutation without CSRF header must be rejected with 403
            st_no_csrf, _, body_nc = req(
                "POST",
                admin_url + "/api/servers/reload",
                data=b"{}",
                headers=auth_hdrs,
                raw=True,
                timeout=10,
            )
            assert st_no_csrf == 403, f"POST /api/servers/reload without CSRF expected 403, got {st_no_csrf}: {body_nc[:200]}"
            # Mutation with valid CSRF token succeeds
            csrf_hdrs = dict(auth_hdrs, **{"X-CSRF-Token": csrf_tok})
            st_val, _, body_val = req(
                "POST",
                admin_url + "/api/servers/validate",
                data=json.dumps({
                    "id": "flow-probe",
                    "command": sys.executable,
                    "args": ["-c", "pass"],
                    "enabled": True,
                }).encode("utf-8"),
                headers=csrf_hdrs,
                raw=True,
                timeout=10,
            )
            assert st_val == 200 and json.loads(body_val).get("valid") is True, (
                f"POST /api/servers/validate with CSRF failed: {st_val} {body_val[:200]}"
            )
            st_rel, _, body_rel = req(
                "POST",
                admin_url + "/api/servers/reload",
                data=b"{}",
                headers=csrf_hdrs,
                raw=True,
                timeout=15,
            )
            assert st_rel == 200, f"POST /api/servers/reload with CSRF failed: {st_rel} {body_rel[:200]}"
            # Clean logout
            st_out, _, _ = req("POST", admin_url + "/api/auth/logout", data=b"{}", headers=csrf_hdrs, raw=True, timeout=10)
            assert st_out == 200, f"POST /api/auth/logout failed: {st_out}"
            return "login, 403 missing-CSRF guard, /api/servers/validate, /api/servers/reload, logout ok"

        runner.run("Admin API login & CSRF-protected mutations", _step_admin_auth_csrf)
    else:
        runner.skip("Admin API login & CSRF-protected mutations", "pass --admin-url and --check-admin-auth to enable")

    # 17) Optional aggregated /mcp (__aggregate__ route) E2E flow
    if check_aggregate:
        def _step_aggregate_mcp():
            agg_path = "/mcp"
            res_url, _ = _discover_resource(base, agg_path)
            tok = _obtain_token(base, state["cid"], state["csec"], owner, scope="mcp:read mcp:write", resource=res_url)
            agg_auth, _, _ = _mcp_initialize(base, agg_path, tok["access_token"], client_name="flow-aggregate")
            try:
                st, _, body = req(
                    "POST",
                    base + agg_path,
                    data=json.dumps({"jsonrpc": "2.0", "id": 30, "method": "tools/list", "params": {}}).encode("utf-8"),
                    headers=agg_auth,
                    raw=True,
                    timeout=60,
                )
                assert st == 200, f"tools/list on aggregated {agg_path} -> {st}: {body[:200]}"
                tools = parse_rpc(body, want_id=30)["result"]["tools"]
                tool_names = [t.get("name", "") for t in tools if isinstance(t, dict)]
                assert len(tool_names) >= 2 and any("__" in n for n in tool_names), (
                    f"expected aggregated multi-server namespaced tools on /mcp, got {tool_names!r}"
                )
                return f"aggregated /mcp (__aggregate__) listed {len(tool_names)} namespaced tools"
            finally:
                if "Mcp-Session-Id" in agg_auth:
                    st_d, _, _ = req("DELETE", base + agg_path, headers=agg_auth, timeout=15)
                    assert st_d == 200, f"DELETE {agg_path} failed ({st_d})"

        runner.run("Aggregate /mcp (__aggregate__) OAuth & MCP flow", _step_aggregate_mcp)
    else:
        runner.skip("Aggregate /mcp (__aggregate__) OAuth & MCP flow", "pass --check-aggregate to enable")

    # 18) Optional virtual bundle E2E flow
    if bundle_path:
        def _step_bundle_mcp():
            res_url, _ = _discover_resource(base, bundle_path)
            tok = _obtain_token(base, state["cid"], state["csec"], owner, scope="mcp:read mcp:write", resource=res_url)
            b_auth, _, _ = _mcp_initialize(base, bundle_path, tok["access_token"], client_name="flow-bundle")
            try:
                st, _, body = req(
                    "POST",
                    base + bundle_path,
                    data=json.dumps({"jsonrpc": "2.0", "id": 31, "method": "tools/list", "params": {}}).encode("utf-8"),
                    headers=b_auth,
                    raw=True,
                    timeout=60,
                )
                assert st == 200, f"tools/list on {bundle_path} -> {st}: {body[:200]}"
                tools = parse_rpc(body, want_id=31)["result"]["tools"]
                assert isinstance(tools, list) and len(tools) >= 1, f"expected bundle tools, got {tools!r}"
                return f"{bundle_path} initialized and listed {len(tools)} tools"
            finally:
                if "Mcp-Session-Id" in b_auth:
                    st_d, _, _ = req("DELETE", base + bundle_path, headers=b_auth, timeout=15)
                    assert st_d == 200, f"DELETE {bundle_path} failed ({st_d})"

        runner.run("Virtual bundle OAuth & MCP flow", _step_bundle_mcp)
    else:
        runner.skip("Virtual bundle OAuth & MCP flow", "pass --bundle-path to enable")

    # 19) Optional Host-based subdomain routing E2E flow
    if subdomain_host:
        def _step_subdomain_routing():
            host_hdr = {"Host": subdomain_host}
            st_m, _, body_m = req("GET", base + "/.well-known/oauth-protected-resource", headers=host_hdr, timeout=10)
            assert st_m == 200, f"subdomain metadata GET -> {st_m}: {body_m[:200]}"
            meta = json.loads(body_m)
            res_url = meta.get("resource", "")
            assert subdomain_host in res_url, f"expected {subdomain_host} in resource {res_url!r}"
            # Authorize & exchange token using Host header so subdomain route resolves cleanly
            ver_s, chal_s = _pkce_pair()
            st_a, hdrs_a, body_a = req(
                "POST",
                base + "/oauth/authorize",
                data={
                    "client_id": state["cid"],
                    "redirect_uri": REDIRECT,
                    "state": "sub-st",
                    "scope": "mcp:read mcp:write",
                    "code_challenge": chal_s,
                    "code_challenge_method": "S256",
                    "owner_code": owner,
                    "resource": res_url,
                },
                headers=host_hdr,
            )
            assert st_a == 302, f"subdomain authorize -> {st_a}: {body_a[:200]}"
            code_s = urllib.parse.parse_qs(urllib.parse.urlparse(hdrs_a.get("Location", "")).query)["code"][0]
            st_t, _, body_t = req(
                "POST",
                base + "/oauth/token",
                data={
                    "grant_type": "authorization_code",
                    "code": code_s,
                    "redirect_uri": REDIRECT,
                    "client_id": state["cid"],
                    "client_secret": state["csec"],
                    "code_verifier": ver_s,
                    "resource": res_url,
                },
                headers=host_hdr,
            )
            assert st_t == 200, f"subdomain token exchange -> {st_t}: {body_t[:200]}"
            sub_at = json.loads(body_t)["access_token"]
            sub_hdrs = {
                "Host": subdomain_host,
                "Authorization": f"Bearer {sub_at}",
                "Accept": "application/json, text/event-stream",
                "Content-Type": "application/json",
            }
            st_i, hdrs_i, body_i = req(
                "POST",
                base + "/mcp",
                data=json.dumps({
                    "jsonrpc": "2.0",
                    "id": 40,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-03-26",
                        "capabilities": {},
                        "clientInfo": {"name": "flow-subdomain", "version": "1.0"},
                    },
                }).encode("utf-8"),
                headers=sub_hdrs,
                raw=True,
                timeout=60,
            )
            assert st_i == 200, f"subdomain initialize -> {st_i}: {body_i[:200]}"
            if hdrs_i.get("Mcp-Session-Id"):
                sub_hdrs["Mcp-Session-Id"] = hdrs_i["Mcp-Session-Id"]
            try:
                st_l, _, body_l = req(
                    "POST",
                    base + "/mcp",
                    data=json.dumps({"jsonrpc": "2.0", "id": 41, "method": "tools/list", "params": {}}).encode("utf-8"),
                    headers=sub_hdrs,
                    raw=True,
                    timeout=60,
                )
                assert st_l == 200, f"subdomain tools/list -> {st_l}: {body_l[:200]}"
                tools = parse_rpc(body_l, want_id=41)["result"]["tools"]
                assert isinstance(tools, list), f"subdomain tools/list invalid: {tools!r}"
                return f"Host={subdomain_host} -> {res_url} ({len(tools)} tools)"
            finally:
                if "Mcp-Session-Id" in sub_hdrs:
                    st_d, _, _ = req("DELETE", base + "/mcp", headers=sub_hdrs, timeout=15)
                    assert st_d == 200, f"subdomain DELETE /mcp failed ({st_d})"

        runner.run("Host-based subdomain routing", _step_subdomain_routing)
    else:
        runner.skip("Host-based subdomain routing", "pass --subdomain-host to enable")

    # 20) Optional unified OAuth pending approval via /oauth/authorize/status + Admin approve
    if admin_url and check_unified_oauth:
        def _step_unified_oauth_approval():
            ver_u, chal_u = _pkce_pair()
            st_u = secrets.token_urlsafe(8)
            q_u = urllib.parse.urlencode({
                "response_type": "code",
                "client_id": state["cid"],
                "redirect_uri": REDIRECT,
                "state": st_u,
                "code_challenge": chal_u,
                "code_challenge_method": "S256",
                "scope": "mcp:read",
            })
            st_g, _, body_g = req("GET", base + "/oauth/authorize?" + q_u, timeout=15)
            assert st_g == 200, f"GET /oauth/authorize -> {st_g}: {body_g[:200]}"
            m_req = re.search(r'name="request_id"\s+value="([^"]+)"', body_g)
            assert m_req, "request_id hidden input missing on consent page"
            req_id = m_req.group(1)

            # Poll /oauth/authorize/status -> must be pending
            st_p1, _, body_p1 = req(
                "GET",
                base + "/oauth/authorize/status?id=" + urllib.parse.quote(req_id),
                timeout=10,
            )
            assert st_p1 == 200 and json.loads(body_p1).get("status") == "pending", (
                f"expected pending status, got {st_p1}: {body_p1[:200]}"
            )

            # Approve via Admin API with CSRF token
            cookie_val, csrf_tok = _admin_login()
            admin_hdrs = {
                "Cookie": cookie_val,
                "Content-Type": "application/json",
                "Origin": admin_url,
                "X-CSRF-Token": csrf_tok,
            }
            st_ap, _, body_ap = req(
                "POST",
                f"{admin_url}/api/oauth/pending/{urllib.parse.quote(req_id)}/approve",
                data=b"{}",
                headers=admin_hdrs,
                raw=True,
                timeout=15,
            )
            assert st_ap == 200, f"Admin approve pending {req_id} -> {st_ap}: {body_ap[:200]}"
            ap_data = json.loads(body_ap)
            assert ap_data.get("redirect_url"), f"missing redirect_url in admin approve response: {ap_data!r}"

            # Poll /oauth/authorize/status -> must now be approved with matching redirect_url
            st_p2, _, body_p2 = req(
                "GET",
                base + "/oauth/authorize/status?id=" + urllib.parse.quote(req_id),
                timeout=10,
            )
            assert st_p2 == 200, f"status poll after approve -> {st_p2}: {body_p2[:200]}"
            p2_data = json.loads(body_p2)
            assert p2_data.get("status") == "approved" and p2_data.get("redirect_url") == ap_data["redirect_url"], (
                f"unexpected approved status payload: {p2_data!r}"
            )

            # Exchange issued authorization code at /oauth/token
            code_u = urllib.parse.parse_qs(urllib.parse.urlparse(p2_data["redirect_url"]).query)["code"][0]
            st_tk, _, body_tk = req(
                "POST",
                base + "/oauth/token",
                data={
                    "grant_type": "authorization_code",
                    "code": code_u,
                    "redirect_uri": REDIRECT,
                    "client_id": state["cid"],
                    "client_secret": state["csec"],
                    "code_verifier": ver_u,
                },
                timeout=15,
            )
            assert st_tk == 200 and json.loads(body_tk).get("access_token"), (
                f"unified OAuth token exchange failed ({st_tk}): {body_tk[:200]}"
            )
            req("POST", admin_url + "/api/auth/logout", data=b"{}", headers=admin_hdrs, raw=True, timeout=10)
            return f"pending {req_id} approved via Admin API, status polled, token exchanged"

        runner.run("Unified OAuth pending approval (/oauth/authorize/status + Admin)", _step_unified_oauth_approval)
    else:
        runner.skip("Unified OAuth pending approval (/oauth/authorize/status + Admin)", "pass --admin-url and --check-unified-oauth to enable")

    ok = runner.summary()
    if not ok:
        raise SystemExit(1)
    print("ALL PASS", flush=True)


if __name__ == "__main__":
    main()
