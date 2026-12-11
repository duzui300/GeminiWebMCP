#!/usr/bin/env python3
"""End-to-end flow test for the Desktop Commander MCP OAuth proxy.

Runs ON the host (reads owner_code from the conf dir locally, so the secret
never leaves the machine). Exercises: DCR -> authorize (owner_code) ->
token (PKCE) -> MCP initialize/tools/list/tools/call -> refresh with the
SAME refresh token twice (non-rotation check) -> second authorize using
only the login cookie (one-click approval check).
"""
import base64
import hashlib
import json
import os
import re
import secrets
import sys
import urllib.request
import urllib.error

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8020"
CONF = os.path.expanduser(os.environ.get("MCP_PROXY_CONF", "~/.config/mcp-auth-proxy"))
REDIRECT = "https://example.com/callback"  # NOT trusted: owner_code always required
# Trusted redirect host (one-click allowed). Must match the server's
# MCP_TRUSTED_REDIRECT_HOSTS (first entry; default
# oauth-redirect.googleusercontent.com).
_TRUSTED_HOST = (os.environ.get("MCP_TRUSTED_REDIRECT_HOSTS")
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


_OPENER = urllib.request.build_opener(_NoRedirect)


def req(method, url, data=None, headers=None, raw=False, timeout=30):
    h = dict(headers or {})
    body = None
    if data is not None:
        if raw:
            body = data if isinstance(data, bytes) else data.encode()
        else:
            body = urllib.parse.urlencode(data).encode() if isinstance(data, dict) else data
            h.setdefault("Content-Type", "application/x-www-form-urlencoded")
    r = urllib.request.Request(url, data=body, method=method, headers=h)
    try:
        with _OPENER.open(r, timeout=timeout) as resp:
            return resp.status, resp.headers, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read().decode("utf-8", "replace")


import urllib.parse  # noqa: E402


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


def main():
    owner = open(os.path.join(CONF, "owner_code"), "r", encoding="utf-8").read().strip()

    # 1) DCR
    st, _, body = req("POST", BASE + "/oauth/register",
                      data=json.dumps({"redirect_uris": [REDIRECT, TRUSTED_REDIRECT, SUBDOMAIN_REDIRECT],
                                       "client_name": "flow-test"}).encode(),
                      headers={"Content-Type": "application/json"}, raw=True)
    assert st == 201, f"DCR failed {st}: {body}"
    cli = json.loads(body)
    cid, csec = cli["client_id"], cli["client_secret"]
    print("1. DCR ok:", cid)

    # 2) authorize with owner_code (+PKCE)
    verifier = secrets.token_urlsafe(32)
    chal = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    q = urllib.parse.urlencode({
        "response_type": "code", "client_id": cid, "redirect_uri": REDIRECT,
        "state": "xyz", "code_challenge": chal, "code_challenge_method": "S256",
        "scope": "mcp:read mcp:write"})
    st, _, body = req("GET", BASE + "/oauth/authorize?" + q)
    assert st == 200 and "owner_code" in body, f"authorize form {st}"
    # The owner_code input must be INSIDE the <form> element, otherwise a
    # browser submit never sends it (regression check for the form bug).
    f0, f1 = body.find("<form"), body.find("</form>")
    i0 = body.find('name="owner_code"')
    assert f0 != -1 and f0 < i0 < f1, "owner_code input is outside the form"
    print("2. authorize form ok (owner_code input inside form)")
    st, hdrs, body = req("POST", BASE + "/oauth/authorize", data={
        "client_id": cid, "redirect_uri": REDIRECT, "state": "xyz",
        "scope": "mcp:read mcp:write", "code_challenge": chal,
        "code_challenge_method": "S256", "owner_code": owner})
    assert st == 302, f"authorize submit {st}: {body}"
    loc = hdrs.get("Location", "")
    code = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query)["code"][0]
    cookie = hdrs.get("Set-Cookie", "")
    assert "mcp_owner=" in cookie, "login cookie not set"
    print("3. authorize submit ok (code + login cookie issued)")

    # 3) token exchange
    st, _, body = req("POST", BASE + "/oauth/token", data={
        "grant_type": "authorization_code", "code": code,
        "redirect_uri": REDIRECT, "client_id": cid, "client_secret": csec,
        "code_verifier": verifier})
    assert st == 200, f"token {st}: {body}"
    tok = json.loads(body)
    at, rt = tok["access_token"], tok["refresh_token"]
    print(f"4. token ok (expires_in={tok.get('expires_in')})")
    assert tok.get("expires_in", 0) >= 30 * 86400, "access TTL is not 30 days"

    # 4) MCP initialize + tools/list + tools/call
    auth = {"Authorization": f"Bearer {at}",
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json"}
    st, hdrs, body = req("POST", BASE + "/mcp", data=json.dumps({
        "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-03-26", "capabilities": {},
            "clientInfo": {"name": "flow-test", "version": "1.0"}}}).encode(),
        headers=auth, raw=True, timeout=120)
    assert st == 200, f"initialize {st}: {body[:200]}"
    assert hdrs.get("Access-Control-Allow-Origin") == "*", \
        f"POST /mcp missing CORS Access-Control-Allow-Origin: {hdrs}"
    assert "Mcp-Session-Id" in hdrs.get("Access-Control-Expose-Headers", ""), \
        f"POST /mcp missing CORS Expose-Headers: {hdrs}"
    sess = hdrs.get("Mcp-Session-Id")
    if sess:
        auth["Mcp-Session-Id"] = sess
    init = parse_rpc(body, want_id=1)
    assert init["result"].get("protocolVersion", "") >= "2025-03-26", \
        f"unexpected downgraded protocolVersion: {init['result'].get('protocolVersion')}"
    print("5. MCP initialize ok:", init["result"]["serverInfo"],
          "protocol=" + init["result"].get("protocolVersion", ""))
    req("POST", BASE + "/mcp", data=json.dumps({
        "jsonrpc": "2.0", "method": "notifications/initialized"}).encode(),
        headers=auth, raw=True, timeout=120)
    st, _, body = req("POST", BASE + "/mcp", data=json.dumps({
        "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}).encode(),
        headers=auth, raw=True, timeout=120)
    tools = parse_rpc(body, want_id=2)["result"]["tools"]
    names = [t["name"] for t in tools]
    print(f"6. tools/list ok ({len(names)} tools):", ", ".join(names[:8]), "...")
    if "list_directory" in names:
        st, _, body = req("POST", BASE + "/mcp", data=json.dumps({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
                "name": "list_directory",
                "arguments": {"path": os.path.expanduser("~")}}}).encode(),
            headers=auth, raw=True, timeout=120)
        res = parse_rpc(body, want_id=3)
        txt = res["result"]["content"][0]["text"]
        print("7. tools/call list_directory ok:", txt.splitlines()[0][:80])

    # 5) refresh twice with the SAME refresh token (non-rotation)
    for i in (1, 2):
        st, _, body = req("POST", BASE + "/oauth/token", data={
            "grant_type": "refresh_token", "refresh_token": rt,
            "client_id": cid, "client_secret": csec})
        assert st == 200, f"refresh #{i} {st}: {body}"
    print("8. refresh with same token x2 ok (non-rotating)")

    # 6) second authorize with ONLY the login cookie (one-click + CSRF check)
    #    -- allowed only for a TRUSTED redirect host.
    cookie_hdr = {"Cookie": cookie.split(";")[0]}
    qt = urllib.parse.urlencode({
        "response_type": "code", "client_id": cid, "redirect_uri": TRUSTED_REDIRECT,
        "state": "xyz", "code_challenge": chal, "code_challenge_method": "S256",
        "scope": "mcp:read mcp:write"})
    st, _, body = req("GET", BASE + "/oauth/authorize?" + qt, headers=cookie_hdr)
    assert st == 200 and "already signed in" in body, f"cookie form {st}"
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', body)
    assert m, "csrf_token missing from authorize form"
    csrf_tok = m.group(1)
    base_form = {"client_id": cid, "redirect_uri": TRUSTED_REDIRECT, "state": "xyz",
                 "scope": "mcp:read mcp:write", "code_challenge": chal,
                 "code_challenge_method": "S256"}
    # Without csrf_token, cookie-only POST must be rejected (CSRF protection).
    st_bad, _, _ = req("POST", BASE + "/oauth/authorize", data=base_form,
                       headers=cookie_hdr)
    assert st_bad == 403, f"expected 403 without csrf_token, got {st_bad}"
    st, hdrs, body = req("POST", BASE + "/oauth/authorize",
                         data=dict(base_form, csrf_token=csrf_tok), headers=cookie_hdr)
    assert st == 302, f"cookie authorize submit {st}: {body}"
    print("9. cookie-only authorize ok for trusted redirect (one-click + CSRF)")

    # 7) UNTRUSTED redirect: a valid login cookie must NOT give one-click.
    #    (Dynamic registration is open to anyone, so an attacker-registered
    #    client must never be approvable without typing owner_code.)
    st, _, body = req("GET", BASE + "/oauth/authorize?" + q, headers=cookie_hdr)
    assert st == 200 and "already signed in" not in body and 'name="owner_code"' in body, \
        "untrusted redirect offered one-click approval"
    assert "MCP_TRUSTED_REDIRECT_HOSTS" in body, "untrusted redirect warning missing"
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', body)
    ut_form = {"client_id": cid, "redirect_uri": REDIRECT, "state": "xyz",
               "scope": "mcp:read mcp:write", "code_challenge": chal,
               "code_challenge_method": "S256"}
    st, _, _ = req("POST", BASE + "/oauth/authorize",
                   data=dict(ut_form, csrf_token=m.group(1) if m else ""),
                   headers=cookie_hdr)
    assert st == 403, f"cookie+csrf approved an untrusted redirect ({st})"
    st, hdrs, _ = req("POST", BASE + "/oauth/authorize",
                      data=dict(ut_form, owner_code=owner), headers=cookie_hdr)
    assert st == 302, f"owner_code approval of untrusted redirect failed ({st})"
    print("10. untrusted redirect needs owner_code even with cookie")

    # 7b) A non-listed *.googleusercontent.com subdomain is UNTRUSTED too:
    #     the trusted check is exact-match, not a domain suffix match.
    q_sub = urllib.parse.urlencode({
        "response_type": "code", "client_id": cid,
        "redirect_uri": SUBDOMAIN_REDIRECT, "state": "xyz",
        "code_challenge": chal, "code_challenge_method": "S256",
        "scope": "mcp:read mcp:write"})
    st, _, body = req("GET", BASE + "/oauth/authorize?" + q_sub, headers=cookie_hdr)
    assert st == 200 and "already signed in" not in body \
        and 'name="owner_code"' in body, \
        "unlisted googleusercontent subdomain offered one-click approval"
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', body)
    sub_form = {"client_id": cid, "redirect_uri": SUBDOMAIN_REDIRECT, "state": "xyz",
                "scope": "mcp:read mcp:write", "code_challenge": chal,
                "code_challenge_method": "S256"}
    m_val = m.group(1) if m else ""
    st, _, _ = req("POST", BASE + "/oauth/authorize",
                   data=dict(sub_form, csrf_token=m_val),
                   headers=cookie_hdr)
    assert st == 403, f"cookie+csrf approved a subdomain redirect ({st})"
    print("11. unlisted *.googleusercontent.com subdomain needs owner_code")

    # 8) Non-ASCII secrets must be rejected cleanly (not crash the handler).
    st, _, _ = req("POST", BASE + "/oauth/authorize",
                   data=dict(ut_form, owner_code="\u00e9"))
    assert st == 403, f"non-ASCII owner_code -> {st} (expected 403)"
    st, _, _ = req("POST", BASE + "/mcp", data=b"{}", raw=True,
                   headers={"Authorization": "Bearer \u00e9"})
    assert st == 401, f"non-ASCII bearer -> {st} (expected 401)"
    print("12. non-ASCII owner_code / bearer rejected cleanly")

    # 9) Regression checks: path-scoped well-known, OIDC fallback, HEAD /mcp,
    #    CORS DELETE, non-dict JSON, DCR redirect_uris cap, GET PKCE plain,
    #    and public client (token_endpoint_auth_method=none) + PKCE S256.
    st, _, _ = req("GET", BASE + "/.well-known/oauth-protected-resource/mcp")
    assert st == 200, f"path-scoped well-known -> {st}"
    st, _, _ = req("GET", BASE + "/.well-known/openid-configuration")
    assert st == 200, f"openid-configuration -> {st}"
    st, hdrs, _ = req("OPTIONS", BASE + "/mcp")
    assert st == 204 and "DELETE" in hdrs.get("Access-Control-Allow-Methods", ""), \
        f"OPTIONS /mcp missing DELETE: {st} {hdrs}"
    assert "MCP-Protocol-Version" in hdrs.get("Access-Control-Allow-Headers", ""), \
        f"OPTIONS /mcp missing MCP-Protocol-Version: {hdrs}"
    st, hdrs, _ = req("HEAD", BASE + "/mcp")
    assert st == 401 and "WWW-Authenticate" in hdrs, f"unauth HEAD /mcp -> {st}"
    st, _, _ = req("HEAD", BASE + "/mcp", headers={"Authorization": f"Bearer {at}"})
    assert st == 200, f"auth HEAD /mcp -> {st}"
    for bad_json in (b"[]", b"null", b'"str"'):
        st, _, _ = req("POST", BASE + "/oauth/register", data=bad_json,
                       headers={"Content-Type": "application/json"}, raw=True)
        assert st == 400, f"DCR non-dict {bad_json!r} -> {st}"
        st, _, _ = req("POST", BASE + "/oauth/token", data=bad_json,
                       headers={"Content-Type": "application/json"}, raw=True)
        assert st == 400, f"token non-dict {bad_json!r} -> {st}"
    too_many = [f"https://example.com/cb{i}" for i in range(25)]
    st, _, _ = req("POST", BASE + "/oauth/register",
                   data=json.dumps({"redirect_uris": too_many}).encode(),
                   headers={"Content-Type": "application/json"}, raw=True)
    assert st == 400, f"DCR excessive redirect_uris -> {st}"
    q_plain = urllib.parse.urlencode({
        "response_type": "code", "client_id": cid, "redirect_uri": REDIRECT,
        "code_challenge": "plain-chal", "code_challenge_method": "plain"})
    st, _, _ = req("GET", BASE + "/oauth/authorize?" + q_plain)
    assert st == 400, f"GET authorize plain PKCE -> {st}"
    st, _, body = req("POST", BASE + "/oauth/register",
                      data=json.dumps({"redirect_uris": [REDIRECT],
                                       "client_name": "public-cli",
                                       "token_endpoint_auth_method": "none"}).encode(),
                      headers={"Content-Type": "application/json"}, raw=True)
    assert st == 201, f"public DCR failed {st}: {body}"
    pub = json.loads(body)
    assert pub.get("token_endpoint_auth_method") == "none" and "client_secret" not in pub, \
        f"public DCR unexpected payload: {pub}"
    pub_cid = pub["client_id"]
    st, hdrs, body = req("POST", BASE + "/oauth/authorize", data={
        "client_id": pub_cid, "redirect_uri": REDIRECT, "state": "pub",
        "scope": "mcp:read mcp:write", "code_challenge": chal,
        "code_challenge_method": "S256", "owner_code": owner})
    assert st == 302, f"public authorize submit {st}: {body}"
    pub_code = urllib.parse.parse_qs(urllib.parse.urlparse(hdrs.get("Location", "")).query)["code"][0]
    st, _, body = req("POST", BASE + "/oauth/token", data={
        "grant_type": "authorization_code", "code": pub_code,
        "redirect_uri": REDIRECT, "client_id": pub_cid, "code_verifier": verifier})
    assert st == 200, f"public token exchange failed {st}: {body}"
    # Mixed-case Application/JSON with null optional fields (e.g. client_secret: null)
    # must succeed, while nested dict/list fields must be rejected with 400.
    st, _, body = req("POST", BASE + "/oauth/token",
                      data=json.dumps({"grant_type": "refresh_token", "refresh_token": rt,
                                       "client_id": cid, "client_secret": csec,
                                       "resource": None}).encode(),
                      headers={"Content-Type": "Application/JSON; charset=utf-8"}, raw=True)
    assert st == 200, f"mixed-case JSON token refresh with null field failed {st}: {body}"
    st, _, _ = req("POST", BASE + "/oauth/token",
                   data=json.dumps({"grant_type": "refresh_token", "refresh_token": ["bad"],
                                    "client_id": cid, "client_secret": csec}).encode(),
                   headers={"Content-Type": "application/json"}, raw=True)
    assert st == 400, f"nested list in token JSON should return 400, got {st}"
    # Accept header q-weight negotiation: application/json;q=0 must yield SSE.
    sse_hdrs = dict(auth, Accept="text/event-stream, application/json;q=0")
    st, hdrs, body = req("POST", BASE + "/mcp", data=json.dumps({
        "jsonrpc": "2.0", "id": 99, "method": "tools/list", "params": {}}).encode(),
        headers=sse_hdrs, raw=True, timeout=60)
    assert st == 200 and "text/event-stream" in hdrs.get("Content-Type", "").lower(), \
        f"q=0 JSON negotiation did not return SSE: {st} {hdrs.get('Content-Type')}"
    print("13. regression checks ok (well-known, HEAD, CORS, non-dict JSON, DCR caps, public PKCE, q-weight)")

    # 10) ChatGPT web redirect one-click check + multi-session shared bridge check
    if "MCP_TRUSTED_REDIRECT_HOSTS" not in os.environ:
        cgpt_redirect = "https://chatgpt.com/connector_platform_oauth_redirect"
        st, _, body = req("POST", BASE + "/oauth/register",
                          data=json.dumps({"redirect_uris": [cgpt_redirect],
                                           "client_name": "chatgpt-test",
                                           "token_endpoint_auth_method": "none"}).encode(),
                          headers={"Content-Type": "application/json"}, raw=True)
        assert st == 201, f"chatgpt DCR failed {st}: {body}"
        cgpt_cid = json.loads(body)["client_id"]
        q_cgpt = urllib.parse.urlencode({
            "response_type": "code", "client_id": cgpt_cid,
            "redirect_uri": cgpt_redirect, "state": "cgpt",
            "code_challenge": chal, "code_challenge_method": "S256",
            "scope": "mcp:read mcp:write"})
        st, _, body = req("GET", BASE + "/oauth/authorize?" + q_cgpt, headers=cookie_hdr)
        assert st == 200 and "already signed in" in body, f"chatgpt.com not trusted for one-click ({st})"
        m = re.search(r'name="csrf_token"\s+value="([^"]+)"', body)
        assert m, "csrf_token missing for chatgpt form"
        st, _, _ = req("POST", BASE + "/oauth/authorize", data={
            "client_id": cgpt_cid, "redirect_uri": cgpt_redirect, "state": "cgpt",
            "scope": "mcp:read mcp:write", "code_challenge": chal,
            "code_challenge_method": "S256", "csrf_token": m.group(1)},
            headers=cookie_hdr)
        assert st == 302, f"chatgpt one-click authorize failed ({st})"

    # Open two parallel MCP sessions and verify bounded-pool routing + DELETE /mcp.
    bridge_port = os.environ.get("MCP_UPSTREAM_PORT", "8010")
    st_b, _, b_body = req("GET", f"http://127.0.0.1:{bridge_port}/healthz", timeout=5)
    assert st_b == 200, f"bridge /healthz failed ({st_b}): {b_body}"
    b_before = json.loads(b_body)
    assert b_before.get("ok") is True and b_before.get("pool_size", 0) >= 1, f"bad bridge healthz: {b_before}"

    open_headers = []
    for idx in (1, 2):
        h_s = {"Authorization": f"Bearer {at}",
               "Accept": "application/json, text/event-stream",
               "Content-Type": "application/json"}
        st, hdrs, body = req("POST", BASE + "/mcp", data=json.dumps({
            "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
                "protocolVersion": "2025-03-26", "capabilities": {},
                "clientInfo": {"name": f"multi-{idx}", "version": "1.0"}}}).encode(),
            headers=h_s, raw=True, timeout=60)
        assert st == 200, f"multi-session init #{idx} failed {st}: {body[:200]}"
        sid_i = hdrs.get("Mcp-Session-Id")
        assert sid_i, f"multi-session #{idx} missing Mcp-Session-Id"
        h_s["Mcp-Session-Id"] = sid_i
        st, _, body = req("POST", BASE + "/mcp", data=json.dumps({
            "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}).encode(),
            headers=h_s, raw=True, timeout=60)
        assert st == 200 and len(parse_rpc(body, want_id=2)["result"]["tools"]) >= 20
        open_headers.append(h_s)

    st_b, _, b_body = req("GET", f"http://127.0.0.1:{bridge_port}/healthz", timeout=5)
    assert st_b == 200, f"bridge /healthz post-multi failed ({st_b})"
    b_mid = json.loads(b_body)
    if b_mid.get("pool_size", 1) > 1:
        assert b_mid.get("alive_workers", 0) >= 2, f"expected >=2 alive pool workers, got {b_mid}"

    for h_s in open_headers:
        st_del, _, del_body = req("DELETE", BASE + "/mcp", headers=h_s, timeout=15)
        assert st_del == 200, f"DELETE /mcp failed ({st_del}): {del_body}"
    print("14. ChatGPT one-click + parallel bounded-pool sessions + DELETE /mcp ok")

    print("ALL PASS")


if __name__ == "__main__":
    main()
