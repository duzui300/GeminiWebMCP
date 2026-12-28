#!/usr/bin/env python3
"""Wave 19A: Proxy & OAuth hardening regression tests (Issues 1-7).

Python 3.9+ stdlib only.
"""
from __future__ import annotations

import base64
from email.message import Message
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
import urllib.parse

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from common import envfile as common_envfile  # noqa: E402
from common import oauth_store as common_oauth_store  # noqa: E402
from proxy import (  # noqa: E402
    cli as proxy_cli,
    config,
    consent_guard,
    errors as proxy_errors,
    oauth,
    oauth_approval,
    oauth_authorize,
    oauth_clients,
    oauth_consent,
    origin as origin_mod,
    routing,
    security,
    store,
)
import server  # noqa: E402


def _s256(verifier: str) -> str:
    return base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode("ascii")).digest()
    ).rstrip(b"=").decode("ascii")


class _FakeHandler:
    def __init__(
        self,
        headers: dict[str, str],
        *,
        client_address: tuple[str, int] = ("127.0.0.1", 55555),
    ) -> None:
        self.headers = Message()
        for k, v in headers.items():
            self.headers[k] = v
        self.client_address = client_address

    def address_string(self) -> str:
        return self.client_address[0]


class Wave19AProxyOAuthHardeningTests(unittest.TestCase):
    """End-to-end and unit tests covering all 7 Wave 19A issues."""

    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="wave19a_proxy_")
        self.owner_code = "owner_wave19a_secret"
        self.bridge_token = "bridge_wave19a_secret"
        self.cookie_secret = "cookie_wave19a_secret"
        self.master_bearer = "master_wave19a_secret"
        for name, val in (
            ("owner_code", self.owner_code),
            ("bridge_token", self.bridge_token),
            ("cookie_secret", self.cookie_secret),
            ("master_bearer", self.master_bearer),
        ):
            p = os.path.join(self.tmp, name)
            with open(p, "w", encoding="utf-8") as fh:
                fh.write(val + "\n")
            os.chmod(p, 0o600)

        self.reg_path = os.path.join(self.tmp, "mcp_servers.json")
        with open(self.reg_path, "w", encoding="utf-8") as fh:
            json.dump({
                "version": 1,
                "default_server": "alpha",
                "servers": {
                    "alpha": {
                        "command": "echo",
                        "args": ["alpha"],
                        "enabled": True,
                        "host_alias": "alpha",
                        "auth": {"scopes": ["mcp:read", "mcp:write"]},
                    },
                },
            }, fh)

        self._orig_env = dict(os.environ)
        os.environ["MCP_PROXY_CONF"] = self.tmp
        os.environ["MCP_REGISTRY_FILE"] = self.reg_path
        os.environ["MCP_PUBLIC_HOST"] = "primary.example.com"
        os.environ["MCP_PUBLIC_BASE_DOMAIN"] = "mcp.example.com"
        os.environ["MCP_TRUSTED_REDIRECT_HOSTS"] = "gemini.google.com,chatgpt.com"
        os.environ["MCP_ALLOW_REMOTE"] = "0"
        os.environ["MCP_DCR_MAX_CLIENTS"] = "50"
        os.environ["MCP_MAX_PENDING_REQUESTS"] = "20"

        config.reload_config()
        store.reset_state()
        security.reset_state()

        self.srv = server.ProxyServer(("127.0.0.1", 0), server.Handler)
        self.port = self.srv.server_address[1]
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()
        self.thread.join(timeout=3)
        os.environ.clear()
        os.environ.update(self._orig_env)
        config.reload_config()
        store.reset_state()
        security.reset_state()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _req(
        self,
        method: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        body: bytes = b"",
    ) -> tuple[int, dict[str, str], bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            hdrs = {"Host": "primary.example.com"}
            if headers:
                hdrs.update(headers)
            conn.request(method, path, body=body, headers=hdrs)
            resp = conn.getresponse()
            raw = resp.read()
            resp_hdrs = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, resp_hdrs, raw
        finally:
            conn.close()

    def _internal_headers(self) -> dict[str, str]:
        return {
            "Host": f"127.0.0.1:{self.port}",
            "X-Bridge-Token": self.bridge_token,
        }

    def _dcr(
        self,
        *,
        redirect_uri: str = "https://gemini.google.com/cb",
        auth_method: str = "client_secret_post",
        name: str = "Wave19A Client",
    ) -> dict[str, str]:
        payload = json.dumps({
            "client_name": name,
            "redirect_uris": [redirect_uri],
            "token_endpoint_auth_method": auth_method,
        }).encode("utf-8")
        st, _, raw = self._req(
            "POST",
            "/oauth/register",
            headers={"Content-Type": "application/json"},
            body=payload,
        )
        self.assertEqual(st, 201, raw)
        return json.loads(raw)

    # ------------------------------------------------------------------
    # Issue 1: OAuth auto-restore revocation, downgrade, cross-site, race
    # ------------------------------------------------------------------

    def test_issue1_revoked_client_is_never_resurrected_by_auto_restore(self) -> None:
        cli = self._dcr()
        cid = cli["client_id"]
        st_rev, _, raw_rev = self._req(
            "POST",
            f"/internal/oauth/clients/{cid}/revoke",
            headers=self._internal_headers(),
        )
        self.assertEqual(st_rev, 200, raw_rev)

        with store._lock:
            data = store._load_store_readonly()
            self.assertTrue(common_oauth_store.is_client_revoked(data, cid))

        chal = _s256("wave19a_revoked_verifier_0123456789abcdef")
        qs = urllib.parse.urlencode({
            "response_type": "code",
            "client_id": cid,
            "redirect_uri": "https://gemini.google.com/cb",
            "scope": "mcp:read",
            "code_challenge": chal,
            "code_challenge_method": "S256",
            "state": "st_rev",
        })
        dcr_before = len(security._dcr_times_global)
        st, _, raw = self._req("GET", f"/oauth/authorize?{qs}")
        self.assertEqual(st, 400, raw)
        obj = json.loads(raw)
        self.assertEqual(obj["error"], "invalid_client")
        self.assertTrue(obj.get("reregister_required"))
        self.assertIn("revoked", obj.get("error_description", "").lower())
        self.assertEqual(len(security._dcr_times_global), dcr_before)
        with store._lock:
            self.assertNotIn(cid, store._load_store_readonly()["clients"])

    def test_issue1_cross_site_unauthenticated_get_does_not_mutate_store_or_burn_quota(self) -> None:
        chal = _s256("wave19a_cross_site_verifier_0123456789abcdef")
        for idx, extra_hdrs in enumerate((
            {"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"},
            {"Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "image"},
            {"Referer": "https://evil.example.org/attack.html"},
        )):
            cid = f"mcp_cli_CrossSiteProbe00{idx}"
            qs = urllib.parse.urlencode({
                "response_type": "code",
                "client_id": cid,
                "redirect_uri": "https://gemini.google.com/cb",
                "scope": "mcp:read",
                "code_challenge": chal,
                "code_challenge_method": "S256",
                "state": "st_xsite",
            })
            dcr_before = len(security._dcr_times_global)
            st, _, raw = self._req("GET", f"/oauth/authorize?{qs}", headers=extra_hdrs)
            self.assertEqual(st, 400, (extra_hdrs, raw))
            self.assertEqual(json.loads(raw)["error"], "invalid_client")
            self.assertEqual(len(security._dcr_times_global), dcr_before)
            with store._lock:
                self.assertNotIn(cid, store._load_store_readonly()["clients"])

    def test_issue1_evicted_confidential_client_cannot_be_downgraded_and_race_preserves_secret(self) -> None:
        data = store._empty_store()
        data["clients"]["mcp_cli_ConfBasic12345"] = {
            "secret": "top_secret_val",
            "auth_method": "client_secret_basic",
            "redirect_uris": ["https://gemini.google.com/cb"],
            "name": "Confidential Basic",
            "created": 100,
        }
        # Evicting confidential client marks it revoked so auto-restore cannot downgrade it.
        self.assertTrue(oauth_clients.evict_idle_clients(data, max_clients=1))
        self.assertNotIn("mcp_cli_ConfBasic12345", data["clients"])
        self.assertTrue(common_oauth_store.is_client_revoked(data, "mcp_cli_ConfBasic12345"))
        self.assertFalse(
            oauth_clients.restore_public_client(
                data, "mcp_cli_ConfBasic12345", "https://gemini.google.com/cb", max_clients=10
            )
        )

        # Concurrent race: client already registered before lock is acquired must keep its secret.
        with store._lock, store.store_file_lock():
            cur = store._load_store()
            cur["clients"]["mcp_cli_RaceClient1234"] = {
                "secret": "race_secret_value",
                "auth_method": "client_secret_basic",
                "redirect_uris": ["https://gemini.google.com/cb"],
                "name": "Real Confidential",
                "created": int(time.time()),
            }
            store._save_store(cur)

        outcome, info = oauth_authorize._try_restore_under_lock(
            "mcp_cli_RaceClient1234", "https://evil.example.com/cb"
        )
        self.assertEqual(outcome, "existing")
        self.assertIsNotNone(info)
        assert info is not None
        self.assertEqual(info[0], ["https://gemini.google.com/cb"])
        self.assertEqual(info[1], "race_secret_value")
        self.assertEqual(info[2], "Real Confidential")

    # ------------------------------------------------------------------
    # Issue 2: Pending eviction, state binding, status polling, refresh lock
    # ------------------------------------------------------------------

    def test_issue2_pending_flood_preserves_approved_and_evict_idle_protects_pending_clients(self) -> None:
        cli = self._dcr()
        cid = cli["client_id"]
        chal = _s256("wave19a_flood_verifier_0123456789abcdef")
        qs = urllib.parse.urlencode({
            "response_type": "code",
            "client_id": cid,
            "redirect_uri": "https://gemini.google.com/cb",
            "scope": "mcp:read",
            "code_challenge": chal,
            "code_challenge_method": "S256",
            "state": "st_keep",
        })
        st, _, raw = self._req("GET", f"/oauth/authorize?{qs}")
        self.assertEqual(st, 200)
        req_id = re.search(r'name="request_id"\s+value="([^"]+)"', raw.decode("utf-8")).group(1)

        # Idle client eviction must NOT drop a client with an active pending request.
        with store._lock:
            snap = store._load_store()
            self.assertFalse(oauth_clients.evict_idle_clients(snap, max_clients=1))
            self.assertIn(cid, snap["clients"])

        # Approve the pending request, then flood with new unauthenticated GET requests.
        st_a, _, _ = self._req(
            "POST", f"/internal/oauth/pending/{req_id}/approve", headers=self._internal_headers()
        )
        self.assertEqual(st_a, 200)

        with mock.patch.object(config, "MAX_PENDING_REQUESTS", 3):
            for i in range(6):
                st_f, _, _ = self._req("GET", f"/oauth/authorize?{qs}&state=flood_{i}")
                self.assertEqual(st_f, 200)
            with store._lock:
                pending_map = store._load_store_readonly()["pending"]
                self.assertIn(req_id, pending_map)
                self.assertEqual(pending_map[req_id]["status"], "approved")

    def test_issue2_submit_enforces_state_binding_and_status_hides_redeemed_code_and_throttles(self) -> None:
        cli = self._dcr()
        verifier = "wave19a_state_status_verifier_0123456789"
        chal = _s256(verifier)
        qs = urllib.parse.urlencode({
            "response_type": "code",
            "client_id": cli["client_id"],
            "redirect_uri": "https://gemini.google.com/cb",
            "scope": "mcp:read",
            "code_challenge": chal,
            "code_challenge_method": "S256",
            "state": "expected_state_19a",
        })
        st, _, raw = self._req("GET", f"/oauth/authorize?{qs}")
        self.assertEqual(st, 200)
        page = raw.decode("utf-8")
        req_id = re.search(r'name="request_id"\s+value="([^"]+)"', page).group(1)
        csrf = re.search(r'name="csrf_token"\s+value="([^"]+)"', page).group(1)

        # Tampered state on POST /oauth/authorize must be rejected.
        bad_form = {
            "request_id": req_id,
            "csrf_token": csrf,
            "client_id": cli["client_id"],
            "redirect_uri": "https://gemini.google.com/cb",
            "state": "tampered_state_19a",
            "scope": "mcp:read",
            "code_challenge": chal,
            "code_challenge_method": "S256",
            "resource": "https://primary.example.com/mcp",
            "owner_code": self.owner_code,
        }
        st_bad, _, raw_bad = self._req(
            "POST",
            "/oauth/authorize",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            body=urllib.parse.urlencode(bad_form).encode("utf-8"),
        )
        self.assertEqual(st_bad, 400, raw_bad)
        self.assertEqual(json.loads(raw_bad)["error"], "invalid_request")

        # Approve with matching state, verify status returns redirect_url BEFORE redemption.
        good_form = dict(bad_form, state="expected_state_19a")
        st_ok, hdrs_ok, _ = self._req(
            "POST",
            "/oauth/authorize",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            body=urllib.parse.urlencode(good_form).encode("utf-8"),
        )
        self.assertEqual(st_ok, 302)
        redir_url = hdrs_ok["location"]
        code = urllib.parse.parse_qs(urllib.parse.urlsplit(redir_url).query)["code"][0]

        st_s1, _, raw_s1 = self._req("GET", f"/oauth/authorize/status?id={req_id}")
        self.assertEqual(st_s1, 200)
        self.assertEqual(json.loads(raw_s1)["redirect_url"], redir_url)

        # Redeem code at /oauth/token -> status must stop returning plaintext code!
        tok_form = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "https://gemini.google.com/cb",
            "client_id": cli["client_id"],
            "client_secret": cli["client_secret"],
            "code_verifier": verifier,
        }
        st_tok, _, raw_tok = self._req(
            "POST",
            "/oauth/token",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            body=urllib.parse.urlencode(tok_form).encode("utf-8"),
        )
        self.assertEqual(st_tok, 200, raw_tok)

        st_s2, _, raw_s2 = self._req("GET", f"/oauth/authorize/status?id={req_id}")
        self.assertEqual(st_s2, 200)
        obj_s2 = json.loads(raw_s2)
        self.assertEqual(obj_s2.get("status"), "expired")
        self.assertNotIn("redirect_url", obj_s2)
        self.assertNotIn(code, raw_s2.decode("utf-8"))

        # Status endpoint rate limiting returns 429 with Retry-After.
        with mock.patch.object(config, "AUTHORIZE_STATUS_MAX_PER_WINDOW", 2):
            security.reset_state()
            self._req("GET", f"/oauth/authorize/status?id={req_id}")
            self._req("GET", f"/oauth/authorize/status?id={req_id}")
            st_lim, hdrs_lim, _ = self._req("GET", f"/oauth/authorize/status?id={req_id}")
            self.assertEqual(st_lim, 429)
            self.assertIn("retry-after", hdrs_lim)

    def test_issue2_refresh_verifies_client_auth_before_acquiring_store_lock(self) -> None:
        with mock.patch.object(store, "store_file_lock") as lock_mock:
            st, _, raw = self._req(
                "POST",
                "/oauth/token",
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                body=urllib.parse.urlencode({
                    "grant_type": "refresh_token",
                    "refresh_token": "mcp_rt_nonexistent",
                    "client_id": "mcp_cli_unauthed",
                    "client_secret": "wrong_secret",
                }).encode("utf-8"),
            )
            self.assertEqual(st, 400, raw)
            self.assertEqual(json.loads(raw)["error"], "invalid_client")
            lock_mock.assert_not_called()

    # ------------------------------------------------------------------
    # Issue 3: Remote Host header spoofing must not set loopback trust
    # ------------------------------------------------------------------

    def test_issue3_remote_peer_spoofing_loopback_host_is_rejected(self) -> None:
        with mock.patch.object(config, "ALLOW_REMOTE", True):
            remote_h = _FakeHandler(
                {"Host": "127.0.0.1:8020", "Origin": "http://127.0.0.1:8020"},
                client_address=("203.0.113.5", 44444),
            )
            self.assertIsNone(origin_mod._resolve_request_context(remote_h))
            self.assertFalse(security._valid_authorize_origin(remote_h))

            local_h = _FakeHandler(
                {"Host": "127.0.0.1:8020", "Origin": "http://127.0.0.1:8020"},
                client_address=("127.0.0.1", 44444),
            )
            resolved_local = origin_mod._resolve_request_context(local_h)
            self.assertIsNotNone(resolved_local)
            assert resolved_local is not None
            self.assertTrue(resolved_local.is_loopback)
            self.assertTrue(security._valid_authorize_origin(local_h, req_origin=resolved_local))

    # ------------------------------------------------------------------
    # Issue 4: OAuth error caps, Retry-After on client-limit 429, retryable
    # ------------------------------------------------------------------

    def test_issue4_length_cap_names_cap_client_limit_has_retry_after_and_retryable_flag(self) -> None:
        cli = self._dcr()
        chal = _s256("wave19a_cap_verifier_0123456789abcdef")
        qs = urllib.parse.urlencode({
            "response_type": "code",
            "client_id": cli["client_id"],
            "redirect_uri": "https://gemini.google.com/cb",
            "scope": "mcp:read",
            "code_challenge": chal,
            "code_challenge_method": "S256",
            "state": "x" * 250,
        })
        with mock.patch.object(config, "AUTHORIZE_MAX_STATE_LEN", 100):
            st, _, raw = self._req("GET", f"/oauth/authorize?{qs}")
        self.assertEqual(st, 400)
        obj = json.loads(raw)
        self.assertEqual(obj["error"], "invalid_request")
        self.assertIn("state", obj["error_description"])
        self.assertIn("100", obj["error_description"])
        self.assertIs(obj.get("retryable"), False)

        # Client-limit 429 includes Retry-After header matching error_description and retryable=True.
        with store._lock, store.store_file_lock():
            data = store._load_store()
            data["access"]["mcp_at_active"] = {
                "client_id": cli["client_id"],
                "scope": "mcp:read",
                "resource": "https://primary.example.com/mcp",
                "exp": time.time() + 3600,
                "created": time.time(),
            }
            store._save_store(data)
        with mock.patch.object(config, "DCR_MAX_CLIENTS", 1):
            st_lim, hdrs_lim, raw_lim = self._req(
                "POST",
                "/oauth/register",
                headers={"Content-Type": "application/json"},
                body=json.dumps({"redirect_uris": ["https://gemini.google.com/cb"]}).encode("utf-8"),
            )
        self.assertEqual(st_lim, 429, raw_lim)
        self.assertIn("retry-after", hdrs_lim)
        obj_lim = json.loads(raw_lim)
        self.assertIn(hdrs_lim["retry-after"], obj_lim["error_description"])
        self.assertIs(obj_lim.get("retryable"), True)

        # enrich_http_error_obj populates default retryable and preserves explicit override.
        enriched_default = proxy_errors.enrich_http_error_obj(429, {"error": "too_many_requests"})
        self.assertIs(enriched_default["retryable"], True)
        enriched_override = proxy_errors.enrich_http_error_obj(
            429, {"error": "too_many_requests", "retryable": False}
        )
        self.assertIs(enriched_override["retryable"], False)

    # ------------------------------------------------------------------
    # Issue 5: Admin GUI approval extends pending expiry & stays idempotent
    # ------------------------------------------------------------------

    def test_issue5_admin_approval_extends_pending_expiry_and_is_idempotent(self) -> None:
        cli = self._dcr()
        chal = _s256("wave19a_expiry_verifier_0123456789abcdef")
        qs = urllib.parse.urlencode({
            "response_type": "code",
            "client_id": cli["client_id"],
            "redirect_uri": "https://gemini.google.com/cb",
            "scope": "mcp:read",
            "code_challenge": chal,
            "code_challenge_method": "S256",
            "state": "st_exp",
        })
        st, _, raw = self._req("GET", f"/oauth/authorize?{qs}")
        self.assertEqual(st, 200)
        req_id = re.search(r'name="request_id"\s+value="([^"]+)"', raw.decode("utf-8")).group(1)

        # Move expires_at to 1 second from now (near expiry).
        near_exp = time.time() + 1.0
        with store._lock, store.store_file_lock():
            data = store._load_store()
            data["pending"][req_id]["expires_at"] = near_exp
            store._save_store(data)

        before = time.time()
        st_a, _, raw_a = self._req(
            "POST", f"/internal/oauth/pending/{req_id}/approve", headers=self._internal_headers()
        )
        self.assertEqual(st_a, 200, raw_a)
        redir1 = json.loads(raw_a)["redirect_url"]

        with store._lock:
            data_after = store._load_store()
            rec = data_after["pending"][req_id]
            self.assertGreaterEqual(rec["expires_at"], before + config.CSRF_TTL - 2.0)
            route = routing._resolve_target_resource("https://primary.example.com/mcp")
            codes_before = set(data_after["codes"].keys())
            st_rep, payload_rep, redir2 = oauth_approval.issue_code_for_pending(
                data_after,
                rec,
                client_id=cli["client_id"],
                redirect_uri="https://gemini.google.com/cb",
                state="st_exp",
                challenge=chal,
                method="S256",
                norm_scope="mcp:read",
                route=route,
                via="browser_owner_code",
            )
            self.assertEqual(st_rep, 200)
            self.assertEqual(redir2, redir1)
            self.assertEqual(payload_rep["decided_via"], "admin")
            self.assertEqual(set(data_after["codes"].keys()), codes_before)

    # ------------------------------------------------------------------
    # Issue 6: Env file loader includes all 17 proxy settings & safe redaction
    # ------------------------------------------------------------------

    def test_issue6_envfile_includes_17_proxy_settings_and_excludes_trivial_secret_values(self) -> None:
        required_17 = (
            "MCP_AUTHORIZE_MAX_QUERY_LEN",
            "MCP_AUTHORIZE_MAX_STATE_LEN",
            "MCP_AUTH_FAIL_DELAY",
            "MCP_AUTH_FAIL_MAX",
            "MCP_DCR_GLOBAL_MAX_PER_WINDOW",
            "MCP_DCR_MAX_CLIENTS",
            "MCP_DCR_MAX_PER_WINDOW",
            "MCP_DCR_MAX_REDIRECT_URIS",
            "MCP_DCR_MAX_REDIRECT_URI_LEN",
            "MCP_DCR_WINDOW",
            "MCP_FORM_MAX_BYTES",
            "MCP_MAX_ACCESS_PER_CLIENT",
            "MCP_MAX_PENDING_REQUESTS",
            "MCP_MAX_REFRESH_PER_CLIENT",
            "MCP_OWNER_COOKIE_TTL",
            "MCP_REFRESH_ROTATE",
            "MCP_UPSTREAM_SSE_TIMEOUT",
        )
        for key in required_17:
            self.assertIn(key, common_envfile.SAFE_ENV_FILE_KEYS)

        for stale in (
            "MCP_ALLOW_UNTRUSTED_REDIRECTS",
            "MCP_AUTH_FAIL_LIMIT",
            "MCP_CODE_TTL",
            "MCP_DCR_RATE_LIMIT",
            "MCP_DCR_RATE_WINDOW",
        ):
            self.assertNotIn(stale, common_envfile.SAFE_ENV_FILE_KEYS)

        env_path = os.path.join(self.tmp, "env")
        with open(env_path, "w", encoding="utf-8") as fh:
            fh.write(
                "MCP_REFRESH_ROTATE=0\n"
                "MCP_DCR_MAX_CLIENTS=200\n"
                "MCP_AUTH_FAIL_MAX=5\n"
                "MCP_UPSTREAM_SSE_TIMEOUT=600\n"
                "UNKNOWN_NUMERIC=0\n"
                "UNKNOWN_BOOL=true\n"
                "MCP_BRIDGE_TOKEN=actual_secret_token_value\n"
            )
        parsed = common_envfile.parse_env_file(env_path)
        self.assertEqual(parsed.values["MCP_REFRESH_ROTATE"], "0")
        self.assertEqual(parsed.values["MCP_DCR_MAX_CLIENTS"], "200")
        self.assertEqual(parsed.values["MCP_AUTH_FAIL_MAX"], "5")
        self.assertEqual(parsed.values["MCP_UPSTREAM_SSE_TIMEOUT"], "600")
        self.assertNotIn("0", parsed.secret_values)
        self.assertNotIn("true", parsed.secret_values)
        self.assertIn("actual_secret_token_value", parsed.secret_values)
        self.assertIn("UNKNOWN_NUMERIC", parsed.secret_keys_present)
        self.assertIn("MCP_BRIDGE_TOKEN", parsed.secret_keys_present)

    # ------------------------------------------------------------------
    # Issue 7: Public host config files & CLI startup error handling
    # ------------------------------------------------------------------

    def test_issue7_public_host_and_base_domain_files_and_cli_json_startup_errors(self) -> None:
        conf2 = tempfile.mkdtemp(prefix="wave19a_conf2_")
        try:
            with open(os.path.join(conf2, "public_host"), "w", encoding="utf-8") as fh:
                fh.write("filehost.example.ts.net\n")
            with open(os.path.join(conf2, "public_base_domain"), "w", encoding="utf-8") as fh:
                fh.write("apps.example.ts.net\n")

            parsed_vals = config._parse_network_and_paths({"MCP_PROXY_CONF": conf2})
            self.assertEqual(parsed_vals["PUBLIC_HOST"], "filehost.example.ts.net")
            self.assertEqual(parsed_vals["PUBLIC_BASE"], "https://filehost.example.ts.net")
            self.assertEqual(parsed_vals["PUBLIC_BASE_DOMAIN"], "apps.example.ts.net")

            # Explicit env var overrides config file.
            override_vals = config._parse_network_and_paths({
                "MCP_PROXY_CONF": conf2,
                "MCP_PUBLIC_HOST": "envhost.example.ts.net",
                "MCP_PUBLIC_BASE_DOMAIN": "env.example.ts.net",
            })
            self.assertEqual(override_vals["PUBLIC_HOST"], "envhost.example.ts.net")
            self.assertEqual(override_vals["PUBLIC_BASE_DOMAIN"], "env.example.ts.net")

            # Startup error when MCP_LOG_FILE is a directory emits clean JSON (no raw traceback).
            log_dir = os.path.join(conf2, "logdir")
            os.makedirs(log_dir, exist_ok=True)
            with self.assertRaises(ValueError):
                proxy_cli.prepare_startup_env(conf2, env={"MCP_LOG_FILE": log_dir})

            env_sub = dict(os.environ)
            env_sub["MCP_LOG_FILE"] = log_dir
            env_sub.pop("MCP_PUBLIC_HOST", None)
            proc = subprocess.run(
                [sys.executable, str(SRC / "server.py"), "--conf-dir", conf2, "--json"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=env_sub,
                timeout=10,
            )
            self.assertEqual(proc.returncode, 1)
            self.assertNotIn("Traceback", proc.stderr)
            err_json = json.loads(proc.stdout)
            self.assertFalse(err_json["ok"])
            self.assertEqual(err_json["service"], "proxy")
            self.assertIn("MCP_LOG_FILE", err_json["error"])
        finally:
            shutil.rmtree(conf2, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
