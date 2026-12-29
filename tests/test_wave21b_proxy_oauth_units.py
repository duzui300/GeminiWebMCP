"""Wave 21B unit tests for proxy registry_loader, consent_guard, oauth_approval, oauth_page, and oauth_clients."""
from __future__ import annotations

import io
import os
import sys
import time
import types
import unittest
from typing import Any, Dict, List, Tuple
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)

from proxy import (
    config as proxy_config,
    consent_guard,
    oauth_approval,
    oauth_clients,
    oauth_page,
    registry_loader,
    routing,
)


class _DummyRoute:
    def __init__(
        self,
        server_id: str = "alpha",
        resource: str = "https://mcp.example.com/mcp/alpha",
        *,
        is_default: bool = False,
        scopes: Tuple[str, ...] = ("mcp:read", "mcp:write"),
        target_kind: str = "server",
        target_id: str = "alpha",
    ) -> None:
        self.server_id = server_id
        self.resource = resource
        self.is_default = is_default
        self.scopes = scopes
        self.target_kind = target_kind
        self.target_id = target_id


class _FakeHttpHandler:
    def __init__(self) -> None:
        self.status: int = 0
        self.headers: List[Tuple[str, str]] = []
        self.ended: bool = False
        self.wfile = io.BytesIO()

    def send_response(self, code: int) -> None:
        self.status = code

    def send_header(self, key: str, value: str) -> None:
        self.headers.append((key, value))

    def end_headers(self) -> None:
        self.ended = True


class TestRegistryLoader(unittest.TestCase):
    def test_fallback_snapshot_and_server_id_validation(self) -> None:
        snap = registry_loader._FallbackRegistrySnapshot()
        self.assertEqual(snap.default_server, "default")
        self.assertTrue(snap.synthetic)
        default_spec = snap.get_default_server()
        self.assertEqual(default_spec.id, "default")
        self.assertEqual(snap.get_server("default"), default_spec)
        self.assertIsNone(snap.get_server("missing"))
        default_spec.enabled = False
        self.assertIsNone(snap.get_server("default", enabled_only=True))
        default_spec.enabled = True
        self.assertEqual(snap.list_enabled_servers(), (default_spec,))

        self.assertTrue(registry_loader._is_valid_server_id("alpha-1"))
        self.assertFalse(registry_loader._is_valid_server_id(""))
        self.assertFalse(registry_loader._is_valid_server_id(None))
        self.assertFalse(registry_loader._is_valid_server_id("oauth"))
        self.assertFalse(registry_loader._is_valid_server_id("ADMIN"))
        self.assertFalse(registry_loader._is_valid_server_id("bad id!"))

    def test_load_registry_readonly_fallback_and_routing_override(self) -> None:
        with mock.patch.object(registry_loader.config, "resolve_attr", return_value=None):
            snap = registry_loader._load_registry_readonly()
            self.assertIsInstance(snap, registry_loader._FallbackRegistrySnapshot)

        sentinel = object()
        fake_routing = types.SimpleNamespace(_load_registry_readonly=lambda cfg=None: sentinel)
        with mock.patch.dict(sys.modules, {"proxy.routing": fake_routing}):
            self.assertIs(registry_loader.load_registry_readonly(), sentinel)

        # Also test zero-arg monkeypatch fallback (TypeError on cfg=...)
        sentinel2 = object()
        fake_routing_no_arg = types.SimpleNamespace(_load_registry_readonly=lambda: sentinel2)
        with mock.patch.dict(sys.modules, {"proxy.routing": fake_routing_no_arg}):
            self.assertIs(registry_loader.load_registry_readonly(), sentinel2)


class TestConsentGuard(unittest.TestCase):
    def test_csrf_token_hash_and_length_violations(self) -> None:
        self.assertEqual(consent_guard.csrf_token_hash(None), "")
        self.assertEqual(consent_guard.csrf_token_hash(""), "")
        digest = consent_guard.csrf_token_hash("tok-123")
        self.assertEqual(len(digest), 64)

        self.assertTrue(
            consent_guard.validate_authorize_query_lengths(
                "client_id=c1",
                client_id="c1",
                redirect_uri="https://gemini.google.com/cb",
                state="s1",
                raw_scope="mcp:read",
                challenge="abc",
                method="S256",
                rtype="code",
                resource="https://mcp.example.com/mcp/alpha",
            )
        )
        cfg = proxy_config.ProxyConfig.from_env({})
        cap_q = cfg.authorize_max_query_len
        viol = consent_guard.find_authorize_length_violation(
            "x" * (cap_q + 5),
            client_id="c1",
            redirect_uri="https://gemini.google.com/cb",
            state="s1",
            raw_scope="mcp:read",
            challenge="abc",
            method="S256",
            cfg=cfg,
        )
        self.assertEqual(viol, ("query", cap_q + 5, cap_q))

        viol_cid = consent_guard.find_authorize_length_violation(
            "",
            client_id="c" * (consent_guard._MAX_CLIENT_ID_LEN + 1),
            redirect_uri="https://gemini.google.com/cb",
            state="s1",
            raw_scope="mcp:read",
            challenge="abc",
            method="S256",
        )
        self.assertIsNotNone(viol_cid)
        assert viol_cid is not None
        self.assertEqual(viol_cid[0], "client_id")

    def test_verify_pending_for_submit_paths(self) -> None:
        route = _DummyRoute()
        now = time.time()
        csrf = "csrf-secret-xyz"
        c_hash = consent_guard.csrf_token_hash(csrf)

        base_pend: Dict[str, Any] = {
            "client_id": "mcp_cli_12345678",
            "redirect_uri": "https://gemini.google.com/cb",
            "resource": route.resource,
            "target_kind": "server",
            "server_id": "alpha",
            "code_challenge": "chal-1",
            "code_challenge_method": "S256",
            "scope": "mcp:read",
            "state": "st-1",
            "csrf_hash": c_hash,
            "status": "pending",
            "expires_at": now + 300,
        }
        data: Dict[str, Any] = {"pending": {"req-1": dict(base_pend)}}

        # Valid submission via request_id
        pid, st, err = consent_guard.verify_pending_for_submit(
            data,
            request_id="req-1",
            csrf_token=csrf,
            one_click=False,
            client_id="mcp_cli_12345678",
            redirect_uri="https://gemini.google.com/cb",
            challenge="chal-1",
            method="S256",
            norm_scope="mcp:read",
            route=route,
            state="st-1",
        )
        self.assertEqual((pid, st, err), ("req-1", 0, None))

        # Valid one-click lookup by CSRF hash when request_id omitted
        pid2, st2, err2 = consent_guard.verify_pending_for_submit(
            data,
            request_id="",
            csrf_token=csrf,
            one_click=True,
            client_id="mcp_cli_12345678",
            redirect_uri="https://gemini.google.com/cb",
            challenge="chal-1",
            method="S256",
            norm_scope="mcp:read",
            route=route,
            state="st-1",
        )
        self.assertEqual((pid2, st2, err2), ("req-1", 0, None))

        # One-click with wrong CSRF token -> 400
        _, st_bad_csrf, err_bad_csrf = consent_guard.verify_pending_for_submit(
            data,
            request_id="",
            csrf_token="wrong",
            one_click=True,
            client_id="mcp_cli_12345678",
            redirect_uri="https://gemini.google.com/cb",
            challenge="chal-1",
            method="S256",
            norm_scope="mcp:read",
            route=route,
        )
        self.assertEqual(st_bad_csrf, 400)
        self.assertIsNotNone(err_bad_csrf)

        # No request_id and not one_click -> (None, 0, None)
        self.assertEqual(
            consent_guard.verify_pending_for_submit(
                data,
                request_id="",
                csrf_token="",
                one_click=False,
                client_id="mcp_cli_12345678",
                redirect_uri="https://gemini.google.com/cb",
                challenge="chal-1",
                method="S256",
                norm_scope="mcp:read",
                route=route,
            ),
            (None, 0, None),
        )

        # Missing/expired request_id -> 400
        _, st_miss, _ = consent_guard.verify_pending_for_submit(
            data,
            request_id="unknown",
            csrf_token=csrf,
            one_click=False,
            client_id="mcp_cli_12345678",
            redirect_uri="https://gemini.google.com/cb",
            challenge="chal-1",
            method="S256",
            norm_scope="mcp:read",
            route=route,
        )
        self.assertEqual(st_miss, 400)

        # Expired pending found via one_click CSRF hash -> 400
        expired_data = {"pending": {"req-exp": {**base_pend, "expires_at": now - 5}}}
        _, st_exp, _ = consent_guard.verify_pending_for_submit(
            expired_data,
            request_id="",
            csrf_token=csrf,
            one_click=True,
            client_id="mcp_cli_12345678",
            redirect_uri="https://gemini.google.com/cb",
            challenge="chal-1",
            method="S256",
            norm_scope="mcp:read",
            route=route,
        )
        self.assertEqual(st_exp, 400)

        # Already approved -> 409 unless allow_approved=True
        approved_data = {"pending": {"req-app": {**base_pend, "status": "approved"}}}
        _, st_conf, _ = consent_guard.verify_pending_for_submit(
            approved_data,
            request_id="req-app",
            csrf_token=csrf,
            one_click=False,
            client_id="mcp_cli_12345678",
            redirect_uri="https://gemini.google.com/cb",
            challenge="chal-1",
            method="S256",
            norm_scope="mcp:read",
            route=route,
            allow_approved=False,
        )
        self.assertEqual(st_conf, 409)

        pid_ok, st_ok, err_ok = consent_guard.verify_pending_for_submit(
            approved_data,
            request_id="req-app",
            csrf_token=csrf,
            one_click=False,
            client_id="mcp_cli_12345678",
            redirect_uri="https://gemini.google.com/cb",
            challenge="chal-1",
            method="S256",
            norm_scope="mcp:read",
            route=route,
            allow_approved=True,
        )
        self.assertEqual((pid_ok, st_ok, err_ok), ("req-app", 0, None))

        # Parameter mismatch -> 400
        for bad_kwargs in (
            {"client_id": "other"},
            {"challenge": "wrong-chal"},
            {"method": "plain"},
            {"norm_scope": "mcp:write"},
            {"state": "wrong-state"},
            {"route": _DummyRoute(resource="https://mcp.example.com/mcp/other")},
            {"route": _DummyRoute(server_id="other", target_id="other")},
        ):
            call_kw: Dict[str, Any] = {
                "request_id": "req-1",
                "csrf_token": csrf,
                "one_click": False,
                "client_id": "mcp_cli_12345678",
                "redirect_uri": "https://gemini.google.com/cb",
                "challenge": "chal-1",
                "method": "S256",
                "norm_scope": "mcp:read",
                "route": route,
                "state": "st-1",
            }
            call_kw.update(bad_kwargs)
            _, st_mm, _ = consent_guard.verify_pending_for_submit(data, **call_kw)
            self.assertEqual(st_mm, 400, f"Expected 400 for mismatch {bad_kwargs}")

        # Wrong CSRF token on request_id with one_click -> 403
        _, st_csrf_mm, err_csrf_mm = consent_guard.verify_pending_for_submit(
            data,
            request_id="req-1",
            csrf_token="wrong-csrf",
            one_click=True,
            client_id="mcp_cli_12345678",
            redirect_uri="https://gemini.google.com/cb",
            challenge="chal-1",
            method="S256",
            norm_scope="mcp:read",
            route=route,
            state="st-1",
        )
        self.assertEqual(st_csrf_mm, 403)
        self.assertEqual(err_csrf_mm, {"error": "invalid_csrf"})


class TestOAuthApproval(unittest.TestCase):
    def test_issue_validate_replay_and_expired_replay(self) -> None:
        route = _DummyRoute()
        data: Dict[str, Any] = {
            "clients": {
                "cli-pub": {
                    "secret": "",
                    "redirect_uris": ["https://gemini.google.com/cb"],
                }
            },
            "codes": {},
        }

        # Unknown client -> 400
        st, body, url = oauth_approval.issue_code_for_pending(
            data, None,
            client_id="missing", redirect_uri="https://gemini.google.com/cb",
            state="s1", challenge="c1", method="S256", norm_scope="mcp:read",
            route=route, via="browser",
        )
        self.assertEqual((st, body["error"], url), (400, "invalid_request", ""))

        # Missing route -> 400 invalid_target
        st, body, _ = oauth_approval.issue_code_for_pending(
            data, None,
            client_id="cli-pub", redirect_uri="https://gemini.google.com/cb",
            state="s1", challenge="c1", method="S256", norm_scope="mcp:read",
            route=None, via="browser",
        )
        self.assertEqual((st, body["error"]), (400, "invalid_target"))

        # Non-S256 PKCE -> 400
        st, body, _ = oauth_approval.issue_code_for_pending(
            data, None,
            client_id="cli-pub", redirect_uri="https://gemini.google.com/cb",
            state="s1", challenge="c1", method="plain", norm_scope="mcp:read",
            route=route, via="browser",
        )
        self.assertEqual(st, 400)

        # Public client missing PKCE -> 400
        st, body, _ = oauth_approval.issue_code_for_pending(
            data, None,
            client_id="cli-pub", redirect_uri="https://gemini.google.com/cb",
            state="s1", challenge="", method="S256", norm_scope="mcp:read",
            route=route, via="browser",
        )
        self.assertEqual(st, 400)

        # Invalid scope -> 400
        st, body, _ = oauth_approval.issue_code_for_pending(
            data, None,
            client_id="cli-pub", redirect_uri="https://gemini.google.com/cb",
            state="s1", challenge="c1", method="S256", norm_scope="mcp:unknown",
            route=route, via="browser",
        )
        self.assertEqual((st, body["error"]), (400, "invalid_scope"))

        # Happy path issuance + idempotent replay
        rec: Dict[str, Any] = {"status": "pending", "expires_at": time.time() + 60}
        st, body, redir = oauth_approval.issue_code_for_pending(
            data, rec,
            client_id="cli-pub", redirect_uri="https://gemini.google.com/cb",
            state="s1", challenge="c1", method="S256", norm_scope="mcp:read",
            route=route, via="admin_gui",
        )
        self.assertEqual(st, 200)
        self.assertTrue(body["ok"])
        self.assertEqual(body["decided_via"], "admin_gui")
        self.assertIn("code=mcp_code_", redir)
        self.assertIn("state=s1", redir)

        # Idempotent replay returns exact same redirect URL
        st2, body2, redir2 = oauth_approval.issue_code_for_pending(
            data, rec,
            client_id="cli-pub", redirect_uri="https://gemini.google.com/cb",
            state="s1", challenge="c1", method="S256", norm_scope="mcp:read",
            route=route, via="browser",
        )
        self.assertEqual(st2, 200)
        self.assertEqual(redir2, redir)
        self.assertEqual(body2["decided_via"], "admin_gui")

        # Expired code on replay -> 400
        for code_rec in data["codes"].values():
            code_rec["exp"] = time.time() - 10
        st3, body3, redir3 = oauth_approval.issue_code_for_pending(
            data, rec,
            client_id="cli-pub", redirect_uri="https://gemini.google.com/cb",
            state="s1", challenge="c1", method="S256", norm_scope="mcp:read",
            route=route, via="browser",
        )
        self.assertEqual((st3, body3["error"], redir3), (400, "invalid_request", ""))


class TestOAuthPage(unittest.TestCase):
    def test_render_consent_page_and_send_consent_html(self) -> None:
        route_default = routing._McpRoute(
            server_id="default",
            resource="https://mcp.example.com/mcp",
            metadata_url="https://mcp.example.com/.well-known/oauth-protected-resource/mcp",
            upstream_path="/mcp",
            scopes=("mcp:read",),
            is_default=True,
        )
        page_trusted = oauth_page.render_consent_page(
            cli_name="Gemini <Web>",
            client_id="mcp_cli_12345678",
            redirect_uri="https://gemini.google.com/cb?foo=1",
            state="st-1",
            norm_scope="mcp:read",
            challenge="chal-1",
            method="S256",
            route=route_default,
            request_id="req-1",
            csrf="csrf-1",
            cookie_val="valid-cookie",
            trusted=True,
            nonce="nonce-abc",
        )
        html_trusted = page_trusted.decode("utf-8")
        self.assertIn("Gemini &lt;Web&gt;", html_trusted)
        self.assertIn("You are already signed in on this browser", html_trusted)
        self.assertNotIn('class="warn-banner"', html_trusted)
        self.assertIn("error=access_denied", html_trusted)
        self.assertIn("state=st-1", html_trusted)

        page_untrusted = oauth_page.render_consent_page(
            cli_name="",
            client_id="mcp_cli_12345678",
            redirect_uri="https://evil.example/cb",
            state="",
            norm_scope="mcp:read",
            challenge="chal-1",
            method="S256",
            route=route_default,
            request_id="req-2",
            csrf="csrf-2",
            cookie_val=None,
            trusted=False,
            nonce="nonce-xyz",
        )
        html_untrusted = page_untrusted.decode("utf-8")
        self.assertIn("warn-banner", html_untrusted)
        self.assertIn('name="owner_code"', html_untrusted)

        handler = _FakeHttpHandler()
        oauth_page.send_consent_html(handler, page_trusted, "https://gemini.google.com/cb", "nonce-abc")  # type: ignore[arg-type]
        self.assertEqual(handler.status, 200)
        self.assertTrue(handler.ended)
        hdr_map = dict(handler.headers)
        self.assertIn("nonce-abc", hdr_map["Content-Security-Policy"])
        self.assertIn("form-action 'self' https://gemini.google.com", hdr_map["Content-Security-Policy"])
        self.assertEqual(hdr_map["X-Frame-Options"], "DENY")
        self.assertEqual(handler.wfile.getvalue(), page_trusted)

    def test_consent_page_wrapping_reduced_motion_and_disabled_deny_focus(self) -> None:
        route_default = routing._McpRoute(
            server_id="default",
            resource="https://mcp.example.com/mcp",
            metadata_url="https://mcp.example.com/.well-known/oauth-protected-resource/mcp",
            upstream_path="/mcp",
            scopes=("mcp:read",),
            is_default=True,
        )
        long_client_id = "mcp_cli_" + ("a" * 50)
        html = oauth_page.render_consent_page(
            cli_name="LongClient",
            client_id=long_client_id,
            redirect_uri="https://untrusted-very-long-redirect-host.example.com/callback",
            state="st-wrap",
            norm_scope="mcp:read",
            challenge="chal-wrap",
            method="S256",
            route=route_default,
            request_id="req-wrap",
            csrf="csrf-wrap",
            cookie_val=None,
            trusted=False,
            nonce="nonce-wrap",
        ).decode("utf-8")
        self.assertNotIn("style=", html)
        self.assertIn('<style nonce="nonce-wrap">', html)
        self.assertIn('<script nonce="nonce-wrap">', html)
        self.assertRegex(html, r"\.consent-lead\s*\{[^}]*overflow-wrap:\s*anywhere;")
        self.assertRegex(html, r"(?m)^code\s*\{[^}]*overflow-wrap:\s*anywhere;")
        self.assertRegex(html, r"\.warn-banner\s*\{[^}]*overflow-wrap:\s*anywhere;")
        self.assertRegex(
            html,
            r"@media\s*\(prefers-reduced-motion:\s*reduce\)\s*\{\s*\.btn\s*\{\s*transition:\s*none;\s*\}\s*\}",
        )
        self.assertRegex(html, r'<a id="deny-btn"[^>]*href="[^"]*error=access_denied[^"]*"')
        self.assertIn('deny.removeAttribute("href")', html)
        self.assertIn('deny.setAttribute("tabindex", "-1")', html)
        self.assertIn("deny.blur()", html)


class TestOAuthClients(unittest.TestCase):
    def test_restorable_eviction_and_restore_public_client(self) -> None:
        self.assertTrue(oauth_clients.is_restorable_client_id("mcp_cli_AbCd1234"))
        self.assertFalse(oauth_clients.is_restorable_client_id("arbitrary"))
        self.assertFalse(oauth_clients._is_confidential_client("not-a-dict"))
        self.assertTrue(oauth_clients._is_confidential_client({"secret": "s"}))
        self.assertTrue(oauth_clients._is_confidential_client({"auth_method": "client_secret_basic"}))
        self.assertFalse(oauth_clients._is_confidential_client({"secret": ""}))

        data: Dict[str, Any] = {
            "clients": {
                "mcp_cli_oldconf1": {"secret": "sec", "created": 10},
                "mcp_cli_active11": {"secret": "", "created": 20},
            },
            "access": {"tok1": {"client_id": "mcp_cli_active11"}},
            "refresh": {},
            "codes": {},
            "pending": {},
            "revoked_clients": {},
        }
        # Below cap -> True immediately
        self.assertTrue(oauth_clients.evict_idle_clients(data, max_clients=5))

        # At cap (2) -> evicts idle confidential client and records it as revoked
        self.assertTrue(oauth_clients.evict_idle_clients(data, max_clients=2))
        self.assertNotIn("mcp_cli_oldconf1", data["clients"])
        self.assertIn("mcp_cli_oldconf1", data["revoked_clients"])

        # Cannot restore revoked client
        self.assertFalse(
            oauth_clients.restore_public_client(data, "mcp_cli_oldconf1", "https://gemini.google.com/cb", max_clients=2)
        )

        # Already present -> True
        self.assertTrue(
            oauth_clients.restore_public_client(data, "mcp_cli_active11", "https://gemini.google.com/cb", max_clients=2)
        )

        # Restore new public client when room exists
        self.assertTrue(
            oauth_clients.restore_public_client(
                data, "mcp_cli_newpub11", "https://gemini.google.com/cb", max_clients=2, now=1234.0
            )
        )
        self.assertEqual(data["clients"]["mcp_cli_newpub11"]["created"], 1234)

        # Cap reached with all clients active -> False
        data["pending"]["p1"] = {"client_id": "mcp_cli_newpub11", "status": "pending"}
        self.assertFalse(
            oauth_clients.restore_public_client(data, "mcp_cli_overflow1", "https://gemini.google.com/cb", max_clients=2)
        )


if __name__ == "__main__":
    unittest.main()
