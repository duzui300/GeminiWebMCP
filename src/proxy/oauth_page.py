"""OAuth consent page HTML rendering, CSP, and approval-status polling script.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import html as _htmlmod
import json
import urllib.parse
from typing import Any, Optional

from . import routing


def _esc(val: Optional[str]) -> str:
    return _htmlmod.escape(val or "", quote=True)


_CONSENT_HTML_TEMPLATE: str = (
    '<!doctype html><html lang="en"><head><meta charset="utf-8">\n'
    '<title>Approve MCP Access</title></head>'
    '<body style="font-family:sans-serif;max-width:560px;margin:40px auto">\n'
    "<h2>Approve MCP Access</h2>\n"
    "<p>Client {who} (self-declared name) is requesting access to MCP server "
    "<b>{server_id}</b> (<code>{target_path}</code>).</p>\n"
    '<p style="word-break:break-all">Target resource: <code>{resource}</code></p>\n'
    "<p>Requested scopes: <code>{norm_scope}</code></p>\n"
    '<p style="word-break:break-all">Redirect host: <b>{rhost}</b><br>'
    '<span style="font-size:0.85em;color:#555"><code>{redirect_uri}</code></span></p>\n'
    "{warn}\n"
    '<form method="post" action="/oauth/authorize">\n'
    "{auth_block}\n"
    '<input type="hidden" name="request_id" value="{request_id}">\n'
    '<input type="hidden" name="csrf_token" value="{csrf}">\n'
    '<input type="hidden" name="client_id" value="{client_id}">\n'
    '<input type="hidden" name="redirect_uri" value="{redirect_uri}">\n'
    '<input type="hidden" name="state" value="{state}">\n'
    '<input type="hidden" name="scope" value="{norm_scope}">\n'
    '<input type="hidden" name="code_challenge" value="{challenge}">\n'
    '<input type="hidden" name="code_challenge_method" value="{method}">\n'
    '<input type="hidden" name="resource" value="{resource}">\n'
    '<p><button id="approve-btn" type="submit" style="padding:8px 24px">Approve</button></p>\n'
    '<p id="covenant-status" role="status" aria-live="polite" style="color:#444"></p>\n'
    "</form>\n"
    '<script nonce="{nonce}">{poll_script}</script>\n'
    "</body></html>"
)

_CONSENT_POLL_JS: str = (
    "(function () {\n"
    "  var reqId = __REQUEST_ID__;\n"
    "  var statusUrl = \"/oauth/authorize/status?id=\" + encodeURIComponent(reqId);\n"
    "  var stopped = false;\n"
    "  function setStatus(text) {\n"
    "    var el = document.getElementById(\"covenant-status\");\n"
    "    if (el) { el.textContent = text; }\n"
    "  }\n"
    "  function disableApprove() {\n"
    "    var btn = document.getElementById(\"approve-btn\");\n"
    "    if (btn) { btn.disabled = true; }\n"
    "  }\n"
    "  function poll() {\n"
    "    if (stopped) { return; }\n"
    "    fetch(statusUrl, {cache: \"no-store\", credentials: \"same-origin\"})\n"
    "      .then(function (r) { return r.json(); })\n"
    "      .then(function (data) {\n"
    "        if (data && data.status === \"approved\" && data.redirect_url) {\n"
    "          stopped = true;\n"
    "          setStatus(\"Approved. Redirecting...\");\n"
    "          window.location.replace(data.redirect_url);\n"
    "          return;\n"
    "        }\n"
    "        if (data && (data.status === \"denied\" || data.status === \"expired\")) {\n"
    "          stopped = true;\n"
    "          disableApprove();\n"
    "          setStatus(data.status === \"denied\" ? \"This authorization request was denied.\" : \"This authorization request expired.\");\n"
    "          return;\n"
    "        }\n"
    "        window.setTimeout(poll, 1500);\n"
    "      })\n"
    "      .catch(function () { window.setTimeout(poll, 3000); });\n"
    "  }\n"
    "  window.setTimeout(poll, 1200);\n"
    "})();"
)


def render_consent_page(
    *,
    cli_name: str,
    client_id: str,
    redirect_uri: str,
    state: str,
    norm_scope: str,
    challenge: str,
    method: str,
    route: routing._McpRoute,
    request_id: str,
    csrf: str,
    cookie_val: Optional[str],
    trusted: bool,
    nonce: str,
) -> bytes:
    who = (
        f"{_esc(cli_name)} (<code>{_esc(client_id)}</code>)"
        if cli_name
        else f"<code>{_esc(client_id)}</code>"
    )
    rhost = routing._redirect_host(redirect_uri)
    auth_block = (
        "<p>You are already signed in on this browser. Click below to approve.</p>"
        if cookie_val and trusted
        else (
            "<p>Enter this host's <code>owner_code</code> to approve access.</p>\n"
            '<p><input type="password" name="owner_code" placeholder="owner code" '
            'style="width:100%;padding:8px"></p>'
        )
    )
    warn = (
        ""
        if trusted
        else (
            '<p style="border:2px solid #c00;padding:8px;color:#900">'
            f"Warning: redirect host <b>{_esc(rhost)}</b> is not in "
            "<code>MCP_TRUSTED_REDIRECT_HOSTS</code>. "
            "Do not approve unless you expect this site to control your machine.</p>"
        )
    )
    target_path = "/mcp" if route.is_default else f"/mcp/{route.server_id}"
    poll_script = _CONSENT_POLL_JS.replace("__REQUEST_ID__", json.dumps(request_id))
    return _CONSENT_HTML_TEMPLATE.format(
        who=who, server_id=_esc(route.server_id), target_path=_esc(target_path),
        resource=_esc(route.resource), norm_scope=_esc(norm_scope), rhost=_esc(rhost),
        redirect_uri=_esc(redirect_uri), warn=warn, auth_block=auth_block,
        request_id=_esc(request_id), csrf=_esc(csrf), client_id=_esc(client_id),
        state=_esc(state), challenge=_esc(challenge), method=_esc(method),
        nonce=_esc(nonce), poll_script=poll_script,
    ).encode("utf-8")


def send_consent_html(handler: Any, page: bytes, redirect_uri: str, nonce: str) -> None:
    ru_parts = urllib.parse.urlsplit(redirect_uri)
    form_action = (
        f"'self' {ru_parts.scheme}://{ru_parts.netloc}"
        if ru_parts.scheme and ru_parts.netloc
        else "'self'"
    )
    handler.send_response(200)
    handler.send_header("Content-Type", "text/html; charset=utf-8")
    handler.send_header("Content-Length", str(len(page)))
    handler.send_header("Cache-Control", "no-store")
    handler.send_header(
        "Content-Security-Policy",
        f"default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-{nonce}'; "
        f"connect-src 'self'; form-action {form_action}; "
        "base-uri 'none'; frame-ancestors 'none'",
    )
    handler.send_header("X-Frame-Options", "DENY")
    handler.send_header("X-Content-Type-Options", "nosniff")
    handler.send_header("Referrer-Policy", "no-referrer")
    handler.end_headers()
    handler.wfile.write(page)


__all__ = ["render_consent_page", "send_consent_html"]
