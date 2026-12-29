"""OAuth consent page HTML rendering, CSP, and approval-status polling script.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import html as _htmlmod
import json
import urllib.parse
from typing import List, Optional, Tuple

from common.types import ProxyHandlerProtocol

from . import routing


def _esc(val: Optional[str]) -> str:
    return _htmlmod.escape(val or "", quote=True)


def _build_deny_redirect_url(redirect_uri: str, state: str) -> str:
    """Construct an RFC 6749 section 4.1.2.1 access_denied redirect URL."""
    parts = urllib.parse.urlsplit(redirect_uri)
    params: List[Tuple[str, str]] = list(urllib.parse.parse_qsl(parts.query, keep_blank_values=True))
    params.append(("error", "access_denied"))
    params.append(("error_description", "The resource owner denied the authorization request"))
    if state:
        params.append(("state", state))
    return urllib.parse.urlunsplit((
        parts.scheme,
        parts.netloc,
        parts.path,
        urllib.parse.urlencode(params),
        parts.fragment,
    ))


_CONSENT_CSS: str = """
:root {
  --bg-obsidian: #0A0B0E;
  --bg-basalt: #12141A;
  --bg-terminal: #0C0D12;
  --border-hairline: #272A34;
  --brass-dim: #4A4228;
  --brass-gold: #D4AF37;
  --brass-bright: #F2CA50;
  --text-starlight: #F3F4F6;
  --text-slate: #9CA3AF;
  --eclipse-red: #DC2626;
  --eclipse-text: #F87171;
  --eclipse-bg: #2A0F12;
  --font-serif: "Cinzel", "Playfair Display", Georgia, "Times New Roman", serif;
  --font-mono: "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
}
*, *::before, *::after { box-sizing: border-box; }
html, body {
  margin: 0;
  padding: 0;
  min-height: 100vh;
  background-color: var(--bg-obsidian);
  background-image:
    radial-gradient(ellipse 75% 48% at 18% 12%, rgba(74, 66, 40, 0.14), transparent 62%),
    radial-gradient(ellipse 60% 45% at 88% 88%, rgba(30, 34, 46, 0.36), transparent 62%);
  color: var(--text-starlight);
  font-family: var(--font-mono);
  font-size: 13px;
  line-height: 1.55;
  -webkit-font-smoothing: antialiased;
}
.consent-shell {
  min-height: 100vh;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 28px 16px;
}
.consent-card {
  width: 100%;
  max-width: 560px;
  background: var(--bg-basalt);
  border: 1px solid var(--border-hairline);
  box-shadow: 0 24px 64px rgba(0, 0, 0, 0.55), inset 0 1px 0 rgba(212, 175, 55, 0.16);
  padding: 28px 28px 24px;
}
.brand-kicker {
  font-family: var(--font-serif);
  font-size: 11px;
  letter-spacing: 0.2em;
  text-transform: uppercase;
  color: var(--brass-gold);
  margin: 0 0 6px;
}
.consent-title {
  font-family: var(--font-serif);
  font-size: 22px;
  font-weight: 600;
  letter-spacing: 0.12em;
  color: var(--text-starlight);
  margin: 0 0 16px;
  padding-bottom: 14px;
  border-bottom: 1px solid var(--border-hairline);
}
.consent-lead {
  margin: 0 0 18px;
  color: var(--text-starlight);
  overflow-wrap: anywhere;
}
.meta-grid {
  margin: 0 0 18px;
  padding: 14px 16px;
  background: var(--bg-terminal);
  border: 1px solid var(--border-hairline);
}
.meta-row {
  margin: 0 0 10px;
  overflow-wrap: anywhere;
}
.meta-row:last-child { margin-bottom: 0; }
.meta-label {
  display: block;
  font-size: 11px;
  text-transform: uppercase;
  letter-spacing: 0.1em;
  color: var(--text-slate);
  margin-bottom: 2px;
}
.meta-sub {
  display: block;
  font-size: 11px;
  color: var(--text-slate);
  margin-top: 3px;
}
code {
  font-family: var(--font-mono);
  text-transform: none;
  letter-spacing: normal;
  background: rgba(212, 175, 55, 0.08);
  border: 1px solid var(--brass-dim);
  padding: 1px 5px;
  font-size: 12px;
  color: var(--brass-bright);
  overflow-wrap: anywhere;
}
.warn-banner {
  margin: 0 0 18px;
  padding: 12px 14px;
  background: var(--eclipse-bg);
  border: 1px solid var(--eclipse-red);
  color: var(--eclipse-text);
  font-size: 12px;
  overflow-wrap: anywhere;
}
.auth-note {
  margin: 0 0 16px;
  color: var(--text-slate);
}
.field-group { margin: 0 0 18px; }
.field-label {
  display: block;
  font-family: var(--font-serif);
  font-size: 12px;
  letter-spacing: 0.12em;
  text-transform: uppercase;
  color: var(--brass-gold);
  margin-bottom: 6px;
}
.field-hint {
  margin: 0 0 8px;
  color: var(--text-slate);
  font-size: 12px;
}
.field-input {
  width: 100%;
  padding: 10px 12px;
  background: var(--bg-terminal);
  border: 1px solid var(--border-hairline);
  color: var(--text-starlight);
  font-family: var(--font-mono);
  font-size: 13px;
}
.field-input:focus {
  outline: 2px solid var(--brass-gold);
  outline-offset: 1px;
  border-color: var(--brass-gold);
}
.actions {
  display: flex;
  flex-wrap: wrap;
  gap: 12px;
  align-items: center;
  margin-top: 18px;
}
.btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  padding: 10px 22px;
  font-family: var(--font-serif);
  font-size: 12px;
  font-weight: 600;
  letter-spacing: 0.14em;
  text-transform: uppercase;
  text-decoration: none;
  cursor: pointer;
  border: 1px solid transparent;
  transition: background-color 0.15s ease, border-color 0.15s ease, color 0.15s ease;
}
.btn:focus-visible {
  outline: 2px solid var(--brass-bright);
  outline-offset: 2px;
}
.btn-approve {
  background: var(--brass-gold);
  color: var(--bg-obsidian);
  border-color: var(--brass-bright);
}
.btn-approve:hover:not(:disabled) {
  background: var(--brass-bright);
}
.btn-approve:disabled {
  opacity: 0.45;
  cursor: not-allowed;
}
.btn-deny {
  background: transparent;
  color: var(--text-slate);
  border-color: var(--border-hairline);
}
.btn-deny:hover {
  background: var(--eclipse-bg);
  border-color: var(--eclipse-red);
  color: var(--eclipse-text);
}
.btn-deny.is-disabled {
  opacity: 0.45;
  pointer-events: none;
}
.status-line {
  margin: 14px 0 0;
  min-height: 1.4em;
  font-size: 12px;
  color: var(--brass-bright);
}
@media (max-width: 600px) {
  .consent-shell { padding: 16px 12px; align-items: flex-start; }
  .consent-card { padding: 20px 18px 18px; }
  .actions { flex-direction: column; align-items: stretch; }
  .btn { width: 100%; }
}
@media (prefers-reduced-motion: reduce) {
  .btn { transition: none; }
}
""".strip()


_CONSENT_HTML_TEMPLATE: str = (
    '<!doctype html><html lang="en"><head><meta charset="utf-8">\n'
    '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
    '<title>Approve MCP Access</title>\n'
    '<style nonce="{nonce}">{css}</style>\n'
    "</head><body>\n"
    '<main class="consent-shell"><section class="consent-card">\n'
    '<p class="brand-kicker">GeminiWebMCP · OAuth 2.1 Gate</p>\n'
    '<h1 class="consent-title">Approve MCP Access</h1>\n'
    '<p class="consent-lead">Client {who} (self-declared name) is requesting access to MCP server '
    "<strong>{server_id}</strong> (<code>{target_path}</code>).</p>\n"
    '<div class="meta-grid">\n'
    '<p class="meta-row"><span class="meta-label">Target Resource</span><code>{resource}</code></p>\n'
    '<p class="meta-row"><span class="meta-label">Requested scopes: <code>{norm_scope}</code></span></p>\n'
    '<p class="meta-row"><span class="meta-label">Redirect Host</span><strong>{rhost}</strong>'
    '<span class="meta-sub"><code>{redirect_uri}</code></span></p>\n'
    "</div>\n"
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
    '<div class="actions">\n'
    '<button id="approve-btn" class="btn btn-approve" type="submit">Approve</button>\n'
    '<a id="deny-btn" class="btn btn-deny" role="button" href="{deny_url}">Deny</a>\n'
    "</div>\n"
    '<p id="covenant-status" class="status-line" role="status" aria-live="polite"></p>\n'
    "</form>\n"
    "</section></main>\n"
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
    "  function disableActions() {\n"
    "    var btn = document.getElementById(\"approve-btn\");\n"
    "    if (btn) { btn.disabled = true; }\n"
    "    var deny = document.getElementById(\"deny-btn\");\n"
    "    if (deny) { deny.classList.add(\"is-disabled\"); deny.setAttribute(\"aria-disabled\", \"true\"); deny.removeAttribute(\"href\"); deny.setAttribute(\"tabindex\", \"-1\"); if (document.activeElement === deny) { deny.blur(); } }\n"
    "  }\n"
    "  function poll() {\n"
    "    if (stopped) { return; }\n"
    "    fetch(statusUrl, {cache: \"no-store\", credentials: \"same-origin\"})\n"
    "      .then(function (r) { return r.json(); })\n"
    "      .then(function (data) {\n"
    "        if (data && data.status === \"approved\" && data.redirect_url) {\n"
    "          stopped = true;\n"
    "          disableActions();\n"
    "          setStatus(\"Approved. Redirecting...\");\n"
    "          window.location.replace(data.redirect_url);\n"
    "          return;\n"
    "        }\n"
    "        if (data && (data.status === \"denied\" || data.status === \"expired\")) {\n"
    "          stopped = true;\n"
    "          disableActions();\n"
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
        '<p class="auth-note">You are already signed in on this browser. Click below to approve or deny.</p>'
        if cookie_val and trusted
        else (
            '<div class="field-group">\n'
            '<label class="field-label" for="owner-code">Owner Code</label>\n'
            "<p class=\"field-hint\">Enter this host's <code>owner_code</code> to approve access.</p>\n"
            '<input id="owner-code" class="field-input" type="password" name="owner_code" '
            'placeholder="Enter owner code" autocomplete="current-password" required>\n'
            "</div>"
        )
    )
    warn = (
        ""
        if trusted
        else (
            '<p class="warn-banner" role="alert">'
            f"Warning: redirect host <strong>{_esc(rhost)}</strong> is not in "
            "<code>MCP_TRUSTED_REDIRECT_HOSTS</code>. "
            "Do not approve unless you expect this site to control your machine.</p>"
        )
    )
    target_path = "/mcp" if route.is_default else f"/mcp/{route.server_id}"
    deny_url = _build_deny_redirect_url(redirect_uri, state)
    poll_script = _CONSENT_POLL_JS.replace("__REQUEST_ID__", json.dumps(request_id))
    return _CONSENT_HTML_TEMPLATE.format(
        css=_CONSENT_CSS,
        who=who, server_id=_esc(route.server_id), target_path=_esc(target_path),
        resource=_esc(route.resource), norm_scope=_esc(norm_scope), rhost=_esc(rhost),
        redirect_uri=_esc(redirect_uri), deny_url=_esc(deny_url), warn=warn,
        auth_block=auth_block, request_id=_esc(request_id), csrf=_esc(csrf),
        client_id=_esc(client_id), state=_esc(state), challenge=_esc(challenge),
        method=_esc(method), nonce=_esc(nonce), poll_script=poll_script,
    ).encode("utf-8")


def send_consent_html(
    handler: ProxyHandlerProtocol,
    page: bytes,
    redirect_uri: str,
    nonce: str,
) -> None:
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
        f"default-src 'none'; style-src 'nonce-{nonce}'; script-src 'nonce-{nonce}'; "
        f"connect-src 'self'; form-action {form_action}; "
        "base-uri 'none'; frame-ancestors 'none'",
    )
    handler.send_header("X-Frame-Options", "DENY")
    handler.send_header("X-Content-Type-Options", "nosniff")
    handler.send_header("Referrer-Policy", "no-referrer")
    handler.end_headers()
    handler.wfile.write(page)


__all__ = ["render_consent_page", "send_consent_html"]
