# Security Model

Giving a web AI client access to local stdio MCP servers (such as Desktop Commander) means granting remote command execution and filesystem access on your host. GeminiWebMCP is designed so that **no remote client can obtain a token without explicit owner approval**, **no unauthenticated traffic can reach the MCP bridge**, and **the Local Admin GUI is never reachable from outside loopback**.

## Trust Boundaries

1. **Loopback isolation & bridge authentication (`src/bridge.py`, `127.0.0.1:8010`)**:
   - `src/bridge.py` (`127.0.0.1:8010`) and `src/server.py` (`127.0.0.1:8020`) refuse to bind to non-loopback addresses unless `MCP_ALLOW_REMOTE=1` is explicitly set.
   - `src/bridge.py` validates that every request carries a single loopback `Host` header (or a host in `MCP_BRIDGE_ALLOWED_HOSTS` when `MCP_ALLOW_REMOTE=1`, `403` otherwise), rejects any request carrying a browser `Origin` header (`403`), and requires a shared secret in `X-Bridge-Token` (`401` otherwise, atomically created `0600` at `<MCP_PROXY_CONF>/bridge_token` or set via `MCP_BRIDGE_TOKEN` / `MCP_BRIDGE_TOKEN_FILE`) on all `/mcp`, `/mcp/<id>`, and `/internal/*` requests.
   - Never expose port `8010` over any tunnel or reverse proxy.
2. **OAuth 2.0 Auth Proxy (`src/server.py`, `127.0.0.1:8020`)**:
   - Only `127.0.0.1:8020` should be fronted by an HTTPS tunnel or reverse proxy.
   - `src/server.py` validates that `Host` matches `MCP_PUBLIC_HOST`, a valid registered `<host_alias>.<MCP_PUBLIC_BASE_DOMAIN>` subdomain (when configured), or loopback for `/healthz`, `/health`, and local helpers. Cross-origin `Origin` headers on `/oauth/authorize` are rejected (`403`). Before forwarding to the bridge, the proxy strips client `Origin`, `Cookie`, `Authorization`, `X-Bridge-Token`, and hop-by-hop headers, then injects `X-Bridge-Token`.
   - Proxy `/internal/*` admin endpoints require a loopback TCP peer, a single loopback `Host` header, no `Origin` header, no forwarding headers (`X-Forwarded-Host`, `X-Forwarded-For`, `CF-Connecting-IP`, `Forwarded`), and a valid `X-Bridge-Token`.
3. **Local Admin GUI strict loopback isolation, cookie & CSRF controls (`src/admin.py`, `127.0.0.1:8030`)**:
   - **Hard loopback-only bind**: `validate_bind_host()` in `src/admin.py` refuses any non-loopback bind address **even if `MCP_ALLOW_REMOTE=1` is set**. Never expose port `8030` over any tunnel or reverse proxy.
   - **Forwarding-header & Host/Origin rejection**: `src/admin_pkg/auth.py` rejects any request carrying `X-Forwarded-Host`, `X-Forwarded-For`, `CF-Connecting-IP`, or `Forwarded` (`403 forbidden_forwarding_header`), requires a single loopback `Host` header matching the bound port (`403 invalid_host`), and requires an exact same-origin `Origin: http://<host>` header on all mutating methods (`POST`, `PUT`, `DELETE`, `PATCH`, `403 forbidden_origin`).
   - **HMAC session cookie & CSRF**: Signing in at `POST /api/auth/login` with `owner_code` sets an HMAC-SHA256 signed `mcp_admin` cookie (`HttpOnly; SameSite=Strict`, `12h` TTL, signed with `cookie_secret` or an ephemeral secret if absent). All `/api/*` endpoints (except `/api/health` and `/api/auth/session`/`login`) require a valid `mcp_admin` cookie, and all mutating `/api/*` requests require a constant-time-verified `X-CSRF-Token` header matching the session's embedded CSRF token (`403 invalid_csrf_token`).
   - **Strict response headers**: Every Admin response includes `Content-Security-Policy: default-src 'self'`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store`.
4. **Open Dynamic Client Registration (DCR)**:
   - Gemini and ChatGPT require unauthenticated `/oauth/register`. Registration alone grants zero access to `/mcp`.
   - To prevent abuse, DCR applies per-source and global rate limits (`MCP_DCR_MAX_PER_WINDOW=30` per `MCP_DCR_WINDOW=3600` seconds per source IP, reading `MCP_CLIENT_IP_HEADER` if set or rightmost `X-Forwarded-For` only when TCP peer is loopback; `MCP_DCR_GLOBAL_MAX_PER_WINDOW=120` globally), caps redirect URIs per client (`MCP_DCR_MAX_REDIRECT_URIS=10`, max length `MCP_DCR_MAX_REDIRECT_URI_LEN=2048`), caps total stored clients (`MCP_DCR_MAX_CLIENTS=200`, evicting oldest inactive clients while protecting clients with active codes/tokens), and rejects unsafe redirect URIs.
   - `/oauth/register` and `/oauth/token` are machine-to-machine endpoints: they accept no `Origin` header or the exact request origin, and reject foreign browser Origins so a malicious page cannot drive-by register clients or spend the global DCR budget. DCR also requires `Content-Type: application/json` and a `MCP_FORM_MAX_BYTES` (default 64 KiB) body limit.
5. **Owner approval (`owner_code`)**:
   - Issuing an authorization code always requires either:
     - The host's `owner_code` secret (per-source failure rate limiting: `MCP_AUTH_FAIL_MAX=5` attempts per `MCP_AUTH_FAIL_WINDOW=300` seconds, `MCP_AUTH_FAIL_DELAY=0` seconds by default so a single remote attacker cannot globally lock out legitimate `owner_code` approval), **or**
     - A valid HMAC-signed `mcp_owner` browser cookie (`HttpOnly; Secure; SameSite=Lax`) **plus** a valid per-request CSRF token **plus** an exact-match `redirect_uri` hostname in `MCP_TRUSTED_REDIRECT_HOSTS`, **or**
     - Explicit approval of the pending request inside the authenticated Local Admin GUI (`POST /api/oauth/pending/<id>/approve`).
   - Browser and Admin GUI approvals converge on one pending record and one shared code-issuance path (`src/proxy/oauth_approval.py`); the consent page polls `/oauth/authorize/status` and redirects automatically when either path approves, and a browser submission after approval replays the same single-use code idempotently (still requires matching pending fields and CSRF/owner approval).
   - `POST /oauth/authorize` accepts `Origin: null` because some browsers/webviews submit same-origin forms from an opaque origin; security still rests on the required `owner_code` or `mcp_owner` cookie + per-request CSRF token (GET `/oauth/authorize` and all other endpoints reject `Origin: null`).
   - **Cached client recovery**: an unknown `mcp_cli_*` `client_id` on `GET /oauth/authorize` is auto-restored only for a well-formed id, valid redirect URI, and PKCE S256 (`code_challenge` present); the operation is charged to the DCR rate limiter and `MCP_DCR_MAX_CLIENTS`. The restored record is a PKCE-bound public client (`auth_method=client_secret_post` with empty secret; no credential bypass because authorizations still require owner approval and token exchange requires the PKCE verifier). Non-qualifying unknown clients get `invalid_client` with `reregister_required` rather than silent registration.
   - **Token lifetime tradeoff**: access tokens default to `MCP_ACCESS_TTL=30d`; refresh tokens are non-expiring by default (`MCP_REFRESH_TTL=0`) and not rotated unless `MCP_REFRESH_ROTATE=1`. Revoke clients/tokens in the Local Admin GUI or set a refresh TTL for stricter rotation.
6. **Scope display & enforcement**:
   - The `/oauth/authorize` approval page explicitly displays the requested `scope`.
   - On `/mcp` and `/mcp/<id>`, `_check_mcp_auth` returns the granted scopes: `GET`/`HEAD` (SSE stream/liveness) and read-only `POST` JSON-RPC methods (`initialize`, `notifications/initialized`, `ping`, `tools/list`, `resources/list`, `resources/read`, `resources/templates/list`, `prompts/list`, `prompts/get`, `completion/complete`) require `mcp:read`; `DELETE` (session teardown), `tools/call`, and all other JSON-RPC methods require `mcp:write` (`403 insufficient_scope`); unsupported HTTP methods such as `PUT`/`PATCH` return `405`.
7. **Exact-match trusted redirect hosts**:
   - Default `MCP_TRUSTED_REDIRECT_HOSTS` is:
     `oauth-redirect.googleusercontent.com,gemini.google.com,chatgpt.com`
   - Subdomains and wildcards are never matched automatically. Any other redirect host displays a prominent warning and always requires typing `owner_code`, even if the browser holds a valid owner cookie.

## Secret Hygiene (`bridge_token` & `mcp_servers.json`)

- **Config directory & secret files**: `<MCP_PROXY_CONF>` (default `~/.config/mcp-auth-proxy/`) is created `0700` (and tightened via `icacls` on Windows unless `-SkipAcl` is passed). `owner_code`, `master_bearer`, `cookie_secret`, `bridge_token`, `store.json`, `env`, `mcp_servers.json`, and `MCP_LOG_FILE` logs are written with `0600` permissions (atomic `O_EXCL` for generated secrets, atomic `os.replace` for `store.json` and `mcp_servers.json`).
- **Per-server `env` values in `mcp_servers.json`**: Treat `mcp_servers.json` as a secret-bearing file because individual MCP servers often store API keys, database credentials, or bearer tokens in `servers.<id>.env`:
  - `src/admin.py` masks all `env` values as `••••••••` in `GET /api/servers` and preserves existing values on `PUT /api/servers/<id>` when the placeholder is sent back unchanged.
  - Unified settings writes (`POST /api/settings`, `POST /api/health-check/repair`) require the authenticated `mcp_admin` cookie, same-origin `Origin`, loopback `Host`, and `X-CSRF-Token`. They only write allowlisted non-secret `MCP_*` keys to `<conf>/env` atomically, preserve comments and secret lines verbatim, update legacy host files, and persist `aggregate_mode` in `mcp_servers.json`. Public hostnames are strictly validated as bare DNS hostnames (no scheme, port, path, or whitespace), and Tailscale auto-detection runs only the local `tailscale status --json` command without invoking a shell.
  - `src/launch.py` binds only the same three loopback services, never forwards ports, and passes the config directory to child processes without copying env-file host values into process environment (avoiding stale overrides on hot reload).
  - `src/registry.py list`, `src/registry.py snippets`, `ServerSpec.__repr__`, and `src/doctor.py` only emit sorted `env_keys` / counts and never print raw `env` values.
  - When spawning stdio children, `src/bridge_pkg/stdio_transport.py` strips host GeminiWebMCP control/secret environment variables (`MCP_BRIDGE_*`, `MCP_PROXY_*`, `MCP_OAUTH_*`, `MCP_OWNER_*`, `MCP_AUTH_*`, `MCP_UPSTREAM_*`, `MCP_TOKEN`, `MCP_SECRET`, etc.) before merging the server's explicit `env` map so child processes cannot read `bridge_token` or proxy configuration secrets from the parent environment.
- **Never commit or paste secrets**: Never include `owner_code`, `master_bearer`, `cookie_secret`, `bridge_token`, `store.json`, or raw `mcp_servers.json` `env` values in chat transcripts, logs, issues, or PRs.

## Protocol & Hardening Controls

- **PKCE S256 & single-attempt codes**: Public clients (`token_endpoint_auth_method=none`) must provide S256 PKCE. Authorization codes expire in 10 minutes, are single-use, and are deleted immediately on any failed PKCE verification attempt.
- **No `client_credentials` grant**: Disabled because it would bypass owner approval.
- **Token endpoint auth method enforcement**: Clients must authenticate at `/oauth/token` using the exact `token_endpoint_auth_method` they registered (`client_secret_basic`, `client_secret_post`, or `none`).
- **RFC 8707 `resource` & scope validation**: Both `/oauth/authorize` and `/oauth/token` (including `refresh_token`) reject unknown `resource` targets and unknown scopes outside the target route's allowed scopes.
- **CSP & redirect URI sanitization**: `_valid_redirect()` rejects fragments, credentials, whitespace, control characters, backslashes, and CSP-breaking characters (`;`, `,`, `'`, `"`). The approval page sets strict `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and `Referrer-Policy: no-referrer`.
- **Log injection, rotation & helper safety**: `Handler.log_message()` and `src/common/logging.py` redact sensitive tokens (`bearer`, `basic`, `code=`, `secret`, `token=`, `code_verifier=`, `mcp_at_`, `mcp_rt_`, `mcp_code_`) and escape all ASCII control characters (including `\x00`, `\r`, `\n`). Both servers rotate `MCP_LOG_FILE` at `MCP_LOG_MAX_BYTES=10485760` (10 MiB, keeping 1 `.1` backup). `src/approve_latest.py` defaults to `~/Library/Logs/mcp-auth-proxy.log` on macOS, only accepts HTTP `200` `/oauth/authorize` log lines for default trusted hosts, and ignores isolated NUL bytes when decoding log tails. `src/approve_redirect.py` validates well-formed `https://` URLs with non-empty hostnames and serves each redirect once behind a 192-bit random token.
- **Pinned MCP worker**: `src/common/child_cmd.py` pins cached Desktop Commander resolution and the `npx` fallback to `MCP_DC_VERSION=0.3.6` (overridable via `MCP_DC_VERSION`, `MCP_CHILD_CMD`, or `mcp_servers.json`).

## Defaults Tuned for Web Clients

Web MCP clients (especially Gemini) may fail to reconnect smoothly if refresh tokens rotate aggressively or expire quickly. Default settings are:
- `MCP_ACCESS_TTL`: 30 days (`2592000` seconds), capped at `MCP_MAX_ACCESS_PER_CLIENT=5` per client
- `MCP_REFRESH_TTL`: `0` (non-expiring by default; trades indefinite session continuity for revoking via `store.json` or Admin GUI if a refresh token is compromised)
- `MCP_REFRESH_ROTATE`: `0` (non-rotating)
- `MCP_MAX_REFRESH_PER_CLIENT=5` (oldest refresh tokens for a client are evicted beyond this cap)
- `MCP_OWNER_COOKIE_TTL`: 30 days (`2592000` seconds)

If you prefer stricter token rotation, set `MCP_REFRESH_ROTATE=1` and a finite `MCP_REFRESH_TTL` (for example `604800` for 7 days) in `<MCP_PROXY_CONF>/env`.

## Operational Limits & Residual Risks

- **Shared worker notification broadcast**: In default `pool.isolation: "shared"` mode, multiple virtual sessions assigned to the same stdio worker slot share that worker's stdout stream; unsolicited server-initiated JSON-RPC notifications from that worker are broadcast to all SSE streams attached to that slot. Configure `pool.isolation: "exclusive"` (and optionally `pool.recycle_on_close: true`) in `mcp_servers.json` for servers that require per-session isolation.
- **Connection & concurrency limits**: All three servers use a connection-capped `BoundedThreadingHTTPServer` (`MCP_MAX_CONNECTIONS=64`). Active sessions, workers, timeouts, and request bodies are bounded by `MCP_MAX_SESSIONS=256`, `MCP_MAX_SSE_STREAMS=16`, `MCP_CHILD_POOL_SIZE=8`, `MCP_CLIENT_TIMEOUT=30`, `MCP_BRIDGE_CLIENT_TIMEOUT=30`, `MCP_RPC_TIMEOUT=120`, `MCP_UPSTREAM_TIMEOUT=135`, `MCP_UPSTREAM_SSE_TIMEOUT=600`, `MCP_MAX_BODY_BYTES=4194304`, and `MCP_MAX_STDIO_LINE_BYTES=4194304`.
- **Trusted-host open-redirect surface**: Any path under a host listed in `MCP_TRUSTED_REDIRECT_HOSTS` is eligible for one-click cookie approval. Only include hosts you trust not to expose open-redirect endpoints.
- **Forwarded-host trust boundary**: Only set `MCP_TRUST_FORWARDED_HOST=1` when `src/server.py` sits behind a trusted loopback reverse proxy (Cloudflare Tunnel, Caddy, Nginx) that overwrites `X-Forwarded-Host` on every external request.
- **Local helper log trust boundary**: `src/approve_latest.py` reads the local proxy log to replay the most recent HTTP `200` `/oauth/authorize` request; it assumes the local user and local log file are trusted and is intended strictly as a manual localhost fallback.

## Revoking Access

To revoke active clients and tokens immediately:

1. Use the **Local Admin GUI** (`http://127.0.0.1:8030`) OAuth tab to revoke individual clients/tokens or revoke all tokens, **or** delete `~/.config/mcp-auth-proxy/store.json`.
2. To invalidate all browser login cookies (both `mcp_owner` and `mcp_admin`), delete `~/.config/mcp-auth-proxy/cookie_secret` and restart the proxy and admin services (a fresh key is generated on startup).
3. To rotate the approval password, master bearer token, or bridge shared secret, replace or delete `owner_code`, `master_bearer`, or `bridge_token` and restart the services.
4. To cut off all external access immediately, disable the tunnel (`tailscale funnel off` or stop `cloudflared`).
