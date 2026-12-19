# Security Model

Giving a web AI client access to Desktop Commander means granting remote command execution and filesystem access on your host. GeminiWebMCP is designed so that **no remote client can obtain a token without explicit owner approval**, and **no unauthenticated traffic can reach the MCP bridge**.

## Trust Boundaries

1. **Loopback isolation & bridge authentication**:
   - Both `src/bridge.py` (`127.0.0.1:8010`) and `src/server.py` (`127.0.0.1:8020`) refuse to bind to non-loopback addresses unless `MCP_ALLOW_REMOTE=1` is explicitly set.
   - `src/bridge.py` validates that every request carries a single loopback `Host` header (or a host in `MCP_BRIDGE_ALLOWED_HOSTS` when `MCP_ALLOW_REMOTE=1`, `403` otherwise), rejects any request carrying a browser `Origin` header (`403`), and requires a shared secret in `X-Bridge-Token` (`401` otherwise, atomically created `0600` at `<MCP_PROXY_CONF>/bridge_token`) on all `/mcp` requests.
   - `src/server.py` validates that `Host` matches `MCP_PUBLIC_HOST` (or loopback for `/healthz` and local helpers), rejects cross-origin `Origin` headers on `/oauth/authorize` (`403`), strips client `Origin`/`Cookie`/`Authorization`/`X-Bridge-Token` headers before forwarding, and injects `X-Bridge-Token` upstream.
2. **Open Dynamic Client Registration (DCR)**: Gemini and ChatGPT require unauthenticated `/oauth/register`. Registration alone grants zero access to `/mcp`. To prevent abuse, DCR applies per-source and global rate limits (`MCP_DCR_MAX_PER_WINDOW=30` per `MCP_DCR_WINDOW=3600` seconds per source IP, reading `MCP_CLIENT_IP_HEADER` if set or rightmost `X-Forwarded-For` only when TCP peer is loopback; `MCP_DCR_GLOBAL_MAX_PER_WINDOW=120` globally), caps redirect URIs per client (`MCP_DCR_MAX_REDIRECT_URIS=10`), caps total stored clients (`MCP_DCR_MAX_CLIENTS=200`, evicting oldest inactive clients while protecting clients with active codes/tokens), and rejects unsafe redirect URIs. `/oauth/register` and `/oauth/token` are machine-to-machine endpoints: they accept no `Origin` header or the exact `https://PUBLIC_HOST` origin, and reject browser Origins (including loopback) so a malicious page cannot drive-by register clients or spend the global DCR budget. DCR also requires `Content-Type: application/json` and a 64 KiB body limit.
3. **Owner approval (`owner_code`)**: Issuing an authorization code always requires either:
   - The host's `owner_code` secret (per-source failure rate limiting: `MCP_AUTH_FAIL_MAX=5` attempts per `MCP_AUTH_FAIL_WINDOW=300` seconds, `MCP_AUTH_FAIL_DELAY=0` seconds by default so a single remote attacker cannot globally lock out legitimate `owner_code` approval), **or**
   - A valid HMAC-signed `mcp_owner` browser cookie (`HttpOnly; Secure; SameSite=Lax`) **plus** a valid per-request CSRF token **plus** an exact-match `redirect_uri` hostname in `MCP_TRUSTED_REDIRECT_HOSTS`.
4. **Scope display & enforcement**: The `/oauth/authorize` approval page explicitly displays the requested `scope`. On `/mcp`, `_check_mcp_auth` returns the granted scopes: `GET`/`HEAD` (SSE stream/liveness) and read-only `POST` JSON-RPC methods (`initialize`, `notifications/initialized`, `ping`, `tools/list`, `resources/list`, `resources/read`, `resources/templates/list`, `prompts/list`, `prompts/get`, `completion/complete`) require `mcp:read`; `DELETE /mcp` (session teardown), `tools/call`, and all other JSON-RPC methods require `mcp:write` (`403 insufficient_scope`); unsupported HTTP methods such as `PUT`/`PATCH` return `405`.
5. **Exact-match trusted redirect hosts**: Default `MCP_TRUSTED_REDIRECT_HOSTS` is:
   `oauth-redirect.googleusercontent.com,gemini.google.com,chatgpt.com`
   Subdomains and wildcards are never matched automatically. Any other redirect host displays a prominent warning and always requires typing `owner_code`, even if the browser holds a valid owner cookie.

## Protocol & Hardening Controls

- **PKCE S256 & single-attempt codes**: Public clients (`token_endpoint_auth_method=none`) must provide S256 PKCE. Authorization codes expire in 10 minutes, are single-use, and are deleted immediately on any failed PKCE verification attempt.
- **No `client_credentials` grant**: Disabled because it would bypass owner approval.
- **Token endpoint auth method enforcement**: Clients must authenticate at `/oauth/token` using the exact `token_endpoint_auth_method` they registered (`client_secret_basic`, `client_secret_post`, or `none`).
- **RFC 8707 `resource` & scope validation**: Both `/oauth/authorize` and `/oauth/token` (including `refresh_token`) reject unknown `resource` targets and unknown scopes outside `mcp:read mcp:write`.
- **CSP & redirect URI sanitization**: `_valid_redirect()` rejects fragments, credentials, whitespace, control characters, backslashes, and CSP-breaking characters (`;`, `,`, `'`, `"`). The approval page sets strict `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and `Referrer-Policy: no-referrer`.
- **Log injection, rotation & helper safety**: `Handler.log_message()` redacts sensitive tokens and escapes all ASCII control characters (including `\x00`, `\r`, `\n`). Both servers rotate `MCP_LOG_FILE` at `MCP_LOG_MAX_BYTES=10485760` (10 MB, keeping 1 `.1` backup). `src/approve_latest.py` defaults to `~/Library/Logs/mcp-auth-proxy.log` on macOS, only accepts HTTP `200` `/oauth/authorize` log lines for default trusted hosts, and ignores isolated NUL bytes when decoding log tails. `src/approve_redirect.py` validates well-formed `https://` URLs with non-empty hostnames and serves each redirect once behind a 192-bit random token.
- **Pinned MCP worker & secret file permissions**: `src/bridge.py` pins cached Desktop Commander resolution and the `npx` fallback to `MCP_DC_VERSION=0.3.6` (overridable via `MCP_DC_VERSION` or `MCP_CHILD_CMD`). `~/.config/mcp-auth-proxy/` is created `0700` (and tightened via `icacls` on the directory plus `icacls ... /reset /T` on existing children on Windows unless `-SkipAcl` is passed); `owner_code`, `master_bearer`, `cookie_secret`, `bridge_token`, `store.json`, and `MCP_LOG_FILE` logs are written `0600` (atomic `O_EXCL` for secrets, atomic `os.replace` for `store.json`).

## Defaults Tuned for Web Clients

Web MCP clients (especially Gemini) may fail to reconnect smoothly if refresh tokens rotate aggressively or expire quickly. Default settings are:
- `MCP_ACCESS_TTL`: 30 days (`2592000` seconds), capped at `MCP_MAX_ACCESS_PER_CLIENT=5` per client
- `MCP_REFRESH_TTL`: `0` (non-expiring by default; trades indefinite session continuity for revoking via `store.json` if a refresh token is compromised)
- `MCP_REFRESH_ROTATE`: `0` (non-rotating)
- `MCP_MAX_REFRESH_PER_CLIENT=5` (oldest refresh tokens for a client are evicted beyond this cap)
- `MCP_OWNER_COOKIE_TTL`: 30 days (`2592000` seconds)

If you prefer stricter token rotation, set `MCP_REFRESH_ROTATE=1` and a finite `MCP_REFRESH_TTL` (for example `604800` for 7 days) in your service environment.

## Operational Limits & Residual Risks

- **Shared worker notification broadcast**: Multiple virtual sessions assigned to the same stdio worker slot share that worker's stdout stream; unsolicited server-initiated JSON-RPC notifications from that worker are broadcast to all SSE streams attached to that slot.
- **Connection & concurrency limits**: Both servers use a connection-capped `ThreadingHTTPServer` (`MCP_MAX_CONNECTIONS=64`) behind a loopback reverse tunnel. Active sessions, workers, timeouts, and request bodies are bounded by `MCP_MAX_SESSIONS=256`, `MCP_CHILD_POOL_SIZE=8`, `MCP_CLIENT_TIMEOUT=30`, `MCP_BRIDGE_CLIENT_TIMEOUT=30`, `MCP_RPC_TIMEOUT=120`, and `MCP_MAX_BODY_BYTES=4194304`.
- **Trusted-host open-redirect surface**: Any path under a host listed in `MCP_TRUSTED_REDIRECT_HOSTS` is eligible for one-click cookie approval. Only include hosts you trust not to expose open-redirect endpoints.
- **Local helper log trust boundary**: `src/approve_latest.py` reads the local proxy log to replay the most recent HTTP `200` `/oauth/authorize` request; it assumes the local user and local log file are trusted and is intended strictly as a manual localhost fallback.

## Revoking Access

To revoke all active clients and tokens immediately:

1. Delete `~/.config/mcp-auth-proxy/store.json` (or remove specific entries).
2. To invalidate all browser login cookies, delete `~/.config/mcp-auth-proxy/cookie_secret` and restart the proxy (a fresh key is generated on startup).
3. To rotate the approval password, master bearer token, or bridge shared secret, replace or delete `owner_code`, `master_bearer`, or `bridge_token` and restart both services.
4. To cut off all external access immediately, disable the tunnel (`tailscale funnel off`).
