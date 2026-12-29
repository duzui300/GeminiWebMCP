# AGENTS.md — Coding Agent Contract for GeminiWebMCP

This repository implements **GeminiWebMCP**, a zero-dependency (Python 3.9+ standard library only) self-hosted OAuth 2.0 proxy, bounded-pool multi-MCP Streamable HTTP bridge, and strictly loopback-only Local Admin GUI.

Follow every safety boundary, verification command, and API contract in this file whenever modifying, installing, or debugging the repository.

---

## 1. Architecture & Runtime Topology

GeminiWebMCP runs **three** independent localhost-only Python HTTP services:

| Service | Entrypoint | Modular Package(s) | Default Bind | Exposure Rule |
| --- | --- | --- | --- | --- |
| **MCP Bridge** | `src/bridge.py` | `src/bridge_pkg/`, `src/common/` | `127.0.0.1:8010` | **NEVER expose publicly** |
| **OAuth 2.0 Auth Proxy** | `src/server.py` | `src/proxy/`, `src/common/` | `127.0.0.1:8020` | **ONLY service behind HTTPS tunnel / reverse proxy** |
| **Local Admin GUI** | `src/admin.py` | `src/admin_pkg/`, `src/admin_static/`, `src/common/` | `127.0.0.1:8030` | **NEVER expose publicly** (hard loopback-only bind, ignores `MCP_ALLOW_REMOTE=1`) |

Supporting CLIs and modules:
- `src/registry.py` (`src/registry_pkg/`) — Shared multi-MCP server registry (`mcp_servers.json`), schema validation, Claude/Cursor import, and client snippet generation (`list`, `validate`, `import`, `snippets`).
- Proxy OAuth internals are split across `proxy/oauth*.py` / `proxy/consent_guard.py` / `proxy/internal_api.py`; `proxy/oauth_approval.py` is the single authorization-code issuance path shared by browser and Admin GUI approvals, and `oauth_clients.py` handles DCR client eviction/auto-restore.
- `src/doctor.py` (`src/doctor_pkg/`) — Read-only, secret-safe cross-OS diagnostics CLI across all three services and multi-MCP readiness.
- `src/launch.py` — One-click cross-platform launcher: detects Tailscale/local host, persists the unified config, supervises Bridge + Proxy + Admin, and opens the Local Admin console (`--check` is read-only).
- `src/approve_latest.py` / `src/approve_redirect.py` (`src/approve_pkg/`) — Local CLI OAuth approval helpers.
- `deploy/systemd/`, `deploy/launchd/`, `deploy/windows/` — OS service installers and launchers.

---

## 2. Hard Safety & Secret-Redaction Boundaries

1. **Never read, echo, log, or paste secret contents into chat, PRs, or test fixtures:**
   - `<MCP_PROXY_CONF>/owner_code`
   - `<MCP_PROXY_CONF>/master_bearer`
   - `<MCP_PROXY_CONF>/cookie_secret`
   - `<MCP_PROXY_CONF>/bridge_token` (or `MCP_BRIDGE_TOKEN` / `MCP_BRIDGE_TOKEN_FILE`)
   - `<MCP_PROXY_CONF>/store.json` (contains OAuth client secrets, codes, access tokens, and refresh tokens)
   - `<MCP_PROXY_CONF>/mcp_servers.json` per-server `env` values (may contain API keys, database URLs, or bearer tokens)
   - If the user needs `owner_code`, give them the file path (`~/.config/mcp-auth-proxy/owner_code`) so they can read it locally.
2. **Strict loopback port exposure rules:**
   - **NEVER** expose port `8010` (MCP Bridge) or port `8030` (Local Admin GUI) via Tailscale Funnel, Cloudflare Tunnel, Caddy, Nginx, or port forwarding.
   - **ONLY** port `8020` (OAuth 2.0 Auth Proxy) may sit behind an HTTPS tunnel or reverse proxy.
   - `src/admin.py` enforces strict loopback binding and rejects forwarding headers (`X-Forwarded-Host`, `X-Forwarded-For`, `CF-Connecting-IP`, `Forwarded`) even when `MCP_ALLOW_REMOTE=1`.
3. **Zero third-party Python dependencies:**
   - All files under `src/`, `deploy/`, and `tests/` must use Python 3.9+ standard library only (enforced by CI).
4. **Do not kill your own active MCP session:**
   - If you are operating over a live GeminiWebMCP connection on ports `8010`/`8020`/`8030`, do **not** restart or stop the live services mid-session. Test on isolated ports (see Section 4) and provide the user a local cutover command.

---

## 3. Self-Check & Verification Commands

Run these commands from the repository root before committing or opening a PR:

```bash
# 1. Full unit, regression, modularity, and doc-contract test suite (no live services required)
python -m unittest discover -s tests -p "test_*.py" -v

# 2. Static typing & typing-coverage gates (Python 3.9-compatible annotations only; no PEP 604 `X | Y` unions)
mypy --config-file mypy.ini src/
# Or shorthand using repo mypy.ini: `mypy src/`
python -m unittest tests/test_typing_coverage.py -v

# 3. Admin GUI ES module syntax check & JS unit/complexity/DOM-parity tests (Node.js 20+)
node --input-type=module --check < src/admin_static/app.js
for f in src/admin_static/js/*.js; do node --input-type=module --check < "$f"; done
node --test tests/js/*.test.mjs

# 4. Read-only configuration & launch-plan checks (zero side effects, do not create files or bind sockets)
python3 src/bridge.py --check-config
python3 src/server.py --check-config
python3 src/admin.py --check-config
python3 src/launch.py --check --json

# 5. Read-only cross-OS diagnostics (secret-safe)
python3 src/doctor.py --json
# Or skip remote/public HTTPS checks when offline or testing locally:
python3 src/doctor.py --local-only --json

# 6. Validate multi-MCP registry (if mcp_servers.json is present)
python3 src/registry.py validate --json

# 7. End-to-end 16-step OAuth + MCP + pool verification against a running local pair
python3 tests/flow_test.py http://127.0.0.1:8020
```

Modularity & typing guardrails enforced by CI:
- Every Python source file under `src/` must remain under **600 lines** (`tests/test_wave15a_modularity.py`).
- All `src/` modules must pass strict `mypy src/` (`mypy --config-file mypy.ini src/`) and `tests/test_typing_coverage.py` using Python 3.9-compatible typing (`Optional[T]`, `Union[A, B]`, `List[...]`, `Dict[...]`; do **not** use PEP 604 `X | Y` union syntax at runtime).
- All Admin GUI ES modules (`src/admin_static/app.js`, `src/admin_static/js/*.js`) must pass `node --input-type=module --check` and `node --test tests/js/*.test.mjs` (universal `< 80` lines/function, `CC <= 20`, `< 600` lines/module, and full DOM-ID parity).

CLI behavior across all 8 entrypoints (`--help` is read-only and exits 0 on every script):
- **Read-only config/diagnostics (zero side effects, no files created or sockets bound)**:
  - `src/bridge.py --check-config [--conf-dir <path>] [--json]`
  - `src/server.py --check-config [--conf-dir <path>] [--json]`
  - `src/admin.py --check-config [--conf-dir <path>] [--json]`
  - `src/launch.py --check [--conf-dir <path>] [--public-host <host>] [--json]`
  - `src/doctor.py [--local-only] [--conf-dir <path>] [--json]`
  - `src/registry.py list|validate|snippets [--conf-dir <path>] [--json]` and `src/registry.py import <file> --dry-run [--conf-dir <path>] [--json]`
- **Daemon / supervisor startup (binds sockets, creates runtime files/secrets, and blocks; do NOT invoke without `--check-config` / `--check` expecting a read-only check even when passing `--json`)**:
  - `src/bridge.py`, `src/server.py`, `src/admin.py`, `src/launch.py` (all accept `[--conf-dir <path>]`)
- **Mutating / blocking helpers** (support `--help`, `[--conf-dir <path>]`, and `--json` output formatting, but perform side effects or block during normal execution):
  - `src/registry.py import <file> [--conf-dir <path>] [--json]` (without `--dry-run`): mutates `mcp_servers.json`.
  - `src/approve_latest.py [--conf-dir <path>] [--json]`: **mutating** — submits `POST /oauth/authorize` to approve the latest pending OAuth request on the local proxy.
  - `src/approve_redirect.py [--conf-dir <path>] [--json]`: **blocking** — binds a loopback HTTP server and blocks until the one-shot URL is fetched or the TTL expires.

---

## 4. Safe Isolated-Port Verification

When testing live service changes (especially while connected over an active MCP session):

1. Create a temporary config directory (e.g. `TMP_CONF=$(mktemp -d)`).
2. Start isolated instances on alternate ports (for example `18010`, `18020`, `18030`):
   ```bash
   MCP_PROXY_CONF="$TMP_CONF" MCP_BRIDGE_PORT=18010 python3 src/bridge.py &
   MCP_PROXY_CONF="$TMP_CONF" MCP_PROXY_PORT=18020 MCP_UPSTREAM_PORT=18010 MCP_PUBLIC_HOST=test.example.ts.net python3 src/server.py &
   MCP_CONF_DIR="$TMP_CONF" MCP_ADMIN_PORT=18030 MCP_BRIDGE_PORT=18010 MCP_PROXY_PORT=18020 python3 src/admin.py &
   ```
3. Verify health and run E2E flow against the isolated pair:
   ```bash
   curl -fsS http://127.0.0.1:18010/healthz
   curl -fsS http://127.0.0.1:18020/healthz
   curl -fsS http://127.0.0.1:18030/api/health
   MCP_PROXY_CONF="$TMP_CONF" MCP_UPSTREAM_PORT=18010 python3 tests/flow_test.py http://127.0.0.1:18020
   ```
4. Stop the temporary processes and delete `$TMP_CONF`.

---

## 5. HTTP, JSON-RPC & Admin API Contracts

### 5.1 OAuth 2.0 Auth Proxy (`src/server.py` / `src/proxy/`, default `127.0.0.1:8020`)

| Method(s) | Route | Auth / Boundary | Purpose |
| --- | --- | --- | --- |
| `GET`, `HEAD` | `/healthz` | Public / loopback `Host` | Plain-text liveness probe (`ok`). |
| `GET` | `/health` | Public / loopback `Host` | JSON health summary (`ok`, `default_server`, enabled `servers`, `synthetic`). |
| `GET` | `/.well-known/oauth-protected-resource` | Public (`Host` checked) | RFC 9728 Protected Resource Metadata for `/mcp` (primary or subdomain `host_alias`). |
| `GET` | `/.well-known/oauth-protected-resource/mcp` | Public (`Host` checked) | RFC 9728 Protected Resource Metadata alias for `/mcp`. |
| `GET` | `/.well-known/oauth-protected-resource/mcp/<id>` | Public (`Host` checked) | RFC 9728 Protected Resource Metadata for named server or virtual bundle `/mcp/<id>`. |
| `GET` | `/.well-known/oauth-authorization-server` | Public (`Host` checked) | RFC 8414 OAuth 2.0 Authorization Server Metadata. |
| `GET` | `/.well-known/openid-configuration` | Public (`Host` checked) | OIDC discovery alias returning the same authorization server metadata. |
| `POST` | `/oauth/register` | Public DCR (rate-limited, JSON, no foreign `Origin`) | RFC 7591 Dynamic Client Registration. |
| `GET`, `POST` | `/oauth/authorize` | Owner `owner_code` or signed `mcp_owner` cookie + CSRF | Renders/submits owner approval page and issues PKCE authorization code. Consent HTML polls `/oauth/authorize/status` and auto-redirects after browser or Admin GUI approval; browser POST replay on an approved pending is idempotent. Auto-restores a lost cached `mcp_cli_*` registration for valid PKCE S256 requests, else returns `invalid_client` with `reregister_required`. |
| `GET` | `/oauth/authorize/status` | Valid pending `request_id` | Polls pending authorization approval status; polled by the browser consent page and usable for Admin-GUI-approved requests. |
| `POST` | `/oauth/token` | Registered client auth + PKCE S256 (no foreign `Origin`) | Exchanges `authorization_code` or `refresh_token` for Bearer tokens. |
| `GET`, `POST`, `DELETE`, `HEAD`, `OPTIONS` | `/mcp` | Bearer token + scope (`mcp:read` / `mcp:write`) | Primary MCP endpoint: aggregated `/mcp`, default server, or subdomain `host_alias` target. |
| `GET`, `POST`, `DELETE`, `HEAD`, `OPTIONS` | `/mcp/<id>` | Bearer token + scope (`mcp:read` / `mcp:write`) | Named server or virtual bundle endpoint (rejected on subdomain origins). |
| `GET` | `/internal/logs` | Loopback + `X-Bridge-Token`, no `Origin`/forwarding headers | Cursor-paginated sanitized proxy log ring (`?after=&limit=`). |
| `GET` | `/internal/oauth/state` | Loopback + `X-Bridge-Token`, no `Origin`/forwarding headers | Sanitized OAuth pending requests, registered clients, and active token metadata. |
| `POST` | `/internal/reload` | Loopback + `X-Bridge-Token`, no `Origin`/forwarding headers | Re-reads the unified `<conf>/env` file and hot-reloads proxy configuration (public host, timeouts, limits). |
| `POST` | `/internal/oauth/pending/<id>/approve` | Loopback + `X-Bridge-Token`, no `Origin`/forwarding headers | Approves a pending OAuth authorization request from Admin GUI. |
| `POST` | `/internal/oauth/pending/<id>/deny` | Loopback + `X-Bridge-Token`, no `Origin`/forwarding headers | Denies a pending OAuth authorization request from Admin GUI. |
| `POST` | `/internal/oauth/clients/<id>/revoke` | Loopback + `X-Bridge-Token`, no `Origin`/forwarding headers | Revokes an OAuth client and cascades deletion of its tokens/codes/pending records. |
| `POST` | `/internal/oauth/tokens/revoke` | Loopback + `X-Bridge-Token`, no `Origin`/forwarding headers | Revokes a single token by hashed `token_id` or all tokens (`{"all": true}`). |

### 5.2 Bounded-Pool MCP Bridge (`src/bridge.py` / `src/bridge_pkg/`, default `127.0.0.1:8010`)

| Method(s) | Route | Auth / Boundary | Purpose |
| --- | --- | --- | --- |
| `GET` | `/healthz` | Loopback `Host`, no `Origin` | JSON bridge & per-server pool health (`ok`, `pool_size`, `alive_workers`, `servers`). |
| `GET` | `/healthz/<id>` | Loopback `Host`, no `Origin` | JSON health for a single registered server `<id>` (or `404`). |
| `GET` | `/internal/logs` | Loopback `Host`, no `Origin`, `X-Bridge-Token` | Cursor-paginated sanitized bridge log ring (`?after=&limit=`). |
| `POST` | `/internal/reload` | Loopback `Host`, no `Origin`, `X-Bridge-Token` | Hot-reloads `mcp_servers.json`, reconciling added/updated/removed server pools. |
| `GET`, `POST`, `DELETE`, `OPTIONS` | `/mcp` | Loopback `Host`, no `Origin`, `X-Bridge-Token` | Streamable HTTP MCP transport (aggregated `/mcp` or default server). |
| `GET`, `POST`, `DELETE`, `OPTIONS` | `/mcp/<id>` | Loopback `Host`, no `Origin`, `X-Bridge-Token` | Streamable HTTP MCP transport for named server or virtual bundle `<id>`. |

#### JSON-RPC 2.0 & Scope Contract on `/mcp` and `/mcp/<id>`
- **Read-only (`mcp:read`)**: `GET` / `HEAD` (SSE stream / liveness) and `POST` JSON-RPC methods `initialize`, `notifications/initialized`, `ping`, `tools/list`, `resources/list`, `resources/read`, `resources/templates/list`, `prompts/list`, `prompts/get`, `completion/complete`.
- **Write (`mcp:write`)**: `DELETE` (session teardown), `tools/call`, and all other JSON-RPC methods.
- **Client-to-server responses** (JSON-RPC objects with `id` and `result`/`error`, no `method`) return `202 Accepted` without forwarding to a child.
- **Server-initiated requests** from stdio children other than `ping` are answered with JSON-RPC `-32601` (Method not found).
- **Session header**: `Mcp-Session-Id` is issued on `initialize` and required on subsequent session requests and `DELETE`.

### 5.3 Local Admin GUI & API (`src/admin.py` / `src/admin_pkg/`, default `127.0.0.1:8030`)

All Admin requests require a single loopback `Host` header and reject forwarding headers (`X-Forwarded-Host`, `X-Forwarded-For`, `CF-Connecting-IP`, `Forwarded`). Mutating methods (`POST`, `PUT`, `DELETE`, `PATCH`) also require a matching same-origin `Origin: http://<host>` header and (except `/api/auth/login`) a valid `mcp_admin` cookie plus `X-CSRF-Token` header.

| Method(s) | Route | Auth / CSRF | Purpose |
| --- | --- | --- | --- |
| `GET`, `HEAD` | `/`, `/index.html`, `/static/css/*.css`, `/static/app.js`, `/static/js/*.js` | Loopback boundary | Serves the Astrolabe Local Admin GUI static assets. |
| `GET`, `HEAD` | `/favicon.ico` | Loopback boundary | Returns `204 No Content` with security headers to prevent browser 404 console errors. |
| `GET`, `HEAD` | `/api/health` | Loopback boundary | Unauthenticated loopback health check (`ok`, ports, `owner_code_configured`). |
| `GET` | `/api/auth/session` | Loopback boundary | Returns `{"authenticated": false}` or `{"authenticated": true, "csrf_token", "expires_at"}`. |
| `POST` | `/api/auth/login` | Same-origin `Origin` + `owner_code` body | Verifies `owner_code` and sets `HttpOnly; SameSite=Strict` `mcp_admin` cookie (`12h` TTL). |
| `POST` | `/api/auth/logout` | Cookie + `X-CSRF-Token` | Clears the `mcp_admin` session cookie. |
| `GET` | `/api/overview` | Cookie | Aggregated status of bridge, proxy, admin, registry, and OAuth counts. |
| `GET` | `/api/home` | Cookie | Simple-mode summary: status, auto-selected Gemini URL, pending OAuth requests, human tool statuses, and service health. |
| `GET`, `POST` | `/api/settings` | Cookie (+ CSRF on `POST`) | Reads or updates unified config (`public_host`, `public_base_domain`, `aggregate_mode`, safe env keys), writing `<conf>/env` plus legacy host files and hot-reloading Bridge and Proxy. |
| `GET` | `/api/health-check` | Cookie | One-click check of local processes, public HTTPS reachability, OAuth state, and per-server MCP tool health with human-readable issues and repair actions. |
| `POST` | `/api/health-check/repair` | Cookie + CSRF | Runs a safe one-click repair action (`detect_public_host` or `reload_stack`). |
| `GET` | `/api/diagnostics` | Cookie | Runs cached read-only `src/doctor.py` diagnostics (`?refresh=1`, `?local_only=1`). |
| `GET` | `/api/logs` | Cookie | Merged/filtered redacted logs from bridge and proxy (`?source=&after=&limit=`). |
| `GET`, `POST` | `/api/servers` | Cookie (+ CSRF on `POST`) | Lists servers (with masked `env` values) or creates a new server entry. |
| `POST` | `/api/servers/quick-add` | Cookie + CSRF | Simple-mode one-click add: accepts a pasted `npx ...` / `uvx ...` command or standard MCP JSON, validates, saves, and hot-reloads Bridge. |
| `POST` | `/api/servers/validate` | Cookie + CSRF | Preflight-validates a candidate server or registry payload without saving. |
| `POST` | `/api/servers/import` | Cookie + CSRF | Imports server definitions (e.g. Claude Desktop `mcpServers` JSON) into `mcp_servers.json`. |
| `POST` | `/api/servers/reload` | Cookie + CSRF | Triggers bridge `POST /internal/reload` to apply registry changes. |
| `PUT`, `DELETE` | `/api/servers/<id>` | Cookie + CSRF | Updates or deletes a registered server (preserves masked `env` values when unchanged). |
| `GET` | `/api/servers/<id>/snippets` | Cookie | Generates copy-ready client connection snippets for `<id>`. |
| `GET` | `/api/aggregated/snippets` | Cookie | Generates copy-ready client connection snippets for the aggregated `/mcp` endpoint. |
| `GET`, `POST` | `/api/bundles` | Cookie (+ CSRF on `POST`) | Lists or creates virtual bundles in `mcp_servers.json`. |
| `PUT`, `DELETE` | `/api/bundles/<id>` | Cookie + CSRF | Updates or deletes a virtual bundle. |
| `GET` | `/api/bundles/<id>/snippets` | Cookie | Generates copy-ready client connection snippets for virtual bundle `<id>`. |
| `GET` | `/api/oauth/state` | Cookie | Proxies sanitized OAuth state from proxy `GET /internal/oauth/state`. |
| `POST` | `/api/oauth/pending/<id>/approve` | Cookie + CSRF | Approves a pending OAuth request via proxy internal API. |
| `POST` | `/api/oauth/pending/<id>/deny` | Cookie + CSRF | Denies a pending OAuth request via proxy internal API. |
| `POST` | `/api/oauth/clients/<id>/revoke` | Cookie + CSRF | Revokes a registered OAuth client via proxy internal API. |
| `POST` | `/api/oauth/tokens/revoke` | Cookie + CSRF | Revokes one or all OAuth tokens via proxy internal API. |
| `POST` | `/api/mcp-test/run` | Cookie + CSRF | Runs an interactive secret-redacted MCP probe (`initialize`, `tools/list`, `tools/call`) against bridge or proxy. |
