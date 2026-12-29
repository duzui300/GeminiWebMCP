# Architecture

GeminiWebMCP runs **three** independent localhost-only Python HTTP services with zero third-party dependencies (Python 3.9+ standard library only), backed by modular packages under `src/` and a shared multi-MCP registry (`src/registry.py`):

```text
Web / Desktop Client (Gemini Web / ChatGPT / Claude Desktop / Cursor)
        │ HTTPS (OAuth 2.0 + Streamable HTTP)
        ▼
Public Tunnel / Reverse Proxy (Tailscale Funnel / Cloudflare Tunnel / Caddy / Nginx)
        │ HTTP -> 127.0.0.1:8020  (ONLY port 8020 is exposed)
        ▼
src/server.py + src/proxy/ (OAuth 2.0 + PKCE + DCR Auth Proxy, 127.0.0.1:8020)
        │ HTTP -> 127.0.0.1:8010 (Bearer + scope verified, Origin/Cookie stripped, X-Bridge-Token injected)
        ▼
src/bridge.py + src/bridge_pkg/ (Bounded-Pool Multi-MCP Bridge, 127.0.0.1:8010)
        │ stdio JSON-RPC (per-server worker pools, slots 0..N-1)
        ▼
Stdio MCP Workers (from mcp_servers.json, or fallback MCP_CHILD_CMD / @wonderwhy-er/desktop-commander)

Local Browser (Operator on localhost ONLY)
        │ HTTP -> 127.0.0.1:8030 (strictly loopback-only, NEVER exposed)
        ▼
src/admin.py + src/admin_pkg/ + src/admin_static/ (Astrolabe Local Admin GUI, 127.0.0.1:8030)
        ├── HTTP -> 127.0.0.1:8010 (/healthz, /internal/logs, /internal/reload, /mcp*)
        ├── HTTP -> 127.0.0.1:8020 (/healthz, /internal/logs, /internal/reload, /internal/oauth/*)
        └── Disk -> <conf_dir>/env, public_host, public_base_domain, mcp_servers.json, owner_code, cookie_secret, bridge_token, store.json
```

Shared modules and CLIs:
- `src/common/` — Shared aggregation helpers (`aggregate.py`), child command resolution (`child_cmd.py`), CLI flags (`cli.py`), unified config source (`config_source.py`), environment parsing/validation (`env.py`, `env_validation.py`, `envfile.py`), atomic `0600` file/secret writers (`files.py`), bounded HTTP request/server helpers (`http_body.py`, `http_server.py`), rotating redacted logging (`logging.py`), loopback/host validation (`net.py`), OAuth store helpers (`oauth_store.py`), shared typing aliases (`types.py`), and Windows ACL helpers (`win_acl.py`, `win_acl_eval.py`).
- `src/registry.py` (`src/registry_pkg/`) — Shared `mcp_servers.json` schema parser, validator, cache, importer, and client snippet generator consumed by `bridge.py`, `server.py`, `admin.py`, and `doctor.py`.
- `src/doctor.py` (`src/doctor_pkg/`) — Read-only, secret-safe cross-OS diagnostics CLI checking Python/Node, file permissions, `mcp_servers.json`, multi-MCP Gemini Web readiness, all three loopback services, and optional public HTTPS/subdomain OAuth discovery.
- `src/approve_latest.py` / `src/approve_redirect.py` (`src/approve_pkg/`) — Local CLI OAuth approval and one-shot redirect helpers.

## 1. Bounded-Pool Multi-MCP Bridge (`src/bridge.py`, `src/bridge_pkg/`)

`src/bridge.py` binds to `127.0.0.1:8010` and exposes:
- `/healthz` and `/healthz/<id>` — Aggregate and per-server worker pool health JSON.
- `/mcp` and `/mcp/<id>` — Streamable HTTP (`POST`, `GET` SSE, `DELETE`, `OPTIONS`) MCP endpoints.
- `/internal/logs` — Cursor-paginated sanitized bridge log ring (`X-Bridge-Token` required).
- `/internal/reload` — Hot-reloads `mcp_servers.json` (`X-Bridge-Token` required), reconciling added, updated, and removed server pools without restarting the process.

### Multi-MCP Routing, Aggregation & Virtual Bundles
`src/bridge_pkg/pool.py` and `src/bridge_pkg/multiplex.py` resolve incoming `/mcp` and `/mcp/<id>` requests to one of three target kinds:
1. **Direct server (`/mcp/<server-id>`, or `/mcp` when single-server/default mode is active):** Routes directly to that server's bounded `MCPChildPool`.
2. **Aggregated `/mcp` (`aggregate_mode` = `auto` with 2+ enabled servers, or `aggregated`):** Multiplexes `tools/list` and `tools/call` across all enabled servers, applying per-server `tools.allow` / `tools.deny` globs and `tools.prefix` (or `<server-id><MCP_TOOL_SEPARATOR><tool>`, default separator `__`) so Gemini Web and other single-endpoint clients can access all servers through one URL.
3. **Virtual bundle (`/mcp/<bundle-id>`):** Multiplexes a curated subset of enabled servers defined under `bundles` in `mcp_servers.json`, with optional bundle-level `tools` filters and `auth.scopes`.

### Why a Bounded Pool (Shared vs. Exclusive Isolation)
A naive HTTP-to-stdio bridge either spawns one OS child per HTTP session (leaking Node processes when web clients reconnect) or funnels every session through a single stdio child (causing head-of-line blocking when multiple chats or parallel tool calls run simultaneously).

Each registered server has its own `MCPChildPool` with `pool.pool_size` worker slots (default `MCP_CHILD_POOL_SIZE=8`):
- **Slot 0** is pre-warmed asynchronously at startup and stays resident so the first MCP `initialize` is fast.
- **Slots 1..N-1** start lazily on demand when active sessions or in-flight calls increase.
- **Pool isolation modes (`pool.isolation`)**:
  - `shared` (default): `initialize_session()` assigns each new virtual `Mcp-Session-Id` to the least-loaded worker, breaking ties by recent active session count, alive status, last RPC timestamp, and slot ID. The first session on a worker fixes the child's negotiated `protocolVersion` and capabilities; later sessions receive the cached result.
  - `exclusive`: Each session acquires a dedicated worker slot (no concurrent session sharing). With `pool.recycle_on_close: true`, the worker child is recycled when the session closes (`DELETE /mcp`) so stateful servers start clean for the next session.
- A background reaper checks overflow slots (`1..N-1`) and terminates idle workers after `pool.idle_ttl` seconds (default `MCP_CHILD_IDLE_TTL=300`) when `_in_flight == 0`, `_pending_inits == 0`, and `_active_streams == 0`.

### Concurrency & Lifecycle Invariants
- **Atomic idle reaping vs. requests**: `MCPChildWorker.reap_if_idle()` checks `_in_flight == 0`, `_pending_inits == 0`, and clears `_proc` and `_init_result` while holding `_pending_lock`. `ensure_ready()` reads `_proc` and `_init_result` under `_pending_lock`, eliminating TOCTOU races where a request grabs a worker right before the reaper kills it.
- **Synchronized shutdown**: `stop()` sets `_stopping = True`, fails pending RPCs, kills any active child, and then acquires `_lifecycle_lock` to clean up any child that was mid-initialization. `ensure_ready()` re-checks `_stopping` under `_pending_lock` before publishing `_init_result`.
- **Crash, stall & FD cleanup**: Each worker runs dedicated `_stdout_loop` and `_stderr_loop` threads. Writes to child `stdin` are bounded by `MCP_RPC_TIMEOUT` (default `120`s) and `MCP_MAX_BODY_BYTES` (default `4194304`); a stalled write kills and resets the worker so subsequent requests respawn a clean child. When a child exits, `_stdout_loop`'s `finally` block reaps the process (`wait`), fails all pending requests on that process, closes `stdin`/`stdout`/`stderr`, and clears `_proc` and `_init_result`. On POSIX, `_kill_proc_tree()` sends `SIGTERM` then `SIGKILL` to the process group and waits to prevent zombies.
- **SSE streams**: Each `GET /mcp` SSE subscriber uses `_SSEStream`, which pairs a bounded `queue.Queue(maxsize=64)` with an atomic `_closed` flag under a lock so concurrent `broadcast()` calls can never overwrite a close sentinel. `do_GET` registers the stream inside a `try...finally` block and keeps a finite socket timeout (`MCP_BRIDGE_CLIENT_TIMEOUT`, default `30`s) so half-open clients cannot pin handler threads.
- **Pinned worker fallback & log rotation**: `src/common/child_cmd.py` supports `MCP_CHILD_CMD`, prefers cached Desktop Commander binaries, and pins the `npx` fallback to `MCP_DC_VERSION=0.3.6`. When `MCP_LOG_FILE` is set, both `bridge.py` and `server.py` rotate the log at `MCP_LOG_MAX_BYTES` (default `10485760` bytes, 1 backup `.1`).
- **JSON-RPC framing**: Client-to-server JSON-RPC responses (`id` with `result` or `error` and no `method`) return `202 Accepted` without forwarding to a child; malformed objects missing a string `method` return `-32600 Invalid Request` immediately. Non-object `initialize` `params` return HTTP `400` (`-32602`) before spawning any child.
- **Signal safety**: `SIGINT`/`SIGTERM` handlers only set a `threading.Event`; a watcher thread calls `srv.shutdown()`, allowing `main()`'s `finally` block to tear down sessions and workers cleanly.

## 2. OAuth 2.0 Auth Proxy (`src/server.py`, `src/proxy/`)

`src/server.py` binds to `127.0.0.1:8020` and manages all authentication state in `<MCP_PROXY_CONF>` (default `~/.config/mcp-auth-proxy/`, mode `0700`):
- `owner_code` (`0600`): Owner approval secret typed on `/oauth/authorize` and the Local Admin GUI.
- `master_bearer` (`0600`): Optional static Bearer token for local scripts and diagnostics.
- `cookie_secret` (`0600`): HMAC-SHA256 key for the browser login cookie, Admin GUI cookie, and CSRF tokens.
- `bridge_token` (`0600`): Shared secret injected as `X-Bridge-Token` on upstream bridge and `/internal/*` requests.
- `store.json` (`0600`): Persisted DCR clients, pending authorization requests, authorization codes, access tokens, and refresh tokens.
- `mcp_servers.json` (`0600`): Multi-MCP server and bundle registry (when present).

### Store Caching & Atomic Writes
- `_load_store_readonly()` caches parsed `store.json` keyed on `(st_mtime_ns, st_size, st_ino)` and validates that the root and required buckets (`clients`, `codes`, `access`, `refresh`, plus `pending`) are JSON objects (raising `StoreCorruptError` -> HTTP `500` otherwise).
- `_check_mcp_auth()` is read-only and never writes to disk on the hot `/mcp` path.
- `_save_store()` writes to `store.json.tmp` with `0600` permissions, calls `fsync`, and atomically swaps via `os.replace` under a file lock.

### OAuth 2.0, Subdomain & Internal API Behavior
- **Health**: Serves `/healthz` (`text/plain` `ok`) and `/health` (JSON summary with `default_server`, enabled `servers`, and `synthetic`).
- **Discovery**: Serves RFC 9728 (`/.well-known/oauth-protected-resource`, `/.well-known/oauth-protected-resource/mcp`, and `/.well-known/oauth-protected-resource/mcp/<id>`) and RFC 8414 / OIDC (`/.well-known/oauth-authorization-server`, `/.well-known/openid-configuration`).
- **Subdomain `host_alias` routing (`src/proxy/origin.py`)**: When `MCP_PUBLIC_BASE_DOMAIN` is set (and `MCP_TRUST_FORWARDED_HOST=1` if behind a reverse proxy rewriting `Host`), requests to `https://<alias>.<base_domain>/mcp` resolve to the matching enabled server or virtual bundle `host_alias`, minting subdomain-scoped OAuth metadata and resource URLs while rejecting cross-server `/mcp/<other>` paths.
- **DCR (`/oauth/register`)**: Validates JSON, `redirect_uris`, and `token_endpoint_auth_method` before charging the rate limiter, enforces client caps (protecting clients referenced by active access tokens, refresh tokens, or pending codes from eviction), and persists `auth_method`. `/oauth/register` and `/oauth/token` reject browser Origins (only no `Origin` or the exact request origin is accepted), and their bodies are capped at `MCP_FORM_MAX_BYTES` (default 64 KiB).
- **Authorization (`/oauth/authorize`, `/oauth/authorize/status`)**: Requires a registered `client_id` (or auto-restores a lost cached `mcp_cli_*` registration for a valid redirect URI + PKCE S256 under DCR rate/client limits, otherwise returns `invalid_client` with `reregister_required`), exact `redirect_uri` match, valid scopes (`mcp:read`, `mcp:write` or server-specific scopes), RFC 8707 `resource` match, and PKCE S256 for public clients. Query caps default to `MCP_AUTHORIZE_MAX_QUERY_LEN=16384` and `MCP_AUTHORIZE_MAX_STATE_LEN=4096` (rejections log length only, never the state value). Creates a pending request record; the consent page (rendered by `src/proxy/oauth_page.py` with a nonce-CSP inline polling script) polls `/oauth/authorize/status` and auto-redirects once approved/denied/expired, whether approval came from the browser or from the Local Admin GUI. Both paths share `oauth_approval.issue_code_for_pending`, and replaying a browser POST on an already-approved pending record returns the same `redirect_url` idempotently when fields/CSRF still match.
- **Token (`/oauth/token`)**: Supports `authorization_code` and `refresh_token` only (`client_credentials` is disabled). Enforces registered `token_endpoint_auth_method`, validates RFC 8707 `resource` on both grants, and invalidates authorization codes immediately on any failed PKCE attempt.
- **MCP Forwarding (`src/proxy/mcp_proxy.py`)**: Enforces token scopes (`mcp:read` vs `mcp:write`), strips `Authorization`, `Cookie`, `Origin`, `X-Bridge-Token`, and request hop-by-hop headers, injects `X-Bridge-Token`, forwards to the resolved upstream path (`/mcp` or `/mcp/<id>`), omits `Content-Length` on empty `GET` requests, preserves upstream `Content-Length` on non-chunked responses, and catches both `OSError` and `http.client.HTTPException` to return structured JSON-RPC `502` responses.
- **Internal Admin API (`src/proxy/internal_api.py`)**: Loopback-only, `X-Bridge-Token`-authenticated routes (`/internal/logs`, `/internal/oauth/state`, `/internal/reload`, `/internal/oauth/pending/<id>/approve`, `/internal/oauth/pending/<id>/deny`, `/internal/oauth/clients/<id>/revoke`, `/internal/oauth/tokens/revoke`) consumed exclusively by `src/admin.py`. Pending approvals call the same `oauth_approval.issue_code_for_pending` path as browser approvals and record `decided_via` (`admin` / `browser_cookie` / `browser_owner_code`) plus `decided_at` on the pending record. `POST /internal/reload` re-reads the unified env file and hot-reloads proxy configuration, while Bridge `/internal/reload` re-reads the same env file before reloading `mcp_servers.json`.

## 3. Local Admin GUI (`src/admin.py`, `src/admin_pkg/`, `src/admin_static/`)

`src/admin.py` binds strictly to `127.0.0.1:8030` (configurable via `--port` / `MCP_ADMIN_PORT`, refusing any non-loopback host even if `MCP_ALLOW_REMOTE=1`). It resolves its configuration directory by checking `MCP_CONF_DIR` first, then `MCP_PROXY_CONF`, then `~/.config/mcp-auth-proxy`.

Capabilities exposed via `/api/*` (see [AGENTS.md](../AGENTS.md) for the full route table):
- **Overview & Diagnostics**: `/api/health`, `/api/overview`, `/api/diagnostics` (cached `src/doctor.py` runner), and `/api/logs` (merged redacted logs from bridge and proxy).
- **Simple Mode & Unified Config**: `/api/home` summarizes connection status, the auto-selected public HTTPS/Tailscale connect URL, pending OAuth requests, human tool statuses, and service health. `/api/settings` reads and writes the single config source (`<conf>/env`, legacy `public_host`/`public_base_domain`, and registry `aggregate_mode`) and triggers Bridge and Proxy `/internal/reload`. `/api/health-check` and `/api/health-check/repair` power the one-click human-readable check and safe repairs (`detect_public_host`, `reload_stack`).
- **Registry & Bundles**: CRUD + preflight validation + Claude/Cursor JSON import + one-click `/api/servers/quick-add` (`npx ...` / `uvx ...` command or standard MCP JSON) + bridge hot-reload (`/api/servers*`, `/api/bundles*`), with masked per-server `env` values (`••••••••`) so raw secrets are never returned to the browser.
- **Connect & Snippets**: `/api/servers/<id>/snippets`, `/api/aggregated/snippets`, `/api/bundles/<id>/snippets`, and client-side reverse-proxy snippet generators in `src/admin_static/js/connect.js` (Cloudflare Tunnel `cloudflared`, Caddy, Nginx).
- **OAuth Control**: View pending approvals, clients, and tokens (`/api/oauth/state`), approve/deny pending requests, and revoke clients or tokens.
- **Interactive MCP Tester**: `/api/mcp-test/run` runs secret-redacted `initialize`, `tools/list`, and `tools/call` probes against the local bridge or proxy.

## 4. OS Service Supervision

All three OS installers deploy all three services (Bridge `8010`, Proxy `8020`, Admin GUI `8030`), copy the full modular `src/` tree into `~/services/mcp-auth-proxy`, and preserve existing `mcp_servers.json` and `<MCP_PROXY_CONF>/env` overrides across upgrades:
- **Windows (`deploy/windows/install-tasks.ps1` + `run-service.pyw`)**: Launched by Task Scheduler via `pythonw.exe` (zero console window). Creates the child `python.exe` with `CreateProcessW(CREATE_SUSPENDED | CREATE_NO_WINDOW)`, assigns **only the child** to a `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` Win32 Job Object, resumes the child, and waits for its exit code. Stopping the scheduled task kills `pythonw.exe`, closing the job handle and atomically terminating `python.exe` plus all descendant `node.exe` workers; if the child crashes, the exact non-zero exit code propagates so Task Scheduler `RestartCount` triggers.
- **macOS (`deploy/launchd/install.sh`)**: Generates XML-escaped user LaunchAgent plists (`com.mcp.desktop-commander-bridge`, `com.mcp.auth-proxy`, `com.mcp.admin-gui`) with `KeepAlive=true`, `Umask=63` (`0077`), UTF-8 mode, and separate `*.launchd.log` stdout/stderr files.
- **Linux (`deploy/systemd/install.sh`)**: Installs user systemd units (`gemini-web-mcp-bridge.service`, `gemini-web-mcp-proxy.service`, `gemini-web-mcp-admin.service`) with `UMask=0077`, `Restart=on-failure`, `PYTHONUTF8=1`, and `EnvironmentFile=-%h/.config/mcp-auth-proxy/env`.
