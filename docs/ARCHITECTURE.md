# Architecture

GeminiWebMCP runs two independent localhost-only Python HTTP servers with zero third-party dependencies:

```text
Web Client (Gemini / ChatGPT)
        │ HTTPS (OAuth 2.0 + Streamable HTTP)
        ▼
Public Tunnel (Tailscale Funnel / Cloudflare Tunnel)
        │ HTTP -> 127.0.0.1:8020
        ▼
src/server.py (OAuth 2.0 + PKCE + DCR Auth Proxy)
        │ HTTP -> 127.0.0.1:8010 (Bearer + scope verified, Origin/Cookie stripped, X-Bridge-Token injected)
        ▼
src/bridge.py (Bounded-Pool MCP Bridge)
        │ stdio JSON-RPC (worker slots 0..N-1)
        ▼
Stdio MCP Workers (default: @wonderwhy-er/desktop-commander)
```

## 1. Bounded-Pool MCP Bridge (`src/bridge.py`)

`bridge.py` binds to `127.0.0.1:8010` and exposes `/mcp` and `/healthz`.

### Why a Bounded Pool
A naive HTTP-to-stdio bridge either spawns one OS child per HTTP session (leaking Node processes when web clients reconnect) or funnels every session through a single stdio child (causing head-of-line blocking when multiple chats or parallel tool calls run simultaneously).

`MCPChildPool` maintains `MCP_CHILD_POOL_SIZE` worker slots (default `8`):
- **Slot 0** is pre-warmed asynchronously at startup and stays resident so the first MCP `initialize` is fast.
- **Slots 1..N-1** start lazily on demand when active sessions or in-flight calls increase.
- `initialize_session()` assigns each new virtual `Mcp-Session-Id` to the least-loaded worker, breaking ties by recent active session count, alive status, last RPC timestamp, and slot ID.
- The first session on a worker fixes the child's negotiated `protocolVersion` and capabilities; later sessions receive the cached result. A later session requesting a different `protocolVersion` is logged as a warning but still uses the cached result.
- A background reaper checks slots `1..N-1` and terminates idle overflow workers after `MCP_CHILD_IDLE_TTL` seconds (default `300`) when `_in_flight == 0`, `_pending_inits == 0`, and `_active_streams == 0`.

### Concurrency & Lifecycle Invariants
- **Atomic idle reaping vs. requests**: `MCPChildWorker.reap_if_idle()` checks `_in_flight == 0`, `_pending_inits == 0`, and clears `_proc` and `_init_result` while holding `_pending_lock`. `ensure_ready()` reads `_proc` and `_init_result` under `_pending_lock`, eliminating TOCTOU races where a request grabs a worker right before the reaper kills it.
- **Synchronized shutdown**: `stop()` sets `_stopping = True`, fails pending RPCs, kills any active child, and then acquires `_lifecycle_lock` to clean up any child that was mid-initialization. `ensure_ready()` re-checks `_stopping` under `_pending_lock` before publishing `_init_result`.
- **Crash, stall & FD cleanup**: Each worker runs dedicated `_stdout_loop` and `_stderr_loop` threads. Writes to child `stdin` are bounded by `MCP_RPC_TIMEOUT` (default `120`s) and `MCP_MAX_BODY_BYTES` (default `4194304`); a stalled write kills and resets the worker so subsequent requests respawn a clean child. When a child exits, `_stdout_loop`'s `finally` block reaps the process (`wait`), fails all pending requests on that process, closes `stdin`/`stdout`/`stderr`, and clears `_proc` and `_init_result`. On POSIX, `_kill_proc_tree()` sends `SIGTERM` then `SIGKILL` to the process group and waits to prevent zombies.
- **SSE streams**: Each `GET /mcp` SSE subscriber uses `_SSEStream`, which pairs a bounded `queue.Queue(maxsize=64)` with an atomic `_closed` flag under a lock so concurrent `broadcast()` calls can never overwrite a close sentinel. `do_GET` registers the stream inside a `try...finally` block and keeps a finite socket timeout (`MCP_BRIDGE_CLIENT_TIMEOUT`, default `30`s) so half-open clients cannot pin handler threads.
- **Pinned worker fallback & log rotation**: `resolve_child_cmd()` supports `MCP_CHILD_CMD`, prefers cached Desktop Commander binaries, and pins the `npx` fallback to `MCP_DC_VERSION=0.3.6`. When `MCP_LOG_FILE` is set, both `bridge.py` and `server.py` rotate the log at `MCP_LOG_MAX_BYTES` (default `10485760` bytes, 1 backup `.1`).
- **JSON-RPC framing**: Client-to-server JSON-RPC responses (`id` with `result` or `error` and no `method`) return `202 Accepted` without forwarding to a child; malformed objects missing a string `method` return `-32600 Invalid Request` immediately. Non-object `initialize` `params` return HTTP `400` (`-32602`) before spawning any child.
- **Signal safety**: `SIGINT`/`SIGTERM` handlers only set a `threading.Event`; a watcher thread calls `srv.shutdown()`, allowing `main()`'s `finally` block to tear down sessions and workers cleanly.

## 2. OAuth 2.0 Auth Proxy (`src/server.py`)

`server.py` binds to `127.0.0.1:8020` and manages all authentication state in `~/.config/mcp-auth-proxy/` (`0700`):
- `owner_code` (`0600`): Owner approval secret typed on `/oauth/authorize`.
- `master_bearer` (`0600`): Optional static Bearer token for local scripts and diagnostics.
- `cookie_secret` (`0600`): HMAC-SHA256 key for the browser login cookie and CSRF tokens.
- `bridge_token` (`0600`): Shared secret injected as `X-Bridge-Token` on upstream bridge requests.
- `store.json` (`0600`): Persisted DCR clients, authorization codes, access tokens, and refresh tokens.

### Store Caching & Atomic Writes
- `_load_store_readonly()` caches parsed `store.json` keyed on `(st_mtime_ns, st_size, st_ino)` and validates that the root and all four buckets (`clients`, `codes`, `access`, `refresh`) are JSON objects (raising `StoreCorruptError` -> HTTP `500` otherwise).
- `_check_mcp_auth()` is read-only and never writes to disk on the hot `/mcp` path.
- `_save_store()` writes to `store.json.tmp` with `0600` permissions, calls `fsync`, and atomically swaps via `os.replace`.

### OAuth 2.0 & Proxy Behavior
- **Discovery**: Serves RFC 9728 (`/.well-known/oauth-protected-resource` and `/mcp` suffix) and RFC 8414 / OIDC (`/.well-known/oauth-authorization-server`, `/.well-known/openid-configuration`).
- **DCR (`/oauth/register`)**: Validates JSON, `redirect_uris`, and `token_endpoint_auth_method` before charging the rate limiter, enforces client caps (protecting clients referenced by active access tokens, refresh tokens, or pending codes from eviction), and persists `auth_method`. `/oauth/register` and `/oauth/token` reject browser Origins (only no `Origin` or the exact `https://PUBLIC_HOST` origin is accepted), and their bodies are capped at `MCP_FORM_MAX_BYTES` (default 64 KiB).
- **Authorization (`/oauth/authorize`)**: Requires a previously registered `client_id`, exact `redirect_uri` match, valid scopes (`mcp:read`, `mcp:write`), RFC 8707 `resource` match, and PKCE S256 for public clients.
- **Token (`/oauth/token`)**: Supports `authorization_code` and `refresh_token` only (`client_credentials` is disabled). Enforces registered `token_endpoint_auth_method`, validates RFC 8707 `resource` on both grants, and invalidates authorization codes immediately on any failed PKCE attempt.
- **MCP Forwarding (`_proxy_mcp`)**: Enforces token scopes (`mcp:read` vs `mcp:write`), strips `Authorization`, `Cookie`, `Origin`, `X-Bridge-Token`, and request hop-by-hop headers, injects `X-Bridge-Token`, forwards to `MCP_UPSTREAM_PATH` (default `/mcp`), omits `Content-Length` on empty `GET` requests, preserves upstream `Content-Length` on non-chunked responses, and catches both `OSError` and `http.client.HTTPException` to return clean `502` responses.

## 3. OS Service Supervision

- **Windows (`deploy/windows/run-service.pyw`)**: Launched by Task Scheduler via `pythonw.exe` (zero console window). Creates the child `python.exe` with `CreateProcessW(CREATE_SUSPENDED | CREATE_NO_WINDOW)`, assigns **only the child** to a `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` Win32 Job Object, resumes the child, and waits for its exit code. Stopping the scheduled task kills `pythonw.exe`, closing the job handle and atomically terminating `python.exe` plus all descendant `node.exe` workers; if the child crashes, the exact non-zero exit code propagates so Task Scheduler `RestartCount` triggers.
- **macOS (`deploy/launchd/install.sh`)**: Generates XML-escaped user LaunchAgent plists with `KeepAlive=true`, UTF-8 mode, and pool defaults.
- **Linux (`deploy/systemd/*.service`)**: Runs user systemd units with `Restart=on-failure`, `PYTHONUTF8=1`, and `Wants=gemini-web-mcp-bridge.service`.
