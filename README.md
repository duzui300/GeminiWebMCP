# GeminiWebMCP

Self-hosted OAuth 2.0 proxy, bounded-pool multi-MCP Streamable HTTP bridge, and strictly loopback-only Local Admin GUI for connecting **Gemini**, **ChatGPT**, **Claude Desktop**, and **Cursor** to one or more local stdio MCP servers (default: `@wonderwhy-er/desktop-commander`).

Zero third-party Python dependencies. Runs on Windows, macOS, and Linux with Python 3.9+ and Node.js 20+ (optional when using non-Node stdio MCP servers).

## What It Does

Web AI clients require a public HTTPS MCP endpoint speaking **Streamable HTTP** with **OAuth 2.0 + PKCE + Dynamic Client Registration (RFC 7591)**. Local MCP servers speak **stdio** with no authentication.

GeminiWebMCP bridges that gap with **three** localhost-only Python services:

1. **Bounded-Pool Multi-MCP Bridge (`src/bridge.py`, `127.0.0.1:8010`)**
   Translates Streamable HTTP (`POST`/`GET`/`DELETE` on `/mcp` and `/mcp/<id>`) to stdio JSON-RPC across bounded on-demand worker pools (`MCP_CHILD_POOL_SIZE`, default `8`). Supports multi-MCP server registries (`mcp_servers.json`), aggregated `/mcp` multiplexing, virtual bundles (`/mcp/<bundle>`), per-server tool filtering/prefixing, exclusive session isolation, and automatic idle worker reaping (`MCP_CHILD_IDLE_TTL`, default `300s`).
2. **OAuth 2.0 Auth Proxy (`src/server.py`, `127.0.0.1:8020`)**
   Terminates OAuth 2.0 discovery (`/.well-known/oauth-protected-resource`, `/.well-known/oauth-authorization-server`, `/.well-known/openid-configuration`), Dynamic Client Registration (`/oauth/register`), owner-approved authorization (`/oauth/authorize` + `/oauth/authorize/status`), and PKCE S256 token issuance (`/oauth/token`). The consent page polls `/oauth/authorize/status`, so approving in either the browser page or the Local Admin GUI updates the same pending state and redirects the browser automatically (replayed browser approval is idempotent). If a client reuses a cached `mcp_cli_*` registration that was lost (e.g. after a store reset), `GET /oauth/authorize` auto-restores it for a valid PKCE S256 request under the DCR rate limit; otherwise it returns `invalid_client` with `reregister_required` and the `/oauth/register` endpoint in the hint. Supports path routing (`/mcp`, `/mcp/<id>`, `/mcp/<bundle>`) and per-server / per-bundle subdomain routing (`https://<host_alias>.<base_domain>/mcp`). Only authenticated Bearer requests with valid scopes are forwarded to the bridge on `127.0.0.1:8010`.
3. **Local Admin GUI (`src/admin.py`, `127.0.0.1:8030`)**
   Standalone Astrolabe web dashboard (`http://127.0.0.1:8030`) bound strictly to loopback (refuses non-loopback addresses even if `MCP_ALLOW_REMOTE=1`). Defaults to a non-technical **Simple mode** (**Connect Gemini in 30 seconds**): one-click copy of the correct public HTTPS/Tailscale connect URL, a pinned top approval card for pending OAuth requests (**Approve connection** / **Deny**), an app-style **My Tools** list with switch toggles, human statuses, command/JSON quick-add and inline API-key entry, plus **One-click health check & repair** for local processes, public HTTPS, OAuth, and every MCP tool. All technical controls (servers, bundles, OAuth clients/tokens, raw logs, endpoint tester, diagnostics) stay available behind the **Advanced settings / Developer mode** toggle. The Astrolabe overview includes live bridge/worker telemetry, a celestial almanac, and a compact widget view. GUI settings, `<MCP_PROXY_CONF>/env`, legacy host files, and `mcp_servers.json` share one live config source and hot-reload Bridge and Proxy immediately.

Expose **only** `127.0.0.1:8020` over HTTPS using **Tailscale Funnel**, **Cloudflare Tunnel**, **Caddy**, or **Nginx**. **Never expose port `8010` or port `8030`.**

## Multi-MCP for Gemini Web

Gemini Web deduplicates MCP connectors that share the same hostname, so registering multiple `https://same-host/mcp/<id>` URLs in Gemini Web can cause connectors to collide or overwrite each other. Use one of these supported multi-MCP patterns instead:

1. **Aggregated `/mcp` endpoint (easiest):** Register a single `https://<host>/mcp` URL. With `aggregate_mode: "auto"` (default when 2+ servers are enabled) or `"aggregated"`, the bridge merges tools across enabled servers with optional `tools.prefix` and `tools.allow` / `tools.deny` filters. Set `"aggregate_mode": "default"` to pin `/mcp` to the default server so adding a second enabled server never auto-switches to aggregated tools/sessions; reach extra servers via `/mcp/<id>`, bundles, or subdomains.
2. **Virtual bundles (`/mcp/<bundle>` or bundle `host_alias`):** Group a curated subset of servers into a named bundle in `mcp_servers.json` and connect `https://<host>/mcp/<bundle>` — or assign the bundle a `host_alias` for dedicated subdomain routing (`https://<host_alias>.<base_domain>/mcp`).
3. **Distinct `host_alias` subdomains (`https://<alias>.<base_domain>/mcp`):** Assign a unique `host_alias` to enabled servers and/or virtual bundles (globally unique across enabled servers and bundles, with no reserved names or ID shadowing of other server or bundle IDs), configure `MCP_PUBLIC_BASE_DOMAIN` + `MCP_TRUST_FORWARDED_HOST=1`, and front port `8020` with wildcard/per-subdomain routing (Cloudflare Tunnel, Caddy, or Nginx snippets are built into the Local Admin GUI Connect view and `python3 src/registry.py snippets`).

See [docs/SETUP.md](docs/SETUP.md) for step-by-step multi-MCP and Gemini Web configuration.

## Limitations

- The bridge supports client-initiated MCP methods. Server-initiated requests other than `ping` are answered with `-32601`, and client-to-server JSON-RPC responses are dropped. MCP servers that require sampling, roots, or elicitation are not supported.
- In default `shared` pool isolation mode, each worker initializes one stdio child: the first session assigned to a worker determines the negotiated `protocolVersion` and capabilities, later sessions receive the cached result, and multiple virtual sessions on one worker share that child's notifications (see `docs/SECURITY.md`). Use `pool.isolation: "exclusive"` (and optional `pool.recycle_on_close: true`) in `mcp_servers.json` for stateful servers that need dedicated per-session workers.
- Idle overflow workers are reaped only when they have no in-flight requests, no pending initialization, and no active SSE streams.

## Repository Layout

```text
GeminiWebMCP/
├── AGENTS.md                   # Coding-agent safety rules, self-checks, and HTTP/API contracts
├── src/
│   ├── bridge.py               # Bounded-pool multi-MCP bridge entrypoint (127.0.0.1:8010)
│   ├── bridge_pkg/             # Bridge config, CLI, worker pool, sessions, multiplex, HTTP handler
│   ├── server.py               # OAuth 2.0 + PKCE + DCR auth proxy entrypoint (127.0.0.1:8020)
│   ├── proxy/                  # Proxy config, CLI, OAuth, consent, routing, store, internal API
│   ├── admin.py                # Strictly loopback-only Local Admin GUI entrypoint (127.0.0.1:8030)
│   ├── admin_pkg/              # Admin auth/CSRF, server/bundle CRUD, OAuth, logs, diagnostics, tester, unified settings/home/health services
│   ├── admin_static/           # Astrolabe Local Admin GUI HTML/CSS/JS (Simple mode + Advanced console + reverse-proxy snippets)
│   ├── common/                 # Shared env, config source, files, net, logging, child_cmd, HTTP server helpers
│   ├── launch.py               # One-click launcher: detects Tailscale host, supervises all 3 services, opens console
│   ├── registry.py             # Multi-MCP schema validation, import, and client snippets CLI
│   ├── registry_pkg/           # Registry schema validation, cache, import, and snippet builders
│   ├── doctor.py               # Read-only, secret-safe cross-OS diagnostics CLI
│   ├── doctor_pkg/             # Diagnostics checks, probes, permissions, and formatting modules
│   ├── approve_latest.py       # Local CLI fallback to approve the latest OAuth request
│   ├── approve_redirect.py     # One-shot redirect helper for long OAuth callback URLs
│   └── approve_pkg/            # Shared OAuth approval helper modules
├── deploy/
│   ├── windows/                # Windowless pythonw Job-Object launcher + Task Scheduler scripts
│   ├── launchd/                # macOS LaunchAgent installer & uninstaller (3 services)
│   └── systemd/                # Linux user systemd installer, uninstaller, and 3 unit files
├── tests/
│   ├── test_*.py               # Unit, regression, CLI, multi-MCP, and doc-contract tests
│   └── flow_test.py            # Full E2E OAuth + MCP + multi-MCP + Admin verification
└── docs/
    ├── SETUP.md                # Human setup, mcp_servers.json schema, env reference & Gemini Web guide
    ├── AGENT_SETUP.md          # Safe setup & upgrade runbook for AI agents
    ├── ARCHITECTURE.md         # Three-service design, multi-MCP routing, and lifecycle invariants
    └── SECURITY.md             # Threat model, Admin GUI isolation, secret hygiene & revocation
```

## Quick Start

### One-command launcher (`src/launch.py`) & Simple / Home mode onboarding (any OS)

```bash
python3 src/launch.py
```

`src/launch.py` auto-detects the local Tailscale hostname (or accepts `--public-host your-host.your-tailnet.ts.net` and `--conf-dir <path>`), persists it to the unified `<MCP_PROXY_CONF>/env` and legacy host files, starts and supervises Bridge (`8010`), OAuth Proxy (`8020`), and Local Admin (`8030`) together with crash restart, then opens `http://127.0.0.1:8030`. Use `--no-open` to skip the browser, or `--check --json` for a read-only launch-plan check. Sign in with your local `owner_code` to enter **Simple / Home mode**: copy the Gemini connect URL, approve pending OAuth requests from the pinned card, toggle or quick-add servers in **My Tools**, and run **One-click health check & repair** (switch to **Advanced settings** anytime for full server/bundle/OAuth controls). Installed background services remain available through the OS installers below.

### Windows (Task Scheduler, zero console window)

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\deploy\windows\install-tasks.ps1 -PublicHost your-host.your-tailnet.ts.net
```

### macOS (LaunchAgents)

```bash
chmod +x deploy/launchd/install.sh deploy/launchd/uninstall.sh
./deploy/launchd/install.sh your-host.your-tailnet.ts.net
```

### Linux (systemd user services)

```bash
chmod +x deploy/systemd/install.sh deploy/systemd/uninstall.sh
./deploy/systemd/install.sh your-host.your-tailnet.ts.net
```

All three installers register the Bridge (`8010`), OAuth Proxy (`8020`), and Local Admin GUI (`8030`), preserve existing `mcp_servers.json` and custom `<MCP_PROXY_CONF>/env` keys across upgrades, and verify local health. Installed services start automatically at user login (Windows Task Scheduler logon trigger, macOS LaunchAgent, or systemd user unit; enable systemd lingering for boot-time startup before login). Pass `--help` (or `--no-start` / `-NoStart`) to inspect or stage an installation without starting services.

### Verify Health & Diagnostics

```bash
python3 src/doctor.py
python3 src/registry.py validate --json
python3 src/bridge.py --check-config
python3 src/server.py --check-config
python3 src/admin.py --check-config
```

### Expose via Tailscale Funnel

```bash
tailscale funnel --bg http://127.0.0.1:8020
```

Then add `https://your-host.your-tailnet.ts.net/mcp` as an MCP connector in Gemini or ChatGPT (or generate copy-ready snippets with `python3 src/registry.py snippets` or the Local Admin GUI at `http://127.0.0.1:8030`). On first connection the client performs DCR at `/oauth/register`, then opens the browser consent page; approve there by entering the locally generated `owner_code` in `~/.config/mcp-auth-proxy/owner_code`, or approve the pending request in the Local Admin GUI — either path updates the same pending record, and the consent page polls `/oauth/authorize/status` to redirect automatically. Access tokens default to 30 days; refresh tokens are non-expiring by default (`MCP_REFRESH_TTL=0`, configurable; enable `MCP_REFRESH_ROTATE=1` or set a TTL for stricter rotation).

## Running Tests

Unit, regression, typing-coverage, and doc-contract suite (no live services required):

```bash
python -m unittest discover -s tests -p "test_*.py" -v
mypy src/
python -m unittest tests/test_typing_coverage.py -v
node --input-type=module --check < src/admin_static/app.js
for f in src/admin_static/js/*.js; do node --input-type=module --check < "$f"; done
node --test tests/js/*.test.mjs
```

Full end-to-end flow test against a running local pair:

```bash
python tests/flow_test.py http://127.0.0.1:8020
```

## Documentation

- [Coding Agent Contract](AGENTS.md)
- [Human Setup Guide & Configuration Reference](docs/SETUP.md)
- [AI Agent Setup Runbook](docs/AGENT_SETUP.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Security Model](docs/SECURITY.md)

## License & Attribution

Released under the [MIT License](LICENSE). Based on [gemini-desktop-commander-mcp](https://github.com/kuraneko1/gemini-desktop-commander-mcp) by `kuraneko1`, and built to front [@wonderwhy-er/desktop-commander](https://github.com/wonderwhy-er/DesktopCommanderMCP) or any stdio MCP server that uses client-initiated requests (`mcp_servers.json` or `MCP_CHILD_CMD`; see Limitations).
