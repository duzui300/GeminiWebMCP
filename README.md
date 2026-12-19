# GeminiWebMCP

Self-hosted OAuth 2.0 proxy and bounded-pool Streamable HTTP MCP bridge for connecting **Gemini** and **ChatGPT** web clients to a local stdio MCP server (default: `@wonderwhy-er/desktop-commander`).

Zero third-party Python dependencies. Runs on Windows, macOS, and Linux with Python 3.9+ and Node.js 20+.

## What It Does

Web AI clients require a public HTTPS MCP endpoint speaking **Streamable HTTP** with **OAuth 2.0 + PKCE + Dynamic Client Registration (RFC 7591)**. Local MCP servers speak **stdio** with no authentication.

GeminiWebMCP splits that gap into two localhost-only Python services:

1. **Bounded-Pool MCP Bridge (`src/bridge.py`, `127.0.0.1:8010`)**
   Translates Streamable HTTP (`POST`/`GET`/`DELETE /mcp`) to stdio JSON-RPC across an on-demand pool of worker processes (`MCP_CHILD_POOL_SIZE`, default `8`). Concurrent tool calls and parallel sessions fan out across distinct workers without spawning unbounded Node processes, and idle overflow workers are reaped automatically (`MCP_CHILD_IDLE_TTL`, default `300s`).
2. **OAuth 2.0 Auth Proxy (`src/server.py`, `127.0.0.1:8020`)**
   Terminates OAuth 2.0 discovery (`/.well-known/oauth-protected-resource`, `/.well-known/oauth-authorization-server`), Dynamic Client Registration (`/oauth/register`), owner-approved authorization (`/oauth/authorize`), and PKCE S256 token issuance (`/oauth/token`). Only authenticated Bearer requests are forwarded to the bridge on `127.0.0.1:8010`.

Expose only `127.0.0.1:8020` over HTTPS using **Tailscale Funnel** or **Cloudflare Tunnel**. Never expose port `8010`.

## Limitations

- The bridge supports client-initiated MCP methods. Server-initiated requests other than `ping` are answered with `-32601`, and client-to-server JSON-RPC responses are dropped. MCP servers that require sampling, roots, or elicitation are not supported.
- Each worker initializes one stdio child. The first session assigned to a worker determines the negotiated `protocolVersion` and capabilities; later sessions receive the cached result, and the child sees the bridge's `clientInfo`. Multiple virtual sessions on one worker also share that child's notifications (see `docs/SECURITY.md`).
- Idle overflow workers are reaped only when they have no in-flight requests, no pending initialization, and no active SSE streams.

## Repository Layout

```text
GeminiWebMCP/
├── src/
│   ├── bridge.py              # Bounded-pool stdio <-> Streamable HTTP MCP bridge
│   ├── server.py              # OAuth 2.0 + PKCE + DCR auth proxy
│   ├── approve_latest.py      # Local CLI fallback to approve the latest OAuth request
│   └── approve_redirect.py    # One-shot redirect helper for long OAuth callback URLs
├── deploy/
│   ├── windows/               # Windowless pythonw Job-Object launcher + Task Scheduler scripts
│   ├── launchd/               # macOS LaunchAgent installer & uninstaller
│   └── systemd/               # Linux user systemd unit files
├── tests/
│   ├── test_bridge.py         # Bridge lifecycle, concurrency, SSE, and protocol tests
│   ├── test_server.py         # OAuth, PKCE, DCR, CSP, framing, and store tests
│   ├── test_helpers.py        # approve_latest & approve_redirect security tests
│   ├── test_windows_launcher.py # Windows Job Object exit-code & process-tree tests
│   └── flow_test.py           # Full 14-step E2E OAuth + MCP + pool verification
└── docs/
    ├── SETUP.md               # Step-by-step human installation & tunnel guide
    ├── AGENT_SETUP.md         # Safe setup & upgrade runbook for AI agents
    ├── ARCHITECTURE.md        # System design, threading, and lifecycle invariants
    └── SECURITY.md            # Threat model, controls, and credential revocation
```

## Quick Start

### Windows (Task Scheduler, zero console window)

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\deploy\windows\install-tasks.ps1 -PublicHost your-host.your-tailnet.ts.net
```

### macOS (LaunchAgents)

```bash
./deploy/launchd/install.sh your-host.your-tailnet.ts.net
```

### Linux (systemd user services)

See [docs/SETUP.md](docs/SETUP.md) for the systemd unit installation commands and tunnel setup.

### Expose via Tailscale Funnel

```bash
tailscale funnel --bg http://127.0.0.1:8020
```

Then add `https://your-host.your-tailnet.ts.net/mcp` as an MCP connector in Gemini or ChatGPT. On first connection, approve the request using the locally generated `owner_code` in `~/.config/mcp-auth-proxy/owner_code`.

## Running Tests

Unit and regression suite (no live services required):

```bash
python -m unittest discover -s tests -p "test_*.py" -v
```

Full end-to-end flow test against a running local pair:

```bash
python tests/flow_test.py http://127.0.0.1:8020
```

## Documentation

- [Human Setup Guide](docs/SETUP.md)
- [AI Agent Setup Runbook](docs/AGENT_SETUP.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Security Model](docs/SECURITY.md)

## License & Attribution

Released under the [MIT License](LICENSE). Based on [gemini-desktop-commander-mcp](https://github.com/kuraneko1/gemini-desktop-commander-mcp) by `kuraneko1`, and built to front [@wonderwhy-er/desktop-commander](https://github.com/wonderwhy-er/DesktopCommanderMCP) or any stdio MCP server that uses client-initiated requests (`MCP_CHILD_CMD`; see Limitations).
