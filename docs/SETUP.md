# Setup Guide

This guide walks through installing GeminiWebMCP, exposing the OAuth proxy over HTTPS, and connecting it to **Gemini** or **ChatGPT** web.

## Prerequisites

- **Python 3.9+** (standard library only; no `pip install` needed)
- **Node.js 20+** (with `npx` on `PATH` for `@wonderwhy-er/desktop-commander`, or set `MCP_CHILD_CMD` to another stdio MCP server)
- **Public HTTPS tunnel** pointing to `http://127.0.0.1:8020` (recommended: [Tailscale Funnel](https://tailscale.com/kb/1223/funnel) or [Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/))

## 1. Install and Start Local Services

### Windows (Task Scheduler)

Run from the repository root:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File .\deploy\windows\install-tasks.ps1 `
  -PublicHost your-host.your-tailnet.ts.net
```

This copies `src/bridge.py`, `src/server.py`, and the Windows launchers into `%USERPROFILE%\services\mcp-auth-proxy`, saves your public hostname to `%USERPROFILE%\.config\mcp-auth-proxy\public_host`, registers two logon tasks (`DesktopCommanderBridge` and `McpAuthProxy`) using `pythonw.exe` + `run-service.pyw` (no console window, automatic process-tree cleanup on stop), starts both tasks, and verifies `/healthz`.

To stop and remove the tasks later:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\deploy\windows\uninstall-tasks.ps1
```

### macOS (LaunchAgents)

```bash
chmod +x deploy/launchd/install.sh deploy/launchd/uninstall.sh
./deploy/launchd/install.sh your-host.your-tailnet.ts.net
```

Logs are written to `~/Library/Logs/desktop-commander-bridge.log` and `~/Library/Logs/mcp-auth-proxy.log`.

To uninstall:

```bash
./deploy/launchd/uninstall.sh
```

### Linux (systemd user services)

1. Copy the runtime files:
   ```bash
   mkdir -p ~/services/mcp-auth-proxy ~/.config/mcp-auth-proxy ~/.config/systemd/user
   chmod 700 ~/.config/mcp-auth-proxy
   cp src/bridge.py src/server.py ~/services/mcp-auth-proxy/
   cp deploy/systemd/gemini-web-mcp-bridge.service deploy/systemd/gemini-web-mcp-proxy.service ~/.config/systemd/user/
   ```
2. Edit `~/.config/systemd/user/gemini-web-mcp-proxy.service` and replace `mcp.example.com` in `MCP_PUBLIC_HOST` with your public hostname.
3. Enable and start both services:
   ```bash
   systemctl --user daemon-reload
   systemctl --user enable --now gemini-web-mcp-bridge.service gemini-web-mcp-proxy.service
   ```

## 2. Verify Local Health

```bash
curl http://127.0.0.1:8010/healthz
curl http://127.0.0.1:8020/healthz
```

Expected responses:
- `8010/healthz`: JSON with `"ok": true`, `"pool_size": 8`, `"alive_workers": 1` (slot 0 pre-warmed).
- `8020/healthz`: `ok`.

## 3. Expose Port 8020 over HTTPS

### Option A: Tailscale Funnel (recommended)

```bash
tailscale funnel --bg http://127.0.0.1:8020
tailscale funnel status
```

### Option B: Cloudflare Tunnel

Configure your tunnel ingress rule to route `https://your-domain.example` to `http://127.0.0.1:8020`, and pass `your-domain.example` as `MCP_PUBLIC_HOST`.

Never expose port `8010`.

## 4. Connect Gemini or ChatGPT

1. Read your locally generated `owner_code`:
   - Windows: `Get-Content $HOME\.config\mcp-auth-proxy\owner_code`
   - macOS / Linux: `cat ~/.config/mcp-auth-proxy/owner_code`
2. In Gemini or ChatGPT MCP settings, add a new server with URL:
   `https://your-host.your-tailnet.ts.net/mcp`
3. When the browser opens the **Approve MCP Access** page, paste your `owner_code` and click **Approve**.
4. After the first approval, the browser receives a signed 30-day `mcp_owner` cookie. Future re-approvals for trusted hosts (`oauth-redirect.googleusercontent.com`, `gemini.google.com`, `chatgpt.com`) are one-click.

## 5. Configuration Reference

| Variable | Default | Component | Description |
| --- | --- | --- | --- |
| `MCP_BRIDGE_HOST` | `127.0.0.1` | `bridge.py` | Bridge bind address (keep loopback; requires `MCP_ALLOW_REMOTE=1` for non-loopback) |
| `MCP_BRIDGE_PORT` | `8010` | `bridge.py` | Bridge HTTP port |
| `MCP_BRIDGE_PATH` | `/mcp` | `bridge.py` | Bridge HTTP path (must match `MCP_UPSTREAM_PATH`) |
| `MCP_BRIDGE_ALLOWED_HOSTS` | empty | `bridge.py` | Comma-separated remote `Host` allowlist when `MCP_ALLOW_REMOTE=1` |
| `MCP_DC_VERSION` | `0.3.6` | `bridge.py` | Pinned Desktop Commander version for cached lookup and `npx` fallback |
| `MCP_CHILD_POOL_SIZE` | `8` | `bridge.py` | Maximum concurrent stdio MCP workers |
| `MCP_CHILD_IDLE_TTL` | `300` | `bridge.py` | Idle seconds before reaping overflow workers |
| `MCP_RPC_TIMEOUT` | `120` | `bridge.py` | Per JSON-RPC request and child stdin write timeout; keep it below `MCP_UPSTREAM_TIMEOUT` |
| `MCP_CHILD_CMD` | auto-detect Desktop Commander | `bridge.py` | Custom stdio MCP command |
| `MCP_PROXY_HOST` | `127.0.0.1` | `server.py` | Proxy bind address (keep loopback; requires `MCP_ALLOW_REMOTE=1` for non-loopback) |
| `MCP_PROXY_PORT` | `8020` | `server.py` | Proxy HTTP port |
| `MCP_UPSTREAM_PORT` | `8010` | `server.py` | Upstream bridge port |
| `MCP_UPSTREAM_TIMEOUT` | `135` | `server.py` | Upstream response timeout; keep it above the bridge's `MCP_RPC_TIMEOUT` (default `120`) so the proxy does not time out before the bridge returns its JSON-RPC timeout |
| `MCP_UPSTREAM_PATH` | `/mcp` | `server.py` | Upstream bridge path (must match `MCP_BRIDGE_PATH`) |
| `MCP_PUBLIC_HOST` | `mcp.example.com` | `server.py` | Public HTTPS hostname (no scheme) |
| `MCP_PROXY_CONF` | `~/.config/mcp-auth-proxy` | `server.py` / `bridge.py` | Shared directory for secrets (`bridge_token`, `owner_code`, etc.) and `store.json` |
| `MCP_BRIDGE_TOKEN` | auto-generated file | `server.py` / `bridge.py` | Optional explicit shared secret overriding `<MCP_PROXY_CONF>/bridge_token` |
| `MCP_ALLOW_REMOTE` | `0` | `server.py` / `bridge.py` | Set `1` to allow binding to non-loopback addresses |
| `MCP_MAX_BODY_BYTES` | `4194304` (4 MiB) | `server.py` / `bridge.py` | Maximum HTTP request body size in bytes |
| `MCP_FORM_MAX_BYTES` | `65536` (64 KiB) | `server.py` | Maximum body for `/oauth/register`, `/oauth/authorize` POST, and `/oauth/token` |
| `MCP_MAX_CONNECTIONS` | `64` | `server.py` / `bridge.py` | Maximum concurrent HTTP handler threads |
| `MCP_LOG_MAX_BYTES` | `10485760` (10 MiB) | `server.py` / `bridge.py` | Rotate `MCP_LOG_FILE` after this many bytes (1 `.1` backup) |
| `MCP_CLIENT_IP_HEADER` | empty (`X-Forwarded-For`) | `server.py` | Optional trusted proxy IP header (e.g. `CF-Connecting-IP`) when peer is loopback |
| `MCP_TRUSTED_REDIRECT_HOSTS` | `oauth-redirect.googleusercontent.com,gemini.google.com,chatgpt.com` | `server.py` | Exact-match hosts eligible for one-click cookie approval |
| `MCP_ACCESS_TTL` | `2592000` (30d) | `server.py` | Access token lifetime in seconds |
| `MCP_REFRESH_ROTATE` | `0` | `server.py` | Set `1` to rotate refresh tokens on each use |

## 6. Troubleshooting

### Verify the tunnel supplies a real client IP
The per-source approval rate limit only works when the proxy can see the public client IP. Trigger a failed approval with a wrong `owner_code`, then read the tail of the proxy log and look for `auth failure source_ip=...`:

- Windows: `Get-Content $HOME\.config\mcp-auth-proxy\proxy.log -Tail 20`
- macOS: `tail -n 20 ~/Library/Logs/mcp-auth-proxy.log`
- Linux: `journalctl --user -u gemini-web-mcp-proxy -n 20 --no-pager`

If `source_ip` is `127.0.0.1` for clients on different networks, the tunnel is not forwarding a client IP. Set `MCP_CLIENT_IP_HEADER` to the header your tunnel sets (for example `CF-Connecting-IP` for Cloudflare), or configure the tunnel to append the client address to `X-Forwarded-For`.

### Browser autofill or IME breaks `owner_code` entry
Run the local approval helper on the host right after the browser opens `/oauth/authorize`:

```bash
python3 src/approve_latest.py
```

Copy the printed `LOCATION:` URL into the browser tab that started the OAuth flow. If the URL is too long to copy reliably, serve it once over a short token URL using `src/approve_redirect.py` (see its docstring for exact commands).

### End-to-end verification
Run the included 14-step flow test locally:

```bash
python3 tests/flow_test.py http://127.0.0.1:8020
```
