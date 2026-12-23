# Setup Guide

This guide walks through installing GeminiWebMCP, exposing the OAuth proxy over HTTPS, managing multiple MCP servers, and connecting it to **Gemini** or **ChatGPT** web.

## Prerequisites

- **Python 3.9+** (standard library only; no `pip install` needed)
- **Node.js 20+** (with `npx` on `PATH`, or via `nvm`/`fnm`/`volta`, for `@wonderwhy-er/desktop-commander`; optional when using a non-Node `MCP_CHILD_CMD` or non-Node servers in `mcp_servers.json`)
- **Public HTTPS tunnel** pointing to `http://127.0.0.1:8020` (recommended: [Tailscale Funnel](https://tailscale.com/kb/1223/funnel) or [Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/))

## 1. Install and Start Local Services

All three OS installers copy the runtime files (`bridge.py`, `server.py`, `registry.py`, `admin.py`, `admin_static/`, `approve_latest.py`, `approve_redirect.py`, and `doctor.py` if present) into `~/services/mcp-auth-proxy`, tighten permissions on `~/.config/mcp-auth-proxy`, preserve existing `mcp_servers.json` and custom overrides in `<MCP_PROXY_CONF>/env` across upgrades, and register three loopback services:
- **Bridge** (`127.0.0.1:8010`)
- **OAuth Proxy** (`127.0.0.1:8020`)
- **Local Admin GUI** (`http://127.0.0.1:8030`, strictly loopback-only)

### Windows (Task Scheduler)

Run from the repository root in PowerShell:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File .\deploy\windows\install-tasks.ps1 `
  -PublicHost your-host.your-tailnet.ts.net
```

This verifies Python 3.9+ (and Node.js 20+ when needed), copies the runtime files and Windows launchers into `%USERPROFILE%\services\mcp-auth-proxy`, updates `%USERPROFILE%\.config\mcp-auth-proxy\public_host` and `%USERPROFILE%\.config\mcp-auth-proxy\env` (preserving existing custom keys and `mcp_servers.json`), registers three logon tasks (`DesktopCommanderBridge`, `McpAuthProxy`, and `McpAdminGui`) using `pythonw.exe` + `run-service.pyw` (no console window, automatic process-tree cleanup on stop), starts them, and verifies local health.

Optional flags: `-NoStart` (register tasks without starting), `-SkipAcl` (skip `icacls` tightening).

To stop and remove the tasks later (secrets, `env`, and `mcp_servers.json` are preserved):

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\deploy\windows\uninstall-tasks.ps1
```

### macOS (LaunchAgents)

Run from the repository root:

```bash
chmod +x deploy/launchd/install.sh deploy/launchd/uninstall.sh
./deploy/launchd/install.sh your-host.your-tailnet.ts.net
```

This generates `com.mcp.desktop-commander-bridge`, `com.mcp.auth-proxy`, and `com.mcp.admin-gui` in `~/Library/LaunchAgents` with `Umask` `63` (`0077` octal), separate `*.launchd.log` stdout/stderr files (preventing log rotation conflicts with `MCP_LOG_FILE`), and polls local health endpoints after `launchctl bootstrap`. Pass `--no-start` to generate plists without calling `launchctl`.

Logs are written to `~/Library/Logs/desktop-commander-bridge.log`, `~/Library/Logs/mcp-auth-proxy.log`, and `~/Library/Logs/*.launchd.log`.

To uninstall (secrets, `env`, and `mcp_servers.json` are preserved):

```bash
./deploy/launchd/uninstall.sh
```

### Linux (systemd user services)

Run the one-command installer from the repository root:

```bash
chmod +x deploy/systemd/install.sh deploy/systemd/uninstall.sh
./deploy/systemd/install.sh your-host.your-tailnet.ts.net
```

Supported options: `--no-start`, `--conf-dir <path>`, `--bridge-port <port>`, `--proxy-port <port>`, `--admin-port <port>`, `--child-cmd <cmd>`.

The installer auto-detects Node/npx (including `nvm`, `fnm`, and `volta`), writes `gemini-web-mcp-bridge.service`, `gemini-web-mcp-proxy.service`, and `gemini-web-mcp-admin.service` into `~/.config/systemd/user/` with `UMask=0077` and `EnvironmentFile=-%h/.config/mcp-auth-proxy/env`, reloads systemd, enables & restarts all three units, and verifies local health.

> **Headless / SSH note:** If `systemctl --user` reports a missing D-Bus session, enable linger and export `XDG_RUNTIME_DIR`:
> ```bash
> export XDG_RUNTIME_DIR="/run/user/$(id -u)"
> sudo loginctl enable-linger "$USER"
> ```

To uninstall (secrets, `env`, and `mcp_servers.json` are preserved):

```bash
./deploy/systemd/uninstall.sh
```

## 2. Verify Local Health & Diagnostics

**macOS / Linux (bash):**
```bash
curl -fsS http://127.0.0.1:8010/healthz
curl -fsS http://127.0.0.1:8020/healthz
curl -fsS http://127.0.0.1:8030/api/auth/session
```

**Windows (PowerShell):**
```powershell
Invoke-RestMethod http://127.0.0.1:8010/healthz
Invoke-RestMethod http://127.0.0.1:8020/healthz
Invoke-RestMethod http://127.0.0.1:8030/api/auth/session
```

Expected responses:
- `8010/healthz`: JSON with `"ok": true`, `"pool_size": 8`, `"alive_workers": 1` (slot 0 pre-warmed).
- `8020/healthz`: `ok`.
- `8030/api/auth/session`: JSON `{"authenticated": false}` (or `true` when logged into the Local Admin GUI).

### Doctor Diagnostics

Run the built-in diagnostics check to inspect Python/Node versions, config permissions, `mcp_servers.json`, and local service health:

**macOS / Linux (bash):**
```bash
python3 src/doctor.py
```

**Windows (PowerShell):**
```powershell
py -3 src\doctor.py
```

## 3. Local Admin GUI (`http://127.0.0.1:8030`)

All OS installers register a standalone, strictly loopback-only Local Admin GUI at:

- **URL:** `http://127.0.0.1:8030`
- **Authentication:** Sign in with your local `owner_code` (from `~/.config/mcp-auth-proxy/owner_code`).
- **Capabilities:** Inspect service health, manage multiple MCP servers (`mcp_servers.json`), view redacted logs, approve/deny pending OAuth requests, revoke tokens/clients, and run interactive MCP tool probes.
- **Security:** `src/admin.py` refuses any non-loopback bind address even if `MCP_ALLOW_REMOTE=1` is set. Never expose port `8030` or port `8010` over your tunnel.

## 4. Upgrade-Safe Configuration (`<MCP_PROXY_CONF>/env`) & Multi-MCP (`mcp_servers.json`)

### Preserving Custom Environment Overrides (`<MCP_PROXY_CONF>/env`)

Store custom environment overrides (such as `MCP_CLIENT_IP_HEADER`, `MCP_CHILD_POOL_SIZE`, `MCP_ACCESS_TTL`, or `MCP_CHILD_CMD`) in `<MCP_PROXY_CONF>/env` (default `~/.config/mcp-auth-proxy/env`, mode `0600` on POSIX / user-only ACL on Windows):

```ini
# Example ~/.config/mcp-auth-proxy/env
MCP_CLIENT_IP_HEADER=CF-Connecting-IP
MCP_CHILD_POOL_SIZE=12
```

- **Linux:** Loaded via `EnvironmentFile=-%h/.config/mcp-auth-proxy/env` in each systemd unit.
- **macOS:** Merged into the LaunchAgent plist `EnvironmentVariables` on each `./deploy/launchd/install.sh` run.
- **Windows:** Loaded automatically by `run-service.pyw`, `start-bridge.ps1`, and `start-proxy.ps1` (explicit `--env` or process environment variables still take precedence).
- Re-running any OS installer merges `MCP_PUBLIC_HOST` and `MCP_PROXY_CONF` without clobbering your custom keys or comments.

### Multi-MCP Server Registry (`mcp_servers.json`)

To serve multiple stdio MCP servers behind one OAuth proxy (`/mcp/<server-id>`), configure `<MCP_PROXY_CONF>/mcp_servers.json` (either via the Local Admin GUI at `http://127.0.0.1:8030` or via `src/registry.py`):

```json
{
  "version": 1,
  "default_server": "desktop-commander",
  "servers": {
    "desktop-commander": {
      "command": "npx",
      "args": ["-y", "@wonderwhy-er/desktop-commander@0.3.6"],
      "enabled": true
    },
    "my-python-mcp": {
      "command": "python3",
      "args": ["/path/to/my_mcp_server.py"],
      "enabled": true
    }
  }
}
```

Existing `mcp_servers.json` files are always preserved across upgrades on Linux, macOS, and Windows. When all enabled servers in `mcp_servers.json` (or `MCP_CHILD_CMD`) use non-Node runtimes, the installers do not require Node.js 20+.

## 5. Expose Port 8020 over HTTPS

### Option A: Tailscale Funnel (recommended)

```bash
tailscale funnel --bg http://127.0.0.1:8020
tailscale funnel status
```

### Option B: Cloudflare Tunnel

Configure your tunnel ingress rule to route `https://your-domain.example` to `http://127.0.0.1:8020`, and pass `your-domain.example` as `MCP_PUBLIC_HOST`.

Never expose port `8010` (bridge) or port `8030` (admin GUI).

## 6. Connect Gemini or ChatGPT

1. Read your locally generated `owner_code`:
   - **Windows (PowerShell):** `Get-Content $HOME\.config\mcp-auth-proxy\owner_code`
   - **macOS / Linux (bash):** `cat ~/.config/mcp-auth-proxy/owner_code`
2. In Gemini or ChatGPT MCP settings, add a new server with URL:
   - Default server: `https://your-host.your-tailnet.ts.net/mcp`
   - Named server from `mcp_servers.json`: `https://your-host.your-tailnet.ts.net/mcp/<server-id>`
3. When the browser opens the **Approve MCP Access** page, paste your `owner_code` and click **Approve**.
4. After the first approval, the browser receives a signed 30-day `mcp_owner` cookie. Future re-approvals for trusted hosts (`oauth-redirect.googleusercontent.com`, `gemini.google.com`, `chatgpt.com`) are one-click.

## 7. Configuration Reference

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
| `MCP_ADMIN_HOST` | `127.0.0.1` | `admin.py` | Local Admin GUI bind address (strictly loopback-only) |
| `MCP_ADMIN_PORT` | `8030` | `admin.py` | Local Admin GUI HTTP port |
| `MCP_PROXY_CONF` | `~/.config/mcp-auth-proxy` | `server.py` / `bridge.py` / `admin.py` | Shared directory for secrets (`bridge_token`, `owner_code`, etc.), `env`, `mcp_servers.json`, and `store.json` |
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

## 8. Troubleshooting

### Verify the tunnel supplies a real client IP
The per-source approval rate limit only works when the proxy can see the public client IP. Trigger a failed approval with a wrong `owner_code`, then read the tail of the proxy log and look for `auth failure source_ip=...`:

- **Windows (PowerShell):** `Get-Content $HOME\.config\mcp-auth-proxy\proxy.log -Tail 20`
- **macOS (bash):** `tail -n 20 ~/Library/Logs/mcp-auth-proxy.log`
- **Linux (bash):** `journalctl --user -u gemini-web-mcp-proxy -n 20 --no-pager`

If `source_ip` is `127.0.0.1` for clients on different networks, the tunnel is not forwarding a client IP. Set `MCP_CLIENT_IP_HEADER` in `<MCP_PROXY_CONF>/env` to the header your tunnel sets (for example `CF-Connecting-IP` for Cloudflare), or configure the tunnel to append the client address to `X-Forwarded-For`.

### Browser autofill or IME breaks `owner_code` entry
Run the local approval helper on the host right after the browser opens `/oauth/authorize`:

**macOS / Linux (bash):**
```bash
python3 src/approve_latest.py
# Or from the installed service directory:
python3 ~/services/mcp-auth-proxy/approve_latest.py
```

**Windows (PowerShell):**
```powershell
py -3 src\approve_latest.py
# Or from the installed service directory:
py -3 "$HOME\services\mcp-auth-proxy\approve_latest.py"
```

Copy the printed `LOCATION:` URL into the browser tab that started the OAuth flow. If the URL is too long to copy reliably, serve it once over a short token URL using `approve_redirect.py`:

**macOS / Linux (bash):**
```bash
python3 src/approve_redirect.py
```

**Windows (PowerShell):**
```powershell
py -3 src\approve_redirect.py
```

### End-to-end verification
Run the included 14-step flow test locally:

**macOS / Linux (bash):**
```bash
python3 tests/flow_test.py http://127.0.0.1:8020
```

**Windows (PowerShell):**
```powershell
py -3 tests\flow_test.py http://127.0.0.1:8020
```
