# Setup Guide

This guide walks through installing GeminiWebMCP, exposing the OAuth proxy over HTTPS, configuring multi-MCP servers (`mcp_servers.json`) for **Gemini Web**, **ChatGPT**, **Claude Desktop**, and **Cursor**, and tuning all runtime environment variables.

## Prerequisites

- **Python 3.9+** (standard library only; no `pip install` needed)
- **Node.js 20+** (with `npx` on `PATH`, or via `nvm`/`fnm`/`volta`, for `@wonderwhy-er/desktop-commander`; optional when using a non-Node `MCP_CHILD_CMD` or non-Node servers in `mcp_servers.json`)
- **Public HTTPS tunnel or reverse proxy** pointing to `http://127.0.0.1:8020` (recommended: [Tailscale Funnel](https://tailscale.com/kb/1223/funnel), [Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/), Caddy, or Nginx)

## 1. Install and Start Local Services

### Quickest path: one-command launcher (`src/launch.py`) & Simple / Home mode onboarding

```bash
python3 src/launch.py
# optional flags: explicit host, custom config dir, skip browser, or read-only plan check
python3 src/launch.py --public-host your-host.your-tailnet.ts.net
python3 src/launch.py --conf-dir ~/.config/mcp-auth-proxy --no-open
python3 src/launch.py --check --json
```

`src/launch.py` probes `tailscale status --json` when no public host is configured, persists the detected or `--public-host` hostname through the unified config source (`<MCP_PROXY_CONF>/env` plus the legacy `public_host` file), starts and supervises the Bridge (`8010`), Proxy (`8020`), and Admin (`8030`) processes with automatic crash restart, and opens `http://127.0.0.1:8030` (unless `--no-open` is passed). If no Tailscale hostname is detected, it falls back to local mode (`http://127.0.0.1:8020/mcp`) until you configure a public HTTPS host in Admin > Advanced settings or via `--public-host`.

**Simple / Home mode onboarding workflow:**
1. Open `http://127.0.0.1:8030` and sign in with your local `owner_code` (from `<MCP_PROXY_CONF>/owner_code`).
2. Start in the default **Simple / Home mode** (**Connect Gemini in 30 seconds**): copy the ready-to-paste public HTTPS Gemini connect URL (`https://<host>/mcp`).
3. Approve or deny incoming OAuth connection requests directly from the pinned top approval card.
4. Manage MCP servers in **My Tools** (enable/disable switches, command/JSON quick-add, and inline API-key entry) and run **One-click health check & repair** across local processes, public HTTPS, OAuth, and tools.
5. Toggle **Advanced settings / Developer mode** whenever you need full server/bundle CRUD, OAuth client/token controls, raw logs, endpoint tester, or `doctor.py` diagnostics. All GUI settings writes hot-reload Bridge and Proxy immediately and are read live by Admin (single config source).

All three OS installers copy the full modular `src/` runtime (`bridge.py`, `bridge_pkg/`, `server.py`, `proxy/`, `admin.py`, `admin_pkg/`, `admin_static/`, `common/`, `registry.py`, `registry_pkg/`, `launch.py`, `doctor.py`, `doctor_pkg/`, `approve_latest.py`, `approve_redirect.py`, `approve_pkg/`) into `~/services/mcp-auth-proxy`, tighten permissions on `~/.config/mcp-auth-proxy`, preserve existing `mcp_servers.json` and custom overrides in `<MCP_PROXY_CONF>/env` across upgrades, and register three loopback services:
- **Bridge** (`127.0.0.1:8010`) — **never expose**
- **OAuth Proxy** (`127.0.0.1:8020`) — **only port exposed via HTTPS**
- **Local Admin GUI** (`http://127.0.0.1:8030`) — **strictly loopback-only, never expose**

### Windows (Task Scheduler)

Run from the repository root in PowerShell:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File .\deploy\windows\install-tasks.ps1 `
  -PublicHost your-host.your-tailnet.ts.net
```

This verifies Python 3.9+ (and Node.js 20+ when needed), copies the runtime files and Windows launchers into `%USERPROFILE%\services\mcp-auth-proxy`, updates `%USERPROFILE%\.config\mcp-auth-proxy\public_host` and `%USERPROFILE%\.config\mcp-auth-proxy\env` (preserving existing custom keys and `mcp_servers.json`), registers three logon tasks (`DesktopCommanderBridge`, `McpAuthProxy`, and `McpAdminGui`) using `pythonw.exe` + `run-service.pyw` (no console window, automatic process-tree cleanup on stop), starts them, and verifies local health.

Optional flags: `-ConfDir <path>`, `-BridgePort <port>`, `-ProxyPort <port>`, `-AdminPort <port>`, `-ChildCmd <cmd>`, `-NoStart` (register tasks without starting), `-SkipAcl` (skip `icacls` tightening), `-Help` (print usage and exit).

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

Supported options: `--no-start`, `--conf-dir <path>`, `--bridge-port <port>`, `--proxy-port <port>`, `--admin-port <port>`, `--child-cmd <cmd>`, `-h` / `--help`.

This generates `com.mcp.desktop-commander-bridge`, `com.mcp.auth-proxy`, and `com.mcp.admin-gui` in `~/Library/LaunchAgents` with `Umask` `63` (`0077` octal), separate `*.launchd.log` stdout/stderr files (preventing log rotation conflicts with `MCP_LOG_FILE`), and polls local health endpoints after `launchctl bootstrap`.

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

Supported options: `--no-start`, `--conf-dir <path>`, `--bridge-port <port>`, `--proxy-port <port>`, `--admin-port <port>`, `--child-cmd <cmd>`, `-h` / `--help`.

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

## 2. Verify Local Health, Config & Diagnostics

### Live Health Probes

**macOS / Linux (bash):**
```bash
curl -fsS http://127.0.0.1:8010/healthz
curl -fsS http://127.0.0.1:8020/healthz
curl -fsS http://127.0.0.1:8020/health
curl -fsS http://127.0.0.1:8030/api/health
curl -fsS http://127.0.0.1:8030/api/auth/session
```

**Windows (PowerShell):**
```powershell
Invoke-RestMethod http://127.0.0.1:8010/healthz
Invoke-RestMethod http://127.0.0.1:8020/healthz
Invoke-RestMethod http://127.0.0.1:8020/health
Invoke-RestMethod http://127.0.0.1:8030/api/health
Invoke-RestMethod http://127.0.0.1:8030/api/auth/session
```

Expected responses:
- `8010/healthz`: JSON with `"ok": true`, `"pool_size": 8`, `"alive_workers": 1` (slot 0 pre-warmed), and per-server status.
- `8020/healthz`: `ok` (`8020/health` returns JSON with `default_server` and enabled `servers`).
- `8030/api/health`: JSON with `"ok": true`, `"service": "admin"`, and port bindings (`8030/api/auth/session` returns `{"authenticated": false}` before sign-in).

### CLI Ergonomics (`--help`, `--check-config`, `--json`, `doctor.py`, `registry.py`)

Every CLI entrypoint supports `--help` with zero side effects (does not create config directories or secret files) and machine-readable `--json` output:

```bash
# Read-only configuration checks for all three daemons
python3 src/bridge.py --check-config --json
python3 src/server.py --check-config --json
python3 src/admin.py --check-config --json

# Cross-OS read-only diagnostics (checks Python/Node, ACLs, registry, Gemini Web multi-MCP readiness, and live services)
python3 src/doctor.py
python3 src/doctor.py --local-only --json

# Registry CLI: validate, list (redacted env keys only), import Claude/Cursor JSON, and generate client snippets
python3 src/registry.py validate --json
python3 src/registry.py list --all --json
python3 src/registry.py import /path/to/claude_desktop_config.json --dry-run --json
python3 src/registry.py snippets --client gemini_web
python3 src/registry.py snippets --json
```

On Windows, substitute `py -3` for `python3`.

## 3. Local Admin GUI (`http://127.0.0.1:8030`)

All OS installers register a standalone, strictly loopback-only Local Admin GUI at:

- **URL:** `http://127.0.0.1:8030`
- **Authentication:** Sign in with your local `owner_code` (from `~/.config/mcp-auth-proxy/owner_code`).
- **Simple / Home mode (default):** Guided onboarding view with copy-ready Gemini connect URL, pinned OAuth approval card, **My Tools** toggle/quick-add/API-key cards, and **One-click health check & repair**.
- **Advanced settings / Developer mode:** Inspect service health, manage multiple MCP servers and virtual bundles (`mcp_servers.json`), view redacted logs, run `doctor.py` diagnostics, copy client and reverse-proxy snippets (Cloudflare Tunnel, Caddy, Nginx), approve/deny pending OAuth requests, revoke tokens/clients, and run interactive MCP tool probes.
- **Security:** `src/admin.py` refuses any non-loopback bind address even if `MCP_ALLOW_REMOTE=1` is set, rejects forwarding headers, and enforces `mcp_admin` HMAC cookies + `X-CSRF-Token` on all mutating actions. Never expose port `8030` or port `8010` over your tunnel.

## 4. Upgrade-Safe Configuration (`<MCP_PROXY_CONF>/env`) & Multi-MCP Schema (`mcp_servers.json`)

### Config Directory Precedence (`MCP_CONF_DIR` vs `MCP_PROXY_CONF`)

- `src/bridge.py`, `src/server.py`, `src/registry.py`, `src/doctor.py`, and `src/approve_latest.py` resolve the config directory from `MCP_PROXY_CONF` (default `~/.config/mcp-auth-proxy`).
- `src/admin.py` and `src/launch.py` check **`MCP_CONF_DIR` first**, then fall back to **`MCP_PROXY_CONF`**, then `~/.config/mcp-auth-proxy` (`resolve_conf_dir()` with `env_keys=("MCP_CONF_DIR", "MCP_PROXY_CONF")`). Setting `MCP_CONF_DIR` lets you override the Admin GUI / launcher config directory independently, or you can set `MCP_PROXY_CONF` for all services together.

### Preserving Custom Environment Overrides (`<MCP_PROXY_CONF>/env`)

Store custom environment overrides (such as `MCP_CLIENT_IP_HEADER`, `MCP_CHILD_POOL_SIZE`, `MCP_PUBLIC_BASE_DOMAIN`, `MCP_TRUST_FORWARDED_HOST`, or `MCP_ACCESS_TTL`) in `<MCP_PROXY_CONF>/env` (default `~/.config/mcp-auth-proxy/env`, mode `0600` on POSIX / user-only ACL on Windows):

```ini
# Example ~/.config/mcp-auth-proxy/env
MCP_CLIENT_IP_HEADER=CF-Connecting-IP
MCP_CHILD_POOL_SIZE=12
```

- **Linux:** Loaded via `EnvironmentFile=-%h/.config/mcp-auth-proxy/env` in each systemd unit.
- **macOS:** Merged into the LaunchAgent plist `EnvironmentVariables` on each `./deploy/launchd/install.sh` run.
- **Windows:** Loaded automatically by `run-service.pyw`, `start-bridge.ps1`, `start-proxy.ps1`, and `start-admin.ps1` (explicit `--env` or process environment variables still take precedence).
- Re-running any OS installer merges `MCP_PUBLIC_HOST` and `MCP_PROXY_CONF` without clobbering your custom keys or comments.

### Multi-MCP Server Registry Schema (`mcp_servers.json`)

Configure `<MCP_PROXY_CONF>/mcp_servers.json` (overridable via `MCP_REGISTRY_FILE`) either via the Local Admin GUI (`http://127.0.0.1:8030`) or directly on disk and validate with `python3 src/registry.py validate`. Existing `mcp_servers.json` files are always preserved across upgrades on Linux, macOS, and Windows.

#### Complete Example

```json
{
  "version": 1,
  "default_server": "desktop-commander",
  "aggregate_mode": "auto",
  "servers": {
    "desktop-commander": {
      "command": "npx",
      "args": ["-y", "@wonderwhy-er/desktop-commander@0.3.6"],
      "env": {},
      "cwd": null,
      "enabled": true,
      "description": "Local filesystem and shell tools",
      "host_alias": "desktop",
      "pool": {
        "pool_size": 8,
        "idle_ttl": 300,
        "isolation": "shared",
        "recycle_on_close": false
      },
      "auth": {
        "scopes": ["mcp:read", "mcp:write"]
      },
      "tools": {
        "allow": ["*"],
        "deny": ["dangerous_*"],
        "prefix": "dc_"
      }
    },
    "github-mcp": {
      "command": "python3",
      "args": ["/path/to/github_mcp.py"],
      "env": {
        "GITHUB_TOKEN": "replace-with-local-token"
      },
      "enabled": true,
      "description": "GitHub repository tools",
      "host_alias": "github",
      "pool": {
        "pool_size": 4,
        "idle_ttl": 180,
        "isolation": "exclusive",
        "recycle_on_close": true
      }
    }
  },
  "bundles": {
    "dev": {
      "servers": ["desktop-commander", "github-mcp"],
      "description": "Combined developer toolset",
      "host_alias": "dev-bundle",
      "auth": {
        "scopes": ["mcp:read", "mcp:write"]
      },
      "tools": {
        "github-mcp": {
          "allow": ["list_*", "get_*"],
          "deny": ["delete_*"],
          "prefix": "gh_"
        }
      }
    }
  }
}
```

#### Schema Reference (`src/registry.py`)

- **Schema version (`SCHEMA_VERSION = 1`)**: Root `version` must be integer `1`.
- **Identifier validation**:
  - `SERVER_ID_RE`: `\A[a-z0-9][a-z0-9_-]{0,63}\Z` (lowercase alphanumeric, `_`, `-`; 1–64 chars; applies to server IDs and bundle IDs).
  - `RESERVED_SERVER_IDS`: `.`, `..`, `.well-known`, `well-known`, `healthz`, `oauth`, `mcp`, `approve`, `register`, `authorize`, `token`, `admin`, `metrics`, `status` (cannot be used as server or bundle IDs).
  - `HOST_ALIAS_RE`: `\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z` (lowercase RFC 1123 DNS label, 1–63 chars; cannot be in `RESERVED_SERVER_IDS`).
  - **`host_alias` uniqueness & ID-shadowing collision rules**:
    - **Cross-server & cross-bundle uniqueness**: `host_alias` values must be globally unique across all **enabled servers** and all **virtual bundles** (no two enabled servers, no two bundles, and no enabled server + bundle pair may share the same `host_alias`).
    - **ID-shadowing prevention** (checked across all servers, enabled or disabled, and all bundles): a server's `host_alias` cannot shadow another server's ID (reusing its own server ID is allowed) or any bundle ID; a bundle's `host_alias` cannot shadow any server ID or another bundle's ID (reusing its own bundle ID is allowed).
  - `TOOL_PREFIX_RE`: `\A[\x21-\x7E]{1,64}\Z` (non-empty printable ASCII without whitespace/control chars).
  - `SCOPE_TOKEN_RE`: `\A[\x21\x23-\x5B\x5D-\x7E]{1,128}\Z` (RFC 6749 scope token).
- **Allowed root keys (`_ALLOWED_ROOT_KEYS`)**:
  - `version` (required, int `1`)
  - `default_server` (required, must reference an enabled key in `servers`)
  - `servers` (required, non-empty map of `<server_id>` -> server object)
  - `aggregate_mode` (optional, `"auto"` | `"default"` | `"aggregated"`; `"auto"` aggregates `/mcp` whenever 2+ servers are enabled; `"default"` pins `/mcp` to the default server so adding servers never auto-switches the endpoint, and `"aggregated"` forces aggregation even with one enabled server)
  - `bundles` (optional, map of `<bundle_id>` -> bundle object; bundle IDs cannot collide with server IDs)
- **Allowed server keys (`_ALLOWED_SERVER_KEYS`)**:
  - `command` (required, non-empty string executable)
  - `args` (optional, list of strings, default `[]`)
  - `env` (optional, map of string -> string; **treat as secret-bearing**, mode `0600`)
  - `cwd` (optional, string path or `null`)
  - `enabled` (optional, boolean, default `true`)
  - `description` (optional, string, default `""`)
  - `host_alias` (optional, RFC 1123 DNS label for subdomain routing `https://<host_alias>.<MCP_PUBLIC_BASE_DOMAIN>/mcp`)
  - `pool` (optional object; `_ALLOWED_POOL_KEYS`):
    - `pool_size` (int >= 1, default `MCP_CHILD_POOL_SIZE` / `8`)
    - `idle_ttl` (number >= 0, default `MCP_CHILD_IDLE_TTL` / `300`)
    - `isolation` (`"shared"` | `"exclusive"`, default `"shared"` — session isolation mode)
    - `recycle_on_close` (boolean, default `false` — recycle exclusive worker child on session close)
  - `auth` (optional object; `_ALLOWED_AUTH_KEYS`):
    - `scopes` (non-empty list of scope tokens, default `["mcp:read", "mcp:write"]`)
  - `tools` (optional object; `_ALLOWED_TOOLS_KEYS`):
    - `allow` (optional list of glob patterns to include tools)
    - `deny` (optional list of glob patterns to exclude tools; evaluated after `allow`)
    - `prefix` (optional tool name prefix applied in aggregated/bundle views)
- **Allowed bundle keys (`_ALLOWED_BUNDLE_KEYS`)**:
  - `servers` (required, non-empty list of registered server IDs)
  - `description` (optional, string)
  - `host_alias` (optional, RFC 1123 DNS label for bundle subdomain routing `https://<host_alias>.<MCP_PUBLIC_BASE_DOMAIN>/mcp`; subject to the same uniqueness and ID-shadowing rules as server `host_alias`)
  - `auth` (optional object with `scopes`; defaults to union of enabled member scopes)
  - `tools` (optional map of `<member_server_id>` -> `{allow, deny, prefix}` overrides)
- **Per-server `env` secret hygiene**: Keep `mcp_servers.json` at mode `0600` (user-only ACL on Windows). Never paste raw `env` values into chat, issues, or version control. Both `src/admin.py` and `src/registry.py list`/`snippets` automatically mask or omit raw `env` values.

## 5. Expose Port 8020 over HTTPS

### Option A: Tailscale Funnel (recommended for single-host / aggregated `/mcp`)

```bash
tailscale funnel --bg http://127.0.0.1:8020
tailscale funnel status
```

### Option B: Cloudflare Tunnel, Caddy, or Nginx (required for `host_alias` subdomains)

Route `https://your-domain.example` (and optionally wildcard `https://*.mcp.example.com` for subdomain `host_alias` servers and virtual bundles) to `http://127.0.0.1:8020`.
- Set `MCP_PUBLIC_HOST=your-domain.example` in `<MCP_PROXY_CONF>/env`.
- If using subdomain `host_alias` routing, also set `MCP_PUBLIC_BASE_DOMAIN=mcp.example.com` and `MCP_TRUST_FORWARDED_HOST=1` (ensuring your reverse proxy sets `X-Forwarded-Host` or preserves `Host`).
- Copy-ready **Cloudflare Tunnel (`cloudflared`)**, **Caddy**, and **Nginx** wildcard/subdomain snippets are available in the Local Admin GUI (`http://127.0.0.1:8030` -> Connect view).

**Never expose port `8010` (bridge) or port `8030` (admin GUI).**

## 6. Connect Gemini Web, ChatGPT, or Desktop Clients

1. Read your locally generated `owner_code`:
   - **Windows (PowerShell):** `Get-Content $HOME\.config\mcp-auth-proxy\owner_code`
   - **macOS / Linux (bash):** `cat ~/.config/mcp-auth-proxy/owner_code`
2. Choose the right endpoint URL for your client:
   - **Single server:** `https://your-host.your-tailnet.ts.net/mcp`
   - **Clients that support distinct paths on the same host (ChatGPT, Claude Desktop, Cursor, MCP Inspector):** `https://your-host.your-tailnet.ts.net/mcp` or `https://your-host.your-tailnet.ts.net/mcp/<server-id>` (or use `python3 src/registry.py snippets`).
   - **Gemini Web with multiple MCP servers:** Read the Gemini Web Multi-MCP section below — **do not** register multiple `https://same-host/mcp/<id>` connectors in Gemini Web.
3. When the browser opens the **Approve MCP Access** page, paste your `owner_code` and click **Approve** — or approve the pending request inside the Local Admin GUI at `http://127.0.0.1:8030`. Both paths update the same pending state: the consent page polls `/oauth/authorize/status` and automatically redirects the browser once either side approves (no manual `Approved Redirect URL` copy needed). If the browser form is submitted after GUI approval, it idempotently returns the same redirect URL instead of `invalid_state`.
4. After the first approval, the browser receives a signed 30-day `mcp_owner` cookie. Future re-approvals for trusted hosts (`oauth-redirect.googleusercontent.com`, `gemini.google.com`, `chatgpt.com`) are one-click.
5. Cached registration recovery: if a client reuses an `mcp_cli_*` `client_id` whose registration was lost (for example after resetting `store.json`), `GET /oauth/authorize` auto-restores a PKCE-bound client record when the request has a valid redirect URI and `code_challenge_method=S256` (subject to the DCR rate limit and `MCP_DCR_MAX_CLIENTS`). Requests that do not qualify receive `400 invalid_client` with `reregister_required: true`, a `registration_endpoint`, and a hint to remove/re-add the connector so it re-runs DCR at `/oauth/register`.

### Gemini Web Multi-MCP Setup (Avoiding Same-Hostname Deduplication)

Gemini Web deduplicates MCP connectors by **hostname**, so adding multiple connectors on the same host (for example `https://my-host.ts.net/mcp/server-a` and `https://my-host.ts.net/mcp/server-b`) causes Gemini Web to collide or overwrite existing connectors. `python3 src/doctor.py` automatically checks for this risk.

Choose one of these three supported multi-MCP architectures for Gemini Web:

1. **Aggregated `/mcp` endpoint (recommended default — works with Tailscale Funnel):**
   - Connect a single URL in Gemini Web: `https://<MCP_PUBLIC_HOST>/mcp`.
   - Set `"aggregate_mode": "auto"` (default when 2+ servers are enabled) or `"aggregated"` in `mcp_servers.json` (or `MCP_AGGREGATE_MODE=aggregated`). Set `"aggregate_mode": "default"` to pin `/mcp` to the default server permanently (adding another enabled server will not auto-switch tools/sessions; use `/mcp/<id>`, bundles, or subdomains for additional servers).
   - Optionally tune per-server `tools.prefix` (or `MCP_TOOL_SEPARATOR`, default `__`) and `tools.allow` / `tools.deny` globs to keep the exposed tool list focused and collision-free.
2. **Virtual bundles (`/mcp/<bundle>` or `https://<host_alias>.<base_domain>/mcp`):**
   - Define a named bundle under `bundles` in `mcp_servers.json` combining a specific subset of servers (with optional per-member `tools` allow/deny/prefix filters and optional `host_alias`).
   - Connect **one** bundle URL in Gemini Web: `https://<MCP_PUBLIC_HOST>/mcp/<bundle>` (or give multiple bundles distinct `host_alias` subdomains so each bundle has its own hostname).
3. **Distinct `host_alias` subdomains (`https://<alias>.<base_domain>/mcp`):**
   - Best when you want separate Gemini Web connectors with independent OAuth grants and tool toggles per server or per virtual bundle.
   - Assign a unique `host_alias` (e.g. `desktop`, `github`, or `dev-bundle` on a bundle) to each enabled server or virtual bundle in `mcp_servers.json`, ensuring no cross-server/cross-bundle duplicates and no ID shadowing of other server or bundle IDs.
   - Set `MCP_PUBLIC_BASE_DOMAIN=mcp.example.com` and `MCP_TRUST_FORWARDED_HOST=1` in `<MCP_PROXY_CONF>/env`, then restart the proxy and bridge.
   - Configure wildcard or per-subdomain HTTPS ingress to `http://127.0.0.1:8020` using the **Cloudflare Tunnel**, **Caddy**, or **Nginx** snippets in the Local Admin GUI (`http://127.0.0.1:8030`) and generate per-server connector URLs with:
     ```bash
     python3 src/registry.py snippets --client gemini_web --base-domain mcp.example.com
     ```
   - Verify subdomain OAuth discovery with `python3 src/doctor.py`.

## 7. Configuration Reference (All Active `MCP_*` Environment Variables)

### Config Directory, Registry & Shared Secrets

| Variable | Default | Component(s) | Description |
| --- | --- | --- | --- |
| `MCP_CONF_DIR` | unset (falls back to `MCP_PROXY_CONF`) | `admin.py`, `launch.py` | Highest-precedence config directory override for `src/admin.py` and `src/launch.py` (checked before `MCP_PROXY_CONF`). |
| `MCP_PROXY_CONF` | `~/.config/mcp-auth-proxy` | `server.py`, `bridge.py`, `admin.py`, `launch.py`, `registry.py`, `doctor.py`, `approve_latest.py` | Shared directory for secrets (`owner_code`, `master_bearer`, `cookie_secret`, `bridge_token`), `env`, `mcp_servers.json`, and `store.json`. |
| `MCP_REGISTRY_FILE` | `<MCP_PROXY_CONF>/mcp_servers.json` | `server.py`, `bridge.py`, `admin.py`, `registry.py`, `doctor.py` | Explicit path to the multi-MCP `mcp_servers.json` registry file. |
| `MCP_BRIDGE_TOKEN` | auto-generated file | `server.py`, `bridge.py`, `doctor.py` | Optional explicit shared secret overriding `MCP_BRIDGE_TOKEN_FILE` (`X-Bridge-Token`). |
| `MCP_BRIDGE_TOKEN_FILE` | `<MCP_PROXY_CONF>/bridge_token` | `server.py`, `bridge.py`, `admin.py`, `doctor.py` | Path to the `0600` file storing the shared `X-Bridge-Token` secret. |
| `MCP_ALLOW_REMOTE` | `0` | `server.py`, `bridge.py`, `doctor.py` | Set `1` to allow `bridge.py` / `server.py` to bind non-loopback addresses (ignored by `admin.py`, which is strictly loopback-only). |
| `MCP_LOG_FILE` | empty (stdout/stderr) | `server.py`, `bridge.py` | Optional rotating log file path (created `0600`). |
| `MCP_LOG_MAX_BYTES` | `10485760` (10 MiB) | `server.py`, `bridge.py` | Rotate `MCP_LOG_FILE` after this many bytes (keeps 1 `.1` backup; minimum `1024`). |
| `MCP_MAX_BODY_BYTES` | `4194304` (4 MiB) | `server.py`, `bridge.py` | Maximum HTTP request body size in bytes (minimum `1024`). |
| `MCP_MAX_CONNECTIONS` | `64` | `server.py`, `bridge.py`, `approve_redirect.py` | Maximum concurrent HTTP handler threads (minimum `4`). |

### MCP Bridge (`src/bridge.py`, `src/bridge_pkg/`, `src/common/child_cmd.py`)

| Variable | Default | Component(s) | Description |
| --- | --- | --- | --- |
| `MCP_BRIDGE_HOST` | `127.0.0.1` | `bridge.py`, `doctor.py` | Bridge bind address (keep loopback; requires `MCP_ALLOW_REMOTE=1` for non-loopback). |
| `MCP_BRIDGE_PORT` | `8010` | `bridge.py`, `admin.py`, `doctor.py` | Bridge HTTP port (`1`–`65535`). |
| `MCP_BRIDGE_PATH` | `/mcp` | `bridge.py`, `doctor.py` | Bridge base HTTP path (must match `MCP_UPSTREAM_PATH`). |
| `MCP_BRIDGE_ALLOWED_HOSTS` | empty | `bridge.py` | Comma-separated remote `Host` allowlist when `MCP_ALLOW_REMOTE=1`. |
| `MCP_PROTOCOL_VERSION` | `2025-03-26` | `bridge.py` | Default MCP protocol version advertised when initializing stdio workers. |
| `MCP_DC_VERSION` | `0.3.6` | `bridge.py`, `common/child_cmd.py`, `doctor.py` | Pinned `@wonderwhy-er/desktop-commander` version for cached lookup and `npx` fallback. |
| `MCP_CHILD_CMD` | auto-detect Desktop Commander | `bridge.py`, `common/child_cmd.py`, `registry.py`, `doctor.py` | Custom fallback stdio MCP command used when no `mcp_servers.json` exists. |
| `MCP_CHILD_POOL_SIZE` | `8` | `bridge.py`, `registry.py` | Default maximum concurrent stdio MCP workers per server pool (minimum `1`). |
| `MCP_CHILD_IDLE_TTL` | `300.0` | `bridge.py`, `registry.py` | Idle seconds before reaping overflow workers (`>= 0`). |
| `MCP_WORKER_ACTIVE_WINDOW` | `60.0` | `bridge.py` | Activity recency window in seconds used for least-loaded worker tie-breaking (minimum `1.0`). |
| `MCP_RPC_TIMEOUT` | `120.0` | `bridge.py`, `doctor.py` | Per JSON-RPC request and child stdin write timeout in seconds; keep below `MCP_UPSTREAM_TIMEOUT`. |
| `MCP_INIT_TIMEOUT` | `60.0` | `bridge.py` | Timeout in seconds for stdio child MCP `initialize` handshake (minimum `1.0`). |
| `MCP_SESSION_TIMEOUT` | `1800.0` | `bridge.py` | Idle virtual MCP session expiration in seconds (minimum `1.0`). |
| `MCP_MAX_SESSIONS` | `256` | `bridge.py` | Maximum concurrent tracked MCP sessions per server (minimum `1`). |
| `MCP_MAX_SSE_STREAMS` | `16` | `bridge.py` | Maximum concurrent open `GET /mcp` SSE streams (clamped below `MCP_MAX_CONNECTIONS`). |
| `MCP_SSE_KEEPALIVE` | `25.0` | `bridge.py` | SSE keepalive comment interval in seconds (minimum `1.0`). |
| `MCP_BRIDGE_CLIENT_TIMEOUT` | `30.0` | `bridge.py` | Socket timeout in seconds for bridge HTTP client connections (`>= 0`). |
| `MCP_MAX_STDIO_LINE_BYTES` | `4194304` (4 MiB) | `bridge.py` | Maximum single JSON-RPC stdout line length from a stdio child (minimum `1024`). |
| `MCP_MAX_BATCH_SIZE` | `64` | `bridge.py` | Maximum number of JSON-RPC messages in a single HTTP batch request (minimum `1`). |
| `MCP_AGGREGATE_MODE` | unset (`auto` in registry) | `bridge.py`, `server.py`, `doctor.py` | Override `/mcp` aggregation mode (`auto`, `default`, or `aggregated`). |
| `MCP_TOOL_SEPARATOR` | `__` | `bridge.py` | Default separator between `<server_id>` and `<tool_name>` when aggregating tools without an explicit `tools.prefix`. |
| `MCP_DISCOVERY_TIMEOUT` | `15.0` | `bridge.py` | Timeout in seconds for per-server `tools/list` discovery during aggregated/bundle fan-out (minimum `0.5`). |

### OAuth 2.0 Auth Proxy (`src/server.py`, `src/proxy/`)

| Variable | Default | Component(s) | Description |
| --- | --- | --- | --- |
| `MCP_PROXY_HOST` | `127.0.0.1` | `server.py`, `doctor.py` | Proxy bind address (keep loopback; requires `MCP_ALLOW_REMOTE=1` for non-loopback). |
| `MCP_PROXY_PORT` | `8020` | `server.py`, `admin.py`, `registry.py`, `doctor.py`, `approve_latest.py` | Proxy HTTP port (`1`–`65535`). |
| `MCP_UPSTREAM_HOST` | `127.0.0.1` | `server.py`, `doctor.py` | Upstream MCP bridge host. |
| `MCP_UPSTREAM_PORT` | `8010` | `server.py`, `admin.py`, `doctor.py` | Upstream MCP bridge port (`1`–`65535`). |
| `MCP_UPSTREAM_PATH` | `/mcp` | `server.py`, `doctor.py` | Upstream bridge path (must match `MCP_BRIDGE_PATH`). |
| `MCP_PUBLIC_HOST` | `mcp.example.com` | `server.py`, `admin.py`, `registry.py`, `doctor.py` | Primary public HTTPS hostname (no scheme). |
| `MCP_PUBLIC_BASE_DOMAIN` | empty | `server.py`, `admin.py`, `registry.py`, `doctor.py` | Optional wildcard base domain (e.g. `mcp.example.com`) enabling `https://<host_alias>.<base_domain>/mcp` subdomain routing. |
| `MCP_TRUST_FORWARDED_HOST` | `0` | `server.py`, `doctor.py` | Set `1` to trust `X-Forwarded-Host` from a loopback reverse proxy for subdomain `host_alias` resolution. |
| `MCP_CLIENT_IP_HEADER` | empty (`X-Forwarded-For`) | `server.py` | Optional trusted proxy client IP header (e.g. `CF-Connecting-IP`) read when TCP peer is loopback. |
| `MCP_CLIENT_TIMEOUT` | `30.0` | `server.py`, `approve_redirect.py` | Socket timeout in seconds for incoming proxy HTTP clients (`>= 0`). |
| `MCP_UPSTREAM_TIMEOUT` | `135.0` | `server.py`, `doctor.py` | Upstream non-SSE response timeout in seconds; keep above `MCP_RPC_TIMEOUT` (default `120`). |
| `MCP_UPSTREAM_SSE_TIMEOUT` | `600.0` | `server.py` | Upstream SSE (`GET /mcp`) read timeout in seconds (minimum `1.0`). |
| `MCP_FORM_MAX_BYTES` | `65536` (64 KiB) | `server.py` | Maximum body size for `/oauth/register`, `/oauth/authorize` POST, `/oauth/token`, and `/internal/oauth/tokens/revoke`. |
| `MCP_TRUSTED_REDIRECT_HOSTS` | `oauth-redirect.googleusercontent.com,gemini.google.com,chatgpt.com` | `server.py`, `approve_latest.py` | Comma-separated exact-match redirect hostnames eligible for one-click cookie approval. |
| `MCP_ACCESS_TTL` | `2592000` (30d) | `server.py` | Access token lifetime in seconds (minimum `60`). |
| `MCP_REFRESH_TTL` | `0` (non-expiring) | `server.py` | Refresh token lifetime in seconds (`0` = non-expiring). |
| `MCP_REFRESH_ROTATE` | `0` | `server.py` | Set `1` to rotate refresh tokens on each use. |
| `MCP_OWNER_COOKIE_TTL` | `2592000` (30d) | `server.py` | Signed `mcp_owner` browser approval cookie lifetime in seconds (minimum `60`). |
| `MCP_MAX_PENDING_REQUESTS` | `100` | `server.py` | Maximum pending `/oauth/authorize` approval records retained in `store.json` (minimum `10`). |
| `MCP_AUTH_FAIL_WINDOW` | `300` | `server.py` | Sliding window in seconds for per-source `owner_code` failure rate limiting (minimum `1`). |
| `MCP_AUTH_FAIL_MAX` | `5` | `server.py` | Maximum failed `owner_code` attempts per source IP within `MCP_AUTH_FAIL_WINDOW` (minimum `1`). |
| `MCP_AUTH_FAIL_DELAY` | `0.0` | `server.py` | Optional delay in seconds added after failed `owner_code` attempts (`>= 0`). |
| `MCP_AUTHORIZE_MAX_QUERY_LEN` | `16384` | `server.py` | Maximum raw query-string length accepted by `GET /oauth/authorize` before rejecting with `400 invalid_request` (minimum `1024`). |
| `MCP_AUTHORIZE_MAX_STATE_LEN` | `4096` | `server.py` | Maximum OAuth `state` parameter length accepted by `GET /oauth/authorize` (minimum `64`); Gemini Web sends ~1.2 KiB opaque states. |
| `MCP_DCR_WINDOW` | `3600` | `server.py` | Sliding window in seconds for Dynamic Client Registration rate limiting (minimum `1`). |
| `MCP_DCR_MAX_PER_WINDOW` | `30` | `server.py` | Maximum `/oauth/register` calls per source IP within `MCP_DCR_WINDOW` (minimum `1`). |
| `MCP_DCR_GLOBAL_MAX_PER_WINDOW` | `max(MCP_DCR_MAX_PER_WINDOW * 4, 120)` | `server.py` | Global `/oauth/register` cap across all sources within `MCP_DCR_WINDOW` (minimum `1`). |
| `MCP_DCR_MAX_CLIENTS` | `200` | `server.py` | Maximum stored DCR clients in `store.json` (oldest inactive clients evicted first). |
| `MCP_DCR_MAX_REDIRECT_URIS` | `10` | `server.py` | Maximum `redirect_uris` allowed per DCR client registration (minimum `1`). |
| `MCP_DCR_MAX_REDIRECT_URI_LEN` | `2048` | `server.py` | Maximum character length of each `redirect_uri` in DCR (minimum `64`). |
| `MCP_MAX_ACCESS_PER_CLIENT` | `5` | `server.py` | Maximum active access tokens retained per client before evicting oldest (minimum `1`). |
| `MCP_MAX_REFRESH_PER_CLIENT` | `5` | `server.py` | Maximum active refresh tokens retained per client before evicting oldest (minimum `1`). |

### Local Admin GUI & Local Helpers (`src/admin.py`, `src/approve_latest.py`)

| Variable | Default | Component(s) | Description |
| --- | --- | --- | --- |
| `MCP_ADMIN_HOST` | `127.0.0.1` | `admin.py`, `doctor.py` | Local Admin GUI bind address (strictly loopback-only; non-loopback is always rejected). |
| `MCP_ADMIN_PORT` | `8030` | `admin.py`, `doctor.py` | Local Admin GUI HTTP port (`1`–`65535`). |
| `MCP_PROXY_LOG` | auto-detected (`journalctl`, `~/Library/Logs/mcp-auth-proxy.log`, or `<conf_dir>/proxy.log`) | `approve_latest.py` | Explicit path to the proxy log file read by `approve_latest.py`. |
| `MCP_PROXY_UNIT` | `gemini-web-mcp-proxy` | `approve_latest.py` | Systemd user unit name queried via `journalctl` by `approve_latest.py` on Linux. |

## 8. Troubleshooting

### Verify the tunnel supplies a real client IP
The per-source approval rate limit only works when the proxy can see the public client IP. Trigger a failed approval with a wrong `owner_code`, then read the tail of the proxy log and look for `auth failure source_ip=...`:

- **Windows (PowerShell):** `Get-Content $HOME\.config\mcp-auth-proxy\proxy.log -Tail 20`
- **macOS (bash):** `tail -n 20 ~/Library/Logs/mcp-auth-proxy.log`
- **Linux (bash):** `journalctl --user -u gemini-web-mcp-proxy -n 20 --no-pager`

If `source_ip` is `127.0.0.1` for clients on different networks, the tunnel is not forwarding a client IP. Set `MCP_CLIENT_IP_HEADER` in `<MCP_PROXY_CONF>/env` to the header your tunnel sets (for example `CF-Connecting-IP` for Cloudflare), or configure the tunnel to append the client address to `X-Forwarded-For`.

### Browser autofill or IME breaks `owner_code` entry
You can approve pending requests directly inside the **Local Admin GUI** (`http://127.0.0.1:8030`), or run the local approval helper on the host right after the browser opens `/oauth/authorize`:

**macOS / Linux (bash):**
```bash
python3 src/approve_latest.py
# Or machine-readable JSON:
python3 src/approve_latest.py --json
```

**Windows (PowerShell):**
```powershell
py -3 src\approve_latest.py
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
Run the included 16-step flow test locally:

**macOS / Linux (bash):**
```bash
python3 tests/flow_test.py http://127.0.0.1:8020
```

**Windows (PowerShell):**
```powershell
py -3 tests\flow_test.py http://127.0.0.1:8020
```
