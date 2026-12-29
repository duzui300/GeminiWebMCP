# AI Agent Setup & Upgrade Runbook

Use this runbook when an AI coding agent (Claude Code, Gemini CLI, Codex, or Desktop Commander) is asked to install, upgrade, or verify GeminiWebMCP on a user's machine. See also root [AGENTS.md](../AGENTS.md) for the consolidated HTTP / JSON-RPC / Admin API contracts.

## Hard Safety Rules

1. **Never print secret contents**: Never read or echo `owner_code`, `master_bearer`, `cookie_secret`, `bridge_token`, `store.json`, or secret-bearing per-server `env` values in `mcp_servers.json` into chat output. Tell the user the file path so they can view or copy `owner_code` directly.
2. **Never expose port `8010` or port `8030`**: Only `127.0.0.1:8020` (`src/server.py`) may be connected to Tailscale Funnel, Cloudflare Tunnel, Caddy, Nginx, or any reverse proxy. Both the MCP bridge (`127.0.0.1:8010`) and the Local Admin GUI (`127.0.0.1:8030`) must remain strictly loopback-only.
3. **Do not kill your own active MCP session**: If you are executing over an active GeminiWebMCP connection on ports `8010`/`8020`/`8030`, do **not** run `Stop-ScheduledTask`, `install-tasks.ps1` (without `-NoStart`), `./deploy/launchd/install.sh` (without `--no-start`), or `./deploy/systemd/install.sh` (without `--no-start`) mid-session. Test on isolated ports (for example `18010`/`18020`/`18030` with a temporary `MCP_PROXY_CONF`) and hand the user a cutover command to run locally.

## Fresh Installation Steps

1. Check prerequisites:
   - `python3 --version` (or `python --version` on Windows) >= 3.9
   - `node --version` >= 20 and `npx --version` (optional if all configured MCP servers in `mcp_servers.json` or `MCP_CHILD_CMD` are non-Node)
   - Public HTTPS hostname from `tailscale status --json` (or user-provided Cloudflare / reverse-proxy domain)
2. Run the platform installer (all three installers deploy Bridge `8010`, OAuth Proxy `8020`, and Local Admin GUI `8030`, while preserving existing `mcp_servers.json` and custom keys in `<MCP_PROXY_CONF>/env`):
   - **Windows**: `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\deploy\windows\install-tasks.ps1 -PublicHost <host>` (optional: `-NoStart`, `-SkipAcl`)
   - **macOS**: `./deploy/launchd/install.sh <host>` (optional: `--no-start`, `--conf-dir <path>`, `--help`)
   - **Linux**: `./deploy/systemd/install.sh <host>` (optional: `--no-start`, `--conf-dir <path>`, `--bridge-port <port>`, `--proxy-port <port>`, `--admin-port <port>`, `--child-cmd <cmd>`, `--help`)
3. Verify config and local health across all three services:
   - Read-only config checks:
     - `python3 src/bridge.py --check-config --json`
     - `python3 src/server.py --check-config --json`
     - `python3 src/admin.py --check-config --json`
   - Live loopback probes:
     - `GET http://127.0.0.1:8010/healthz` returns JSON with `"ok": true`
     - `GET http://127.0.0.1:8020/healthz` returns `ok` (and `GET /health` returns JSON with enabled servers)
     - `GET http://127.0.0.1:8030/api/health` returns JSON with `"ok": true` (and `GET /api/auth/session` returns `{"authenticated": false}`)
   - Built-in secret-safe diagnostics:
     - `python3 src/doctor.py --json` (or `python3 src/doctor.py --local-only --json` before the public HTTPS tunnel is configured)
4. Run verification:
   - Unit, modularity & doc-contract suite: `python -m unittest discover -s tests -p "test_*.py" -v`
   - Static typing & typing-coverage gates: `mypy src/` and `python -m unittest tests/test_typing_coverage.py -v`
   - Admin GUI JS syntax & unit tests: `node --input-type=module --check < src/admin_static/app.js`, `for f in src/admin_static/js/*.js; do node --input-type=module --check < "$f"; done`, and `node --test tests/js/*.test.mjs`
   - E2E flow: `python3 tests/flow_test.py http://127.0.0.1:8020`
5. Ensure the HTTPS tunnel forwards **only** to `http://127.0.0.1:8020` (for Tailscale: `tailscale funnel --bg http://127.0.0.1:8020`).
6. Report the MCP URL (`https://<host>/mcp`), the Local Admin GUI URL (`http://127.0.0.1:8030`), and the path to `owner_code` (`~/.config/mcp-auth-proxy/owner_code`) without printing any secret values.
   - For Gemini Web with multiple MCP servers, guide the user to aggregated `/mcp`, a virtual bundle `/mcp/<bundle>`, or distinct `host_alias` subdomains (`https://<alias>.<base_domain>/mcp`) rather than registering multiple same-host `/mcp/<id>` connectors (see [docs/SETUP.md](SETUP.md)).

## Safe Isolated-Port Verification (When Running Over Live MCP)

When modifying `src/bridge.py`, `src/server.py`, `src/admin.py`, `src/registry.py`, or `deploy/windows/run-service.pyw` while connected through the live service:

1. Run `python -m unittest discover -s tests -p "test_*.py" -v`.
2. Start a temporary copy on isolated ports `18010`, `18020`, and `18030` pointing at a temporary `MCP_PROXY_CONF` / `MCP_CONF_DIR` directory.
3. Verify `http://127.0.0.1:18010/healthz`, `http://127.0.0.1:18020/healthz`, and `http://127.0.0.1:18030/api/health`.
4. Run `MCP_PROXY_CONF=<temp_conf> MCP_UPSTREAM_PORT=18010 python3 tests/flow_test.py http://127.0.0.1:18020`.
5. Stop the temporary processes and delete the temporary directory.
6. Provide the user a one-command local cutover script (re-running the platform installer) to deploy into `~/services/mcp-auth-proxy` and restart the services cleanly.
