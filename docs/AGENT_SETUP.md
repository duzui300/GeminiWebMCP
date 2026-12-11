# AI Agent Setup & Upgrade Runbook

Use this runbook when an AI coding agent (Claude Code, Gemini CLI, Codex, or Desktop Commander) is asked to install, upgrade, or verify GeminiWebMCP on a user's machine.

## Hard Safety Rules

1. **Never print secret contents**: Never read or echo `owner_code`, `master_bearer`, `cookie_secret`, or `store.json` into chat output. Tell the user the file path so they can view or copy `owner_code` directly.
2. **Never expose port `8010`**: Only `127.0.0.1:8020` (`server.py`) may be connected to Tailscale Funnel, Cloudflare Tunnel, or any reverse proxy.
3. **Do not kill your own active MCP session**: If you are executing over an active GeminiWebMCP connection on ports `8010`/`8020`, do **not** run `Stop-ScheduledTask`, `install-tasks.ps1` (without `-NoStart`), or `systemctl --user restart` mid-session. Test on isolated ports (for example `18010`/`18020` with a temporary `MCP_PROXY_CONF`) and hand the user a cutover command to run locally.

## Fresh Installation Steps

1. Check prerequisites:
   - `python3 --version` (or `python --version` on Windows) >= 3.9
   - `node --version` >= 20 and `npx --version`
   - Public HTTPS hostname from `tailscale status --json` (or user-provided Cloudflare domain)
2. Run the platform installer:
   - **Windows**: `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\deploy\windows\install-tasks.ps1 -PublicHost <host>`
   - **macOS**: `./deploy/launchd/install.sh <host>`
   - **Linux**: Copy `src/bridge.py`, `src/server.py`, and `deploy/systemd/*.service` per [docs/SETUP.md](SETUP.md), set `MCP_PUBLIC_HOST`, and enable both user units.
3. Verify local health:
   - `GET http://127.0.0.1:8010/healthz` returns JSON with `"ok": true`
   - `GET http://127.0.0.1:8020/healthz` returns `ok`
4. Run verification:
   - Unit suite: `python -m unittest discover -s tests -p "test_*.py" -v`
   - E2E flow: `python tests/flow_test.py http://127.0.0.1:8020`
5. Ensure the HTTPS tunnel forwards to `http://127.0.0.1:8020` (for Tailscale: `tailscale funnel --bg http://127.0.0.1:8020`).
6. Report the MCP URL (`https://<host>/mcp`) and the path to `owner_code` (`~/.config/mcp-auth-proxy/owner_code`) without printing its value.

## Safe Isolated-Port Verification (When Running Over Live MCP)

When modifying `src/bridge.py`, `src/server.py`, or `deploy/windows/run-service.pyw` while connected through the live service:

1. Run `python -m unittest discover -s tests -p "test_*.py" -v`.
2. Start a temporary copy on ports `18010` and `18020` pointing at a temporary `MCP_PROXY_CONF` directory.
3. Run `MCP_PROXY_CONF=<temp_conf> MCP_UPSTREAM_PORT=18010 python tests/flow_test.py http://127.0.0.1:18020`.
4. Stop the temporary processes and delete the temporary directory.
5. Provide the user a one-command local cutover script to deploy into `~/services/mcp-auth-proxy` and restart the tasks cleanly.
