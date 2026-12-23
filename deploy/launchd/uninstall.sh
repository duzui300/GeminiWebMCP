#!/usr/bin/env bash
set -euo pipefail

UID_NUM="$(id -u)"
AGENT_DIR="$HOME/Library/LaunchAgents"
CONF_DIR="${MCP_PROXY_CONF:-$HOME/.config/mcp-auth-proxy}"

for label in com.mcp.admin-gui com.mcp.auth-proxy com.mcp.desktop-commander-bridge; do
  plist="${AGENT_DIR}/${label}.plist"
  if [ -f "$plist" ]; then
    if command -v launchctl >/dev/null 2>&1; then
      launchctl bootout "gui/${UID_NUM}" "$plist" 2>/dev/null || true
    fi
    rm -f "$plist"
    echo "Removed $label"
  fi
done

echo "Preserved configuration and secrets in ${CONF_DIR} (including env and mcp_servers.json)."
