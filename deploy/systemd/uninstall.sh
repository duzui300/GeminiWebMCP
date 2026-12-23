#!/usr/bin/env bash
set -euo pipefail

UNIT_DIR="$HOME/.config/systemd/user"
CONF_DIR="${MCP_PROXY_CONF:-$HOME/.config/mcp-auth-proxy}"
UNITS=(
  "gemini-web-mcp-admin.service"
  "gemini-web-mcp-proxy.service"
  "gemini-web-mcp-bridge.service"
)

HAVE_SYSTEMCTL=0
if command -v systemctl >/dev/null 2>&1; then
  HAVE_SYSTEMCTL=1
fi

for unit in "${UNITS[@]}"; do
  if [ "$HAVE_SYSTEMCTL" -eq 1 ]; then
    systemctl --user stop "$unit" 2>/dev/null || true
    systemctl --user disable "$unit" 2>/dev/null || true
  fi
  unit_path="${UNIT_DIR}/${unit}"
  if [ -f "$unit_path" ]; then
    rm -f "$unit_path"
    echo "Removed ${unit}"
  fi
done

if [ "$HAVE_SYSTEMCTL" -eq 1 ]; then
  if ! systemctl --user daemon-reload 2>/dev/null; then
    echo "Note: Could not run 'systemctl --user daemon-reload' (user D-Bus session may be inactive)." >&2
  fi
fi

echo "Preserved configuration and secrets in ${CONF_DIR} (including env and mcp_servers.json)."
