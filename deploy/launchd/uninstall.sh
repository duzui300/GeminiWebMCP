#!/usr/bin/env bash
set -euo pipefail

UID_NUM="$(id -u)"
AGENT_DIR="$HOME/Library/LaunchAgents"

for label in com.mcp.auth-proxy com.mcp.desktop-commander-bridge; do
  plist="${AGENT_DIR}/${label}.plist"
  if [ -f "$plist" ]; then
    launchctl bootout "gui/${UID_NUM}" "$plist" 2>/dev/null || true
    rm -f "$plist"
    echo "Removed $label"
  fi
done
