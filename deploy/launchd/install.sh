#!/usr/bin/env bash
set -euo pipefail

if [ $# -lt 1 ]; then
  echo "Usage: $0 <public-host>   (e.g. my-mac.tailnet-name.ts.net)" >&2
  exit 1
fi

PUBLIC_HOST="$(printf '%s' "$1" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
if [ -z "$PUBLIC_HOST" ]; then
  echo "Error: <public-host> cannot be empty." >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"

NPX_BIN="$(command -v npx || true)"
PYTHON_BIN="$(command -v python3 || true)"
if [ -z "$NPX_BIN" ]; then
  echo "Error: npx not found in PATH. Install Node.js first." >&2
  exit 1
fi
if [ -z "$PYTHON_BIN" ]; then
  echo "Error: python3 not found in PATH. Install Python 3.9+ first." >&2
  exit 1
fi

NODE_DIR="$(dirname "$NPX_BIN")"
LAUNCH_PATH="${NODE_DIR}:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
SERVICE_DIR="$HOME/services/mcp-auth-proxy"
CONF_DIR="$HOME/.config/mcp-auth-proxy"
LOG_DIR="$HOME/Library/Logs"
AGENT_DIR="$HOME/Library/LaunchAgents"

mkdir -p "$SERVICE_DIR" "$CONF_DIR" "$LOG_DIR" "$AGENT_DIR"
chmod 700 "$CONF_DIR"
cp "$REPO_DIR/src/bridge.py" "$SERVICE_DIR/bridge.py"
cp "$REPO_DIR/src/server.py" "$SERVICE_DIR/server.py"

BRIDGE_PLIST="$AGENT_DIR/com.mcp.desktop-commander-bridge.plist"
PROXY_PLIST="$AGENT_DIR/com.mcp.auth-proxy.plist"

xml_escape() {
  # Disable Bash 5.2+ patsub_replacement so '&' in replacement strings is literal.
  (
    shopt -u patsub_replacement 2>/dev/null || true
    local s="$1"
    local dq='"'
    local sq="'"
    s="${s//&/&amp;}"
    s="${s//</&lt;}"
    s="${s//>/&gt;}"
    s="${s//$dq/&quot;}"
    s="${s//$sq/&apos;}"
    printf '%s' "$s"
  )
}

PYTHON_BIN_XML="$(xml_escape "$PYTHON_BIN")"
LAUNCH_PATH_XML="$(xml_escape "$LAUNCH_PATH")"
SERVICE_DIR_XML="$(xml_escape "$SERVICE_DIR")"
CONF_DIR_XML="$(xml_escape "$CONF_DIR")"
LOG_DIR_XML="$(xml_escape "$LOG_DIR")"
PUBLIC_HOST_XML="$(xml_escape "$PUBLIC_HOST")"

cat > "$BRIDGE_PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.mcp.desktop-commander-bridge</string>
  <key>ProgramArguments</key>
  <array>
    <string>${PYTHON_BIN_XML}</string>
    <string>${SERVICE_DIR_XML}/bridge.py</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>PATH</key>
    <string>${LAUNCH_PATH_XML}</string>
    <key>PYTHONUNBUFFERED</key>
    <string>1</string>
    <key>PYTHONUTF8</key>
    <string>1</string>
    <key>MCP_BRIDGE_HOST</key>
    <string>127.0.0.1</string>
    <key>MCP_BRIDGE_PORT</key>
    <string>8010</string>
    <key>MCP_PROXY_CONF</key>
    <string>${CONF_DIR_XML}</string>
    <key>MCP_LOG_FILE</key>
    <string>${LOG_DIR_XML}/desktop-commander-bridge.log</string>
    <key>MCP_CHILD_POOL_SIZE</key>
    <string>8</string>
    <key>MCP_CHILD_IDLE_TTL</key>
    <string>300</string>
  </dict>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>${LOG_DIR_XML}/desktop-commander-bridge.log</string>
  <key>StandardErrorPath</key>
  <string>${LOG_DIR_XML}/desktop-commander-bridge.log</string>
</dict>
</plist>
EOF

cat > "$PROXY_PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.mcp.auth-proxy</string>
  <key>ProgramArguments</key>
  <array>
    <string>${PYTHON_BIN_XML}</string>
    <string>${SERVICE_DIR_XML}/server.py</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>PYTHONUNBUFFERED</key>
    <string>1</string>
    <key>PYTHONUTF8</key>
    <string>1</string>
    <key>MCP_PROXY_PORT</key>
    <string>8020</string>
    <key>MCP_UPSTREAM_PORT</key>
    <string>8010</string>
    <key>MCP_PROXY_CONF</key>
    <string>${CONF_DIR_XML}</string>
    <key>MCP_LOG_FILE</key>
    <string>${LOG_DIR_XML}/mcp-auth-proxy.log</string>
    <key>MCP_PUBLIC_HOST</key>
    <string>${PUBLIC_HOST_XML}</string>
  </dict>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>${LOG_DIR_XML}/mcp-auth-proxy.log</string>
  <key>StandardErrorPath</key>
  <string>${LOG_DIR_XML}/mcp-auth-proxy.log</string>
</dict>
</plist>
EOF

UID_NUM="$(id -u)"
launchctl bootout "gui/${UID_NUM}" "$BRIDGE_PLIST" 2>/dev/null || true
launchctl bootout "gui/${UID_NUM}" "$PROXY_PLIST" 2>/dev/null || true
launchctl bootstrap "gui/${UID_NUM}" "$BRIDGE_PLIST"
launchctl bootstrap "gui/${UID_NUM}" "$PROXY_PLIST"

echo "Installed and started LaunchAgents:"
echo "  - com.mcp.desktop-commander-bridge (127.0.0.1:8010)"
echo "  - com.mcp.auth-proxy (127.0.0.1:8020, MCP_PUBLIC_HOST=${PUBLIC_HOST})"
echo "Logs: ${LOG_DIR}/mcp-auth-proxy.log"
