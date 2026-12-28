#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat >&2 <<EOF
Usage: $0 [options] <public-host>

Install or upgrade GeminiWebMCP systemd user services (bridge, proxy, and local admin GUI).
Preserves existing <conf-dir>/mcp_servers.json and merges custom overrides in <conf-dir>/env.

Options:
  --no-start             Install files and unit definitions without calling systemctl
  --conf-dir <path>      Config directory (default: ~/.config/mcp-auth-proxy)
  --bridge-port <port>   Bridge localhost port (default: 8010, or existing env value)
  --proxy-port <port>    Proxy localhost port (default: 8020, or existing env value)
  --admin-port <port>    Admin GUI localhost port (default: 8030, or existing env value)
  --child-cmd <cmd>      Custom stdio MCP command (sets MCP_CHILD_CMD in env)
  -h, --help             Show this help message

Example:
  $0 my-linux.tailnet-name.ts.net
EOF
}

NO_START=0
CONF_DIR_ARG=""
BRIDGE_PORT_ARG=""
PROXY_PORT_ARG=""
ADMIN_PORT_ARG=""
CHILD_CMD_ARG=""
CHILD_CMD_SET=0
PUBLIC_HOST_RAW=""

while [ $# -gt 0 ]; do
  case "$1" in
    --no-start)
      NO_START=1
      shift
      ;;
    --conf-dir)
      [ $# -ge 2 ] || { echo "Error: --conf-dir requires a value." >&2; exit 1; }
      CONF_DIR_ARG="$2"
      shift 2
      ;;
    --bridge-port)
      [ $# -ge 2 ] || { echo "Error: --bridge-port requires a value." >&2; exit 1; }
      BRIDGE_PORT_ARG="$2"
      shift 2
      ;;
    --proxy-port)
      [ $# -ge 2 ] || { echo "Error: --proxy-port requires a value." >&2; exit 1; }
      PROXY_PORT_ARG="$2"
      shift 2
      ;;
    --admin-port)
      [ $# -ge 2 ] || { echo "Error: --admin-port requires a value." >&2; exit 1; }
      ADMIN_PORT_ARG="$2"
      shift 2
      ;;
    --child-cmd)
      [ $# -ge 2 ] || { echo "Error: --child-cmd requires a value." >&2; exit 1; }
      CHILD_CMD_ARG="$2"
      CHILD_CMD_SET=1
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    -*)
      echo "Error: unknown option '$1'." >&2
      usage
      exit 1
      ;;
    *)
      if [ -n "$PUBLIC_HOST_RAW" ]; then
        echo "Error: unexpected extra argument '$1'." >&2
        usage
        exit 1
      fi
      PUBLIC_HOST_RAW="$1"
      shift
      ;;
  esac
done

PUBLIC_HOST="$(printf '%s' "$PUBLIC_HOST_RAW" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
if [ -z "$PUBLIC_HOST" ]; then
  echo "Error: <public-host> is required and cannot be empty." >&2
  usage
  exit 1
fi
case "$PUBLIC_HOST" in
  http://* | https://* | HTTP://* | HTTPS://*)
    echo "Error: <public-host> must be a hostname without http:// or https:// scheme (got '$PUBLIC_HOST')." >&2
    exit 1
    ;;
esac
if printf '%s' "$PUBLIC_HOST" | grep -q '[[:space:]/]'; then
  echo "Error: <public-host> must not contain whitespace or '/' (got '$PUBLIC_HOST')." >&2
  exit 1
fi

validate_port() {
  local label="$1"
  local val="$2"
  if [ -z "$val" ]; then
    return 0
  fi
  if ! printf '%s' "$val" | grep -Eq '^[0-9]+$' || [ "$val" -lt 1 ] || [ "$val" -gt 65535 ]; then
    echo "Error: ${label} must be an integer between 1 and 65535 (got '${val}')." >&2
    exit 1
  fi
}

validate_port "--bridge-port" "$BRIDGE_PORT_ARG"
validate_port "--proxy-port" "$PROXY_PORT_ARG"
validate_port "--admin-port" "$ADMIN_PORT_ARG"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"

# 1. Verify Python 3.9+
PYTHON_BIN="$(command -v python3 || true)"
if [ -z "$PYTHON_BIN" ]; then
  echo "Error: python3 not found in PATH. Install Python 3.9+ first." >&2
  exit 1
fi
if ! "$PYTHON_BIN" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 1)'; then
  PY_VER="$("$PYTHON_BIN" -c 'import sys; print(".".join(map(str, sys.version_info[:3])))' 2>/dev/null || echo "unknown")"
  echo "Error: Python 3.9+ is required (found ${PY_VER} at ${PYTHON_BIN})." >&2
  exit 1
fi

DEFAULT_CONF_DIR="$HOME/.config/mcp-auth-proxy"
CONF_DIR="${CONF_DIR_ARG:-${MCP_PROXY_CONF:-$DEFAULT_CONF_DIR}}"
CONF_DIR="$("$PYTHON_BIN" - "$CONF_DIR" <<'PY'
import os
import sys

raw = sys.argv[1]
if "\n" in raw or "\r" in raw:
    sys.stderr.write("Error: --conf-dir must not contain newline characters.\n")
    raise SystemExit(1)
print(os.path.abspath(os.path.expanduser(raw)), end="")
PY
)"
SERVICE_DIR="$HOME/services/mcp-auth-proxy"
UNIT_DIR="$HOME/.config/systemd/user"
ENV_FILE="$CONF_DIR/env"
REGISTRY_FILE="$CONF_DIR/mcp_servers.json"

# 2. Auto-detect Node 20+/npx (PATH, Homebrew, nvm, fnm, volta)
check_node_version() {
  local node_bin="$1"
  local npx_bin="$2"
  if [ -z "$node_bin" ] || [ ! -x "$node_bin" ] || [ -z "$npx_bin" ] || [ ! -x "$npx_bin" ]; then
    return 1
  fi
  local ver major
  ver="$("$node_bin" -v 2>/dev/null || true)"
  major="$(printf '%s' "$ver" | sed -n 's/^v\([0-9][0-9]*\).*/\1/p')"
  if [ -z "$major" ] || [ "$major" -lt 20 ]; then
    return 2
  fi
  return 0
}

list_versioned_node_bins() {
  local base_dir="$1"
  local rel_bin="$2"
  [ -d "$base_dir" ] || return 0
  "$PYTHON_BIN" - "$base_dir" "$rel_bin" <<'PY'
import os
import re
import sys

base_dir, rel_bin = sys.argv[1], sys.argv[2]

def semver_key(name):
    m = re.match(r'^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?', name)
    if m:
        nums = tuple(int(g) if g is not None else 0 for g in m.groups())
        return (1, nums, name)
    return (0, (0, 0, 0), name)

try:
    entries = os.listdir(base_dir)
except OSError:
    entries = []

for name in sorted(entries, key=semver_key, reverse=True):
    bin_dir = os.path.join(base_dir, name, rel_bin)
    npx_path = os.path.join(bin_dir, "npx")
    if os.path.isfile(npx_path) and os.access(npx_path, os.X_OK):
        print(bin_dir)
PY
}

detect_node_dir() {
  local candidates=()
  local npx_in_path
  npx_in_path="$(command -v npx || true)"
  if [ -n "$npx_in_path" ] && [ -x "$npx_in_path" ]; then
    candidates+=("$(dirname "$npx_in_path")")
  fi

  local std_dir
  for std_dir in /home/linuxbrew/.linuxbrew/bin /opt/homebrew/bin /usr/local/bin; do
    [ -x "$std_dir/npx" ] && candidates+=("$std_dir")
  done

  local nvm_root="${NVM_DIR:-$HOME/.nvm}"
  if [ -d "$nvm_root/versions/node" ]; then
    while IFS= read -r d; do
      [ -n "$d" ] && candidates+=("$d")
    done < <(list_versioned_node_bins "$nvm_root/versions/node" "bin")
  fi

  local fnm_roots=("${FNM_DIR:-$HOME/.local/share/fnm}" "$HOME/.fnm")
  local fnm_root
  for fnm_root in "${fnm_roots[@]}"; do
    if [ -d "$fnm_root/node-versions" ]; then
      while IFS= read -r d; do
        [ -n "$d" ] && candidates+=("$d")
      done < <(list_versioned_node_bins "$fnm_root/node-versions" "installation/bin")
    fi
  done

  local volta_bin="${VOLTA_HOME:-$HOME/.volta}/bin"
  if [ -x "$volta_bin/npx" ]; then
    candidates+=("$volta_bin")
  fi

  local dir
  for dir in "${candidates[@]}"; do
    if check_node_version "${dir}/node" "${dir}/npx"; then
      printf '%s' "$dir"
      return 0
    fi
  done

  if [ ${#candidates[@]} -gt 0 ]; then
    printf '%s' "${candidates[0]}"
    return 0
  fi
  return 1
}

NODE_DIR="$(detect_node_dir || true)"
if [ -n "$NODE_DIR" ]; then
  SERVICE_PATH="${NODE_DIR}:/usr/local/bin:/usr/bin:/bin"
  NODE_BIN="${NODE_DIR}/node"
  NPX_BIN="${NODE_DIR}/npx"
else
  SERVICE_PATH="/usr/local/bin:/usr/bin:/bin"
  NODE_BIN="$(command -v node || true)"
  NPX_BIN="$(command -v npx || true)"
fi

# Determine whether Node 20+ / npx is required based on MCP_CHILD_CMD and mcp_servers.json
EFFECTIVE_CHILD_CMD=""
if [ "$CHILD_CMD_SET" -eq 1 ]; then
  EFFECTIVE_CHILD_CMD="$CHILD_CMD_ARG"
elif [ -n "${MCP_CHILD_CMD:-}" ]; then
  EFFECTIVE_CHILD_CMD="$MCP_CHILD_CMD"
elif [ -f "$ENV_FILE" ]; then
  EFFECTIVE_CHILD_CMD="$("$PYTHON_BIN" - "$ENV_FILE" <<'PY'
import re
import sys

def read_key(path, target):
    val = ""
    try:
        with open(path, "r", encoding="utf-8") as fh:
            for raw in fh:
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                if line.startswith("export "):
                    line = line[7:].lstrip()
                if "=" not in line:
                    continue
                k, v = line.split("=", 1)
                k = k.strip()
                v = v.strip()
                if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
                    quote = v[0]
                    v = v[1:-1]
                    if quote == '"':
                        v = re.sub(r'\\(["\\])', r'\1', v)
                if k == target:
                    val = v
    except OSError:
        pass
    return val

print(read_key(sys.argv[1], "MCP_CHILD_CMD"))
PY
)"
fi

NODE_REQUIREMENT="$("$PYTHON_BIN" - "$EFFECTIVE_CHILD_CMD" "$REGISTRY_FILE" <<'PY'
import json
import os
import shlex
import sys

child_cmd = (sys.argv[1] or "").strip()
reg_path = sys.argv[2]

def is_node_cmd(cmd):
    if not cmd:
        return False
    base = os.path.basename(cmd.strip()).lower()
    return base in ("node", "node.exe", "npx", "npx.cmd", "npm", "npm.cmd")

if child_cmd:
    try:
        parts = shlex.split(child_cmd)
    except ValueError:
        parts = child_cmd.split()
    first = parts[0] if parts else ""
    if first and not is_node_cmd(first):
        print("skip_child_cmd")
        raise SystemExit(0)

if os.path.isfile(reg_path):
    try:
        with open(reg_path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        servers = data.get("servers") if isinstance(data, dict) else None
        if isinstance(servers, dict) and servers:
            enabled = [
                spec for spec in servers.values()
                if isinstance(spec, dict) and spec.get("enabled", True)
            ]
            if enabled and not any(is_node_cmd(str(s.get("command", ""))) for s in enabled):
                print("skip_registry")
                raise SystemExit(0)
        print("warn_registry")
        raise SystemExit(0)
    except Exception:
        print("warn_registry")
        raise SystemExit(0)

print("require")
PY
)"

if [ "$NODE_REQUIREMENT" = "require" ] || [ "$NODE_REQUIREMENT" = "warn_registry" ]; then
  node_rc=0
  check_node_version "$NODE_BIN" "$NPX_BIN" || node_rc=$?
  if [ "$node_rc" -ne 0 ]; then
    if [ "$node_rc" -eq 1 ]; then
      msg="Node.js 20+ and npx were not found in PATH, Homebrew, nvm, fnm, or volta."
    else
      found_v="$("$NODE_BIN" -v 2>/dev/null || echo "unknown")"
      msg="Node.js 20+ is required for Desktop Commander (found ${found_v} at ${NODE_BIN})."
    fi
    if [ "$NODE_REQUIREMENT" = "warn_registry" ]; then
      echo "Warning: ${msg} Continuing because ${REGISTRY_FILE} exists." >&2
    else
      echo "Error: ${msg} Install Node.js 20+, or pass --child-cmd (or set MCP_CHILD_CMD) for a non-Node MCP server." >&2
      exit 1
    fi
  fi
fi

# 3. Create directories and copy runtime files
mkdir -p "$SERVICE_DIR" "$CONF_DIR" "$UNIT_DIR"
chmod 700 "$CONF_DIR"

"$PYTHON_BIN" - "$REPO_DIR/src" "$SERVICE_DIR" <<'PY'
import os
import shutil
import sys
from pathlib import Path

src_root = Path(sys.argv[1]).resolve()
dst_root = Path(sys.argv[2]).resolve()

if not src_root.is_dir():
    raise SystemExit(f"Error: source directory not found: {src_root}")
if src_root == dst_root:
    raise SystemExit("Error: source and destination directories must differ.")

dst_root.mkdir(parents=True, exist_ok=True)

def is_ignored_name(name):
    lower = name.lower()
    return name == "__pycache__" or lower.endswith((".pyc", ".pyo"))

desired_dirs = set()
desired_files = set()

for dirpath, dirnames, filenames in os.walk(src_root):
    dirnames[:] = [d for d in dirnames if d != "__pycache__"]
    rel_dir = Path(dirpath).relative_to(src_root)
    if rel_dir != Path("."):
        desired_dirs.add(rel_dir)
    for fname in filenames:
        if is_ignored_name(fname):
            continue
        desired_files.add(rel_dir / fname)

for dirpath, dirnames, filenames in os.walk(dst_root, topdown=False):
    cur_dir = Path(dirpath)
    rel_dir = cur_dir.relative_to(dst_root)
    for fname in filenames:
        rel_file = rel_dir / fname
        if is_ignored_name(fname) or rel_file not in desired_files:
            (cur_dir / fname).unlink()
    for dname in dirnames:
        rel_sub = rel_dir / dname
        sub_path = cur_dir / dname
        if dname == "__pycache__" or rel_sub not in desired_dirs:
            if sub_path.is_symlink() or sub_path.is_file():
                sub_path.unlink()
            elif sub_path.is_dir():
                shutil.rmtree(sub_path)

for rel_dir in sorted(desired_dirs):
    target_dir = dst_root / rel_dir
    if target_dir.exists() and not target_dir.is_dir():
        target_dir.unlink()
    target_dir.mkdir(parents=True, exist_ok=True)

for rel_file in sorted(desired_files):
    src_file = src_root / rel_file
    dst_file = dst_root / rel_file
    if dst_file.is_dir() and not dst_file.is_symlink():
        shutil.rmtree(dst_file)
    dst_file.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src_file, dst_file)
PY

if [ -f "$REGISTRY_FILE" ]; then
  echo "Preserving existing multi-MCP registry: ${REGISTRY_FILE}"
fi

# 4. Safely merge/update <CONF_DIR>/env (mode 0600) without sourcing it
"$PYTHON_BIN" - "$ENV_FILE" "$PUBLIC_HOST" "$CONF_DIR" "$BRIDGE_PORT_ARG" "$PROXY_PORT_ARG" "$ADMIN_PORT_ARG" "$CHILD_CMD_SET" "$CHILD_CMD_ARG" "${MCP_CHILD_CMD:-}" <<'PY'
import os
import sys

(
    env_path,
    public_host,
    conf_dir,
    bridge_port,
    proxy_port,
    admin_port,
    child_cmd_set,
    child_cmd_arg,
    child_cmd_env,
) = sys.argv[1:10]

updates = {
    "MCP_PUBLIC_HOST": public_host,
    "MCP_PROXY_CONF": conf_dir,
}
if bridge_port:
    updates["MCP_BRIDGE_PORT"] = bridge_port
    updates["MCP_UPSTREAM_PORT"] = bridge_port
if proxy_port:
    updates["MCP_PROXY_PORT"] = proxy_port
if admin_port:
    updates["MCP_ADMIN_PORT"] = admin_port
if child_cmd_set == "1":
    updates["MCP_CHILD_CMD"] = child_cmd_arg
elif child_cmd_env.strip():
    updates["MCP_CHILD_CMD"] = child_cmd_env.strip()

def format_value(val):
    if val == "" or any(ch.isspace() or ch in '#"\'\\$' for ch in val):
        escaped = val.replace("\\", "\\\\").replace('"', '\\"')
        return f'"{escaped}"'
    return val

existing_lines = []
if os.path.isfile(env_path):
    with open(env_path, "r", encoding="utf-8") as fh:
        existing_lines = fh.read().splitlines()

seen = set()
out_lines = []
for raw in existing_lines:
    stripped = raw.strip()
    if not stripped or stripped.startswith("#"):
        out_lines.append(raw)
        continue
    candidate = stripped[7:].lstrip() if stripped.startswith("export ") else stripped
    if "=" in candidate:
        key, _ = candidate.split("=", 1)
        key = key.strip()
        if key in updates:
            if key not in seen:
                out_lines.append(f"{key}={format_value(updates[key])}")
                seen.add(key)
            continue
    out_lines.append(raw)

if not existing_lines:
    out_lines.append("# GeminiWebMCP service environment overrides (managed safely across upgrades)")
for key, val in updates.items():
    if key not in seen:
        out_lines.append(f"{key}={format_value(val)}")

content = "\n".join(out_lines) + "\n"
tmp_path = f"{env_path}.tmp.{os.getpid()}"
fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
try:
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(content)
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(tmp_path, 0o600)
    os.replace(tmp_path, env_path)
    os.chmod(env_path, 0o600)
finally:
    if os.path.exists(tmp_path):
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
PY

# Read effective ports from env file for health checks and summary
read -r EFF_BRIDGE_PORT EFF_PROXY_PORT EFF_ADMIN_PORT < <("$PYTHON_BIN" - "$ENV_FILE" <<'PY'
import re
import sys

vals = {}
try:
    with open(sys.argv[1], "r", encoding="utf-8") as fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("export "):
                line = line[7:].lstrip()
            if "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.strip()
            v = v.strip()
            if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
                quote = v[0]
                v = v[1:-1]
                if quote == '"':
                    v = re.sub(r'\\(["\\])', r'\1', v)
            vals[k] = v
except OSError:
    pass

print(
    vals.get("MCP_BRIDGE_PORT") or "8010",
    vals.get("MCP_PROXY_PORT") or "8020",
    vals.get("MCP_ADMIN_PORT") or "8030",
)
PY
)

# 5. Generate systemd user unit files (with newline validation, specifier escaping, and quoting)
BRIDGE_UNIT="$UNIT_DIR/gemini-web-mcp-bridge.service"
PROXY_UNIT="$UNIT_DIR/gemini-web-mcp-proxy.service"
ADMIN_UNIT="$UNIT_DIR/gemini-web-mcp-admin.service"

"$PYTHON_BIN" - \
  "$CONF_DIR" "$DEFAULT_CONF_DIR" "$SERVICE_PATH" "$PYTHON_BIN" "$PUBLIC_HOST" \
  "$EFF_BRIDGE_PORT" "$EFF_PROXY_PORT" "$EFF_ADMIN_PORT" \
  "$BRIDGE_UNIT" "$PROXY_UNIT" "$ADMIN_UNIT" <<'PY'
import os
import sys

(
    conf_dir,
    default_conf_dir,
    service_path,
    python_bin,
    public_host,
    eff_bridge_port,
    eff_proxy_port,
    eff_admin_port,
    bridge_unit,
    proxy_unit,
    admin_unit,
) = sys.argv[1:12]

def reject_newlines(label, val):
    if "\n" in val or "\r" in val:
        raise SystemExit(f"Error: {label} must not contain newline characters.")

reject_newlines("--conf-dir", conf_dir)
reject_newlines("PATH", service_path)
reject_newlines("python3 path", python_bin)
reject_newlines("public-host", public_host)

def esc_specifier(val):
    return val.replace("%", "%%")

def quote_systemd(val, *, escape_percent=True):
    s = esc_specifier(val) if escape_percent else val
    s = s.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{s}"'

is_default_conf = (
    os.path.abspath(os.path.expanduser(conf_dir))
    == os.path.abspath(os.path.expanduser(default_conf_dir))
)
if is_default_conf:
    conf_dir_unit = "%h/.config/mcp-auth-proxy"
    conf_dir_env_quoted = quote_systemd(conf_dir_unit, escape_percent=False)
else:
    conf_dir_unit = esc_specifier(conf_dir)
    conf_dir_env_quoted = quote_systemd(conf_dir, escape_percent=True)

env_path_line = f"Environment={quote_systemd(f'PATH={service_path}', escape_percent=True)}"
env_conf_line = f"Environment={quote_systemd('MCP_PROXY_CONF=' + (conf_dir_unit if is_default_conf else conf_dir), escape_percent=not is_default_conf)}"
env_host_line = f"Environment={quote_systemd(f'MCP_PUBLIC_HOST={public_host}', escape_percent=True)}"
# Keep EnvironmentFile unquoted (systemd rejects quoted EnvironmentFile paths as non-absolute)
env_file_line = f"EnvironmentFile=-{conf_dir_unit}/env"
python_exec = quote_systemd(python_bin, escape_percent=True)

bridge_content = f"""[Unit]
Description=GeminiWebMCP bounded-pool MCP bridge (stdio -> Streamable HTTP, localhost only)
After=network.target

[Service]
Type=simple
UMask=0077
NoNewPrivileges=yes
Environment=PYTHONUNBUFFERED=1
Environment=PYTHONUTF8=1
{env_path_line}
Environment=MCP_BRIDGE_HOST=127.0.0.1
Environment=MCP_BRIDGE_PORT={eff_bridge_port}
{env_conf_line}
Environment=MCP_CHILD_POOL_SIZE=8
Environment=MCP_CHILD_IDLE_TTL=300
{env_file_line}
ExecStart={python_exec} "%h/services/mcp-auth-proxy/bridge.py"
Restart=on-failure
RestartSec=3

[Install]
WantedBy=default.target
"""

proxy_content = f"""[Unit]
Description=GeminiWebMCP OAuth 2.0 auth proxy
After=network.target gemini-web-mcp-bridge.service
Wants=gemini-web-mcp-bridge.service

[Service]
Type=simple
UMask=0077
NoNewPrivileges=yes
Environment=PYTHONUNBUFFERED=1
Environment=PYTHONUTF8=1
Environment=MCP_PROXY_PORT={eff_proxy_port}
Environment=MCP_UPSTREAM_PORT={eff_bridge_port}
{env_conf_line}
{env_host_line}
{env_file_line}
ExecStart={python_exec} "%h/services/mcp-auth-proxy/server.py"
Restart=on-failure
RestartSec=3

[Install]
WantedBy=default.target
"""

admin_content = f"""[Unit]
Description=GeminiWebMCP Local Admin GUI (loopback only)
After=network.target gemini-web-mcp-bridge.service gemini-web-mcp-proxy.service
Wants=gemini-web-mcp-bridge.service gemini-web-mcp-proxy.service

[Service]
Type=simple
UMask=0077
NoNewPrivileges=yes
Environment=PYTHONUNBUFFERED=1
Environment=PYTHONUTF8=1
{env_path_line}
Environment=MCP_ADMIN_HOST=127.0.0.1
Environment=MCP_ADMIN_PORT={eff_admin_port}
Environment=MCP_BRIDGE_PORT={eff_bridge_port}
Environment=MCP_PROXY_PORT={eff_proxy_port}
{env_conf_line}
{env_file_line}
ExecStart={python_exec} "%h/services/mcp-auth-proxy/admin.py"
Restart=on-failure
RestartSec=3

[Install]
WantedBy=default.target
"""

for unit_path, content in (
    (bridge_unit, bridge_content),
    (proxy_unit, proxy_content),
    (admin_unit, admin_content),
):
    with open(unit_path, "w", encoding="utf-8") as fh:
        fh.write(content)
PY

# 6. Reload, enable, restart, and health-check (unless --no-start)
if [ "$NO_START" -eq 0 ]; then
  if ! command -v systemctl >/dev/null 2>&1; then
    echo "Error: systemctl not found. Re-run with --no-start to install unit files only." >&2
    exit 1
  fi

  if ! daemon_err="$(systemctl --user daemon-reload 2>&1)"; then
    echo "Error: 'systemctl --user daemon-reload' failed:" >&2
    echo "  ${daemon_err}" >&2
    echo "" >&2
    echo "Hint: If you are connected over SSH or a headless session without a user D-Bus session:" >&2
    echo "  export XDG_RUNTIME_DIR=\"/run/user/\$(id -u)\"" >&2
    echo "  export DBUS_SESSION_BUS_ADDRESS=\"unix:path=\${XDG_RUNTIME_DIR}/bus\"" >&2
    echo "  sudo loginctl enable-linger \"\$USER\"" >&2
    echo "Then re-run this script, or use --no-start to write unit files only." >&2
    exit 1
  fi

  systemctl --user enable \
    gemini-web-mcp-bridge.service \
    gemini-web-mcp-proxy.service \
    gemini-web-mcp-admin.service

  systemctl --user restart gemini-web-mcp-bridge.service
  systemctl --user restart gemini-web-mcp-proxy.service gemini-web-mcp-admin.service

  if command -v curl >/dev/null 2>&1; then
    bridge_ok=0
    proxy_ok=0
    admin_ok=0
    for _ in $(seq 1 20); do
      if [ "$bridge_ok" -eq 0 ] && curl -fsS "http://127.0.0.1:${EFF_BRIDGE_PORT}/healthz" >/dev/null 2>&1; then
        bridge_ok=1
      fi
      if [ "$proxy_ok" -eq 0 ] && curl -fsS "http://127.0.0.1:${EFF_PROXY_PORT}/healthz" >/dev/null 2>&1; then
        proxy_ok=1
      fi
      if [ "$admin_ok" -eq 0 ] && curl -fsS "http://127.0.0.1:${EFF_ADMIN_PORT}/api/auth/session" >/dev/null 2>&1; then
        admin_ok=1
      fi
      if [ "$bridge_ok" -eq 1 ] && [ "$proxy_ok" -eq 1 ] && [ "$admin_ok" -eq 1 ]; then
        break
      fi
      sleep 0.5
    done
    if [ "$bridge_ok" -ne 1 ] || [ "$proxy_ok" -ne 1 ] || [ "$admin_ok" -ne 1 ]; then
      echo "Warning: Services were started but health checks did not all pass within 10s (bridge=${bridge_ok}, proxy=${proxy_ok}, admin=${admin_ok})." >&2
      echo "Check logs with:" >&2
      echo "  journalctl --user -u gemini-web-mcp-bridge -n 30 --no-pager" >&2
      echo "  journalctl --user -u gemini-web-mcp-proxy -n 30 --no-pager" >&2
      echo "  journalctl --user -u gemini-web-mcp-admin -n 30 --no-pager" >&2
    fi
  fi
fi

if [ "$NO_START" -eq 1 ]; then
  echo "Installed systemd user units (--no-start):"
else
  echo "Installed and started systemd user services:"
fi
echo "  - gemini-web-mcp-bridge.service (127.0.0.1:${EFF_BRIDGE_PORT})"
echo "  - gemini-web-mcp-proxy.service  (127.0.0.1:${EFF_PROXY_PORT}, MCP_PUBLIC_HOST=${PUBLIC_HOST})"
echo "  - gemini-web-mcp-admin.service  (http://127.0.0.1:${EFF_ADMIN_PORT})"
echo "Config & env: ${ENV_FILE}"
echo "Logs: journalctl --user -u gemini-web-mcp-proxy -n 50 --no-pager"

PUBLIC_HOST_DISPLAY="${PUBLIC_HOST:-<your-tailscale-host>}"
OWNER_CODE_FILE="${CONF_DIR}/owner_code"
SNIPPETS_CONF_ARG="$("$PYTHON_BIN" - "$CONF_DIR" "$DEFAULT_CONF_DIR" <<'PY'
import os
import shlex
import sys

conf_dir = os.path.abspath(os.path.expanduser(sys.argv[1]))
default_dir = os.path.abspath(os.path.expanduser(sys.argv[2]))
if conf_dir != default_dir:
    print(f" --conf-dir {shlex.quote(sys.argv[1])}")
PY
)"
echo ""
echo "Next Steps:"
echo "  1. Expose the proxy over HTTPS with Tailscale Funnel:"
echo "       tailscale funnel --bg ${EFF_PROXY_PORT}"
echo "  2. Connect your MCP client to the public endpoint:"
echo "       https://${PUBLIC_HOST_DISPLAY}/mcp"
echo "  3. Open the local Admin GUI to manage servers and OAuth:"
echo "       http://127.0.0.1:${EFF_ADMIN_PORT}"
echo "     Sign in using the owner_code stored in: ${OWNER_CODE_FILE}"
echo "  4. Generate ready-to-paste client configs and smoke tests:"
echo "       ${PYTHON_BIN} \"${SERVICE_DIR}/registry.py\" snippets${SNIPPETS_CONF_ARG}"
