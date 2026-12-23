#!/usr/bin/env python3
"""Read-only, cross-OS diagnostic CLI ("doctor") for GeminiWebMCP.

Inspects runtime prerequisites, MCP server registry validity, config directory
and secret file hygiene, config parity, loopback-only local service health
(Bridge, Auth Proxy, Local Admin GUI), and optional public HTTPS / Tailscale
Funnel reachability.

Guarantees:
  - Strictly read-only: never creates, modifies, chmods, or deletes files, and
    never mutates running services.
  - Secret-safe: never prints, logs, or includes in JSON output any secret
    values (owner_code, master_bearer, cookie_secret, bridge_token, OAuth
    tokens, or per-server env values).
  - Zero third-party dependencies: Python 3.9+ standard library only.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import math
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

# Ensure sibling modules in src/ (e.g. registry.py) are importable when run as a script.
_SRC_DIR = os.path.dirname(os.path.abspath(__file__))
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

try:
    import registry as mcp_registry  # noqa: E402
except ImportError:
    try:
        from . import registry as mcp_registry  # type: ignore[no-redef]
    except ImportError:
        mcp_registry = None  # type: ignore[assignment]

DEFAULT_CONF_DIR = "~/.config/mcp-auth-proxy"
DEFAULT_BRIDGE_HOST = "127.0.0.1"
DEFAULT_BRIDGE_PORT = 8010
DEFAULT_BRIDGE_PATH = "/mcp"
DEFAULT_PROXY_HOST = "127.0.0.1"
DEFAULT_PROXY_PORT = 8020
DEFAULT_UPSTREAM_HOST = "127.0.0.1"
DEFAULT_UPSTREAM_PORT = 8010
DEFAULT_UPSTREAM_PATH = "/mcp"
DEFAULT_ADMIN_HOST = "127.0.0.1"
DEFAULT_ADMIN_PORT = 8030
DEFAULT_RPC_TIMEOUT = 120.0
DEFAULT_UPSTREAM_TIMEOUT = 135.0
PLACEHOLDER_PUBLIC_HOST = "mcp.example.com"
MIN_PYTHON_VERSION = (3, 9)
MIN_NODE_MAJOR = 20
DEFAULT_LOCAL_TIMEOUT = 3.0
DEFAULT_REMOTE_TIMEOUT = 5.0

VALID_STATUSES = frozenset({"pass", "warn", "fail", "skip"})

_SECRET_CONFIG_FILES = (
    "owner_code",
    "bridge_token",
    "master_bearer",
    "cookie_secret",
    "store.json",
    "mcp_servers.json",
    "env",
)

# Non-secret config keys that doctor is allowed to read from <conf_dir>/env.
_SAFE_ENV_FILE_KEYS = frozenset({
    "MCP_PUBLIC_HOST",
    "MCP_BRIDGE_HOST",
    "MCP_BRIDGE_PORT",
    "MCP_BRIDGE_PATH",
    "MCP_PROXY_HOST",
    "MCP_PROXY_PORT",
    "MCP_UPSTREAM_HOST",
    "MCP_UPSTREAM_PORT",
    "MCP_UPSTREAM_PATH",
    "MCP_UPSTREAM_TIMEOUT",
    "MCP_RPC_TIMEOUT",
    "MCP_ADMIN_HOST",
    "MCP_ADMIN_PORT",
    "MCP_CHILD_CMD",
    "MCP_DC_VERSION",
    "MCP_REGISTRY_FILE",
    "MCP_BRIDGE_TOKEN_FILE",
    "MCP_ALLOW_REMOTE",
})

_NODE_COMMAND_BASENAMES = frozenset({
    "node",
    "node.exe",
    "npx",
    "npx.cmd",
    "npx.exe",
    "npm",
    "npm.cmd",
    "npm.exe",
    "tsx",
    "tsx.cmd",
    "ts-node",
    "ts-node.cmd",
    "desktop-commander",
    "desktop-commander.cmd",
})

_NODE_SCRIPT_EXTENSIONS = (".js", ".mjs", ".cjs")

_NODE_VERSION_RE = re.compile(r"v?(\d+)\.(\d+)\.(\d+)")

_SECRET_REDACT_PATTERNS = (
    re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]+"),
    re.compile(r"(?i)(basic\s+)[A-Za-z0-9._~+/=-]+"),
    re.compile(
        r"(?i)((?:access_token|refresh_token|client_secret|owner_code|"
        r"cookie_secret|bridge_token|master_bearer|code_verifier|api_key|"
        r"password|secret|token)\s*[=:]\s*)([^\s&,\"'\]}]+)"
    ),
)


@dataclass(frozen=True)
class CheckResult:
    """Single diagnostic check result."""

    id: str
    status: str  # "pass" | "warn" | "fail" | "skip"
    message: str
    remediation: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "id": self.id,
            "status": self.status,
            "message": self.message,
        }
        if self.remediation:
            payload["remediation"] = self.remediation
        return payload


# ---------------------------------------------------------------------------
# Helpers: loopback, parsing, env loading, redaction, HTTP probes
# ---------------------------------------------------------------------------

def is_loopback_host(host: str) -> bool:
    """Return True strictly for loopback addresses (127.0.0.1, ::1, localhost)."""
    if not isinstance(host, str):
        return False
    h = host.strip().lower()
    if not h:
        return False
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    if h in ("127.0.0.1", "::1", "localhost"):
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def _format_http_host(host: str) -> str:
    h = host.strip()
    if h.startswith("[") and h.endswith("]"):
        return h
    if ":" in h:
        return f"[{h}]"
    return h


def _normalize_path(raw: str, default: str = "/mcp") -> str:
    val = (raw or "").strip() or default
    if not val.startswith("/"):
        val = "/" + val
    return val


def _parse_port(raw: Optional[str], default: int) -> Tuple[Optional[int], Optional[str]]:
    if raw is None or not str(raw).strip():
        return default, None
    try:
        val = int(str(raw).strip())
    except ValueError:
        return None, f"invalid integer port {raw!r}"
    if val < 1 or val > 65535:
        return None, f"port {val} out of range 1..65535"
    return val, None


def _parse_float(raw: Optional[str], default: float) -> Tuple[Optional[float], Optional[str]]:
    if raw is None or not str(raw).strip():
        return default, None
    try:
        val = float(str(raw).strip())
    except ValueError:
        return None, f"invalid number {raw!r}"
    if not math.isfinite(val):
        return None, f"non-finite number {raw!r}"
    return val, None


def _parse_env_file(path: str) -> Tuple[Dict[str, str], Set[str]]:
    """Read-only parse of a dotenv-style file.

    Returns (safe_values, secret_values_for_redaction).
    """
    safe: Dict[str, str] = {}
    secrets_found: Set[str] = set()
    try:
        with open(path, "r", encoding="utf-8") as f:
            lines = f.readlines()
    except OSError:
        return safe, secrets_found

    for raw_line in lines:
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export ") and len(line) > 7:
            line = line[7:].strip()
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        if not key:
            continue
        if key in _SAFE_ENV_FILE_KEYS:
            safe[key] = val
        elif val:
            secrets_found.add(val)
    return safe, secrets_found


def _read_first_line(path: str) -> Optional[str]:
    try:
        with open(path, "r", encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return None


def _collect_store_secrets(data: Any, out: Set[str]) -> None:
    """Collect known secret strings from store.json purely for defensive redaction."""
    if not isinstance(data, dict):
        return
    for bucket_name in ("access_tokens", "refresh_tokens", "codes"):
        bucket = data.get(bucket_name)
        if isinstance(bucket, dict):
            for tok in bucket.keys():
                if isinstance(tok, str) and len(tok) >= 4:
                    out.add(tok)
    clients = data.get("clients")
    if isinstance(clients, dict):
        for rec in clients.values():
            if isinstance(rec, dict):
                cs = rec.get("client_secret")
                if isinstance(cs, str) and len(cs) >= 4:
                    out.add(cs)


def redact_text(text: str, known_secrets: Iterable[str] = ()) -> str:
    """Scrub any known secrets and token-like patterns from output text."""
    if not isinstance(text, str):
        text = str(text)
    out = text
    # Sort longest-first so substrings cannot leave fragments behind.
    ordered = sorted(
        {s for s in known_secrets if isinstance(s, str) and len(s) >= 4},
        key=len,
        reverse=True,
    )
    for sec in ordered:
        out = out.replace(sec, "[REDACTED]")
    for pat in _SECRET_REDACT_PATTERNS:
        out = pat.sub(r"\1[REDACTED]", out)
    return out


def _which_executable(name: str) -> Optional[str]:
    """Cross-OS executable lookup, preferring .cmd/.exe and skipping .ps1 on Windows."""
    if os.name == "nt":
        for candidate in (f"{name}.cmd", f"{name}.exe", name):
            found = shutil.which(candidate)
            if found and not found.lower().endswith(".ps1"):
                return found
        return None
    return shutil.which(name)


def _http_get_local(
    url: str,
    timeout: float = DEFAULT_LOCAL_TIMEOUT,
) -> Tuple[Optional[int], bytes, Optional[str]]:
    """Perform a localhost HTTP GET bypassing any ambient HTTP_PROXY settings."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(url, method="GET")
    try:
        with opener.open(req, timeout=timeout) as resp:
            status = getattr(resp, "status", None) or resp.getcode()
            body = resp.read(256 * 1024)
            return int(status), body, None
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(64 * 1024)
        except Exception:
            body = b""
        return int(exc.code), body, f"HTTP {exc.code}"
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        reason = getattr(exc, "reason", exc)
        return None, b"", str(reason)


def _http_get_remote(
    url: str,
    timeout: float = DEFAULT_REMOTE_TIMEOUT,
) -> Tuple[Optional[int], bytes, Optional[str]]:
    """Perform a remote HTTPS GET with a short timeout."""
    req = urllib.request.Request(
        url,
        method="GET",
        headers={"Accept": "application/json", "User-Agent": "GeminiWebMCP-Doctor/1"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = getattr(resp, "status", None) or resp.getcode()
            body = resp.read(256 * 1024)
            return int(status), body, None
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(64 * 1024)
        except Exception:
            body = b""
        return int(exc.code), body, f"HTTP {exc.code}"
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        reason = getattr(exc, "reason", exc)
        return None, b"", str(reason)


def _resolve_conf_dir(
    conf_dir: Optional[str],
    env: Mapping[str, str],
) -> str:
    if conf_dir is not None and str(conf_dir).strip():
        return os.path.expanduser(str(conf_dir).strip())
    raw = env.get("MCP_PROXY_CONF", "").strip()
    return os.path.expanduser(raw or DEFAULT_CONF_DIR)


def _resolve_public_host(
    conf_dir: str,
    effective_env: Mapping[str, str],
) -> Tuple[str, str]:
    """Return (public_host, source) from env, <conf_dir>/public_host, or <conf_dir>/env."""
    env_val = effective_env.get("MCP_PUBLIC_HOST", "").strip()
    if env_val:
        return env_val.lower().rstrip("."), "env"
    file_path = os.path.join(conf_dir, "public_host")
    file_val = _read_first_line(file_path)
    if file_val:
        return file_val.lower().rstrip("."), "public_host file"
    return "", "unset"


def _command_requires_node(command: str, args: Sequence[str] = ()) -> bool:
    """Return True if a server command/args appears to depend on Node.js or npx."""
    base = os.path.basename(command.strip()).lower()
    if base in _NODE_COMMAND_BASENAMES:
        return True
    if base.endswith(_NODE_SCRIPT_EXTENSIONS):
        return True
    for arg in args:
        low = str(arg).strip().lower()
        if low.endswith(_NODE_SCRIPT_EXTENSIONS) or "desktop-commander" in low:
            return True
    return False


# ---------------------------------------------------------------------------
# Individual Diagnostic Checks
# ---------------------------------------------------------------------------

def check_python_version(
    version_info: Optional[Tuple[int, ...]] = None,
) -> CheckResult:
    vi = version_info if version_info is not None else tuple(sys.version_info[:3])
    ver_str = ".".join(str(x) for x in vi[:3])
    if vi[:2] >= MIN_PYTHON_VERSION:
        return CheckResult(
            id="python_version",
            status="pass",
            message=f"Python {ver_str} meets minimum requirement (>= 3.9).",
        )
    return CheckResult(
        id="python_version",
        status="fail",
        message=f"Python {ver_str} is below the required minimum (>= 3.9).",
        remediation="Install Python 3.9 or newer and run GeminiWebMCP with that interpreter.",
    )


def check_registry_validity(
    conf_dir: str,
    effective_env: Mapping[str, str],
    known_secrets: Set[str],
) -> Tuple[CheckResult, Optional[Any]]:
    """Validate mcp_servers.json via src/registry.py if present, or report fallback mode."""
    reg_override = effective_env.get("MCP_REGISTRY_FILE", "").strip()
    reg_path = (
        os.path.expanduser(reg_override)
        if reg_override
        else os.path.join(conf_dir, "mcp_servers.json")
    )

    if not os.path.exists(reg_path):
        child_cmd = effective_env.get("MCP_CHILD_CMD", "").strip()
        mode_note = "custom MCP_CHILD_CMD" if child_cmd else "default Desktop Commander fallback"
        return (
            CheckResult(
                id="registry_validity",
                status="pass",
                message=f"Registry file not present ({reg_path}); using backwards-compatible {mode_note}.",
            ),
            None,
        )

    if not os.path.isfile(reg_path):
        return (
            CheckResult(
                id="registry_validity",
                status="fail",
                message=f"Registry path exists but is not a regular file: {reg_path}",
                remediation="Replace the registry path with a valid mcp_servers.json file.",
            ),
            None,
        )

    # Pre-scan raw env values only for defensive redaction (never logged).
    try:
        with open(reg_path, "r", encoding="utf-8") as f:
            raw_obj = json.load(f)
        if isinstance(raw_obj, dict) and isinstance(raw_obj.get("servers"), dict):
            for srv in raw_obj["servers"].values():
                if isinstance(srv, dict) and isinstance(srv.get("env"), dict):
                    for v in srv["env"].values():
                        if isinstance(v, str) and len(v) >= 4:
                            known_secrets.add(v)
    except Exception:
        pass

    if mcp_registry is not None:
        try:
            reg = mcp_registry.ServerRegistry(path=reg_path, env=effective_env)
            snapshot = reg.load()
            for spec in snapshot.list_servers():
                for v in spec.env.values():
                    if isinstance(v, str) and len(v) >= 4:
                        known_secrets.add(v)
            total = len(snapshot.servers)
            enabled = len(snapshot.list_enabled_servers())
            return (
                CheckResult(
                    id="registry_validity",
                    status="pass",
                    message=(
                        f"Registry valid ({reg_path}): {enabled}/{total} server(s) enabled, "
                        f"default={snapshot.default_server!r}."
                    ),
                ),
                snapshot,
            )
        except mcp_registry.RegistryCorruptError as exc:
            return (
                CheckResult(
                    id="registry_validity",
                    status="fail",
                    message=f"Registry file is corrupt or unreadable: {exc}",
                    remediation=f"Fix JSON syntax or permissions on {reg_path}.",
                ),
                None,
            )
        except mcp_registry.RegistryValidationError as exc:
            first_err = exc.errors[0] if getattr(exc, "errors", None) else str(exc)
            extra = (
                f" (+{len(exc.errors) - 1} more)"
                if getattr(exc, "errors", None) and len(exc.errors) > 1
                else ""
            )
            return (
                CheckResult(
                    id="registry_validity",
                    status="fail",
                    message=f"Registry schema validation failed: {first_err}{extra}",
                    remediation=f"Validate {reg_path} with `python3 src/registry.py validate`.",
                ),
                None,
            )
        except Exception as exc:
            return (
                CheckResult(
                    id="registry_validity",
                    status="fail",
                    message=f"Unexpected error validating registry: {exc}",
                    remediation=f"Inspect {reg_path} and fix any schema or format issues.",
                ),
                None,
            )

    # Fallback stdlib JSON check if registry module could not be imported.
    try:
        with open(reg_path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except json.JSONDecodeError as exc:
        return (
            CheckResult(
                id="registry_validity",
                status="fail",
                message=f"Invalid JSON in {reg_path} at line {exc.lineno}, column {exc.colno}.",
                remediation=f"Fix JSON syntax in {reg_path}.",
            ),
            None,
        )
    except OSError as exc:
        return (
            CheckResult(
                id="registry_validity",
                status="fail",
                message=f"Cannot read registry file {reg_path}: {exc}",
                remediation=f"Check file permissions on {reg_path}.",
            ),
            None,
        )
    if not isinstance(data, dict) or not isinstance(data.get("servers"), dict):
        return (
            CheckResult(
                id="registry_validity",
                status="fail",
                message=f"Registry {reg_path} must be a JSON object with a 'servers' mapping.",
                remediation=f"Fix the structure of {reg_path}.",
            ),
            None,
        )
    return (
        CheckResult(
            id="registry_validity",
            status="pass",
            message=f"Registry JSON parsed ({reg_path}): {len(data['servers'])} server(s) defined.",
        ),
        data,
    )


def _needs_node_prerequisite(
    snapshot: Optional[Any],
    effective_env: Mapping[str, str],
) -> Tuple[bool, str]:
    """Determine whether configured MCP servers require Node.js / npx."""
    if snapshot is not None and hasattr(snapshot, "list_enabled_servers"):
        enabled = snapshot.list_enabled_servers()
        if not enabled:
            return False, "no enabled servers in registry"
        node_servers = [
            spec.id
            for spec in enabled
            if _command_requires_node(spec.command, spec.args)
        ]
        if node_servers:
            return True, f"Node/npx servers configured: {', '.join(node_servers)}"
        return False, "only non-Node MCP servers are configured in mcp_servers.json"

    if isinstance(snapshot, dict) and isinstance(snapshot.get("servers"), dict):
        node_servers = []
        enabled_count = 0
        for sid, srv in snapshot["servers"].items():
            if not isinstance(srv, dict):
                continue
            if srv.get("enabled", True) is False:
                continue
            enabled_count += 1
            cmd = str(srv.get("command", ""))
            args = srv.get("args") if isinstance(srv.get("args"), list) else []
            if _command_requires_node(cmd, args):
                node_servers.append(str(sid))
        if enabled_count == 0:
            return False, "no enabled servers in registry"
        if node_servers:
            return True, f"Node/npx servers configured: {', '.join(node_servers)}"
        return False, "only non-Node MCP servers are configured in mcp_servers.json"

    child_cmd = effective_env.get("MCP_CHILD_CMD", "").strip()
    if child_cmd:
        try:
            parts = shlex.split(child_cmd, posix=(os.name != "nt"))
        except ValueError:
            parts = child_cmd.split()
        if parts and _command_requires_node(parts[0], parts[1:]):
            return True, f"MCP_CHILD_CMD uses Node/npx ({os.path.basename(parts[0])})"
        if parts:
            return False, f"custom non-Node MCP_CHILD_CMD configured ({os.path.basename(parts[0])})"

    return True, "default Desktop Commander MCP server requires Node.js and npx"


def check_node_npx(
    snapshot: Optional[Any],
    effective_env: Mapping[str, str],
    *,
    which_fn: Any = None,
    run_fn: Any = None,
) -> CheckResult:
    required, reason = _needs_node_prerequisite(snapshot, effective_env)
    if not required:
        return CheckResult(
            id="node_npx_prerequisite",
            status="skip",
            message=f"Node.js/npx check skipped: {reason}.",
        )

    lookup = which_fn or _which_executable
    runner = run_fn or subprocess.run

    node_bin = lookup("node")
    npx_bin = lookup("npx")

    if not node_bin:
        return CheckResult(
            id="node_npx_prerequisite",
            status="fail",
            message=f"Node.js not found on PATH ({reason}).",
            remediation="Install Node.js >= 20 (which includes npx) and ensure it is on PATH.",
        )

    try:
        proc = runner(
            [node_bin, "--version"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return CheckResult(
            id="node_npx_prerequisite",
            status="fail",
            message=f"Failed to execute `node --version`: {exc}",
            remediation="Verify your Node.js installation is executable and >= 20.",
        )

    raw_ver = (proc.stdout or proc.stderr or "").strip()
    m = _NODE_VERSION_RE.search(raw_ver)
    if proc.returncode != 0 or not m:
        return CheckResult(
            id="node_npx_prerequisite",
            status="fail",
            message=f"Could not parse Node.js version from `node --version` output ({raw_ver!r}).",
            remediation="Reinstall Node.js >= 20 and verify `node --version` succeeds.",
        )

    major = int(m.group(1))
    ver_str = f"v{m.group(1)}.{m.group(2)}.{m.group(3)}"
    if major < MIN_NODE_MAJOR:
        return CheckResult(
            id="node_npx_prerequisite",
            status="fail",
            message=f"Node.js {ver_str} is below required minimum (>= v{MIN_NODE_MAJOR}).",
            remediation=f"Upgrade Node.js to v{MIN_NODE_MAJOR} or newer.",
        )

    if not npx_bin:
        return CheckResult(
            id="node_npx_prerequisite",
            status="fail",
            message=f"Node.js {ver_str} found, but `npx` is missing from PATH ({reason}).",
            remediation="Install npm/npx alongside Node.js >= 20 and ensure `npx` is on PATH.",
        )

    return CheckResult(
        id="node_npx_prerequisite",
        status="pass",
        message=f"Node.js {ver_str} and npx are available ({reason}).",
    )


def check_config_dir_hygiene(
    conf_dir: str,
    *,
    is_windows: Optional[bool] = None,
) -> CheckResult:
    win = (os.name == "nt") if is_windows is None else is_windows
    if not os.path.exists(conf_dir):
        return CheckResult(
            id="config_dir_hygiene",
            status="fail",
            message=f"Config directory does not exist: {conf_dir}",
            remediation=f"Create {conf_dir} (mode 0700 on POSIX) or start the services to initialize it.",
        )
    if not os.path.isdir(conf_dir):
        return CheckResult(
            id="config_dir_hygiene",
            status="fail",
            message=f"Config path is not a directory: {conf_dir}",
            remediation=f"Point MCP_PROXY_CONF (or --conf-dir) to a valid directory.",
        )

    if win:
        return CheckResult(
            id="config_dir_hygiene",
            status="pass",
            message=f"Config directory exists ({conf_dir}); POSIX permission checks skipped on Windows.",
        )

    issues: List[str] = []
    try:
        dir_mode = stat.S_IMODE(os.stat(conf_dir).st_mode)
        if dir_mode != 0o700:
            issues.append(f"directory {conf_dir} has mode {oct(dir_mode)} (expected 0o700)")
    except OSError as exc:
        issues.append(f"cannot stat {conf_dir}: {exc}")

    checked_files: List[str] = []
    for fname in _SECRET_CONFIG_FILES:
        fpath = os.path.join(conf_dir, fname)
        if not os.path.exists(fpath):
            continue
        checked_files.append(fname)
        try:
            fmode = stat.S_IMODE(os.stat(fpath).st_mode)
            if fmode & 0o077:
                issues.append(f"{fname} has mode {oct(fmode)} (expected 0o600)")
        except OSError as exc:
            issues.append(f"cannot stat {fname}: {exc}")

    if issues:
        return CheckResult(
            id="config_dir_hygiene",
            status="fail",
            message="Config permission hygiene issues: " + "; ".join(issues) + ".",
            remediation=(
                f"Run `chmod 700 {shlex.quote(conf_dir)}` and `chmod 600` on secret/config files "
                "(owner_code, bridge_token, master_bearer, cookie_secret, store.json, mcp_servers.json)."
            ),
        )

    files_desc = ", ".join(checked_files) if checked_files else "no secret files present yet"
    return CheckResult(
        id="config_dir_hygiene",
        status="pass",
        message=f"Config directory {conf_dir} has mode 0o700 and checked files are 0o600 ({files_desc}).",
    )


def check_secret_files_presence(
    conf_dir: str,
    effective_env: Mapping[str, str],
    known_secrets: Set[str],
) -> CheckResult:
    issues: List[str] = []
    notes: List[str] = []

    # 1. bridge_token (env override or file)
    env_bridge_tok = effective_env.get("MCP_BRIDGE_TOKEN", "").strip()
    bridge_tok_file = (
        effective_env.get("MCP_BRIDGE_TOKEN_FILE", "").strip()
        or os.path.join(conf_dir, "bridge_token")
    )
    if env_bridge_tok:
        known_secrets.add(env_bridge_tok)
        notes.append("bridge_token=env")
    else:
        bt_val = _read_first_line(bridge_tok_file)
        if bt_val:
            known_secrets.add(bt_val)
            notes.append("bridge_token=ok")
        elif os.path.exists(bridge_tok_file):
            issues.append(f"bridge_token file is empty ({bridge_tok_file})")
        else:
            issues.append(f"bridge_token is missing ({bridge_tok_file})")

    # 2. owner_code
    owner_code_file = os.path.join(conf_dir, "owner_code")
    oc_val = _read_first_line(owner_code_file)
    if oc_val:
        known_secrets.add(oc_val)
        notes.append("owner_code=ok")
    elif os.path.exists(owner_code_file):
        issues.append(f"owner_code file is empty ({owner_code_file})")
    else:
        issues.append(f"owner_code is missing ({owner_code_file})")

    # Collect master_bearer & cookie_secret solely for defensive redaction.
    for extra_name in ("master_bearer", "cookie_secret"):
        extra_val = _read_first_line(os.path.join(conf_dir, extra_name))
        if extra_val:
            known_secrets.add(extra_val)

    # 3. store.json (optional, but must be valid JSON object if present)
    store_file = os.path.join(conf_dir, "store.json")
    if os.path.exists(store_file):
        try:
            with open(store_file, "r", encoding="utf-8") as f:
                store_data = json.load(f)
            if not isinstance(store_data, dict):
                issues.append(f"store.json root must be a JSON object ({store_file})")
            else:
                _collect_store_secrets(store_data, known_secrets)
                notes.append("store.json=valid")
        except json.JSONDecodeError as exc:
            issues.append(
                f"store.json is invalid JSON at line {exc.lineno}, column {exc.colno}"
            )
        except OSError as exc:
            issues.append(f"store.json is unreadable: {exc}")
    else:
        notes.append("store.json=absent")

    if issues:
        return CheckResult(
            id="secret_files_presence",
            status="fail",
            message="Secret/state file issues: " + "; ".join(issues) + ".",
            remediation=(
                "Start the bridge and auth proxy once to generate missing secret files, "
                "or repair corrupt store.json."
            ),
        )

    return CheckResult(
        id="secret_files_presence",
        status="pass",
        message="Required secrets and state files look healthy (" + ", ".join(notes) + ").",
    )


def check_public_host_config(
    conf_dir: str,
    effective_env: Mapping[str, str],
) -> Tuple[CheckResult, str]:
    host, source = _resolve_public_host(conf_dir, effective_env)
    if not host:
        return (
            CheckResult(
                id="public_host_config",
                status="fail",
                message="MCP_PUBLIC_HOST is unset (not found in environment, public_host file, or env file).",
                remediation=(
                    f"Set MCP_PUBLIC_HOST (or write your public hostname to "
                    f"{os.path.join(conf_dir, 'public_host')})."
                ),
            ),
            "",
        )
    if host == PLACEHOLDER_PUBLIC_HOST:
        return (
            CheckResult(
                id="public_host_config",
                status="fail",
                message=f"MCP_PUBLIC_HOST is still set to placeholder {PLACEHOLDER_PUBLIC_HOST!r} (from {source}).",
                remediation="Replace mcp.example.com with your real Tailscale Funnel or reverse-proxy hostname.",
            ),
            host,
        )
    if any(ch.isspace() for ch in host) or "://" in host or "/" in host:
        return (
            CheckResult(
                id="public_host_config",
                status="fail",
                message=f"MCP_PUBLIC_HOST value {host!r} (from {source}) is not a bare hostname.",
                remediation="Set MCP_PUBLIC_HOST to a bare hostname without scheme, path, or whitespace (e.g. my-box.tailnet.ts.net).",
            ),
            "",
        )
    return (
        CheckResult(
            id="public_host_config",
            status="pass",
            message=f"MCP_PUBLIC_HOST is configured as {host!r} (from {source}).",
        ),
        host,
    )


def check_config_parity(effective_env: Mapping[str, str]) -> CheckResult:
    bridge_path = _normalize_path(effective_env.get("MCP_BRIDGE_PATH", ""), DEFAULT_BRIDGE_PATH)
    upstream_path = _normalize_path(effective_env.get("MCP_UPSTREAM_PATH", ""), DEFAULT_UPSTREAM_PATH)

    rpc_timeout, rpc_err = _parse_float(effective_env.get("MCP_RPC_TIMEOUT"), DEFAULT_RPC_TIMEOUT)
    up_timeout, up_err = _parse_float(effective_env.get("MCP_UPSTREAM_TIMEOUT"), DEFAULT_UPSTREAM_TIMEOUT)

    issues: List[str] = []
    if bridge_path != upstream_path:
        issues.append(
            f"MCP_UPSTREAM_PATH ({upstream_path!r}) != MCP_BRIDGE_PATH ({bridge_path!r})"
        )
    if rpc_err:
        issues.append(f"MCP_RPC_TIMEOUT invalid: {rpc_err}")
    if up_err:
        issues.append(f"MCP_UPSTREAM_TIMEOUT invalid: {up_err}")
    if rpc_timeout is not None and up_timeout is not None:
        if up_timeout <= rpc_timeout:
            issues.append(
                f"MCP_UPSTREAM_TIMEOUT ({up_timeout:g}s) must be greater than "
                f"MCP_RPC_TIMEOUT ({rpc_timeout:g}s)"
            )

    if issues:
        return CheckResult(
            id="config_parity",
            status="fail",
            message="Config parity mismatch: " + "; ".join(issues) + ".",
            remediation=(
                "Ensure MCP_UPSTREAM_PATH matches MCP_BRIDGE_PATH (default /mcp) and "
                "MCP_UPSTREAM_TIMEOUT > MCP_RPC_TIMEOUT (defaults 135s > 120s)."
            ),
        )

    return CheckResult(
        id="config_parity",
        status="pass",
        message=(
            f"Config parity OK: path={bridge_path!r}, "
            f"MCP_UPSTREAM_TIMEOUT={up_timeout:g}s > MCP_RPC_TIMEOUT={rpc_timeout:g}s."
        ),
    )


def check_bridge_health(
    effective_env: Mapping[str, str],
    *,
    timeout: float = DEFAULT_LOCAL_TIMEOUT,
    http_get_fn: Any = None,
) -> CheckResult:
    host = effective_env.get("MCP_BRIDGE_HOST", "").strip() or DEFAULT_BRIDGE_HOST
    port, port_err = _parse_port(effective_env.get("MCP_BRIDGE_PORT"), DEFAULT_BRIDGE_PORT)
    if port_err or port is None:
        return CheckResult(
            id="bridge_health",
            status="fail",
            message=f"Invalid MCP_BRIDGE_PORT: {port_err}.",
            remediation="Set MCP_BRIDGE_PORT to an integer between 1 and 65535 (default 8010).",
        )
    if not is_loopback_host(host):
        return CheckResult(
            id="bridge_health",
            status="fail",
            message=f"MCP_BRIDGE_HOST ({host!r}) is not a loopback address.",
            remediation="Bind the bridge to loopback only (MCP_BRIDGE_HOST=127.0.0.1).",
        )

    url = f"http://{_format_http_host(host)}:{port}/healthz"
    getter = http_get_fn or _http_get_local
    status, body, err = getter(url, timeout)
    if status is None:
        return CheckResult(
            id="bridge_health",
            status="fail",
            message=f"Bridge /healthz unreachable at {url}: {err}.",
            remediation="Start the bridge service (`python3 src/bridge.py`) and verify port 8010 is listening.",
        )
    if status != 200:
        return CheckResult(
            id="bridge_health",
            status="fail",
            message=f"Bridge /healthz at {url} returned HTTP {status}.",
            remediation="Inspect bridge logs for startup or runtime errors.",
        )
    try:
        data = json.loads(body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return CheckResult(
            id="bridge_health",
            status="fail",
            message=f"Bridge /healthz at {url} returned non-JSON payload.",
            remediation="Verify port 8010 is serving GeminiWebMCP bridge and not another process.",
        )
    if not isinstance(data, dict):
        return CheckResult(
            id="bridge_health",
            status="fail",
            message=f"Bridge /healthz at {url} returned unexpected JSON type.",
            remediation="Verify the bridge service is up to date.",
        )
    if data.get("ok") is not True:
        return CheckResult(
            id="bridge_health",
            status="fail",
            message=f"Bridge /healthz at {url} reported ok={data.get('ok')!r}.",
            remediation="Check bridge logs and MCP child server health.",
        )

    alive_workers = data.get("alive_workers", 0)
    pool_size = data.get("pool_size", 0)
    state = data.get("state")
    servers = data.get("servers")
    unhealthy_servers: List[str] = []
    server_count = 0
    if isinstance(servers, dict):
        server_count = len(servers)
        for sid, sdata in servers.items():
            if isinstance(sdata, dict) and sdata.get("enabled", True) is not False:
                if sdata.get("ok") is False:
                    unhealthy_servers.append(str(sid))

    if unhealthy_servers:
        return CheckResult(
            id="bridge_health",
            status="fail",
            message=(
                f"Bridge /healthz reports unhealthy enabled server(s): "
                f"{', '.join(unhealthy_servers)}."
            ),
            remediation="Check bridge logs for the failing MCP server(s).",
        )

    pool_note = (
        f"state={state}"
        if state
        else ("idle/lazy" if alive_workers == 0 else "active")
    )
    srv_note = f", {server_count} server(s)" if server_count else ""
    return CheckResult(
        id="bridge_health",
        status="pass",
        message=(
            f"Bridge healthy at {url} ({pool_note}, "
            f"alive_workers={alive_workers}/{pool_size}{srv_note})."
        ),
    )


def check_proxy_health(
    effective_env: Mapping[str, str],
    *,
    timeout: float = DEFAULT_LOCAL_TIMEOUT,
    http_get_fn: Any = None,
) -> CheckResult:
    host = effective_env.get("MCP_PROXY_HOST", "").strip() or DEFAULT_PROXY_HOST
    port, port_err = _parse_port(effective_env.get("MCP_PROXY_PORT"), DEFAULT_PROXY_PORT)
    if port_err or port is None:
        return CheckResult(
            id="proxy_health",
            status="fail",
            message=f"Invalid MCP_PROXY_PORT: {port_err}.",
            remediation="Set MCP_PROXY_PORT to an integer between 1 and 65535 (default 8020).",
        )
    if not is_loopback_host(host):
        return CheckResult(
            id="proxy_health",
            status="fail",
            message=f"MCP_PROXY_HOST ({host!r}) is not a loopback address.",
            remediation="Bind the auth proxy to loopback only (MCP_PROXY_HOST=127.0.0.1).",
        )

    up_host = effective_env.get("MCP_UPSTREAM_HOST", "").strip() or DEFAULT_UPSTREAM_HOST
    up_port, up_port_err = _parse_port(effective_env.get("MCP_UPSTREAM_PORT"), DEFAULT_UPSTREAM_PORT)
    bridge_host = effective_env.get("MCP_BRIDGE_HOST", "").strip() or DEFAULT_BRIDGE_HOST
    bridge_port, _ = _parse_port(effective_env.get("MCP_BRIDGE_PORT"), DEFAULT_BRIDGE_PORT)

    if up_port_err or up_port is None:
        return CheckResult(
            id="proxy_health",
            status="fail",
            message=f"Invalid MCP_UPSTREAM_PORT: {up_port_err}.",
            remediation="Set MCP_UPSTREAM_PORT to match MCP_BRIDGE_PORT (default 8010).",
        )
    if not is_loopback_host(up_host):
        return CheckResult(
            id="proxy_health",
            status="fail",
            message=f"MCP_UPSTREAM_HOST ({up_host!r}) is not a loopback address.",
            remediation="Point MCP_UPSTREAM_HOST to loopback (127.0.0.1).",
        )

    url = f"http://{_format_http_host(host)}:{port}/healthz"
    getter = http_get_fn or _http_get_local
    status, body, err = getter(url, timeout)
    if status is None:
        return CheckResult(
            id="proxy_health",
            status="fail",
            message=f"Auth proxy /healthz unreachable at {url}: {err}.",
            remediation="Start the auth proxy service (`python3 src/server.py`) and verify port 8020 is listening.",
        )
    if status != 200:
        return CheckResult(
            id="proxy_health",
            status="fail",
            message=f"Auth proxy /healthz at {url} returned HTTP {status}.",
            remediation="Inspect proxy logs for startup or host-header errors.",
        )

    body_text = body.decode("utf-8", errors="replace").strip()
    if body_text.lower() != "ok":
        return CheckResult(
            id="proxy_health",
            status="warn",
            message=f"Auth proxy /healthz at {url} returned HTTP 200 with unexpected body ({body_text[:40]!r}).",
            remediation="Verify port 8020 is serving GeminiWebMCP src/server.py.",
        )

    if bridge_port is not None and (up_port != bridge_port or up_host.lower() != bridge_host.lower()):
        return CheckResult(
            id="proxy_health",
            status="warn",
            message=(
                f"Auth proxy healthy at {url}, but upstream target ({up_host}:{up_port}) "
                f"differs from configured bridge ({bridge_host}:{bridge_port})."
            ),
            remediation="Align MCP_UPSTREAM_HOST/MCP_UPSTREAM_PORT with MCP_BRIDGE_HOST/MCP_BRIDGE_PORT.",
        )

    return CheckResult(
        id="proxy_health",
        status="pass",
        message=f"Auth proxy healthy at {url} (upstream={up_host}:{up_port}).",
    )


def check_admin_health(
    effective_env: Mapping[str, str],
    *,
    timeout: float = DEFAULT_LOCAL_TIMEOUT,
    http_get_fn: Any = None,
) -> CheckResult:
    host = effective_env.get("MCP_ADMIN_HOST", "").strip() or DEFAULT_ADMIN_HOST
    port, port_err = _parse_port(effective_env.get("MCP_ADMIN_PORT"), DEFAULT_ADMIN_PORT)
    if port_err or port is None:
        return CheckResult(
            id="admin_health",
            status="fail",
            message=f"Invalid MCP_ADMIN_PORT: {port_err}.",
            remediation="Set MCP_ADMIN_PORT to an integer between 1 and 65535 (default 8030).",
        )
    if not is_loopback_host(host):
        return CheckResult(
            id="admin_health",
            status="fail",
            message=f"MCP_ADMIN_HOST ({host!r}) is not a loopback address; Admin GUI must be strictly localhost-only.",
            remediation="Set MCP_ADMIN_HOST=127.0.0.1 (never expose the Admin GUI on non-loopback interfaces).",
        )

    base = f"http://{_format_http_host(host)}:{port}"
    getter = http_get_fn or _http_get_local

    # Probe /api/health first, then fall back to / if /api/health returns 401/404.
    status, _body, err = getter(f"{base}/api/health", timeout)
    if status == 200:
        return CheckResult(
            id="admin_health",
            status="pass",
            message=f"Local Admin GUI healthy at {base}/api/health.",
        )
    if status in (401, 403, 404):
        root_status, _root_body, root_err = getter(f"{base}/", timeout)
        if root_status == 200:
            return CheckResult(
                id="admin_health",
                status="pass",
                message=f"Local Admin GUI reachable at {base}/.",
            )
        if root_status is not None:
            return CheckResult(
                id="admin_health",
                status="warn",
                message=f"Local Admin GUI at {base}/ returned HTTP {root_status}.",
                remediation="Inspect admin server logs (`python3 src/admin.py`).",
            )
        err = root_err

    if status is None:
        return CheckResult(
            id="admin_health",
            status="warn",
            message=f"Local Admin GUI not running at {base} ({err}); optional service.",
            remediation="Start it with `python3 src/admin.py` if you want the local web dashboard.",
        )

    return CheckResult(
        id="admin_health",
        status="warn",
        message=f"Local Admin GUI at {base} returned unexpected HTTP {status}.",
        remediation="Verify port 8030 is serving `src/admin.py`.",
    )


def check_public_https_reachability(
    public_host: str,
    *,
    local_only: bool = False,
    timeout: float = DEFAULT_REMOTE_TIMEOUT,
    http_get_fn: Any = None,
) -> CheckResult:
    if local_only:
        return CheckResult(
            id="public_https_reachability",
            status="skip",
            message="Skipped public HTTPS reachability check (--local-only).",
        )
    if not public_host or public_host == PLACEHOLDER_PUBLIC_HOST:
        return CheckResult(
            id="public_https_reachability",
            status="skip",
            message="Skipped public HTTPS reachability check (MCP_PUBLIC_HOST not configured).",
        )

    url = f"https://{public_host}/.well-known/oauth-protected-resource"
    expected_prefix = f"https://{public_host}/"
    getter = http_get_fn or _http_get_remote
    status, body, err = getter(url, timeout)
    if status is None:
        return CheckResult(
            id="public_https_reachability",
            status="fail",
            message=f"Public HTTPS probe failed for {url}: {err}.",
            remediation="Verify your tunnel/reverse proxy (e.g. Tailscale Funnel) is running and forwarding to 127.0.0.1:8020.",
        )
    if status != 200:
        return CheckResult(
            id="public_https_reachability",
            status="fail",
            message=f"Public HTTPS probe {url} returned HTTP {status}.",
            remediation="Ensure the reverse proxy forwards /.well-known/oauth-protected-resource to the auth proxy.",
        )
    try:
        data = json.loads(body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return CheckResult(
            id="public_https_reachability",
            status="fail",
            message=f"Public HTTPS probe {url} returned invalid JSON.",
            remediation="Verify the public hostname routes to GeminiWebMCP src/server.py.",
        )
    if not isinstance(data, dict):
        return CheckResult(
            id="public_https_reachability",
            status="fail",
            message=f"Public HTTPS probe {url} returned non-object JSON.",
            remediation="Verify the public hostname routes to GeminiWebMCP src/server.py.",
        )

    resource = data.get("resource")
    if not isinstance(resource, str) or not resource.lower().startswith(expected_prefix.lower()):
        return CheckResult(
            id="public_https_reachability",
            status="fail",
            message=(
                f"Public HTTPS metadata at {url} has unexpected 'resource'={resource!r} "
                f"(expected prefix {expected_prefix!r})."
            ),
            remediation="Ensure MCP_PUBLIC_HOST on the auth proxy matches your public HTTPS hostname.",
        )

    return CheckResult(
        id="public_https_reachability",
        status="pass",
        message=f"Public HTTPS endpoint reachable at {url} (resource={resource!r}).",
    )


def check_tailscale_funnel(
    *,
    local_only: bool = False,
    which_fn: Any = None,
    run_fn: Any = None,
) -> CheckResult:
    if local_only:
        return CheckResult(
            id="tailscale_funnel",
            status="skip",
            message="Skipped Tailscale Funnel check (--local-only).",
        )

    lookup = which_fn or _which_executable
    ts_bin = lookup("tailscale")
    if not ts_bin:
        return CheckResult(
            id="tailscale_funnel",
            status="skip",
            message="tailscale CLI not found on PATH; skipping Funnel check.",
        )

    runner = run_fn or subprocess.run
    try:
        proc = runner(
            [ts_bin, "funnel", "status"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return CheckResult(
            id="tailscale_funnel",
            status="warn",
            message=f"Could not run `tailscale funnel status`: {exc}.",
            remediation="Verify Tailscale daemon is running if you use Tailscale Funnel.",
        )

    combined = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
    if proc.returncode != 0:
        return CheckResult(
            id="tailscale_funnel",
            status="warn",
            message=f"`tailscale funnel status` exited with code {proc.returncode}.",
            remediation="Run `tailscale funnel status` manually to verify Funnel configuration.",
        )

    low = combined.lower()
    if not combined or "no serve config" in low or "funnel off" in low:
        return CheckResult(
            id="tailscale_funnel",
            status="warn",
            message="Tailscale is installed, but Funnel does not appear to be active.",
            remediation="Enable Funnel with `tailscale funnel --bg 8020` if using Tailscale for public HTTPS.",
        )

    return CheckResult(
        id="tailscale_funnel",
        status="pass",
        message="Tailscale Funnel status is active.",
    )


# ---------------------------------------------------------------------------
# Orchestrator & CLI
# ---------------------------------------------------------------------------

def run_diagnostics(
    *,
    conf_dir: Optional[str] = None,
    local_only: bool = False,
    env: Optional[Mapping[str, str]] = None,
    version_info: Optional[Tuple[int, ...]] = None,
    is_windows: Optional[bool] = None,
    local_timeout: float = DEFAULT_LOCAL_TIMEOUT,
    remote_timeout: float = DEFAULT_REMOTE_TIMEOUT,
    local_http_get_fn: Any = None,
    remote_http_get_fn: Any = None,
    which_fn: Any = None,
    run_fn: Any = None,
) -> Dict[str, Any]:
    """Run all read-only diagnostic checks and return a structured report dict."""
    base_env: Dict[str, str] = dict(os.environ if env is None else env)
    resolved_conf_dir = _resolve_conf_dir(conf_dir, base_env)

    # Read optional <conf_dir>/env as fallback beneath explicit process env.
    known_secrets: Set[str] = set()
    env_file_safe, env_file_secrets = _parse_env_file(os.path.join(resolved_conf_dir, "env"))
    known_secrets.update(env_file_secrets)

    effective_env: Dict[str, str] = dict(env_file_safe)
    for k, v in base_env.items():
        if isinstance(k, str) and isinstance(v, str):
            effective_env[k] = v

    # Collect known secret env values solely for defensive redaction.
    for sk in ("MCP_BRIDGE_TOKEN", "MCP_TOKEN", "MCP_SECRET"):
        sv = effective_env.get(sk, "").strip()
        if sv:
            known_secrets.add(sv)

    results: List[CheckResult] = []

    # 1. Python version
    results.append(check_python_version(version_info=version_info))

    # 2. Registry validity
    reg_result, snapshot = check_registry_validity(resolved_conf_dir, effective_env, known_secrets)
    results.append(reg_result)

    # 3. Node.js / npx prerequisite
    results.append(
        check_node_npx(
            snapshot,
            effective_env,
            which_fn=which_fn,
            run_fn=run_fn,
        )
    )

    # 4. Config directory & secret file hygiene
    results.append(check_config_dir_hygiene(resolved_conf_dir, is_windows=is_windows))

    # 5. Secret files presence & store.json validity
    results.append(check_secret_files_presence(resolved_conf_dir, effective_env, known_secrets))

    # 6. Public host configuration
    pub_result, public_host = check_public_host_config(resolved_conf_dir, effective_env)
    results.append(pub_result)

    # 7. Config parity
    results.append(check_config_parity(effective_env))

    # 8. Bridge loopback & /healthz
    results.append(
        check_bridge_health(
            effective_env,
            timeout=local_timeout,
            http_get_fn=local_http_get_fn,
        )
    )

    # 9. Auth proxy loopback & /healthz
    results.append(
        check_proxy_health(
            effective_env,
            timeout=local_timeout,
            http_get_fn=local_http_get_fn,
        )
    )

    # 10. Local Admin GUI loopback & probe
    results.append(
        check_admin_health(
            effective_env,
            timeout=local_timeout,
            http_get_fn=local_http_get_fn,
        )
    )

    # 11. Public HTTPS reachability (optional unless --local-only)
    results.append(
        check_public_https_reachability(
            public_host,
            local_only=local_only,
            timeout=remote_timeout,
            http_get_fn=remote_http_get_fn,
        )
    )

    # 12. Tailscale Funnel status (optional unless --local-only)
    results.append(
        check_tailscale_funnel(
            local_only=local_only,
            which_fn=which_fn,
            run_fn=run_fn,
        )
    )

    # Defensive redaction pass across every emitted string.
    sanitized_checks: List[Dict[str, Any]] = []
    counts: Dict[str, int] = {"pass": 0, "warn": 0, "fail": 0, "skip": 0}
    for item in results:
        status = item.status if item.status in VALID_STATUSES else "fail"
        counts[status] += 1
        entry: Dict[str, Any] = {
            "id": item.id,
            "status": status,
            "message": redact_text(item.message, known_secrets),
        }
        if item.remediation:
            entry["remediation"] = redact_text(item.remediation, known_secrets)
        sanitized_checks.append(entry)

    summary = {
        "total": len(sanitized_checks),
        "pass": counts["pass"],
        "warn": counts["warn"],
        "fail": counts["fail"],
        "skip": counts["skip"],
    }
    return {
        "ok": counts["fail"] == 0,
        "summary": summary,
        "checks": sanitized_checks,
    }


def format_human_report(report: Mapping[str, Any]) -> str:
    """Format a diagnostic report dict into readable CLI text."""
    lines: List[str] = ["GeminiWebMCP Doctor", "=" * 60]
    tag_map = {"pass": "PASS", "warn": "WARN", "fail": "FAIL", "skip": "SKIP"}
    for chk in report.get("checks", []):
        tag = tag_map.get(str(chk.get("status", "")), "INFO")
        cid = chk.get("id", "unknown")
        msg = chk.get("message", "")
        lines.append(f"[{tag}] {cid}: {msg}")
        rem = chk.get("remediation")
        if rem:
            lines.append(f"       -> {rem}")
    summary = report.get("summary", {})
    lines.append("-" * 60)
    overall = "OK" if report.get("ok") else "FAILED"
    lines.append(
        f"Result: {overall} "
        f"(pass={summary.get('pass', 0)}, warn={summary.get('warn', 0)}, "
        f"fail={summary.get('fail', 0)}, skip={summary.get('skip', 0)}, "
        f"total={summary.get('total', 0)})"
    )
    return "\n".join(lines)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="doctor.py",
        description="Read-only cross-OS diagnostic CLI for GeminiWebMCP.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output.",
    )
    parser.add_argument(
        "--local-only",
        action="store_true",
        help="Skip remote/public HTTPS and Tailscale Funnel reachability checks.",
    )
    parser.add_argument(
        "--conf-dir",
        default=None,
        help="Override MCP_PROXY_CONF config directory (default: env MCP_PROXY_CONF or ~/.config/mcp-auth-proxy).",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    report = run_diagnostics(
        conf_dir=args.conf_dir,
        local_only=args.local_only,
    )
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(format_human_report(report))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
