"""Claude Desktop / Cursor mcpServers importer and preflight executable checks.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import json
import os
import re
import shutil
from types import MappingProxyType
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from .models import (
    DEFAULT_SCOPES,
    SCHEMA_VERSION,
    ImportResult,
    RegistryCorruptError,
    RegistryError,
    RegistrySnapshot,
    RegistryValidationError,
    ServerSpec,
)
from .persistence import (
    ServerRegistry,
    _which_executable,
    get_registry_path,
    load_registry,
    save_registry,
)
from .validation import (
    _default_pool_config,
    _validate_server_entry,
    normalize_server_id,
    validate_registry_data,
)

def parse_mcp_servers_config(
    data: Any,
    *,
    env: Optional[Mapping[str, str]] = None,
) -> Tuple[Dict[str, Dict[str, Any]], Dict[str, str]]:
    """Parse a standard ``{"mcpServers": {...}}`` object into validated server dicts.

    Returns ``(servers_dict, renamed_ids)`` where ``renamed_ids`` maps original
    raw keys to normalized slug IDs when normalization changed the key.
    """
    if not isinstance(data, dict):
        raise RegistryValidationError(
            f"mcpServers config root must be a JSON object, got {type(data).__name__}"
        )

    raw_mcp_servers = data.get("mcpServers")
    if not isinstance(raw_mcp_servers, dict) or len(raw_mcp_servers) == 0:
        raise RegistryValidationError(
            "mcpServers: must be a non-empty object mapping server names to configs"
        )

    errors: List[str] = []
    defaults = _default_pool_config(env=env)
    normalized_servers: Dict[str, Dict[str, Any]] = {}
    origin_by_slug: Dict[str, str] = {}
    renamed_ids: Dict[str, str] = {}

    for raw_id, raw_entry in raw_mcp_servers.items():
        try:
            slug = normalize_server_id(raw_id)
        except RegistryValidationError as exc:
            errors.extend(exc.errors)
            continue

        if slug in origin_by_slug:
            errors.append(
                f"mcpServers: ID collision between {origin_by_slug[slug]!r} and "
                f"{raw_id!r} (both normalize to {slug!r})"
            )
            continue
        origin_by_slug[slug] = raw_id
        if slug != raw_id:
            renamed_ids[raw_id] = slug

        if not isinstance(raw_entry, dict):
            errors.append(
                f"mcpServers.{raw_id}: must be an object, got {type(raw_entry).__name__}"
            )
            continue

        candidate: Dict[str, Any] = {}
        if "command" in raw_entry:
            candidate["command"] = raw_entry["command"]
        if "args" in raw_entry:
            candidate["args"] = raw_entry["args"]
        if "env" in raw_entry:
            candidate["env"] = raw_entry["env"]
        if "cwd" in raw_entry:
            candidate["cwd"] = raw_entry["cwd"]
        if "description" in raw_entry:
            candidate["description"] = raw_entry["description"]
        if "pool" in raw_entry:
            candidate["pool"] = raw_entry["pool"]
        if "auth" in raw_entry:
            candidate["auth"] = raw_entry["auth"]
        if "tools" in raw_entry:
            candidate["tools"] = raw_entry["tools"]
        if "host_alias" in raw_entry:
            candidate["host_alias"] = raw_entry["host_alias"]

        if "enabled" in raw_entry:
            candidate["enabled"] = raw_entry["enabled"]
        elif "disabled" in raw_entry:
            if isinstance(raw_entry["disabled"], bool):
                candidate["enabled"] = not raw_entry["disabled"]
            else:
                errors.append(
                    f"mcpServers.{raw_id}.disabled: must be a boolean, "
                    f"got {type(raw_entry['disabled']).__name__}"
                )
                continue

        spec = _validate_server_entry(slug, candidate, defaults, errors)
        if spec is not None:
            normalized_servers[slug] = spec.to_dict()

    if errors:
        summary = "Invalid mcpServers import config:\n  - " + "\n  - ".join(errors)
        raise RegistryValidationError(summary, errors=errors)

    return normalized_servers, renamed_ids


def import_mcp_servers(
    source_path: str,
    *,
    target_path: Optional[str] = None,
    conf_dir: Optional[str] = None,
    mode: str = "merge",
    default_server: Optional[str] = None,
    dry_run: bool = False,
    env: Optional[Mapping[str, str]] = None,
) -> ImportResult:
    """Import a Claude Desktop / Cursor ``mcpServers`` JSON file into the registry."""
    if mode not in ("merge", "replace"):
        raise RegistryValidationError(f"mode: must be 'merge' or 'replace', got {mode!r}")

    src = os.path.expanduser(source_path)
    try:
        with open(src, "r", encoding="utf-8") as f:
            raw_source = json.load(f)
    except FileNotFoundError as exc:
        raise RegistryError(f"import source file not found: {src!r}") from exc
    except json.JSONDecodeError as exc:
        raise RegistryCorruptError(f"invalid JSON in import source {src!r}: {exc}") from exc
    except OSError as exc:
        raise RegistryError(f"failed to read import source {src!r}: {exc}") from exc

    imported_servers, renamed_ids = parse_mcp_servers_config(raw_source, env=env)
    resolved_target = get_registry_path(target_path, env=env, conf_dir=conf_dir)

    merged_servers: Dict[str, Dict[str, Any]] = {}
    existing_default: Optional[str] = None
    existing_snapshot: Optional[RegistrySnapshot] = None

    if mode == "merge" and os.path.exists(resolved_target):
        existing_snapshot = load_registry(path=resolved_target, env=env)
        for sid, spec in existing_snapshot.servers.items():
            merged_servers[sid] = spec.to_dict()
        existing_default = existing_snapshot.default_server

    for sid, spec_dict in imported_servers.items():
        merged_servers[sid] = spec_dict

    chosen_default: Optional[str] = None
    if default_server is not None:
        if default_server in merged_servers:
            chosen_default = default_server
        elif default_server in renamed_ids:
            chosen_default = renamed_ids[default_server]
        else:
            chosen_default = default_server
    elif (
        mode == "merge"
        and existing_default is not None
        and existing_default in merged_servers
        and merged_servers[existing_default].get("enabled", True)
    ):
        chosen_default = existing_default
    else:
        for sid in imported_servers:
            if merged_servers[sid].get("enabled", True):
                chosen_default = sid
                break
        if chosen_default is None:
            for sid, spec_dict in merged_servers.items():
                if spec_dict.get("enabled", True):
                    chosen_default = sid
                    break

    final_payload: Dict[str, Any] = {
        "version": SCHEMA_VERSION,
        "default_server": chosen_default or "",
        "servers": merged_servers,
    }
    if mode == "merge" and existing_snapshot is not None:
        if existing_snapshot.aggregate_mode is not None:
            final_payload["aggregate_mode"] = existing_snapshot.aggregate_mode
        preserved_bundles: Dict[str, Dict[str, Any]] = {}
        for bid, bundle in existing_snapshot.bundles.items():
            if bid in merged_servers:
                continue
            if all(member in merged_servers for member in bundle.servers):
                preserved_bundles[bid] = bundle.to_dict()
        if preserved_bundles:
            final_payload["bundles"] = preserved_bundles

    # Always validate the final merged/replaced registry before writing.
    snapshot = validate_registry_data(final_payload, source_path=resolved_target, env=env)

    if not dry_run:
        snapshot = save_registry(snapshot, path=resolved_target, env=env)

    return ImportResult(
        target_path=resolved_target,
        mode=mode,
        imported_ids=tuple(imported_servers.keys()),
        renamed_ids=MappingProxyType(renamed_ids),
        default_server=snapshot.default_server,
        total_servers=len(snapshot.servers),
        written=not dry_run,
    )


# ---------------------------------------------------------------------------
# Preflight validation & client connection snippet builders (pure stdlib)
# ---------------------------------------------------------------------------

_MASKED_SECRET_PLACEHOLDERS = frozenset({"••••••••", "[MASKED]", "***", "<REDACTED>"})
_SECRET_ENV_KEY_RE = re.compile(
    r"(?:TOKEN|SECRET|API[_-]?KEY|PASSWORD|PASSWD|CREDENTIAL|AUTH|BEARER|PRIVATE[_-]?KEY|PAT)\Z|"
    r"(?:^|_)(?:TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|APIKEY|AUTH|PRIVATE_KEY|ACCESS_KEY|SECRET_KEY)(?:_|$)",
    re.IGNORECASE,
)
_SECRET_ENV_VALUE_RE = re.compile(
    r"\A(?:ghp_|gho_|ghu_|ghs_|github_pat_|sk-|sk_|xox[baprs]-|AIza[0-9A-Za-z_-]{10,}|"
    r"AKIA[0-9A-Z]{12,}|glpat-|npm_[A-Za-z0-9]{10,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})"
)


def _looks_like_plaintext_secret(key: str, value: str) -> bool:
    """Return True if an env key/value pair looks like a plaintext secret (never echoes value)."""
    if not isinstance(value, str):
        return False
    stripped = value.strip()
    if not stripped or stripped in _MASKED_SECRET_PLACEHOLDERS:
        return False
    # Ignore obvious env-var interpolation placeholders like ${TOKEN} or $TOKEN or <TOKEN>
    if (
        (stripped.startswith("${") and stripped.endswith("}"))
        or (stripped.startswith("<") and stripped.endswith(">"))
    ):
        return False
    if _SECRET_ENV_VALUE_RE.match(stripped):
        return True
    if isinstance(key, str) and _SECRET_ENV_KEY_RE.search(key):
        return len(stripped) >= 6
    return False


def preflight_server_spec(
    server_id: str,
    command: Optional[str],
    *,
    cwd: Optional[str] = None,
    env: Optional[Mapping[str, Any]] = None,
) -> List[Dict[str, Any]]:
    """Run non-blocking local preflight checks for a single server spec.

    Checks:
      1. ``command`` availability on PATH (or executable file if path-qualified).
      2. ``cwd`` directory existence when specified.
      3. Plaintext secret-like ``env`` values (never echoes raw secret values).
    """
    warnings: List[Dict[str, Any]] = []
    sid = str(server_id or "server")

    # 1. Command check
    if isinstance(command, str) and command.strip():
        cmd = command.strip()
        has_sep = cmd.startswith("~") or ("/" in cmd) or ("\\" in cmd) or (os.sep in cmd)
        if has_sep:
            expanded_cmd = os.path.expanduser(cmd)
            if os.name == "nt" and expanded_cmd.lower().endswith(".ps1"):
                warnings.append({
                    "field": "command",
                    "server_id": sid,
                    "code": "command_unlaunchable_ps1",
                    "severity": "warning",
                    "message": (
                        f"{sid}: command {cmd!r} is a .ps1 PowerShell script that cannot be spawned "
                        "directly; use a .cmd/.bat/.exe shim or invoke powershell.exe -File"
                    ),
                })
            elif os.name == "nt" and expanded_cmd.lower().endswith((".cmd", ".bat", ".exe", ".com")):
                if not os.path.isfile(expanded_cmd):
                    warnings.append({
                        "field": "command",
                        "server_id": sid,
                        "code": "command_not_found",
                        "severity": "warning",
                        "message": f"{sid}: command {cmd!r} not found or not executable",
                    })
            elif not (os.path.isfile(expanded_cmd) and os.access(expanded_cmd, os.X_OK)):
                warnings.append({
                    "field": "command",
                    "server_id": sid,
                    "code": "command_not_found",
                    "severity": "warning",
                    "message": f"{sid}: command {cmd!r} not found or not executable",
                })
        else:
            if os.name == "nt":
                launchable = _which_executable(cmd)
                if launchable is None:
                    raw_found = shutil.which(cmd) or shutil.which(f"{cmd}.ps1")
                    if raw_found and raw_found.lower().endswith(".ps1"):
                        warnings.append({
                            "field": "command",
                            "server_id": sid,
                            "code": "command_unlaunchable_ps1",
                            "severity": "warning",
                            "message": (
                                f"{sid}: command {cmd!r} only resolved to PowerShell script {raw_found!r}, "
                                "which cannot be spawned directly; install a .cmd/.bat/.exe shim"
                            ),
                        })
                    else:
                        warnings.append({
                            "field": "command",
                            "server_id": sid,
                            "code": "command_not_found",
                            "severity": "warning",
                            "message": f"{sid}: command {cmd!r} not found on PATH",
                        })
            elif shutil.which(cmd) is None:
                warnings.append({
                    "field": "command",
                    "server_id": sid,
                    "code": "command_not_found",
                    "severity": "warning",
                    "message": f"{sid}: command {cmd!r} not found on PATH",
                })

    # 2. Working directory check
    if isinstance(cwd, str) and cwd.strip():
        cwd_clean = cwd.strip()
        expanded_cwd = os.path.expanduser(cwd_clean)
        if not os.path.isdir(expanded_cwd):
            warnings.append({
                "field": "cwd",
                "server_id": sid,
                "code": "cwd_not_found",
                "severity": "warning",
                "message": f"{sid}: cwd {cwd_clean!r} does not exist",
            })

    # 3. Plaintext secret heuristic on env values (NEVER include raw value)
    if isinstance(env, Mapping):
        for key in sorted(env.keys()):
            val = env.get(key)
            if isinstance(key, str) and isinstance(val, str) and _looks_like_plaintext_secret(key, val):
                warnings.append({
                    "field": f"env.{key}",
                    "server_id": sid,
                    "code": "plaintext_secret",
                    "severity": "warning",
                    "message": f"{sid}: env.{key} looks like a plaintext secret (masked on save)",
                })

    return warnings


def preflight_servers_map(
    servers_map: Mapping[str, Mapping[str, Any]],
) -> List[Dict[str, Any]]:
    """Run ``preflight_server_spec`` across a mapping of server ID -> spec dict."""
    all_warnings: List[Dict[str, Any]] = []
    for sid, spec in servers_map.items():
        if not isinstance(spec, Mapping):
            continue
        all_warnings.extend(
            preflight_server_spec(
                str(sid),
                spec.get("command") if isinstance(spec.get("command"), str) else None,
                cwd=spec.get("cwd") if isinstance(spec.get("cwd"), str) else None,
                env=spec.get("env") if isinstance(spec.get("env"), Mapping) else None,
            )
        )
    return all_warnings

