#!/usr/bin/env python3
"""One-click GeminiWebMCP launcher: detect host, supervise 3 services, open Admin.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request
import webbrowser
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence

_SRC_DIR = os.path.dirname(os.path.abspath(__file__))
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from common.cli import JsonArgumentParser
from common.config_source import (
    detect_tailscale_host,
    is_placeholder_public_host,
    normalize_public_host,
    resolve_live_public_host,
    write_public_host_settings,
)
from common.env import env_int as _env_int
from common.envfile import bootstrap_runtime_env

DEFAULT_BRIDGE_PORT = 8010
DEFAULT_PROXY_PORT = 8020
DEFAULT_ADMIN_PORT = 8030


@dataclass(frozen=True)
class ServiceSpec:
    name: str
    script: str
    port: int
    health_path: str


def _build_parser() -> argparse.ArgumentParser:
    parser = JsonArgumentParser(
        prog="launch.py",
        description=(
            "Start and supervise Bridge (:8010), OAuth Proxy (:8020), and Local Admin "
            "(:8030) together, auto-detect a Tailscale public hostname, and open the console."
        ),
    )
    parser.add_argument("--conf-dir", default=None, help="Config directory (default ~/.config/mcp-auth-proxy).")
    parser.add_argument("--public-host", default=None, help="Persist this public HTTPS hostname before launch.")
    parser.add_argument("--no-open", action="store_true", help="Do not open the Admin console in a browser.")
    parser.add_argument("--check", action="store_true", help="Print resolved launch plan read-only and exit.")
    parser.add_argument("--json", action="store_true", help="Emit JSON for --check output.")
    return parser


def _ports(env: Mapping[str, str]) -> Dict[str, int]:
    default_bridge = _env_int("MCP_UPSTREAM_PORT", DEFAULT_BRIDGE_PORT, env=env)
    return {
        "bridge": _env_int("MCP_BRIDGE_PORT", default_bridge, env=env),
        "proxy": _env_int("MCP_PROXY_PORT", DEFAULT_PROXY_PORT, env=env),
        "admin": _env_int("MCP_ADMIN_PORT", DEFAULT_ADMIN_PORT, env=env),
    }


def _resolve_plan(
    conf_dir_arg: Optional[str],
    *,
    base_env: Optional[Mapping[str, str]] = None,
) -> Dict[str, Any]:
    conf_dir, effective_env, parsed_env = bootstrap_runtime_env(
        conf_dir_arg,
        base_env=base_env,
        env_keys=("MCP_CONF_DIR", "MCP_PROXY_CONF"),
        bind_admin_key=True,
    )
    ports = _ports(effective_env)
    host, source = resolve_live_public_host(conf_dir, base_env=base_env)
    if not host:
        effective_host = str(effective_env.get("MCP_PUBLIC_HOST", "")).strip().lower().rstrip(".")
        if effective_host:
            host, source = effective_host, "runtime_env"
    base_child_env = dict(os.environ if base_env is None else base_env)
    base_child_env["MCP_PROXY_CONF"] = conf_dir
    base_child_env["MCP_CONF_DIR"] = conf_dir
    return {
        "conf_dir": conf_dir,
        "env": base_child_env,
        "env_file": parsed_env.path,
        "env_file_exists": parsed_env.exists,
        "ports": ports,
        "public_host": host,
        "public_host_source": source,
        "detected_public_host": "",
    }


def _check_plan(plan: Dict[str, Any], *, detect_fn: Callable[..., str] = detect_tailscale_host) -> Dict[str, Any]:
    host = str(plan.get("public_host") or "")
    source = str(plan.get("public_host_source") or "unset")
    if is_placeholder_public_host(host):
        host = ""
    detected = ""
    if not host:
        detected = str(detect_fn() or "")
    effective_host = host or detected
    return {
        "ok": True,
        "service": "launcher",
        "conf_dir": plan["conf_dir"],
        "env_file": plan["env_file"],
        "env_file_exists": plan["env_file_exists"],
        "ports": plan["ports"],
        "public_host": host,
        "public_host_source": source if host else "unset",
        "detected_public_host": detected,
        "effective_public_host": effective_host,
        "console_url": f"http://127.0.0.1:{plan['ports']['admin']}",
        "gemini_url": (
            f"https://{effective_host}/mcp" if effective_host
            else f"http://127.0.0.1:{plan['ports']['proxy']}/mcp"
        ),
        "services": [
            {"name": "bridge", "script": "src/bridge.py", "port": plan["ports"]["bridge"]},
            {"name": "proxy", "script": "src/server.py", "port": plan["ports"]["proxy"]},
            {"name": "admin", "script": "src/admin.py", "port": plan["ports"]["admin"]},
        ],
    }


def _persist_detected_host(
    conf_dir: str,
    plan: Dict[str, Any],
    *,
    public_host_arg: Optional[str],
    detect_fn: Callable[..., str] = detect_tailscale_host,
) -> Dict[str, Any]:
    if public_host_arg is not None and str(public_host_arg).strip():
        host = normalize_public_host(public_host_arg, allow_empty=False)
        write_public_host_settings(conf_dir, public_host=host)
        plan["public_host"] = host
        plan["public_host_source"] = "flag"
        return plan
    current = str(plan.get("public_host") or "")
    if current and not is_placeholder_public_host(current):
        return plan
    detected = str(detect_fn() or "")
    if detected:
        normalized = normalize_public_host(detected, allow_empty=False)
        write_public_host_settings(conf_dir, public_host=normalized)
        plan["public_host"] = normalized
        plan["public_host_source"] = "tailscale_detected"
        plan["detected_public_host"] = normalized
    return plan


def _http_healthy(port: int, path: str, timeout: float = 1.0) -> bool:
    url = f"http://127.0.0.1:{int(port)}{path}"
    try:
        req = urllib.request.Request(url, headers={"Host": f"127.0.0.1:{int(port)}"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (loopback only)
            return 200 <= int(getattr(resp, "status", 0)) < 300
    except (urllib.error.URLError, OSError, ValueError):
        return False


def _wait_for_health(spec: ServiceSpec, proc: subprocess.Popen[bytes], timeout: float = 20.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            return False
        if _http_healthy(spec.port, spec.health_path):
            return True
        time.sleep(0.25)
    return False


def _spawn(spec: ServiceSpec, conf_dir: str, env: Mapping[str, str]) -> subprocess.Popen[bytes]:
    script_path = os.path.join(_SRC_DIR, spec.script.replace("src/", "", 1))
    child_env = dict(env)
    child_env["PYTHONUNBUFFERED"] = "1"
    child_env["PYTHONUTF8"] = "1"
    child_env["MCP_PROXY_CONF"] = conf_dir
    child_env["MCP_CONF_DIR"] = conf_dir
    return subprocess.Popen([sys.executable, script_path, "--conf-dir", conf_dir], env=child_env)


def _terminate_all(procs: Sequence[subprocess.Popen[bytes]]) -> None:
    for proc in procs:
        if proc.poll() is None:
            try:
                proc.terminate()
            except OSError:
                pass
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline and any(p.poll() is None for p in procs):
        time.sleep(0.1)
    for proc in procs:
        if proc.poll() is None:
            try:
                proc.kill()
            except OSError:
                pass


def _supervise(
    specs: Sequence[ServiceSpec],
    conf_dir: str,
    env: Mapping[str, str],
    *,
    open_console: bool,
    console_url: str,
    sleep_fn: Callable[[float], None] = time.sleep,
    spawn_fn: Optional[Callable[[ServiceSpec, str, Mapping[str, str]], subprocess.Popen[bytes]]] = None,
) -> int:
    spawn = spawn_fn or _spawn
    procs: Dict[str, subprocess.Popen[bytes]] = {}
    started_at: Dict[str, float] = {}
    stopping = False

    def _request_stop(*_args: object) -> None:
        nonlocal stopping
        stopping = True

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, _request_stop)
        except (ValueError, OSError):
            pass

    try:
        for spec in specs:
            procs[spec.name] = spawn(spec, conf_dir, env)
            started_at[spec.name] = time.monotonic()
            print(f"[launch] started {spec.name} on 127.0.0.1:{spec.port}")
        for spec in specs:
            ready = _wait_for_health(spec, procs[spec.name], timeout=20.0)
            print(f"[launch] {spec.name} {'ready' if ready else 'not ready yet'}")
        print(f"[launch] Admin console: {console_url}")
        if open_console:
            try:
                webbrowser.open(console_url)
            except Exception:
                pass
        while not stopping:
            for spec in specs:
                proc = procs[spec.name]
                code = proc.poll()
                if code is None:
                    continue
                if stopping:
                    break
                uptime = time.monotonic() - started_at[spec.name]
                delay = 1.0 if uptime > 10.0 else min(5.0, 1.0 + uptime)
                print(f"[launch] {spec.name} exited ({code}); restarting in {delay:.1f}s")
                sleep_fn(delay)
                if stopping:
                    break
                procs[spec.name] = spawn(spec, conf_dir, env)
                started_at[spec.name] = time.monotonic()
                print(f"[launch] restarted {spec.name} pid={procs[spec.name].pid}")
            if not stopping:
                sleep_fn(0.5)
        return 0
    except KeyboardInterrupt:
        return 0
    finally:
        _terminate_all(list(procs.values()))


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        plan = _resolve_plan(args.conf_dir)
    except ValueError as exc:
        if args.json:
            print(json.dumps({"ok": False, "service": "launcher", "errors": [str(exc)]}))
        else:
            print(f"Error: {exc}", file=sys.stderr)
        return 1
    if args.check:
        report = _check_plan(plan)
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            ports = report["ports"]
            print(
                f"Launch plan OK: conf_dir={report['conf_dir']} "
                f"ports={ports['bridge']}/{ports['proxy']}/{ports['admin']} "
                f"public_host={report['effective_public_host'] or '(unset, local mode)'} "
                f"console={report['console_url']}"
            )
        return 0

    conf_dir = str(plan["conf_dir"])
    os.makedirs(conf_dir, mode=0o700, exist_ok=True)
    try:
        plan = _persist_detected_host(conf_dir, plan, public_host_arg=args.public_host)
    except (ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    ports = plan["ports"]
    host = str(plan.get("public_host") or "")
    if host:
        print(f"[launch] public host: {host} (source: {plan.get('public_host_source')})")
        print(f"[launch] Gemini connect URL: https://{host}/mcp")
    else:
        print("[launch] No Tailscale public hostname detected; running in local mode.")
        print("[launch] Set a public HTTPS host later in Admin > Advanced settings or pass --public-host.")
        print(f"[launch] Local connect URL: http://127.0.0.1:{ports['proxy']}/mcp")
    specs = [
        ServiceSpec("bridge", "src/bridge.py", ports["bridge"], "/healthz"),
        ServiceSpec("proxy", "src/server.py", ports["proxy"], "/healthz"),
        ServiceSpec("admin", "src/admin.py", ports["admin"], "/api/health"),
    ]
    console_url = f"http://127.0.0.1:{ports['admin']}"
    if os.name == "nt":
        print(f"[launch] Owner code file (read locally, never paste): {os.path.join(conf_dir, 'owner_code')}")
    else:
        print(f"[launch] Owner code file: {os.path.join(conf_dir, 'owner_code')}")
    return _supervise(
        specs,
        conf_dir,
        plan["env"],
        open_console=not args.no_open,
        console_url=console_url,
    )


if __name__ == "__main__":
    raise SystemExit(main())
