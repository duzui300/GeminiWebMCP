#!/usr/bin/env python3
"""Serve an OAuth approval redirect Location behind a short one-shot token URL.

The Location produced by approve_latest.py is ~1,200 characters of
high-entropy text (the `state` parameter alone is ~1,000). If an agent or a
human copies it through chat, part of it can silently change, and Google
then rejects the redirect (KeymasterException: Ciphertext HMAC does not
verify). This helper avoids transcription entirely:

1. Save the Location to a 0600 file under the config directory:
       (umask 077 && python3 src/approve_latest.py | grep '^LOCATION:' | sed 's/^LOCATION: //' > ~/.config/mcp-auth-proxy/loc.txt)
2. Run this script. It prints a random one-shot path (192-bit token) and
   exits automatically after the first redirect or after TTL seconds (default 180).
3. Expose this port on a spare public route (e.g. `tailscale funnel
   --bg --https=10000 http://127.0.0.1:18799`) and open
   https://<host>:10000/go-<token> in the browser that started the flow.
4. Afterwards: turn the funnel route off (`tailscale funnel --https=10000 off`)
   and remove the location file (`rm -f ~/.config/mcp-auth-proxy/loc.txt`).

Usage: approve_redirect.py [location_file] [port] [ttl_seconds]
"""
from __future__ import annotations

import argparse
import hmac
import json
import math
import os
import secrets
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler
from typing import Any, Optional, Sequence, Tuple, Type

_SRC_DIR = os.path.dirname(os.path.abspath(__file__))
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

try:
    from common.cli import JsonArgumentParser
    from common.env import (
        env_int as _common_env_int,
        resolve_conf_dir as _common_resolve_conf_dir,
    )
    from common.http_server import BoundedThreadingHTTPServer
except ImportError:
    from .common.cli import JsonArgumentParser  # type: ignore[no-redef]
    from .common.env import (  # type: ignore[no-redef]
        env_int as _common_env_int,
        resolve_conf_dir as _common_resolve_conf_dir,
    )
    from .common.http_server import BoundedThreadingHTTPServer  # type: ignore[no-redef]


DEFAULT_CLIENT_SOCKET_TIMEOUT = 30.0
CLIENT_SOCKET_TIMEOUT: float = DEFAULT_CLIENT_SOCKET_TIMEOUT


def _env_int(name: str, default: int, minimum: int = 1) -> int:
    return _common_env_int(name, default, minimum=minimum, on_invalid="default")


def _resolve_client_timeout() -> float:
    raw = os.environ.get("MCP_CLIENT_TIMEOUT")
    if raw is None or not str(raw).strip():
        val = float(CLIENT_SOCKET_TIMEOUT)
    else:
        try:
            val = float(str(raw).strip())
        except ValueError as exc:
            raise ValueError(f"invalid MCP_CLIENT_TIMEOUT: {raw!r}") from exc
    if not math.isfinite(val) or val < 0:
        raise ValueError(f"MCP_CLIENT_TIMEOUT must be a finite non-negative number, got {raw!r}")
    return val


MAX_CONNECTIONS = _env_int("MCP_MAX_CONNECTIONS", 32, minimum=1)


class BoundedRedirectServer(BoundedThreadingHTTPServer):
    def __init__(
        self,
        server_address: Tuple[str, int],
        handler_cls: Type[Any],
        max_connections: Optional[int] = None,
    ) -> None:
        cap = MAX_CONNECTIONS if max_connections is None else max(1, int(max_connections))
        super().__init__(server_address, handler_cls, max_connections=cap)


def validate_location(location: object) -> bool:
    """Return True iff location is a safe, well-formed https URL with a hostname."""
    if not isinstance(location, str) or not location or "\\" in location:
        return False
    if any(c.isspace() or ord(c) < 0x20 or 0x7f <= ord(c) <= 0x9f or c in "\u2028\u2029" for c in location):
        return False
    try:
        u = urllib.parse.urlsplit(location)
        _ = u.port
    except ValueError:
        return False
    if u.username is not None or u.password is not None:
        return False
    return u.scheme == "https" and bool(u.hostname)


def _build_parser() -> argparse.ArgumentParser:
    parser = JsonArgumentParser(
        prog="approve_redirect.py",
        description="Serve an OAuth approval redirect Location behind a short one-shot token URL.",
    )
    parser.add_argument(
        "location_file",
        nargs="?",
        default=None,
        help="Path to file containing the HTTPS redirect Location (default: <conf-dir>/loc.txt).",
    )
    parser.add_argument(
        "port",
        nargs="?",
        default="18799",
        help="Loopback TCP port to listen on (0..65535; default: 18799).",
    )
    parser.add_argument(
        "ttl_seconds",
        nargs="?",
        default="180",
        help="Auto-shutdown timeout in seconds (>= 1; default: 180).",
    )
    parser.add_argument(
        "--conf-dir",
        default=None,
        help="Config directory used for default loc.txt (default: MCP_PROXY_CONF or ~/.config/mcp-auth-proxy).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output.",
    )
    return parser


def _emit_error(as_json: bool, message: str) -> int:
    if as_json:
        print(json.dumps({"ok": False, "error": message}, indent=2), flush=True)
    else:
        print(f"Error: {message}", file=sys.stderr, flush=True)
    return 1


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        client_timeout = _resolve_client_timeout()
    except ValueError as exc:
        return _emit_error(args.json, str(exc))

    if args.location_file is not None:
        loc_file = os.path.expanduser(args.location_file)
    else:
        conf_dir = _common_resolve_conf_dir(args.conf_dir)
        loc_file = os.path.join(conf_dir, "loc.txt")

    try:
        port = int(str(args.port).strip())
    except ValueError:
        return _emit_error(args.json, f"invalid port: {args.port!r}")
    if port < 0 or port > 65535:
        return _emit_error(args.json, f"port must be between 0 and 65535, got {port}")

    try:
        ttl = int(str(args.ttl_seconds).strip())
    except ValueError:
        return _emit_error(args.json, f"invalid ttl_seconds: {args.ttl_seconds!r}")
    if ttl < 1:
        return _emit_error(args.json, f"ttl_seconds must be >= 1, got {ttl}")

    try:
        with open(loc_file, "r", encoding="utf-8") as f:
            location = f.read().strip()
    except (FileNotFoundError, OSError) as exc:
        return _emit_error(args.json, f"failed to read location file {loc_file!r}: {exc}")

    if not validate_location(location):
        return _emit_error(args.json, f"invalid redirect location in {loc_file}")

    token = "go-" + secrets.token_urlsafe(24)
    served_lock = threading.Lock()
    served = False

    class Handler(BaseHTTPRequestHandler):
        def setup(self) -> None:
            super().setup()
            if client_timeout > 0:
                self.connection.settimeout(client_timeout)

        def do_GET(self) -> None:
            nonlocal served
            matched = False
            if hmac.compare_digest(
                self.path.encode("utf-8", "surrogatepass"),
                ("/" + token).encode("utf-8"),
            ):
                with served_lock:
                    if not served:
                        served = True
                        matched = True
            if matched:
                self.send_response(302)
                self.send_header("Location", location)
                self.send_header("Cache-Control", "no-store")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("Content-Length", "0")
                self.end_headers()
                threading.Thread(target=self.server.shutdown, daemon=True).start()
            else:
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()

        def log_message(self, *args: Any) -> None:
            pass

    try:
        srv = BoundedRedirectServer(("127.0.0.1", port), Handler)
    except OSError as exc:
        return _emit_error(args.json, f"failed to bind 127.0.0.1:{port}: {exc}")

    bound_port = int(srv.server_address[1])
    one_shot_url = f"http://127.0.0.1:{bound_port}/{token}"
    timer = threading.Timer(ttl, srv.shutdown)
    timer.daemon = True
    timer.start()

    if args.json:
        print(json.dumps({
            "ok": True,
            "url": one_shot_url,
            "port": bound_port,
            "ttl_seconds": ttl,
            "location_file": loc_file,
        }, indent=2), flush=True)
    else:
        print(f"open (one-shot, {ttl}s TTL): {one_shot_url}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        timer.cancel()
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
