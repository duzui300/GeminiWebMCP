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
import hmac
import os
import secrets
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CLIENT_SOCKET_TIMEOUT = float(os.environ.get("MCP_CLIENT_TIMEOUT", "30"))


def _env_int(name, default, minimum=1):
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        return max(minimum, int(raw))
    except ValueError:
        return default


MAX_CONNECTIONS = _env_int("MCP_MAX_CONNECTIONS", 32, minimum=1)


class BoundedRedirectServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address, handler_cls, max_connections=None):
        cap = MAX_CONNECTIONS if max_connections is None else max(1, int(max_connections))
        self._conn_sem = threading.BoundedSemaphore(cap)
        super().__init__(server_address, handler_cls)

    def process_request(self, request, client_address):
        if not self._conn_sem.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._conn_sem.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._conn_sem.release()


def validate_location(location):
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


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    loc_file = os.path.expanduser(
        args[0] if len(args) > 0 else "~/.config/mcp-auth-proxy/loc.txt"
    )
    port = int(args[1]) if len(args) > 1 else 18799
    ttl = int(args[2]) if len(args) > 2 else 180

    with open(loc_file, "r", encoding="utf-8") as f:
        location = f.read().strip()

    if not validate_location(location):
        raise SystemExit("invalid redirect location in " + loc_file)

    token = "go-" + secrets.token_urlsafe(24)
    served_lock = threading.Lock()
    served = False

    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            super().setup()
            if CLIENT_SOCKET_TIMEOUT > 0:
                self.connection.settimeout(CLIENT_SOCKET_TIMEOUT)

        def do_GET(self):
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

        def log_message(self, *args):
            pass

    srv = BoundedRedirectServer(("127.0.0.1", port), Handler)
    timer = threading.Timer(ttl, srv.shutdown)
    timer.daemon = True
    timer.start()

    print(f"open (one-shot, {ttl}s TTL): http://127.0.0.1:{port}/{token}", flush=True)
    try:
        srv.serve_forever()
    finally:
        timer.cancel()
        srv.server_close()


if __name__ == "__main__":
    main()
