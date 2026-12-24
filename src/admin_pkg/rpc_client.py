"""Loopback HTTP RPC client for Bridge & Proxy, JSON/SSE parsing, and redaction."""

from __future__ import annotations

import http.client
import json
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from common.logging import redact_text as _common_redact_text

UPSTREAM_TIMEOUT_SECONDS = 4.0
MCP_TEST_STEP_TIMEOUT = 15.0
MAX_MCP_TEST_BODY_BYTES = 512 * 1024  # 512 KiB

SENSITIVE_HEADER_NAMES = frozenset({
    "authorization",
    "x-bridge-token",
    "cookie",
    "set-cookie",
    "x-csrf-token",
    "proxy-authorization",
})

LoopbackRequestFn = Callable[..., Tuple[Optional[int], Dict[str, str], bytes, Optional[str]]]


def redact_text(text: str, extra_secrets: Sequence[str] = ()) -> str:
    """Redact known secrets and token patterns from text."""
    return _common_redact_text(text, extra_secrets=extra_secrets, preserve_newlines_tabs=True)


def redact_headers(
    headers: Mapping[str, str],
    extra_secrets: Sequence[str] = (),
) -> Dict[str, str]:
    """Redact sensitive HTTP header values and embedded secret tokens."""
    redacted: Dict[str, str] = {}
    for k, v in headers.items():
        if k.lower() in SENSITIVE_HEADER_NAMES:
            redacted[k] = "[REDACTED]"
        else:
            redacted[k] = redact_text(str(v), extra_secrets=extra_secrets)
    return redacted


def redact_obj(obj: Any, extra_secrets: Sequence[str] = ()) -> Any:
    """Recursively redact strings inside JSON-like structures."""
    if isinstance(obj, str):
        return redact_text(obj, extra_secrets=extra_secrets)
    if isinstance(obj, list):
        return [redact_obj(item, extra_secrets=extra_secrets) for item in obj]
    if isinstance(obj, dict):
        return {k: redact_obj(v, extra_secrets=extra_secrets) for k, v in obj.items()}
    return obj


def loopback_http_request(
    port: int,
    method: str,
    path: str,
    *,
    headers: Optional[Dict[str, str]] = None,
    body: Optional[bytes] = None,
    timeout: float = UPSTREAM_TIMEOUT_SECONDS,
) -> Tuple[Optional[int], Dict[str, str], bytes, Optional[str]]:
    """Send an HTTP request strictly to 127.0.0.1:<port> with no Origin header."""
    req_headers: Dict[str, str] = {"Host": f"127.0.0.1:{port}"}
    if headers:
        for k, v in headers.items():
            if k.lower() != "origin":
                req_headers[k] = v
    conn: Optional[http.client.HTTPConnection] = None
    try:
        conn = http.client.HTTPConnection("127.0.0.1", int(port), timeout=timeout)
        conn.request(method, path, body=body, headers=req_headers)
        resp = conn.getresponse()
        raw = resp.read(MAX_MCP_TEST_BODY_BYTES + 1)
        if len(raw) > MAX_MCP_TEST_BODY_BYTES:
            raw = raw[:MAX_MCP_TEST_BODY_BYTES]
        resp_headers = {k: v for k, v in resp.getheaders()}
        return resp.status, resp_headers, raw, None
    except (OSError, http.client.HTTPException) as exc:
        return None, {}, b"", str(exc)
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def parse_json_or_sse(raw: bytes, content_type: str) -> Any:
    """Parse JSON response or JSON-RPC data frame from SSE response."""
    text = raw.decode("utf-8", errors="replace").strip()
    if not text:
        return None
    if "text/event-stream" in (content_type or "").lower():
        parsed_events: List[Any] = []
        for line in text.splitlines():
            if line.startswith("data:"):
                data_str = line[5:].strip()
                if not data_str:
                    continue
                try:
                    parsed_events.append(json.loads(data_str))
                except ValueError:
                    parsed_events.append(data_str)
        if len(parsed_events) == 1:
            return parsed_events[0]
        if parsed_events:
            return parsed_events[-1]
        return text
    try:
        return json.loads(text)
    except ValueError:
        return text


def call_bridge(
    bridge_port: int,
    bridge_token: str,
    method: str,
    path: str,
    *,
    body: Optional[bytes] = None,
    require_token: bool = True,
    timeout: float = UPSTREAM_TIMEOUT_SECONDS,
    http_request: LoopbackRequestFn = loopback_http_request,
) -> Tuple[Optional[int], Any, Optional[str]]:
    """Invoke a loopback Bridge endpoint with optional X-Bridge-Token and no Origin."""
    headers: Dict[str, str] = {}
    if require_token and bridge_token:
        headers["X-Bridge-Token"] = bridge_token
    if body is not None:
        headers["Content-Type"] = "application/json"
    status, resp_headers, raw, err = http_request(
        bridge_port,
        method,
        path,
        headers=headers,
        body=body,
        timeout=timeout,
    )
    if err is not None:
        return None, None, err
    parsed = parse_json_or_sse(raw, resp_headers.get("Content-Type", ""))
    return status, parsed, None


def call_proxy(
    proxy_port: int,
    bridge_token: str,
    method: str,
    path: str,
    *,
    body: Optional[bytes] = None,
    timeout: float = UPSTREAM_TIMEOUT_SECONDS,
    http_request: LoopbackRequestFn = loopback_http_request,
) -> Tuple[Optional[int], Any, Optional[str]]:
    """Invoke a loopback Proxy internal endpoint with X-Bridge-Token and no Origin."""
    headers: Dict[str, str] = {}
    if bridge_token:
        headers["X-Bridge-Token"] = bridge_token
    if body is not None:
        headers["Content-Type"] = "application/json"
    status, resp_headers, raw, err = http_request(
        proxy_port,
        method,
        path,
        headers=headers,
        body=body,
        timeout=timeout,
    )
    if err is not None:
        return None, None, err
    parsed = parse_json_or_sse(raw, resp_headers.get("Content-Type", ""))
    return status, parsed, None
