"""Session ID hashing and read-only JSON-RPC summary formatting for proxy log ring.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any, Dict, List, Optional, Tuple

from . import routing

MAX_SUMMARY_NAME_LEN: int = 96


def hash_session_id(session_id: Optional[str]) -> str:
    """Return 8-hex SHA-256 digest of Mcp-Session-Id, or '-' when absent."""
    if not isinstance(session_id, str) or not session_id.strip():
        return "-"
    return hashlib.sha256(session_id.strip().encode("utf-8")).hexdigest()[:8]


def _clean_token(value: Any, max_len: int = MAX_SUMMARY_NAME_LEN) -> Optional[str]:
    if not isinstance(value, str):
        return None
    cleaned = "".join(ch if (0x20 < ord(ch) < 0x7F) else "_" for ch in value.strip())
    if not cleaned:
        return None
    return cleaned[:max_len]


def _extract_method_and_tool(
    msg: Any,
    max_name_len: int = MAX_SUMMARY_NAME_LEN,
) -> Tuple[str, Optional[str]]:
    if not isinstance(msg, dict):
        return "unknown", None
    method = _clean_token(msg.get("method"), max_name_len) or "unknown"
    tool: Optional[str] = None
    if method == "tools/call":
        params = msg.get("params")
        if isinstance(params, dict):
            tool = _clean_token(params.get("name"), max_name_len)
    return method, tool


def summarize_jsonrpc_body(
    body: bytes,
    headers: Any = None,
    *,
    http_method: str = "POST",
    max_name_len: int = MAX_SUMMARY_NAME_LEN,
) -> Dict[str, Any]:
    """Read-only JSON-RPC summary extracting method, tool (never arguments), and batch count."""
    if http_method != "POST":
        return {"method": http_method.lower(), "tool": None, "batch": None}
    if not body or routing._has_non_identity_encoding(headers):
        return {"method": "unknown", "tool": None, "batch": None}
    try:
        payload = json.loads(body.decode("utf-8-sig"))
    except (ValueError, UnicodeDecodeError, RecursionError):
        return {"method": "unknown", "tool": None, "batch": None}
    if isinstance(payload, dict):
        method, tool = _extract_method_and_tool(payload, max_name_len=max_name_len)
        return {"method": method, "tool": tool, "batch": None}
    if isinstance(payload, list) and payload:
        method, tool = _extract_method_and_tool(payload[0], max_name_len=max_name_len)
        return {"method": method, "tool": tool, "batch": len(payload)}
    return {"method": "unknown", "tool": None, "batch": None}


def extract_rpc_error_code(raw_chunk: bytes) -> Optional[int]:
    """Best-effort extract JSON-RPC error.code from a small JSON response chunk."""
    if not raw_chunk or len(raw_chunk) > 8192:
        return None
    try:
        parsed = json.loads(raw_chunk.decode("utf-8-sig"))
    except (ValueError, UnicodeDecodeError, RecursionError):
        return None
    if isinstance(parsed, dict):
        err = parsed.get("error")
        if isinstance(err, dict) and isinstance(err.get("code"), int):
            return int(err["code"])
    return None


def format_mcp_summary(
    *,
    server_id: str,
    client_id: str,
    sid_hash: str,
    method: str,
    status: int,
    duration_ms: int,
    tool: Optional[str] = None,
    batch: Optional[int] = None,
    rpc_err: Optional[int] = None,
) -> str:
    """Format a single redacted key=value MCP summary line for _log."""
    parts: List[str] = [
        "mcp",
        f"server={_clean_token(server_id) or 'unknown'}",
        f"client={_clean_token(client_id) or 'anonymous'}",
        f"sid={sid_hash or '-'}",
        f"method={_clean_token(method) or 'unknown'}",
    ]
    if batch is not None:
        parts.append(f"batch={int(batch)}")
    if tool:
        parts.append(f"tool={_clean_token(tool)}")
    parts.append(f"status={int(status)}")
    if rpc_err is not None:
        parts.append(f"rpc_err={int(rpc_err)}")
    parts.append(f"ms={max(0, int(duration_ms))}")
    return " ".join(parts)
