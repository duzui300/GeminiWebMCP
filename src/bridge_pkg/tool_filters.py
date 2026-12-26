"""Tool allow/deny/prefix filters, bundle config normalization, and URI template matching.

Python 3.9+ standard library only.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import fnmatch
import re
from typing import Any, Dict, List, Mapping, Optional, Pattern, Tuple

@dataclass(frozen=True)
class ToolFilter:
    """Immutable glob allow/deny tool filter and optional name prefix."""

    allow: Tuple[str, ...] = ()
    deny: Tuple[str, ...] = ()
    prefix: Optional[str] = None
    required_allow: Tuple[str, ...] = ()


def merge_tool_filters(
    base: Optional[ToolFilter],
    override: Optional[ToolFilter],
) -> Optional[ToolFilter]:
    """Merge server-level *base* filter with bundle *override* (bundle can only restrict)."""
    if base is None:
        return override
    if override is None:
        return base
    merged_deny = tuple(dict.fromkeys(base.deny + override.deny))
    merged_prefix = override.prefix if override.prefix is not None else base.prefix
    if base.allow and override.allow:
        merged_req = tuple(dict.fromkeys(base.required_allow + base.allow))
        merged_allow = override.allow
    elif base.allow:
        merged_req = base.required_allow
        merged_allow = base.allow
    else:
        merged_req = base.required_allow
        merged_allow = override.allow
    return ToolFilter(
        allow=merged_allow,
        deny=merged_deny,
        prefix=merged_prefix,
        required_allow=merged_req,
    )


def normalize_tool_filter(raw: Any) -> Optional[ToolFilter]:
    """Normalize a registry ToolFilterConfig, ToolFilter, or dict into ToolFilter."""
    if raw is None:
        return None
    if isinstance(raw, ToolFilter):
        return raw
    if isinstance(raw, Mapping):
        allow = tuple(str(p) for p in (raw.get("allow") or ()))
        deny = tuple(str(p) for p in (raw.get("deny") or ()))
        prefix = raw.get("prefix")
        return ToolFilter(allow=allow, deny=deny, prefix=str(prefix) if prefix else None)
    if hasattr(raw, "allow") and hasattr(raw, "deny"):
        prefix = getattr(raw, "prefix", None)
        return ToolFilter(
            allow=tuple(raw.allow),
            deny=tuple(raw.deny),
            prefix=str(prefix) if prefix else None,
        )
    return None


def is_tool_allowed(tool_name: str, filt: Optional[ToolFilter]) -> bool:
    """Return True iff *tool_name* passes *filt* (allow then deny; deny always wins)."""
    if filt is None:
        return True
    if filt.required_allow and not any(fnmatch.fnmatchcase(tool_name, pat) for pat in filt.required_allow):
        return False
    if filt.allow and not any(fnmatch.fnmatchcase(tool_name, pat) for pat in filt.allow):
        return False
    if filt.deny and any(fnmatch.fnmatchcase(tool_name, pat) for pat in filt.deny):
        return False
    return True


def filter_tools_list_response(
    resp: Dict[str, Any],
    filt: Optional[ToolFilter],
    *,
    default_prefix: Optional[str] = None,
) -> Dict[str, Any]:
    """Apply *filt* and prefix to a JSON-RPC ``tools/list`` response without mutating input."""
    result = resp.get("result")
    if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
        return resp
    eff_prefix = (filt.prefix if (filt is not None and filt.prefix) else None) or default_prefix
    if filt is None and not eff_prefix:
        return resp
    filtered_tools: List[Any] = []
    for item in result["tools"]:
        if not isinstance(item, dict):
            continue
        name = item.get("name")
        if not isinstance(name, str) or not name:
            continue
        if not is_tool_allowed(name, filt):
            continue
        out_item = dict(item)
        if eff_prefix:
            out_item["name"] = f"{eff_prefix}{name}"
        filtered_tools.append(out_item)
    new_result = dict(result)
    new_result["tools"] = filtered_tools
    new_resp = dict(resp)
    new_resp["result"] = new_result
    return new_resp


def rewrite_and_check_tool_call(
    msg: Dict[str, Any],
    filt: Optional[ToolFilter],
) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
    """Validate and strip prefix for a direct-route ``tools/call`` request."""
    if filt is None:
        return msg, None
    params = msg.get("params")
    if not isinstance(params, dict):
        return msg, None
    raw_name = params.get("name")
    if not isinstance(raw_name, str) or not raw_name:
        return msg, None
    upstream_name = raw_name
    if filt.prefix:
        if not raw_name.startswith(filt.prefix):
            return None, {
                "jsonrpc": "2.0",
                "id": msg.get("id"),
                "error": {"code": -32602, "message": f"Tool {raw_name!r} is not permitted"},
            }
        upstream_name = raw_name[len(filt.prefix):]
    if not upstream_name or not is_tool_allowed(upstream_name, filt):
        return None, {
            "jsonrpc": "2.0",
            "id": msg.get("id"),
            "error": {"code": -32602, "message": f"Tool {raw_name!r} is not permitted"},
        }
    if upstream_name == raw_name:
        return msg, None
    new_params = dict(params)
    new_params["name"] = upstream_name
    new_msg = dict(msg)
    new_msg["params"] = new_params
    return new_msg, None


@dataclass(frozen=True)
class BundlePoolConfig:
    """Immutable bridge runtime representation of a virtual bundle."""

    id: str
    servers: Tuple[str, ...]
    description: str = ""
    tools: Tuple[Tuple[str, ToolFilter], ...] = ()

    def tool_override_for(self, server_id: str) -> Optional[ToolFilter]:
        for sid, filt in self.tools:
            if sid == server_id:
                return filt
        return None


def normalize_bundle_config(bundle_id: str, raw: Any) -> BundlePoolConfig:
    """Normalize a registry BundleSpec, BundlePoolConfig, or dict into BundlePoolConfig."""
    if isinstance(raw, BundlePoolConfig):
        return raw
    if isinstance(raw, Mapping):
        servers = tuple(str(s) for s in (raw.get("servers") or ()))
        desc = str(raw.get("description", "") or "")
        raw_tools = raw.get("tools") or {}
    else:
        servers = tuple(getattr(raw, "servers", ()))
        desc = str(getattr(raw, "description", "") or "")
        raw_tools = getattr(raw, "tools", {}) or {}
    tool_items: List[Tuple[str, ToolFilter]] = []
    if isinstance(raw_tools, Mapping):
        for sid, tf_raw in raw_tools.items():
            tf = normalize_tool_filter(tf_raw)
            if tf is not None:
                tool_items.append((str(sid), tf))
    return BundlePoolConfig(
        id=bundle_id,
        servers=servers,
        description=desc,
        tools=tuple(tool_items),
    )


@dataclass(frozen=True)
class RouteTarget:
    """Resolved MCP route target: direct server, aggregated /mcp, or virtual bundle."""

    kind: str  # "server" | "aggregate" | "bundle" | "bundle_empty"
    target_id: str
    server_ids: Tuple[str, ...]
    bundle: Optional[BundlePoolConfig] = None


_URI_TEMPLATE_EXPR_RE = re.compile(r"\{([+#./;?&]?)[^{}]+\}")


def _compile_uri_template(uri_template: str) -> Optional[Tuple[re.Pattern[str], int]]:
    """Compile an RFC 6570 URI template into (regex, literal_specificity)."""
    if not isinstance(uri_template, str) or not uri_template or "{" not in uri_template:
        return None
    parts: List[str] = ["\\A"]
    literal_len = 0
    pos = 0
    for m in _URI_TEMPLATE_EXPR_RE.finditer(uri_template):
        lit = uri_template[pos:m.start()]
        if lit:
            parts.append(re.escape(lit))
            literal_len += len(lit)
        op = m.group(1)
        if op == "+":
            parts.append("[^?#]+")
        elif op == "#":
            parts.append("#.*")
        elif op == "/":
            parts.append("(?:/[^/?#]+)+")
        elif op in ("?", "&"):
            parts.append("(?:[?&][^#]*)?")
        elif op == ".":
            parts.append("(?:\\.[^/?#]+)+")
        else:
            parts.append("[^/?#]+")
        pos = m.end()
    tail = uri_template[pos:]
    if tail:
        parts.append(re.escape(tail))
        literal_len += len(tail)
    parts.append("\\Z")
    try:
        return re.compile("".join(parts)), literal_len
    except re.error:
        return None


