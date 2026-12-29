"""Shared TypedDict and Protocol definitions for GeminiWebMCP (Python 3.9+ stdlib only)."""
from __future__ import annotations

from typing import (
    Any,
    Dict,
    List,
    Mapping,
    Optional,
    Protocol,
    Sequence,
    Tuple,
    TypedDict,
    Union,
    runtime_checkable,
)

# ---------------------------------------------------------------------------
# JSON-RPC 2.0 Types
# ---------------------------------------------------------------------------

JsonRpcId = Union[str, int, None]


class JsonRpcErrorDict(TypedDict, total=False):
    code: int
    message: str
    data: Any


class JsonRpcMessageDict(TypedDict, total=False):
    jsonrpc: str
    id: JsonRpcId
    method: str
    params: Dict[str, Any]
    result: Any
    error: JsonRpcErrorDict


# ---------------------------------------------------------------------------
# Registry Types
# ---------------------------------------------------------------------------

class PoolConfigDict(TypedDict, total=False):
    pool_size: int
    idle_ttl: float
    rpc_timeout: float
    init_timeout: float
    prewarm: bool
    isolation: str
    recycle_on_close: bool


class ToolFilterDict(TypedDict, total=False):
    prefix: Optional[str]
    allow: List[str]
    deny: List[str]


class AuthConfigDict(TypedDict, total=False):
    scopes: List[str]


class BundleSpecDict(TypedDict, total=False):
    id: str
    servers: List[str]
    enabled: bool
    description: str
    host_alias: Optional[str]
    auth: AuthConfigDict
    tools: Dict[str, ToolFilterDict]
    tool_overrides: Dict[str, ToolFilterDict]


class ServerSpecDict(TypedDict, total=False):
    id: str
    command: str
    args: List[str]
    env: Dict[str, str]
    cwd: Optional[str]
    enabled: bool
    description: str
    host_alias: Optional[str]
    pool: PoolConfigDict
    tools: ToolFilterDict
    auth: AuthConfigDict


class RegistryDict(TypedDict, total=False):
    version: int
    schema_version: int
    default_server: Optional[str]
    aggregate_mode: str
    tool_separator: str
    servers: Dict[str, ServerSpecDict]
    bundles: Dict[str, BundleSpecDict]


# ---------------------------------------------------------------------------
# OAuth Store Types
# ---------------------------------------------------------------------------

class OAuthPendingRecord(TypedDict, total=False):
    request_id: str
    client_id: str
    client_name: str
    redirect_uri: str
    redirect_host_trusted: bool
    scope: str
    resource: str
    server_id: str
    code_challenge: Optional[str]
    code_challenge_method: str
    state: str
    csrf_hash: str
    origin_host: str
    redirect_url: Optional[str]
    decided_via: str
    decided_at: float
    target_kind: str
    target_members: List[str]
    created_at: float
    expires_at: float
    status: str


class OAuthClientRecord(TypedDict, total=False):
    client_id: str
    name: str
    auth_method: str
    redirect_uris: List[str]
    secret: str
    created: float


class OAuthTokenRecord(TypedDict, total=False):
    client_id: str
    scope: str
    resource: str
    server_id: str
    target_kind: str
    target_members: List[str]
    created: float
    exp: float
    non_expiring: bool


class OAuthStoreDict(TypedDict, total=False):
    clients: Dict[str, OAuthClientRecord]
    codes: Dict[str, Dict[str, Any]]
    access: Dict[str, OAuthTokenRecord]
    refresh: Dict[str, OAuthTokenRecord]
    pending: Dict[str, OAuthPendingRecord]
    revoked_clients: Dict[str, int]


class SanitizedPendingDict(TypedDict):
    request_id: str
    client_id: str
    client_name: str
    redirect_uri: str
    redirect_host_trusted: bool
    scope: str
    resource: str
    code_challenge_method: str
    created_at: float
    expires_at: float
    status: str


class SanitizedClientDict(TypedDict):
    client_id: str
    client_name: str
    auth_method: str
    redirect_uris: List[str]
    has_secret: bool
    created_at: float


class SanitizedTokenDict(TypedDict):
    token_id: str
    token_preview: str
    type: str
    client_id: str
    scope: str
    resource: str
    created_at: float
    expires_at: float
    non_expiring: bool


class SanitizedOAuthStateDict(TypedDict, total=False):
    pending: List[SanitizedPendingDict]
    clients: List[SanitizedClientDict]
    tokens: List[SanitizedTokenDict]
    source: str
    proxy_reachable: bool
    proxy_error: str


# ---------------------------------------------------------------------------
# Diagnostics Types
# ---------------------------------------------------------------------------

class CheckResultDict(TypedDict, total=False):
    id: str
    status: str
    message: str
    remediation: str
    category: str
    label: str


DiagnosticsSummaryDict = TypedDict(
    "DiagnosticsSummaryDict",
    {
        "total": int,
        "pass": int,
        "warn": int,
        "fail": int,
        "skip": int,
    },
    total=False,
)


class DiagnosticsReportDict(TypedDict, total=False):
    ok: bool
    local_only: bool
    conf_dir: str
    platform: str
    summary: DiagnosticsSummaryDict
    checks: List[CheckResultDict]


# ---------------------------------------------------------------------------
# Admin API Types
# ---------------------------------------------------------------------------

class ApiErrorItem(TypedDict, total=False):
    field: str
    server_id: Optional[str]
    message: str
    code: str


class LogEntryDict(TypedDict, total=False):
    seq: int
    ts: Union[str, float]
    timestamp: str
    level: str
    service: str
    message: str
    epoch: str


class WorkerStatsDict(TypedDict):
    slot: int
    pid: Optional[int]
    alive: bool
    initialized: bool
    in_flight: int
    active_streams: int
    pending_inits: int
    last_rpc_age_s: Optional[float]
    server_info: Optional[Dict[str, Any]]
    protocol_version: Optional[str]
    total_requests: int
    restarts: int
    reaps: int


# ---------------------------------------------------------------------------
# Structural Protocols
# ---------------------------------------------------------------------------

@runtime_checkable
class HeadersLike(Protocol):
    def get(self, name: str, failobj: Any = None) -> Any: ...
    def get_all(self, name: str, failobj: Any = None) -> Optional[List[str]]: ...


@runtime_checkable
class ReadableStream(Protocol):
    def read(self, size: int = -1) -> bytes: ...
    def readline(self, size: int = -1) -> bytes: ...


@runtime_checkable
class SocketLike(Protocol):
    def gettimeout(self) -> Optional[float]: ...
    def settimeout(self, value: Optional[float]) -> None: ...


@runtime_checkable
class HttpBodyHandlerProtocol(Protocol):
    headers: Any
    rfile: Any
    close_connection: bool


class BridgeHandlerProtocol(Protocol):
    headers: Any
    rfile: Any
    wfile: Any
    close_connection: bool
    server: Any
    path: str
    command: str

    def _cfg(self, facade_name: str, field_name: str) -> Any: ...
    def _send_json(
        self,
        status: int,
        obj: Any,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> None: ...
    def _send_mcp_payload(
        self,
        obj: Any,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> None: ...
    def _read_body(self) -> Tuple[Optional[bytes], int]: ...
    def _client_id_header(self) -> Optional[str]: ...
    def send_response(self, code: int, message: Optional[str] = None) -> None: ...
    def send_header(self, keyword: str, value: str) -> None: ...
    def end_headers(self) -> None: ...


class ProxyHandlerProtocol(Protocol):
    headers: Any
    rfile: Any
    wfile: Any
    close_connection: bool
    server: Any
    path: str
    command: str
    client_address: Tuple[Any, ...]

    def address_string(self) -> str: ...
    def send_response(self, code: int, message: Optional[str] = None) -> None: ...
    def send_header(self, keyword: str, value: str) -> None: ...
    def end_headers(self) -> None: ...
    def log_error(self, format: str, *args: Any) -> None: ...
    def _body(self, max_bytes: Optional[int] = None) -> Tuple[Optional[bytes], int]: ...
    def _read_chunked(self, max_bytes: Optional[int] = None) -> Tuple[Optional[bytes], int]: ...
    def _dcr(self) -> None: ...
    def _authorize_form(self, parsed: Any) -> None: ...
    def _authorize_status(self, parsed: Any) -> None: ...
    def _authorize_submit(self) -> None: ...
    def _token(self) -> None: ...
    def _handle_internal(self, parsed: Any) -> None: ...
    def _proxy_mcp(self, parsed: Any, route: Any) -> None: ...


class AdminHandlerProtocol(Protocol):
    headers: Any
    rfile: Any
    wfile: Any
    close_connection: bool
    request_version: str
    command: str
    _response_sent: bool
    _body_consumed: bool

    def send_response(self, code: int, message: Optional[str] = None) -> None: ...
    def send_header(self, keyword: str, value: str) -> None: ...
    def end_headers(self) -> None: ...
    def _validate_body_framing(self) -> Tuple[Optional[int], Optional[Tuple[int, str]]]: ...
    def _prepare_connection_for_response(self, status: int) -> None: ...


class McpTestRequestDict(TypedDict):
    target: str
    server_id: str
    mcp_path: str
    tool_name: Optional[str]
    confirm_tool_call: bool
    tool_args: Dict[str, Any]
    protocol_version: str
    accept: str


class McpTestStepRecord(TypedDict):
    step: str
    method: str
    path: str
    ok: bool
    status: Optional[int]
    latency_ms: float
    error: Optional[str]
    hint: Optional[str]
    request_headers: Dict[str, str]
    request_body: Any
    response_headers: Dict[str, str]
    response_body: Any


class McpTestResultDict(TypedDict):
    ok: bool
    hint: Optional[str]
    target: str
    endpoint: str
    server_id: str
    protocol_version: Optional[str]
    server_info: Any
    tools: List[Dict[str, Any]]
    session_cleaned: bool
    steps: List[McpTestStepRecord]


@runtime_checkable
class AuthConfigLike(Protocol):
    scopes: Sequence[str]


@runtime_checkable
class ServerSpecLike(Protocol):
    id: str
    enabled: bool
    auth: AuthConfigLike


@runtime_checkable
class RegistrySnapshotLike(Protocol):
    default_server: Optional[str]
    synthetic: bool
    servers: Mapping[str, Any]

    def get_server(self, server_id: str, *, enabled_only: bool = False) -> Optional[Any]: ...
    def get_default_server(self) -> Any: ...
    def list_enabled_servers(self) -> Sequence[Any]: ...


class ProxyCallerProtocol(Protocol):
    def __call__(
        self,
        method: str,
        path: str,
        **kwargs: Any,
    ) -> Tuple[Optional[int], Any, Optional[str]]: ...


__all__ = [
    "AdminHandlerProtocol",
    "ApiErrorItem",
    "AuthConfigDict",
    "AuthConfigLike",
    "BridgeHandlerProtocol",
    "BundleSpecDict",
    "CheckResultDict",
    "DiagnosticsReportDict",
    "DiagnosticsSummaryDict",
    "HeadersLike",
    "HttpBodyHandlerProtocol",
    "JsonRpcErrorDict",
    "JsonRpcId",
    "JsonRpcMessageDict",
    "LogEntryDict",
    "McpTestRequestDict",
    "McpTestResultDict",
    "McpTestStepRecord",
    "OAuthClientRecord",
    "OAuthPendingRecord",
    "OAuthStoreDict",
    "OAuthTokenRecord",
    "PoolConfigDict",
    "ProxyCallerProtocol",
    "ProxyHandlerProtocol",
    "ReadableStream",
    "RegistryDict",
    "RegistrySnapshotLike",
    "SanitizedClientDict",
    "SanitizedOAuthStateDict",
    "SanitizedPendingDict",
    "SanitizedTokenDict",
    "ServerSpecDict",
    "ServerSpecLike",
    "SocketLike",
    "ToolFilterDict",
    "WorkerStatsDict",
]
