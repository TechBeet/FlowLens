//! FlowLens MCP (Model Context Protocol) server.
//!
//! Implements the HTTPDebuggerPro-compatible MCP contract documented in
//! `docs/reverse-engineering/http-debugger-pro-mcp.md`:
//!
//! - JSON-RPC 2.0 envelope with `_meta`/`resultType` ( `json_rpc` module )
//! - 8 snake_case tools with exact titles, descriptions, schemas ( `tools` module )
//! - `initialize` / `notifications/initialized` / `ping` / `server/discover` /
//!   `tools/list` / `tools/call` routing ( `server` module )
//! - Named-pipe transport `\\.\pipe\HttpDebuggerMcp` ( `named_pipe` module )
//!
//! The server is transport-agnostic: `McpServer::serve_connection` accepts any
//! `AsyncRead + AsyncWrite` stream (TCP, named pipe, stdio bridge).

pub mod bridge;
pub mod certificate;
pub mod client_config;
pub mod client_meta;
pub mod client_validate;
pub mod engine_protocol;
pub mod errors;
pub mod ipc;
pub mod json_rpc;
pub mod named_pipe;
pub mod registry;
pub mod server;
pub mod telemetry;
pub mod tools;

pub use bridge::{run as run_bridge, BridgeConfig, TEST_ENDPOINT_ENV};
pub use certificate::{
    ca_cert_path, ca_key_path, cert_dir, is_certificate_installed, CertificateLayout,
    CA_CERT_FILE, CA_KEY_FILE, CERT_EXTENSION, CERT_SUBDIR,
};
pub use client_config::{
    claude_code_command, codex_config, display_name, ALL_LIFECYCLE_CODES,
    CLAUDE_CODE_TEMPLATE, CODEX_TEMPLATE, DISPLAY_NAME_MIDDLE, DISPLAY_NAME_PREFIX,
    DISPLAY_NAME_SUFFIX, LIFECYCLE_BRIDGE_MISSING, LIFECYCLE_CLEANUP_FAILED,
    LIFECYCLE_CLEANUP_TIMEOUT, LIFECYCLE_FORCED_TERMINATION, LIFECYCLE_LAUNCH,
    LIFECYCLE_LAUNCH_FAILED, LIFECYCLE_NEGOTIATION, LIFECYCLE_TOOL_DISCOVERY,
};
pub use client_meta::{build_client_meta, with_client_meta};
pub use client_validate::{
    schema_mismatch, validate_content_envelope, validate_tool_result, ValidationError,
};
pub use engine_protocol::{
    resolve_init_plan, EngineInitPlan, ProfileSource, CONFIG_ROOT_KEY, DEFAULT_PROFILE,
    ENGINE_COMPONENT_INIT_ORDER, RULES_PROFILES_KEY,
};
pub use errors::*;
pub use ipc::{
    ALL_IPC_PIPES, ENGINE_PROCESS_NAME, IPC_CONNECTION_INFO, IPC_ENGINE_COMMAND,
    IPC_HTTP_NOTIFICATION, IPC_HTTP_TRANSACTION, IPC_SETTINGS, SHARED_MEMORY_THRESHOLD,
    UI_STARTED_MUTEX,
};
pub use json_rpc::{
    ErrorCode, JsonRpcError, JsonRpcRequest, JsonRpcResponse, Notification,
    LATEST_PROTOCOL_VERSION, META_CLIENT_CAPABILITIES, META_CLIENT_INFO,
    META_PROTOCOL_VERSION, META_SERVER_INFO, RESULT_TYPE_COMPLETE,
    SUPPORTED_PROTOCOL_VERSIONS,
};
pub use named_pipe::{NamedPipeServer, DEFAULT_PIPE_NAME, SINGLE_INSTANCE_MUTEX};
pub use registry::{is_enabled, read, write, McpSetting, MCP_SERVER_ENABLED_VALUE, SETTINGS_KEY};
pub use server::{McpServer, INSTRUCTIONS};
pub use telemetry::{
    TelemetryEvent, TelemetrySink, ALL_EVENTS, EVENT_MCP_CLIENT_CONNECT, EVENT_MCP_ENABLED,
    EVENT_MCP_TOOL_CALL, EVENT_MCP_USE,
};
pub use tools::{
    CaptureStatusTool, DiagnoseCaptureTool, ExportAsCurlTool, GetTransactionTool,
    ListEndpointsTool, ListTransactionsTool, McpTool, SearchTransactionsTool,
    SessionStatsTool, ToolRegistry,
};