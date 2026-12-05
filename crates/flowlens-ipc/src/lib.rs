//! Shared IPC primitives for FlowLens.
//!
//! This crate holds the UI ↔ Engine IPC contract (reverse-engineering §3 of
//! `http-debugger-svc-engine.md`) plus the named-pipe transport and
//! single-instance mutex used by both:
//!
//! - `flowlens-mcp` (UI-side MCP server + bridge)
//! - `flowlens-engine` (the `HttpEngine` process)
//!
//! Keeping these in a leaf crate avoids a dependency cycle
//! (`flowlens-mcp` → `flowlens-engine`).

pub mod ipc;
pub mod named_pipe;
pub mod single_instance;

pub use ipc::{
    EngineCommand, ALL_IPC_PIPES, ENGINE_PROCESS_NAME, IPC_CONNECTION_INFO, IPC_ENGINE_COMMAND,
    IPC_HTTP_NOTIFICATION, IPC_HTTP_TRANSACTION, IPC_SETTINGS, SHARED_MEMORY_THRESHOLD,
    UI_STARTED_MUTEX,
};
pub use named_pipe::{
    serve_loop, NamedPipeServer, PipeListener, DEFAULT_PIPE_NAME, SINGLE_INSTANCE_MUTEX,
};
pub use single_instance::SingleInstanceGuard;
