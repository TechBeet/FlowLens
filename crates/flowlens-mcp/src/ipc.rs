//! UI ↔ Engine IPC architecture (§3 of the reverse-engineering doc).
//!
//! Re-exports shared IPC primitives from the `flowlens-ipc` crate.
//! See `crates/flowlens-ipc/src/ipc.rs` for the canonical definitions.
//! The UI process never touches the driver, certificate store, or service
//! control manager directly (§4.1). It communicates with a separate
//! `HttpEngine` process over five global named pipes (§3.1).

pub use flowlens_ipc::EngineCommand;
pub use flowlens_ipc::{
    ALL_IPC_PIPES, ENGINE_PROCESS_NAME, IPC_CONNECTION_INFO, IPC_ENGINE_COMMAND,
    IPC_HTTP_NOTIFICATION, IPC_HTTP_TRANSACTION, IPC_SETTINGS, SHARED_MEMORY_THRESHOLD,
    UI_STARTED_MUTEX,
};
