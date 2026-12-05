//! Core domain models for FlowLens
//!
//! This crate provides the foundational types and abstractions used throughout
//! the FlowLens application. It has NO external IO dependencies.

pub mod errors;
pub mod event_bus;
pub mod models;
pub mod path_provider;
pub mod rewrite;
pub mod session;
pub mod session_store;

pub use errors::CoreError;
pub use event_bus::{BatchedPublisher, BroadcastEventBus, EventBus, EventBusError};
pub use models::*;
pub use path_provider::{ensure_dir, DefaultPathProvider, PathProvider};
pub use rewrite::{
    apply_request_rules, apply_response_rules, RewriteAction, RewriteOperation, RewriteResult,
    RewriteRule, RewriteTarget,
};
pub use session::SessionManager;
pub use session_store::{
    Query, QueryResult, RingStore, SessionDetail, SessionStore, SessionSummary, StoreError,
};
