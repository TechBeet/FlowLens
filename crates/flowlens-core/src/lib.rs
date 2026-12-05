//! Core domain models for FlowLens
//!
//! This crate provides the foundational types and abstractions used throughout
//! the FlowLens application. It has NO external IO dependencies.

pub mod errors;
pub mod event_bus;
pub mod models;
pub mod rewrite;
pub mod session;
pub mod session_store;

pub use errors::CoreError;
pub use event_bus::{BroadcastEventBus, EventBus, EventBusError};
pub use models::*;
pub use rewrite::{
    apply_request_rules, apply_response_rules, RewriteAction, RewriteOperation, RewriteResult,
    RewriteRule, RewriteTarget,
};
pub use session::SessionManager;
pub use session_store::{SessionStore, RingStore, SessionDetail, SessionSummary, Query, QueryResult, StoreError};