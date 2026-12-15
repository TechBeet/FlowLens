//! Typed application error carried across the control plane.

use serde::{Deserialize, Serialize};

/// Stable, machine-readable error classification. Values are wire-stable via
/// snake_case renames; never reorder or reuse — only add.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    Internal,
    NotImplemented,
    InvalidRequest,
    NotFound,
    AlreadyRunning,
    NotRunning,
    NeedsElevation,
    Unsupported,
}

/// Application-level error: `{code, message, hint?}` (ADR 0010 §8 contract).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[error("{message} ({code:?})")]
pub struct AppError {
    pub code: ErrorCode,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

impl AppError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            hint: None,
        }
    }

    pub fn with_hint(code: ErrorCode, message: impl Into<String>, hint: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            hint: Some(hint.into()),
        }
    }
}

impl AppError {
    /// Helper for the classic "capture engine not started yet" case.
    pub fn not_running() -> Self {
        Self::new(ErrorCode::NotRunning, "capture engine is not running")
    }
}
