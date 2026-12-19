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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn error_codes_round_trip_as_stable_snake_case() {
        // Wire names are a contract (ADR 0010 §8): never reorder, never
        // rename - this pins every variant to its serialized spelling.
        let cases = [
            (ErrorCode::Internal, "internal"),
            (ErrorCode::NotImplemented, "not_implemented"),
            (ErrorCode::InvalidRequest, "invalid_request"),
            (ErrorCode::NotFound, "not_found"),
            (ErrorCode::AlreadyRunning, "already_running"),
            (ErrorCode::NotRunning, "not_running"),
            (ErrorCode::NeedsElevation, "needs_elevation"),
            (ErrorCode::Unsupported, "unsupported"),
        ];
        for (code, wire) in cases {
            assert_eq!(
                serde_json::to_value(code).expect("serialize"),
                json!(wire),
                "wire name of {code:?} must not drift"
            );
            let back: ErrorCode = serde_json::from_value(json!(wire)).expect("deserialize");
            assert_eq!(back, code, "{wire} must round-trip");
        }
    }

    #[test]
    fn app_error_shapes_the_adr_0010_contract() {
        let plain = AppError::new(ErrorCode::InvalidRequest, "bad params");
        assert_eq!(plain.to_string(), "bad params (InvalidRequest)");
        let value = serde_json::to_value(&plain).expect("serialize");
        assert_eq!(value["code"], "invalid_request");
        assert_eq!(value["message"], "bad params");
        assert!(value.get("hint").is_none(), "an absent hint is skipped");

        let hinted = AppError::with_hint(ErrorCode::NeedsElevation, "denied", "run elevated");
        assert_eq!(
            serde_json::to_value(&hinted).expect("serialize")["hint"],
            "run elevated"
        );
        assert_eq!(hinted.code, ErrorCode::NeedsElevation);

        let not_running = AppError::not_running();
        assert_eq!(not_running.code, ErrorCode::NotRunning);
        assert!(not_running.message.contains("not running"));
        // Round trip keeps message and hint.
        let back: AppError =
            serde_json::from_value(serde_json::to_value(&hinted).unwrap()).expect("deserialize");
        assert_eq!(back, hinted);
    }
}
