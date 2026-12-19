//! IPC error type.

use flowlens_types::rpc::{RpcErrorBody, RpcErrorCode};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IpcError {
    #[error("ipc transport io error: {0}")]
    Io(String),
    #[error("ipc frame too large: {0} bytes (max {1})")]
    FrameTooLarge(usize, usize),
    /// A frame arrived but was not valid JSON; the line is consumed and the
    /// connection can continue (server answers `-32700`).
    #[error("ipc bad frame: {0}")]
    BadFrame(String),
    #[error("ipc protocol violation: {0}")]
    Protocol(String),
    #[error("ipc remote error {code:?}: {message}")]
    Remote { code: RpcErrorCode, message: String },
    #[error("ipc feature unavailable on this platform: {0}")]
    Unsupported(String),
}

impl IpcError {
    pub fn io(e: impl std::fmt::Display) -> Self {
        Self::Io(e.to_string())
    }

    pub fn from_rpc(body: &RpcErrorBody) -> Self {
        Self::Remote {
            code: body.code,
            message: body.message.clone(),
        }
    }
}

impl From<std::io::Error> for IpcError {
    fn from(e: std::io::Error) -> Self {
        Self::io(e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flowlens_types::rpc::{RpcErrorBody, RpcErrorCode};

    #[test]
    fn every_variant_keeps_its_typed_display() {
        assert_eq!(
            IpcError::io("boom").to_string(),
            "ipc transport io error: boom"
        );
        assert!(IpcError::FrameTooLarge(10, 5).to_string().contains("max 5"));
        assert!(IpcError::BadFrame("{".into())
            .to_string()
            .contains("bad frame"));
        assert!(IpcError::Protocol("x".into())
            .to_string()
            .contains("protocol violation"));
        assert!(IpcError::Unsupported("y".into())
            .to_string()
            .contains("platform"));
    }

    #[test]
    fn remote_errors_are_built_from_the_json_rpc_body() {
        let body = RpcErrorBody::new(RpcErrorCode::INVALID_PARAMS, "nope");
        let remote = IpcError::from_rpc(&body);
        assert_eq!(
            remote,
            IpcError::Remote {
                code: RpcErrorCode::INVALID_PARAMS,
                message: "nope".into(),
            }
        );
        let text = remote.to_string();
        assert!(text.contains("nope"), "{text}");

        // io::Error converts without losing the message.
        let from_io: IpcError = std::io::Error::from(std::io::ErrorKind::BrokenPipe).into();
        assert_eq!(
            from_io,
            IpcError::Io(std::io::Error::from(std::io::ErrorKind::BrokenPipe).to_string())
        );
    }
}
