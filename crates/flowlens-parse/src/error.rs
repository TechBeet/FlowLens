//! Parse errors and diagnostics (M2/W3).

use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum HttpParseError {
    #[error("incomplete: need more bytes")]
    Incomplete,
    #[error("invalid request line: {0}")]
    InvalidRequestLine(String),
    #[error("invalid status line: {0}")]
    InvalidStatusLine(String),
    #[error("invalid header: {0}")]
    InvalidHeader(String),
    #[error("invalid chunk size: {0}")]
    InvalidChunkSize(String),
    #[error("oversized header field")]
    OversizedHeader,
    #[error("oversized request line")]
    OversizedRequestLine,
    #[error("unexpected EOF in body")]
    UnexpectedEof,
    #[error("protocol upgrade: parsing stopped")]
    Upgraded,
}

pub type HttpParseResult<T> = Result<T, HttpParseError>;
