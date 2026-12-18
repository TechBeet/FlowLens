//! HTTP request representation.

use crate::headers::Headers;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub version: (u8, u8),
    pub headers: Headers,
    pub body: Vec<u8>,
    pub trailers: Headers,
}

impl HttpRequest {
    /// Reserved hook for post-parse normalization. Header names are already
    /// folded to lowercase by [`Headers::insert`] and lookups are
    /// case-insensitive, so there is nothing to rewrite today; in particular
    /// this must never re-insert the Host header (that would duplicate it).
    pub fn normalize_headers(&mut self) {}

    /// Get the Host header value.
    pub fn host(&self) -> Option<&String> {
        self.headers.get("host")
    }

    /// Check if this is a HEAD request (no body expected).
    pub fn is_head(&self) -> bool {
        self.method.eq_ignore_ascii_case("HEAD")
    }

    /// Check if this is a CONNECT request (tunnel).
    pub fn is_connect(&self) -> bool {
        self.method.eq_ignore_ascii_case("CONNECT")
    }
}
