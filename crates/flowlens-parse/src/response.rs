//! HTTP response representation.

use crate::headers::Headers;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub version: (u8, u8),
    pub status: u16,
    pub reason: String,
    pub headers: Headers,
    pub body: Vec<u8>,
    pub trailers: Headers,
}

impl HttpResponse {
    pub fn normalize_headers(&mut self) {
        // No special normalization needed for responses yet
    }

    /// Check if this is an informational response (1xx).
    pub fn is_informational(&self) -> bool {
        self.status < 200
    }

    /// Check if this is a 204 No Content.
    pub fn is_no_content(&self) -> bool {
        self.status == 204
    }

    /// Check if this is a 304 Not Modified.
    pub fn is_not_modified(&self) -> bool {
        self.status == 304
    }

    /// Check if this is a 101 Switching Protocols.
    pub fn is_upgrade(&self) -> bool {
        self.status == 101
    }

    /// Check if this response must not have a body per RFC 9110.
    pub fn must_not_have_body(&self) -> bool {
        self.is_informational() || self.is_no_content() || self.is_not_modified()
    }
}
