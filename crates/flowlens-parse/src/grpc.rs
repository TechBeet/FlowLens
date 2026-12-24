//! gRPC framing (plan §6.2 M5: "`:path` 伪头取 service/method；5B 帧头
//! （1B 标志 +4B 大端长度）").
//!
//! gRPC runs inside HTTP/2 DATA frames: this module recognizes gRPC
//! content types, splits the `:path` pseudo-header into service and
//! method, and re-frames the DATA payload stream into messages. The h2
//! layer does the transport; these are the gRPC-specific bytes.

/// Content types that mark a stream as gRPC (including gRPC-Web variants).
pub fn is_grpc_content_type(content_type: &str) -> bool {
    content_type
        .split(';')
        .next()
        .map(|base| {
            let base = base.trim().to_ascii_lowercase();
            base == "application/grpc"
                || base.starts_with("application/grpc+")
                || base.starts_with("application/grpc-web")
        })
        .unwrap_or(false)
}

/// Split a gRPC `:path` (`/package.service/Method`) into its parts.
///
/// Returns `(None, None)` when the path has no `/`-separated method part;
/// service keeps its dots (`helloworld.Greeter`), method is the last
/// segment.
pub fn split_grpc_path(path: &str) -> (Option<String>, Option<String>) {
    let Some(rest) = path.strip_prefix('/') else {
        return (None, None);
    };
    let Some((service, method)) = rest.split_once('/') else {
        return (None, None);
    };
    if service.is_empty() || method.is_empty() {
        return (None, None);
    }
    (Some(service.to_string()), Some(method.to_string()))
}

/// One gRPC length-prefixed message (gRPC §4.1:1B flags +4B BE length).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrpcMessage {
    /// Bit0 = compressed payload.
    pub flags: u8,
    pub compressed: bool,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GrpcError {
    #[error("protocol: {0}")]
    Protocol(String),
}

/// Incremental parser for the gRPC message stream of one direction.
///
/// Understands both transports: plain h2 DATA streams and gRPC-Web over
/// HTTP/1.1, where the response body ends with a **trailer frame**
/// (flag bit7 set, RFC gRPC-Web §4.1) carrying `grpc-status: …`.
/// Trailer frames never count as messages.
#[derive(Debug, Default)]
pub struct GrpcParser {
    buf: Vec<u8>,
    trailers: Vec<(String, String)>,
}

impl GrpcParser {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed bytes (typically one h2 DATA frame's payload); returns every
    /// complete message.
    pub fn feed(&mut self, data: &[u8]) -> Result<Vec<GrpcMessage>, GrpcError> {
        self.buf.extend_from_slice(data);
        let mut out = Vec::new();
        loop {
            if self.buf.len() < 5 {
                return Ok(out);
            }
            let flags = self.buf[0];
            let len =
                u32::from_be_bytes([self.buf[1], self.buf[2], self.buf[3], self.buf[4]]) as usize;
            if self.buf.len() < 5 + len {
                return Ok(out);
            }
            let payload = self.buf[5..5 + len].to_vec();
            self.buf.drain(..5 + len);
            if flags & 0x80 != 0 {
                // Trailer frame (gRPC-Web): "grpc-status:0\r\n…" text,
                // not a message — record it and keep counting.
                self.record_trailers(&payload);
                continue;
            }
            out.push(GrpcMessage {
                flags,
                compressed: flags & 0x01 != 0,
                payload,
            });
        }
    }

    /// Trailer pairs seen so far (gRPC-Web `grpc-status` lives here).
    pub fn take_trailers(&mut self) -> Vec<(String, String)> {
        std::mem::take(&mut self.trailers)
    }

    fn record_trailers(&mut self, payload: &[u8]) {
        for line in String::from_utf8_lossy(payload).lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            if let Some((key, value)) = line.split_once(':') {
                self.trailers
                    .push((key.trim().to_ascii_lowercase(), value.trim().to_string()));
            }
        }
    }

    /// Bytes still buffered (test hook).
    pub fn buffered(&self) -> usize {
        self.buf.len()
    }
}
