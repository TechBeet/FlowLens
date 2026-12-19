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
#[derive(Debug, Default)]
pub struct GrpcParser {
    buf: Vec<u8>,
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
            out.push(GrpcMessage {
                flags,
                compressed: flags & 0x01 != 0,
                payload,
            });
        }
    }

    /// Bytes still buffered (test hook).
    pub fn buffered(&self) -> usize {
        self.buf.len()
    }
}
