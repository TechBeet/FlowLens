//! Server-Sent Events framing (plan §6.2 M5: "内容类型识别 + 按消息
//! offset 展示").
//!
//! SSE rides an HTTP response body (`Content-Type: text/event-stream`);
//! this parser consumes the body bytes and emits one [`SseMessage`] per
//! blank-line-terminated event, carrying the **byte offset** where the
//! message started so the UI can address messages positionally (plan
//! §6.2). Field grammar per WHATWG §9.2: `event:`, `data:` (multiple
//! lines join with `\n`), `id:`, `retry:`; comment lines start with `:`.

/// Recognize an SSE content type (ignores parameters like `charset`).
pub fn is_event_stream(content_type: &str) -> bool {
    content_type
        .split(';')
        .next()
        .map(|base| base.trim().eq_ignore_ascii_case("text/event-stream"))
        .unwrap_or(false)
}

/// One emitted SSE event.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SseMessage {
    /// Byte offset of this message's first byte in the body stream.
    pub offset: usize,
    pub id: Option<String>,
    pub event: Option<String>,
    /// `data` lines joined with `\n` (WHATWG semantics).
    pub data: String,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SseError {
    #[error("protocol: {0}")]
    Protocol(String),
}

#[derive(Debug, Default)]
pub struct SseParser {
    buf: Vec<u8>,
    /// Total bytes consumed so far (offset base for buffered lines).
    consumed: usize,
    /// Fields of the event currently being assembled.
    current: SseMessage,
    /// A `data:` line was seen since the last dispatch.
    has_data: bool,
    /// The in-progress message already claimed its start offset.
    started: bool,
}

impl SseParser {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed body bytes; returns every event completed by them.
    pub fn feed(&mut self, data: &[u8]) -> Result<Vec<SseMessage>, SseError> {
        self.buf.extend_from_slice(data);
        let mut out = Vec::new();
        loop {
            // Lines end with LF (a lone CR before it is tolerated).
            let Some(lf) = self.buf.iter().position(|&b| b == b'\n') else {
                return Ok(out);
            };
            // Own the line before draining the buffer (borrow checker).
            let line: Vec<u8> = if self.buf[lf] != b'\n' {
                unreachable!("position found lf")
            } else if lf > 0 && self.buf[lf - 1] == b'\r' {
                self.buf[..lf - 1].to_vec()
            } else {
                self.buf[..lf].to_vec()
            };
            // Offset of this line's first byte in the whole body stream.
            let line_start = self.consumed;
            self.buf.drain(..lf + 1);
            self.consumed += lf + 1;

            if line.is_empty() {
                // Blank line dispatches the event (WHATWG §9.2).
                if self.has_data || self.current.id.is_some() || self.current.event.is_some() {
                    out.push(std::mem::take(&mut self.current));
                }
                self.has_data = false;
                self.started = false;
                continue;
            }
            if line.first() == Some(&b':') {
                continue; // comment / keep-alive
            }
            if !self.started {
                // First field line of this message claims the offset.
                self.current.offset = line_start;
                self.started = true;
            }
            let (field, value) = match line.iter().position(|&b| b == b':') {
                Some(colon) => (&line[..colon], trim_one_space(&line[colon + 1..])),
                None => (&line[..], &[][..]), // field without a value
            };
            match field {
                b"event" => self.current.event = Some(String::from_utf8_lossy(value).into_owned()),
                b"id" => self.current.id = Some(String::from_utf8_lossy(value).into_owned()),
                b"data" => {
                    if self.has_data {
                        self.current.data.push('\n');
                    }
                    self.current.data.push_str(&String::from_utf8_lossy(value));
                    self.has_data = true;
                }
                b"retry" => {} // display-only model ignores retry timing
                _ => {}        // unknown fields are ignored (forward compat)
            }
        }
    }

    /// Bytes still buffered (test hook).
    pub fn buffered(&self) -> usize {
        self.buf.len()
    }

    /// Events dispatched so far (test hook).
    pub fn consumed(&self) -> usize {
        self.consumed
    }
}

fn trim_one_space(bytes: &[u8]) -> &[u8] {
    match bytes.split_first() {
        Some((b' ', rest)) => rest,
        _ => bytes,
    }
}
