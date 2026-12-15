//! Line-delimited JSON framing shared by server and client.
//!
//! The reader owns its `BufReader` so buffered bytes are never lost between
//! frames; a fresh `BufReader` per call would over-read and corrupt the next
//! frame.

use crate::error::IpcError;
use crate::MAX_FRAME_BYTES;
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};

/// Buffered frame reader. Wraps any `AsyncRead` in its own `BufReader` so
/// buffered bytes are never lost between frames.
pub struct FrameReader<R> {
    inner: BufReader<R>,
    line: String,
}

impl<R: AsyncRead + Unpin> FrameReader<R> {
    pub fn new(reader: R) -> Self {
        Self {
            inner: BufReader::new(reader),
            line: String::new(),
        }
    }

    /// Give the inner reader back (used by tests that reuse the stream).
    pub fn into_inner(self) -> R {
        self.inner.into_inner()
    }

    /// Read one framed JSON value. `Ok(None)` = clean EOF.
    ///
    /// A line that is not valid JSON returns [`IpcError::BadFrame`] after
    /// consuming the line, so a server can answer `-32700` and keep serving.
    pub async fn read_frame(&mut self) -> Result<Option<Value>, IpcError> {
        loop {
            self.line.clear();
            let n = self
                .inner
                .read_line(&mut self.line)
                .await
                .map_err(IpcError::io)?;
            if n == 0 {
                return Ok(None);
            }
            if self.line.len() > MAX_FRAME_BYTES {
                return Err(IpcError::FrameTooLarge(self.line.len(), MAX_FRAME_BYTES));
            }
            let trimmed = self.line.trim_end();
            if trimmed.is_empty() {
                continue; // tolerate keep-alive blank lines
            }
            return match serde_json::from_str(trimmed) {
                Ok(v) => Ok(Some(v)),
                Err(e) => Err(IpcError::BadFrame(format!("invalid JSON frame: {e}"))),
            };
        }
    }
}

/// Write one framed JSON value with a trailing newline and flush.
pub async fn write_frame<W>(writer: &mut W, value: &Value) -> Result<(), IpcError>
where
    W: AsyncWrite + Unpin + Send,
{
    let mut buf = serde_json::to_string(value)
        .map_err(|e| IpcError::Protocol(format!("serialize failed: {e}")))?;
    if buf.len() > MAX_FRAME_BYTES {
        return Err(IpcError::FrameTooLarge(buf.len(), MAX_FRAME_BYTES));
    }
    buf.push('\n');
    writer
        .write_all(buf.as_bytes())
        .await
        .map_err(IpcError::io)?;
    writer.flush().await.map_err(IpcError::io)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn roundtrip_preserves_value() {
        let (mut a, b) = duplex(64);
        let v = serde_json::json!({"id": 7, "method": "ping"});
        write_frame(&mut a, &v).await.unwrap();
        let mut reader = FrameReader::new(b);
        assert_eq!(reader.read_frame().await.unwrap(), Some(v));
    }

    #[tokio::test]
    async fn eof_yields_none() {
        let (a, b) = duplex(64);
        drop(a);
        let mut reader = FrameReader::new(b);
        assert_eq!(reader.read_frame().await.unwrap(), None);
    }

    #[tokio::test]
    async fn multiple_frames_stream_in_order() {
        let (mut a, b) = duplex(256);
        for i in 0..3u64 {
            write_frame(&mut a, &serde_json::json!({"i": i}))
                .await
                .unwrap();
        }
        drop(a);
        let mut reader = FrameReader::new(b);
        for i in 0..3u64 {
            assert_eq!(
                reader.read_frame().await.unwrap(),
                Some(serde_json::json!({"i": i}))
            );
        }
        assert_eq!(reader.read_frame().await.unwrap(), None);
    }

    #[tokio::test]
    async fn bad_frame_is_reported_and_reader_recovers() {
        let (mut a, b) = duplex(128);
        a.write_all(b"{not json}\n{\"ok\":true}\n").await.unwrap();
        let mut reader = FrameReader::new(b);
        assert!(matches!(
            reader.read_frame().await,
            Err(IpcError::BadFrame(_))
        ));
        assert_eq!(
            reader.read_frame().await.unwrap(),
            Some(serde_json::json!({"ok": true}))
        );
    }
}
