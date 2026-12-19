//! WebSocket framing (RFC6455; plan §6.2 M5: "7/16/64 位帧长，长度上限
//! 0x7FFFFFFF（超大拒绝）").
//!
//! One parser per direction: the client's frames MUST be masked, the
//! server's MUST NOT (RFC6455 §5.1/§5.3) — the caller passes
//! `from_client` so violations are protocol errors, not guesses.
//! Fragmented messages are reassembled before emission; control frames
//! (close/ping/pong) are never fragmented by the RFC and are rejected if
//! they claim otherwise.

/// Plan §6.2: frames claiming more than this are refused (the original
/// product's ceiling; RFC6455 allows up to2^63-1).
pub const MAX_MESSAGE_LEN: u64 = 0x7FFF_FFFF;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WsError {
    #[error("frame length {len} exceeds the0x7FFFFFFF ceiling")]
    Oversized { len: u64 },
    #[error("protocol: {0}")]
    Protocol(String),
}

/// One assembled WebSocket message (or control frame).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsMessage {
    Text(String),
    Binary(Vec<u8>),
    Close { code: u16, reason: String },
    Ping(Vec<u8>),
    Pong(Vec<u8>),
}

#[derive(Debug, Default)]
pub struct WsParser {
    buf: Vec<u8>,
    /// Opcode of the data message being reassembled + bytes so far.
    fragment: Option<(u8, Vec<u8>)>,
}

impl WsParser {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed one contiguous chunk from one direction.
    pub fn feed(&mut self, from_client: bool, data: &[u8]) -> Result<Vec<WsMessage>, WsError> {
        self.buf.extend_from_slice(data);
        let mut out = Vec::new();
        loop {
            if self.next_frame(from_client, &mut out)?.is_none() {
                return Ok(out);
            }
        }
    }

    /// Bytes still buffered (test hook).
    pub fn buffered(&self) -> usize {
        self.buf.len()
    }

    /// Parse one frame; `Ok(None)` means "need more bytes".
    fn next_frame(
        &mut self,
        from_client: bool,
        out: &mut Vec<WsMessage>,
    ) -> Result<Option<()>, WsError> {
        if self.buf.len() < 2 {
            return Ok(None);
        }
        let b0 = self.buf[0];
        let b1 = self.buf[1];
        let fin = b0 & 0x80 != 0;
        let rsv = b0 & 0x70;
        let opcode = b0 & 0x0f;
        let masked = b1 & 0x80 != 0;
        let mut len = (b1 & 0x7f) as u64;

        if rsv != 0 {
            return Err(WsError::Protocol(format!("reserved bits set ({rsv:#x})")));
        }
        // RFC6455 §5.1: client frames are masked, server frames are not.
        if from_client != masked {
            return Err(WsError::Protocol(format!(
                "mask bit {} but sender is {}",
                if masked { "set" } else { "clear" },
                if from_client { "client" } else { "server" },
            )));
        }

        let mut header_len = 2usize;
        match len {
            126 => {
                if self.buf.len() < header_len + 2 {
                    return Ok(None);
                }
                len = u16::from_be_bytes([self.buf[2], self.buf[3]]) as u64;
                header_len += 2;
            }
            127 => {
                if self.buf.len() < header_len + 8 {
                    return Ok(None);
                }
                let mut raw = [0u8; 8];
                raw.copy_from_slice(&self.buf[2..10]);
                len = u64::from_be_bytes(raw);
                header_len += 8;
            }
            _ => {}
        }
        // DoD: refuse oversized claims before allocating anything.
        if len > MAX_MESSAGE_LEN {
            return Err(WsError::Oversized { len });
        }

        let mask_len = if masked { 4 } else { 0 };
        let total = header_len
            .checked_add(mask_len)
            .and_then(|h| h.checked_add(len as usize))
            .ok_or(WsError::Oversized { len })?;
        if self.buf.len() < total {
            return Ok(None);
        }

        let mask = if masked {
            Some([
                self.buf[header_len],
                self.buf[header_len + 1],
                self.buf[header_len + 2],
                self.buf[header_len + 3],
            ])
        } else {
            None
        };
        let mut payload = self.buf[header_len + mask_len..total].to_vec();
        if let Some(key) = mask {
            for (i, byte) in payload.iter_mut().enumerate() {
                *byte ^= key[i % 4];
            }
        }
        self.buf.drain(..total);

        // Control frames (RFC6455 §5.5) must not be fragmented.
        let control = opcode >= 0x8;
        if control && !fin {
            return Err(WsError::Protocol("fragmented control frame".into()));
        }

        match opcode {
            // Continuation of a fragmented data message.
            0x0 => {
                let (_frag_opcode, frag) = self
                    .fragment
                    .as_mut()
                    .ok_or_else(|| WsError::Protocol("continuation without a start".into()))?;
                frag.extend_from_slice(&payload);
                if (frag.len() as u64) > MAX_MESSAGE_LEN {
                    return Err(WsError::Oversized {
                        len: frag.len() as u64,
                    });
                }
                if fin {
                    let (opcode, bytes) = self.fragment.take().expect("checked");
                    out.push(assemble(opcode, bytes)?);
                }
            }
            // New data message (possibly complete in one frame).
            0x1 | 0x2 => {
                if fin {
                    out.push(assemble(opcode, payload)?);
                } else {
                    if self.fragment.is_some() {
                        return Err(WsError::Protocol(
                            "new data frame while a fragment is open".into(),
                        ));
                    }
                    self.fragment = Some((opcode, payload));
                }
            }
            // Control frames.
            0x8 => {
                if payload.len() >= 2 {
                    let code = u16::from_be_bytes([payload[0], payload[1]]);
                    let reason = String::from_utf8_lossy(&payload[2..]).into_owned();
                    out.push(WsMessage::Close { code, reason });
                } else if payload.is_empty() {
                    out.push(WsMessage::Close {
                        code: 1005, // no status received (RFC6455 §7.1.5)
                        reason: String::new(),
                    });
                } else {
                    return Err(WsError::Protocol(
                        "close payload shorter than2 bytes".into(),
                    ));
                }
            }
            0x9 => out.push(WsMessage::Ping(payload)),
            0xA => out.push(WsMessage::Pong(payload)),
            other => {
                return Err(WsError::Protocol(format!("reserved opcode {other:#x}")));
            }
        }
        Ok(Some(()))
    }
}

/// Turn raw (already unmasked) bytes into a message of `opcode`, with
/// UTF-8 validated for text (invalid text is replaced, capture continues).
fn assemble(opcode: u8, bytes: Vec<u8>) -> Result<WsMessage, WsError> {
    match opcode {
        0x1 => Ok(WsMessage::Text(
            String::from_utf8_lossy(&bytes).into_owned(),
        )),
        0x2 => Ok(WsMessage::Binary(bytes)),
        other => Err(WsError::Protocol(format!(
            "data message with control opcode {other:#x}"
        ))),
    }
}
