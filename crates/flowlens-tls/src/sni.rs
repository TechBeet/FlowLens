//! Non-consuming ClientHello peek: SNI + ALPN (plan §7.3).
//!
//! The proxy reads up to [`PEEK_LIMIT`] (16 KiB) of the client's first
//! flight, classifies it, and later *replays* those bytes into rustls — the
//! peek itself never advances the connection. Every slice access is bounds
//! checked: arbitrary bytes may only yield [`HelloPeek::NeedMore`],
//! [`HelloPeek::NotTls`] or a parsed result, never a panic (fuzz target,
//! plan §8.2).

/// Bytes the peek is willing to examine (plan §7.3: ≤16KB).
pub const PEEK_LIMIT: usize = 16 * 1024;

/// What the first flight of a connection looks like.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HelloPeek {
    /// Not enough bytes yet to decide.
    NeedMore,
    /// Definitively not a TLS handshake record (or unreasonably large).
    NotTls,
    /// A parseable ClientHello.
    Found(ClientHelloInfo),
}

/// Facts extracted from a ClientHello.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ClientHelloInfo {
    /// Server Name Indication, as sent (no trailing dot, original case).
    pub sni: Option<String>,
    /// ALPN protocol names in client preference order (may be empty).
    pub alpn: Vec<Vec<u8>>,
    /// Offered cipher suites (wire order, capped at [`MAX_CIPHERS`]).
    pub ciphers: Vec<u16>,
    /// Legacy version bytes (major, minor) — `03 03` for TLS1.2/1.3.
    pub legacy_version: (u8, u8),
}

/// Cap on how many offered ciphers are retained for display.
pub const MAX_CIPHERS: usize = 32;

/// Extract just the SNI from a buffered first flight.
pub fn extract_sni(buf: &[u8]) -> HelloPeek {
    peek_client_hello(buf)
}

/// Parse a (possibly partial) TLS record carrying a ClientHello.
pub fn peek_client_hello(buf: &[u8]) -> HelloPeek {
    // TLS record header: type(1) version(2) length(2).
    let Some(&content_type) = buf.first() else {
        return HelloPeek::NeedMore;
    };
    if content_type != 0x16 {
        return HelloPeek::NotTls;
    }
    let Some(header) = buf.get(1..5) else {
        return HelloPeek::NeedMore;
    };
    // Legacy record version must be0x03xx (SSL3.0..TLS1.2 record layer).
    if header[0] != 0x03 {
        return HelloPeek::NotTls;
    }
    let record_len = u16::from_be_bytes([header[2], header[3]]) as usize;
    if record_len > PEEK_LIMIT || 5 + record_len > PEEK_LIMIT {
        // A single record that cannot fit in the peek budget is not
        // something we will ever classify.
        if buf.len() >= PEEK_LIMIT {
            return HelloPeek::NotTls;
        }
        return HelloPeek::NeedMore;
    }
    let Some(record) = buf.get(5..5 + record_len) else {
        return HelloPeek::NeedMore;
    };

    // Handshake header: type(1) length(3). ClientHello only.
    let Some(&hs_type) = record.first() else {
        return HelloPeek::NeedMore;
    };
    if hs_type != 0x01 {
        return HelloPeek::NotTls;
    }
    let Some(hs_header) = record.get(1..4) else {
        return HelloPeek::NeedMore;
    };
    let hs_len =
        ((hs_header[0] as usize) << 16) | ((hs_header[1] as usize) << 8) | (hs_header[2] as usize);
    let Some(body) = record.get(4..4 + hs_len) else {
        return HelloPeek::NeedMore;
    };

    match parse_client_hello_body(body) {
        Some(info) => HelloPeek::Found(info),
        // Structurally truncated inside what the headers promise: the
        // record is complete but the body parse ran out — malformed.
        None => HelloPeek::NotTls,
    }
}

/// Cursor over a complete ClientHello body; `None` only on truncation
/// (the record headers already promised these bytes, so a short body is
/// malformed rather than "need more").
pub(crate) fn parse_client_hello_body(body: &[u8]) -> Option<ClientHelloInfo> {
    let mut pos = Cursor::new(body);
    let major = pos.u8()?;
    let minor = pos.u8()?;
    pos.skip(32)?; // random
    let session_len = pos.u8()? as usize;
    pos.skip(session_len)?;
    let cipher_len = pos.u16()? as usize;
    let cipher_bytes = pos.take(cipher_len)?;
    let mut info = ClientHelloInfo {
        legacy_version: (major, minor),
        ..ClientHelloInfo::default()
    };
    for pair in cipher_bytes.chunks_exact(2).take(MAX_CIPHERS) {
        info.ciphers.push(u16::from_be_bytes([pair[0], pair[1]]));
    }
    let comp_len = pos.u8()? as usize;
    pos.skip(comp_len)?;
    if pos.done() {
        // No extensions block at all.
        return Some(info);
    }
    let ext_total = pos.u16()? as usize;
    let ext_end = pos.pos() + ext_total;
    if ext_end > body.len() {
        return None;
    }
    while pos.pos() < ext_end {
        let ext_type = pos.u16()?;
        let ext_len = pos.u16()? as usize;
        let data = pos.take(ext_len)?;
        match ext_type {
            0x0000 => info.sni = parse_sni_extension(data),
            0x0010 => info.alpn = parse_alpn_extension(data),
            _ => {}
        }
    }
    Some(info)
}

/// `server_name` extension (RFC 6066): a list of name entries, type0
/// (`host_name`) is the only one defined today.
fn parse_sni_extension(data: &[u8]) -> Option<String> {
    let mut pos = Cursor::new(data);
    let list_len = pos.u16()? as usize;
    let list_end = pos.pos() + list_len;
    if list_end > data.len() {
        return None;
    }
    while pos.pos() < list_end {
        let name_type = pos.u8()?;
        let name_len = pos.u16()? as usize;
        let name = pos.take(name_len)?;
        if name_type == 0 {
            let sni = String::from_utf8_lossy(name).into_owned();
            if !sni.is_empty() && !sni.ends_with('.') {
                return Some(sni);
            }
        }
    }
    None
}

/// `application_layer_protocol_negotiation` extension: wire-format list of
/// length-prefixed protocol names.
fn parse_alpn_extension(data: &[u8]) -> Vec<Vec<u8>> {
    let mut pos = Cursor::new(data);
    let Some(list_len) = pos.u16() else {
        return Vec::new();
    };
    let list_end = pos.pos() + list_len as usize;
    let mut out = Vec::new();
    while pos.pos() < list_end {
        let Some(len) = pos.u8() else { break };
        match pos.take(len as usize) {
            Some(proto) => out.push(proto.to_vec()),
            None => break,
        }
    }
    out
}

/// Bounds-checked byte cursor.
pub(crate) struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn pos(&self) -> usize {
        self.pos
    }

    fn done(&self) -> bool {
        self.pos >= self.buf.len()
    }

    pub(crate) fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let slice = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(slice)
    }

    pub(crate) fn skip(&mut self, n: usize) -> Option<&'a [u8]> {
        self.take(n)
    }

    pub(crate) fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    pub(crate) fn u16(&mut self) -> Option<u16> {
        let b = self.take(2)?;
        Some(u16::from_be_bytes([b[0], b[1]]))
    }
}
