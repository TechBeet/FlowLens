//! Non-consuming TLS record-frame parsing for *display* (plan §6.2:
//! "记录帧解析 — 不解密路径也要能展示握手/证书信息").
//!
//! The capture path never decrypts: it walks the record layer of the first
//! flight and reports handshake facts (SNI, ALPN offers, cipher suites,
//! legacy version) for the [`TrafficEvent::Tls`] row. Like [`crate::sni`],
//! every slice access is bounds-checked — arbitrary bytes yield
//! [`FactsPeek::NeedMore`]/[`FactsPeek::NotTls`], never a panic.

use flowlens_types::events::TlsHandshakeKind;

use crate::sni::{parse_client_hello_body, Cursor, PEEK_LIMIT};

/// What one handshake observation contains.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsHandshakeFacts {
    /// ClientHello or ServerHello (wire enum shared with flowlens-types).
    pub handshake: TlsHandshakeKind,
    /// Legacy handshake version as a display string (`TLSv1.2`).
    pub version: String,
    /// SNI (ClientHello only).
    pub sni: Option<String>,
    /// ALPN offers in client order (ClientHello only).
    pub alpn: Vec<Vec<u8>>,
    /// Selected suite (ServerHello) or the first offer (ClientHello),
    /// display form `0x1301`.
    pub cipher: Option<String>,
}

/// Result of peeking a buffered first flight.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FactsPeek {
    /// Not enough bytes yet.
    NeedMore,
    /// Definitively not a handshake record (or past the peek budget).
    NotTls,
    /// Displayable handshake facts found.
    Found(TlsHandshakeFacts),
}

/// Walk the record layer and extract handshake facts from the first
/// ClientHello or ServerHello in `buf`.
pub fn peek_handshake_facts(buf: &[u8]) -> FactsPeek {
    // TLS record header: type(1) version(2) length(2).
    let Some(&content_type) = buf.first() else {
        return FactsPeek::NeedMore;
    };
    if content_type != 0x16 {
        return FactsPeek::NotTls;
    }
    let Some(header) = buf.get(1..5) else {
        return FactsPeek::NeedMore;
    };
    if header[0] != 0x03 {
        return FactsPeek::NotTls;
    }
    let record_len = u16::from_be_bytes([header[2], header[3]]) as usize;
    if record_len > PEEK_LIMIT || 5 + record_len > PEEK_LIMIT {
        if buf.len() >= PEEK_LIMIT {
            return FactsPeek::NotTls;
        }
        return FactsPeek::NeedMore;
    }
    let Some(record) = buf.get(5..5 + record_len) else {
        return FactsPeek::NeedMore;
    };

    let Some(&hs_type) = record.first() else {
        return FactsPeek::NeedMore;
    };
    let Some(hs_header) = record.get(1..4) else {
        return FactsPeek::NeedMore;
    };
    let hs_len =
        ((hs_header[0] as usize) << 16) | ((hs_header[1] as usize) << 8) | (hs_header[2] as usize);
    let Some(body) = record.get(4..4 + hs_len) else {
        return FactsPeek::NeedMore;
    };

    match hs_type {
        0x01 => match parse_client_hello_body(body) {
            Some(info) => FactsPeek::Found(TlsHandshakeFacts {
                handshake: TlsHandshakeKind::ClientHello,
                version: version_display(info.legacy_version),
                sni: info.sni,
                alpn: info.alpn,
                cipher: info.ciphers.first().map(|&suite| cipher_display(suite)),
            }),
            // Record headers promised these bytes but the body is short:
            // malformed, not "need more".
            None => FactsPeek::NotTls,
        },
        0x02 => match parse_server_hello_body(body) {
            Some(facts) => FactsPeek::Found(facts),
            None => FactsPeek::NotTls,
        },
        // Other handshake messages (Certificate, Finished, ...) are not
        // display targets of the M3 peek; the session gets no row.
        _ => FactsPeek::NotTls,
    }
}

/// ServerHello body: legacy_version(2) random(32) session_id cipher(2)
/// compression — the selected suite is the display fact.
fn parse_server_hello_body(body: &[u8]) -> Option<TlsHandshakeFacts> {
    let mut pos = Cursor::new(body);
    let major = pos.u8()?;
    let minor = pos.u8()?;
    pos.skip(32)?; // random
    let session_len = pos.u8()? as usize;
    pos.skip(session_len)?;
    let selected = pos.u16()?;
    Some(TlsHandshakeFacts {
        handshake: TlsHandshakeKind::ServerHello,
        version: version_display((major, minor)),
        sni: None,
        alpn: Vec::new(),
        cipher: Some(cipher_display(selected)),
    })
}

/// Legacy version display (record layer / handshake legacy version).
fn version_display((major, minor): (u8, u8)) -> String {
    match (major, minor) {
        (3, 0) => "SSLv3".into(),
        (3, 1) => "TLSv1.0".into(),
        (3, 2) => "TLSv1.1".into(),
        (3, 3) => "TLSv1.2".into(),
        other => format!("0x{:02x}{:02x}", other.0, other.1),
    }
}

/// Cipher suite display (`0x1301`).
fn cipher_display(suite: u16) -> String {
    format!("0x{suite:04x}")
}
