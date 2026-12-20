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

#[cfg(test)]
mod tests {
    use super::*;

    /// Wrap a handshake message (`hs_type` + body) in a TLS record frame.
    fn record(hs_type: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![0x16, 0x03, 0x03];
        out.extend_from_slice(&((body.len() + 4) as u16).to_be_bytes());
        out.push(hs_type);
        let hs_len = body.len() as u32;
        out.extend_from_slice(&[
            ((hs_len >> 16) & 0xff) as u8,
            ((hs_len >> 8) & 0xff) as u8,
            (hs_len & 0xff) as u8,
        ]);
        out.extend_from_slice(body);
        out
    }

    /// ClientHello body with a configurable legacy version and no
    /// extensions block (SNI-less hellos parse fine).
    fn client_hello_body(version: (u8, u8)) -> Vec<u8> {
        let mut body = vec![version.0, version.1];
        body.extend_from_slice(&[0x42u8; 32]); // random
        body.push(0); // session_id length
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // one cipher
        body.push(1); // compression methods length
        body.push(0); // null compression
        body
    }

    /// ServerHello body selecting `cipher`, with a caller-chosen session id.
    fn server_hello_body(version: (u8, u8), session_id: &[u8], cipher: u16) -> Vec<u8> {
        let mut body = vec![version.0, version.1];
        body.extend_from_slice(&[0x42u8; 32]); // random
        body.push(session_id.len() as u8);
        body.extend_from_slice(session_id);
        body.extend_from_slice(&cipher.to_be_bytes());
        body.push(0); // null compression
        body
    }

    fn found(hello: &[u8]) -> TlsHandshakeFacts {
        match peek_handshake_facts(hello) {
            FactsPeek::Found(facts) => facts,
            other => panic!("expected Found, got {other:?}"),
        }
    }

    #[test]
    fn empty_buffer_is_need_more() {
        assert_eq!(peek_handshake_facts(&[]), FactsPeek::NeedMore);
    }

    #[test]
    fn partial_record_header_is_need_more() {
        assert_eq!(peek_handshake_facts(&[0x16]), FactsPeek::NeedMore);
        assert_eq!(
            peek_handshake_facts(&[0x16, 0x03, 0x03]),
            FactsPeek::NeedMore
        );
        assert_eq!(
            peek_handshake_facts(&[0x16, 0x03, 0x03, 0x00]),
            FactsPeek::NeedMore
        );
    }

    #[test]
    fn non_handshake_content_type_is_not_tls() {
        // Change record type (alert) or the record version's major byte.
        assert_eq!(
            peek_handshake_facts(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x00]),
            FactsPeek::NotTls
        );
        assert_eq!(
            peek_handshake_facts(&[0x16, 0x04, 0x03, 0x00, 0x02, 0x01, 0x00]),
            FactsPeek::NotTls
        );
    }

    #[test]
    fn oversized_record_below_the_peek_budget_is_need_more() {
        // The record promises 20000 bytes but only a handful arrived:
        // keep reading, nothing is classifiable yet.
        let mut buf = vec![0x16, 0x03, 0x03];
        buf.extend_from_slice(&20_000u16.to_be_bytes());
        buf.extend_from_slice(&[0x01, 0x00, 0x00, 0x00]);
        assert_eq!(peek_handshake_facts(&buf), FactsPeek::NeedMore);
    }

    #[test]
    fn oversized_record_at_the_peek_budget_is_not_tls() {
        // A record that can never fit in the budget, with a full buffer
        // to look at: definitively not classifiable.
        let mut buf = vec![0x16, 0x03, 0x03];
        buf.extend_from_slice(&u16::MAX.to_be_bytes());
        buf.resize(PEEK_LIMIT, 0);
        assert_eq!(peek_handshake_facts(&buf), FactsPeek::NotTls);
    }

    #[test]
    fn record_body_shorter_than_header_promises_is_need_more() {
        let mut buf = vec![0x16, 0x03, 0x03];
        buf.extend_from_slice(&100u16.to_be_bytes()); // record promises 100
        buf.extend_from_slice(&[0x01, 0x00, 0x00, 0x04, 0x03, 0x03]); // 6 arrive
        assert_eq!(peek_handshake_facts(&buf), FactsPeek::NeedMore);
    }

    #[test]
    fn empty_record_body_is_need_more() {
        // record_len = 0: the record slice has no handshake header at all.
        assert_eq!(
            peek_handshake_facts(&[0x16, 0x03, 0x03, 0x00, 0x00]),
            FactsPeek::NeedMore
        );
    }

    #[test]
    fn truncated_handshake_header_is_need_more() {
        // record_len = 1: one byte of record, no 3-byte handshake length.
        assert_eq!(
            peek_handshake_facts(&[0x16, 0x03, 0x03, 0x00, 0x01, 0x01]),
            FactsPeek::NeedMore
        );
    }

    #[test]
    fn handshake_body_shorter_than_header_promises_is_need_more() {
        // Handshake header claims 100 body bytes, the record only has 2.
        let mut buf = vec![0x16, 0x03, 0x03];
        buf.extend_from_slice(&6u16.to_be_bytes());
        buf.extend_from_slice(&[0x01, 0x00, 0x00, 0x64, 0x03, 0x03]);
        assert_eq!(peek_handshake_facts(&buf), FactsPeek::NeedMore);
    }

    #[test]
    fn malformed_client_hello_body_is_not_tls() {
        // The record and handshake headers agree with each other, but the
        // body cannot even hold the two legacy-version bytes: malformed,
        // not "need more".
        assert_eq!(
            peek_handshake_facts(&record(0x01, &[0x03])),
            FactsPeek::NotTls
        );
    }

    #[test]
    fn malformed_server_hello_body_is_not_tls() {
        assert_eq!(
            peek_handshake_facts(&record(0x02, &[0x03])),
            FactsPeek::NotTls
        );
    }

    #[test]
    fn server_hello_skips_the_session_id_and_reports_the_suite() {
        let body = server_hello_body((3, 3), &[0xAAu8; 32], 0x1301);
        let facts = found(&record(0x02, &body));
        assert_eq!(facts.handshake, TlsHandshakeKind::ServerHello);
        assert_eq!(facts.version, "TLSv1.2");
        assert_eq!(facts.cipher.as_deref(), Some("0x1301"));
        assert!(facts.sni.is_none());
        assert!(facts.alpn.is_empty());
    }

    #[test]
    fn legacy_version_display_covers_known_and_unknown_forms() {
        for (version, expected) in [
            ((3, 0), "SSLv3"),
            ((3, 1), "TLSv1.0"),
            ((3, 2), "TLSv1.1"),
            ((3, 4), "0x0304"), // unknown -> raw hex form
        ] {
            let facts = found(&record(0x01, &client_hello_body(version)));
            assert_eq!(facts.version, expected, "for {version:?}");
            assert_eq!(facts.handshake, TlsHandshakeKind::ClientHello);
            assert_eq!(facts.cipher.as_deref(), Some("0x1301"));
        }
    }

    #[test]
    fn server_hello_body_truncations_are_not_tls() {
        // The session id makes every structural field reachable: each
        // truncation point must report malformed (NotTls), never a partial
        // parse. The parser stops right after the selected suite, so the
        // last byte (compression method) may be absent.
        let body = server_hello_body((3, 3), &[0xAAu8; 8], 0x1301);
        let suite_end = body.len() - 1;
        for cut in 0..suite_end {
            assert_eq!(
                peek_handshake_facts(&record(0x02, &body[..cut])),
                FactsPeek::NotTls,
                "cut {cut} of {} must be malformed",
                body.len()
            );
        }
        assert!(matches!(
            peek_handshake_facts(&record(0x02, &body[..suite_end])),
            FactsPeek::Found(_)
        ));
    }
}
