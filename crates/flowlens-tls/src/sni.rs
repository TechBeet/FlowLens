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

    /// ClientHello body up to (but excluding) the extensions block.
    fn base_body(cipher_count: usize) -> Vec<u8> {
        let mut body = vec![0x03u8, 0x03]; // legacy version TLS1.2
        body.extend_from_slice(&[0x42u8; 32]); // random
        body.push(0); // session_id length
        body.extend_from_slice(&((cipher_count * 2) as u16).to_be_bytes());
        for i in 0..cipher_count {
            body.extend_from_slice(&((0x1000u16 + i as u16).to_be_bytes()));
        }
        body.push(1); // compression methods length
        body.push(0); // null compression
        body
    }

    /// Append an extensions block built from `(type, data)` pairs.
    fn with_extensions(mut body: Vec<u8>, exts: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut block = Vec::new();
        for (ext_type, data) in exts {
            block.extend_from_slice(&ext_type.to_be_bytes());
            block.extend_from_slice(&(data.len() as u16).to_be_bytes());
            block.extend_from_slice(data);
        }
        body.extend_from_slice(&(block.len() as u16).to_be_bytes());
        body.extend_from_slice(&block);
        body
    }

    /// `server_name` extension data holding raw `(name_type, name)` entries.
    fn sni_data(entries: &[(u8, &[u8])]) -> Vec<u8> {
        let mut list = Vec::new();
        for (name_type, name) in entries {
            list.push(*name_type);
            list.extend_from_slice(&(name.len() as u16).to_be_bytes());
            list.extend_from_slice(name);
        }
        let mut data = Vec::new();
        data.extend_from_slice(&(list.len() as u16).to_be_bytes());
        data.extend_from_slice(&list);
        data
    }

    /// `alpn` extension data from raw protocol names.
    fn alpn_data(protos: &[&[u8]]) -> Vec<u8> {
        let mut list = Vec::new();
        for proto in protos {
            list.push(proto.len() as u8);
            list.extend_from_slice(proto);
        }
        let mut data = Vec::new();
        data.extend_from_slice(&(list.len() as u16).to_be_bytes());
        data.extend_from_slice(&list);
        data
    }

    fn found(hello: &[u8]) -> ClientHelloInfo {
        match peek_client_hello(hello) {
            HelloPeek::Found(info) => info,
            other => panic!("expected Found, got {other:?}"),
        }
    }

    #[test]
    fn extract_sni_is_the_same_peek() {
        let body = with_extensions(base_body(1), &[(0x0000, sni_data(&[(0, b"example.test")]))]);
        let hello = record(0x01, &body);
        match extract_sni(&hello) {
            HelloPeek::Found(info) => assert_eq!(info.sni.as_deref(), Some("example.test")),
            other => panic!("expected Found, got {other:?}"),
        }
        assert_eq!(extract_sni(&hello), peek_client_hello(&hello));
    }

    #[test]
    fn oversized_record_below_the_peek_budget_is_need_more() {
        // The record promises 20000 bytes but only a handful arrived.
        let mut buf = vec![0x16, 0x03, 0x03];
        buf.extend_from_slice(&20_000u16.to_be_bytes());
        buf.extend_from_slice(&[0x01, 0x00, 0x00, 0x00]);
        assert_eq!(peek_client_hello(&buf), HelloPeek::NeedMore);
    }

    #[test]
    fn record_version_major_must_be_03() {
        // Handshake record, but the legacy record version is not 0x03xx.
        assert_eq!(
            peek_client_hello(&[0x16, 0x04, 0x03, 0x00, 0x02, 0x01, 0x00]),
            HelloPeek::NotTls
        );
    }

    #[test]
    fn empty_record_body_is_need_more() {
        // record_len = 0: no handshake header to classify yet.
        assert_eq!(
            peek_client_hello(&[0x16, 0x03, 0x03, 0x00, 0x00]),
            HelloPeek::NeedMore
        );
    }

    #[test]
    fn truncated_handshake_header_is_need_more() {
        // record_len = 1: one record byte, no 3-byte handshake length.
        assert_eq!(
            peek_client_hello(&[0x16, 0x03, 0x03, 0x00, 0x01, 0x01]),
            HelloPeek::NeedMore
        );
    }

    #[test]
    fn non_client_hello_handshake_is_not_tls() {
        // ServerHello record: a handshake record, but not ours to parse.
        let body = base_body(1);
        assert_eq!(peek_client_hello(&record(0x02, &body)), HelloPeek::NotTls);
    }

    #[test]
    fn malformed_client_hello_body_is_not_tls() {
        // Headers promise the body but it cannot hold legacy_version.
        assert_eq!(peek_client_hello(&record(0x01, &[0x03])), HelloPeek::NotTls);
    }

    #[test]
    fn hello_without_an_extensions_block_parses() {
        let info = found(&record(0x01, &base_body(1)));
        assert!(info.sni.is_none());
        assert!(info.alpn.is_empty());
        assert_eq!(info.ciphers, vec![0x1000]);
        assert_eq!(info.legacy_version, (3, 3));
    }

    #[test]
    fn extension_block_longer_than_the_body_is_not_tls() {
        // Body ends right after promising a 100-byte extensions block.
        let mut body = base_body(1);
        body.extend_from_slice(&100u16.to_be_bytes());
        assert_eq!(peek_client_hello(&record(0x01, &body)), HelloPeek::NotTls);
    }

    #[test]
    fn cipher_offers_are_capped_at_the_display_limit() {
        let info = found(&record(0x01, &base_body(40)));
        assert_eq!(info.ciphers.len(), MAX_CIPHERS);
        assert_eq!(info.ciphers.first(), Some(&0x1000));
        assert_eq!(
            info.ciphers.last(),
            Some(&(0x1000 + MAX_CIPHERS as u16 - 1))
        );
    }

    #[test]
    fn sni_list_length_past_the_extension_is_ignored() {
        // The server_name list claims more bytes than the extension holds.
        let data = {
            let mut data = 40u16.to_be_bytes().to_vec(); // list_len = 40
            data.extend_from_slice(&[0x00, 0x00, 0x04, b'x']); // truncated entry
            data
        };
        let body = with_extensions(base_body(1), &[(0x0000, data)]);
        let info = found(&record(0x01, &body));
        assert!(info.sni.is_none(), "overflowing list parses to no name");
    }

    #[test]
    fn sni_skips_empty_trailing_dot_and_foreign_name_entries() {
        // First entry is ignored (trailing dot), the second is empty, the
        // third is not a host_name type — the fourth wins.
        let data = sni_data(&[
            (0, b"trailing.dot."),
            (0, b""),
            (1, b"not-a-host-name"),
            (0, b"real.example"),
        ]);
        let body = with_extensions(base_body(1), &[(0x0000, data)]);
        let info = found(&record(0x01, &body));
        assert_eq!(info.sni.as_deref(), Some("real.example"));

        // Nothing acceptable at all: the extension parses to no SNI.
        let data = sni_data(&[(0, b"trailing.dot."), (1, b"other.type")]);
        let body = with_extensions(base_body(1), &[(0x0000, data)]);
        let info = found(&record(0x01, &body));
        assert!(info.sni.is_none());
    }

    #[test]
    fn alpn_protocol_names_parse_in_client_order() {
        let body = with_extensions(base_body(1), &[(0x0010, alpn_data(&[b"h2", b"http/1.1"]))]);
        let info = found(&record(0x01, &body));
        assert_eq!(info.alpn, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
    }

    #[test]
    fn alpn_list_without_a_length_prefix_is_empty() {
        // Extension data too short to hold the 2-byte list length.
        let body = with_extensions(base_body(1), &[(0x0010, vec![0x00])]);
        let info = found(&record(0x01, &body));
        assert!(info.alpn.is_empty());
    }

    #[test]
    fn alpn_protocol_longer_than_the_list_stops_cleanly() {
        // List promises 4 bytes; the first name claims 5 and runs off the
        // end — the parse stops without inventing a protocol.
        let body = with_extensions(base_body(1), &[(0x0010, vec![0x00, 0x04, 0x05, b'h'])]);
        let info = found(&record(0x01, &body));
        assert!(info.alpn.is_empty());

        // Names that fit are kept; the truncated tail is dropped.
        let body = with_extensions(
            base_body(1),
            &[(0x0010, vec![0x00, 0x05, 0x02, b'h', b'2'])],
        );
        let info = found(&record(0x01, &body));
        assert_eq!(info.alpn, vec![b"h2".to_vec()]);
    }

    #[test]
    fn client_hello_body_truncations_are_malformed() {
        // A full body with a session id, two ciphers and one SNI extension:
        // every structural field's "ran out" arm must fire somewhere in the
        // cut range, and a short body is malformed rather than partial.
        let mut body = vec![0x03u8, 0x03]; // legacy version
        body.extend_from_slice(&[0x42u8; 32]); // random
        body.push(4); // session_id length
        body.extend_from_slice(&[0xAAu8; 4]); // session_id
        body.extend_from_slice(&[0x00, 0x04, 0x13, 0x01, 0x13, 0x02]); // 2 ciphers
        body.push(1); // compression methods length
        body.push(0); // null compression
        let no_ext = body.len(); // boundary: no extensions block at all
        body = with_extensions(body, &[(0x0000, sni_data(&[(0, b"cut.test")]))]);

        for cut in 0..body.len() {
            let parsed = parse_client_hello_body(&body[..cut]);
            if cut == no_ext {
                assert!(parsed.is_some(), "cut {cut} parses without extensions");
            } else {
                assert!(parsed.is_none(), "cut {cut} must be malformed");
            }
        }
        assert!(parse_client_hello_body(&body).is_some(), "full body parses");
    }

    #[test]
    fn malformed_extension_blocks_fail_cleanly() {
        // Preamble up to (excluding) the extensions block: legacy version,
        // random, a 4-byte session id, two ciphers, null compression.
        let preamble = || {
            let mut body = vec![0x03u8, 0x03];
            body.extend_from_slice(&[0x42u8; 32]);
            body.push(4);
            body.extend_from_slice(&[0xAAu8; 4]);
            body.extend_from_slice(&[0x00, 0x04, 0x13, 0x01, 0x13, 0x02]);
            body.push(1);
            body.push(0);
            body
        };

        // The block total cuts the first extension short of its type field.
        let mut body = preamble();
        body.extend_from_slice(&[0x00, 0x01, 0x00]);
        assert_eq!(peek_client_hello(&record(0x01, &body)), HelloPeek::NotTls);

        // The block stops right after the extension type: no length field.
        let mut body = preamble();
        body.extend_from_slice(&[0x00, 0x02, 0x00, 0x00]);
        assert_eq!(peek_client_hello(&record(0x01, &body)), HelloPeek::NotTls);

        // The extension's own length runs past the advertised block.
        let mut body = preamble();
        body.extend_from_slice(&[0x00, 0x06, 0x00, 0x00, 0x00, 0x0A, 0x00, 0x00]);
        assert_eq!(peek_client_hello(&record(0x01, &body)), HelloPeek::NotTls);
    }

    #[test]
    fn sni_extension_field_truncations_parse_to_no_name() {
        // list length missing (1 byte cannot hold the u16).
        assert_eq!(parse_sni_extension(&[0x00]), None);
        // name length runs past the advertised list.
        assert_eq!(parse_sni_extension(&[0x00, 0x02, 0x00, 0x00]), None);
        // name bytes run past the extension data.
        assert_eq!(
            parse_sni_extension(&[0x00, 0x04, 0x00, 0x00, 0x0A, b'a']),
            None
        );
        // The intact extension still parses.
        assert_eq!(
            parse_sni_extension(&sni_data(&[(0, b"intact.test")])),
            Some("intact.test".into())
        );
    }
}
