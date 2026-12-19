//! SNI/ClientHello peek matrix (plan §8.2: SNI 解析 proptest ≥200 cases).
//!
//! Builds structurally valid ClientHellos from generated inputs and
//! asserts round-trips; truncations must report `NeedMore` and arbitrary
//! bytes must never panic (the fuzz contract).

use flowlens_tls::{peek_client_hello, peek_handshake_facts, FactsPeek, HelloPeek, PEEK_LIMIT};
use proptest::prelude::*;

/// Minimal but valid ClientHello body for one optional SNI + ALPN list.
fn build_client_hello(sni: Option<&str>, alpn: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS1.2
    body.extend_from_slice(&[0x42u8; 32]); // random
    body.push(0); // session_id length
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // one cipher suite
    body.push(1); // compression methods length
    body.push(0); // null compression

    let mut exts = Vec::new();
    if let Some(sni) = sni {
        let name = sni.as_bytes();
        let entry_len = 1 + 2 + name.len();
        let list_len = 2 + entry_len;
        exts.extend_from_slice(&0x0000u16.to_be_bytes()); // server_name
        exts.extend_from_slice(&(list_len as u16).to_be_bytes());
        exts.extend_from_slice(&(entry_len as u16).to_be_bytes());
        exts.push(0); // host_name
        exts.extend_from_slice(&(name.len() as u16).to_be_bytes());
        exts.extend_from_slice(name);
    }
    if !alpn.is_empty() {
        let mut list = Vec::new();
        for proto in alpn {
            list.push(proto.len() as u8);
            list.extend_from_slice(proto);
        }
        let ext_len = 2 + list.len();
        exts.extend_from_slice(&0x0010u16.to_be_bytes()); // alpn
        exts.extend_from_slice(&(ext_len as u16).to_be_bytes());
        exts.extend_from_slice(&(list.len() as u16).to_be_bytes());
        exts.extend_from_slice(&list);
    }
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut record = Vec::new();
    record.push(0x16); // handshake
    record.extend_from_slice(&[0x03, 0x01]); // record version
    record.extend_from_slice(&((body.len() + 4) as u16).to_be_bytes());
    record.push(0x01); // ClientHello
    let hs_len = body.len() as u32;
    record.extend_from_slice(&[
        ((hs_len >> 16) & 0xff) as u8,
        ((hs_len >> 8) & 0xff) as u8,
        (hs_len & 0xff) as u8,
    ]);
    record.extend_from_slice(&body);
    record
}

fn found_sni(hello: &[u8]) -> Option<String> {
    match peek_client_hello(hello) {
        HelloPeek::Found(info) => info.sni,
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn roundtrips_a_handcrafted_hello_with_sni_and_alpn() {
    let hello = build_client_hello(Some("example.com"), &[b"h2", b"http/1.1"]);
    match peek_client_hello(&hello) {
        HelloPeek::Found(info) => {
            assert_eq!(info.sni.as_deref(), Some("example.com"));
            assert_eq!(info.alpn, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn no_sni_extension_is_found_as_empty() {
    let hello = build_client_hello(None, &[]);
    match peek_client_hello(&hello) {
        HelloPeek::Found(info) => {
            assert!(info.sni.is_none());
            assert!(info.alpn.is_empty());
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn non_tls_bytes_are_not_tls() {
    assert_eq!(peek_client_hello(b"GET / HTTP/1.1\r\n"), HelloPeek::NotTls);
    assert_eq!(
        peek_client_hello(&[0x17, 0x03, 0x03, 0x00, 0x01, 0x00]),
        HelloPeek::NotTls
    );
    assert_eq!(peek_client_hello(&[]), HelloPeek::NeedMore);
    assert_eq!(peek_client_hello(&[0x16]), HelloPeek::NeedMore);
}

// ---------------- record-frame display facts (plan §6.2) ----------------

/// Minimal ServerHello body selecting `selected`.
fn build_server_hello(selected: u16) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS1.2
    body.extend_from_slice(&[0x42u8; 32]); // random
    body.push(0); // session_id length
    body.extend_from_slice(&selected.to_be_bytes());
    body.push(0); // compression method

    let mut record = Vec::new();
    record.push(0x16);
    record.extend_from_slice(&[0x03, 0x01]);
    record.extend_from_slice(&((body.len() + 4) as u16).to_be_bytes());
    record.push(0x02); // ServerHello
    let hs_len = body.len() as u32;
    record.extend_from_slice(&[
        ((hs_len >> 16) & 0xff) as u8,
        ((hs_len >> 8) & 0xff) as u8,
        (hs_len & 0xff) as u8,
    ]);
    record.extend_from_slice(&body);
    record
}

#[test]
fn client_hello_facts_for_display() {
    use flowlens_types::events::TlsHandshakeKind;
    let hello = build_client_hello(Some("api.test"), &[b"h2", b"http/1.1"]);
    match peek_handshake_facts(&hello) {
        FactsPeek::Found(f) => {
            assert_eq!(f.handshake, TlsHandshakeKind::ClientHello);
            assert_eq!(f.sni.as_deref(), Some("api.test"));
            assert_eq!(f.alpn, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
            assert_eq!(f.cipher.as_deref(), Some("0x1301"));
            assert_eq!(f.version, "TLSv1.2");
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn server_hello_facts_for_display() {
    use flowlens_types::events::TlsHandshakeKind;
    let hello = build_server_hello(0xc02b);
    match peek_handshake_facts(&hello) {
        FactsPeek::Found(f) => {
            assert_eq!(f.handshake, TlsHandshakeKind::ServerHello);
            assert_eq!(f.cipher.as_deref(), Some("0xc02b"));
            assert_eq!(f.version, "TLSv1.2");
            assert!(f.sni.is_none(), "server hello carries no sni");
            assert!(f.alpn.is_empty());
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn non_hello_handshakes_and_app_data_are_not_displayed() {
    // Application data record: not a handshake.
    assert_eq!(
        peek_handshake_facts(&[0x17, 0x03, 0x03, 0x00, 0x04, 0, 0, 0, 0]),
        FactsPeek::NotTls
    );
    // Handshake type0x11 (certificate) is not an M3 display target.
    let mut cert = build_server_hello(0xc02b);
    cert[5] = 0x11;
    assert_eq!(peek_handshake_facts(&cert), FactsPeek::NotTls);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// Generated SNI values survive the peek exactly.
    #[test]
    fn sni_round_trips(sni in "[a-z0-9]([a-z0-9.-]{0,62}[a-z0-9])?") {
        let hello = build_client_hello(Some(&sni), &[b"http/1.1"]);
        prop_assert_eq!(found_sni(&hello), Some(sni));
    }

    /// Every proper prefix of a valid hello reports NeedMore — the peek
    /// never guesses from partial bytes and never panics.
    #[test]
    fn truncations_are_never_a_decision(
        sni in "[a-z0-9.-]{1,40}",
        cut in 0usize..4096,
    ) {
        let hello = build_client_hello(Some(&sni), &[b"h2"]);
        let cut = cut.min(hello.len().saturating_sub(1));
        let out = peek_client_hello(&hello[..cut]);
        prop_assert!(
            matches!(out, HelloPeek::NeedMore),
            "prefix {cut} of {} gave {out:?}",
            hello.len()
        );
    }

    /// Arbitrary bytes: only the three defined outcomes, never a panic.
    #[test]
    fn arbitrary_bytes_never_panic(data in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let out = peek_client_hello(&data);
        prop_assert!(matches!(
            out,
            HelloPeek::NeedMore | HelloPeek::NotTls | HelloPeek::Found(_)
        ));
    }

    /// A hello whose record promises more bytes than arrived is NeedMore.
    #[test]
    fn short_record_body_is_need_more(extra in proptest::collection::vec(any::<u8>(), 0..64)) {
        let mut hello = build_client_hello(Some("x.test"), &[]);
        // Record layout: [0]=type [1..3]=version [3..5]=record_len
        // [5]=hs_type [6..9]=hs_len [9..]=body. Bump the handshake length
        // so the body is promised but absent.
        let hs_len = ((hello[6] as usize) << 16) | ((hello[7] as usize) << 8) | (hello[8] as usize);
        let bumped = hs_len + extra.len() + 1;
        hello[6] = ((bumped >> 16) & 0xff) as u8;
        hello[7] = ((bumped >> 8) & 0xff) as u8;
        hello[8] = (bumped & 0xff) as u8;
        let out = peek_client_hello(&hello);
        prop_assert!(
            matches!(out, HelloPeek::NeedMore | HelloPeek::NotTls),
            "got {out:?}"
        );
    }

    /// Records beyond the16KB peek budget are refused, not buffered.
    #[test]
    fn oversized_record_is_rejected_at_the_limit(big in 16384usize..32768) {
        let mut head = vec![0x16, 0x03, 0x03];
        head.extend_from_slice(&(big as u16).to_be_bytes());
        head.extend_from_slice(&[0x01, 0x00, 0x00, 0x00]);
        head.resize(PEEK_LIMIT, 0);
        prop_assert!(matches!(
            peek_client_hello(&head),
            HelloPeek::NeedMore | HelloPeek::NotTls
        ));
        prop_assert!(matches!(
            peek_handshake_facts(&head),
            FactsPeek::NeedMore | FactsPeek::NotTls
        ));
    }

    /// The facts walker never panics on arbitrary bytes.
    #[test]
    fn facts_never_panic_on_arbitrary_bytes(
        data in proptest::collection::vec(any::<u8>(), 0..2048),
    ) {
        let out = peek_handshake_facts(&data);
        prop_assert!(matches!(
            out,
            FactsPeek::NeedMore | FactsPeek::NotTls | FactsPeek::Found(_)
        ));
    }

    /// Truncated ClientHellos report NeedMore to the facts walker too.
    #[test]
    fn facts_truncations_are_need_more(
        sni in "[a-z0-9.-]{1,40}",
        cut in 0usize..4096,
    ) {
        let hello = build_client_hello(Some(&sni), &[]);
        let cut = cut.min(hello.len().saturating_sub(1));
        let out = peek_handshake_facts(&hello[..cut]);
        prop_assert!(
            matches!(out, FactsPeek::NeedMore),
            "prefix {cut} gave {out:?}"
        );
    }
}
