//! WebSocket frame rewriting on the MITM data path (P-ws: 逐帧修改).
//!
//! The bridge pumps plaintext in chunks; once a connection has upgraded
//! to WebSocket, a [`WsRewriter`] inspects every complete frame and can
//! rewrite text payloads per a find/replace rule. Design constraints:
//!
//! - **Never corrupt, never delay**: a frame that does not fit inside
//!   one feed (or an absurd declared length) marks that direction
//!   *desynced* — every later chunk passes through byte-for-byte. The
//!   rare split frame simply escapes the rule instead of being guessed
//!   at or buffered.
//! - **Only complete text frames** (`FIN`, opcode `0x1`) are rewritten;
//!   binary, continuation, control frames (close/ping/pong) and
//!   extension-compressed frames (`RSV` bits) stay untouched.
//! - Rewritten client frames stay masked (RFC 6455 requires client →
//!   server masking) with a fresh key; server frames stay unmasked.

/// One rewrite spec selected for an upgraded connection.
#[derive(Debug, Clone)]
pub struct WsRewrite {
    /// Path substring the upgrade request must contain (None = any).
    pub path_contains: Option<String>,
    /// Host the upgrade request must match (case-insensitive, None = any).
    pub host: Option<String>,
    pub find: Vec<u8>,
    pub replace: Vec<u8>,
}

/// Declared payload lengths above this are treated as unusable (the
/// direction desyncs and passes through) rather than waited for.
const MAX_PAYLOAD: u64 = 32 * 1024 * 1024;

/// Per-direction rewriter for one upgraded connection.
pub struct WsRewriter {
    spec: WsRewrite,
    c2s_desynced: bool,
    s2c_desynced: bool,
    /// Frames whose payload was rewritten (diagnostics).
    pub rewritten: u64,
}

/// Result of looking at the head of a frame.
enum Head {
    /// Need more bytes.
    Incomplete,
    /// Declared length is beyond [`MAX_PAYLOAD`]: give up on this
    /// direction (pass everything through) instead of buffering.
    TooLarge,
    Ok {
        total: usize,
        payload_off: usize,
        fin: bool,
        opcode: u8,
        masked: bool,
        mask_key: Option<[u8; 4]>,
        payload_len: usize,
    },
}

fn parse_head(buf: &[u8]) -> Head {
    if buf.len() < 2 {
        return Head::Incomplete;
    }
    let len7 = u64::from(buf[1] & 0x7f);
    let masked = buf[1] & 0x80 != 0;
    let (ext, payload_len): (usize, u64) = match len7 {
        126 => {
            if buf.len() < 4 {
                return Head::Incomplete;
            }
            (2, u64::from(u16::from_be_bytes([buf[2], buf[3]])))
        }
        127 => {
            if buf.len() < 10 {
                return Head::Incomplete;
            }
            let mut ext = [0u8; 8];
            ext.copy_from_slice(&buf[2..10]);
            (8, u64::from_be_bytes(ext))
        }
        n => (0, n),
    };
    if payload_len > MAX_PAYLOAD {
        return Head::TooLarge;
    }
    let payload_len = payload_len as usize;
    // Layout: [b0, b1, ext (starts at offset2), mask (4), payload].
    let mask_off = 2 + ext;
    let key_off = 2 + ext + if masked { 4 } else { 0 };
    let total = 2 + ext + if masked { 4 } else { 0 } + payload_len;
    if buf.len() < total {
        return Head::Incomplete;
    }
    let mask_key = if masked {
        let mut key = [0u8; 4];
        key.copy_from_slice(&buf[mask_off..mask_off + 4]);
        Some(key)
    } else {
        None
    };
    Head::Ok {
        total,
        payload_off: key_off,
        fin: buf[0] & 0x80 != 0,
        opcode: buf[0] & 0x0f,
        masked,
        mask_key,
        payload_len,
    }
}

/// XOR-unmask a payload in place with `key`.
fn unmask(payload: &mut [u8], key: &[u8; 4]) {
    for (i, b) in payload.iter_mut().enumerate() {
        *b ^= key[i & 3];
    }
}

/// First `find` occurrence in `haystack`.
fn find_sub(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

impl WsRewriter {
    pub fn new(spec: WsRewrite) -> Self {
        Self {
            spec,
            c2s_desynced: false,
            s2c_desynced: false,
            rewritten: 0,
        }
    }

    /// Whether this spec applies to an upgrade on `path`/`host`.
    pub fn matches_upgrade(spec: &WsRewrite, path: &str, host: Option<&str>) -> bool {
        if let Some(p) = &spec.path_contains {
            if !path.contains(p.as_str()) {
                return false;
            }
        }
        if let Some(h) = &spec.host {
            match host {
                Some(actual) if actual.eq_ignore_ascii_case(h) => {}
                _ => return false,
            }
        }
        true
    }

    /// Feed one plaintext chunk from one direction. `Some(out)` means
    /// "write these bytes instead"; `None` means "original bytes go
    /// through unchanged".
    pub fn feed(&mut self, from_client: bool, data: &[u8]) -> Option<Vec<u8>> {
        let desynced = if from_client {
            &mut self.c2s_desynced
        } else {
            &mut self.s2c_desynced
        };
        if *desynced || data.is_empty() {
            return None;
        }

        let mut out: Option<Vec<u8>> = None;
        let mut pos = 0usize;
        while pos < data.len() {
            match parse_head(&data[pos..]) {
                Head::Incomplete => {
                    // Split across chunks: from here we cannot reliably
                    // reframe, so this direction degrades to passthrough.
                    *desynced = true;
                    if let Some(o) = out.as_mut() {
                        o.extend_from_slice(&data[pos..]);
                    }
                    break;
                }
                Head::TooLarge => {
                    *desynced = true;
                    if let Some(o) = out.as_mut() {
                        o.extend_from_slice(&data[pos..]);
                    }
                    break;
                }
                Head::Ok {
                    total,
                    payload_off,
                    fin,
                    opcode,
                    masked,
                    mask_key,
                    payload_len,
                } => {
                    let frame = &data[pos..pos + total];
                    let payload = &frame[payload_off..payload_off + payload_len];
                    // Only complete, uncompressed text frames are
                    // candidates (RSV bits set = extension frames such
                    // as permessage-deflate: payload is not plain text).
                    let candidate =
                        fin && opcode == 0x1 && frame[0] & 0x70 == 0 && !self.spec.find.is_empty();
                    let replacement = if candidate {
                        let mut owned;
                        let plain: &[u8] = if masked {
                            owned = payload.to_vec();
                            unmask(&mut owned, &mask_key.unwrap_or([0; 4]));
                            &owned
                        } else {
                            payload
                        };
                        match find_sub(plain, &self.spec.find) {
                            Some(at) => {
                                let mut new_plain = Vec::with_capacity(
                                    plain.len() - self.spec.find.len() + self.spec.replace.len(),
                                );
                                new_plain.extend_from_slice(&plain[..at]);
                                new_plain.extend_from_slice(&self.spec.replace);
                                new_plain.extend_from_slice(&plain[at + self.spec.find.len()..]);
                                Some(new_plain)
                            }
                            None => None,
                        }
                    } else {
                        None
                    };

                    match replacement {
                        Some(new_plain) => {
                            let rebuilt =
                                rebuild_frame(frame, payload_off, masked, &new_plain, payload_len);
                            let slot = out.get_or_insert_with(|| data[..pos].to_vec());
                            slot.extend_from_slice(&rebuilt);
                            self.rewritten += 1;
                        }
                        None => {
                            if let Some(o) = out.as_mut() {
                                o.extend_from_slice(frame);
                            }
                        }
                    }
                    pos += total;
                }
            }
        }
        out
    }
}

/// Re-encode one frame with a new payload, preserving FIN/opcode/RSV,
/// the mask bit and the original masking *presence* (client frames get
/// a fresh key so the result stays RFC 6455 valid).
fn rebuild_frame(
    original: &[u8],
    payload_off: usize,
    masked: bool,
    new_payload: &[u8],
    _old_payload_len: usize,
) -> Vec<u8> {
    // Byte0 (FIN/RSV/opcode) is kept verbatim; byte1 is rebuilt as
    // (original mask bit) | (new length marker), then the extended
    // length, the (fresh) mask key and the payload follow.
    let mut out = Vec::with_capacity(payload_off + new_payload.len());
    out.push(original[0]);
    let new_len = new_payload.len();
    let (marker_ext, ext_bytes): (u8, Vec<u8>) = if new_len < 126 {
        (new_len as u8, Vec::new())
    } else if new_len <= u16::MAX as usize {
        (126, (new_len as u16).to_be_bytes().to_vec())
    } else {
        (127, (new_len as u64).to_be_bytes().to_vec())
    };
    let mask_bit = original[1] & 0x80;
    out.push(mask_bit | marker_ext);
    out.extend_from_slice(&ext_bytes);
    if masked {
        let mut key = [0u8; 4];
        random_key(&mut key);
        out.extend_from_slice(&key);
        let mut masked_payload = new_payload.to_vec();
        unmask(&mut masked_payload, &key); // XOR is symmetric: mask == unmask
        out.extend_from_slice(&masked_payload);
    } else {
        out.extend_from_slice(new_payload);
    }
    let _ = payload_off;
    out
}

fn random_key(key: &mut [u8; 4]) {
    // getrandom is already a dependency of this crate (CA key material).
    if getrandom::getrandom(key).is_err() {
        // Deterministic fallback keeps the frame valid; a key reuse is
        // not a security boundary here (we re-mask traffic we already
        // decrypt in full).
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        key.copy_from_slice(&t.to_be_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text_frame(payload: &[u8], masked: bool) -> Vec<u8> {
        let mut f = vec![0x81u8]; // FIN + text
        let mask_bit = if masked { 0x80 } else { 0 };
        if payload.len() < 126 {
            f.push(mask_bit | payload.len() as u8);
        } else {
            f.push(mask_bit | 126);
            f.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        }
        if masked {
            let key = [1u8, 2, 3, 4];
            f.extend_from_slice(&key);
            for (i, b) in payload.iter().enumerate() {
                f.push(b ^ key[i & 3]);
            }
        } else {
            f.extend_from_slice(payload);
        }
        f
    }

    fn spec(find: &str, replace: &str) -> WsRewrite {
        WsRewrite {
            path_contains: None,
            host: None,
            find: find.as_bytes().to_vec(),
            replace: replace.as_bytes().to_vec(),
        }
    }

    fn decode_text(frame: &[u8]) -> Vec<u8> {
        let head = parse_head(frame);
        let Head::Ok {
            payload_off,
            payload_len,
            masked,
            mask_key,
            ..
        } = head
        else {
            panic!("not a complete frame");
        };
        let mut payload = frame[payload_off..payload_off + payload_len].to_vec();
        if masked {
            unmask(&mut payload, &mask_key.unwrap());
        }
        payload
    }

    #[test]
    fn rewrites_a_masked_client_text_frame() {
        let mut r = WsRewriter::new(spec("old", "new"));
        let frame = text_frame(br#"{"msg":"old value"}"#, true);
        let out = r.feed(true, &frame).expect("changed");
        assert_eq!(r.rewritten, 1);
        let payload = decode_text(&out);
        assert_eq!(payload, br#"{"msg":"new value"}"#);
        // Still a masked client frame (RFC 6455).
        assert_eq!(out[1] & 0x80, 0x80);
        assert_eq!(out[0], 0x81);
    }

    #[test]
    fn rewrites_an_unmasked_server_text_frame() {
        let mut r = WsRewriter::new(spec("old", "new"));
        let frame = text_frame(b"say old now", false);
        let out = r.feed(false, &frame).expect("changed");
        assert_eq!(out[1] & 0x80, 0);
        assert_eq!(decode_text(&out), b"say new now");
    }

    #[test]
    fn untouched_when_find_absent_and_passes_original_bytes() {
        let mut r = WsRewriter::new(spec("old", "new"));
        let frame = text_frame(b"nothing here", true);
        assert!(r.feed(true, &frame).is_none(), "byte-identical passthrough");
        assert_eq!(r.rewritten, 0);
    }

    #[test]
    fn control_binary_and_extension_frames_pass_through() {
        let mut r = WsRewriter::new(spec("old", "new"));
        // close frame with a code payload
        let mut close = vec![0x88u8, 0x02, 0x03, 0xe8];
        close[3] ^= 0; // unmasked (server) close with code1000
        assert!(r.feed(false, &close).is_none());
        // binary frame containing the find bytes
        let bin = {
            let mut f = vec![0x82u8];
            f.push(3);
            f.extend_from_slice(b"old");
            f
        };
        assert!(
            r.feed(false, &bin).is_none(),
            "binary frames are never rewritten"
        );
        // RSV set (compressed): untouched even with the find present
        let mut rsv = text_frame(b"old", false);
        rsv[0] |= 0x40;
        assert!(r.feed(false, &rsv).is_none());
        assert_eq!(r.rewritten, 0);
    }

    #[test]
    fn split_frame_desyncs_and_later_chunks_pass_through() {
        let mut r = WsRewriter::new(spec("old", "new"));
        let frame = text_frame(b"old value", true);
        // First half: incomplete -> desync, original bytes out unchanged.
        assert!(r.feed(true, &frame[..4]).is_none());
        // Second half: direction is desynced, so no rewriting happens.
        assert!(r.feed(true, &frame[4..]).is_none());
        assert_eq!(r.rewritten, 0);
        // And a perfectly rewritable frame afterwards also passes.
        let frame2 = text_frame(b"old again", true);
        assert!(r.feed(true, &frame2).is_none());
    }

    #[test]
    fn multiple_frames_in_one_chunk_rewrite_independently() {
        let mut r = WsRewriter::new(spec("old", "new"));
        let mut chunk = text_frame(b"old1", true);
        chunk.extend_from_slice(&text_frame(b"keep", true));
        chunk.extend_from_slice(&text_frame(b"old2", true));
        let out = r.feed(true, &chunk).expect("changed");
        assert_eq!(r.rewritten, 2);
        // Walk the rewritten stream frame by frame.
        let mut pos = 0;
        let mut payloads = Vec::new();
        while pos < out.len() {
            let Head::Ok { total, .. } = parse_head(&out[pos..]) else {
                panic!("rebuilt stream must parse");
            };
            payloads.push(decode_text(&out[pos..pos + total]));
            pos += total;
        }
        assert_eq!(
            payloads,
            vec![b"new1".to_vec(), b"keep".to_vec(), b"new2".to_vec()]
        );
    }

    #[test]
    fn upgrade_matching_scopes_the_rule() {
        let w = WsRewrite {
            path_contains: Some("/chat".into()),
            host: Some("ws.example.com".into()),
            find: b"x".to_vec(),
            replace: b"y".to_vec(),
        };
        assert!(WsRewriter::matches_upgrade(
            &w,
            "/chat/room",
            Some("WS.Example.COM")
        ));
        assert!(!WsRewriter::matches_upgrade(
            &w,
            "/other",
            Some("ws.example.com")
        ));
        assert!(!WsRewriter::matches_upgrade(
            &w,
            "/chat/room",
            Some("other.com")
        ));
        assert!(!WsRewriter::matches_upgrade(&w, "/chat/room", None));
    }
}
