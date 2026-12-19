//! Reference tools the official MCP conformance suite calls (plan §13
//! M6 DoD: MCP conformance). Advertised and callable **only** while
//! `FLOWLENS_MCP_CONFORMANCE` is set, so production tool lists stay the
//! product's own eight.
//!
//! The payload fixtures (1×1 PNG, minimal WAV) are built here from first
//! principles — a hand-rolled CRC32/Adler32 PNG writer and a base64
//! encoder with a known-vector test — so no binary blobs are checked in
//! and no extra dependency is pulled.

use serde_json::{json, Value};

use crate::tools::{Mcp, ToolOutput};

/// Tools the suite requires, with their exact names (suite §2.2+).
pub fn defs() -> Vec<Value> {
    let empty = json!({ "type": "object", "properties": {}, "additionalProperties": false });
    let def = |name: &str, title: &str, description: &str| {
        json!({
            "name": name,
            "title": title,
            "description": description,
            "inputSchema": empty,
        })
    };
    vec![
        def(
            "test_simple_text",
            "Test Simple Text",
            "Conformance fixture: returns a plain text content block.",
        ),
        def(
            "test_image_content",
            "Test Image Content",
            "Conformance fixture: returns a1x1 PNG image content block.",
        ),
        def(
            "test_audio_content",
            "Test Audio Content",
            "Conformance fixture: returns a WAV audio content block.",
        ),
        def(
            "test_embedded_resource",
            "Test Embedded Resource",
            "Conformance fixture: returns an embedded resource content block.",
        ),
        def(
            "test_multiple_content_types",
            "Test Multiple Content Types",
            "Conformance fixture: returns text, image and resource blocks together.",
        ),
        def(
            "test_error_handling",
            "Test Error Handling",
            "Conformance fixture: always answers with isError: true.",
        ),
        def(
            "test_tool_with_progress",
            "Test Tool With Progress",
            "Conformance fixture: reports0/50/100 progress notifications when a progressToken is supplied.",
        ),
    ]
}

/// Dispatch one reference tool; `None` when the flag is off or the name
/// is not a fixture.
pub async fn call(
    _mcp: &Mcp,
    name: &str,
    _args: &Value,
    progress: Option<&crate::tools::ProgressSink>,
) -> Option<ToolOutput> {
    if !Mcp::conformance_tools_enabled() {
        return None;
    }
    match name {
        "test_simple_text" => Some(ToolOutput {
            structured: json!({ "message": "This is a simple text response for testing." }),
            content: vec![json!({
                "type": "text",
                "text": "This is a simple text response for testing."
            })],
            is_error: false,
        }),
        "test_image_content" => Some(ToolOutput::blocks(
            json!({ "mimeType": "image/png", "bytes": tiny_png().len() }),
            vec![json!({
                "type": "image",
                "data": base64(&tiny_png()),
                "mimeType": "image/png"
            })],
        )),
        "test_audio_content" => Some(ToolOutput::blocks(
            json!({ "mimeType": "audio/wav", "bytes": tiny_wav().len() }),
            vec![json!({
                "type": "audio",
                "data": base64(&tiny_wav()),
                "mimeType": "audio/wav"
            })],
        )),
        "test_embedded_resource" => Some(ToolOutput::blocks(
            json!({ "uri": "test://embedded-resource" }),
            vec![json!({
                "type": "resource",
                "resource": {
                    "uri": "test://embedded-resource",
                    "mimeType": "text/plain",
                    "text": "This is an embedded resource content."
                }
            })],
        )),
        "test_multiple_content_types" => Some(ToolOutput::blocks(
            json!({ "contentTypes": ["text", "image", "resource"] }),
            vec![
                json!({ "type": "text", "text": "Multiple content types test:" }),
                json!({
                    "type": "image",
                    "data": base64(&tiny_png()),
                    "mimeType": "image/png"
                }),
                json!({
                    "type": "resource",
                    "resource": {
                        "uri": "test://mixed-content-resource",
                        "mimeType": "application/json",
                        "text": "{\"test\":\"data\",\"value\":123}"
                    }
                }),
            ],
        )),
        "test_error_handling" => Some(ToolOutput::error(
            "This tool intentionally returns an error for testing",
        )),
        "test_tool_with_progress" => {
            // The suite passes `_meta.progressToken` and expects three
            // increasing notifications echoing it (0/50/100, ~50ms apart);
            // without a token the tool just executes with the delays.
            for (value, total) in [(0u64, 100u64), (50, 100), (100, 100)] {
                if let Some(sink) = progress {
                    sink.report(value, total).await;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            Some(ToolOutput::text(json!({
                "message": "Progress test completed",
                "notificationsSent": progress.is_some(),
            })))
        }
        _ => None,
    }
}

/// Standard base64 with padding (known vector: `Man` → `TWFu`).
pub(crate) fn base64(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | (b[2] as u32);
        out.push(TABLE[(n >> 18) as usize & 0x3f] as char);
        out.push(TABLE[(n >> 12) as usize & 0x3f] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(n >> 6) as usize & 0x3f] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n as usize) & 0x3f] as char
        } else {
            '='
        });
    }
    out
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn png_chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
    let mut out = ((data.len() as u32).to_be_bytes()).to_vec();
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let mut crc_input = kind.to_vec();
    crc_input.extend_from_slice(data);
    out.extend_from_slice(&crc32(&crc_input).to_be_bytes());
    out
}

/// A valid1×1 RGBA PNG (transparent pixel), built from first principles.
pub(crate) fn tiny_png() -> Vec<u8> {
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    // IHDR:1×1,8-bit, colour type6 (truecolour with alpha).
    out.extend(png_chunk(b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 6, 0, 0, 0]));
    // IDAT: zlib (78 01) + one final stored deflate block carrying the
    // filtered scanline (filter0 + four zero bytes) + Adler-32 (=1 for
    // all-zero input).
    let idat = [
        0x78u8, 0x01, // zlib header (7801 % 31 == 0)
        0x01, // BFINAL=1, BTYPE=stored
        0x05, 0x00, // LEN =5
        0xFA, 0xFF, // NLEN = ~5
        0x00, 0x00, 0x00, 0x00, 0x00, // filter0 + RGBA(0,0,0,0)
        0x00, 0x00, 0x00, 0x01, // Adler-32 =1
    ];
    out.extend(png_chunk(b"IDAT", &idat));
    out.extend(png_chunk(b"IEND", &[]));
    out
}

/// A minimal44-byte PCM WAV header (no samples).
fn tiny_wav() -> Vec<u8> {
    let mut out = Vec::with_capacity(44);
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&36u32.to_le_bytes()); // size after this field
    out.extend_from_slice(b"WAVE");
    out.extend_from_slice(b"fmt ");
    out.extend_from_slice(&16u32.to_le_bytes()); // fmt chunk size
    out.extend_from_slice(&1u16.to_le_bytes()); // PCM
    out.extend_from_slice(&1u16.to_le_bytes()); // mono
    out.extend_from_slice(&8000u32.to_le_bytes()); // sample rate
    out.extend_from_slice(&16000u32.to_le_bytes()); // byte rate
    out.extend_from_slice(&2u16.to_le_bytes()); // block align
    out.extend_from_slice(&16u16.to_le_bytes()); // bits per sample
    out.extend_from_slice(b"data");
    out.extend_from_slice(&0u32.to_le_bytes()); // no samples
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mcp() -> Mcp {
        Mcp {
            controller: flowlens_core::CaptureController::new(
                flowlens_types::status::EngineKind::Mock,
            ),
            rules: std::sync::Arc::new(flowlens_core::rules::RuleEngine::new()),
            engine: flowlens_types::status::EngineKind::Mock,
        }
    }

    #[test]
    fn base64_matches_the_known_vector() {
        let _flag = crate::flag_guard();
        assert_eq!(base64(b"Man"), "TWFu");
        assert_eq!(base64(b"Ma"), "TWE=");
        assert_eq!(base64(b"M"), "TQ==");
        assert_eq!(base64(b""), "");
        assert_eq!(base64("FlowLens".as_bytes()), "Rmxvd0xlbnM=");
    }

    #[test]
    fn tiny_png_is_a_valid_png_envelope() {
        let _flag = crate::flag_guard();
        let png = tiny_png();
        assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n", "signature");
        // IHDR must follow the signature with a correct CRC.
        assert_eq!(&png[12..16], b"IHDR");
        let ihdr_len = u32::from_be_bytes([png[8], png[9], png[10], png[11]]) as usize;
        assert_eq!(ihdr_len, 13, "IHDR payload is13 bytes");
        let crc_start = 16 + ihdr_len;
        let stored = u32::from_be_bytes([
            png[crc_start],
            png[crc_start + 1],
            png[crc_start + 2],
            png[crc_start + 3],
        ]);
        assert_eq!(stored, crc32(&png[12..crc_start]), "IHDR CRC validates");
        // IEND is the tail.
        assert_eq!(&png[png.len() - 8..png.len() - 4], b"IEND");
    }

    #[test]
    fn tiny_wav_has_a_canonical_header() {
        let _flag = crate::flag_guard();
        let wav = tiny_wav();
        assert_eq!(&wav[..4], b"RIFF");
        assert_eq!(&wav[8..12], b"WAVE");
        assert_eq!(&wav[12..16], b"fmt ");
        assert_eq!(u32::from_le_bytes([wav[16], wav[17], wav[18], wav[19]]), 16);
        assert_eq!(&wav[36..40], b"data");
        assert_eq!(wav.len(), 44);
    }

    /// The flag gates both advertising and dispatch — one sequential
    /// test so the env mutation cannot race a sibling.
    ///
    /// The guard is held across the awaits on purpose: releasing it
    /// between them would let a sibling flip the flag mid-assertion.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn fixtures_are_gated_and_answer_the_contract() {
        let _flag = crate::flag_guard();
        // Off: not listed, not callable.
        std::env::remove_var("FLOWLENS_MCP_CONFORMANCE");
        assert!(!Mcp::conformance_tools_enabled());
        assert!(call(&mcp(), "test_simple_text", &json!({}), None)
            .await
            .is_none());

        // On: listed and callable with the exact contract text.
        std::env::set_var("FLOWLENS_MCP_CONFORMANCE", "1");
        assert!(Mcp::conformance_tools_enabled());
        let out = call(&mcp(), "test_simple_text", &json!({}), None)
            .await
            .expect("fixture answers");
        assert!(!out.is_error);
        assert_eq!(
            out.content[0]["text"].as_str().unwrap(),
            "This is a simple text response for testing."
        );

        // The error fixture answers with isError: true, not a failure.
        let out = call(&mcp(), "test_error_handling", &json!({}), None)
            .await
            .expect("fixture answers");
        assert!(out.is_error);
        assert!(out.content[0]["text"]
            .as_str()
            .unwrap()
            .contains("intentionally"));

        // Progress fixture emits three increasing notifications in order.
        let recorder = std::sync::Arc::new(Recorder::default());
        let sink = crate::tools::ProgressSink::new(recorder.clone());
        let out = call(&mcp(), "test_tool_with_progress", &json!({}), Some(&sink))
            .await
            .expect("fixture answers");
        assert!(!out.is_error);
        assert_eq!(
            recorder.seen(),
            vec![(0, 100), (50, 100), (100, 100)],
            "three increasing notifications"
        );

        std::env::remove_var("FLOWLENS_MCP_CONFORMANCE");
    }

    /// Test double for the progress reporter.
    #[derive(Default)]
    struct Recorder(std::sync::Mutex<Vec<(u64, u64)>>);

    impl Recorder {
        fn seen(&self) -> Vec<(u64, u64)> {
            self.0.lock().expect("recorder").clone()
        }
    }

    #[async_trait::async_trait]
    impl crate::tools::ProgressReporter for Recorder {
        async fn report(&self, value: u64, total: u64) {
            self.0.lock().expect("recorder").push((value, total));
        }
    }
}
