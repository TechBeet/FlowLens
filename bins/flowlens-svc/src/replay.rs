//! Replay script parsing (M1 deterministic E2E input).
//!
//! One JSON object per line:
//! `{"direction":"outbound","hex":"4500003c..."}`. Blank lines and `#`
//! comments are ignored so scripts can be hand-edited.

use flowlens_capture::{Direction, RawPacket};

/// Parse a JSONL replay script into packets (timestamps assigned on replay).
pub fn parse_script(text: &str) -> Result<Vec<RawPacket>, String> {
    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let value: serde_json::Value = serde_json::from_str(line)
            .map_err(|e| format!("line {}: invalid JSON: {e}", idx + 1))?;
        let direction = match value.get("direction").and_then(|v| v.as_str()) {
            Some("inbound") => Direction::Inbound,
            Some("outbound") | None => Direction::Outbound,
            Some(other) => {
                return Err(format!(
                    "line {}: unknown direction {other:?} (inbound|outbound)",
                    idx + 1
                ))
            }
        };
        let hex = value
            .get("hex")
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("line {}: missing \"hex\"", idx + 1))?;
        let data = decode_hex(hex).map_err(|e| format!("line {}: {e}", idx + 1))?;
        out.push(RawPacket {
            timestamp_micros: 0,
            direction,
            data,
        });
    }
    Ok(out)
}

fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return Err(format!("odd-length hex string ({} chars)", s.len()));
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = (bytes[i] as char)
            .to_digit(16)
            .ok_or_else(|| format!("invalid hex digit at {i}"))?;
        let lo = (bytes[i + 1] as char)
            .to_digit(16)
            .ok_or_else(|| format!("invalid hex digit at {}", i + 1))?;
        out.push((hi * 16 + lo) as u8);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_packets_and_skips_comments() {
        let text = "# demo\n{\"direction\":\"outbound\",\"hex\":\"0102\"}\n\n{\"hex\":\"ff\"}\n";
        let pkts = parse_script(text).unwrap();
        assert_eq!(pkts.len(), 2);
        assert_eq!(pkts[0].direction, Direction::Outbound);
        assert_eq!(pkts[0].data, vec![1, 2]);
        assert_eq!(pkts[1].direction, Direction::Outbound); // default
        assert_eq!(pkts[1].data, vec![0xff]);
    }

    #[test]
    fn rejects_bad_input_with_line_numbers() {
        assert!(parse_script("{\"hex\":\"zz\"}\n")
            .unwrap_err()
            .contains("line 1"));
        assert!(parse_script("{\"hex\":\"123\"}\n")
            .unwrap_err()
            .contains("odd-length"));
        assert!(
            parse_script("{\"direction\":\"sideways\",\"hex\":\"00\"}\n")
                .unwrap_err()
                .contains("unknown direction")
        );
        assert!(parse_script("not json\n").unwrap_err().contains("line 1"));
        assert!(parse_script("{\"direction\":\"inbound\"}\n")
            .unwrap_err()
            .contains("missing \"hex\""));
    }
}
