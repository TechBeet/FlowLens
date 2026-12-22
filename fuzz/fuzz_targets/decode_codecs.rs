//! Fuzz the user-mode dual-ring **wire decoders** (plan §8.4 item4:
//! "用户态双环解码侧 cargo-fuzz").
//!
//! Invariant under test: every decoder either rejects the bytes or
//! accepts them into a value whose canonical re-encoding decodes back to
//! the same bytes — a torn record can never turn into a *different*
//! valid record, and no input may panic the decoder.

#![no_main]

use libfuzzer_sys::fuzz_target;

use flowlens_abi::{FlowAttrRecord, PacketRecord, RuleSpec, StartCaptureCmd};

fuzz_target!(|data: &[u8]| {
    // Packet event prefix: accept → re-encode (prefix + frame) → the
    // same split comes back (`decode_prefix` needs the frame bytes to
    // travel with the prefix).
    if let Some((packet, frame)) = PacketRecord::decode_prefix(data) {
        let mut wire = packet.encode().to_vec();
        wire.extend_from_slice(frame);
        let (again, frame_again) =
            PacketRecord::decode_prefix(&wire).expect("canonical packet payload decodes");
        assert_eq!(
            again.encode(),
            packet.encode(),
            "packet re-encode is stable"
        );
        assert_eq!(frame_again, frame, "frame bytes survive the round trip");
    }

    // Start-capture command: same round-trip contract.
    if let Some(cmd) = StartCaptureCmd::decode(data) {
        let wire = cmd.encode();
        let again = StartCaptureCmd::decode(&wire).expect("canonical command decodes");
        assert_eq!(again.encode(), wire, "start-capture re-encode is stable");
    }

    // ALE flow attribution record (W2).
    if let Some(flow) = FlowAttrRecord::decode(data) {
        let wire = flow.encode();
        assert_eq!(
            FlowAttrRecord::decode(&wire),
            Some(flow),
            "flow-attr round-trip"
        );
    }

    // Push-down rule (W2): the declared path/SID lengths must stay inside
    // the fixed buffers, or the record is rejected outright.
    if let Some(rule) = RuleSpec::decode(data) {
        let wire = rule.encode();
        assert_eq!(RuleSpec::decode(&wire), Some(rule), "rule round-trip");
        assert!(rule.path_len as usize <= flowlens_abi::RULE_PATH_MAX);
        assert!(rule.sid_len as usize <= flowlens_abi::RULE_SID_MAX);
        // The matcher must not panic on any key the fuzzer can spell.
        let key = flowlens_abi::FlowKey {
            protocol: data.first().copied().unwrap_or(0) as u32,
            sport: u16::from_le_bytes([data.first().copied().unwrap_or(0), 0]),
            dport: u16::from_le_bytes([data.get(1).copied().unwrap_or(0), 0]),
            pid: u32::from_le_bytes([0; 4]),
            path: data.get(2..),
            sid: data.get(2..),
        };
        let _ = rule.matches(&key);
    }
});
