//! Flow identity and segment types: the reassembly crate's public data model.

use std::net::IpAddr;

/// One TCP endpoint (address + port).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Endpoint {
    pub ip: IpAddr,
    pub port: u16,
}

impl Endpoint {
    pub fn new(ip: IpAddr, port: u16) -> Self {
        Self { ip, port }
    }
}

/// Canonical connection key: `a <= b`, so both directions of the same
/// conversation map to one key (four-tuple merge with direction flip).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FlowKey {
    pub a: Endpoint,
    pub b: Endpoint,
}

/// Which half of the connection a segment belongs to. `A` is the canonical
/// smaller endpoint; the HTTP parser (W3) decides client/server from content
/// and ports, not from this label.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    A,
    B,
}

impl Side {
    pub fn index(self) -> usize {
        match self {
            Side::A => 0,
            Side::B => 1,
        }
    }

    pub fn other(self) -> Side {
        match self {
            Side::A => Side::B,
            Side::B => Side::A,
        }
    }
}

impl FlowKey {
    /// Orient a segment (src, dst) into the canonical key + which side sent it.
    pub fn orient(src: Endpoint, dst: Endpoint) -> (FlowKey, Side) {
        if src <= dst {
            (FlowKey { a: src, b: dst }, Side::A)
        } else {
            (FlowKey { a: dst, b: src }, Side::B)
        }
    }
}

/// Raw TCP flag bits as carried in the header.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct TcpFlags(pub u8);

impl TcpFlags {
    pub const FIN: u8 = 0x01;
    pub const SYN: u8 = 0x02;
    pub const RST: u8 = 0x04;
    pub const PSH: u8 = 0x08;
    pub const ACK: u8 = 0x10;
    pub const URG: u8 = 0x20;

    pub fn has(self, bit: u8) -> bool {
        self.0 & bit != 0
    }

    pub fn syn() -> Self {
        Self(Self::SYN | Self::ACK)
    }

    pub fn fin() -> Self {
        Self(Self::FIN | Self::ACK)
    }

    pub fn rst() -> Self {
        Self(Self::RST)
    }

    pub fn psh_ack() -> Self {
        Self(Self::PSH | Self::ACK)
    }

    pub fn none() -> Self {
        Self(0)
    }
}

/// One TCP segment entering reassembly (already stripped to transport info).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TcpSegment {
    pub timestamp_micros: i64,
    pub src: Endpoint,
    pub dst: Endpoint,
    /// Sequence number of the first payload byte (or of SYN/FIN itself when
    /// the corresponding flag is set, exactly as on the wire).
    pub seq: u32,
    pub ack: u32,
    pub flags: TcpFlags,
    pub payload: Vec<u8>,
}

impl TcpSegment {
    /// Sequence number of the first payload byte.
    pub fn data_seq(&self) -> u32 {
        if self.flags.has(TcpFlags::SYN) {
            self.seq.wrapping_add(1)
        } else {
            self.seq
        }
    }

    pub fn has_payload(&self) -> bool {
        !self.payload.is_empty()
    }
}

/// Identifier of a reassembled stream (allocated by the reassembler; the
/// `session_id` handed downstream in M2's session correlation).
pub type StreamId = u64;

/// Why a stream closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloseReason {
    /// Both sides sent FIN and all buffered data was delivered.
    FinBoth,
    /// RST observed on either side.
    Reset,
    /// No segment for `Config::idle_timeout` (swept by the service loop).
    Timeout,
    /// Evicted because the live-stream table hit `Config::max_streams`.
    Evicted,
    /// The capture was stopped while the stream was still open.
    CaptureStopped,
}

/// Per-stream reassembly diagnostics (surface, never swallowed).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Diagnostics {
    /// Segments fully below the delivery cursor (pure retransmissions).
    pub retransmitted_segments: u64,
    /// Bytes of those retransmissions that duplicated delivered content.
    pub retransmitted_bytes: u64,
    /// Retransmitted bytes whose content differed from the first-seen copy.
    /// Always reported, never silently overwritten (first seen wins).
    pub conflicting_retransmit_bytes: u64,
    /// Segments buffered out of order before delivery.
    pub out_of_order_segments: u64,
    /// Holes explicitly skipped (gap events emitted).
    pub gaps_declared: u64,
    /// Bytes explicitly skipped as gaps.
    pub gap_bytes: u64,
}

impl Diagnostics {
    pub fn is_clean(&self) -> bool {
        *self == Self::default()
    }
}

/// What the reassembler reports for each pushed segment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StreamEvent {
    /// A new four-tuple was observed; `initiator` is the side of the first
    /// segment seen (SYN or mid-stream first packet).
    Open {
        id: StreamId,
        key: FlowKey,
        initiator: Side,
        timestamp_micros: i64,
    },
    /// Contiguous in-order bytes were delivered. `offset` is the absolute
    /// stream offset (0 = first payload byte after the ISN); the payload of
    /// one event is one coalesced contiguous run.
    Data {
        id: StreamId,
        key: FlowKey,
        from: Side,
        timestamp_micros: i64,
        offset: u64,
        data: Vec<u8>,
    },
    /// An explicit hole was skipped: bytes `[at, at + len)` never arrived
    /// within the reassembly window and will not be filled later. Delivery
    /// never fabricates placeholder bytes.
    Gap {
        id: StreamId,
        key: FlowKey,
        from: Side,
        at: u64,
        len: u64,
    },
    /// The stream ended.
    Close {
        id: StreamId,
        key: FlowKey,
        reason: CloseReason,
        diagnostics: Diagnostics,
        timestamp_micros: i64,
    },
}

impl StreamEvent {
    pub fn stream_id(&self) -> StreamId {
        match self {
            StreamEvent::Open { id, .. }
            | StreamEvent::Data { id, .. }
            | StreamEvent::Gap { id, .. }
            | StreamEvent::Close { id, .. } => *id,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn key() -> FlowKey {
        FlowKey {
            a: Endpoint::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 80),
            b: Endpoint::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1234),
        }
    }

    #[test]
    fn flags_constructors_set_expected_bits() {
        assert!(TcpFlags::syn().has(TcpFlags::SYN));
        assert!(TcpFlags::syn().has(TcpFlags::ACK));
        assert!(TcpFlags::fin().has(TcpFlags::FIN));
        assert!(TcpFlags::rst().has(TcpFlags::RST));
        assert!(TcpFlags::psh_ack().has(TcpFlags::PSH));
        assert_eq!(TcpFlags::none().0, 0);
        assert!(!TcpFlags::none().has(TcpFlags::URG));
    }

    #[test]
    fn orient_orders_the_key_and_labels_the_side() {
        let low = Endpoint::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 80);
        let high = Endpoint::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1234);
        let (key, side) = FlowKey::orient(low, high);
        assert_eq!((key.a, key.b), (low, high));
        assert_eq!(side, Side::A);
        assert_eq!(side.other(), Side::B);
        assert_eq!(side.index(), 0);
        let (key2, side2) = FlowKey::orient(high, low);
        assert_eq!(key2, key);
        assert_eq!(side2, Side::B);
    }

    #[test]
    fn data_seq_accounts_for_syn() {
        let base = TcpSegment {
            timestamp_micros: 0,
            src: Endpoint::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1),
            dst: Endpoint::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 2),
            seq: 100,
            ack: 0,
            flags: TcpFlags::syn(),
            payload: vec![1, 2],
        };
        assert_eq!(base.data_seq(), 101);
        assert!(base.has_payload());
        let mut plain = base.clone();
        plain.flags = TcpFlags::none();
        assert_eq!(plain.data_seq(), 100);
        plain.payload.clear();
        assert!(!plain.has_payload());
    }

    #[test]
    fn stream_event_accessors() {
        let key = key();
        let events = [
            StreamEvent::Open {
                id: 7,
                key,
                initiator: Side::A,
                timestamp_micros: 0,
            },
            StreamEvent::Data {
                id: 7,
                key,
                from: Side::A,
                timestamp_micros: 0,
                offset: 0,
                data: b"x".to_vec(),
            },
            StreamEvent::Gap {
                id: 7,
                key,
                from: Side::B,
                at: 1,
                len: 2,
            },
            StreamEvent::Close {
                id: 7,
                key,
                reason: CloseReason::Timeout,
                diagnostics: Diagnostics::default(),
                timestamp_micros: 1,
            },
        ];
        for event in &events {
            assert_eq!(event.stream_id(), 7);
        }
        assert!(Diagnostics::default().is_clean());
        assert!(!Diagnostics {
            gaps_declared: 1,
            ..Diagnostics::default()
        }
        .is_clean());
    }
}
