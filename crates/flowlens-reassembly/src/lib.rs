//! TCP Stream Reassembler for FlowLens (ADR 0010 Section 5)

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

use flowlens_core::models::{ConnectionKey, TransportProtocol};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    ClientToServer,
    ServerToClient,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpFlags {
    pub syn: bool,
    pub ack: bool,
    pub fin: bool,
    pub rst: bool,
    pub psh: bool,
}

impl TcpFlags {
    pub fn from_u8(flags: u8) -> Self {
        Self {
            syn: flags & 0x02 != 0,
            ack: flags & 0x10 != 0,
            fin: flags & 0x01 != 0,
            rst: flags & 0x04 != 0,
            psh: flags & 0x08 != 0,
        }
    }
}

#[derive(Debug, Clone)]
pub struct RawPacket {
    pub src_addr: std::net::SocketAddr,
    pub dst_addr: std::net::SocketAddr,
    pub seq_num: u32,
    pub flags: TcpFlags,
    pub payload: Vec<u8>,
    pub timestamp_micros: i64,
    pub header_len: u16,
    pub interface_guid: Option<String>,
}

#[derive(Debug, Clone)]
pub enum TcpStreamChunk {
    Data {
        key: ConnectionKey,
        direction: Direction,
        seq_start: u32,
        data: Vec<u8>,
        timestamp_micros: i64,
    },
    Gap {
        key: ConnectionKey,
        direction: Direction,
        gap_bytes: usize,
        reason: GapReason,
        timestamp_micros: i64,
    },
    Closed {
        key: ConnectionKey,
        direction: Direction,
        timestamp_micros: i64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GapReason {
    PacketLoss,
    RetransmissionLoss,
    Overflow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GapPolicy {
    EmitGap { gap_bytes: usize, reason: GapReason },
    DropGap,
}

const MAX_PENDING: usize = 4096;

struct TcpFlow {
    client_next_seq: u32,
    server_next_seq: u32,
    pending_client: BTreeMap<u32, Vec<u8>>,
    pending_server: BTreeMap<u32, Vec<u8>>,
    _client_fin: bool,
    _server_fin: bool,
    last_seen: Instant,
    _client_is_src: bool,
}

impl TcpFlow {
    fn new(_client_is_src: bool) -> Self {
        Self {
            client_next_seq: 0,
            server_next_seq: 0,
            pending_client: BTreeMap::new(),
            pending_server: BTreeMap::new(),
            _client_fin: false,
            _server_fin: false,
            last_seen: Instant::now(),
            _client_is_src,
        }
    }
}

pub struct StreamReassembler {
    flows: HashMap<ConnectionKey, TcpFlow>,
    sweep_interval: Duration,
    last_sweep: Instant,
    gap_policy: GapPolicy,
}

impl StreamReassembler {
    pub fn new(sweep_interval: Duration) -> Self {
        Self {
            flows: HashMap::new(),
            sweep_interval,
            last_sweep: Instant::now(),
            gap_policy: GapPolicy::EmitGap {
                gap_bytes: 0,
                reason: GapReason::PacketLoss,
            },
        }
    }

    pub fn set_gap_policy(&mut self, policy: GapPolicy) {
        self.gap_policy = policy;
    }

    pub fn push(&mut self, pkt: &RawPacket) -> Vec<TcpStreamChunk> {
        let now = Instant::now();
        if now.duration_since(self.last_sweep) >= self.sweep_interval {
            self.sweep(now);
            self.last_sweep = now;
        }

        let key = ConnectionKey {
            src_addr: pkt.src_addr,
            dst_addr: pkt.dst_addr,
            protocol: TransportProtocol::Tcp,
            connection_id: 0,
            timestamp: pkt.timestamp_micros,
            interface_guid: pkt.interface_guid.clone(),
        };

        let flow = self
            .flows
            .entry(key.clone())
            .or_insert_with(|| TcpFlow::new(true));

        let direction = if pkt.src_addr == key.src_addr {
            Direction::ClientToServer
        } else {
            Direction::ServerToClient
        };

        let mut chunks = Vec::new();

        if pkt.flags.fin {
            chunks.push(TcpStreamChunk::Closed {
                key: key.clone(),
                direction,
                timestamp_micros: pkt.timestamp_micros,
            });
        }

        if pkt.flags.rst {
            self.flows.remove(&key);
            return chunks;
        }

        if !pkt.payload.is_empty() {
            let (next_seq, pending) = if direction == Direction::ClientToServer {
                (&mut flow.client_next_seq, &mut flow.pending_client)
            } else {
                (&mut flow.server_next_seq, &mut flow.pending_server)
            };

            // Initialize next_seq if this is the first data packet seen (no SYN)
            if *next_seq == 0 {
                *next_seq = pkt.seq_num;
            }

            if pkt.seq_num <= *next_seq {
                if pkt.seq_num == *next_seq {
                    chunks.push(TcpStreamChunk::Data {
                        key: key.clone(),
                        direction,
                        seq_start: pkt.seq_num,
                        data: pkt.payload.clone(),
                        timestamp_micros: pkt.timestamp_micros,
                    });
                    *next_seq = next_seq.wrapping_add(pkt.payload.len() as u32);

                    // Drain any buffered contiguous data
                    while let Some((&seq, _data)) = pending.first_key_value() {
                        if seq == *next_seq {
                            let data = pending.remove(&seq).unwrap();
                            let data_len = data.len() as u32;
                            chunks.push(TcpStreamChunk::Data {
                                key: key.clone(),
                                direction,
                                seq_start: seq,
                                data,
                                timestamp_micros: pkt.timestamp_micros,
                            });
                            *next_seq = next_seq.wrapping_add(data_len);
                        } else {
                            break;
                        }
                    }
                } else {
                    let overlap = next_seq.wrapping_sub(pkt.seq_num);
                    if overlap < pkt.payload.len() as u32 {
                        let new_data = pkt.payload[overlap as usize..].to_vec();
                        let new_data_len = new_data.len() as u32;
                        chunks.push(TcpStreamChunk::Data {
                            key: key.clone(),
                            direction,
                            seq_start: *next_seq,
                            data: new_data,
                            timestamp_micros: pkt.timestamp_micros,
                        });
                        *next_seq = next_seq.wrapping_add(new_data_len);

                        // Drain any buffered contiguous data
                        while let Some((&seq, _data)) = pending.first_key_value() {
                            if seq == *next_seq {
                                let data = pending.remove(&seq).unwrap();
                                let data_len = data.len() as u32;
                                chunks.push(TcpStreamChunk::Data {
                                    key: key.clone(),
                                    direction,
                                    seq_start: seq,
                                    data,
                                    timestamp_micros: pkt.timestamp_micros,
                                });
                                *next_seq = next_seq.wrapping_add(data_len);
                            } else {
                                break;
                            }
                        }
                    }
                }
            } else {
                if pending.len() >= MAX_PENDING {
                    match self.gap_policy {
                        GapPolicy::EmitGap { gap_bytes, reason } => {
                            chunks.push(TcpStreamChunk::Gap {
                                key: key.clone(),
                                direction,
                                gap_bytes,
                                reason,
                                timestamp_micros: pkt.timestamp_micros,
                            });
                        }
                        GapPolicy::DropGap => {}
                    }
                }
                pending.insert(pkt.seq_num, pkt.payload.clone());

                while let Some((&seq, _data)) = pending.first_key_value() {
                    if seq == *next_seq {
                        let data = pending.remove(&seq).unwrap();
                        let data_len = data.len() as u32;
                        chunks.push(TcpStreamChunk::Data {
                            key: key.clone(),
                            direction,
                            seq_start: seq,
                            data,
                            timestamp_micros: pkt.timestamp_micros,
                        });
                        *next_seq = next_seq.wrapping_add(data_len);
                    } else {
                        break;
                    }
                }
            }
        }

        flow.last_seen = now;
        chunks
    }

    pub fn sweep(&mut self, _now: Instant) {
        self.flows
            .retain(|_key, flow| flow.last_seen.elapsed() < Duration::from_secs(120));
    }

    pub fn active_flows(&self) -> usize {
        self.flows.len()
    }

    pub fn clear(&mut self) {
        self.flows.clear();
    }
}

impl Default for StreamReassembler {
    fn default() -> Self {
        Self::new(Duration::from_secs(5))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_packet(src: &str, dst: &str, seq: u32, payload: &[u8], flags: TcpFlags) -> RawPacket {
        RawPacket {
            src_addr: src.parse().unwrap(),
            dst_addr: dst.parse().unwrap(),
            seq_num: seq,
            flags,
            payload: payload.to_vec(),
            timestamp_micros: 1_000_000_000,
            header_len: 20,
            interface_guid: None,
        }
    }

    #[test]
    fn test_in_order_data() {
        let mut reasm = StreamReassembler::default();
        let pkt1 = make_packet(
            "127.0.0.1:12345",
            "93.184.216.34:80",
            100,
            b"HELLO",
            TcpFlags {
                syn: false,
                ack: true,
                fin: false,
                rst: false,
                psh: false,
            },
        );
        let pkt2 = make_packet(
            "127.0.0.1:12345",
            "93.184.216.34:80",
            105,
            b" WORLD",
            TcpFlags {
                syn: false,
                ack: true,
                fin: false,
                rst: false,
                psh: false,
            },
        );

        let chunks1 = reasm.push(&pkt1);
        assert_eq!(chunks1.len(), 1);
        if let TcpStreamChunk::Data { data, .. } = &chunks1[0] {
            assert_eq!(data, b"HELLO");
        }

        let chunks2 = reasm.push(&pkt2);
        assert_eq!(chunks2.len(), 1);
        if let TcpStreamChunk::Data { data, .. } = &chunks2[0] {
            assert_eq!(data, b" WORLD");
        }
    }

    #[test]
    fn test_out_of_order_then_drain() {
        let mut reasm = StreamReassembler::default();
        // Send seq 100 first (in-order, establishes baseline)
        let pkt1 = make_packet(
            "127.0.0.1:12345",
            "93.184.216.34:80",
            100,
            b"HELLO",
            TcpFlags {
                syn: false,
                ack: true,
                fin: false,
                rst: false,
                psh: false,
            },
        );
        // Send seq 110 (out of order, buffered)
        let pkt3 = make_packet(
            "127.0.0.1:12345",
            "93.184.216.34:80",
            111,
            b" END",
            TcpFlags {
                syn: false,
                ack: true,
                fin: false,
                rst: false,
                psh: false,
            },
        );
        // Send seq 105 (in-order, drains buffered seq 110)
        let pkt2 = make_packet(
            "127.0.0.1:12345",
            "93.184.216.34:80",
            105,
            b" WORLD",
            TcpFlags {
                syn: false,
                ack: true,
                fin: false,
                rst: false,
                psh: false,
            },
        );

        let chunks1 = reasm.push(&pkt1);
        assert_eq!(chunks1.len(), 1);
        if let TcpStreamChunk::Data { data, .. } = &chunks1[0] {
            assert_eq!(data, b"HELLO");
        }

        let chunks2 = reasm.push(&pkt3);
        assert_eq!(chunks2.len(), 0); // Out of order, buffered
        if let Some(_flow) = reasm.flows.values().next() {}
        let chunks3 = reasm.push(&pkt2);
        assert_eq!(chunks3.len(), 2); // Emits seq 105 and drained seq 110
        if let TcpStreamChunk::Data { data, .. } = &chunks3[0] {
            assert_eq!(data, b" WORLD");
        }
        if let TcpStreamChunk::Data { data, .. } = &chunks3[1] {
            assert_eq!(data, b" END");
        }
    }

    #[test]
    fn test_retransmission() {
        let mut reasm = StreamReassembler::default();
        let pkt1 = make_packet(
            "127.0.0.1:12345",
            "93.184.216.34:80",
            100,
            b"HELLO",
            TcpFlags {
                syn: false,
                ack: true,
                fin: false,
                rst: false,
                psh: false,
            },
        );
        let chunks1 = reasm.push(&pkt1);
        assert_eq!(chunks1.len(), 1);

        let pkt1_again = make_packet(
            "127.0.0.1:12345",
            "93.184.216.34:80",
            100,
            b"HELLO",
            TcpFlags {
                syn: false,
                ack: true,
                fin: false,
                rst: false,
                psh: false,
            },
        );
        let chunks2 = reasm.push(&pkt1_again);
        assert_eq!(chunks2.len(), 0);
    }

    #[test]
    fn test_fin_closes_flow() {
        let mut reasm = StreamReassembler::default();
        let pkt = make_packet(
            "127.0.0.1:12345",
            "93.184.216.34:80",
            100,
            b"BYE",
            TcpFlags {
                syn: false,
                ack: true,
                fin: true,
                rst: false,
                psh: false,
            },
        );
        let chunks = reasm.push(&pkt);
        assert!(chunks
            .iter()
            .any(|c| matches!(c, TcpStreamChunk::Closed { .. })));
    }

    #[test]
    fn test_rst_removes_flow() {
        let mut reasm = StreamReassembler::default();
        let pkt = make_packet(
            "127.0.0.1:12345",
            "93.184.216.34:80",
            100,
            b"",
            TcpFlags {
                syn: false,
                ack: true,
                fin: false,
                rst: true,
                psh: false,
            },
        );
        let _ = reasm.push(&pkt);
        assert_eq!(reasm.active_flows(), 0);
    }

    #[test]
    fn test_gap_policy_emit() {
        let mut reasm = StreamReassembler::default();
        reasm.set_gap_policy(GapPolicy::EmitGap {
            gap_bytes: 100,
            reason: GapReason::PacketLoss,
        });
        for i in 0..(MAX_PENDING + 1) {
            let seq = 100 + (i * 10) as u32;
            let pkt = make_packet(
                "127.0.0.1:12345",
                "93.184.216.34:80",
                seq,
                b"x",
                TcpFlags {
                    syn: false,
                    ack: true,
                    fin: false,
                    rst: false,
                    psh: false,
                },
            );
            let _ = reasm.push(&pkt);
        }
        let pkt = make_packet(
            "127.0.0.1:12345",
            "93.184.216.34:80",
            100 + (MAX_PENDING * 10) as u32,
            b"y",
            TcpFlags {
                syn: false,
                ack: true,
                fin: false,
                rst: false,
                psh: false,
            },
        );
        let chunks = reasm.push(&pkt);
        assert!(chunks
            .iter()
            .any(|c| matches!(c, TcpStreamChunk::Gap { .. })));
    }
}
