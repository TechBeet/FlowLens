//! TUN + gVisor capture backend (ADR 0013, amended).
//!
//! User-space TCP termination lives in a Go `datapath` subprocess running
//! gVisor netstack as a transparent proxy. This module is the Rust side of
//! the pair: it speaks the FLDP frame protocol over a Unix domain socket,
//! spawns/supervises the datapath, mirrors plaintext flows into the packet
//! pipeline and tunnels TLS flows into the in-process MITM listener (the
//! netfilter adapter's tunnel pattern: the proxy only sees a loopback
//! socket, while the flow's five-tuple rides along as a peer override).
//!
//! Wire contract (spec `complete-optional-scope`, "数据面 IPC 契约"): every
//! frame is a 12-byte big-endian header
//! `magic "FLDP" | version u16 | type u8 | flags u8 | length u32` followed
//! by `length` payload bytes; one socket multiplexes all flows by `flow_id`.

/// Protocol version carried in every frame header.
pub const FLDP_VERSION: u16 = 1;
/// Frame magic.
pub const FLDP_MAGIC: [u8; 4] = *b"FLDP";
/// Fixed header size in bytes.
pub const FLDP_HEADER_LEN: usize = 12;
/// Maximum payload per frame (1 MiB); anything larger is a protocol error.
pub const FLDP_MAX_PAYLOAD: usize = 1024 * 1024;

/// HELLO: datapath → service, role + process name.
pub const MSG_HELLO: u8 = 1;
/// HELLO_ACK: service → datapath, status byte.
pub const MSG_HELLO_ACK: u8 = 2;
/// FLOW_OPEN: datapath → service, five-tuple metadata (47 bytes).
pub const MSG_FLOW_OPEN: u8 = 10;
/// DATA: either direction, `flow_id + direction + bytes`.
pub const MSG_DATA: u8 = 11;
/// FLOW_CLOSE: either direction, `flow_id + reason`.
pub const MSG_FLOW_CLOSE: u8 = 12;
/// ERROR: either direction, `code u16 + message`.
pub const MSG_ERROR: u8 = 13;

/// HELLO role: the Rust service.
pub const ROLE_SERVICE: u8 = 1;
/// HELLO role: the Go datapath.
pub const ROLE_DATAPATH: u8 = 2;

/// DATA direction: TUN client → real origin.
pub const DIR_CLIENT_TO_ORIGIN: u8 = 0;
/// DATA direction: real origin → TUN client.
pub const DIR_ORIGIN_TO_CLIENT: u8 = 1;

/// FLOW_CLOSE reason codes.
pub const REASON_NORMAL: u8 = 0;
pub const REASON_EOF: u8 = 1;
pub const REASON_ERROR: u8 = 2;
pub const REASON_RESET: u8 = 3;

/// ERROR code: peer protocol version is not v1.
pub const ERROR_VERSION_MISMATCH: u16 = 1;

/// TCP (IANA).
pub const PROTO_TCP: u8 = 6;
/// UDP (IANA); the v1 datapath drops UDP with a counter, the code exists
/// so both sides agree on the numbering.
pub const PROTO_UDP: u8 = 17;

/// FLDP protocol failure. Any variant means the connection is unsalvageable:
/// both sides treat it as fatal and close the socket. (Pure wire errors —
/// deliberately `PartialEq` so tests can assert exact variants; socket I/O
/// errors stay `io::Error` at the session layer.)
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum FldpError {
    #[error("bad magic in frame header")]
    BadMagic,
    #[error("unsupported protocol version {0} (want {FLDP_VERSION})")]
    UnsupportedVersion(u16),
    #[error("unknown frame type {0}")]
    UnknownType(u8),
    #[error("payload length {0} exceeds limit {FLDP_MAX_PAYLOAD}")]
    OversizePayload(u32),
    #[error("truncated {what} payload: {got} bytes, want {want}")]
    Truncated {
        what: &'static str,
        got: usize,
        want: usize,
    },
    #[error("bad {what} payload: {msg}")]
    Malformed { what: &'static str, msg: String },
}

/// One decoded FLDP frame (header + payload).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub msg_type: u8,
    pub flags: u8,
    pub payload: Vec<u8>,
}

/// Encode one frame (header + payload) for the wire.
pub fn encode_frame(msg_type: u8, flags: u8, payload: &[u8]) -> Result<Vec<u8>, FldpError> {
    if payload.len() > FLDP_MAX_PAYLOAD {
        return Err(FldpError::OversizePayload(payload.len() as u32));
    }
    let mut out = Vec::with_capacity(FLDP_HEADER_LEN + payload.len());
    out.extend_from_slice(&FLDP_MAGIC);
    out.extend_from_slice(&FLDP_VERSION.to_be_bytes());
    out.push(msg_type);
    out.push(flags);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Incremental frame decoder: feed arbitrary byte chunks (any split of the
/// stream), pull whole frames back out. Handles both fragmentation
/// (one frame across many reads) and coalescing (many frames per read).
#[derive(Debug, Default)]
pub struct FrameDecoder {
    buf: Vec<u8>,
}

impl FrameDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Append bytes from the socket.
    pub fn push(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// Pop the next complete frame, or `Ok(None)` when more bytes are needed.
    /// A header/payload that violates the contract returns `Err` — the
    /// caller must drop the connection instead of resyncing.
    pub fn next_frame(&mut self) -> Result<Option<Frame>, FldpError> {
        if self.buf.len() < FLDP_HEADER_LEN {
            return Ok(None);
        }
        if self.buf[0..4] != FLDP_MAGIC {
            return Err(FldpError::BadMagic);
        }
        let version = u16::from_be_bytes([self.buf[4], self.buf[5]]);
        if version != FLDP_VERSION {
            return Err(FldpError::UnsupportedVersion(version));
        }
        let msg_type = self.buf[6];
        let flags = self.buf[7];
        let length = u32::from_be_bytes([self.buf[8], self.buf[9], self.buf[10], self.buf[11]]);
        if length as usize > FLDP_MAX_PAYLOAD {
            return Err(FldpError::OversizePayload(length));
        }
        let total = FLDP_HEADER_LEN + length as usize;
        if self.buf.len() < total {
            return Ok(None);
        }
        let payload = self.buf[FLDP_HEADER_LEN..total].to_vec();
        self.buf.drain(..total);
        Ok(Some(Frame {
            msg_type,
            flags,
            payload,
        }))
    }
}

/// Peer address as carried in `FLOW_OPEN`: family (4/6), 16 raw address
/// bytes (IPv4 in the first four), big-endian port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndpointAddr {
    pub family: u8,
    pub addr: [u8; 16],
    pub port: u16,
}

impl EndpointAddr {
    /// Encode as the 19-byte wire form.
    pub fn encode(&self) -> [u8; 19] {
        let mut out = [0u8; 19];
        out[0] = self.family;
        out[1..17].copy_from_slice(&self.addr);
        out[17..19].copy_from_slice(&self.port.to_be_bytes());
        out
    }

    /// Decode the 19-byte wire form.
    pub fn decode(bytes: &[u8]) -> Result<EndpointAddr, FldpError> {
        if bytes.len() < 19 {
            return Err(FldpError::Truncated {
                what: "endpoint",
                got: bytes.len(),
                want: 19,
            });
        }
        let mut addr = [0u8; 16];
        addr.copy_from_slice(&bytes[1..17]);
        Ok(EndpointAddr {
            family: bytes[0],
            addr,
            port: u16::from_be_bytes([bytes[17], bytes[18]]),
        })
    }

    /// Turn the wire form into a real socket address (`None` when the
    /// family byte is not 4/6 or the address bytes are not usable).
    pub fn to_socket_addr(&self) -> Option<std::net::SocketAddr> {
        match self.family {
            4 => {
                let ip =
                    std::net::Ipv4Addr::new(self.addr[0], self.addr[1], self.addr[2], self.addr[3]);
                Some(std::net::SocketAddr::new(ip.into(), self.port))
            }
            6 => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&self.addr);
                let ip = std::net::Ipv6Addr::from(octets);
                Some(std::net::SocketAddr::new(ip.into(), self.port))
            }
            _ => None,
        }
    }

    /// Build from a socket address (the form the datapath emits).
    pub fn from_socket_addr(addr: std::net::SocketAddr) -> EndpointAddr {
        match addr {
            std::net::SocketAddr::V4(v4) => {
                let mut raw = [0u8; 16];
                raw[..4].copy_from_slice(&v4.ip().octets());
                EndpointAddr {
                    family: 4,
                    addr: raw,
                    port: v4.port(),
                }
            }
            std::net::SocketAddr::V6(v6) => EndpointAddr {
                family: 6,
                addr: v6.ip().octets(),
                port: v6.port(),
            },
        }
    }
}

/// FLOW_OPEN payload: `flow_id u64 | protocol u8 | client 19 | origin 19`
/// (exactly 47 bytes on the wire).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowOpen {
    pub flow_id: u64,
    pub protocol: u8,
    pub client: EndpointAddr,
    pub origin: EndpointAddr,
}

/// Wire size of a FLOW_OPEN payload.
pub const FLOW_OPEN_LEN: usize = 8 + 1 + 19 + 19;

impl FlowOpen {
    pub fn encode(&self) -> [u8; FLOW_OPEN_LEN] {
        let mut out = [0u8; FLOW_OPEN_LEN];
        out[0..8].copy_from_slice(&self.flow_id.to_be_bytes());
        out[8] = self.protocol;
        out[9..28].copy_from_slice(&self.client.encode());
        out[28..47].copy_from_slice(&self.origin.encode());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<FlowOpen, FldpError> {
        if bytes.len() != FLOW_OPEN_LEN {
            return Err(FldpError::Truncated {
                what: "FLOW_OPEN",
                got: bytes.len(),
                want: FLOW_OPEN_LEN,
            });
        }
        Ok(FlowOpen {
            flow_id: u64::from_be_bytes(bytes[0..8].try_into().expect("8 bytes")),
            protocol: bytes[8],
            client: EndpointAddr::decode(&bytes[9..28])?,
            origin: EndpointAddr::decode(&bytes[28..47])?,
        })
    }
}

/// DATA payload: `flow_id u64 | direction u8 | bytes`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataMsg {
    pub flow_id: u64,
    pub direction: u8,
    pub bytes: Vec<u8>,
}

impl DataMsg {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(9 + self.bytes.len());
        out.extend_from_slice(&self.flow_id.to_be_bytes());
        out.push(self.direction);
        out.extend_from_slice(&self.bytes);
        out
    }

    pub fn decode(payload: &[u8]) -> Result<DataMsg, FldpError> {
        if payload.len() < 9 {
            return Err(FldpError::Truncated {
                what: "DATA",
                got: payload.len(),
                want: 9,
            });
        }
        Ok(DataMsg {
            flow_id: u64::from_be_bytes(payload[0..8].try_into().expect("8 bytes")),
            direction: payload[8],
            bytes: payload[9..].to_vec(),
        })
    }
}

/// FLOW_CLOSE payload: `flow_id u64 | reason u8` (9 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlowClose {
    pub flow_id: u64,
    pub reason: u8,
}

impl FlowClose {
    pub fn encode(&self) -> [u8; 9] {
        let mut out = [0u8; 9];
        out[0..8].copy_from_slice(&self.flow_id.to_be_bytes());
        out[8] = self.reason;
        out
    }

    pub fn decode(payload: &[u8]) -> Result<FlowClose, FldpError> {
        if payload.len() != 9 {
            return Err(FldpError::Truncated {
                what: "FLOW_CLOSE",
                got: payload.len(),
                want: 9,
            });
        }
        Ok(FlowClose {
            flow_id: u64::from_be_bytes(payload[0..8].try_into().expect("8 bytes")),
            reason: payload[8],
        })
    }
}

/// HELLO payload: `role u8 | name (UTF-8, fills the rest)`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Hello {
    pub role: u8,
    pub name: String,
}

impl Hello {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + self.name.len());
        out.push(self.role);
        out.extend_from_slice(self.name.as_bytes());
        out
    }

    pub fn decode(payload: &[u8]) -> Result<Hello, FldpError> {
        if payload.is_empty() {
            return Err(FldpError::Truncated {
                what: "HELLO",
                got: 0,
                want: 1,
            });
        }
        let name = String::from_utf8(payload[1..].to_vec()).map_err(|e| FldpError::Malformed {
            what: "HELLO name",
            msg: e.to_string(),
        })?;
        Ok(Hello {
            role: payload[0],
            name,
        })
    }
}

/// HELLO_ACK payload: `status u8` (0 = ok).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HelloAck {
    pub status: u8,
}

impl HelloAck {
    pub fn encode(&self) -> [u8; 1] {
        [self.status]
    }

    pub fn decode(payload: &[u8]) -> Result<HelloAck, FldpError> {
        if payload.len() != 1 {
            return Err(FldpError::Truncated {
                what: "HELLO_ACK",
                got: payload.len(),
                want: 1,
            });
        }
        Ok(HelloAck { status: payload[0] })
    }
}

/// ERROR payload: `code u16 | message (UTF-8, fills the rest)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorMsg {
    pub code: u16,
    pub message: String,
}

impl ErrorMsg {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(2 + self.message.len());
        out.extend_from_slice(&self.code.to_be_bytes());
        out.extend_from_slice(self.message.as_bytes());
        out
    }

    pub fn decode(payload: &[u8]) -> Result<ErrorMsg, FldpError> {
        if payload.len() < 2 {
            return Err(FldpError::Truncated {
                what: "ERROR",
                got: payload.len(),
                want: 2,
            });
        }
        let message =
            String::from_utf8(payload[2..].to_vec()).map_err(|e| FldpError::Malformed {
                what: "ERROR message",
                msg: e.to_string(),
            })?;
        Ok(ErrorMsg {
            code: u16::from_be_bytes([payload[0], payload[1]]),
            message,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_round_trip() {
        let payload = b"hello world";
        let wire = encode_frame(MSG_DATA, 0, payload).expect("encode");
        let mut dec = FrameDecoder::new();
        dec.push(&wire);
        let frame = dec.next_frame().expect("decode").expect("frame present");
        assert_eq!(frame.msg_type, MSG_DATA);
        assert_eq!(frame.flags, 0);
        assert_eq!(frame.payload, payload);
        assert!(dec.next_frame().expect("no error").is_none());
    }

    #[test]
    fn header_layout_is_big_endian_twelve_bytes() {
        let wire = encode_frame(MSG_HELLO_ACK, 0, &[0]).expect("encode");
        assert_eq!(wire.len(), FLDP_HEADER_LEN + 1);
        assert_eq!(&wire[0..4], b"FLDP");
        assert_eq!(&wire[4..6], &[0, 1]); // version 1 big-endian
        assert_eq!(wire[6], MSG_HELLO_ACK);
        assert_eq!(wire[7], 0); // flags reserved
        assert_eq!(&wire[8..12], &[0, 0, 0, 1]); // length 1 big-endian
    }

    #[test]
    fn decoder_handles_fragmented_input() {
        let wire = encode_frame(MSG_DATA, 0, &[7u8; 64]).expect("encode");
        let mut dec = FrameDecoder::new();
        for chunk in wire.chunks(5) {
            dec.push(chunk);
        }
        let frame = dec.next_frame().expect("decode").expect("frame present");
        assert_eq!(frame.payload.len(), 64);
        assert!(dec.next_frame().expect("no error").is_none());
    }

    #[test]
    fn decoder_handles_coalesced_frames() {
        let mut wire = Vec::new();
        for i in 0..4u8 {
            wire.extend_from_slice(&encode_frame(MSG_DATA, 0, &[i]).expect("encode"));
        }
        let mut dec = FrameDecoder::new();
        dec.push(&wire);
        for i in 0..4u8 {
            let frame = dec.next_frame().expect("decode").expect("frame present");
            assert_eq!(frame.payload, vec![i]);
        }
        assert!(dec.next_frame().expect("no error").is_none());
    }

    #[test]
    fn decoder_rejects_bad_magic() {
        let mut wire = encode_frame(MSG_DATA, 0, b"x").expect("encode");
        wire[0] = b'X';
        let mut dec = FrameDecoder::new();
        dec.push(&wire);
        assert_eq!(dec.next_frame(), Err(FldpError::BadMagic));
    }

    #[test]
    fn decoder_rejects_version_mismatch() {
        let mut wire = encode_frame(MSG_HELLO, 0, b"x").expect("encode");
        wire[4] = 0;
        wire[5] = 2; // version 2
        let mut dec = FrameDecoder::new();
        dec.push(&wire);
        assert_eq!(dec.next_frame(), Err(FldpError::UnsupportedVersion(2)));
    }

    #[test]
    fn decoder_rejects_oversize_payload() {
        let mut wire = encode_frame(MSG_DATA, 0, b"x").expect("encode");
        // Claim a 2 MiB payload in the header.
        wire[8..12].copy_from_slice(&((FLDP_MAX_PAYLOAD as u32) + 1).to_be_bytes());
        let mut dec = FrameDecoder::new();
        dec.push(&wire);
        assert_eq!(
            dec.next_frame(),
            Err(FldpError::OversizePayload(FLDP_MAX_PAYLOAD as u32 + 1))
        );
    }

    #[test]
    fn encode_rejects_oversize_payload() {
        let big = vec![0u8; FLDP_MAX_PAYLOAD + 1];
        assert_eq!(
            encode_frame(MSG_DATA, 0, &big),
            Err(FldpError::OversizePayload((FLDP_MAX_PAYLOAD + 1) as u32))
        );
    }

    #[test]
    fn flow_open_wire_size_and_round_trip() {
        let open = FlowOpen {
            flow_id: 0x0102_0304_0506_0708,
            protocol: PROTO_TCP,
            client: EndpointAddr::from_socket_addr("192.0.2.10:51000".parse().unwrap()),
            origin: EndpointAddr::from_socket_addr("[2001:db8::1]:443".parse().unwrap()),
        };
        let wire = open.encode();
        assert_eq!(wire.len(), FLOW_OPEN_LEN);
        assert_eq!(wire.len(), 47);
        assert_eq!(wire[0..8], 0x0102_0304_0506_0708u64.to_be_bytes());
        assert_eq!(wire[8], PROTO_TCP);
        let back = FlowOpen::decode(&wire).expect("decode");
        assert_eq!(back, open);
        // Round trip through the real socket-address form too.
        assert_eq!(
            back.client.to_socket_addr().unwrap(),
            "192.0.2.10:51000".parse::<std::net::SocketAddr>().unwrap()
        );
        assert_eq!(
            back.origin.to_socket_addr().unwrap(),
            "[2001:db8::1]:443".parse::<std::net::SocketAddr>().unwrap()
        );
    }

    #[test]
    fn flow_open_rejects_wrong_size() {
        assert!(matches!(
            FlowOpen::decode(&[0u8; 46]),
            Err(FldpError::Truncated {
                what: "FLOW_OPEN",
                got: 46,
                want: 47
            })
        ));
    }

    #[test]
    fn data_and_close_round_trip() {
        let data = DataMsg {
            flow_id: 42,
            direction: DIR_ORIGIN_TO_CLIENT,
            bytes: b"secret-bytes".to_vec(),
        };
        let back = DataMsg::decode(&data.encode()).expect("decode");
        assert_eq!(back, data);

        let close = FlowClose {
            flow_id: 42,
            reason: REASON_EOF,
        };
        assert_eq!(FlowClose::decode(&close.encode()).expect("decode"), close);
        assert_eq!(
            FlowClose::decode(&[0u8; 8]),
            Err(FldpError::Truncated {
                what: "FLOW_CLOSE",
                got: 8,
                want: 9
            })
        );
    }

    #[test]
    fn hello_ack_error_round_trip() {
        let hello = Hello {
            role: ROLE_DATAPATH,
            name: "flowlens-datapath".into(),
        };
        assert_eq!(Hello::decode(&hello.encode()).expect("decode"), hello);

        let ack = HelloAck { status: 0 };
        assert_eq!(HelloAck::decode(&ack.encode()).expect("decode"), ack);

        let err = ErrorMsg {
            code: ERROR_VERSION_MISMATCH,
            message: "version mismatch".into(),
        };
        assert_eq!(ErrorMsg::decode(&err.encode()).expect("decode"), err);
    }
}

// ---------------------------------------------------------------------------
// Session layer (unix): subprocess supervision, UDS handshake, frame loop,
// plaintext ingestion and the TLS tunnel into the in-process MITM listener.
// ---------------------------------------------------------------------------

/// Everything the blocking session loop needs from the surrounding capture
/// (mirrors what `start_mitm` already wired up for the other engines).
#[cfg(unix)]
pub(crate) struct TunSessionDeps {
    /// UDS path the datapath dials (stale file is removed before bind).
    pub socket: std::path::PathBuf,
    /// In-process MITM listener address; TLS flows are tunneled there.
    pub mitm_listen: std::net::SocketAddr,
    /// Real five-tuple for loopback connections the proxy accepts.
    pub overrides: crate::MitmPeerOverrides,
    pub pipeline_slot: std::sync::Arc<std::sync::Mutex<crate::PipelineSlot>>,
    pub event_tx: tokio::sync::broadcast::Sender<flowlens_types::events::TrafficEvent>,
    pub stats: std::sync::Arc<crate::StatsCounters>,
    pub paused: std::sync::Arc<std::sync::atomic::AtomicBool>,
    pub held: std::sync::Arc<std::sync::Mutex<Vec<flowlens_types::events::TrafficEvent>>>,
    pub stop_flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// Live flows' five-tuples (FLOW_OPEN metadata) so packet builders and
    /// the MITM override registry can resolve `flow_id` without borrowing
    /// the state table.
    pub five_tuples: std::sync::Arc<std::sync::Mutex<std::collections::HashMap<u64, FlowOpen>>>,
}

/// The Go datapath child process; killed on drop so a crashed session can
/// never leak a running datapath holding the TUN device and route takeover.
#[cfg(unix)]
pub struct DatapathProcess {
    child: std::process::Child,
}

#[cfg(unix)]
impl DatapathProcess {
    /// Spawn `datapath_bin -socket <socket> -tun <tun> -mtu <mtu>`.
    pub fn spawn(
        datapath_bin: &std::path::Path,
        socket: &std::path::Path,
        tun_name: &str,
        mtu: u16,
    ) -> std::io::Result<DatapathProcess> {
        let child = std::process::Command::new(datapath_bin)
            .arg("-socket")
            .arg(socket)
            .arg("-tun")
            .arg(tun_name)
            .arg("-mtu")
            .arg(mtu.to_string())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::inherit())
            .spawn()?;
        Ok(DatapathProcess { child })
    }

    /// Stop the datapath (SIGTERM-equivalent on unix: kill + reap).
    pub fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(unix)]
impl Drop for DatapathProcess {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Per-flow state in the session table.
#[cfg(unix)]
enum FlowState {
    /// FLOW_OPEN seen, waiting for the first client bytes to classify the
    /// stream (TLS record type 0x16 vs plaintext).
    Pending,
    /// Plaintext flow: byte streams are reassembled into synthetic IP
    /// packets and fed to the pipeline. Sequence cursors per direction.
    Plain {
        seq_c2o: u32,
        seq_o2c: u32,
        packet_id: u16,
    },
    /// TLS flow: tunneled to the in-process MITM listener; the proxy
    /// terminates TLS with the real five-tuple carried as a peer override.
    Tls {
        tcp: std::net::TcpStream,
        /// Set once the MITM-side pump has seen EOF (so we do not double
        /// close / double FLOW_CLOSE).
        local_closed: std::sync::Arc<std::sync::atomic::AtomicBool>,
    },
}

/// How a flow was classified by the first client bytes.
#[cfg(unix)]
fn looks_like_tls(bytes: &[u8]) -> bool {
    // Mirrors datapath looksLikeTLS exactly (split-brain guard): TLS record
    // content type 0x14/0x15/0x16/0x17 with major version 0x03.
    bytes.len() >= 2 && matches!(bytes[0], 0x14..=0x17) && bytes[1] == 0x03
}

/// Run the blocking session: bind the UDS, wait for the datapath HELLO,
/// then pump frames until stop or socket loss. Returns `Ok(())` on a clean
/// stop, `Err` on protocol violations (both sides treat those as fatal).
#[cfg(unix)]
pub(crate) fn run_tun_session(
    deps: TunSessionDeps,
    mut child: DatapathProcess,
    started: Option<std::sync::mpsc::Sender<()>>,
) -> Result<(), String> {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    // Stale socket from a previous run would make bind fail forever.
    if deps.socket.exists() {
        let _ = std::fs::remove_file(&deps.socket);
    }
    let listener = UnixListener::bind(&deps.socket)
        .map_err(|e| format!("tun: bind {}: {e}", deps.socket.display()))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("tun: listener nonblocking: {e}"))?;

    // Wait for the datapath to dial us (it starts after route setup).
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    let mut stream = loop {
        if deps.stop_flag.load(Ordering::Relaxed) {
            child.stop();
            let _ = std::fs::remove_file(&deps.socket);
            return Ok(());
        }
        match listener.accept() {
            Ok((s, _)) => break s,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if std::time::Instant::now() >= deadline {
                    child.stop();
                    let _ = std::fs::remove_file(&deps.socket);
                    return Err("tun: datapath never connected (30s timeout)".into());
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => {
                child.stop();
                let _ = std::fs::remove_file(&deps.socket);
                return Err(format!("tun: accept: {e}"));
            }
        }
    };

    // Handshake: datapath sends HELLO first, we answer HELLO_ACK.
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| format!("tun: handshake read timeout: {e}"))?;
    let mut dec = FrameDecoder::new();
    let mut buf = [0u8; 8192];
    let hello = loop {
        let n = stream
            .read(&mut buf)
            .map_err(|e| format!("tun: handshake read: {e}"))?;
        if n == 0 {
            child.stop();
            let _ = std::fs::remove_file(&deps.socket);
            return Err("tun: connection closed during handshake".into());
        }
        dec.push(&buf[..n]);
        match dec
            .next_frame()
            .map_err(|e| format!("tun: handshake frame: {e}"))?
        {
            Some(frame) if frame.msg_type == MSG_HELLO => {
                break Hello::decode(&frame.payload).map_err(|e| format!("tun: bad HELLO: {e}"))?;
            }
            Some(frame) => {
                child.stop();
                let _ = std::fs::remove_file(&deps.socket);
                return Err(format!("tun: expected HELLO, got type {}", frame.msg_type));
            }
            None => continue,
        }
    };
    if hello.role != ROLE_DATAPATH {
        child.stop();
        let _ = std::fs::remove_file(&deps.socket);
        return Err(format!("tun: HELLO role {} is not datapath", hello.role));
    }
    let ack = encode_frame(MSG_HELLO_ACK, 0, &HelloAck { status: 0 }.encode())
        .map_err(|e| format!("tun: encode HELLO_ACK: {e}"))?;
    stream
        .write_all(&ack)
        .map_err(|e| format!("tun: HELLO_ACK write: {e}"))?;
    tracing::info!("tun: datapath connected ({})", hello.name);
    if let Some(tx) = started {
        let _ = tx.send(());
    }

    // Frame loop. Writer half is shared with per-flow MITM pump threads.
    if let Err(e) = set_rw_timeouts(&stream) {
        child.stop();
        let _ = std::fs::remove_file(&deps.socket);
        return Err(e);
    }
    let writer = std::sync::Arc::new(std::sync::Mutex::new(
        stream
            .try_clone()
            .map_err(|e| format!("tun: clone socket: {e}"))?,
    ));
    let result = frame_loop(&deps, &mut stream, &mut dec, writer.clone());
    // Teardown: stop pumps (flag), stop datapath, drop the socket file.
    deps.stop_flag.store(true, Ordering::Relaxed);
    drop(writer);
    child.stop();
    let _ = std::fs::remove_file(&deps.socket);
    result
}

#[cfg(unix)]
fn set_rw_timeouts(stream: &std::os::unix::net::UnixStream) -> Result<(), String> {
    use std::time::Duration;
    stream
        .set_read_timeout(Some(Duration::from_millis(100)))
        .map_err(|e| format!("tun: read timeout: {e}"))?;
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .map_err(|e| format!("tun: write timeout: {e}"))
}

/// The main frame loop. Runs until stop, socket EOF or a protocol error.
#[cfg(unix)]
fn frame_loop(
    deps: &TunSessionDeps,
    stream: &mut std::os::unix::net::UnixStream,
    dec: &mut FrameDecoder,
    writer: std::sync::Arc<std::sync::Mutex<std::os::unix::net::UnixStream>>,
) -> Result<(), String> {
    use std::collections::HashMap;
    use std::io::Read;
    use std::sync::atomic::Ordering;

    let mut flows: HashMap<u64, FlowState> = HashMap::new();
    let mut buf = [0u8; 65536];

    let outcome = 'outer: loop {
        if deps.stop_flag.load(Ordering::Relaxed) {
            break Ok(());
        }
        match stream.read(&mut buf) {
            Ok(0) => break Err("tun: datapath closed the socket".into()),
            Ok(n) => dec.push(&buf[..n]),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue
            }
            Err(e) => break Err(format!("tun: socket read: {e}")),
        }
        loop {
            let frame = match dec.next_frame() {
                Ok(Some(f)) => f,
                Ok(None) => break,
                Err(e) => break 'outer Err(format!("tun: frame decode: {e}")),
            };
            match frame.msg_type {
                MSG_FLOW_OPEN => {
                    let open = FlowOpen::decode(&frame.payload)
                        .map_err(|e| format!("tun: FLOW_OPEN: {e}"))?;
                    if open.protocol != PROTO_TCP {
                        // v1 drops non-TCP with a counter on the datapath
                        // side; an OPEN for it is a contract violation.
                        tracing::warn!(
                            "tun: ignoring FLOW_OPEN for non-TCP protocol {}",
                            open.protocol
                        );
                        continue;
                    }
                    let flow_id = open.flow_id;
                    deps.five_tuples
                        .lock()
                        .expect("tun five-tuple lock")
                        .insert(flow_id, open);
                    flows.insert(flow_id, FlowState::Pending);
                }
                MSG_DATA => {
                    let data =
                        DataMsg::decode(&frame.payload).map_err(|e| format!("tun: DATA: {e}"))?;
                    if let Err(e) = dispatch_data(deps, &mut flows, &data, &writer) {
                        break 'outer Err(e);
                    }
                }
                MSG_FLOW_CLOSE => {
                    let close = FlowClose::decode(&frame.payload)
                        .map_err(|e| format!("tun: FLOW_CLOSE: {e}"))?;
                    close_flow(deps, &mut flows, close.flow_id, true);
                }
                MSG_ERROR => {
                    let msg =
                        ErrorMsg::decode(&frame.payload).map_err(|e| format!("tun: ERROR: {e}"))?;
                    tracing::error!("tun: datapath error {}: {}", msg.code, msg.message);
                    break 'outer Err(format!(
                        "tun: datapath reported error {}: {}",
                        msg.code, msg.message
                    ));
                }
                MSG_HELLO | MSG_HELLO_ACK => {
                    break 'outer Err(format!(
                        "tun: unexpected handshake frame type {} in session",
                        frame.msg_type
                    ))
                }
                other => break 'outer Err(format!("tun: unknown frame type {other}")),
            }
        }
    };

    // Cleanup flows (pumps observe stop_flag / closed sockets).
    for (id, state) in flows.drain() {
        close_flow_state(state, id, deps, true);
    }
    deps.five_tuples
        .lock()
        .expect("tun five-tuple lock")
        .clear();
    outcome
}

/// Handle one DATA frame from the datapath.
#[cfg(unix)]
fn dispatch_data(
    deps: &TunSessionDeps,
    flows: &mut std::collections::HashMap<u64, FlowState>,
    data: &DataMsg,
    writer: &std::sync::Arc<std::sync::Mutex<std::os::unix::net::UnixStream>>,
) -> Result<(), String> {
    use std::io::Write;
    use std::sync::atomic::AtomicBool;

    let to_origin = data.direction == DIR_CLIENT_TO_ORIGIN;
    let Some(state) = flows.get_mut(&data.flow_id) else {
        // DATA for an unknown flow: the entry may have just been closed
        // (race with a concurrent FLOW_CLOSE) — drop it silently.
        return Ok(());
    };

    // Classify on the first bytes we see.
    if matches!(state, FlowState::Pending) {
        if to_origin {
            if looks_like_tls(&data.bytes) {
                let tcp = tunnel_to_mitm(deps, data.flow_id)?;
                // Real five-tuple rides along as a peer override so the
                // proxy shows the application's addresses, not our loopback
                // socket (netfilter adapter pattern).
                if let (Ok(local), Some(open)) =
                    (tcp.local_addr(), flow_five_tuple(deps, data.flow_id))
                {
                    if let (Some(client), Some(origin)) =
                        (open.client.to_socket_addr(), open.origin.to_socket_addr())
                    {
                        if let Ok(mut map) = deps.overrides.lock() {
                            map.insert(
                                local,
                                crate::MitmPeerOverride {
                                    client: flowlens_types::events::NetEndpoint {
                                        ip: client.ip(),
                                        port: client.port(),
                                    },
                                    server: flowlens_types::events::NetEndpoint {
                                        ip: origin.ip(),
                                        port: origin.port(),
                                    },
                                    process: None,
                                },
                            );
                        }
                    }
                }
                let local_closed = std::sync::Arc::new(AtomicBool::new(false));
                spawn_mitm_pump(
                    deps,
                    data.flow_id,
                    tcp.try_clone()
                        .map_err(|e| format!("tun: clone tunnel: {e}"))?,
                    writer.clone(),
                    local_closed.clone(),
                );
                *state = FlowState::Tls { tcp, local_closed };
            } else {
                *state = FlowState::Plain {
                    seq_c2o: 1_000,
                    seq_o2c: 1_000,
                    packet_id: 1,
                };
            }
        } else {
            // Origin spoke first: cannot be TLS (the client's ClientHello
            // would have come first), so treat it as plaintext.
            *state = FlowState::Plain {
                seq_c2o: 1_000,
                seq_o2c: 1_000,
                packet_id: 1,
            };
        }
    }

    match flows.get_mut(&data.flow_id) {
        Some(FlowState::Tls { tcp, .. }) if to_origin => {
            // Client bytes → MITM listener (the proxy terminates TLS).
            if !data.bytes.is_empty() {
                if let Err(e) = tcp.write_all(&data.bytes) {
                    tracing::debug!("tun: tunnel write for flow {}: {e}", data.flow_id);
                    close_flow(deps, flows, data.flow_id, true);
                }
            }
        }
        Some(FlowState::Tls { .. }) => {
            // The datapath never mirrors origin bytes for a TLS flow (it
            // does not dial the origin in tunnel mode). Defensive drop.
            tracing::debug!(
                "tun: dropping origin bytes for TLS flow {} ({} bytes)",
                data.flow_id,
                data.bytes.len()
            );
        }
        Some(FlowState::Plain {
            seq_c2o,
            seq_o2c,
            packet_id,
        }) => {
            let (seq, ack) = if to_origin {
                (*seq_c2o, *seq_o2c)
            } else {
                (*seq_o2c, *seq_c2o)
            };
            let packet = match build_tcp_packet(
                deps,
                data.flow_id,
                to_origin,
                seq,
                ack,
                data.bytes.as_slice(),
                *packet_id,
            ) {
                Some(p) => p,
                None => {
                    tracing::debug!("tun: no five-tuple for flow {}", data.flow_id);
                    return Ok(());
                }
            };
            let _ = packet_id;
            // Advance the sender's cursor (payload + nothing else; FIN is
            // emitted on close).
            let advanced = seq.wrapping_add(data.bytes.len() as u32);
            if to_origin {
                if let Some(FlowState::Plain { seq_c2o, .. }) = flows.get_mut(&data.flow_id) {
                    *seq_c2o = advanced;
                }
            } else if let Some(FlowState::Plain { seq_o2c, .. }) = flows.get_mut(&data.flow_id) {
                *seq_o2c = advanced;
            }
            if !data.bytes.is_empty() {
                ingest_synthetic(deps, packet, to_origin);
            }
        }
        Some(FlowState::Pending) => unreachable!("classified above"),
        None => {}
    }
    let _ = writer;
    Ok(())
}

/// Tear down one flow (both directions FIN for plaintext, close the tunnel
/// for TLS) and drop its table entry.
#[cfg(unix)]
fn close_flow(
    deps: &TunSessionDeps,
    flows: &mut std::collections::HashMap<u64, FlowState>,
    flow_id: u64,
    emit_fin: bool,
) {
    if let Some(state) = flows.remove(&flow_id) {
        // FINs are built from the five-tuple, so synthesize them before
        // dropping the entry (the reverse order silently skipped every
        // FIN and the pipeline never closed the stream).
        close_flow_state(state, flow_id, deps, emit_fin);
        deps.five_tuples
            .lock()
            .expect("tun five-tuple lock")
            .remove(&flow_id);
    }
}

#[cfg(unix)]
fn close_flow_state(state: FlowState, flow_id: u64, deps: &TunSessionDeps, emit_fin: bool) {
    use std::sync::atomic::Ordering;
    match state {
        FlowState::Pending => {}
        FlowState::Plain {
            seq_c2o,
            seq_o2c,
            packet_id,
        } if emit_fin => {
            // The reassembler closes a stream only after both FINs.
            for (to_origin, seq) in [(true, seq_c2o), (false, seq_o2c)] {
                if let Some(pkt) = build_tcp_fin(deps, flow_id, to_origin, seq, packet_id) {
                    ingest_synthetic(deps, pkt, to_origin);
                }
            }
        }
        FlowState::Plain { .. } => {}
        FlowState::Tls { tcp, local_closed } => {
            local_closed.store(true, Ordering::Relaxed);
            drop(tcp);
        }
    }
    let _ = deps;
}

/// One pump thread per TLS flow: MITM → datapath. Reads the loopback
/// connection the proxy accepted and ships bytes back to the Go side as
/// DATA(origin→client); EOF becomes FLOW_CLOSE(eof).
#[cfg(unix)]
fn spawn_mitm_pump(
    deps: &TunSessionDeps,
    flow_id: u64,
    mut tcp: std::net::TcpStream,
    writer: std::sync::Arc<std::sync::Mutex<std::os::unix::net::UnixStream>>,
    local_closed: std::sync::Arc<std::sync::atomic::AtomicBool>,
) {
    let stop_flag = deps.stop_flag.clone();
    let overrides = deps.overrides.clone();
    // The pump owns the flow's tunnel socket; remember its local address so
    // the peer override can be dropped when the flow ends.
    let override_key = tcp.local_addr().ok();
    std::thread::spawn(move || {
        use std::io::{Read, Write};
        use std::sync::atomic::Ordering;

        let mut buf = [0u8; 65536];
        let result: Result<(), String> = loop {
            if stop_flag.load(Ordering::Relaxed) || local_closed.load(Ordering::Relaxed) {
                break Ok(());
            }
            match tcp.read(&mut buf) {
                Ok(0) => break Ok(()),
                Ok(n) => {
                    let frame = match encode_frame(
                        MSG_DATA,
                        0,
                        &DataMsg {
                            flow_id,
                            direction: DIR_ORIGIN_TO_CLIENT,
                            bytes: buf[..n].to_vec(),
                        }
                        .encode(),
                    ) {
                        Ok(f) => f,
                        Err(e) => break Err(format!("tun: pump encode: {e}")),
                    };
                    let mut w = writer.lock().expect("tun writer lock");
                    if let Err(e) = w.write_all(&frame) {
                        break Err(format!("tun: pump write: {e}"));
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    continue
                }
                Err(e) => break Err(format!("tun: pump read: {e}")),
            }
        };
        // MITM side finished (EOF or error): tell the datapath to close the
        // TUN client, then drop the peer override entry.
        if !local_closed.swap(true, Ordering::SeqCst) {
            if let Ok(frame) = encode_frame(
                MSG_FLOW_CLOSE,
                0,
                &FlowClose {
                    flow_id,
                    reason: REASON_EOF,
                }
                .encode(),
            ) {
                let mut w = writer.lock().expect("tun writer lock");
                let _ = w.write_all(&frame);
            }
            if let Some(key) = override_key {
                if let Ok(mut map) = overrides.lock() {
                    map.remove(&key);
                }
            }
        }
        if let Err(e) = result {
            tracing::debug!("tun: MITM pump for flow {flow_id}: {e}");
        }
    });
}

/// Dial the in-process MITM listener and register the flow's real five-tuple
/// as a peer override (netfilter adapter pattern).
#[cfg(unix)]
fn tunnel_to_mitm(deps: &TunSessionDeps, flow_id: u64) -> Result<std::net::TcpStream, String> {
    use std::net::TcpStream;
    let tcp = TcpStream::connect(deps.mitm_listen)
        .map_err(|e| format!("tun: MITM connect for flow {flow_id}: {e}"))?;
    tcp.set_nodelay(true)
        .map_err(|e| format!("tun: nodelay: {e}"))?;
    let local = tcp
        .local_addr()
        .map_err(|e| format!("tun: tunnel local addr: {e}"))?;
    // Resolve the flow's five-tuple from the session table is not possible
    // here (borrow rules): the caller stores the override right after we
    // return, keyed by this local address. See dispatch_data.
    let _ = local;
    Ok(tcp)
}

/// Build a synthetic IPv4/IPv6 TCP packet carrying `payload` for the
/// plaintext mirror. Header fields only need to satisfy `segment_from_ip`
/// (checksums are not verified on this path).
#[cfg(unix)]
fn build_tcp_packet(
    deps: &TunSessionDeps,
    flow_id: u64,
    to_origin: bool,
    seq: u32,
    ack: u32,
    payload: &[u8],
    id: u16,
) -> Option<Vec<u8>> {
    let open = flow_five_tuple(deps, flow_id)?;
    let (src, dst) = if to_origin {
        (open.client, open.origin)
    } else {
        (open.origin, open.client)
    };
    Some(encode_tcp_segment(
        &src,
        &dst,
        seq,
        ack,
        TCP_FLAG_ACK | TCP_FLAG_PSH,
        payload,
        id,
    ))
}

#[cfg(unix)]
fn build_tcp_fin(
    deps: &TunSessionDeps,
    flow_id: u64,
    to_origin: bool,
    seq: u32,
    id: u16,
) -> Option<Vec<u8>> {
    let open = flow_five_tuple(deps, flow_id)?;
    let (src, dst) = if to_origin {
        (open.client, open.origin)
    } else {
        (open.origin, open.client)
    };
    Some(encode_tcp_segment(
        &src,
        &dst,
        seq,
        seq,
        TCP_FLAG_FIN | TCP_FLAG_ACK,
        &[],
        id,
    ))
}

/// Five-tuples of live flows, kept beside the state table so packet builders
/// can look them up without borrowing the state map.
#[cfg(unix)]
fn flow_five_tuple(deps: &TunSessionDeps, flow_id: u64) -> Option<FlowOpen> {
    deps.five_tuples
        .lock()
        .expect("tun five-tuple lock")
        .get(&flow_id)
        .cloned()
}

/// Feed one synthetic packet into the pipeline and forward resulting events
/// (same path the other engines use via `deliver_event`).
#[cfg(unix)]
fn ingest_synthetic(deps: &TunSessionDeps, data: Vec<u8>, client_to_origin: bool) {
    use flowlens_capture::{Clock, Direction, RawPacket, SystemClock};
    use std::sync::atomic::Ordering;

    let raw = RawPacket {
        timestamp_micros: SystemClock.now_micros(),
        direction: if client_to_origin {
            Direction::Outbound
        } else {
            Direction::Inbound
        },
        data,
    };
    deps.stats.packets.fetch_add(1, Ordering::Relaxed);
    deps.stats
        .bytes
        .fetch_add(raw.data.len() as u64, Ordering::Relaxed);
    let mut slot = deps.pipeline_slot.lock().expect("tun pipeline slot");
    let Some(pipeline) = slot.pipeline.as_mut() else {
        return;
    };
    let events = pipeline.ingest_with_process(&raw, None);
    for event in events {
        crate::deliver_event(&deps.paused, &deps.held, &deps.event_tx, &deps.stats, event);
    }
}

// ---------------------------------------------------------------------------
// Synthetic TCP packet encoding (header-only correctness for the reassembler)
// ---------------------------------------------------------------------------

#[cfg(unix)]
const TCP_FLAG_FIN: u8 = 0x01;
#[cfg(unix)]
const TCP_FLAG_PSH: u8 = 0x08;
#[cfg(unix)]
const TCP_FLAG_ACK: u8 = 0x10;

/// Encode an IPv4 or IPv6 TCP segment (no checksums — the capture path does
/// not verify them).
#[cfg(unix)]
fn encode_tcp_segment(
    src: &EndpointAddr,
    dst: &EndpointAddr,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
    id: u16,
) -> Vec<u8> {
    let sport = src.port;
    let dport = dst.port;
    let mut tcp = Vec::with_capacity(20 + payload.len());
    tcp.extend_from_slice(&sport.to_be_bytes());
    tcp.extend_from_slice(&dport.to_be_bytes());
    tcp.extend_from_slice(&seq.to_be_bytes());
    tcp.extend_from_slice(&ack.to_be_bytes());
    tcp.push(5 << 4); // data offset = 5 words, no options
    tcp.push(flags);
    tcp.extend_from_slice(&65535u16.to_be_bytes()); // window
    tcp.extend_from_slice(&[0, 0]); // checksum (unverified)
    tcp.extend_from_slice(&[0, 0]); // urgent pointer
    tcp.extend_from_slice(payload);

    match src.family {
        6 => {
            let mut out = Vec::with_capacity(40 + tcp.len());
            out.push(0x60); // version 6, traffic class 0
            out.push(0);
            out.extend_from_slice(&(tcp.len() as u16).to_be_bytes());
            out.push(6); // next header = TCP
            out.push(64); // hop limit
            out.extend_from_slice(&src.addr);
            out.extend_from_slice(&dst.addr);
            out.extend_from_slice(&tcp);
            out
        }
        _ => {
            let total = 20 + tcp.len();
            let mut out = Vec::with_capacity(total);
            out.push(0x45); // version 4, IHL 5
            out.push(0); // DSCP/ECN
            out.extend_from_slice(&(total as u16).to_be_bytes());
            out.extend_from_slice(&id.to_be_bytes());
            out.extend_from_slice(&[0x40, 0]); // flags: Don't Fragment
            out.extend_from_slice(&[64, 6]); // TTL, protocol TCP
            out.extend_from_slice(&[0, 0]); // header checksum (unverified)
            out.extend_from_slice(&src.addr[..4]);
            out.extend_from_slice(&dst.addr[..4]);
            out.extend_from_slice(&tcp);
            out
        }
    }
}

// ---------------------------------------------------------------------------
// Session tests: a mock "datapath" client drives the frame loop over a real
// UDS while events are observed on the broadcast bus. unix-only (the UDS
// API); CI's ubuntu lane runs them.
// ---------------------------------------------------------------------------

#[cfg(all(test, unix))]
mod session_tests {
    use super::*;
    use crate::{PipelineConfig, PipelineSlot, TrafficPipeline};
    use flowlens_types::status::EngineKind;
    use std::io::Write;
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};
    use tokio::sync::broadcast;

    fn test_deps(
        socket: &std::path::Path,
    ) -> (
        TunSessionDeps,
        broadcast::Receiver<flowlens_types::events::TrafficEvent>,
    ) {
        let pipeline = TrafficPipeline::with_next_id(EngineKind::Tun, PipelineConfig::default(), 1);
        let slot = Arc::new(Mutex::new(PipelineSlot {
            pipeline: Some(pipeline),
            next_session_id: 2,
        }));
        let (event_tx, rx) = broadcast::channel(4096);
        let deps = TunSessionDeps {
            socket: socket.to_path_buf(),
            mitm_listen: "127.0.0.1:9".parse().unwrap(), // discard: plaintext test
            overrides: crate::MitmPeerOverrides::default(),
            pipeline_slot: slot,
            event_tx,
            stats: Arc::new(crate::StatsCounters::default()),
            paused: Arc::new(AtomicBool::new(false)),
            held: Arc::new(Mutex::new(Vec::new())),
            stop_flag: Arc::new(AtomicBool::new(false)),
            five_tuples: Arc::new(Mutex::new(std::collections::HashMap::new())),
        };
        (deps, rx)
    }

    fn temp_socket(name: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "flowlens-tun-test-{}-{}.sock",
            name,
            std::process::id()
        ));
        p
    }

    /// Drive one plaintext exchange through the frame loop and assert the
    /// pipeline emits the session lifecycle (Open → Meta/Data → Close after
    /// both FINs).
    #[test]
    fn plaintext_flow_is_ingested_and_closed() {
        let socket = temp_socket("plain");
        let (deps, mut rx) = test_deps(&socket);
        let stop = deps.stop_flag.clone();

        let listener = std::os::unix::net::UnixListener::bind(&socket).expect("bind");
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            set_rw_timeouts(&stream).expect("timeouts");
            let mut dec = FrameDecoder::new();
            let writer = Arc::new(Mutex::new(stream.try_clone().expect("clone")));
            let result = frame_loop(&deps, &mut stream, &mut dec, writer);
            (deps, result)
        });

        // Mock datapath side.
        let mut client = UnixStream::connect(&socket).expect("connect");
        let open = FlowOpen {
            flow_id: 7,
            protocol: PROTO_TCP,
            client: EndpointAddr::from_socket_addr("127.0.0.1:51000".parse().unwrap()),
            origin: EndpointAddr::from_socket_addr("93.184.216.34:80".parse().unwrap()),
        };
        client
            .write_all(&encode_frame(MSG_FLOW_OPEN, 0, &open.encode()).unwrap())
            .unwrap();
        let request = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        client
            .write_all(
                &encode_frame(
                    MSG_DATA,
                    0,
                    &DataMsg {
                        flow_id: 7,
                        direction: DIR_CLIENT_TO_ORIGIN,
                        bytes: request.to_vec(),
                    }
                    .encode(),
                )
                .unwrap(),
            )
            .unwrap();
        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        client
            .write_all(
                &encode_frame(
                    MSG_DATA,
                    0,
                    &DataMsg {
                        flow_id: 7,
                        direction: DIR_ORIGIN_TO_CLIENT,
                        bytes: response.to_vec(),
                    }
                    .encode(),
                )
                .unwrap(),
            )
            .unwrap();
        // Both directions FIN: the reassembler closes the stream only then.
        client
            .write_all(
                &encode_frame(
                    MSG_FLOW_CLOSE,
                    0,
                    &FlowClose {
                        flow_id: 7,
                        reason: REASON_NORMAL,
                    }
                    .encode(),
                )
                .unwrap(),
            )
            .unwrap();

        // Observe events until Close (or fail after 5s).
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut saw_open = false;
        let mut saw_close = false;
        while !saw_close && Instant::now() < deadline {
            let ev = rt.block_on(async {
                tokio::time::timeout(Duration::from_millis(500), rx.recv())
                    .await
                    .ok()
                    .and_then(|r| r.ok())
            });
            let Some(ev) = ev else { continue };
            use flowlens_types::events::TrafficEvent;
            match &ev {
                TrafficEvent::Connection(_) => saw_open = true,
                TrafficEvent::Closed(_) if saw_open && ev.session_id() == Some(1) => {
                    saw_close = true
                }
                _ => {}
            }
        }
        assert!(
            saw_open,
            "expected a Connection event for the plaintext flow"
        );
        assert!(saw_close, "expected a Close event after both FINs");

        // Stop the loop and join.
        stop.store(true, Ordering::Relaxed);
        drop(client);
        let (deps_after, result) = handle.join().expect("session thread");
        let _ = result; // socket EOF / stop are both acceptable endings here
        drop(deps_after);
        let _ = std::fs::remove_file(&socket);
    }

    /// A TLS-looking first byte must be tunneled (no MITM listener on :9, so
    /// the session must surface the connect failure instead of misclassifying
    /// the flow as plaintext and ingesting ciphertext as HTTP).
    #[test]
    fn tls_first_byte_routes_to_mitm_tunnel() {
        let socket = temp_socket("tls");
        let (deps, mut rx) = test_deps(&socket);
        let stop = deps.stop_flag.clone();

        let listener = std::os::unix::net::UnixListener::bind(&socket).expect("bind");
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            set_rw_timeouts(&stream).expect("timeouts");
            let mut dec = FrameDecoder::new();
            let writer = Arc::new(Mutex::new(stream.try_clone().expect("clone")));
            let result = frame_loop(&deps, &mut stream, &mut dec, writer);
            (deps, result)
        });

        let mut client = UnixStream::connect(&socket).expect("connect");
        let open = FlowOpen {
            flow_id: 9,
            protocol: PROTO_TCP,
            client: EndpointAddr::from_socket_addr("127.0.0.1:51001".parse().unwrap()),
            origin: EndpointAddr::from_socket_addr("93.184.216.34:443".parse().unwrap()),
        };
        client
            .write_all(&encode_frame(MSG_FLOW_OPEN, 0, &open.encode()).unwrap())
            .unwrap();
        // ClientHello record header bytes: tunnel must be attempted.
        client
            .write_all(
                &encode_frame(
                    MSG_DATA,
                    0,
                    &DataMsg {
                        flow_id: 9,
                        direction: DIR_CLIENT_TO_ORIGIN,
                        bytes: vec![0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00],
                    }
                    .encode(),
                )
                .unwrap(),
            )
            .unwrap();

        // Connect to 127.0.0.1:9 is refused → dispatch_data returns Err →
        // the frame loop ends with the tunnel error (not a plaintext ingest).
        let (deps_after, result) = handle.join().expect("session thread");
        let err = result.expect_err("tunnel connect failure must surface");
        assert!(err.contains("MITM connect"), "got: {err}");
        // No Connection event may have been produced for the tunnel attempt.
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let pending = rt
            .block_on(async { tokio::time::timeout(Duration::from_millis(200), rx.recv()).await });
        assert!(
            pending.is_err(),
            "TLS misclassification must not emit pipeline events"
        );
        stop.store(true, Ordering::Relaxed);
        drop(deps_after);
        let _ = std::fs::remove_file(&socket);
    }
}
