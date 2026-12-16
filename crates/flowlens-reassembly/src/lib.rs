//! `flowlens-reassembly` — TCP stream reassembly (M2/W1).
//!
//! Turns captured TCP segments into per-connection, per-direction byte
//! streams:
//!
//! - **Four-tuple merge with direction flip** ([`FlowKey::orient`]): both
//!   directions of one conversation land on one stream with two halves.
//! - **RFC 1987 sequence arithmetic** ([`seq`]): wraparound is transparent.
//! - **BTreeMap out-of-order window**: pending bytes are keyed by absolute
//!   stream offset; delivery coalesces contiguous runs into single events.
//! - **First seen wins**: retransmissions never overwrite; conflicts are
//!   counted in [`Diagnostics`].
//! - **Explicit gaps** ([`StreamEvent::Gap`]): holes are declared, never
//!   filled with placeholder bytes.
//!
//! The crate is platform-independent (pure logic, no I/O). IP/TCP demux is
//! included ([`ip::segment_from_ip`]); IP fragments and IPv6 extension
//! headers are refused loudly, out of M2 scope.
//!
//! ```no_run
//! use flowlens_reassembly::{ip::segment_from_ip, Config, Reassembler};
//!
//! let mut r = Reassembler::new(Config::default());
//! // for each captured packet:
//! # let packet: &[u8] = &[];
//! if let Some(segment) = segment_from_ip(packet, 0) {
//!     for event in r.push(segment) {
//!         // handle Open / Data / Gap / Close
//!     }
//! }
//! ```

pub mod flow;
pub mod ip;
pub mod reassembler;
pub mod seq;

pub use flow::{
    CloseReason, Diagnostics, Endpoint, FlowKey, Side, StreamEvent, StreamId, TcpFlags, TcpSegment,
};
pub use reassembler::{Config, Reassembler};
pub use seq::{seq_distance, seq_gt, seq_le, seq_lt};
