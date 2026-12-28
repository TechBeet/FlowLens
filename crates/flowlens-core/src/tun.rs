//! TUN + gVisor capture backend (ADR 0013, amended).
//!
//! User-space TCP termination lives in a Go `datapath` subprocess running
//! gVisor netstack as a transparent proxy. This module will host the Rust-side
//! gVisor subprocess client: spawn/connect the datapath, receive per-flow byte
//! streams + five-tuple metadata over IPC, then route plaintext flows into the
//! packet pipeline and TLS flows into the in-process MITM (reusing the
//! netfilter adapter's tunnel logic).
