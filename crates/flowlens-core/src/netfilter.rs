//! Netfilter2 stream-interception capture backend.
//!
//! Drives the `netfilter2.sys` WFP driver (the kernel driver HTTP Debugger Pro
//! installs) through the user-mode ring protocol implemented in
//! [`flowlens_netfilter`]:
//!
//! * ring1 carries flow-context (type 0/19), stream-data (type 2/3), close
//!   (type 1) and injection-ack (type 4/5) events;
//! * every stream-data event is absorbed by the driver and must be injected
//!   back through cmd 2 (recv) / cmd 3 (send) or the connection stalls;
//! * flows owned by the process holding the device handle are ignored by the
//!   driver's rule matcher (`sub_14000EA90` skips `pid == client pid`), so the
//!   MITM upstream sockets opened in this process are never captured: no loop,
//!   no system proxy, no system network changes.
//!
//! Plain TCP flows are mirrored into the packet [`TrafficPipeline`] through
//! synthetic IPv4/IPv6 packets (so reassembly, the HTTP parser, the session
//! table, rules and the UI work unchanged). TLS flows are tunnelled into the
//! in-process [`flowlens_tls::MitmProxy`] listener over a loopback socket
//! (`CONNECT <ip>:<port>` preamble, stripped `200 Connection Established`
//! response) so the existing TLS bridge, HTTP/2/WebSocket/SSE parsers and CA
//! policy handle decryption.

use crate::{
    deliver_event, proxy, run_mitm_pump, CaptureControlError, CaptureController, MitmPeerOverride,
    MitmPeerOverrides, PipelineSlot, RunningCapture, StatsCounters, TrafficPipeline,
};
use flowlens_capture::{Clock, Direction, RawPacket, SystemClock};
use flowlens_netfilter::{FlowCtx, FlowRole, NetfilterClient, NfEvent, DEFAULT_DEVICE_PATH};
use flowlens_procattr::{ProcResolver, ResolverConfig};
use flowlens_types::events::{NetEndpoint, ProcessInfo, TrafficEvent};
use flowlens_types::status::EngineKind;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

/// Synthetic client ISN for mirrored (non-TLS) flows.
const CLIENT_ISN: u32 = 1000;
/// Synthetic server ISN for mirrored (non-TLS) flows.
const SERVER_ISN: u32 = 5000;
const TCP_SYN: u8 = 0x02;
const TCP_PSH_ACK: u8 = 0x18;
const TCP_FIN_ACK: u8 = 0x11;

impl CaptureController {
    /// Start kernel stream interception through `netfilter2.sys`.
    ///
    /// Binds an internal loopback-only MITM listener for TLS flows, opens the
    /// driver device, enables catch-all TCP stream capture and runs the
    /// event/injection loop on a blocking thread beside the MITM event pump.
    pub async fn start_netfilter(
        &self,
        device: Option<String>,
    ) -> Result<proxy::ProxyInfo, CaptureControlError> {
        let mut guard = self.inner.lock().await;
        if self.stats.snapshot().running {
            if let Some(running) = guard.as_ref() {
                return Err(CaptureControlError::AlreadyRunning(
                    running.kind.as_str().into(),
                ));
            }
            return Err(CaptureControlError::AlreadyRunning("unknown".into()));
        }
        if let Some(stale) = guard.take() {
            let _ = stale.join.await;
        }

        let stats = self.stats.clone();
        let event_tx = self.event_tx.clone();
        let stop_tx = self.stop_tx.clone();
        let stop_flag = Arc::new(AtomicBool::new(false));
        stats.running.store(true, Ordering::Relaxed);
        // A fresh capture starts live, same contract as the packet engine.
        self.paused.store(false, Ordering::Relaxed);
        {
            let leftover: Vec<TrafficEvent> = {
                let mut held = self.held.lock().expect("held lock");
                std::mem::take(&mut *held)
            };
            for event in leftover {
                let _ = self.event_tx.send(event);
            }
        }

        let pipeline_slot = self.pipeline.clone();
        {
            let mut slot = pipeline_slot.lock().expect("pipeline slot poisoned");
            let next_id = slot.next_session_id;
            let mut pipeline = TrafficPipeline::with_next_id(
                EngineKind::Netfilter,
                self.pipeline_config.clone(),
                next_id,
            );
            pipeline.set_rules(Arc::clone(&self.rules));
            slot.pipeline = Some(pipeline);
        }

        let (ca, ca_pem_path) = proxy::ensure_proxy_ca().map_err(|e| {
            stats.running.store(false, Ordering::Relaxed);
            CaptureControlError::Engine(e)
        })?;
        let (ev_tx, ev_rx) = std::sync::mpsc::channel();
        let internal_listen: SocketAddr = "127.0.0.1:0".parse().expect("loopback");
        let settings = flowlens_tls::MitmSettings {
            listen: internal_listen,
            policy: proxy::proxy_policy(),
            ca,
            roots: Arc::new(flowlens_tls::native_roots()),
            cache: proxy::proxy_server_cache(),
            events: ev_tx,
            ws_rules: self.rules.ws_rewrite_specs(),
            transparent_upstream_port: 443,
        };
        let mitm = flowlens_tls::MitmProxy::bind(settings).map_err(|e| {
            stats.running.store(false, Ordering::Relaxed);
            CaptureControlError::Engine(format!("internal MITM listener bind: {e}"))
        })?;
        let proxy_listen = mitm.local_addr();
        let proxy_handle = Arc::new(StdMutex::new(Some(mitm)));

        let stop_proxy = |handle: &Arc<StdMutex<Option<flowlens_tls::MitmProxy>>>| {
            if let Ok(mut guard) = handle.lock() {
                if let Some(proxy) = guard.take() {
                    proxy.stop();
                }
            }
        };

        // Open the driver device and arm capture before spawning threads so
        // failures surface synchronously from `capture_start`.
        let device_path = device.unwrap_or_else(|| DEFAULT_DEVICE_PATH.to_string());
        // `connect` 先 ensure 驱动服务（demand-start：设备只在 FlowLensNf
        // RUNNING 时存在），失败会带明确的 DriverService 错误走下方回退。
        let client = match NetfilterClient::connect(&device_path) {
            Ok(client) => client,
            Err(e) => {
                stop_proxy(&proxy_handle);
                stats.running.store(false, Ordering::Relaxed);
                return Err(CaptureControlError::Engine(format!(
                    "netfilter2 device {device_path}: {e}"
                )));
            }
        };
        if let Err(e) = client.enable_capture_all_tcp() {
            stop_proxy(&proxy_handle);
            stats.running.store(false, Ordering::Relaxed);
            return Err(CaptureControlError::Engine(format!(
                "netfilter2 enable_capture_all_tcp: {e}"
            )));
        }
        if let Err(e) = client.enable_stream_capture() {
            stop_proxy(&proxy_handle);
            stats.running.store(false, Ordering::Relaxed);
            return Err(CaptureControlError::Engine(format!(
                "netfilter2 enable_stream_capture: {e}"
            )));
        }
        let client = Arc::new(client);
        let overrides = crate::empty_overrides();

        // MITM event pump (shared with the other MITM-backed capture paths).
        let pump_slot = pipeline_slot.clone();
        let pump_event_tx = event_tx.clone();
        let pump_stop_tx = stop_tx.clone();
        let pump_stop_flag = stop_flag.clone();
        let pump_stats = stats.clone();
        let pump_paused = Arc::clone(&self.paused);
        let pump_held = Arc::clone(&self.held);
        let pump_overrides = overrides.clone();
        let pump_listen = proxy_listen;
        let pump_undecrypted = Arc::clone(&self.undecrypted_hosts);
        let pump_join = tokio::task::spawn_blocking(move || {
            run_mitm_pump(
                ev_rx,
                pump_listen,
                EngineKind::Netfilter,
                pump_stop_flag,
                pump_slot,
                pump_event_tx,
                pump_stop_tx,
                pump_stats,
                pump_paused,
                pump_held,
                pump_overrides,
                pump_undecrypted,
            );
        });

        // Netfilter capture + injection loop.
        let loop_client = client.clone();
        let loop_stop_flag = stop_flag.clone();
        let loop_stats = stats.clone();
        let loop_paused = Arc::clone(&self.paused);
        let loop_held = Arc::clone(&self.held);
        let loop_event_tx = event_tx.clone();
        let loop_slot = pipeline_slot.clone();
        let loop_overrides = overrides.clone();
        let cancel_client = client.clone();
        let loop_join = tokio::task::spawn_blocking(move || {
            let ctx = LoopCtx {
                client: loop_client,
                proxy_listen,
                stop_flag: loop_stop_flag,
                pipeline_slot: loop_slot,
                event_tx: loop_event_tx,
                stop_tx: stop_tx.clone(),
                stats: loop_stats,
                paused: loop_paused,
                held: loop_held,
                overrides: loop_overrides,
                resolver: ProcResolver::with_config(ResolverConfig::default()),
                flows: HashMap::new(),
            };
            netfilter_loop(ctx);
        });

        *guard = Some(RunningCapture {
            kind: EngineKind::Netfilter,
            join: pump_join,
            stop_flag,
            proxy: Some(proxy_handle),
            extra_join: Some(loop_join),
            cancel: Some(Box::new(move || cancel_client.cancel_pending_io())),
        });
        tracing::info!(
            engine = "netfilter",
            device = %device_path,
            mitm = %proxy_listen,
            "netfilter stream capture started"
        );
        Ok(proxy::ProxyInfo {
            listen: proxy_listen,
            ca_pem_path,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FlowMode {
    /// Flow context known, no stream data seen yet.
    Unknown,
    /// Forward bytes unchanged (fallback / failed MITM setup).
    PassThrough,
    /// Plaintext TCP: mirror into the packet pipeline + forward unchanged.
    HttpMirror,
    /// TLS: tunnel ciphertext through the internal MITM listener.
    TlsMitm,
}

struct MirrorState {
    seq_up: u32,
    seq_down: u32,
    opened: bool,
    client_fin: bool,
    server_fin: bool,
    process: Option<ProcessInfo>,
}

enum PumpMsg {
    Data(Vec<u8>),
    Eof,
}

struct TlsPumpHandle {
    tx: Sender<PumpMsg>,
    local_addr: Option<SocketAddr>,
    _thread: Option<std::thread::JoinHandle<()>>,
}

struct FlowState {
    ctx: Option<FlowCtx>,
    mode: FlowMode,
    mirror: Option<MirrorState>,
    tls: Option<TlsPumpHandle>,
}

impl FlowState {
    fn unknown() -> Self {
        Self {
            ctx: None,
            mode: FlowMode::Unknown,
            mirror: None,
            tls: None,
        }
    }
}

struct LoopCtx {
    client: Arc<NetfilterClient>,
    proxy_listen: SocketAddr,
    stop_flag: Arc<AtomicBool>,
    pipeline_slot: Arc<StdMutex<PipelineSlot>>,
    event_tx: tokio::sync::broadcast::Sender<TrafficEvent>,
    stop_tx: tokio::sync::broadcast::Sender<()>,
    stats: Arc<StatsCounters>,
    paused: Arc<AtomicBool>,
    held: Arc<StdMutex<Vec<TrafficEvent>>>,
    overrides: MitmPeerOverrides,
    resolver: ProcResolver,
    flows: HashMap<u64, FlowState>,
}

fn netfilter_loop(mut ctx: LoopCtx) {
    while !ctx.stop_flag.load(Ordering::SeqCst) {
        let n = match ctx.client.wait_event() {
            Ok(n) => n,
            Err(e) => {
                if ctx.stop_flag.load(Ordering::SeqCst) {
                    break;
                }
                tracing::error!(error = %e, "netfilter wait_event failed");
                break;
            }
        };
        if n == 0 {
            continue;
        }
        let events = match ctx.client.drain_batch(n) {
            Ok(events) => events,
            Err(e) => {
                tracing::warn!(error = %e, "netfilter event batch parse failed");
                continue;
            }
        };
        for event in events {
            ctx.handle(event);
        }
        ctx.sweep();
    }
    ctx.shutdown();
}

impl LoopCtx {
    fn handle(&mut self, event: NfEvent) {
        match event.type_ {
            NfEvent::TYPE_FLOW_CTX | NfEvent::TYPE_FLOW_CTX_ALT => {
                if let Some(ctx) = event.flow_context() {
                    self.on_flow_ctx(event.id, ctx);
                }
            }
            NfEvent::TYPE_FLOW_CLOSE => self.on_close(event.id),
            NfEvent::TYPE_STREAM_SEND => self.on_stream(event.id, true, event.payload),
            NfEvent::TYPE_STREAM_RECV => self.on_stream(event.id, false, event.payload),
            _ => {}
        }
    }

    fn on_flow_ctx(&mut self, id: u64, ctx: FlowCtx) {
        let flow = self.flows.entry(id).or_insert_with(FlowState::unknown);
        flow.ctx = Some(ctx);
    }

    fn on_close(&mut self, id: u64) {
        if let Some(flow) = self.flows.get(&id) {
            if flow.mode == FlowMode::HttpMirror {
                self.mirror_fin(id, true);
                self.mirror_fin(id, false);
            }
        }
        if let Some(flow) = self.flows.remove(&id) {
            if let Some(tls) = flow.tls {
                if let Some(local) = tls.local_addr {
                    if let Ok(mut map) = self.overrides.lock() {
                        map.remove(&local);
                    }
                }
                // Dropping `tx` closes the pump channel: the pump thread
                // shuts the loopback socket down and exits.
                drop(tls.tx);
            }
        }
    }

    fn on_stream(&mut self, id: u64, send: bool, payload: Vec<u8>) {
        let (ctx, mode) = match self.flows.get(&id) {
            Some(flow) => (flow.ctx, flow.mode),
            None => {
                // No flow context: safest is transparent pass-through.
                self.re_inject(id, send, &payload);
                return;
            }
        };

        if payload.is_empty() {
            // Zero-length stream event = sender half-closed (EOF).
            match mode {
                FlowMode::HttpMirror => self.mirror_fin(id, send),
                FlowMode::TlsMitm if send => {
                    if let Some(flow) = self.flows.get(&id) {
                        if let Some(tls) = &flow.tls {
                            let _ = tls.tx.send(PumpMsg::Eof);
                        }
                    }
                }
                _ => {}
            }
            return;
        }

        let Some(ctx) = ctx else {
            self.re_inject(id, send, &payload);
            return;
        };

        match ctx.role {
            FlowRole::ServerSide => {
                // Accepted socket on this host (loopback connections): deliver
                // to the local server unless the paired client-side flow is
                // being TLS-MITM'd (then the real local server stays silent).
                if !self.paired_tls_mitm(&ctx) {
                    self.count_packet(&payload);
                    self.re_inject(id, send, &payload);
                }
            }
            FlowRole::ClientSide => {
                let mut mode = mode;
                if mode == FlowMode::Unknown {
                    if send && looks_like_tls(&payload) {
                        if let Some(flow) = self.flows.get_mut(&id) {
                            flow.mode = FlowMode::TlsMitm;
                        }
                        self.count_packet(&payload);
                        self.start_tls(id, ctx, payload);
                        return;
                    }
                    mode = FlowMode::HttpMirror;
                    let process = self.resolver.resolve_pid(ctx.pid);
                    if let Some(flow) = self.flows.get_mut(&id) {
                        flow.mode = mode;
                        flow.mirror = Some(MirrorState {
                            seq_up: CLIENT_ISN.wrapping_add(1),
                            seq_down: SERVER_ISN.wrapping_add(1),
                            opened: false,
                            client_fin: false,
                            server_fin: false,
                            process,
                        });
                    }
                }
                match mode {
                    FlowMode::TlsMitm => {
                        if send {
                            self.count_packet(&payload);
                            if let Some(flow) = self.flows.get(&id) {
                                if let Some(tls) = &flow.tls {
                                    let _ = tls.tx.send(PumpMsg::Data(payload));
                                }
                            }
                        }
                        // type 2 on a MITM'd client flow is the real server's
                        // ciphertext: never forwarded (we are the TLS server).
                    }
                    FlowMode::HttpMirror => {
                        self.count_packet(&payload);
                        self.mirror_open(id);
                        self.mirror_data(id, send, &payload);
                        self.re_inject(id, send, &payload);
                    }
                    _ => {
                        self.count_packet(&payload);
                        self.re_inject(id, send, &payload);
                    }
                }
            }
        }
    }

    fn paired_tls_mitm(&self, server_ctx: &FlowCtx) -> bool {
        self.flows.values().any(|flow| {
            matches!(flow.mode, FlowMode::TlsMitm)
                && flow.ctx.is_some_and(|ctx| {
                    ctx.role == FlowRole::ClientSide
                        && ctx.local == server_ctx.remote
                        && ctx.remote == server_ctx.local
                })
        })
    }

    fn count_packet(&self, payload: &[u8]) {
        self.stats.packets.fetch_add(1, Ordering::Relaxed);
        self.stats
            .bytes
            .fetch_add(payload.len() as u64, Ordering::Relaxed);
    }

    fn re_inject(&self, id: u64, send: bool, payload: &[u8]) {
        let result = if send {
            self.client.inject_send(id, payload)
        } else {
            self.client.inject_recv(id, payload)
        };
        if let Err(e) = result {
            tracing::debug!(flow = id, send, error = %e, "netfilter: re-injection failed");
        }
    }

    fn start_tls(&mut self, id: u64, ctx: FlowCtx, first: Vec<u8>) {
        let stream = match TcpStream::connect_timeout(&self.proxy_listen, Duration::from_secs(3)) {
            Ok(stream) => stream,
            Err(e) => {
                tracing::warn!(
                    flow = id,
                    error = %e,
                    "netfilter: internal MITM listener unreachable; passing TLS through"
                );
                if let Some(flow) = self.flows.get_mut(&id) {
                    flow.mode = FlowMode::PassThrough;
                }
                self.re_inject(id, true, &first);
                return;
            }
        };
        let local_addr = stream.local_addr().ok();
        let process = self.resolver.resolve_pid(ctx.pid);
        if let Some(local) = local_addr {
            if let Ok(mut map) = self.overrides.lock() {
                map.insert(
                    local,
                    MitmPeerOverride {
                        client: NetEndpoint {
                            ip: ctx.local.ip(),
                            port: ctx.local.port(),
                        },
                        server: NetEndpoint {
                            ip: ctx.remote.ip(),
                            port: ctx.remote.port(),
                        },
                        process,
                    },
                );
            }
        }
        let authority = ctx.remote.to_string();
        let connect_head =
            format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").into_bytes();
        let (tx, rx) = mpsc::channel::<PumpMsg>();
        let client = self.client.clone();
        let stop_flag = self.stop_flag.clone();
        let thread = std::thread::Builder::new()
            .name(format!("nf-tls-{id:x}"))
            .spawn(move || tls_pump(id, stream, connect_head, first, rx, client, stop_flag))
            .ok();
        if let Some(flow) = self.flows.get_mut(&id) {
            flow.tls = Some(TlsPumpHandle {
                tx,
                local_addr,
                _thread: thread,
            });
        }
    }

    fn mirror_open(&mut self, id: u64) {
        let (pkt, process) = {
            let Some(flow) = self.flows.get_mut(&id) else {
                return;
            };
            let Some(ctx) = flow.ctx else {
                return;
            };
            let Some(mirror) = flow.mirror.as_mut() else {
                return;
            };
            if mirror.opened {
                return;
            }
            mirror.opened = true;
            (
                build_tcp_packet(ctx.local, ctx.remote, CLIENT_ISN, 0, TCP_SYN, &[]),
                mirror.process.clone(),
            )
        };
        self.ingest_raw(pkt, Direction::Outbound, process);
    }

    fn mirror_data(&mut self, id: u64, send: bool, payload: &[u8]) {
        let (pkt, direction, process) = {
            let Some(flow) = self.flows.get_mut(&id) else {
                return;
            };
            let Some(ctx) = flow.ctx else {
                return;
            };
            let Some(mirror) = flow.mirror.as_mut() else {
                return;
            };
            if !mirror.opened {
                return;
            }
            if send {
                let seq = mirror.seq_up;
                mirror.seq_up = seq.wrapping_add(payload.len() as u32);
                (
                    build_tcp_packet(
                        ctx.local,
                        ctx.remote,
                        seq,
                        mirror.seq_down,
                        TCP_PSH_ACK,
                        payload,
                    ),
                    Direction::Outbound,
                    mirror.process.clone(),
                )
            } else {
                let seq = mirror.seq_down;
                mirror.seq_down = seq.wrapping_add(payload.len() as u32);
                (
                    build_tcp_packet(
                        ctx.remote,
                        ctx.local,
                        seq,
                        mirror.seq_up,
                        TCP_PSH_ACK,
                        payload,
                    ),
                    Direction::Inbound,
                    mirror.process.clone(),
                )
            }
        };
        self.ingest_raw(pkt, direction, process);
    }

    fn mirror_fin(&mut self, id: u64, send: bool) {
        let (pkt, direction, process) = {
            let Some(flow) = self.flows.get_mut(&id) else {
                return;
            };
            let Some(ctx) = flow.ctx else {
                return;
            };
            let Some(mirror) = flow.mirror.as_mut() else {
                return;
            };
            if !mirror.opened {
                return;
            }
            if send {
                if mirror.client_fin {
                    return;
                }
                mirror.client_fin = true;
                (
                    build_tcp_packet(
                        ctx.local,
                        ctx.remote,
                        mirror.seq_up,
                        mirror.seq_down,
                        TCP_FIN_ACK,
                        &[],
                    ),
                    Direction::Outbound,
                    mirror.process.clone(),
                )
            } else {
                if mirror.server_fin {
                    return;
                }
                mirror.server_fin = true;
                (
                    build_tcp_packet(
                        ctx.remote,
                        ctx.local,
                        mirror.seq_down,
                        mirror.seq_up,
                        TCP_FIN_ACK,
                        &[],
                    ),
                    Direction::Inbound,
                    mirror.process.clone(),
                )
            }
        };
        self.ingest_raw(pkt, direction, process);
    }

    fn ingest_raw(&self, data: Vec<u8>, direction: Direction, process: Option<ProcessInfo>) {
        if data.is_empty() {
            return;
        }
        let pkt = RawPacket {
            timestamp_micros: SystemClock.now_micros(),
            direction,
            data,
        };
        let (events, break_point) = {
            let mut slot = self.pipeline_slot.lock().expect("pipeline slot poisoned");
            match slot.pipeline.as_mut() {
                Some(pipeline) => {
                    let events = pipeline.ingest_with_process(&pkt, process);
                    (events, pipeline.take_pause_latch())
                }
                None => (Vec::new(), false),
            }
        };
        for event in events {
            deliver_event(&self.paused, &self.held, &self.event_tx, &self.stats, event);
        }
        if break_point {
            self.paused.store(true, Ordering::Relaxed);
        }
    }

    fn sweep(&mut self) {
        let events = {
            let mut slot = self.pipeline_slot.lock().expect("pipeline slot poisoned");
            match slot.pipeline.as_mut() {
                Some(pipeline) => pipeline.sweep(SystemClock.now_micros()),
                None => Vec::new(),
            }
        };
        for event in events {
            deliver_event(&self.paused, &self.held, &self.event_tx, &self.stats, event);
        }
    }

    fn shutdown(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        for (_, flow) in self.flows.drain() {
            if let Some(tls) = flow.tls {
                if let Some(local) = tls.local_addr {
                    if let Ok(mut map) = self.overrides.lock() {
                        map.remove(&local);
                    }
                }
                drop(tls.tx);
            }
        }
        let events = {
            let mut slot = self.pipeline_slot.lock().expect("pipeline slot poisoned");
            match slot.pipeline.as_mut() {
                Some(pipeline) => pipeline.shutdown(SystemClock.now_micros()),
                None => Vec::new(),
            }
        };
        for event in events {
            deliver_event(&self.paused, &self.held, &self.event_tx, &self.stats, event);
        }
        self.stats.running.store(false, Ordering::Relaxed);
        let _ = self.stop_tx.send(());
    }
}

/// TLS handshake record: content type 0x16 (handshake) + legacy version 0x03xx.
fn looks_like_tls(payload: &[u8]) -> bool {
    payload.first() == Some(&0x16) && (payload.len() == 1 || payload.get(1) == Some(&0x03))
}

/// Per-flow pump thread for TLS interception: forwards app→proxy bytes queued
/// by the capture loop, reads proxy→app bytes and injects them to the app via
/// cmd 2 (stripping the `CONNECT` 200 response first).
fn tls_pump(
    flow_id: u64,
    mut stream: TcpStream,
    connect_head: Vec<u8>,
    first: Vec<u8>,
    rx: Receiver<PumpMsg>,
    client: Arc<NetfilterClient>,
    stop_flag: Arc<AtomicBool>,
) {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_read_timeout(Some(Duration::from_millis(20)));
    if stream.write_all(&connect_head).is_err() || stream.write_all(&first).is_err() {
        return;
    }
    let mut head_done = false;
    let mut head_buf: Vec<u8> = Vec::with_capacity(128);
    let mut buf = [0u8; 16 * 1024];
    let mut eof_sent = false;
    while !stop_flag.load(Ordering::Relaxed) {
        loop {
            match rx.try_recv() {
                Ok(PumpMsg::Data(bytes)) => {
                    if stream.write_all(&bytes).is_err() {
                        return;
                    }
                }
                Ok(PumpMsg::Eof) => {
                    if !eof_sent {
                        let _ = stream.shutdown(std::net::Shutdown::Write);
                        eof_sent = true;
                    }
                }
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    let _ = stream.shutdown(std::net::Shutdown::Both);
                    return;
                }
            }
        }
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let data = &buf[..n];
                if !head_done {
                    head_buf.extend_from_slice(data);
                    if let Some(pos) = find_header_end(&head_buf) {
                        head_done = true;
                        let rest = head_buf[pos + 4..].to_vec();
                        head_buf.clear();
                        if !rest.is_empty() {
                            let _ = client.inject_recv(flow_id, &rest);
                        }
                    } else if head_buf.len() > 8 * 1024 {
                        break;
                    }
                } else {
                    let _ = client.inject_recv(flow_id, data);
                }
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                continue
            }
            Err(_) => break,
        }
    }
    let _ = stream.shutdown(std::net::Shutdown::Both);
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Build an IPv4 or IPv6 TCP packet for the synthetic mirror path.
fn build_tcp_packet(
    src: SocketAddr,
    dst: SocketAddr,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    match (src, dst) {
        (SocketAddr::V4(s), SocketAddr::V4(d)) => flowlens_reassembly::ip::ipv4_tcp_packet(
            *s.ip(),
            *d.ip(),
            s.port(),
            d.port(),
            seq,
            ack,
            flags,
            payload,
        ),
        (SocketAddr::V6(s), SocketAddr::V6(d)) => ipv6_tcp_packet(
            *s.ip(),
            *d.ip(),
            s.port(),
            d.port(),
            seq,
            ack,
            flags,
            payload,
        ),
        _ => Vec::new(),
    }
}

// Raw TCP segment builder: one argument per header field.
#[allow(clippy::too_many_arguments)]
fn ipv6_tcp_packet(
    src: std::net::Ipv6Addr,
    dst: std::net::Ipv6Addr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let tcp_len = 20 + payload.len();
    let mut tcp = Vec::with_capacity(tcp_len);
    tcp.extend_from_slice(&src_port.to_be_bytes());
    tcp.extend_from_slice(&dst_port.to_be_bytes());
    tcp.extend_from_slice(&seq.to_be_bytes());
    tcp.extend_from_slice(&ack.to_be_bytes());
    tcp.push(0x50);
    tcp.push(flags);
    tcp.extend_from_slice(&65535u16.to_be_bytes());
    tcp.extend_from_slice(&[0, 0]);
    tcp.extend_from_slice(&[0, 0]);
    tcp.extend_from_slice(payload);
    let checksum = tcp_checksum_v6(src, dst, &tcp);
    tcp[16..18].copy_from_slice(&checksum.to_be_bytes());

    let mut pkt = Vec::with_capacity(40 + tcp_len);
    pkt.extend_from_slice(&[0x60, 0, 0, 0]);
    pkt.extend_from_slice(&(tcp_len as u16).to_be_bytes());
    pkt.push(6);
    pkt.push(64);
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&dst.octets());
    pkt.extend_from_slice(&tcp);
    pkt
}

fn tcp_checksum_v6(src: std::net::Ipv6Addr, dst: std::net::Ipv6Addr, tcp: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for chunk in src.octets().chunks_exact(2) {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    for chunk in dst.octets().chunks_exact(2) {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    sum += (tcp.len() as u32 >> 16) & 0xffff;
    sum += (tcp.len() as u32) & 0xffff;
    sum += 6;
    let mut i = 0;
    while i + 1 < tcp.len() {
        sum += u16::from_be_bytes([tcp[i], tcp[i + 1]]) as u32;
        i += 2;
    }
    if i < tcp.len() {
        sum += (tcp[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls_record_detection() {
        assert!(looks_like_tls(&[0x16, 0x03, 0x01, 0x02, 0x00]));
        assert!(looks_like_tls(&[0x16, 0x03]));
        assert!(looks_like_tls(&[0x16]));
        assert!(!looks_like_tls(b"GET / HTTP/1.1"));
        assert!(!looks_like_tls(&[0x16, 0x02]));
        assert!(!looks_like_tls(&[]));
    }

    #[test]
    fn header_end_finder() {
        assert_eq!(
            find_header_end(b"HTTP/1.1 200 OK\r\n\r\n\x16\x03"),
            Some(15)
        );
        assert_eq!(find_header_end(b"HTTP/1.1 200 OK\r\n"), None);
    }

    #[test]
    fn ipv6_packet_layout() {
        let src: SocketAddr = "[::1]:12345".parse().unwrap();
        let dst: SocketAddr = "[::1]:443".parse().unwrap();
        let pkt = build_tcp_packet(src, dst, 1001, 5001, TCP_PSH_ACK, b"hi");
        assert_eq!(pkt.len(), 40 + 20 + 2);
        assert_eq!(pkt[0], 0x60);
        assert_eq!(pkt[6], 6);
        assert_eq!(u16::from_be_bytes([pkt[4], pkt[5]]), 22);
        assert_eq!(&pkt[pkt.len() - 2..], b"hi");
    }
}
