//! Replay (plan 鎼?0: 缂傛牞绶?header/body 闁插秴褰傞敍鍫熸煀娴滃濮熼崗?store閿涘鈧焦澹掗柌蹇撴鏉╃喖鍣搁弨淇扁偓?//! Mock閿涘湏utoResponder閿涘婀伴崷鏉跨安缁?.
//!
//! One replay = re-issue the captured request as a fresh HTTP/1.1
//! exchange against the session's server (or a rule-redirected target),
//! parse the response, and produce a **new** `TransactionDetail` marked
//! `replayed_from` 閳?the source row grows a [`ReplayRecord`] either way
//! (鎼?.3 闁插秵鏂侀崢鍡楀蕉). Rule lanes compose: the first matching AutoResponder
//! answers locally instead of touching the network, the first Modify
//! rewrites headers/body, Host/TcpRedirect pick the target.
//!
//! Everything here is blocking I/O on purpose: callers run it inside
//! `spawn_blocking` (the Svc `replay_start` RPC) so the async runtime
//! never stalls on a slow target.

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use flowlens_capture::Clock;
use flowlens_parse::{is_grpc_content_type, split_grpc_path, GrpcParser, HttpParser, Side};
use flowlens_types::detail::{ReplayRecord, TransactionDetail};
use flowlens_types::events::{
    EventDirection, EventMeta, HttpDetail, HttpEvent, NetEndpoint, TrafficEvent,
};
use flowlens_types::status::EngineKind;
use serde::{Deserialize, Serialize};

use crate::http_parser::{split_body, unzip_size};
use crate::rules::{RuleAction, RuleEngine, TxContext};

/// Headers never forwarded verbatim: hop-by-hop or recomputed here.
const STRIP_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "keep-alive",
    "proxy-connection",
];

/// User edits applied on top of the matched Modify rule (rule first,
/// explicit edits win 閳?plan 鎼?0 缂傛牞绶?header/body 闁插秴褰?.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ReplayEdits {
    /// Replace-or-append request headers.
    pub set: Vec<(String, String)>,
    /// Request headers to drop (case-insensitive).
    pub remove: Vec<String>,
    /// Replace the request body entirely.
    pub body: Option<String>,
}

/// What one replay produced. `new_tx` is `None` when the attempt failed
/// (the failure still lands in the source's `replay_history`).
#[derive(Debug)]
pub struct ReplayOutcome {
    pub source_session: u64,
    /// `timestamp_micros` of the source transaction (its id half).
    pub source_timestamp: i64,
    pub new_tx: Option<TransactionDetail>,
    /// The row to publish on the event bus (absent on failure).
    pub event: Option<TrafficEvent>,
    pub record: ReplayRecord,
}

/// Either transport replay speaks: plain TCP or verified TLS (443).
trait ReplayStream: Read + Write {}
impl<T: Read + Write> ReplayStream for T {}

/// Connect to `port` on the first of `ips` that accepts (a name like
/// `localhost` resolves to v4+v6 and only one family may be listening).
fn connect(
    ips: &[std::net::IpAddr],
    port: u16,
    host_for_sni: &str,
    use_tls: bool,
    timeout: Duration,
) -> Result<Box<dyn ReplayStream>, String> {
    let mut last = String::from("no addresses");
    for ip in ips {
        let addr = SocketAddr::new(*ip, port);
        let attempt = if use_tls {
            flowlens_tls::connect_tls(addr, host_for_sni, timeout)
                .map(|s| Box::new(s) as Box<dyn ReplayStream>)
                .map_err(|e| e.to_string())
        } else {
            (|| -> Result<Box<dyn ReplayStream>, String> {
                // Excluded source port (18100-18199): a replay dial to :80
                // must not be redirected back into the MITM listener.
                let sock =
                    flowlens_tls::connect_upstream(addr, timeout).map_err(|e| e.to_string())?;
                sock.set_read_timeout(Some(timeout))
                    .map_err(|e| e.to_string())?;
                sock.set_write_timeout(Some(timeout))
                    .map_err(|e| e.to_string())?;
                Ok(Box::new(sock))
            })()
        };
        match attempt {
            Ok(s) => return Ok(s),
            Err(e) => last = format!("{addr}: {e}"),
        }
    }
    Err(last)
}

/// Headers as they go on the wire: source list minus hop-by-hop, minus
/// the rule's removals, plus the rule's sets, plus computed Host /
/// Content-Length / Connection.
fn build_headers(
    source: &[(String, String)],
    modify_set: &[(String, String)],
    modify_remove: &[String],
    host_value: &str,
    body: Option<&str>,
) -> Vec<(String, String)> {
    let dropped = |name: &str| -> bool {
        let lower = name.to_ascii_lowercase();
        STRIP_HEADERS.contains(&lower.as_str())
            || modify_remove.iter().any(|r| r.eq_ignore_ascii_case(&lower))
    };
    let mut out: Vec<(String, String)> = source
        .iter()
        .filter(|(n, _)| !dropped(n))
        .cloned()
        .collect();
    for (name, value) in modify_set {
        if let Some(slot) = out.iter_mut().find(|(n, _)| n.eq_ignore_ascii_case(name)) {
            slot.1 = value.clone();
        } else {
            out.push((name.clone(), value.clone()));
        }
    }
    out.push(("host".into(), host_value.into()));
    if let Some(body) = body {
        out.push(("content-length".into(), body.len().to_string()));
    }
    if !out
        .iter()
        .any(|(n, _)| n.eq_ignore_ascii_case("connection"))
    {
        out.push(("connection".into(), "close".into()));
    }
    out.push(("x-flowlens-replay".into(), "1".into()));
    out
}

/// Apply a Modify rule's response-header edits: drop the removed names
/// (case-insensitive), then replace-or-append the sets.
fn apply_response_mods(
    source: &[(String, String)],
    set: &[(String, String)],
    remove: &[String],
) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = source
        .iter()
        .filter(|(n, _)| !remove.iter().any(|r| r.eq_ignore_ascii_case(n)))
        .cloned()
        .collect();
    for (name, value) in set {
        if let Some(slot) = out.iter_mut().find(|(n, _)| n.eq_ignore_ascii_case(name)) {
            slot.1 = value.clone();
        } else {
            out.push((name.clone(), value.clone()));
        }
    }
    out
}

fn build_request(
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: Option<&str>,
) -> Vec<u8> {
    let mut out = format!("{method} {path} HTTP/1.1\r\n");
    for (name, value) in headers {
        out.push_str(name);
        out.push_str(": ");
        out.push_str(value);
        out.push_str("\r\n");
    }
    out.push_str("\r\n");
    let mut bytes = out.into_bytes();
    if let Some(body) = body {
        bytes.extend_from_slice(body.as_bytes());
    }
    bytes
}

/// Run one replay. Blocking (connect + read timeouts bound the wait);
/// callers use `spawn_blocking`.
#[allow(clippy::too_many_arguments)]
pub fn replay(
    source: TransactionDetail,
    target: NetEndpoint,
    engine: EngineKind,
    rules: Arc<RuleEngine>,
    edits: Option<ReplayEdits>,
    timeout: Duration,
) -> ReplayOutcome {
    let source_session = source.scalars.connection_id;
    let source_timestamp = source.timestamp_micros;
    let source_id = source.id();
    let started = Instant::now();

    let ctx = TxContext {
        host: source.host.as_deref(),
        method: &source.method,
        path: &source.path,
        status: source.status,
        port: target.port,
        process: None,
        content_type: None,
        ip: if source.scalars.ip_addr.is_empty() {
            None
        } else {
            Some(source.scalars.ip_addr.as_str())
        },
        // The replay lane has no wall-clock duration; size comes from the
        // recorded raw sizes so size-conditioned rules still match.
        duration_micros: None,
        size: source
            .scalars
            .request_raw_size
            .saturating_add(source.scalars.response_raw_size),
    };

    // --- rule lanes (first match in each; they compose) ---------------
    let mock = rules.first_of_kind("mock", &ctx);
    let modify = rules.first_of_kind("modify", &ctx);
    let host_redirect = rules.first_of_kind("host_redirect", &ctx);
    let tcp_redirect = rules.first_of_kind("tcp_redirect", &ctx);

    let edits = edits.unwrap_or_default();
    let mut set: Vec<(String, String)> = match &modify {
        Some(rule) => match &rule.action {
            RuleAction::Modify { set, .. } => set.clone(),
            _ => Vec::new(),
        },
        None => Vec::new(),
    };
    let mut remove: Vec<String> = match &modify {
        Some(rule) => match &rule.action {
            RuleAction::Modify { remove, .. } => remove.clone(),
            _ => Vec::new(),
        },
        None => Vec::new(),
    };
    let response_set: Vec<(String, String)> = match &modify {
        Some(rule) => match &rule.action {
            RuleAction::Modify { response_set, .. } => response_set.clone(),
            _ => Vec::new(),
        },
        None => Vec::new(),
    };
    let response_remove: Vec<String> = match &modify {
        Some(rule) => match &rule.action {
            RuleAction::Modify { response_remove, .. } => response_remove.clone(),
            _ => Vec::new(),
        },
        None => Vec::new(),
    };
    // Explicit RPC edits win over the rule's.
    set.extend(edits.set.iter().cloned());
    remove.extend(edits.remove.iter().cloned());
    let body = edits
        .body
        .clone()
        .or_else(|| match &modify {
            Some(rule) => match &rule.action {
                RuleAction::Modify { body, .. } => body.clone(),
                _ => None,
            },
            None => None,
        })
        .or_else(|| source.request_body.clone());

    // --- target selection (TcpRedirect wins over HostRedirect) --------
    let (ips, port, host_value) = if let Some(rule) = &tcp_redirect {
        match &rule.action {
            RuleAction::TcpRedirect { addr } => {
                let parsed: SocketAddr = match addr.parse() {
                    Ok(a) => a,
                    Err(e) => {
                        return failure(
                            source_session,
                            source_timestamp,
                            engine,
                            format!("tcp_redirect target {addr:?}: {e}"),
                        );
                    }
                };
                rules.count_hit(rule.id);
                (
                    vec![parsed.ip()],
                    parsed.port(),
                    Some(source.host.clone().unwrap_or_else(|| addr.clone())),
                )
            }
            _ => unreachable!("lane filter"),
        }
    } else if let Some(rule) = &host_redirect {
        match &rule.action {
            RuleAction::HostRedirect { host, port } => {
                let port = port.unwrap_or(target.port);
                let ips = match resolve_host(host, port) {
                    Ok(ips) => ips,
                    Err(e) => {
                        return failure(
                            source_session,
                            source_timestamp,
                            engine,
                            format!("host_redirect target {host:?}: {e}"),
                        );
                    }
                };
                rules.count_hit(rule.id);
                let host_value = if port == 80 || port == 443 {
                    host.clone()
                } else {
                    format!("{host}:{port}")
                };
                (ips, port, Some(host_value))
            }
            _ => unreachable!("lane filter"),
        }
    } else {
        (vec![target.ip], target.port, source.host.clone())
    };
    if let Some(rule) = &modify {
        rules.count_hit(rule.id);
    }
    let host_value = host_value.unwrap_or_else(|| target.ip.to_string());
    let headers = build_headers(
        &source.request_headers,
        &set,
        &remove,
        &host_value,
        body.as_deref(),
    );
    let request_bytes = build_request(&source.method, &source.path, &headers, body.as_deref());

    // --- AutoResponder: answer locally, no network ---------------------
    if let Some(rule) = mock {
        let RuleAction::Mock {
            status,
            headers: mock_headers,
            body: mock_body,
        } = &rule.action
        else {
            unreachable!("lane filter");
        };
        rules.count_hit(rule.id);
        let response_headers = flowlens_parse::Headers::from_pairs(mock_headers);
        let header_pairs: Vec<(String, String)> = response_headers
            .iter()
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect();
        let header_pairs = apply_response_mods(&header_pairs, &response_set, &response_remove);
        let now = flowlens_capture::SystemClock.now_micros();
        let outcome = assemble(
            source,
            source_id,
            engine,
            now,
            started.elapsed().as_millis() as u64,
            request_bytes.len() as u64,
            mock_body.len() as u64,
            *status,
            target.port,
            &headers,
            body.as_deref(),
            &header_pairs,
            None,
            mock_body.clone(),
            true,
            vec![],
            false,
        );
        return ReplayOutcome {
            source_session,
            source_timestamp,
            new_tx: Some(outcome.0),
            event: Some(outcome.1),
            record: ReplayRecord {
                timestamp_micros: now,
                status: Some(*status),
                duration_micros: Some(0),
                error: None,
            },
        };
    }

    // --- network replay ------------------------------------------------
    let use_tls = port == 443;
    let sni = source.host.clone().unwrap_or_else(|| target.ip.to_string());

    // HTTP/2 and gRPC sources replay over a fresh h2 exchange with the
    // same edits and rule lanes (P-h2: HTTP/2 修改/重放). A peer that
    // refuses h2 (`NoHttp2`) falls through to the HTTP/1.1 path below;
    // a real h2 failure stops the attempt with its own error.
    let over_h2 = matches!(
        source.protocol,
        flowlens_types::events::HttpProtocol::Http2 | flowlens_types::events::HttpProtocol::Grpc
    );
    if over_h2 {
        let body_bytes = body.as_deref().map(str::as_bytes).unwrap_or(&[]);
        let mut last_err = String::new();
        let mut fell_back = false;
        for ip in &ips {
            let attempt = flowlens_tls::h2_exchange_blocking(
                *ip,
                port,
                &sni,
                use_tls,
                &source.method,
                &source.path,
                &headers,
                (!body_bytes.is_empty()).then_some(body_bytes),
                timeout,
            );
            match attempt {
                Ok(h2) => {
                    let done = started.elapsed();
                    let now = flowlens_capture::SystemClock.now_micros();
                    let record = ReplayRecord {
                        timestamp_micros: now,
                        status: Some(h2.status),
                        duration_micros: Some(done.as_micros() as i64),
                        error: None,
                    };
                    let h2_headers =
                        apply_response_mods(&h2.headers, &response_set, &response_remove);
                    let outcome = assemble(
                        source,
                        source_id,
                        engine,
                        now,
                        done.as_millis() as u64,
                        request_bytes.len() as u64,
                        h2.body.len() as u64,
                        h2.status,
                        port,
                        &headers,
                        body.as_deref(),
                        &h2_headers,
                        None,
                        String::from_utf8_lossy(&h2.body).into_owned(),
                        false,
                        vec![0, 0, done.as_millis() as u64, 0, 0, 0],
                        true,
                    );
                    return ReplayOutcome {
                        source_session,
                        source_timestamp,
                        new_tx: Some(outcome.0),
                        event: Some(outcome.1),
                        record,
                    };
                }
                Err(flowlens_tls::H2Error::NoHttp2) => {
                    fell_back = true;
                    break;
                }
                Err(e) => last_err = e.to_string(),
            }
        }
        if !fell_back {
            return failure(
                source_session,
                source_timestamp,
                engine,
                format!("h2: {last_err}"),
            );
        }
        // fall through: the target only speaks HTTP/1.1
    }

    let mut stream = match connect(&ips, port, &sni, use_tls, timeout) {
        Ok(s) => s,
        Err(e) => {
            return failure(source_session, source_timestamp, engine, e);
        }
    };
    let connected = started.elapsed();

    if let Err(e) = stream.write_all(&request_bytes) {
        return failure(
            source_session,
            source_timestamp,
            engine,
            format!("send: {e}"),
        );
    }
    let _ = stream.flush();
    let sent = started.elapsed();

    // Read until the response parser completes one message (or the
    // socket times out / closes without answering). The parser buffers
    // partial messages itself, so each read feeds it once.
    let mut parser = HttpParser::new_response(Side::B);
    let mut buf = vec![0u8; 16 * 1024];
    let mut received_bytes = 0u64;
    let mut first_byte = None;
    let response = loop {
        match stream.read(&mut buf) {
            Ok(0) => break None, // EOF without a response
            Ok(n) => {
                received_bytes += n as u64;
                first_byte.get_or_insert(started.elapsed());
                if let Ok(msgs) = parser.feed(&buf[..n]) {
                    if let Some(resp) = msgs.into_iter().find_map(|m| match m {
                        flowlens_parse::HttpMessage::Response(r) => Some(r),
                        _ => None,
                    }) {
                        break Some(resp);
                    }
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) =>
            {
                break None; // bounded wait: report as no-response
            }
            Err(e) => {
                return failure(
                    source_session,
                    source_timestamp,
                    engine,
                    format!("recv: {e}"),
                );
            }
        }
    };

    let Some(response) = response else {
        return failure(
            source_session,
            source_timestamp,
            engine,
            "no response (timeout or connection closed)".into(),
        );
    };
    let done = started.elapsed();
    let now = flowlens_capture::SystemClock.now_micros();

    let response_headers: Vec<(String, String)> = response
        .headers
        .iter()
        .map(|(n, v)| (n.to_string(), v.to_string()))
        .collect();
    let response_headers =
        apply_response_mods(&response_headers, &response_set, &response_remove);
    let record = ReplayRecord {
        timestamp_micros: now,
        status: Some(response.status),
        duration_micros: Some(done.as_micros() as i64),
        error: None,
    };
    let outcome = assemble(
        source,
        source_id,
        engine,
        now,
        done.as_millis() as u64,
        request_bytes.len() as u64,
        received_bytes,
        response.status,
        port,
        &headers,
        body.as_deref(),
        &response_headers,
        Some(&response.trailers),
        String::from_utf8_lossy(&response.body).into_owned(),
        false,
        vec![
            connected.as_millis() as u64,
            sent.saturating_sub(connected).as_millis() as u64,
            first_byte
                .map(|t| t.saturating_sub(sent).as_millis() as u64)
                .unwrap_or(0),
            done.saturating_sub(sent).as_millis() as u64,
        ],
        false,
    );
    ReplayOutcome {
        source_session,
        source_timestamp,
        new_tx: Some(outcome.0),
        event: Some(outcome.1),
        record,
    }
}

/// Parse a public transaction id (`{session_id}-{timestamp_micros}`).
pub fn parse_tx_id(id: &str) -> Option<(u64, i64)> {
    let (sid, ts) = id.split_once('-')?;
    Some((sid.parse().ok()?, ts.parse().ok()?))
}

/// DNS for a redirected host: every address the system resolver returns
/// (a name like `localhost` resolves to v4+v6 and only one family may
/// be listening — [`connect`] walks the list).
fn resolve_host(host: &str, port: u16) -> Result<Vec<std::net::IpAddr>, String> {
    use std::net::ToSocketAddrs;
    let addrs = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("resolve: {e}"))?;
    let ips: Vec<std::net::IpAddr> = addrs.map(|a| a.ip()).collect();
    if ips.is_empty() {
        return Err("no addresses".into());
    }
    Ok(ips)
}

/// Build the stored transaction + the bus event from a finished attempt.
/// `timings4` = [connect, send, wait, receive] (mock passes zeros).
/// `over_h2` marks exchanges that ran over HTTP/2 (status line, wire
/// version and the stored protocol follow it).
#[allow(clippy::too_many_arguments)]
fn assemble(
    source: TransactionDetail,
    source_id: String,
    engine: EngineKind,
    now: i64,
    total_ms: u64,
    request_raw: u64,
    response_raw: u64,
    status: u16,
    port: u16,
    request_headers: &[(String, String)],
    request_body_sent: Option<&str>,
    response_headers: &[(String, String)],
    response_trailers: Option<&flowlens_parse::Headers>,
    response_body: String,
    mocked: bool,
    timings4: Vec<u64>,
    over_h2: bool,
) -> (TransactionDetail, TrafficEvent) {
    let mut scalars = source.scalars.clone();
    // Replay re-issues the request without the target's reason phrase,
    // so the status line is rebuilt from the status code alone.
    scalars.status_line = if over_h2 {
        format!("HTTP/2 {status}")
    } else {
        format!("HTTP/1.1 {status}")
    };
    scalars.request_raw_size = request_raw;
    scalars.response_raw_size = response_raw;
    let req_h = flowlens_parse::Headers::from_pairs(request_headers);
    let resp_h = flowlens_parse::Headers::from_pairs(response_headers);
    scalars.request_unzip_size = unzip_size(
        &req_h,
        source
            .request_body
            .as_ref()
            .map(|b| b.len() as u64)
            .unwrap_or(0),
    );
    scalars.response_unzip_size = unzip_size(&resp_h, response_body.len() as u64);
    let t = |i: usize| timings4.get(i).copied().unwrap_or(0);
    scalars.timings = format!("0:0:{}:{}:{}:{}", t(0), t(1), t(2), t(3));
    scalars.protocol_version = if over_h2 { 20 } else { 11 };
    scalars.stream_id = 0;
    // gRPC facts recompute from the new bodies; static fields persist.
    let resp_ct = resp_h.get("content-type").cloned().unwrap_or_default();
    if is_grpc_content_type(&resp_ct) || scalars.is_grpc {
        scalars.is_grpc = true;
        let (service, method) = split_grpc_path(&source.path);
        scalars.grpc_service = service.or_else(|| scalars.grpc_service.clone());
        scalars.grpc_method = method.or_else(|| scalars.grpc_method.clone());
        // Count messages and collect gRPC-Web trailer frames (flag
        // bit7) from both bodies before picking status fields: over
        // HTTP/1.1 grpc-status lives in that trailer, not a header.
        let mut req_gp = GrpcParser::new();
        let req_count = req_gp
            .feed(source.request_body.as_deref().unwrap_or("").as_bytes())
            .map(|m| m.len() as u32)
            .unwrap_or(0);
        let mut resp_gp = GrpcParser::new();
        let resp_count = resp_gp
            .feed(response_body.as_bytes())
            .map(|m| m.len() as u32)
            .unwrap_or(0);
        let web_trailers = resp_gp.take_trailers();
        let pick = |name: &str| -> Option<String> {
            response_trailers
                .and_then(|t| t.get(name).cloned())
                .or_else(|| resp_h.get(name).cloned())
                .or_else(|| {
                    web_trailers
                        .iter()
                        .find(|(k, _)| k == name)
                        .map(|(_, v)| v.clone())
                })
        };
        scalars.grpc_status = pick("grpc-status").or_else(|| scalars.grpc_status.clone());
        scalars.grpc_message = pick("grpc-message").or_else(|| scalars.grpc_message.clone());
        scalars.request_message_count = req_count;
        scalars.response_message_count = resp_count;
    }

    let (request_body, request_body_ref, request_truncated) =
        split_body(request_body_sent.unwrap_or("").as_bytes(), None);
    let (resp_body, resp_body_ref, response_truncated) = split_body(response_body.as_bytes(), None);

    let detail = HttpDetail {
        request_headers: request_headers.to_vec(),
        response_headers: response_headers.to_vec(),
        request_body,
        response_body: resp_body,
        request_body_ref,
        response_body_ref: resp_body_ref,
        request_truncated,
        response_truncated,
        hdp: None,
    };

    let tx = TransactionDetail {
        scalars: scalars.clone(),
        timestamp_micros: now,
        method: source.method.clone(),
        path: source.path.clone(),
        host: source.host.clone(),
        status: Some(status),
        protocol: if over_h2 {
            flowlens_types::events::HttpProtocol::Http2
        } else {
            flowlens_types::events::HttpProtocol::Http1
        },
        request_headers: request_headers.to_vec(),
        response_headers: response_headers.to_vec(),
        request_body: request_body_sent.map(str::to_string),
        response_body: Some(response_body.clone()),
        request_body_ref: None,
        response_body_ref: None,
        request_truncated,
        response_truncated,
        replay_history: Vec::new(),
        replayed_from: Some(source_id.clone()),
        port,
    };

    let mut meta = EventMeta::new(Some(scalars.connection_id), now, EventDirection::Inbound);
    meta.process = None; // filled by the pipeline from the session table
    let event = TrafficEvent::Http(Box::new(HttpEvent {
        meta,
        host: source.host.clone(),
        method: source.method.clone(),
        path: source.path.clone(),
        status: Some(status),
        content_type: resp_h.get("content-type").cloned(),
        request_bytes: request_raw,
        response_bytes: response_raw,
        duration_micros: Some(total_ms.saturating_mul(1000) as i64),
        detail: Some(detail),
        protocol: flowlens_types::events::HttpProtocol::Http1,
        stream_id: None,
        tx: Some(scalars),
        replayed_from: Some(source_id),
        mocked,
        engine,
    }));
    (tx, event)
}

/// A failed attempt: the record still lands in the source's history.
fn failure(
    source_session: u64,
    source_timestamp: i64,
    _engine: EngineKind,
    error: String,
) -> ReplayOutcome {
    ReplayOutcome {
        source_session,
        source_timestamp,
        new_tx: None,
        event: None,
        record: ReplayRecord {
            timestamp_micros: flowlens_capture::SystemClock.now_micros(),
            status: None,
            duration_micros: None,
            error: Some(error),
        },
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::{Condition, Rule, RuleAction, RuleEngine};
    use flowlens_types::events::{HttpProtocol, NetEndpoint};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    fn source_tx(host: &str, path: &str) -> TransactionDetail {
        TransactionDetail {
            scalars: flowlens_types::events::TxScalars {
                status_line: "HTTP/1.1 200 OK".into(),
                ip_addr: "127.0.0.1".into(),
                connection_id: 7,
                timings: "0:0:1:2:3:4".into(),
                ..flowlens_types::events::TxScalars::default()
            },
            timestamp_micros: 1_000,
            method: "GET".into(),
            path: path.into(),
            host: Some(host.into()),
            status: Some(200),
            protocol: HttpProtocol::Http1,
            request_headers: vec![
                ("host".into(), host.into()),
                ("user-agent".into(), "flowlens-test".into()),
                ("content-length".into(), "0".into()),
            ],
            response_headers: Vec::new(),
            request_body: None,
            response_body: None,
            request_body_ref: None,
            response_body_ref: None,
            request_truncated: false,
            response_truncated: false,
            replay_history: Vec::new(),
            replayed_from: None,
            port: 80,
        }
    }

    /// One-shot TCP echo: accepts, reads the request head+body, records
    /// it, replies with a fixed200, closes.
    fn one_shot_server(
        response: &'static str,
        seen: Arc<Mutex<Vec<u8>>>,
    ) -> (SocketAddr, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let handle = std::thread::spawn(move || {
            if let Ok((mut sock, _)) = listener.accept() {
                use std::io::Read;
                let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = vec![0u8; 8192];
                let mut req = Vec::new();
                // Read until the header terminator (+ declared body).
                loop {
                    match sock.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            req.extend_from_slice(&buf[..n]);
                            if let Some(p) = req.windows(4).position(|w| w == b"\r\n\r\n") {
                                let head =
                                    String::from_utf8_lossy(&req[..p + 4]).to_ascii_lowercase();
                                if let Some(pos) = head.find("content-length:") {
                                    let rest = &head[pos + 15..];
                                    let cl: usize = rest
                                        .trim_start()
                                        .split("\r\n")
                                        .next()
                                        .and_then(|v| v.trim().parse().ok())
                                        .unwrap_or(0);
                                    if req.len() >= p + 4 + cl {
                                        break;
                                    }
                                } else {
                                    break; // no body
                                }
                            }
                        }
                        Err(_) => break,
                    }
                }
                *seen.lock().expect("seen") = req;
                use std::io::Write;
                let _ = sock.write_all(response.as_bytes());
                let _ = sock.shutdown(std::net::Shutdown::Both);
            }
        });
        (addr, handle)
    }

    fn endpoint(addr: SocketAddr) -> NetEndpoint {
        NetEndpoint {
            ip: addr.ip(),
            port: addr.port(),
        }
    }

    #[test]
    fn replay_roundtrip_modify_and_tcp_redirect_into_store() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (addr, handle) = one_shot_server(
            "HTTP/1.1 200 OK\r\nContent-Length:4\r\n\r\npong",
            Arc::clone(&seen),
        );
        let _ = handle;

        let rules = Arc::new(RuleEngine::new());
        rules.add(Rule::new(
            "mark-replay",
            RuleAction::Modify {
                set: vec![("x-mod".into(), "yes".into())],
                remove: vec![],
                body: None,
                response_set: vec![],
                response_remove: vec![],
            },
        ));
        rules.add(Rule::new(
            "redirect-loopback",
            RuleAction::TcpRedirect {
                addr: addr.to_string(),
            },
        ));

        // Source points at a DEAD target: only the redirect can connect.
        let source = source_tx("dead.test", "/r");
        let outcome = replay(
            source,
            endpoint("127.0.0.1:1".parse().unwrap()),
            EngineKind::Mock,
            Arc::clone(&rules),
            None,
            Duration::from_secs(3),
        );
        let err = outcome.record.error.clone();
        let tx = outcome
            .new_tx
            .unwrap_or_else(|| panic!("replay failed: {err:?}"));
        assert_eq!(tx.status, Some(200));
        assert_eq!(tx.response_body.as_deref(), Some("pong"));
        assert_eq!(
            tx.replayed_from.as_deref(),
            Some("7-1000"),
            "source id recorded"
        );
        assert_eq!(outcome.record.status, Some(200));
        assert!(outcome.record.error.is_none());
        assert!(outcome.event.is_some());

        // The wire request carried the modifier + provenance header.
        let wire = seen.lock().expect("seen").clone();
        let wire_text = String::from_utf8_lossy(&wire).to_ascii_lowercase();
        assert!(wire_text.contains("x-mod: yes"), "{wire_text}");
        assert!(
            wire_text.contains("x-flowlens-replay: 1"),
            "provenance header present"
        );
        assert!(wire_text.contains("get /r http/1.1"), "{wire_text}");
        assert!(
            !wire_text.contains("content-length:"),
            "stripped then recomputed only with a body"
        );

        // Redirect hit the rule's lane counter; modify too.
        let hits: std::collections::HashMap<u64, u64> = rules.hits().into_iter().collect();
        assert_eq!(hits.values().sum::<u64>(), 2, "both lanes counted once");
    }

    #[test]
    fn host_redirect_rewrites_the_host_header_and_resolves() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (addr, handle) = one_shot_server(
            "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n",
            Arc::clone(&seen),
        );
        let _ = handle;

        let rules = Arc::new(RuleEngine::new());
        rules.add(Rule::new(
            "to-localhost",
            RuleAction::HostRedirect {
                host: "localhost".into(),
                port: Some(addr.port()),
            },
        ));
        let source = source_tx("original.test", "/");
        let outcome = replay(
            source,
            endpoint("127.0.0.1:9".parse().unwrap()), // dead fallback
            EngineKind::Mock,
            Arc::clone(&rules),
            None,
            Duration::from_secs(3),
        );
        let tx = outcome.new_tx.expect("redirect connected");
        assert_eq!(tx.status, Some(204));
        let wire = String::from_utf8_lossy(&seen.lock().expect("seen")).to_ascii_lowercase();
        assert!(
            wire.contains(&format!("host: localhost:{}", addr.port())),
            "redirected host header: {wire}"
        );
    }

    #[test]
    fn auto_responder_answers_locally_without_touching_the_network() {
        let rules = Arc::new(RuleEngine::new());
        rules.add(
            Rule::new(
                "mock-api",
                RuleAction::Mock {
                    status: 503,
                    headers: vec![("content-type".into(), "application/json".into())],
                    body: "{\"mocked\":true}".into(),
                },
            )
            .with_condition(Condition {
                path_contains: Some("/api".into()),
                ..Default::default()
            }),
        );
        // Dead target on purpose: a local answer must not connect.
        let source = source_tx("svc.test", "/api/users");
        let outcome = replay(
            source,
            endpoint("127.0.0.1:1".parse().unwrap()),
            EngineKind::Mock,
            Arc::clone(&rules),
            None,
            Duration::from_millis(200),
        );
        let tx = outcome.new_tx.expect("mock answered");
        assert_eq!(tx.status, Some(503));
        assert_eq!(tx.response_body.as_deref(), Some("{\"mocked\":true}"));
        let event = outcome.event.expect("event");
        let TrafficEvent::Http(h) = event else {
            panic!("http event");
        };
        assert!(h.mocked, "mocked flag rides the event");
        assert_eq!(h.content_type.as_deref(), Some("application/json"));
        assert_eq!(outcome.record.status, Some(503));
        assert!(outcome.record.error.is_none());
        // A non-matching path still goes to the network (and fails there).
        let source = source_tx("svc.test", "/other");
        let outcome = replay(
            source,
            endpoint("127.0.0.1:1".parse().unwrap()),
            EngineKind::Mock,
            Arc::clone(&rules),
            None,
            Duration::from_millis(200),
        );
        assert!(outcome.new_tx.is_none(), "no mock: network attempted");
        assert!(outcome.record.error.is_some());
    }

    #[test]
    fn rpc_edits_override_and_remove_headers() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (addr, handle) = one_shot_server(
            "HTTP/1.1 200 OK\r\nContent-Length:2\r\n\r\nok",
            Arc::clone(&seen),
        );
        let _ = handle;
        let rules = Arc::new(RuleEngine::new());
        rules.add(Rule::new(
            "rule-set",
            RuleAction::Modify {
                set: vec![("x-mod".into(), "from-rule".into())],
                remove: vec!["user-agent".into()],
                body: None,
                response_set: vec![],
                response_remove: vec![],
            },
        ));
        let source = source_tx("edit.test", "/e");
        let outcome = replay(
            source,
            endpoint(addr),
            EngineKind::Mock,
            Arc::clone(&rules),
            Some(ReplayEdits {
                set: vec![("x-mod".into(), "from-rpc".into())],
                remove: vec![],
                body: Some("payload".into()),
            }),
            Duration::from_secs(3),
        );
        outcome.new_tx.expect("replay ok");
        let wire = String::from_utf8_lossy(&seen.lock().expect("seen")).to_ascii_lowercase();
        assert!(wire.contains("x-mod: from-rpc"), "rpc edit wins: {wire}");
        assert!(!wire.contains("from-rule"), "rule value replaced: {wire}");
        assert!(
            !wire.contains("user-agent:"),
            "rule removal applied: {wire}"
        );
        assert!(
            wire.contains("content-length: 7"),
            "body length recomputed: {wire}"
        );
        assert!(wire.ends_with("payload"), "edited body sent: {wire:?}");
    }

    #[test]
    fn modify_rule_applies_response_header_set_and_remove() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (addr, handle) = one_shot_server(
            "HTTP/1.1 200 OK\r\nContent-Length:2\r\nX-Old: old\r\nX-Del: gone\r\n\r\nok",
            Arc::clone(&seen),
        );
        let _ = handle;
        let rules = Arc::new(RuleEngine::new());
        rules.add(Rule::new(
            "modify-response",
            RuleAction::Modify {
                set: vec![],
                remove: vec![],
                body: None,
                response_set: vec![
                    ("x-old".into(), "new".into()),
                    ("x-added".into(), "yes".into()),
                ],
                response_remove: vec!["X-DEL".into()],
            },
        ));
        let source = source_tx("resp.test", "/r");
        let outcome = replay(
            source,
            endpoint(addr),
            EngineKind::Mock,
            Arc::clone(&rules),
            None,
            Duration::from_secs(3),
        );
        let tx = outcome.new_tx.expect("replay ok");
        let header = |name: &str| -> Option<String> {
            tx.response_headers
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.clone())
        };
        assert_eq!(header("x-old").as_deref(), Some("new"), "existing replaced");
        assert_eq!(header("x-added").as_deref(), Some("yes"), "missing appended");
        assert_eq!(header("x-del"), None, "removed case-insensitively");
        assert_eq!(header("content-length").as_deref(), Some("2"));
    }

    #[test]
    fn mock_responder_applies_response_header_mods() {
        let rules = Arc::new(RuleEngine::new());
        rules.add(Rule::new(
            "mock-cors",
            RuleAction::Mock {
                status: 200,
                headers: vec![
                    ("content-type".into(), "text/plain".into()),
                    ("x-drop".into(), "bye".into()),
                ],
                body: "ok".into(),
            },
        ));
        rules.add(Rule::new(
            "modify-mock-response",
            RuleAction::Modify {
                set: vec![],
                remove: vec![],
                body: None,
                response_set: vec![
                    ("content-type".into(), "application/json".into()),
                    ("x-mock-mod".into(), "yes".into()),
                ],
                response_remove: vec!["x-drop".into()],
            },
        ));
        let source = source_tx("mock.test", "/api");
        let outcome = replay(
            source,
            endpoint("127.0.0.1:1".parse().unwrap()),
            EngineKind::Mock,
            Arc::clone(&rules),
            None,
            Duration::from_millis(200),
        );
        let tx = outcome.new_tx.expect("mock answered");
        let header = |name: &str| -> Option<String> {
            tx.response_headers
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.clone())
        };
        assert_eq!(
            header("content-type").as_deref(),
            Some("application/json"),
            "mock content-type replaced"
        );
        assert_eq!(header("x-mock-mod").as_deref(), Some("yes"));
        assert_eq!(header("x-drop"), None);
    }

    #[test]
    fn connection_failure_is_recorded_not_raised() {
        let rules = Arc::new(RuleEngine::new());
        let source = source_tx("gone.test", "/");
        let outcome = replay(
            source,
            endpoint("127.0.0.1:1".parse().unwrap()),
            EngineKind::Mock,
            Arc::clone(&rules),
            None,
            Duration::from_millis(500),
        );
        assert!(outcome.new_tx.is_none());
        assert!(outcome.event.is_none());
        let err = outcome.record.error.expect("error recorded");
        assert!(!err.is_empty());
        assert_eq!(outcome.record.status, None);
    }

    #[test]
    fn tx_id_roundtrips() {
        assert_eq!(parse_tx_id("12-345678"), Some((12, 345678)));
        assert_eq!(parse_tx_id("bad"), None);
        assert_eq!(parse_tx_id("x-y-z"), None);
        assert_eq!(source_tx("h", "/").id(), "7-1000");
    }

    /// One-shot h2 (prior-knowledge) server on its own thread/runtime:
    /// records `METHOD path` + headers + body, answers a fixed 200.
    fn one_shot_h2_server(seen: Arc<Mutex<Vec<u8>>>) -> (SocketAddr, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind h2");
        // tokio::from_std requires a non-blocking listener (its contract;
        // a blocking one stalls the runtime's accept loop).
        listener.set_nonblocking(true).expect("nonblocking");
        let addr = listener.local_addr().expect("addr");
        let handle = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime");
            rt.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).expect("std->tokio");
                let (tcp, _) = listener.accept().await.expect("accept");
                let mut conn = h2::server::handshake(tcp).await.expect("h2 handshake");
                if let Some(Ok((req, mut respond))) = conn.accept().await {
                    let (parts, mut body) = req.into_parts();
                    let mut req_body = Vec::new();
                    std::future::poll_fn(|cx| loop {
                        match body.poll_data(cx) {
                            std::task::Poll::Ready(Some(Ok(chunk))) => {
                                req_body.extend_from_slice(&chunk)
                            }
                            std::task::Poll::Ready(Some(Err(_))) => {
                                return std::task::Poll::Ready(())
                            }
                            std::task::Poll::Ready(None) => return std::task::Poll::Ready(()),
                            std::task::Poll::Pending => return std::task::Poll::Pending,
                        }
                    })
                    .await;
                    let mut wire = format!("{} {}", parts.method, parts.uri).into_bytes();
                    for (k, v) in &parts.headers {
                        wire.extend_from_slice(
                            format!("\n{k}: {}", v.to_str().unwrap_or("?")).as_bytes(),
                        );
                    }
                    wire.extend_from_slice(b"\n");
                    wire.extend_from_slice(&req_body);
                    *seen.lock().expect("seen") = wire;

                    let resp = http::Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .body(())
                        .expect("response");
                    let mut stream = respond.send_response(resp, false).expect("send head");
                    stream
                        .send_data(bytes::Bytes::from_static(br#"{"ok":true}"#), true)
                        .expect("send body");
                }
                while conn.accept().await.is_some() {}
            });
        });
        (addr, handle)
    }

    #[test]
    fn h2_source_replays_over_h2_with_edits() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (addr, handle) = one_shot_h2_server(Arc::clone(&seen));

        let rules = Arc::new(RuleEngine::new());
        rules.add(Rule::new(
            "mark-h2",
            RuleAction::Modify {
                set: vec![("x-mod".into(), "h2yes".into())],
                remove: vec![],
                body: None,
                response_set: vec![],
                response_remove: vec![],
            },
        ));

        let mut source = source_tx("api.example.com", "/v1/h2");
        source.protocol = HttpProtocol::Http2; // the P-h2 trigger
        source.request_body = Some(r#"{"q":1}"#.into()); // rides DATA frames
        let outcome = replay(
            source,
            endpoint(addr),
            EngineKind::Mock,
            Arc::clone(&rules),
            Some(ReplayEdits {
                set: vec![("x-edit".into(), "explicit".into())],
                ..Default::default()
            }),
            Duration::from_secs(5),
        );
        let _ = handle;
        let err = outcome.record.error.clone();
        let tx = outcome
            .new_tx
            .unwrap_or_else(|| panic!("h2 replay failed: {err:?}"));

        // The stored transaction says HTTP/2 end to end.
        assert_eq!(tx.protocol, HttpProtocol::Http2);
        assert_eq!(tx.scalars.protocol_version, 20);
        assert_eq!(tx.scalars.status_line, "HTTP/2 200");
        assert_eq!(tx.status, Some(200));
        assert_eq!(tx.response_body.as_deref(), Some(r#"{"ok":true}"#));
        assert_eq!(outcome.record.status, Some(200));

        // Rule edits AND explicit edits both rode the h2 HEADERS.
        let wire = String::from_utf8_lossy(&seen.lock().expect("seen")).to_ascii_lowercase();
        assert!(wire.starts_with("get /v1/h2"), "{wire}");
        assert!(wire.contains("x-mod: h2yes"), "{wire}");
        assert!(wire.contains("x-edit: explicit"), "{wire}");
        assert!(wire.contains("x-flowlens-replay: 1"), "{wire}");
        // h2 forbids connection-specific headers: stripped, not failed.
        assert!(!wire.contains("connection: close"), "{wire}");
        assert!(
            wire.ends_with(r#"{"q":1}"#),
            "request body rode data frames: {wire}"
        );
    }

    #[test]
    fn h2_source_falls_back_to_h1_when_peer_is_h1_only() {
        // The first connection is the h2 probe (answered with h1 bytes so
        // the client reports NoHttp2); the server must stay alive to
        // serve the fallback exchange on the second connection.
        let seen = Arc::new(Mutex::new(Vec::new()));
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let serve = Arc::clone(&seen);
        let handle = std::thread::spawn(move || {
            use std::io::{Read, Write};
            let mut buf = vec![0u8; 8192];
            for _ in 0..4 {
                let Ok((mut sock, _)) = listener.accept() else {
                    break;
                };
                let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
                let mut req = Vec::new();
                loop {
                    match sock.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            req.extend_from_slice(&buf[..n]);
                            if req.windows(4).any(|w| w == b"\r\n\r\n") {
                                break; // head complete (no body expected)
                            }
                        }
                        Err(_) => break,
                    }
                }
                let head = String::from_utf8_lossy(&req).to_ascii_lowercase();
                let is_probe = head.starts_with("pri ");
                if !is_probe {
                    *serve.lock().expect("seen") = req;
                    let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length:4\r\n\r\npong");
                    let _ = sock.shutdown(std::net::Shutdown::Both);
                    break;
                }
                // Probe: answer with h1 bytes (that is what makes the
                // client fall back) and wait for the real request.
                let _ = sock.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n");
                let _ = sock.shutdown(std::net::Shutdown::Both);
            }
        });
        let _ = handle;

        let mut source = source_tx("legacy.test", "/old");
        source.protocol = HttpProtocol::Http2;
        let outcome = replay(
            source,
            endpoint(addr),
            EngineKind::Mock,
            Arc::new(RuleEngine::new()),
            None,
            Duration::from_secs(5),
        );
        let err = outcome.record.error.clone();
        let tx = outcome
            .new_tx
            .unwrap_or_else(|| panic!("fallback replay failed: {err:?}"));

        // The h1 fallback completed and stored the exchange as h1.
        assert_eq!(tx.status, Some(200));
        assert_eq!(tx.response_body.as_deref(), Some("pong"));
        assert_eq!(tx.protocol, HttpProtocol::Http1);
        assert_eq!(tx.scalars.protocol_version, 11);
        let wire = String::from_utf8_lossy(&seen.lock().expect("seen")).to_ascii_lowercase();
        assert!(wire.contains("get /old http/1.1"), "{wire}");
    }
}
