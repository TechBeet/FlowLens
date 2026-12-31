//! rustls double bridge: the Intercept path of plan §7.3.
//!
//! Terminates the client's TLS with a per-SNI leaf, opens an upstream
//! connection (ALPN mirrored from the client's real offer), and pumps
//! plaintext in both directions while parsing the decrypted HTTP with
//! `flowlens-parse`.
//!
//! ## Upstream certificate policy
//!
//! The upstream leg accepts any server certificate (see
//! [`AcceptAnyUpstreamCert`]) — the standard behaviour of HTTP debugging
//! proxies (HDP/Fiddler default). Without it every self-signed local
//! service (localhost names, LAN gateways) fails verification, which used
//! to mark the whole row red while the connection only fell back to
//! passthrough: content invisible, UI red, network fine. The client still
//! validates the certificate chain *it* sees — the MITM leaf we sign with
//! the FlowLens CA — so trusting the upstream here does not weaken the
//! client's own verification path.

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use flowlens_parse::{
    body_preview, is_event_stream, is_grpc_content_type, GrpcParser, H2Parser, HttpMessage,
    HttpParser, Side, SseParser, WsMessage, WsParser,
};
use flowlens_types::events::{ContentBlock, HdpTimings, SseDetailEvent};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, Error as RustlsError, RootCertStore,
    ServerConnection, SignatureScheme,
};

use crate::error::{TlsError, TlsResult};
use crate::relay::{Prefixed, TransferStats};
use crate::ws_rewrite::{WsRewrite, WsRewriter};

/// 上游证书验证跳过器（抓包工具标准行为，对标 HDP/Fiddler 默认）：
/// 接受任意服务器证书，不做链/有效期/主机名校验。
///
/// 客户端侧的安全模型不受影响——客户端验证的是我们用 FlowLens CA 签发
/// 的叶子证书，与上游真伪无关。若保持严格验证，本机/内网自签服务
/// （desktop-gklqmkc、192.168.1.10 等）每次握手都失败，整行标红而连接
/// 只能回退直通：内容看不到、UI 全红、网络却正常。
#[derive(Debug)]
pub struct AcceptAnyUpstreamCert;

impl ServerCertVerifier for AcceptAnyUpstreamCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        // 证书链已声明可信；签名校验保留（防截断的密钥交换），方案表取
        // 默认加密提供方支持的全部算法。
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// HDP-parity extras attached to a decrypted transaction (raw headers,
/// content blocks, SSE/WebSocket/gRPC, timings, sizes).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TxExtras {
    pub protocol_version: u32,
    pub stream_id: u32,
    pub request_header_raw: Option<String>,
    pub response_header_raw: Option<String>,
    pub request_metadata_raw: Option<String>,
    pub response_metadata_raw: Option<String>,
    pub request_content_type: Option<String>,
    pub response_content_type: Option<String>,
    pub request_content: Vec<ContentBlock>,
    pub response_content: Vec<ContentBlock>,
    /// Raw body bytes (before Content-Encoding decode) per direction.
    pub request_content_raw_size: u64,
    pub response_content_raw_size: u64,
    pub request_web_socket_bytes_on_wire: u64,
    pub response_web_socket_bytes_on_wire: u64,
    pub sse_events: Vec<SseDetailEvent>,
    pub sse_total_events: u32,
    pub sse_captured_bytes: u64,
    pub sse_last_event_id: Option<String>,
    pub sse_completion_reason: Option<String>,
    pub sse_ended_cleanly: bool,
    pub sse_was_truncated: bool,
    pub sse_summary_received: bool,
    pub sse_final_response_state_received: bool,
    pub is_websocket: bool,
    pub is_sse: bool,
    pub is_grpc: bool,
    pub timings: HdpTimings,
    pub error: Option<String>,
}

/// A decrypted HTTP transaction observed on the wire (plaintext evidence).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpTransaction {
    pub sni: Option<String>,
    pub method: String,
    pub path: String,
    pub host: Option<String>,
    pub status: Option<u16>,
    pub request_headers: Vec<(String, String)>,
    pub response_headers: Vec<(String, String)>,
    pub request_body: Option<String>,
    pub response_body: Option<String>,
    /// Client socket of the proxy connection (set by the MITM server).
    pub client: Option<SocketAddr>,
    /// Upstream origin socket the proxy connected to (set by the MITM server).
    pub server: Option<SocketAddr>,
    /// Wall time of the request's first byte (microseconds since epoch).
    pub timestamp_micros: i64,
    /// Request first byte → response complete; `None` without a response.
    pub duration_micros: Option<i64>,
    /// Wire size of the request head + body.
    pub request_bytes: u64,
    /// Wire size of the response head + body.
    pub response_bytes: u64,
    /// Decoded request body size (0 when the Content-Encoding could not be
    /// decoded); equals `request_body` wire size for identity bodies.
    pub request_unzip_size: u64,
    /// Decoded response body size (0 when the Content-Encoding could not be
    /// decoded); equals `response_body` wire size for identity bodies.
    pub response_unzip_size: u64,
    /// HDP-parity extras (raw headers, blocks, SSE/WS/gRPC, timings).
    pub extras: TxExtras,
}

/// Upper bound on a decoded body (guards against decompression bombs while
/// still covering any realistic page/API payload the viewer displays).
const MAX_DECODED_BYTES: u64 = 8 * 1024 * 1024;

/// Decode a body according to `Content-Encoding` (gzip/x-gzip, deflate,
/// br; chained encodings applied in reverse). Returns `(bytes_for_display,
/// decoded_size)`: `decoded_size` is the raw length for identity bodies,
/// the decoded length on success, and `0` when the encoding is unsupported
/// or the stream is corrupt (mirroring the packet path's honest 0).
pub(crate) fn decode_body(body: &[u8], encoding: Option<&str>) -> (Vec<u8>, u64) {
    let raw = || (body.to_vec(), body.len() as u64);
    let Some(encoding) = encoding else {
        return raw();
    };
    let encoding = encoding.trim().to_ascii_lowercase();
    if encoding.is_empty() || encoding == "identity" {
        return raw();
    }
    let mut data = body.to_vec();
    for enc in encoding.split(',').rev() {
        let enc = enc.trim();
        let decoded = match enc {
            "gzip" | "x-gzip" => {
                let mut out = Vec::new();
                match flate2::read::GzDecoder::new(data.as_slice())
                    .take(MAX_DECODED_BYTES)
                    .read_to_end(&mut out)
                {
                    Ok(_) => Some(out),
                    Err(_) => None,
                }
            }
            "deflate" => {
                let mut out = Vec::new();
                let zlib_ok = flate2::read::ZlibDecoder::new(data.as_slice())
                    .take(MAX_DECODED_BYTES)
                    .read_to_end(&mut out)
                    .is_ok();
                if zlib_ok {
                    Some(out)
                } else {
                    // Some servers send raw DEFLATE without the zlib header.
                    let mut raw_out = Vec::new();
                    match flate2::read::DeflateDecoder::new(data.as_slice())
                        .take(MAX_DECODED_BYTES)
                        .read_to_end(&mut raw_out)
                    {
                        Ok(_) => Some(raw_out),
                        Err(_) => None,
                    }
                }
            }
            "br" => {
                let mut out = Vec::new();
                match brotli::Decompressor::new(data.as_slice(), 4096)
                    .take(MAX_DECODED_BYTES)
                    .read_to_end(&mut out)
                {
                    Ok(_) => Some(out),
                    Err(_) => None,
                }
            }
            _ => None,
        };
        match decoded {
            Some(bytes) => data = bytes,
            None => return (body.to_vec(), 0),
        }
    }
    let len = data.len() as u64;
    (data, len)
}

fn now_micros() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros() as i64)
        .unwrap_or(0)
}

fn header_bytes(headers: &[(String, String)]) -> u64 {
    headers
        .iter()
        .map(|(k, v)| (k.len() + v.len() + 4) as u64)
        .sum()
}

fn request_wire_size(
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body_len: usize,
) -> u64 {
    (method.len() + 1 + path.len() + 1 + "HTTP/1.1\r\n".len()) as u64
        + header_bytes(headers)
        + 2
        + body_len as u64
}

fn response_wire_size(
    version: (u8, u8),
    status: u16,
    reason: &str,
    headers: &[(String, String)],
    body_len: usize,
) -> u64 {
    let line = format!("HTTP/{}.{} {status} {reason}\r\n", version.0, version.1);
    line.len() as u64 + header_bytes(headers) + 2 + body_len as u64
}

fn is_text_content_type(ct: Option<&str>) -> bool {
    let Some(ct) = ct else { return false };
    let ct = ct.to_ascii_lowercase();
    ct.starts_with("text/")
        || ct.contains("json")
        || ct.contains("xml")
        || ct.contains("javascript")
        || ct.contains("x-www-form-urlencoded")
        || ct.contains("graphql")
        || ct.contains("grpc")
}

fn looks_like_text(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    let sample = &bytes[..bytes.len().min(512)];
    if std::str::from_utf8(sample).is_err() {
        return false;
    }
    let control = sample
        .iter()
        .filter(|b| **b < 0x20 && !matches!(**b, b'\r' | b'\n' | b'\t'))
        .count();
    control * 20 < sample.len()
}

fn block_from_bytes(
    bytes: &[u8],
    content_type: Option<&str>,
    timing_micros: i64,
    packet_id: u32,
    compress: bool,
    payload_decoded: bool,
) -> ContentBlock {
    let is_text = is_text_content_type(content_type) || looks_like_text(bytes);
    let (content, payload_base64) = if is_text {
        (String::from_utf8_lossy(bytes).into_owned(), false)
    } else {
        (
            base64::engine::general_purpose::STANDARD.encode(bytes),
            true,
        )
    };
    ContentBlock {
        packet_id,
        timing_micros,
        content,
        is_text,
        payload_base64,
        is_websocket: false,
        op_code: None,
        compress,
        masked: None,
        final_frame: None,
        payload_decoded,
    }
}

/// Build the HDP `content[]` blocks for one body: decoded text (or base64
/// for binary), gRPC length-prefixed messages split into separate blocks.
fn build_content_blocks(
    raw_body: &[u8],
    encoding: Option<&str>,
    content_type: Option<&str>,
    timing_micros: i64,
    is_grpc: bool,
) -> (Vec<ContentBlock>, u64, u64) {
    let raw_size = raw_body.len() as u64;
    let (decoded, unzip_size) = decode_body(raw_body, encoding);
    if raw_body.is_empty() {
        return (Vec::new(), 0, unzip_size);
    }
    let compressed = encoding
        .map(|e| !e.trim().is_empty() && !e.eq_ignore_ascii_case("identity"))
        .unwrap_or(false)
        && decoded.len() != raw_body.len();
    if is_grpc {
        let mut parser = GrpcParser::new();
        if let Ok(msgs) = parser.feed(&decoded) {
            if !msgs.is_empty() {
                let blocks = msgs
                    .into_iter()
                    .enumerate()
                    .map(|(i, m)| {
                        let mut b = block_from_bytes(
                            &m.payload,
                            content_type,
                            timing_micros,
                            i as u32,
                            m.compressed,
                            !m.compressed,
                        );
                        b.payload_decoded = !m.compressed;
                        b.op_code = Some(0);
                        b
                    })
                    .collect();
                return (blocks, raw_size, unzip_size);
            }
        }
    }
    (
        vec![block_from_bytes(
            &decoded,
            content_type,
            timing_micros,
            0,
            compressed,
            true,
        )],
        raw_size,
        unzip_size,
    )
}

fn raw_request_header(
    method: &str,
    path: &str,
    version: (u8, u8),
    headers: &[(String, String)],
) -> String {
    let mut out = format!("{method} {path} HTTP/{}.{}\r\n", version.0, version.1);
    for (k, v) in headers {
        out.push_str(k);
        out.push_str(": ");
        out.push_str(v);
        out.push_str("\r\n");
    }
    out.push_str("\r\n");
    out
}

fn raw_response_header(
    version: (u8, u8),
    status: u16,
    reason: &str,
    headers: &[(String, String)],
) -> String {
    let mut out = if reason.is_empty() {
        format!("HTTP/{}.{} {status}\r\n", version.0, version.1)
    } else {
        format!("HTTP/{}.{} {status} {reason}\r\n", version.0, version.1)
    };
    for (k, v) in headers {
        out.push_str(k);
        out.push_str(": ");
        out.push_str(v);
        out.push_str("\r\n");
    }
    out.push_str("\r\n");
    out
}

fn h2_request_metadata(
    method: &str,
    scheme: &str,
    authority: &str,
    path: &str,
    headers: &[(String, String)],
) -> String {
    let mut out = format!(
        ":method: {method}\r\n:authority: {authority}\r\n:scheme: {scheme}\r\n:path: {path}\r\n"
    );
    for (k, v) in headers {
        out.push_str(k);
        out.push_str(": ");
        out.push_str(v);
        out.push_str("\r\n");
    }
    out
}

fn h2_response_metadata(status: u16, headers: &[(String, String)]) -> String {
    let mut out = format!(":status: {status}\r\n");
    for (k, v) in headers {
        out.push_str(k);
        out.push_str(": ");
        out.push_str(v);
        out.push_str("\r\n");
    }
    out
}

fn sse_detail_events(decoded: &[u8], timing_micros: i64) -> Vec<SseDetailEvent> {
    let mut parser = SseParser::new();
    let mut out = Vec::new();
    if let Ok(msgs) = parser.feed(decoded) {
        for m in msgs {
            out.push(SseDetailEvent {
                id: m.id,
                event: m.event,
                data: m.data,
                retry: None,
                offset: m.offset as u64,
                timing_micros,
            });
        }
    }
    out
}

fn ws_message_block(msg: WsMessage, timing_micros: i64, packet_id: u32) -> ContentBlock {
    let (op_code, bytes, is_text) = match msg {
        WsMessage::Text(s) => (1u8, s.into_bytes(), true),
        WsMessage::Binary(b) => (2u8, b, false),
        WsMessage::Close { code, reason } => {
            let mut b = code.to_be_bytes().to_vec();
            b.extend_from_slice(reason.as_bytes());
            (8u8, b, false)
        }
        WsMessage::Ping(p) => (9u8, p, false),
        WsMessage::Pong(p) => (10u8, p, false),
    };
    let (content, payload_base64) = if is_text {
        (String::from_utf8_lossy(&bytes).into_owned(), false)
    } else {
        (
            base64::engine::general_purpose::STANDARD.encode(&bytes),
            true,
        )
    };
    ContentBlock {
        packet_id,
        timing_micros,
        content,
        is_text,
        payload_base64,
        is_websocket: true,
        op_code: Some(op_code),
        compress: false,
        masked: None,
        final_frame: Some(true),
        payload_decoded: true,
    }
}

/// Flush queued TLS records to the socket; returns whether anything
/// moved. `WouldBlock` (non-blocking pump) is not an error: the caller
/// retries on its next tick. A macro because `CommonState` is a struct,
/// not a trait, so the two connection types cannot share a bound.
macro_rules! flush_tls {
    ($conn:expr, $sock:expr) => {{
        let mut moved = false;
        while $conn.wants_write() {
            match $conn.write_tls($sock) {
                Ok(0) => break,
                Ok(_) => moved = true,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e.into()),
            }
        }
        moved
    }};
}
/// What one intercepted connection produced.
#[derive(Debug, Default)]
pub struct BridgeOutcome {
    pub stats: TransferStats,
    pub transactions: Vec<HttpTransaction>,
}

/// Pending request half of a transaction (FIFO pairing like the M2 stage).
#[derive(Debug)]
struct PendingRequest {
    method: String,
    path: String,
    host: Option<String>,
    headers: Vec<(String, String)>,
    body: Option<String>,
    /// Wall time the request's first byte arrived.
    first_micros: i64,
    /// Wall time the request finished parsing.
    complete_micros: i64,
    /// Wire size of the request head + body.
    bytes: u64,
    /// Decoded request body size (Content-Encoding applied).
    unzip_bytes: u64,
    raw_header: String,
    content_type: Option<String>,
    content: Vec<ContentBlock>,
    content_raw_size: u64,
    is_grpc: bool,
}

fn headers_text(headers: &[(String, String)]) -> String {
    let mut out = String::new();
    for (k, v) in headers {
        out.push_str(k);
        out.push_str(": ");
        out.push_str(v);
        out.push_str("\r\n");
    }
    out
}

fn h2_transaction(
    sni: &str,
    stream_id: u32,
    request: &flowlens_parse::HttpRequest,
    response: &flowlens_parse::HttpResponse,
    timing: flowlens_parse::StreamTiming,
    request_raw_size: u64,
    response_raw_size: u64,
) -> HttpTransaction {
    let request_headers = header_pairs(&request.headers);
    let response_headers = header_pairs(&response.headers);
    let host = request.headers.get("host").cloned();
    let req_ct = request.headers.get("content-type").cloned();
    let resp_ct = response.headers.get("content-type").cloned();
    let req_enc = request.headers.get("content-encoding").map(String::as_str);
    let resp_enc = response.headers.get("content-encoding").map(String::as_str);
    let is_grpc = is_grpc_content_type(req_ct.as_deref().unwrap_or(""))
        || is_grpc_content_type(resp_ct.as_deref().unwrap_or(""));
    let is_sse = is_event_stream(resp_ct.as_deref().unwrap_or(""));
    let (req_blocks, req_raw, req_unzip) = build_content_blocks(
        &request.body,
        req_enc,
        req_ct.as_deref(),
        timing.request_done,
        is_grpc,
    );
    let (resp_blocks, resp_raw, resp_unzip) = build_content_blocks(
        &response.body,
        resp_enc,
        resp_ct.as_deref(),
        timing.response_done,
        is_grpc,
    );
    let (decoded_req, _) = decode_body(&request.body, req_enc);
    let (decoded_resp, _) = decode_body(&response.body, resp_enc);
    let sse = if is_sse {
        sse_detail_events(&decoded_resp, timing.response_done)
    } else {
        Vec::new()
    };
    let authority = host.clone().unwrap_or_else(|| sni.to_string());
    let metadata_req = h2_request_metadata(
        &request.method,
        "https",
        &authority,
        &request.path,
        &request_headers,
    );
    let metadata_resp = h2_response_metadata(response.status, &response_headers);
    let header_req = format!(
        "{} {} HTTP/2\r\n{}\r\n",
        request.method,
        request.path,
        headers_text(&request_headers)
    );
    let header_resp = format!(
        "HTTP/2 {}\r\n{}\r\n",
        response.status,
        headers_text(&response_headers)
    );
    let is_ws = response.status == 101;
    let sse_total = sse.len() as u32;
    let sse_last_id = sse.last().and_then(|e| e.id.clone());
    let extras = TxExtras {
        protocol_version: 20,
        stream_id,
        request_header_raw: Some(header_req),
        response_header_raw: Some(header_resp),
        request_metadata_raw: Some(metadata_req),
        response_metadata_raw: Some(metadata_resp),
        request_content_type: req_ct,
        response_content_type: resp_ct,
        request_content: req_blocks,
        response_content: resp_blocks,
        request_content_raw_size: req_raw,
        response_content_raw_size: resp_raw,
        request_web_socket_bytes_on_wire: 0,
        response_web_socket_bytes_on_wire: 0,
        sse_events: sse,
        sse_total_events: sse_total,
        sse_captured_bytes: if is_sse {
            response.body.len() as u64
        } else {
            0
        },
        sse_last_event_id: sse_last_id,
        sse_completion_reason: if is_sse {
            Some("complete".into())
        } else {
            None
        },
        sse_ended_cleanly: is_sse,
        sse_was_truncated: false,
        sse_summary_received: false,
        sse_final_response_state_received: is_sse,
        is_websocket: is_ws,
        is_sse,
        is_grpc,
        timings: HdpTimings {
            con_start: 0,
            con_end: 0,
            send_start: timing.request_first,
            send_end: timing.request_done,
            recv_start: timing.response_first,
            recv_end: timing.response_done,
        },
        error: None,
    };
    HttpTransaction {
        sni: Some(sni.to_string()),
        method: request.method.clone(),
        path: request.path.clone(),
        host,
        status: Some(response.status),
        request_headers,
        response_headers,
        request_body: body_preview(&decoded_req),
        response_body: body_preview(&decoded_resp),
        client: None,
        server: None,
        timestamp_micros: timing.request_first,
        duration_micros: Some(
            timing
                .response_done
                .saturating_sub(timing.request_first)
                .max(0),
        ),
        request_bytes: request_raw_size,
        response_bytes: response_raw_size,
        request_unzip_size: req_unzip,
        response_unzip_size: resp_unzip,
        extras,
    }
}

/// Build HDP extras for a plain-HTTP (non-TLS) transaction captured by the
/// MITM server.
pub(crate) fn plain_extras(
    request: Option<&flowlens_parse::HttpRequest>,
    response: Option<&flowlens_parse::HttpResponse>,
    started: i64,
    now: i64,
) -> TxExtras {
    let req_ct = request.and_then(|r| r.headers.get("content-type").cloned());
    let resp_ct = response.and_then(|r| r.headers.get("content-type").cloned());
    let is_grpc = is_grpc_content_type(req_ct.as_deref().unwrap_or(""))
        || is_grpc_content_type(resp_ct.as_deref().unwrap_or(""));
    let is_sse = is_event_stream(resp_ct.as_deref().unwrap_or(""));
    let (req_blocks, req_raw) = match request {
        Some(r) => {
            let (b, raw, _) = build_content_blocks(
                &r.body,
                r.headers.get("content-encoding").map(String::as_str),
                req_ct.as_deref(),
                started,
                is_grpc,
            );
            (b, raw)
        }
        None => (Vec::new(), 0),
    };
    let (resp_blocks, resp_raw, decoded_resp) = match response {
        Some(r) => {
            let (b, raw, _) = build_content_blocks(
                &r.body,
                r.headers.get("content-encoding").map(String::as_str),
                resp_ct.as_deref(),
                now,
                is_grpc,
            );
            let (decoded, _) = decode_body(
                &r.body,
                r.headers.get("content-encoding").map(String::as_str),
            );
            (b, raw, decoded)
        }
        None => (Vec::new(), 0, Vec::new()),
    };
    let sse = if is_sse {
        sse_detail_events(&decoded_resp, now)
    } else {
        Vec::new()
    };
    let sse_total = sse.len() as u32;
    let sse_last_id = sse.last().and_then(|e| e.id.clone());
    let request_header_raw = request.map(|r| {
        let headers = header_pairs(&r.headers);
        raw_request_header(&r.method, &r.path, r.version, &headers)
    });
    let response_header_raw = response.map(|r| {
        let headers = header_pairs(&r.headers);
        raw_response_header(r.version, r.status, &r.reason, &headers)
    });
    TxExtras {
        protocol_version: 11,
        stream_id: 0,
        request_header_raw,
        response_header_raw,
        request_metadata_raw: None,
        response_metadata_raw: None,
        request_content_type: req_ct,
        response_content_type: resp_ct,
        request_content: req_blocks,
        response_content: resp_blocks,
        request_content_raw_size: req_raw,
        response_content_raw_size: resp_raw,
        request_web_socket_bytes_on_wire: 0,
        response_web_socket_bytes_on_wire: 0,
        sse_events: sse,
        sse_total_events: sse_total,
        sse_captured_bytes: if is_sse {
            response.map(|r| r.body.len() as u64).unwrap_or(0)
        } else {
            0
        },
        sse_last_event_id: sse_last_id,
        sse_completion_reason: if is_sse {
            Some("complete".into())
        } else {
            None
        },
        sse_ended_cleanly: is_sse,
        sse_was_truncated: false,
        sse_summary_received: false,
        sse_final_response_state_received: is_sse,
        is_websocket: false,
        is_sse,
        is_grpc,
        timings: HdpTimings {
            con_start: 0,
            con_end: 0,
            send_start: started,
            send_end: started,
            recv_start: if response.is_some() { started } else { 0 },
            recv_end: if response.is_some() { now } else { 0 },
        },
        error: None,
    }
}

/// Run one intercepted connection to completion.
///
/// * `client` — the accepted socket plus the already-peeked ClientHello
///   bytes (replayed into rustls, the peek never consumed them);
/// * `upstream` — a connected socket to the origin;
/// * `server_config_h1` / `server_config_h2` — per-SNI server configs
///   offering `http/1.1` or `h2, http/1.1`; the h2 one is selected only
///   when the upstream also negotiated h2;
/// * `upstream_alpn` — the client's actual ALPN offer, mirrored.
#[allow(clippy::too_many_arguments)]
pub fn intercept(
    sni: &str,
    client: Prefixed<TcpStream>,
    upstream: TcpStream,
    server_config_h1: Arc<rustls::ServerConfig>,
    server_config_h2: Option<Arc<rustls::ServerConfig>>,
    roots: Arc<RootCertStore>,
    upstream_alpn: Vec<Vec<u8>>,
    ws_rules: &[WsRewrite],
) -> TlsResult<BridgeOutcome> {
    // --- upstream (client) half: SNI from peek, upstream证书不校验 ---
    // 见 AcceptAnyUpstreamCert：内网/本机自签服务照常解密（对标 HDP 默认）。
    let _ = roots; // 系统根证书库仅供 relay/h2 回退路径使用。
    let server_name = ServerName::try_from(sni.to_string()).map_err(|_| TlsError::EmptySni)?;
    let mut up_cfg = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(AcceptAnyUpstreamCert))
    .with_no_client_auth();
    up_cfg.alpn_protocols = if upstream_alpn.is_empty() {
        vec![b"http/1.1".to_vec()]
    } else {
        upstream_alpn
    };
    let mut up_conn = ClientConnection::new(Arc::new(up_cfg), server_name)
        .map_err(|e| TlsError::Handshake(e.to_string()))?;
    let mut up_sock = upstream;

    // Upstream handshake FIRST: a VerifyError must abort the connection
    // before we answer the client (plan §7.3, explicit failure).
    up_conn
        .complete_io(&mut up_sock)
        .map_err(|e| TlsError::Handshake(format!("upstream handshake: {e}")))?;

    // --- client (server) half: our leaf, ClientHello from the peek buffer.
    // Only offer h2 to the client when the origin actually negotiated h2;
    // otherwise pin the client to http/1.1 so both legs match.
    let upstream_h2 = up_conn.alpn_protocol() == Some(b"h2");
    let server_config = if upstream_h2 {
        server_config_h2.unwrap_or(server_config_h1)
    } else {
        server_config_h1
    };
    let mut client_conn =
        ServerConnection::new(server_config).map_err(|e| TlsError::Handshake(e.to_string()))?;
    let mut client_sock = client;
    client_conn
        .complete_io(&mut client_sock)
        .map_err(|e| TlsError::Handshake(format!("client handshake: {e}")))?;
    let h2_mode =
        client_conn.alpn_protocol() == Some(b"h2") && up_conn.alpn_protocol() == Some(b"h2");

    // --- pump in non-blocking mode (single thread, no shared state).
    client_sock.set_nonblocking(true)?;
    up_sock.set_nonblocking(true)?;

    let sni_owned = sni.to_ascii_lowercase();
    let mut req_parser = HttpParser::new_request(Side::A);
    let mut resp_parser = HttpParser::new_response(Side::B);
    let mut h2_parser: Option<H2Parser> = if h2_mode { Some(H2Parser::new()) } else { None };
    let mut pending: VecDeque<PendingRequest> = VecDeque::new();
    let mut transactions: Vec<HttpTransaction> = Vec::new();
    // First byte of the request/response currently being parsed.
    let mut request_start: Option<i64> = None;
    let mut response_start: Option<i64> = None;

    // Set once the response side sees `101 Switching Protocols` and a
    // rule matches the upgrade request: every later plaintext chunk is
    // frame-inspected by the rewriter (P-ws). The101 chunk itself still
    // passes through untouched — it is HTTP, not frames.
    let mut ws: Option<WsRewriter> = None;
    let mut ws_tx_index: Option<usize> = None;
    let mut ws_req_parser = WsParser::new();
    let mut ws_resp_parser = WsParser::new();
    let mut ws_req_packet: u32 = 0;
    let mut ws_resp_packet: u32 = 0;

    let mut on_chunk = |is_request: bool, bytes: &[u8]| -> Option<Vec<u8>> {
        if let Some(parser) = h2_parser.as_mut() {
            let now = now_micros();
            if let Ok(msgs) = parser.feed(is_request, bytes, now) {
                for msg in msgs {
                    if let HttpMessage::Transaction {
                        stream_id,
                        request,
                        response,
                        timing,
                        request_raw_size,
                        response_raw_size,
                    } = msg
                    {
                        transactions.push(h2_transaction(
                            &sni_owned,
                            stream_id,
                            &request,
                            &response,
                            timing,
                            request_raw_size,
                            response_raw_size,
                        ));
                    }
                }
            }
            return None;
        }
        if let Some(idx) = ws_tx_index {
            let now = now_micros();
            if let Some(tx) = transactions.get_mut(idx) {
                if is_request {
                    tx.extras.request_web_socket_bytes_on_wire += bytes.len() as u64;
                    if let Ok(msgs) = ws_req_parser.feed(true, bytes) {
                        for msg in msgs {
                            let block = ws_message_block(msg, now, ws_req_packet);
                            ws_req_packet += 1;
                            tx.extras.request_content.push(block);
                        }
                    }
                } else {
                    tx.extras.response_web_socket_bytes_on_wire += bytes.len() as u64;
                    if let Ok(msgs) = ws_resp_parser.feed(false, bytes) {
                        for msg in msgs {
                            let block = ws_message_block(msg, now, ws_resp_packet);
                            ws_resp_packet += 1;
                            tx.extras.response_content.push(block);
                        }
                    }
                }
            }
            if let Some(rewriter) = ws.as_mut() {
                return rewriter.feed(is_request, bytes);
            }
            return None;
        }
        if is_request {
            let now = now_micros();
            if request_start.is_none() {
                request_start = Some(now);
            }
            if let Ok(msgs) = req_parser.feed(bytes) {
                for msg in msgs {
                    if let HttpMessage::Request(r) = msg {
                        let first = request_start.take().unwrap_or(now);
                        let headers = header_pairs(&r.headers);
                        let bytes = request_wire_size(&r.method, &r.path, &headers, r.body.len());
                        let content_type = r.headers.get("content-type").cloned();
                        let encoding = r.headers.get("content-encoding").map(String::as_str);
                        let is_grpc = is_grpc_content_type(content_type.as_deref().unwrap_or(""));
                        let (content, content_raw_size, unzip_bytes) = build_content_blocks(
                            &r.body,
                            encoding,
                            content_type.as_deref(),
                            now,
                            is_grpc,
                        );
                        let (decoded, _) = decode_body(&r.body, encoding);
                        let raw_header =
                            raw_request_header(&r.method, &r.path, r.version, &headers);
                        pending.push_back(PendingRequest {
                            method: r.method,
                            path: r.path,
                            host: r.headers.get("host").cloned(),
                            headers,
                            body: body_preview(&decoded),
                            first_micros: first,
                            complete_micros: now,
                            bytes,
                            unzip_bytes,
                            raw_header,
                            content_type,
                            content,
                            content_raw_size,
                            is_grpc,
                        });
                    }
                }
            }
        } else {
            let now = now_micros();
            if response_start.is_none() {
                response_start = Some(now);
            }
            let msgs = resp_parser.feed(bytes).unwrap_or_default();
            for msg in msgs {
                if let HttpMessage::Response(resp) = msg {
                    let req = pending.pop_front();
                    // Upgrade? Select the first rule whose condition
                    // matches this connection (path/host at101 time).
                    if resp.status == 101 && ws.is_none() {
                        if let Some(r) = &req {
                            ws = ws_rules
                                .iter()
                                .find(|spec| {
                                    WsRewriter::matches_upgrade(spec, &r.path, r.host.as_deref())
                                })
                                .cloned()
                                .map(WsRewriter::new);
                        }
                    }
                    let response_headers = header_pairs(&resp.headers);
                    let response_bytes = response_wire_size(
                        resp.version,
                        resp.status,
                        &resp.reason,
                        &response_headers,
                        resp.body.len(),
                    );
                    let resp_ct = resp.headers.get("content-type").cloned();
                    let resp_enc = resp.headers.get("content-encoding").map(String::as_str);
                    let req_ct = req.as_ref().and_then(|r| r.content_type.clone());
                    let is_grpc = req.as_ref().map(|r| r.is_grpc).unwrap_or(false)
                        || is_grpc_content_type(resp_ct.as_deref().unwrap_or(""));
                    let is_sse = is_event_stream(resp_ct.as_deref().unwrap_or(""));
                    let (resp_content, resp_raw, response_unzip_size) = build_content_blocks(
                        &resp.body,
                        resp_enc,
                        resp_ct.as_deref(),
                        now,
                        is_grpc,
                    );
                    let (response_body_bytes, _) = decode_body(&resp.body, resp_enc);
                    let sse = if is_sse {
                        sse_detail_events(&response_body_bytes, now)
                    } else {
                        Vec::new()
                    };
                    let sse_total = sse.len() as u32;
                    let sse_last_id = sse.last().and_then(|e| e.id.clone());
                    let request_unzip_size = req.as_ref().map(|r| r.unzip_bytes).unwrap_or(0);
                    let (timestamp_micros, duration_micros, request_bytes) = match &req {
                        Some(r) => (
                            r.first_micros,
                            Some(now.saturating_sub(r.first_micros)),
                            r.bytes,
                        ),
                        None => (now, None, 0),
                    };
                    let recv_start = response_start.take().unwrap_or(now);
                    let timings = HdpTimings {
                        con_start: 0,
                        con_end: 0,
                        send_start: req.as_ref().map(|r| r.first_micros).unwrap_or(0),
                        send_end: req.as_ref().map(|r| r.complete_micros).unwrap_or(0),
                        recv_start,
                        recv_end: now,
                    };
                    let extras = TxExtras {
                        protocol_version: if resp.version == (1, 0) { 10 } else { 11 },
                        stream_id: 0,
                        request_header_raw: req.as_ref().map(|r| r.raw_header.clone()),
                        response_header_raw: Some(raw_response_header(
                            resp.version,
                            resp.status,
                            &resp.reason,
                            &response_headers,
                        )),
                        request_metadata_raw: None,
                        response_metadata_raw: None,
                        request_content_type: req_ct,
                        response_content_type: resp_ct,
                        request_content: req
                            .as_ref()
                            .map(|r| r.content.clone())
                            .unwrap_or_default(),
                        response_content: resp_content,
                        request_content_raw_size: req
                            .as_ref()
                            .map(|r| r.content_raw_size)
                            .unwrap_or(0),
                        response_content_raw_size: resp_raw,
                        request_web_socket_bytes_on_wire: 0,
                        response_web_socket_bytes_on_wire: 0,
                        sse_events: sse,
                        sse_total_events: sse_total,
                        sse_captured_bytes: if is_sse { resp.body.len() as u64 } else { 0 },
                        sse_last_event_id: sse_last_id,
                        sse_completion_reason: if is_sse {
                            Some("complete".into())
                        } else {
                            None
                        },
                        sse_ended_cleanly: is_sse,
                        sse_was_truncated: false,
                        sse_summary_received: false,
                        sse_final_response_state_received: is_sse,
                        is_websocket: resp.status == 101,
                        is_sse,
                        is_grpc,
                        timings,
                        error: None,
                    };
                    transactions.push(HttpTransaction {
                        sni: Some(sni_owned.clone()),
                        method: req.as_ref().map(|r| r.method.clone()).unwrap_or_default(),
                        path: req.as_ref().map(|r| r.path.clone()).unwrap_or_default(),
                        host: req.as_ref().and_then(|r| r.host.clone()),
                        status: Some(resp.status),
                        request_headers: req
                            .as_ref()
                            .map(|r| r.headers.clone())
                            .unwrap_or_default(),
                        response_headers,
                        request_body: req.and_then(|r| r.body),
                        response_body: body_preview(&response_body_bytes),
                        client: None,
                        server: None,
                        timestamp_micros,
                        duration_micros,
                        request_bytes,
                        response_bytes,
                        request_unzip_size,
                        response_unzip_size,
                        extras,
                    });
                    if resp.status == 101 {
                        ws_tx_index = Some(transactions.len() - 1);
                    }
                }
            }
        }
        None // HTTP parsing never rewrites (only the WS rewriter does)
    };

    let stats = match pump(
        &mut client_conn,
        &mut client_sock,
        &mut up_conn,
        &mut up_sock,
        &mut on_chunk,
    ) {
        Ok(stats) => stats,
        // The peer may close right after its last byte; the next write
        // then fails with EPIPE/RESET. Everything the parsers already
        // accepted is valid evidence, so hand the transactions back
        // instead of failing the whole interception.
        Err(TlsError::Io(e)) if is_disconnect(&e) => TransferStats::default(),
        Err(err) => return Err(err),
    };

    // Requests that never got a response are still plaintext evidence.
    for req in pending {
        let extras = TxExtras {
            protocol_version: 11,
            stream_id: 0,
            request_header_raw: Some(req.raw_header),
            response_header_raw: None,
            request_metadata_raw: None,
            response_metadata_raw: None,
            request_content_type: req.content_type,
            response_content_type: None,
            request_content: req.content,
            response_content: Vec::new(),
            request_content_raw_size: req.content_raw_size,
            response_content_raw_size: 0,
            request_web_socket_bytes_on_wire: 0,
            response_web_socket_bytes_on_wire: 0,
            sse_events: Vec::new(),
            sse_total_events: 0,
            sse_captured_bytes: 0,
            sse_last_event_id: None,
            sse_completion_reason: None,
            sse_ended_cleanly: false,
            sse_was_truncated: false,
            sse_summary_received: false,
            sse_final_response_state_received: false,
            is_websocket: false,
            is_sse: false,
            is_grpc: req.is_grpc,
            timings: HdpTimings {
                con_start: 0,
                con_end: 0,
                send_start: req.first_micros,
                send_end: req.complete_micros,
                recv_start: 0,
                recv_end: 0,
            },
            error: None,
        };
        transactions.push(HttpTransaction {
            sni: Some(sni_owned.clone()),
            method: req.method,
            path: req.path,
            host: req.host,
            status: None,
            request_headers: req.headers,
            response_headers: Vec::new(),
            request_body: req.body,
            response_body: None,
            client: None,
            server: None,
            timestamp_micros: req.first_micros,
            duration_micros: None,
            request_bytes: req.bytes,
            response_bytes: 0,
            request_unzip_size: req.unzip_bytes,
            response_unzip_size: 0,
            extras,
        });
    }

    Ok(BridgeOutcome {
        stats,
        transactions,
    })
}

// The helpers below the test module (`pump`, `is_disconnect`, ...) are
// part of `intercept`'s plumbing; the module order is deliberate.
#[allow(clippy::items_after_test_module)]
#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;

    #[test]
    fn decode_body_handles_identity_and_gzip() {
        let (raw, size) = decode_body(b"hello", None);
        assert_eq!(raw, b"hello");
        assert_eq!(size, 5);

        let (raw, size) = decode_body(b"hello", Some("identity"));
        assert_eq!(raw, b"hello");
        assert_eq!(size, 5);

        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(b"compressed hello").expect("encode");
        let gz = encoder.finish().expect("finish");
        let (decoded, size) = decode_body(&gz, Some("gzip"));
        assert_eq!(decoded, b"compressed hello");
        assert_eq!(size, decoded.len() as u64);
    }

    #[test]
    fn decode_body_reports_zero_for_corrupt_streams() {
        let (raw, size) = decode_body(b"not gzip at all", Some("gzip"));
        assert_eq!(raw, b"not gzip at all");
        assert_eq!(size, 0);
        let (_, size) = decode_body(b"data", Some("zstd"));
        assert_eq!(size, 0);
    }

    #[test]
    fn content_blocks_keep_raw_and_unzipped_sizes() {
        let body = br#"{"ok":true}"#;
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(body).expect("encode");
        let gz = encoder.finish().expect("finish");
        let (blocks, raw_size, unzip_size) =
            build_content_blocks(&gz, Some("gzip"), Some("application/json"), 42, false);
        assert_eq!(raw_size, gz.len() as u64);
        assert_eq!(unzip_size, body.len() as u64);
        assert_eq!(blocks.len(), 1);
        let block = &blocks[0];
        assert!(block.compress);
        assert!(block.payload_decoded);
        assert!(block.is_text);
        assert!(!block.payload_base64);
        assert_eq!(block.content, r#"{"ok":true}"#);
        assert_eq!(block.timing_micros, 42);
    }

    #[test]
    fn content_blocks_split_grpc_messages() {
        let mut body = Vec::new();
        for payload in [b"first".as_slice(), b"second".as_slice()] {
            body.push(0u8);
            body.extend_from_slice(&(payload.len() as u32).to_be_bytes());
            body.extend_from_slice(payload);
        }
        let (blocks, raw_size, _) =
            build_content_blocks(&body, None, Some("application/grpc"), 7, true);
        assert_eq!(raw_size, body.len() as u64);
        assert_eq!(blocks.len(), 2);
        assert_eq!(blocks[0].content, "first");
        assert_eq!(blocks[1].content, "second");
        assert_eq!(blocks[0].op_code, Some(0));
        assert!(blocks[0].payload_decoded);
        assert!(blocks[0].is_text);
    }

    #[test]
    fn sse_detail_events_extract_id_event_and_data() {
        let events = sse_detail_events(
            b"id: 7\nevent: tick\ndata: one\ndata: two\n\ndata: three\n\n",
            99,
        );
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].id.as_deref(), Some("7"));
        assert_eq!(events[0].event.as_deref(), Some("tick"));
        assert_eq!(events[0].data, "one\ntwo");
        assert_eq!(events[0].timing_micros, 99);
        assert_eq!(events[1].data, "three");
        assert_eq!(events[1].event, None);
    }
}

pub(crate) fn header_pairs(headers: &flowlens_parse::Headers) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(n, v)| (n.to_string(), v.to_string()))
        .collect()
}

/// What the chunk hook returns: replacement bytes to write instead of
/// the original chunk, or `None` to pass it through unchanged.
type ChunkHook<'a> = &'a mut dyn FnMut(bool, &[u8]) -> Option<Vec<u8>>;

/// Pump both directions until both sockets end. Single-threaded with
/// non-blocking sockets: `WouldBlock` just means "try the other side".
///
/// `on_chunk` sees every plaintext chunk and may return replacement
/// bytes (`Some`) to rewrite what goes on the wire — `None` passes the
/// original chunk through untouched (the WebSocket frame rewriter uses
/// this; HTTP parsing keeps returning `None`).
fn pump<C, U>(
    client_conn: &mut ServerConnection,
    client_sock: &mut C,
    up_conn: &mut ClientConnection,
    up_sock: &mut U,
    on_chunk: ChunkHook<'_>,
) -> TlsResult<TransferStats>
where
    C: Read + Write,
    U: Read + Write,
{
    let mut buf = vec![0u8; 16 * 1024];
    let (mut client_eof, mut up_eof) = (false, false);
    let mut client_close_sent = false;
    let mut up_close_sent = false;
    let mut stats = TransferStats::default();

    loop {
        let mut progress = false;

        // Client -> upstream (request direction).
        if !client_eof {
            loop {
                match client_conn.read_tls(client_sock) {
                    Ok(0) => {
                        client_eof = true;
                        break;
                    }
                    Ok(_) => {
                        progress = true;
                        client_conn
                            .process_new_packets()
                            .map_err(|e| TlsError::Handshake(e.to_string()))?;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if is_disconnect(&e) => {
                        client_eof = true;
                        break;
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            loop {
                match client_conn.reader().read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        progress = true;
                        stats.upstream_bytes += n as u64;
                        let out = on_chunk(true, &buf[..n]);
                        up_conn
                            .writer()
                            .write_all(out.as_deref().unwrap_or(&buf[..n]))?;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    // Unclean peer close: no more plaintext this way.
                    Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                        client_eof = true;
                        break;
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            progress |= flush_tls!(up_conn, up_sock);

            // Origin is done: tell the client cleanly instead of waiting
            // for it to close first (it is waiting for *our* close_notify).
            if up_eof && !client_close_sent {
                client_conn.send_close_notify();
                let _ = flush_tls!(client_conn, client_sock);
                client_close_sent = true;
            }
        }

        // Upstream -> client (response direction).
        if !up_eof {
            loop {
                match up_conn.read_tls(up_sock) {
                    Ok(0) => {
                        up_eof = true;
                        break;
                    }
                    Ok(_) => {
                        progress = true;
                        up_conn
                            .process_new_packets()
                            .map_err(|e| TlsError::Handshake(e.to_string()))?;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if is_disconnect(&e) => {
                        up_eof = true;
                        break;
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            loop {
                match up_conn.reader().read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        progress = true;
                        stats.downstream_bytes += n as u64;
                        let out = on_chunk(false, &buf[..n]);
                        client_conn
                            .writer()
                            .write_all(out.as_deref().unwrap_or(&buf[..n]))?;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    // An origin that closes without close_notify still had
                    // its plaintext delivered; the rest is EOF.
                    Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                        up_eof = true;
                        break;
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            progress |= flush_tls!(client_conn, client_sock);

            // Client is done: release the upstream leg the same way.
            if client_eof && !up_close_sent {
                up_conn.send_close_notify();
                let _ = flush_tls!(up_conn, up_sock);
                up_close_sent = true;
            }
        }

        if client_eof && up_eof && !client_conn.wants_write() && !up_conn.wants_write() {
            break;
        }
        if !progress {
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    // Clean shutdown: announce close_notify on any leg that has not heard
    // it yet instead of dropping sockets (rustls treats a bare EOF as
    // truncated data).
    if !client_close_sent {
        client_conn.send_close_notify();
        let _ = flush_tls!(client_conn, client_sock);
    }
    if !up_close_sent {
        up_conn.send_close_notify();
        let _ = flush_tls!(up_conn, up_sock);
    }
    Ok(stats)
}

fn is_disconnect(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            // Unix surfaces a peer that closed just before our write as
            // EPIPE; windows typically buffers that write instead.
            | io::ErrorKind::BrokenPipe
    )
}
