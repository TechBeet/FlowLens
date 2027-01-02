/**
 * Batched event store (ADR 0003): ingest -> coalesce buffer -> timed flush ->
 * ring buffer append -> single stats pass, with hard backpressure.
 *
 * Runes live in a `.svelte.ts` module so the Svelte compiler applies the
 * runes transform (ADR 0002).
 */

/** Process attribution resolved by `flowlens-procattr` (M3). */
export interface ProcessInfo {
  pid: number;
  name: string;
  exe_path?: string;
  user_sid?: string;
  /** Resolved account name (HDP's 用户 column: `21306`, `SYSTEM`, ...). */
  user_name?: string;
  arch: "x86" | "x64" | "arm64" | "unknown";
  match_quality: "exact" | "heuristic_port" | "cached" | "unknown";
}

/** Metadata every wire event carries (schema_version = 1). */
export interface EventMeta {
  schema_version: number;
  session_id?: number;
  timestamp_micros: number;
  direction: "inbound" | "outbound";
  process?: ProcessInfo;
  /** Row paint chosen by a Highlighting rule (M6): a CSS color. */
  highlight?: string;
  /** Dark-theme highlight color (`RuleAction::Highlight.dark_color`). */
  highlight_dark?: string;
  /** Light-theme highlight color (`RuleAction::Highlight.light_color`). */
  highlight_light?: string;
  /** Highlight rule asked for bold text. */
  highlight_bold?: boolean;
  /** Highlight rule asked to paint the whole row. */
  highlight_whole_row?: boolean;
}

export interface NetEndpoint {
  ip: string;
  port: number;
}

/** One captured packet (the row shape the M2 table understands). */
export interface PacketEvent {
  type: "packet";
  meta: EventMeta;
  engine: string;
  len: number;
  preview_hex: string;
}

/** A flow was first observed (SYN, or first packet of a mid-stream capture). */
export interface ConnectionEvent {
  type: "connection";
  meta: EventMeta;
  client: NetEndpoint;
  server: NetEndpoint;
  mid_stream: boolean;
  engine: string;
}

/** Wire-visible HTTP detail: header pairs and body payloads (M4). */
export interface HttpDetail {
  request_headers: [string, string][];
  response_headers: [string, string][];
  /** Full request body when it fits the inline threshold. */
  request_body?: string;
  /** Full response body when it fits the inline threshold. */
  response_body?: string;
  /** Offload reference for oversized bodies (paged via blob_read). */
  request_body_ref?: BlobRef;
  /** Offload reference for oversized bodies (paged via blob_read). */
  response_body_ref?: BlobRef;
  /** The body did not survive intact (preview fallback; M5 §6.3). */
  request_truncated?: boolean;
  /** See `request_truncated`. */
  response_truncated?: boolean;
  /** HDP-parity payload/metadata fields; absent on older payloads. */
  hdp?: HdpDetail;
}

/** One request/response payload block (HDP `content[]`). */
export interface ContentBlock {
  /** Packet/frame ordinal within this transaction. */
  packet_id: number;
  /** Absolute wall-clock microseconds when this block was observed. */
  timing_micros: number;
  /** Decoded text for text blocks, base64 for binary blocks. */
  content: string;
  is_text: boolean;
  payload_base64: boolean;
  is_websocket: boolean;
  op_code?: number;
  compress: boolean;
  masked?: boolean;
  final_frame?: boolean;
  payload_decoded: boolean;
}

/** One Server-Sent Event inside a transaction response (HDP `sseEvents[]`). */
export interface SseDetailEvent {
  id?: string;
  event?: string;
  data: string;
  retry?: number;
  /** Byte offset of the event's first byte in the decoded response body. */
  offset: number;
  /** Absolute wall-clock microseconds when the event was observed. */
  timing_micros: number;
}

/** HDP's six-phase absolute microsecond timestamps (`timings{}`). */
export interface HdpTimings {
  con_start: number;
  con_end: number;
  send_start: number;
  send_end: number;
  recv_start: number;
  recv_end: number;
}

/** Everything HDP exposes beyond FlowLens' original 23-field model. */
export interface HdpDetail {
  /** Request line + headers as seen on the wire (`GET / HTTP/1.1\r\n...`). */
  request_header_raw?: string;
  /** Status line + headers as seen on the wire. */
  response_header_raw?: string;
  /** HTTP/2 metadata (`:method: ...\r\n`); absent for HTTP/1.x. */
  request_metadata_raw?: string;
  response_metadata_raw?: string;
  request_content_type?: string;
  response_content_type?: string;
  request_content: ContentBlock[];
  response_content: ContentBlock[];
  request_web_socket_bytes_on_wire: number;
  response_web_socket_bytes_on_wire: number;
  sse_events: SseDetailEvent[];
  sse_total_events: number;
  sse_captured_bytes: number;
  sse_last_event_id?: string;
  sse_completion_reason?: string;
  sse_ended_cleanly: boolean;
  sse_was_truncated: boolean;
  sse_summary_received: boolean;
  sse_final_response_state_received: boolean;
  is_websocket: boolean;
  is_sse: boolean;
  is_grpc: boolean;
  /** Raw body bytes (request + response), the HDP 大小 column. */
  content_size: number;
  /** Wire bytes (heads + bodies), the HDP totalSize field. */
  total_size: number;
  total_sent_size: number;
  total_recv_size: number;
  timings: HdpTimings;
  /** `ip:port` of the origin (HDP `ip`). */
  server_addr: string;
  /** `host[:port]` as sent in the Host/:authority header (HDP `serverName`). */
  server_name: string;
  /** Path without query string (HDP `urlPath`). */
  url_path: string;
  /** Query string including the leading `?` (HDP `extraInfo`). */
  extra_info: string;
  /** HDP status text (`200`, `""` on errors). */
  status_code: string;
  /** HDP version text (`HTTP/1.1`, `HTTP/2`, `""` on errors). */
  version: string;
  /** `name x86` / `name x64` (HDP `application`). */
  application: string;
  /** Account name (HDP `user`). */
  user: string;
  is_error: boolean;
  error?: string;
}

/** Reference into the service's external blob store (plan §9.2). */
export interface BlobRef {
  store_id: number;
  offset: number;
  len: number;
}

/** Which HTTP dialect carried a transaction (M5 plan §6.2). */
export type HttpProtocol = "http1" | "http2" | "grpc";

/** The23-field transaction model scalars (M5 plan §6.3). */
export interface TxScalars {
  status_line: string;
  user?: string;
  ip_addr: string;
  is_64bit: boolean;
  is_client: boolean;
  /** Six QPC-style ms values joined by `:` (blocked:dns:connect:send:wait:receive). */
  timings: string;
  request_raw_size: number;
  request_unzip_size: number;
  response_raw_size: number;
  response_unzip_size: number;
  protocol_version: number;
  connection_id: number;
  stream_id: number;
  negotiated_alpn?: string;
  is_grpc: boolean;
  grpc_service?: string;
  grpc_method?: string;
  grpc_status?: string;
  grpc_message?: string;
  grpc_encoding?: string;
  grpc_accept_encoding?: string;
  request_message_count: number;
  response_message_count: number;
}

/** HTTP transaction (shape defined by M2; filled by the W3 parser). */
export interface HttpEvent {
  type: "http";
  meta: EventMeta;
  host?: string;
  method: string;
  path: string;
  status?: number;
  content_type?: string;
  request_bytes: number;
  response_bytes: number;
  duration_micros?: number;
  detail?: HttpDetail;
  /** HTTP dialect (M5; absent on pre-M5 payloads → http1). */
  protocol?: HttpProtocol;
  /** HTTP/2 stream id when `protocol` is http2/grpc. */
  stream_id?: number;
  /** The23-field model scalars (M5; absent on pre-M5 payloads). */
  tx?: TxScalars;
  /** Source id when this row was produced by replaying another
   * transaction (M6 plan §10 重放入 store): `{connection}-{timestamp}`. */
  replayed_from?: string;
  /** True when an AutoResponder rule answered locally (M6 Mock). */
  mocked?: boolean;
  engine: string;
}

/** One WebSocket message from the frame layer (M5 RFC6455). */
export interface WsEvent {
  type: "ws";
  meta: EventMeta;
  /** `text` | `binary` | `close` | `ping` | `pong`. */
  kind: string;
  len: number;
  preview?: string;
  close_code?: number;
  engine: string;
}

/** One Server-Sent Event message (M5; offset is body-relative). */
export interface SseEvent {
  type: "sse";
  meta: EventMeta;
  offset: number;
  id?: string;
  event?: string;
  data: string;
  host?: string;
  engine: string;
}

/** A session ended. */
export interface ClosedEvent {
  type: "closed";
  meta: EventMeta;
  reason: "fin" | "reset" | "timeout" | "evicted" | "capture_stopped";
  packets: number;
  bytes_up: number;
  bytes_down: number;
  duration_micros: number;
  engine: string;
}

/** Handshake observed on the capture path (M3: peeked, never decrypted). */
export interface TlsEvent {
  type: "tls";
  meta: EventMeta;
  handshake: "client_hello" | "server_hello";
  sni?: string;
  alpn?: string;
  cipher?: string;
  version?: string;
  decrypted: boolean;
  engine: string;
}

/** One `traffic-event` payload from the service. */
export type TrafficEvent =
  PacketEvent | ConnectionEvent | HttpEvent | ClosedEvent | TlsEvent | WsEvent | SseEvent;

export interface EventStoreStats {
  packets: number;
  bytes: number;
  droppedEvents: number;
}

export const BATCH_FLUSH_MS = 50;
export const MAX_EVENTS = 10_000;
export const MAX_PENDING = 5_000;

export interface EventStoreOptions {
  flushMs?: number;
  maxEvents?: number;
  maxPending?: number;
}

export function createEventStore(options: EventStoreOptions = {}) {
  const flushMs = options.flushMs ?? BATCH_FLUSH_MS;
  const maxEvents = options.maxEvents ?? MAX_EVENTS;
  const maxPending = options.maxPending ?? MAX_PENDING;

  let events = $state<TrafficEvent[]>([]);
  let stats = $state<EventStoreStats>({ packets: 0, bytes: 0, droppedEvents: 0 });

  let pending: TrafficEvent[] = [];
  let pendingDropped = 0;
  let timer: ReturnType<typeof setTimeout> | null = null;

  /** Commit the coalesced batch in one reactive update. */
  function flush(): void {
    if (timer !== null) {
      clearTimeout(timer);
      timer = null;
    }
    const batch = pending;
    const dropped = pendingDropped;
    pending = [];
    pendingDropped = 0;
    if (batch.length === 0 && dropped === 0) return;

    let overflow = 0;
    if (batch.length > 0) {
      events.push(...batch);
      overflow = events.length - maxEvents;
      if (overflow > 0) events.splice(0, overflow);
    }

    // One stats pass per batch: packet rows contribute length and count;
    // connection/closed/http events only occupy table rows for now.
    let bytes = 0;
    let packets = 0;
    for (const ev of batch) {
      if (ev.type === "packet") {
        bytes += ev.len;
        packets += 1;
      }
    }
    stats.packets += packets;
    stats.bytes += bytes;
    stats.droppedEvents += dropped + Math.max(0, overflow);
  }

  function schedule(): void {
    if (timer === null) timer = setTimeout(flush, flushMs);
  }

  /** Receive one event. Never throws; overflow is accounted, not fatal. */
  function ingest(ev: TrafficEvent): void {
    pending.push(ev);
    // Hard backpressure: the pending buffer is capped, oldest dropped first.
    while (pending.length > maxPending) {
      pending.shift();
      pendingDropped += 1;
    }
    schedule();
  }

  /** Remove matching rows from the live table (context-menu 删除/过滤掉). */
  function removeWhere(predicate: (ev: TrafficEvent) => boolean): number {
    const before = events.length;
    events = events.filter((ev) => !predicate(ev));
    pending = pending.filter((ev) => !predicate(ev));
    return before - events.length;
  }

  /** Drop everything (used on capture reset / probe setup). */
  function reset(): void {
    if (timer !== null) {
      clearTimeout(timer);
      timer = null;
    }
    pending = [];
    pendingDropped = 0;
    events = [];
    stats = { packets: 0, bytes: 0, droppedEvents: 0 };
  }

  /** Stop timers and empty buffers so nothing leaks after teardown. */
  function dispose(): void {
    reset();
  }

  return {
    get events(): TrafficEvent[] {
      return events;
    },
    get stats(): EventStoreStats {
      return stats;
    },
    ingest,
    flush,
    removeWhere,
    reset,
    dispose,
  };
}

export type EventStore = ReturnType<typeof createEventStore>;
