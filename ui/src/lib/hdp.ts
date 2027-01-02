/**
 * HDP-parity detail helpers (pure functions, node-testable): raw header /
 * body reconstruction, query & form parsing, hex dumps and the right-hand
 * 消息 / 事件 models built from `HttpDetail.hdp`.
 */
import type {
  ContentBlock,
  HttpDetail,
  SseDetailEvent,
  TrafficEvent,
} from "./eventStore.svelte";
import { durationOf, fmtDuration, fmtOffset, versionOf } from "./columns";

// ---------------------------------------------------------------------------
// Bytes / base64 / hex
// ---------------------------------------------------------------------------

const B64_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_MAP = (() => {
  const map = new Int16Array(128).fill(-1);
  for (let i = 0; i < B64_CHARS.length; i++) map[B64_CHARS.charCodeAt(i)] = i;
  return map;
})();

export function utf8Bytes(text: string): Uint8Array {
  return new TextEncoder().encode(text);
}

export function utf8ByteLength(text: string): number {
  return utf8Bytes(text).length;
}

/**
 * Byte length of a header list: every `名称: 值\r\n` line, summed as
 * UTF-8. Accepts `[name, value]` pairs as well as `{ name, value }` objects.
 */
export function headerBytes(headers: unknown): number {
  if (!Array.isArray(headers)) return 0;
  let n = 0;
  for (const item of headers) {
    if (Array.isArray(item) && item.length >= 2) {
      n += utf8ByteLength(`${String(item[0])}: ${String(item[1])}\r\n`);
    } else if (item && typeof item === "object") {
      const o = item as Record<string, unknown>;
      const name = o.name ?? o.key ?? o.header;
      if (name !== undefined && name !== null) {
        const value = o.value ?? o.val ?? "";
        n += utf8ByteLength(`${String(name)}: ${String(value)}\r\n`);
      }
    }
  }
  return n;
}

/** Decode base64 (whitespace / padding tolerant, never throws). */
export function base64ToBytes(b64: string): Uint8Array {
  const clean = b64.replace(/[^A-Za-z0-9+/]/g, "");
  const n = clean.length;
  const out = new Uint8Array(Math.floor((n * 3) / 4));
  let o = 0;
  for (let i = 0; i < n; i += 4) {
    const c0 = B64_MAP[clean.charCodeAt(i)] ?? -1;
    const c1 = i + 1 < n ? (B64_MAP[clean.charCodeAt(i + 1)] ?? -1) : 0;
    const c2 = i + 2 < n ? (B64_MAP[clean.charCodeAt(i + 2)] ?? -1) : 0;
    const c3 = i + 3 < n ? (B64_MAP[clean.charCodeAt(i + 3)] ?? -1) : 0;
    if (c0 < 0 || c1 < 0 || c2 < 0 || c3 < 0) continue;
    if (o < out.length) out[o++] = (c0 << 2) | (c1 >> 4);
    if (i + 2 < n && o < out.length) out[o++] = ((c1 & 15) << 4) | (c2 >> 2);
    if (i + 3 < n && o < out.length) out[o++] = ((c2 & 3) << 6) | c3;
  }
  return out.subarray(0, o);
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (const b of bytes) out += b.toString(16).padStart(2, "0");
  return out;
}

/** Classic offset / hex / ASCII dump for the 十六进制 tab. */
export function hexDump(bytes: Uint8Array, perLine = 16): string {
  if (bytes.length === 0) return "";
  const lines: string[] = [];
  for (let off = 0; off < bytes.length; off += perLine) {
    const chunk = bytes.subarray(off, Math.min(off + perLine, bytes.length));
    let hex = "";
    for (let i = 0; i < perLine; i++) {
      hex += i < chunk.length ? chunk[i].toString(16).padStart(2, "0") : "  ";
      if (i < perLine - 1) hex += " ";
    }
    let ascii = "";
    for (const b of chunk) ascii += b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : ".";
    lines.push(`${off.toString(16).padStart(8, "0")}  ${hex}  |${ascii}|`);
  }
  return lines.join("\n");
}

// ---------------------------------------------------------------------------
// Text helpers
// ---------------------------------------------------------------------------

export function normalizeNewlines(text: string): string {
  return text.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
}

/** Single-line preview capped at `max` characters. */
export function previewOf(text: string, max = 80): string {
  const flat = text.replace(/\s+/g, " ").trim();
  return flat.length > max ? `${flat.slice(0, max - 1)}…` : flat;
}

/** Pretty-printed JSON, or null when the text is not valid JSON. */
export function prettyJson(text: string): string | null {
  const trimmed = text.trim();
  if (!trimmed) return null;
  try {
    return JSON.stringify(JSON.parse(trimmed), null, 2);
  } catch {
    return null;
  }
}

export function headerValue(pairs: [string, string][] | undefined, name: string): string | undefined {
  return pairs?.find(([k]) => k.toLowerCase() === name.toLowerCase())?.[1];
}

/** Percent-decode one query component without throwing on bad input. */
export function safeDecode(value: string): string {
  try {
    return decodeURIComponent(value.replace(/\+/g, " "));
  } catch {
    return value;
  }
}

/** Parse a query string (`?a=1`, `/p?a=1`, or `a=1`) into key/value pairs. */
export function parseQueryParams(input: string): [string, string][] {
  if (!input) return [];
  let qs = input;
  const qi = qs.indexOf("?");
  if (qi >= 0) qs = qs.slice(qi + 1);
  else if (qs.startsWith("/") || qs.includes("://")) return []; // path without a query
  const hi = qs.indexOf("#");
  if (hi >= 0) qs = qs.slice(0, hi);
  if (qs.trim() === "") return [];
  return qs
    .split("&")
    .filter((p) => p !== "")
    .map((pair) => {
      const eq = pair.indexOf("=");
      return eq < 0
        ? [safeDecode(pair), ""]
        : [safeDecode(pair.slice(0, eq)), safeDecode(pair.slice(eq + 1))];
    });
}

const URLENCODED_RE = /^[^\s=&]+=[^\s&]*(&[^\s=&]+=[^\s&]*)*$/;

/**
 * Parse a form body into key/value pairs:
 * `application/x-www-form-urlencoded` or `multipart/form-data`.
 */
export function parseFormData(
  contentType: string | undefined,
  body: string,
): [string, string][] {
  if (!body) return [];
  const ct = (contentType ?? "").toLowerCase();
  const urlEncoded = ct.includes("application/x-www-form-urlencoded");
  if (urlEncoded || (ct === "" && URLENCODED_RE.test(body.trim()))) {
    return parseQueryParams(body);
  }
  if (ct.includes("multipart/form-data")) {
    const m = /boundary=(?:"([^"]+)"|([^;]+))/i.exec(contentType ?? "");
    const boundary = (m?.[1] ?? m?.[2] ?? "").trim();
    if (!boundary) return [];
    const out: [string, string][] = [];
    const parts = body.split(`--${boundary}`);
    for (let i = 0; i < parts.length; i++) {
      let part = parts[i];
      if (part.startsWith("--")) break; // closing delimiter
      part = part.replace(/^\r?\n/, "");
      if (part.trim() === "") continue;
      const crlfSep = part.indexOf("\r\n\r\n");
      const lfSep = part.indexOf("\n\n");
      let sep = crlfSep;
      let sepLen = 4;
      if (sep < 0 || (lfSep >= 0 && lfSep < sep)) {
        sep = lfSep;
        sepLen = 2;
      }
      if (sep < 0) continue;
      const head = part.slice(0, sep);
      let value = part.slice(sep + sepLen);
      value = value.replace(/\r?\n$/, "");
      const nameMatch = /name="([^"]*)"/i.exec(head);
      const filenameMatch = /filename="([^"]*)"/i.exec(head);
      const name = nameMatch?.[1] ?? "";
      if (filenameMatch) {
        out.push([name, `[文件 ${filenameMatch[1]} · ${utf8ByteLength(value)} 字节]`]);
      } else {
        out.push([name, value]);
      }
    }
    return out;
  }
  return [];
}

// ---------------------------------------------------------------------------
// Raw header / body reconstruction
// ---------------------------------------------------------------------------

/** Wire version label for raw head construction (never "—"). */
function rawVersion(ev: Extract<TrafficEvent, { type: "http" }>): string {
  const v = versionOf(ev);
  if (v !== "—") return v;
  return ev.protocol === "http2" || ev.protocol === "grpc" ? "HTTP/2" : "HTTP/1.1";
}

/** Request/response head text: hdp raw first, constructed fallback. */
export function rawHeaderText(
  ev: TrafficEvent | undefined,
  which: "request" | "response",
): string {
  if (!ev || ev.type !== "http") return "";
  const detail: HttpDetail | undefined = ev.detail;
  const hdp = detail?.hdp;
  const raw = which === "request" ? hdp?.request_header_raw : hdp?.response_header_raw;
  if (raw && raw.trim() !== "") return normalizeNewlines(raw).trimEnd();
  const meta = which === "request" ? hdp?.request_metadata_raw : hdp?.response_metadata_raw;
  if (meta && meta.trim() !== "") return normalizeNewlines(meta).trimEnd();
  const proto = rawVersion(ev);
  const pairs = (which === "request" ? detail?.request_headers : detail?.response_headers) ?? [];
  if (which === "request") {
    const start =
      proto === "HTTP/2"
        ? `:method: ${ev.method}\n:path: ${ev.path}\n:authority: ${ev.host ?? ""}`
        : `${ev.method} ${ev.path} ${proto}`;
    return [start, ...pairs.map(([k, v]) => `${k}: ${v}`)].join("\n");
  }
  const start = `${proto} ${ev.status ?? "-"}`;
  return [start, ...pairs.map(([k, v]) => `${k}: ${v}`)].join("\n");
}

/** Non-WebSocket content blocks of one side. */
export function bodyBlocks(detail: HttpDetail | undefined, which: "request" | "response"): ContentBlock[] {
  const hdp = detail?.hdp;
  const blocks = (which === "request" ? hdp?.request_content : hdp?.response_content) ?? [];
  return blocks.filter((b) => !b.is_websocket);
}

/** WebSocket frame blocks of one side. */
export function wsBlocks(detail: HttpDetail | undefined, which: "request" | "response"): ContentBlock[] {
  const hdp = detail?.hdp;
  const blocks = (which === "request" ? hdp?.request_content : hdp?.response_content) ?? [];
  return blocks.filter((b) => b.is_websocket);
}

/** Byte length of one content block (base64 decoded for binary blocks). */
export function blockBytes(block: ContentBlock): number {
  if (block.payload_base64) return base64ToBytes(block.content).length;
  return utf8ByteLength(block.content);
}

/** Raw body text: content blocks (base64 for binary) or the inline body. */
export function rawBodyText(
  ev: TrafficEvent | undefined,
  which: "request" | "response",
  fallbackBody?: string,
): string {
  if (!ev || ev.type !== "http") return "";
  const blocks = bodyBlocks(ev.detail, which);
  if (blocks.length > 0) {
    return blocks.map((b) => b.content).join("\n");
  }
  const inline = which === "request" ? ev.detail?.request_body : ev.detail?.response_body;
  if (inline) return inline;
  return fallbackBody ?? "";
}

/** Decoded text body (binary blocks skipped); falls back to the inline body. */
export function bodyText(ev: TrafficEvent | undefined, which: "request" | "response"): string {
  if (!ev || ev.type !== "http") return "";
  const blocks = bodyBlocks(ev.detail, which);
  if (blocks.length > 0) {
    return blocks
      .filter((b) => b.is_text && !b.payload_base64)
      .map((b) => b.content)
      .join("\n");
  }
  const inline = which === "request" ? ev.detail?.request_body : ev.detail?.response_body;
  return inline ?? "";
}

/** 原始 tab: head + blank line + raw/decoded body. */
export function rawText(
  ev: TrafficEvent | undefined,
  which: "request" | "response",
  fallbackBody?: string,
): string {
  const head = rawHeaderText(ev, which);
  const body = rawBodyText(ev, which, fallbackBody);
  if (!head) return body;
  return body ? `${head}\n\n${body}` : head;
}

/** URL parameters of a request (hdp.extra_info first, then the path). */
export function requestQueryPairs(ev: TrafficEvent | undefined): [string, string][] {
  if (!ev || ev.type !== "http") return [];
  const hdp = ev.detail?.hdp;
  if (hdp?.extra_info) return parseQueryParams(hdp.extra_info);
  return parseQueryParams(ev.path || hdp?.url_path || "");
}

/** Form fields of a request (urlencoded / multipart). */
export function requestFormPairs(ev: TrafficEvent | undefined): [string, string][] {
  if (!ev || ev.type !== "http") return [];
  const ct =
    ev.detail?.hdp?.request_content_type ??
    headerValue(ev.detail?.request_headers, "content-type");
  const body = bodyText(ev, "request");
  return parseFormData(ct, body);
}

/** Content type of one side (hdp first, then the parsed header pair). */
export function contentTypeOf(
  ev: TrafficEvent | undefined,
  which: "request" | "response",
): string | undefined {
  if (!ev || ev.type !== "http") return undefined;
  const hdp = ev.detail?.hdp;
  if (which === "response") {
    return hdp?.response_content_type ?? ev.content_type ?? headerValue(ev.detail?.response_headers, "content-type");
  }
  return hdp?.request_content_type ?? headerValue(ev.detail?.request_headers, "content-type");
}

export function opCodeName(code: number | undefined): string {
  switch (code) {
    case 0:
      return "continuation";
    case 1:
      return "文本";
    case 2:
      return "二进制";
    case 8:
      return "关闭";
    case 9:
      return "Ping";
    case 10:
      return "Pong";
    default:
      return code === undefined ? "帧" : `op ${code}`;
  }
}

// ---------------------------------------------------------------------------
// 消息 tab model
// ---------------------------------------------------------------------------

export type MessageDirection = "outbound" | "inbound";

export interface MessageItem {
  id: string;
  direction: MessageDirection;
  directionLabel: "出站请求" | "入站响应";
  timestamp: number;
  offset: string;
  type: string;
  bytes: number;
  preview: string;
  /** Text payload, or base64 for binary messages (`binary` = true). */
  payload: string;
  binary: boolean;
  meta: [string, string][];
}

function dirLabel(direction: MessageDirection): "出站请求" | "入站响应" {
  return direction === "outbound" ? "出站请求" : "入站响应";
}

function messageVersion(ev: Extract<TrafficEvent, { type: "http" }>): string {
  const v = versionOf(ev);
  if (v !== "—") return v;
  return ev.protocol === "http2" || ev.protocol === "grpc" ? "HTTP/2" : "HTTP/1.1";
}

function nonHttpMessage(ev: TrafficEvent, firstTs: number): MessageItem[] {
  const ts = ev.meta.timestamp_micros;
  const direction: MessageDirection = ev.meta.direction === "inbound" ? "inbound" : "outbound";
  let type: string = ev.type;
  let payload: string;
  const binary = false;
  let bytes: number;
  let preview: string;
  const meta: [string, string][] = [];
  switch (ev.type) {
    case "ws":
      type = "WebSocket";
      payload = ev.preview ?? "";
      bytes = ev.len;
      preview = previewOf(ev.preview ?? `[${ev.kind}]`);
      meta.push(["操作", ev.kind]);
      if (ev.close_code !== undefined) meta.push(["关闭码", String(ev.close_code)]);
      break;
    case "sse":
      type = "SSE";
      payload = ev.data;
      bytes = utf8ByteLength(ev.data);
      preview = previewOf(ev.data);
      meta.push(["事件", ev.event ?? "message"]);
      meta.push(["ID", ev.id ?? "—"]);
      meta.push(["数据偏移", String(ev.offset)]);
      if (ev.host) meta.push(["主机", ev.host]);
      break;
    case "packet":
      payload = ev.preview_hex;
      bytes = ev.len;
      preview = previewOf(ev.preview_hex);
      break;
    case "connection":
      payload = JSON.stringify(ev, null, 2);
      bytes = utf8ByteLength(payload);
      preview = `${ev.client.ip}:${ev.client.port} → ${ev.server.ip}:${ev.server.port}`;
      break;
    case "tls":
      payload = JSON.stringify(ev, null, 2);
      bytes = utf8ByteLength(payload);
      preview = `${ev.handshake}${ev.sni ? ` ${ev.sni}` : ""}`;
      break;
    case "closed":
      payload = JSON.stringify(ev, null, 2);
      bytes = utf8ByteLength(payload);
      preview = `${ev.reason} · ${ev.bytes_up + ev.bytes_down} B`;
      break;
    default:
      payload = JSON.stringify(ev, null, 2);
      bytes = utf8ByteLength(payload);
      preview = previewOf(payload);
      break;
  }
  return [
    {
      id: "ev",
      direction,
      directionLabel: dirLabel(direction),
      timestamp: ts,
      offset: fmtOffset(ts, firstTs),
      type,
      bytes,
      preview,
      payload,
      binary,
      meta: [
        ["方向", dirLabel(direction)],
        ["类型", type],
        ["偏移", fmtOffset(ts, firstTs)],
        ["字节", String(bytes)],
        ...meta,
      ],
    },
  ];
}

/**
 * Build the HDP 消息 list for one selected event: outbound request,
 * inbound response, each WebSocket frame, each SSE event, each gRPC message.
 */
export function buildMessages(ev: TrafficEvent | undefined, firstTs: number): MessageItem[] {
  if (!ev) return [];
  if (ev.type !== "http") return nonHttpMessage(ev, firstTs);
  const hdp = ev.detail?.hdp;
  const timings = hdp?.timings;
  const version = messageVersion(ev);
  const out: MessageItem[] = [];

  // Outbound request (head + body).
  const reqPayload = rawText(ev, "request");
  const reqTs = timings && timings.send_start > 0 ? timings.send_start : ev.meta.timestamp_micros;
  const reqHead = rawHeaderText(ev, "request").split("\n")[0] ?? "";
  const reqOffset = fmtOffset(reqTs, firstTs);
  out.push({
    id: "req",
    direction: "outbound",
    directionLabel: "出站请求",
    timestamp: reqTs,
    offset: reqOffset,
    type: version,
    bytes: utf8ByteLength(reqPayload),
    preview: previewOf(reqHead),
    payload: reqPayload,
    binary: false,
    meta: [
      ["方向", "出站请求"],
      ["类型", version],
      ["方法", ev.method],
      ["主机", ev.host ?? hdp?.server_name ?? "—"],
      ["路径", ev.path || "—"],
      ["偏移", reqOffset],
      ["字节", String(utf8ByteLength(reqPayload))],
      ...(hdp?.total_sent_size ? ([["发送字节", String(hdp.total_sent_size)]] as [string, string][]) : []),
    ],
  });

  // Inbound response (head + body).
  const respPayload = rawText(ev, "response");
  const dur = durationOf(ev) ?? 0;
  const respTs =
    timings && timings.recv_start > 0 ? timings.recv_start : ev.meta.timestamp_micros + dur;
  const respHead = rawHeaderText(ev, "response").split("\n")[0] ?? "";
  const respOffset = fmtOffset(respTs, firstTs);
  out.push({
    id: "resp",
    direction: "inbound",
    directionLabel: "入站响应",
    timestamp: respTs,
    offset: respOffset,
    type: version,
    bytes: utf8ByteLength(respPayload),
    preview: previewOf(respHead),
    payload: respPayload,
    binary: false,
    meta: [
      ["方向", "入站响应"],
      ["类型", version],
      ["状态", ev.detail?.hdp?.status_code || (ev.status !== undefined ? String(ev.status) : "—")],
      ["内容类型", contentTypeOf(ev, "response") ?? "—"],
      ["偏移", respOffset],
      ["字节", String(utf8ByteLength(respPayload))],
      ...(hdp?.total_recv_size ? ([["接收字节", String(hdp.total_recv_size)]] as [string, string][]) : []),
    ],
  });

  if (!hdp) return out;

  // WebSocket frames.
  if (hdp.is_websocket) {
    const pushFrames = (which: "request" | "response", direction: MessageDirection) => {
      wsBlocks(ev.detail, which).forEach((block, i) => {
        const binary = block.payload_base64 || !block.is_text;
        const bytes = blockBytes(block);
        const ts = block.timing_micros || ev.meta.timestamp_micros;
        const op = opCodeName(block.op_code);
        const offset = fmtOffset(ts, firstTs);
        out.push({
          id: `ws-${direction}-${i}`,
          direction,
          directionLabel: dirLabel(direction),
          timestamp: ts,
          offset,
          type: "WebSocket",
          bytes,
          preview: binary ? `[${op}] (${bytes} 字节)` : `[${op}] ${previewOf(block.content)}`,
          payload: block.content,
          binary,
          meta: [
            ["方向", dirLabel(direction)],
            ["类型", "WebSocket"],
            ["操作码", op],
            ["帧序号", String(block.packet_id)],
            ["偏移", offset],
            ["字节", String(bytes)],
            ["编码", binary ? "Base64" : "文本"],
            ["压缩", block.compress ? "是" : "否"],
            ["解码", block.payload_decoded ? "是" : "否"],
          ],
        });
      });
    };
    pushFrames("request", "outbound");
    pushFrames("response", "inbound");
  }

  // Server-Sent Events.
  if (hdp.is_sse) {
    (hdp.sse_events ?? []).forEach((sse: SseDetailEvent, i: number) => {
      const bytes = utf8ByteLength(sse.data);
      const ts = sse.timing_micros || ev.meta.timestamp_micros;
      const offset = fmtOffset(ts, firstTs);
      out.push({
        id: `sse-${i}`,
        direction: "inbound",
        directionLabel: "入站响应",
        timestamp: ts,
        offset,
        type: "SSE",
        bytes,
        preview: previewOf(sse.data),
        payload: sse.data,
        binary: false,
        meta: [
          ["方向", "入站响应"],
          ["类型", "SSE"],
          ["序号", String(i + 1)],
          ["事件", sse.event ?? "message"],
          ["ID", sse.id ?? "—"],
          ["偏移", offset],
          ["字节", String(bytes)],
          ["数据偏移", String(sse.offset)],
          ...(sse.retry !== undefined ? ([["retry", String(sse.retry)]] as [string, string][]) : []),
        ],
      });
    });
  }

  // gRPC messages (length-prefixed blocks split by the backend).
  if (hdp.is_grpc) {
    const pushGrpc = (which: "request" | "response", direction: MessageDirection) => {
      bodyBlocks(ev.detail, which).forEach((block, i) => {
        const binary = block.payload_base64 || !block.is_text;
        const bytes = blockBytes(block);
        const ts = block.timing_micros || ev.meta.timestamp_micros;
        const offset = fmtOffset(ts, firstTs);
        out.push({
          id: `grpc-${direction}-${i}`,
          direction,
          directionLabel: dirLabel(direction),
          timestamp: ts,
          offset,
          type: "gRPC",
          bytes,
          preview: binary ? `[消息 ${i + 1}] (${bytes} 字节)` : `[消息 ${i + 1}] ${previewOf(block.content)}`,
          payload: block.content,
          binary,
          meta: [
            ["方向", dirLabel(direction)],
            ["类型", "gRPC"],
            ["消息序号", String(i + 1)],
            ["packet_id", String(block.packet_id)],
            ["偏移", offset],
            ["字节", String(bytes)],
            ["编码", binary ? "Base64" : "文本"],
            ["压缩", block.compress ? "是" : "否"],
            ["解码", block.payload_decoded ? "是" : "否"],
          ],
        });
      });
    };
    pushGrpc("request", "outbound");
    pushGrpc("response", "inbound");
  }

  return out;
}

/** One message row plus the captured event it came from (row jump target). */
export interface SourcedMessage {
  message: MessageItem;
  source: TrafficEvent;
}

/**
 * Stream messages across the whole capture (WebSocket / SSE / gRPC frames of
 * every transaction, plus standalone ws/sse rows and raw Upgrade/事件流
 * responses). The selected event is excluded when it already rendered through
 * `buildMessages`, so the shared pane can show both without duplicates.
 */
export function buildStreamMessages(
  events: readonly TrafficEvent[],
  firstTs: number,
  exclude?: TrafficEvent,
): SourcedMessage[] {
  const out: SourcedMessage[] = [];
  let seq = 0;
  const nextId = (prefix: string): string => `stream-${prefix}-${seq++}`;
  for (const ev of events) {
    if (ev === exclude) continue;
    if (ev.type === "ws" || ev.type === "sse") {
      for (const m of nonHttpMessage(ev, firstTs)) {
        out.push({ message: { ...m, id: nextId("ev") }, source: ev });
      }
      continue;
    }
    if (ev.type !== "http") continue;
    const frames = buildMessages(ev, firstTs).filter(
      (m) => m.id.startsWith("ws-") || m.id.startsWith("sse-") || m.id.startsWith("grpc-"),
    );
    if (frames.length > 0) {
      for (const m of frames) out.push({ message: { ...m, id: nextId("frame") }, source: ev });
      continue;
    }
    if (ev.status === 101 || (ev.content_type ?? "").includes("event-stream")) {
      const ts = ev.meta.timestamp_micros + (ev.duration_micros ?? 0);
      const payload = rawText(ev, "response");
      const preview = previewOf(`${ev.method} ${ev.path ?? ""}`);
      out.push({
        source: ev,
        message: {
          id: nextId("http"),
          direction: "inbound",
          directionLabel: "入站响应",
          timestamp: ts,
          offset: fmtOffset(ts, firstTs),
          type: ev.status === 101 ? "Upgrade" : "事件流",
          bytes: ev.response_bytes,
          preview,
          payload,
          binary: false,
          meta: [
            ["方向", "入站响应"],
            ["类型", ev.status === 101 ? "Upgrade" : "事件流"],
            ["方法", ev.method],
            ["路径", ev.path || "—"],
            ["偏移", fmtOffset(ts, firstTs)],
            ["字节", String(ev.response_bytes)],
          ],
        },
      });
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// 事件 tab model
// ---------------------------------------------------------------------------

export interface TimelineItem {
  index: number;
  timestamp: number;
  offset: string;
  kind: string;
  description: string;
}

/** Timeline rows from hdp.timings (with a meta/duration fallback). */
export function buildTimeline(ev: TrafficEvent | undefined, firstTs: number): TimelineItem[] {
  if (!ev) return [];
  const items: { ts: number; kind: string; description: string }[] = [];
  if (ev.type !== "http") {
    let description: string = ev.type;
    if (ev.type === "ws") description = `WebSocket ${ev.kind} · ${ev.len} 字节`;
    else if (ev.type === "sse") description = `SSE ${ev.event ?? "message"} · ${previewOf(ev.data, 48)}`;
    else if (ev.type === "tls") description = `TLS ${ev.handshake}${ev.sni ? ` · ${ev.sni}` : ""}`;
    else if (ev.type === "connection") description = `${ev.client.ip}:${ev.client.port} → ${ev.server.ip}:${ev.server.port}`;
    else if (ev.type === "closed") description = `连接关闭 (${ev.reason})`;
    else if (ev.type === "packet") description = `数据包 · ${ev.len} 字节`;
    items.push({ ts: ev.meta.timestamp_micros, kind: "事件", description });
  } else {
    const hdp = ev.detail?.hdp;
    const t = hdp?.timings;
    const addr = hdp?.server_addr || ev.host || "";
    if (t) {
      if (t.con_start > 0) {
        items.push({
          ts: t.con_start,
          kind: "连接开始",
          description: `开始连接${addr ? ` ${addr}` : ""}`,
        });
      }
      if (t.con_end > 0) {
        items.push({
          ts: t.con_end,
          kind: "连接结束",
          description: `连接已建立${addr ? ` (${addr})` : ""}${
            t.con_start > 0 ? `，耗时 ${fmtDuration(t.con_end - t.con_start)} s` : ""
          }`,
        });
      }
      if (t.send_start > 0) {
        items.push({
          ts: t.send_start,
          kind: "请求发送开始",
          description: `${ev.method} ${ev.path}`.trim(),
        });
      }
      if (t.send_end > 0) {
        items.push({
          ts: t.send_end,
          kind: "请求发送结束",
          description: `请求发送完成${
            t.send_start > 0 ? `，耗时 ${fmtDuration(t.send_end - t.send_start)} s` : ""
          }`,
        });
      }
      if (t.recv_start > 0) {
        items.push({ ts: t.recv_start, kind: "响应接收开始", description: "开始接收响应数据" });
      }
      if (t.recv_end > 0) {
        items.push({
          ts: t.recv_end,
          kind: "响应接收结束",
          description: `响应接收完成${
            ev.status !== undefined ? ` (${ev.status})` : ""
          }${t.recv_start > 0 ? `，耗时 ${fmtDuration(t.recv_end - t.recv_start)} s` : ""}`,
        });
      }
    }
    if (items.length === 0) {
      items.push({
        ts: ev.meta.timestamp_micros,
        kind: "请求发送开始",
        description: `${ev.method} ${ev.path}`.trim(),
      });
      const dur = durationOf(ev);
      if (dur !== undefined && dur > 0) {
        items.push({
          ts: ev.meta.timestamp_micros + dur,
          kind: "响应接收结束",
          description: `响应接收完成${ev.status !== undefined ? ` (${ev.status})` : ""}`,
        });
      }
    }
    if (hdp?.is_error || hdp?.error) {
      const ts = t && t.recv_end > 0 ? t.recv_end : ev.meta.timestamp_micros;
      items.push({ ts, kind: "错误", description: hdp.error || "请求失败" });
    }
  }
  items.sort((a, b) => a.ts - b.ts);
  return items.map((it, i) => ({
    index: i + 1,
    timestamp: it.ts,
    offset: fmtOffset(it.ts, firstTs),
    kind: it.kind,
    description: it.description,
  }));
}
