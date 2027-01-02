/**
 * The HDP-style column model for the traffic table (P6.1/P6.5, plan
 * ROADMAP §8): every cell is derived from data the event model already
 * carries — this module is the single, unit-tested definition of what
 * each of the 14 columns shows and how rows sort.
 *
 * Pure functions only (vitest runs without a DOM).
 */
import type { HttpEvent, ProcessInfo, TrafficEvent } from "./eventStore.svelte";

/** Column keys in HDP display order — the single source for both the
 * column list and the cell record type (no circular type refs). */
export const COLUMN_KEYS = [
  "idx",
  "offset",
  "dur",
  "method",
  "ver",
  "url",
  "status",
  "type",
  "size",
  "speed",
  "app",
  "domain",
  "ip",
  "user",
] as const;

export type ColumnKey = (typeof COLUMN_KEYS)[number];

/** Column definition: header label + fixed width (the URL column flexes). */
export interface ColumnDef {
  key: ColumnKey;
  label: string;
  width: string;
  /** Right-aligned numeric column (HDP style). */
  numeric?: boolean;
}

export const COLUMNS: readonly ColumnDef[] = [
  { key: "idx", label: "#", width: "34px" },
  { key: "offset", label: "偏移", width: "52px", numeric: true },
  { key: "dur", label: "耗时", width: "52px", numeric: true },
  { key: "method", label: "方法", width: "46px" },
  { key: "ver", label: "版本", width: "60px" },
  { key: "url", label: "URL", width: "140px" },
  { key: "status", label: "状态", width: "44px", numeric: true },
  { key: "type", label: "类型", width: "95px" },
  { key: "size", label: "大小", width: "58px", numeric: true },
  { key: "speed", label: "速度", width: "64px", numeric: true },
  { key: "app", label: "应用程序", width: "88px" },
  { key: "domain", label: "域名", width: "100px" },
  { key: "ip", label: "IP 地址", width: "100px" },
  { key: "user", label: "用户", width: "42px", numeric: true },
];

/** Sortable column keys (`idx` sorts by capture order = time). */
export type SortKey = ColumnKey;
export type SortDir = "asc" | "desc";

/**
 * Precomputed lookups the cells need but a single row cannot see:
 * capture start (offsets), TLS hosts (https vs http scheme) and each
 * session's server address (the IP column on non-connection rows).
 */
export interface RowContext {
  firstTs: number;
  tlsHosts: ReadonlySet<string>;
  serverIps: ReadonlyMap<number, string>;
}

export function buildRowContext(events: readonly TrafficEvent[]): RowContext {
  let firstTs = Number.MAX_SAFE_INTEGER;
  const tlsHosts = new Set<string>();
  const serverIps = new Map<number, string>();
  for (const ev of events) {
    if (ev.meta.timestamp_micros < firstTs) firstTs = ev.meta.timestamp_micros;
    if (ev.type === "tls" && ev.sni) tlsHosts.add(ev.sni.toLowerCase());
    if (ev.type === "connection" && ev.meta.session_id !== undefined) {
      // First observation wins: the opening side owns the address.
      if (!serverIps.has(ev.meta.session_id)) serverIps.set(ev.meta.session_id, ev.server.ip);
    }
  }
  if (firstTs === Number.MAX_SAFE_INTEGER) firstTs = 0;
  return { firstTs, tlsHosts, serverIps };
}

/** Seconds since capture start, 3 decimals (HDP's 偏移 column). */
export function fmtOffset(timestampMicros: number, firstTs: number): string {
  const s = (timestampMicros - firstTs) / 1e6;
  return (s < 0 ? 0 : s).toFixed(3);
}

/** Duration in seconds, 3 decimals (HDP's 耗时 column); "—" when unknown. */
export function fmtDuration(micros: number | undefined | null): string {
  if (micros === undefined || micros === null || !Number.isFinite(micros) || micros < 0) return "—";
  return (micros / 1e6).toFixed(3);
}

/** Adaptive byte size (B / KB / MB), 3 decimals (non-HTTP rows). */
export function fmtSize(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "—";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(3)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(3)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(3)} GB`;
}

/** Bytes as a plain KB number, 3 decimals (HDP's 大小 column). */
export function fmtKb(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "—";
  return (bytes / 1024).toFixed(3);
}

/** Bytes as a short plain KB number, 1 decimal (aux pane tables / summary). */
export function kb(bytes: number): string {
  return (bytes / 1024).toFixed(1);
}

/** Transfer rate in plain KB/s, 3 decimals (HDP's 速度 column). */
export function fmtSpeed(bytes: number, micros: number | undefined | null): string {
  if (micros === undefined || micros === null || micros <= 0 || !Number.isFinite(bytes)) return "—";
  return (bytes / (micros / 1e6) / 1024).toFixed(3);
}

/** HTTP protocol wire label from the M5 protocol enum. */
function protocolLabel(protocol: string | undefined): string {
  switch (protocol) {
    case "http2":
      return "HTTP/2";
    case "grpc":
      return "gRPC";
    default:
      return "HTTP/1.1";
  }
}

/** Version text from the 23-field model's protocol_version (×10). */
function versionFromNumber(v: number): string {
  if (v === 20) return "HTTP/2";
  if (v === 10) return "HTTP/1.0";
  return "HTTP/1.1";
}

/** HDP 版本 column: hdp.version → tx.protocol_version → protocol enum. */
export function versionOf(ev: TrafficEvent): string {
  if (ev.type !== "http") return "—";
  const hdp = ev.detail?.hdp;
  if (hdp) {
    if (hdp.version) return hdp.version;
    if (hdp.is_error) return "—";
  }
  if (ev.tx) return versionFromNumber(ev.tx.protocol_version);
  if (ev.method === "CONNECT") return "HTTP/1.1";
  return protocolLabel(ev.protocol);
}

/** Host label of a row (aux structure / stats models, single source). */
export function hostOf(ev: TrafficEvent): string {
  if (ev.type === "http") {
    return ev.host || ev.detail?.hdp?.server_name || ev.path || "";
  }
  if (ev.type === "connection") return `${ev.server.ip}:${ev.server.port}`;
  if (ev.type === "sse") return ev.host ?? "";
  return "";
}

/** Wire bytes of a row (aux structure / timeline / stats models, single source). */
export function sizeOf(ev: TrafficEvent): number {
  if (ev.type === "http") return ev.request_bytes + ev.response_bytes;
  if (ev.type === "packet") return ev.len;
  if (ev.type === "ws") return ev.len;
  return 0;
}

/** Duration of a row in microseconds (hdp timings fallback). */
export function durationOf(ev: TrafficEvent): number | undefined {
  if (ev.type === "closed") return ev.duration_micros;
  if (ev.type !== "http") return undefined;
  if (ev.duration_micros !== undefined && ev.duration_micros !== null) return ev.duration_micros;
  const t = ev.detail?.hdp?.timings;
  if (t && t.send_start > 0 && t.recv_end > 0 && t.recv_end >= t.send_start) {
    return t.recv_end - t.send_start;
  }
  return undefined;
}

/** Body bytes a row represents (HDP's 大小 column source). */
export function contentBytesOf(ev: TrafficEvent): number | null {
  switch (ev.type) {
    case "http": {
      const hdp = ev.detail?.hdp;
      if (hdp) return hdp.content_size;
      if (ev.tx) return ev.tx.request_unzip_size + ev.tx.response_unzip_size;
      return ev.request_bytes + ev.response_bytes;
    }
    case "packet":
    case "ws":
      return ev.len;
    case "closed":
      return ev.bytes_up + ev.bytes_down;
    case "sse":
      return ev.data.length;
    case "connection":
      return 0;
    default:
      return null;
  }
}

/** Application label: hdp.application → process name + arch suffix. */
export function appLabel(process: ProcessInfo | undefined): string {
  if (!process) return "—";
  const name = process.name || "";
  if (!name) return "—";
  switch (process.arch) {
    case "x86":
      return `${name} x86`;
    case "x64":
      return `${name} x64`;
    case "arm64":
      return `${name} arm64`;
    default:
      return name;
  }
}

export function appOf(ev: TrafficEvent): string {
  if (ev.type === "http") {
    const app = ev.detail?.hdp?.application;
    if (app) return app;
  }
  return appLabel(ev.meta.process);
}

/** The user column: hdp.user → process.user_name → tx.user → SID tail. */
function userRid(sid: string | undefined): string {
  if (!sid) return "";
  const tail = sid.slice(sid.lastIndexOf("-") + 1);
  return tail || sid;
}

export function userOf(ev: TrafficEvent): string {
  if (ev.type === "http") {
    const hdpUser = ev.detail?.hdp?.user;
    if (hdpUser) return hdpUser;
    if (ev.meta.process?.user_name) return ev.meta.process.user_name;
    if (ev.tx?.user) return ev.tx.user;
    return userRid(ev.meta.process?.user_sid) || "—";
  }
  return ev.meta.process?.user_name || userRid(ev.meta.process?.user_sid) || "—";
}

/** Numeric status for cell coloring (undefined = no status). */
export function statusOf(ev: TrafficEvent): number | undefined {
  if (ev.type !== "http") return undefined;
  if (ev.status !== undefined && ev.status !== null) return ev.status;
  const text = ev.detail?.hdp?.status_code;
  if (text) {
    const n = Number(text);
    if (Number.isFinite(n) && n > 0) return n;
  }
  return undefined;
}

/** HDP 状态 column text: hdp.status_code → ev.status → "—". */
export function statusText(ev: TrafficEvent): string {
  if (ev.type !== "http") return "—";
  const hdpStatus = ev.detail?.hdp?.status_code;
  if (hdpStatus) return hdpStatus;
  if (ev.status !== undefined && ev.status !== null) return String(ev.status);
  return "—";
}

/** HDP 类型 column: response content type (hdp first). */
export function typeOf(ev: TrafficEvent): string {
  if (ev.type !== "http") return kindType(ev);
  const hdpType = ev.detail?.hdp?.response_content_type;
  if (hdpType) return hdpType;
  if (ev.content_type) return ev.content_type;
  if (ev.method === "CONNECT") return "tunnel";
  return "—";
}

/** Content type for non-HTTP rows (the 类型 column stays populated). */
function kindType(ev: TrafficEvent): string {
  switch (ev.type) {
    case "packet":
      return "packet";
    case "connection":
      return "connection";
    case "closed":
      return "closed";
    case "tls":
      return "tls/handshake";
    case "ws":
      return "websocket";
    case "sse":
      return "text/event-stream";
    default:
      return "—";
  }
}

/** HDP 域名 column. */
export function domainOf(ev: TrafficEvent): string {
  if (ev.type === "http") {
    const host = ev.host || ev.detail?.hdp?.server_name;
    if (host) return host;
    if (ev.method === "CONNECT" && ev.path) return ev.path.replace(/:\d+$/, "") || "—";
    return "—";
  }
  if (ev.type === "tls") return ev.sni || "—";
  if (ev.type === "sse") return ev.host || "—";
  return "—";
}

/** HDP IP 地址 column: hdp.server_addr → tx.ip_addr → session lookup. */
export function ipOf(ev: TrafficEvent, ctx: RowContext): string {
  if (ev.type === "connection") return `${ev.server.ip}:${ev.server.port}`;
  const sid = ev.meta.session_id;
  if (ev.type === "http") {
    const hdpAddr = ev.detail?.hdp?.server_addr;
    if (hdpAddr) return hdpAddr;
    if (ev.tx?.ip_addr) return ev.tx.ip_addr;
  }
  if (sid !== undefined) {
    const mapped = ctx.serverIps.get(sid);
    if (mapped) return mapped;
  }
  return "—";
}

/** HDP URL column. */
export function urlOf(ev: TrafficEvent, ctx: RowContext): string {
  if (ev.type === "http") {
    const host = ev.host || ev.detail?.hdp?.server_name || "";
    const hdp = ev.detail?.hdp;
    const path = ev.path || (hdp ? `${hdp.url_path}${hdp.extra_info}` : "");
    if (ev.method === "CONNECT") {
      // CONNECT carries the authority (`host:port`) in path; never prefix
      // the host again (would duplicate it).
      return path || host || "—";
    }
    const scheme = host && ctx.tlsHosts.has(host.toLowerCase()) ? "https" : "http";
    return `${scheme}://${host}${path}`;
  }
  if (ev.type === "connection") return `${ev.server.ip}:${ev.server.port}`;
  if (ev.type === "tls" && ev.sni) return ev.sni;
  if (ev.type === "sse" && ev.host) return ev.host;
  return "—";
}

/** Method color bucket (HDP: GET neutral, POST orange, OPTIONS purple, PUT cyan, DELETE red). */
export function methodClass(method: string): string {
  switch (method.toUpperCase()) {
    case "GET":
      return "m-get";
    case "POST":
      return "m-post";
    case "OPTIONS":
      return "m-options";
    case "PUT":
    case "PATCH":
      return "m-put";
    case "DELETE":
      return "m-delete";
    default:
      return "";
  }
}

/** Whether a row paints with the HDP red error tint (5xx responses). */
export function isErrorRow(ev: TrafficEvent): boolean {
  if (ev.type !== "http") return false;
  const status = statusOf(ev);
  return status !== undefined && status >= 500;
}

/**
 * Whether a row paints with the HDP grey undecrypted tint: passthrough TLS
 * rows and error HTTP rows (VerifyError / handshake failure) that are not 5xx.
 */
export function isUndecryptedRow(ev: TrafficEvent): boolean {
  if (ev.type === "tls") return ev.decrypted === false;
  if (ev.type !== "http") return false;
  if (!ev.detail?.hdp?.is_error) return false;
  const status = statusOf(ev);
  return status === undefined || status < 500;
}

/**
 * All 14 display cells for one row. `idx` is filled by the table (it
 * depends on the row's position in the *sorted* view).
 */
export function rowCells(ev: TrafficEvent, ctx: RowContext): Record<ColumnKey, string> {
  const bytes = contentBytesOf(ev);
  const dur = durationOf(ev);

  return {
    idx: "",
    offset: fmtOffset(ev.meta.timestamp_micros, ctx.firstTs),
    dur: fmtDuration(dur),
    method: ev.type === "http" ? ev.method : "—",
    ver: versionOf(ev),
    url: urlOf(ev, ctx),
    status: statusText(ev),
    type: typeOf(ev),
    size: bytes === null ? "—" : ev.type === "http" ? fmtKb(bytes) : fmtSize(bytes),
    speed: ev.type === "http" && bytes !== null ? fmtSpeed(bytes, dur) : "—",
    app: appOf(ev),
    domain: domainOf(ev),
    ip: ipOf(ev, ctx),
    user: userOf(ev),
  };
}

/** Raw status for cell coloring (undefined = no status column value). */
export function statusClassOf(ev: TrafficEvent): string {
  const s = statusOf(ev);
  if (s === undefined) return "";
  // HDP five-tier coloring: 101 tan, 2xx green, 3xx yellow, 4xx orange, 5xx red.
  if (s === 101) return "s-101";
  if (s >= 500) return "s-5xx";
  if (s >= 400) return "s-4xx";
  if (s >= 300) return "s-3xx";
  if (s >= 200) return "s-2xx";
  return "s-other";
}

/** Sort key value for the sortable columns (null = sorts last). */
function sortValue(ev: TrafficEvent, key: SortKey, ctx: RowContext): number | string | null {
  switch (key) {
    case "idx":
    case "offset":
      return ev.meta.timestamp_micros;
    case "dur":
      return durationOf(ev) ?? null;
    case "method":
      return ev.type === "http" ? ev.method : null;
    case "ver":
      return ev.type === "http" ? versionOf(ev) : null;
    case "url":
      return urlOf(ev, ctx);
    case "status":
      return statusOf(ev) ?? null;
    case "type":
      return typeOf(ev);
    case "size":
      return contentBytesOf(ev);
    case "speed": {
      if (ev.type !== "http") return null;
      const bytes = contentBytesOf(ev);
      const dur = durationOf(ev);
      if (bytes === null || dur === undefined || dur <= 0) return null;
      return bytes / dur;
    }
    case "app": {
      const app = appOf(ev);
      return app === "—" ? null : app;
    }
    case "domain": {
      const d = domainOf(ev);
      return d === "—" ? null : d;
    }
    case "ip": {
      const ip = ipOf(ev, ctx);
      return ip === "—" ? null : ip;
    }
    case "user": {
      const u = userOf(ev);
      return u === "—" ? null : u;
    }
    default:
      return null;
  }
}

/**
 * Sort a copy of `events` by `key` (identity when `key` is null so the
 * default capture order — and the fps probe's reference — never churns).
 * Null/absent values always sort last, then a stable timestamp tiebreak
 * keeps the capture order inside equal keys.
 */
export function sortEvents(
  events: readonly TrafficEvent[],
  key: SortKey | null,
  dir: SortDir | null,
  ctx: RowContext,
): TrafficEvent[] {
  if (key === null || dir === null) return events as TrafficEvent[];
  const sign = dir === "asc" ? 1 : -1;
  const keyed = events.map((ev, index) => ({ ev, index, v: sortValue(ev, key, ctx) }));
  keyed.sort((a, b) => {
    // Missing values sink to the bottom regardless of direction.
    if (a.v === null && b.v === null) return a.index - b.index;
    if (a.v === null) return 1;
    if (b.v === null) return -1;
    let cmp: number;
    if (typeof a.v === "number" && typeof b.v === "number") cmp = a.v - b.v;
    else cmp = String(a.v).localeCompare(String(b.v));
    if (cmp === 0) return a.index - b.index; // stable
    return cmp * sign;
  });
  return keyed.map((k) => k.ev);
}

/** Unique facet values for the filter bar (sorted, HDP's dropdowns). */
export interface Facets {
  apps: string[];
  domains: string[];
  types: string[];
  statuses: string[];
  methods: string[];
}

export function deriveFacets(events: readonly TrafficEvent[]): Facets {
  const apps = new Set<string>();
  const domains = new Set<string>();
  const types = new Set<string>();
  const statuses = new Set<string>();
  const methods = new Set<string>();
  for (const ev of events) {
    if (ev.meta.process?.name) apps.add(ev.meta.process.name);
    if (ev.type === "http") {
      const host = ev.host ?? ev.detail?.hdp?.server_name;
      if (host) domains.add(host);
      if (ev.content_type) types.add(ev.content_type);
      if (ev.status !== undefined) statuses.add(String(ev.status));
      methods.add(ev.method);
    } else if (ev.type === "tls" && ev.sni) {
      domains.add(ev.sni);
    } else if (ev.type === "sse" && ev.host) {
      domains.add(ev.host);
    }
  }
  const sorted = (s: Set<string>) => [...s].sort((a, b) => a.localeCompare(b));
  return {
    apps: sorted(apps),
    domains: sorted(domains),
    types: sorted(types),
    statuses: sorted(statuses),
    methods: sorted(methods),
  };
}

/**
 * Status bar summary (HDP style): request count covers HTTP transactions
 * (including CONNECT tunnels and undecrypted error rows), WebSocket / SSE
 * rows and undecrypted TLS rows; bytes and duration follow the same row
 * semantics as the table.
 */
export function summarize(events: readonly TrafficEvent[]): {
  requests: number;
  bytes: number;
  micros: number;
} {
  let requests = 0;
  let bytes = 0;
  let micros = 0;
  for (const ev of events) {
    if (ev.type === "http") {
      requests += 1;
      bytes += contentBytesOf(ev) ?? 0;
      micros += durationOf(ev) ?? 0;
    } else if (ev.type === "ws" || ev.type === "sse") {
      requests += 1;
      bytes += contentBytesOf(ev) ?? 0;
    } else if (ev.type === "tls" && ev.decrypted === false) {
      requests += 1;
    }
  }
  return { requests, bytes, micros };
}

/** Status bar display strings: `N 个请求  XXX.X KB  XXX.X 秒`. */
export interface SummaryText {
  requests: number;
  kb: string;
  seconds: string;
}

export function fmtSummary(s: {
  requests: number;
  bytes: number;
  micros: number;
}): SummaryText {
  return {
    requests: s.requests,
    kb: kb(s.bytes),
    seconds: (s.micros / 1e6).toFixed(1),
  };
}

/** Convenience helper for callers holding an HttpEvent. */
export function hdpOf(ev: HttpEvent) {
  return ev.detail?.hdp;
}

/** Highlight fields an event meta may carry (`EventMeta` subset). */
export interface RowHighlightMeta {
  highlight?: string;
  highlight_dark?: string;
  highlight_light?: string;
  highlight_bold?: boolean;
  highlight_whole_row?: boolean;
}

export interface RowHighlightStyle {
  /** Background color resolved for the active theme. */
  background: string;
  /** Display text should be bold. */
  bold: boolean;
  /** Rule asked to paint the whole row (vs a lighter text highlight). */
  wholeRow: boolean;
  /** Inline style fragment (`background: ...`). */
  style: string;
}

/**
 * Resolve a row's highlight for the active theme: dark reads
 * `highlight_dark ?? highlight`, light reads `highlight_light ?? highlight`
 * (the backend keeps `highlight` as the legacy/fallback color). Any
 * highlight yields at least a background color for backward compatibility.
 */
export function highlightStyle(
  meta: RowHighlightMeta | undefined | null,
  theme: "light" | "dark" = "light",
): RowHighlightStyle | null {
  if (!meta) return null;
  const background =
    theme === "dark" ? (meta.highlight_dark ?? meta.highlight) : (meta.highlight_light ?? meta.highlight);
  if (!background) return null;
  return {
    background,
    bold: meta.highlight_bold === true,
    wholeRow: meta.highlight_whole_row === true,
    style: `background: ${background}`,
  };
}
