/**
 * The HDP-style column model for the traffic table (P6.1/P6.5, plan
 * ROADMAP §8): every cell is derived from data the event model already
 * carries — this module is the single, unit-tested definition of what
 * each of the14 columns shows and how rows sort.
 *
 * Pure functions only (vitest runs without a DOM).
 */
import type { TrafficEvent } from "./eventStore.svelte";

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
  { key: "idx", label: "#", width: "52px" },
  { key: "offset", label: "偏移", width: "64px", numeric: true },
  { key: "dur", label: "耗时", width: "64px", numeric: true },
  { key: "method", label: "方法", width: "54px" },
  { key: "ver", label: "版本", width: "74px" },
  { key: "url", label: "URL", width: "440px" },
  { key: "status", label: "状态", width: "50px", numeric: true },
  { key: "type", label: "类型", width: "150px" },
  { key: "size", label: "大小", width: "70px", numeric: true },
  { key: "speed", label: "速度", width: "84px", numeric: true },
  { key: "app", label: "应用程序", width: "118px" },
  { key: "domain", label: "域名", width: "150px" },
  { key: "ip", label: "IP 地址", width: "132px" },
  { key: "user", label: "用户", width: "66px", numeric: true },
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

/** Seconds since capture start,3 decimals (HDP's 偏移 column). */
export function fmtOffset(timestampMicros: number, firstTs: number): string {
  const s = (timestampMicros - firstTs) / 1e6;
  return (s < 0 ? 0 : s).toFixed(3);
}

/** Duration in ms with3 decimals (HDP's 耗时 column); "-" when unknown. */
export function fmtDuration(micros: number | undefined): string {
  if (micros === undefined || micros === null) return "—";
  return `${(micros / 1000).toFixed(3)} ms`;
}

/** Adaptive byte size (B / KB / MB),3 significant decimals. */
export function fmtSize(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "—";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(3)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(3)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(3)} GB`;
}

/** Transfer rate from bytes over a duration (HDP's 速度 column). */
export function fmtSpeed(bytes: number, micros: number | undefined): string {
  if (!micros || micros <= 0 || !Number.isFinite(bytes)) return "—";
  const bytesPerSecond = (bytes / micros) * 1e6;
  return `${fmtSize(Math.round(bytesPerSecond))}/s`;
}

/** HTTP protocol wire label (HDP's 版本 column). */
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

/** The user column: the SID's RID tail (HDP shows e.g. `21306`). */
function userRid(sid: string | undefined): string {
  if (!sid) return "—";
  const tail = sid.slice(sid.lastIndexOf("-") + 1);
  return tail || sid;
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

/** Total bytes a row represents (the 大小 column). */
function rowBytes(ev: TrafficEvent): number | null {
  switch (ev.type) {
    case "http":
      return ev.request_bytes + ev.response_bytes;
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

/**
 * All14 display cells for one row. `idx` is filled by the table (it
 * depends on the row's position in the *sorted* view).
 */
export function rowCells(ev: TrafficEvent, ctx: RowContext): Record<ColumnKey, string> {
  const host = ev.type === "http" ? (ev.host ?? undefined) : ev.type === "tls" ? ev.sni : undefined;
  const sid = ev.meta.session_id;
  const bytes = rowBytes(ev);

  let url = "—";
  if (ev.type === "http") {
    const scheme = host && ctx.tlsHosts.has(host.toLowerCase()) ? "https" : "http";
    url = `${scheme}://${host ?? ""}${ev.path}`;
  } else if (ev.type === "connection") {
    url = `${ev.server.ip}:${ev.server.port}`;
  } else if (ev.type === "tls" && ev.sni) {
    url = ev.sni;
  } else if (ev.type === "sse" && ev.host) {
    url = ev.host;
  }

  const ip =
    ev.type === "connection"
      ? ev.server.ip
      : sid !== undefined
        ? (ctx.serverIps.get(sid) ?? "—")
        : "—";

  return {
    idx: "",
    offset: fmtOffset(ev.meta.timestamp_micros, ctx.firstTs),
    dur:
      ev.type === "http"
        ? fmtDuration(ev.duration_micros)
        : ev.type === "closed"
          ? fmtDuration(ev.duration_micros)
          : "—",
    method: ev.type === "http" ? ev.method : "—",
    ver: ev.type === "http" ? protocolLabel(ev.protocol) : "—",
    url,
    status: ev.type === "http" && ev.status !== undefined ? String(ev.status) : "—",
    type: ev.type === "http" ? (ev.content_type ?? "—") : kindType(ev),
    size: bytes === null ? "—" : fmtSize(bytes),
    speed:
      ev.type === "http" ? fmtSpeed(ev.request_bytes + ev.response_bytes, ev.duration_micros) : "—",
    app: ev.meta.process?.name ?? "—",
    domain: host ?? "—",
    ip,
    user: userRid(ev.meta.process?.user_sid),
  };
}

/** Raw status for cell coloring (undefined = no status column value). */
export function statusOf(ev: TrafficEvent): number | undefined {
  return ev.type === "http" ? ev.status : undefined;
}

/** Sort key value for the sortable columns (null = sorts last). */
function sortValue(ev: TrafficEvent, key: SortKey, ctx: RowContext): number | string | null {
  switch (key) {
    case "idx":
    case "offset":
      return ev.meta.timestamp_micros;
    case "dur":
      if (ev.type === "http" || ev.type === "closed") return ev.duration_micros ?? null;
      return null;
    case "method":
      return ev.type === "http" ? ev.method : null;
    case "ver":
      return ev.type === "http" ? protocolLabel(ev.protocol) : null;
    case "url":
      return rowCells(ev, ctx).url;
    case "status":
      return ev.type === "http" && ev.status !== undefined ? ev.status : null;
    case "type":
      return rowCells(ev, ctx).type;
    case "size":
      return rowBytes(ev);
    case "speed":
      if (ev.type === "http" && ev.duration_micros && ev.duration_micros > 0) {
        return ((ev.request_bytes + ev.response_bytes) / ev.duration_micros) * 1e6;
      }
      return null;
    case "app":
      return ev.meta.process?.name ?? null;
    case "domain":
      return rowCells(ev, ctx).domain === "—" ? null : rowCells(ev, ctx).domain;
    case "ip":
      return rowCells(ev, ctx).ip === "—" ? null : rowCells(ev, ctx).ip;
    case "user":
      return ev.meta.process?.user_sid ?? null;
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
      if (ev.host) domains.add(ev.host);
      if (ev.content_type) types.add(ev.content_type);
      if (ev.status !== undefined) statuses.add(String(ev.status));
      methods.add(ev.method);
    } else if (ev.type === "tls" && ev.sni) {
      domains.add(ev.sni);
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
