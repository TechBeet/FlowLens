/**
 * Pure models behind the auxiliary panes (Task 8.2):
 *   - 摘要: six-phase timing health + raw/unzip sizes
 *   - 时间线: waterfall bar segments relative to the capture span
 *   - 统计: the four aggregations, column sorting and row click targets
 *
 * Everything here is DOM-free so vitest can cover it in node.
 */
import type { HdpTimings, HttpEvent, TrafficEvent } from "./eventStore.svelte";
import type { AuxRule, StructureChild, StructureGroup } from "./panes/types";
import { durationOf, hostOf, sizeOf } from "./columns";

/* ------------------------------------------------------------------ */
/* Summary: phase timings + raw/unzip sizes                            */
/* ------------------------------------------------------------------ */

export interface PhaseDurations {
  connect: number;
  send: number;
  wait: number;
  receive: number;
  total: number;
}

function spanMicros(from: number, to: number): number {
  return from > 0 && to > 0 && to >= from ? to - from : 0;
}

/** Derive the phase durations (microseconds) from HDP's timings block. */
export function phaseDurations(t: HdpTimings | undefined): PhaseDurations | null {
  if (!t) return null;
  const connect = spanMicros(t.con_start, t.con_end);
  const send = spanMicros(t.send_start, t.send_end);
  const wait = spanMicros(t.send_end, t.recv_start);
  const receive = spanMicros(t.recv_start, t.recv_end);
  const total = spanMicros(t.con_start, t.recv_end) || spanMicros(t.send_start, t.recv_end);
  return { connect, send, wait, receive, total };
}

/** Adaptive duration: ms below one second, seconds above. */
export function fmtDurationAdaptive(micros: number): string {
  if (!Number.isFinite(micros) || micros < 0) return "—";
  if (micros >= 1_000_000) return `${(micros / 1_000_000).toFixed(2)} s`;
  return `${(micros / 1000).toFixed(1)} ms`;
}

/** Fixed millisecond duration with one decimal (stats / timeline tables). */
export function fmtMs(micros: number): string {
  return `${(micros / 1000).toFixed(1)} ms`;
}

/** Type guard for HTTP rows (summary / timeline models). */
export function isHttpEvent(ev: TrafficEvent | undefined): ev is HttpEvent {
  return !!ev && ev.type === "http";
}

/** Stable list key for a rule row (filter / highlight tables). */
export function ruleKey(r: AuxRule): string {
  return r.id !== undefined ? String(r.id) : `${r.kind}:${r.name}`;
}

/** Adaptive byte size (B / KB / MB / GB); "—" when the value is missing. */
export function fmtByteSize(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined || !Number.isFinite(bytes) || bytes < 0) return "—";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export interface SummaryTimings {
  connect: string;
  send: string;
  wait: string;
  receive: string;
  total: string;
}

const EMPTY_TIMINGS: SummaryTimings = {
  connect: "—",
  send: "—",
  wait: "—",
  receive: "—",
  total: "—",
};

/** Formatted phase rows for the 摘要 pane; all "—" without timings. */
export function summaryTimings(ev: HttpEvent | undefined): SummaryTimings {
  const phases = phaseDurations(ev?.detail?.hdp?.timings);
  if (!phases) return EMPTY_TIMINGS;
  return {
    connect: fmtDurationAdaptive(phases.connect),
    send: fmtDurationAdaptive(phases.send),
    wait: fmtDurationAdaptive(phases.wait),
    receive: fmtDurationAdaptive(phases.receive),
    total: fmtDurationAdaptive(phases.total),
  };
}

export interface SummarySizes {
  requestRaw: string;
  requestUnzip: string;
  responseRaw: string;
  responseUnzip: string;
}

const EMPTY_SIZES: SummarySizes = {
  requestRaw: "—",
  requestUnzip: "—",
  responseRaw: "—",
  responseUnzip: "—",
};

/** Formatted raw/unzip sizes from the 23-field tx scalars. */
export function summarySizes(ev: HttpEvent | undefined): SummarySizes {
  const tx = ev?.tx;
  if (!tx) return EMPTY_SIZES;
  return {
    requestRaw: fmtByteSize(tx.request_raw_size),
    requestUnzip: fmtByteSize(tx.request_unzip_size),
    responseRaw: fmtByteSize(tx.response_raw_size),
    responseUnzip: fmtByteSize(tx.response_unzip_size),
  };
}

/* ------------------------------------------------------------------ */
/* Timeline waterfall                                                  */
/* ------------------------------------------------------------------ */

export interface TimelineSpan {
  start: number;
  end: number;
}

export interface TimelineRowInput {
  /** Transaction start (event timestamp, microseconds). */
  ts: number;
  /** Transaction duration when known (microseconds). */
  durMicros: number;
  timings?: HdpTimings;
}

export type WaterfallPhase = "connect" | "send" | "wait" | "receive" | "other";

export interface WaterfallSegment {
  phase: WaterfallPhase;
  /** Percentage offset from the left edge of the capture span (0..100). */
  left: number;
  /** Percentage width inside the capture span (0..100). */
  width: number;
}

/** Start/end bounds of one timeline row (timings win over ts + duration). */
export function timelineRowBounds(row: TimelineRowInput): TimelineSpan {
  const t = row.timings;
  const starts = [row.ts, t?.con_start ?? 0, t?.send_start ?? 0].filter((v) => v > 0);
  const endCandidates = [
    t?.con_end ?? 0,
    t?.send_end ?? 0,
    t?.recv_end ?? 0,
    row.ts + Math.max(0, row.durMicros),
  ].filter((v) => v > 0);
  const start = starts.length > 0 ? Math.min(...starts) : Math.max(0, row.ts);
  const end = endCandidates.length > 0 ? Math.max(start, ...endCandidates) : start;
  return { start, end };
}

/** Overall time span covered by the given timeline rows. */
export function waterfallSpan(rows: readonly TimelineRowInput[]): TimelineSpan {
  if (rows.length === 0) return { start: 0, end: 0 };
  let start = Number.POSITIVE_INFINITY;
  let end = Number.NEGATIVE_INFINITY;
  for (const row of rows) {
    const b = timelineRowBounds(row);
    if (b.start < start) start = b.start;
    if (b.end > end) end = b.end;
  }
  if (!Number.isFinite(start) || !Number.isFinite(end)) return { start: 0, end: 0 };
  return { start, end: Math.max(end, start) };
}

/**
 * Percentage segments for one row's waterfall bar: connect / send / wait /
 * receive when hdp.timings is present, otherwise a single fallback bar.
 */
export function waterfallSegments(
  row: TimelineRowInput,
  span: TimelineSpan,
): WaterfallSegment[] {
  const total = span.end - span.start;
  if (!(total > 0)) return [];
  const clamp = (v: number): number => Math.max(0, Math.min(100, v));
  const toPct = (ts: number): number => clamp(((ts - span.start) / total) * 100);
  const out: WaterfallSegment[] = [];
  const push = (phase: WaterfallPhase, from: number, to: number): void => {
    if (!(from > 0) || !(to > from)) return;
    const left = toPct(from);
    const right = toPct(to);
    if (right <= left) return;
    out.push({ phase, left, width: right - left });
  };
  const t = row.timings;
  if (t) {
    push("connect", t.con_start, t.con_end);
    push("send", t.send_start, t.send_end);
    push("wait", t.send_end, t.recv_start);
    push("receive", t.recv_start, t.recv_end);
  }
  if (out.length === 0) {
    const b = timelineRowBounds(row);
    push("other", b.start, b.end);
  }
  return out;
}

/* ------------------------------------------------------------------ */
/* Structure: host/path breakdown                                      */
/* ------------------------------------------------------------------ */

/** Host/path aggregation for the 结构 pane (hosts and paths by size desc). */
export function structureGroups(events: readonly TrafficEvent[]): StructureGroup[] {
  const hosts = new Map<string, StructureGroup>();
  const paths = new Map<string, Map<string, StructureChild>>();
  for (const ev of events) {
    const host = hostOf(ev);
    if (!host) continue;
    let group = hosts.get(host);
    if (!group) {
      group = { host, count: 0, size: 0, children: [] };
      hosts.set(host, group);
    }
    group.count += 1;
    group.size += sizeOf(ev);
    if (ev.type === "http") {
      const path = ev.path || "/";
      let byPath = paths.get(host);
      if (!byPath) {
        byPath = new Map<string, StructureChild>();
        paths.set(host, byPath);
      }
      let child = byPath.get(path);
      if (!child) {
        child = { path, count: 0, size: 0 };
        byPath.set(path, child);
      }
      child.count += 1;
      child.size += sizeOf(ev);
    }
  }
  const groups = [...hosts.values()];
  for (const group of groups) {
    const byPath = paths.get(group.host);
    group.children = byPath ? [...byPath.values()].sort((a, b) => b.size - a.size) : [];
  }
  return groups.sort((a, b) => b.size - a.size);
}

/** Hosts that the 所有域名 facet can actually match (http/tls/sse rows). */
export function filterableHosts(events: readonly TrafficEvent[]): string[] {
  const hosts: string[] = [];
  for (const ev of events) {
    if (ev.type !== "http" && ev.type !== "tls" && ev.type !== "sse") continue;
    const host =
      ev.type === "http"
        ? (ev.host ?? ev.detail?.hdp?.server_name ?? "")
        : ev.type === "tls"
          ? (ev.sni ?? "")
          : (ev.host ?? "");
    if (host && !hosts.includes(host)) hosts.push(host);
  }
  return hosts;
}

/* ------------------------------------------------------------------ */
/* Statistics: aggregations, sorting, click targets                    */
/* ------------------------------------------------------------------ */

export type StatsPaneId = "stats-domain" | "stats-content" | "stats-duration" | "stats-size";

function statDurOf(ev: TrafficEvent): number {
  return ev.type === "http" ? (durationOf(ev) ?? 0) : 0;
}

function statMethodOf(ev: TrafficEvent): string {
  return ev.type === "http" ? ev.method : "—";
}

function statUrlOf(ev: TrafficEvent): string {
  if (ev.type === "http") return `${ev.host ?? ""}${ev.path ?? ""}`;
  return hostOf(ev);
}

/** Main content type (`type/subtype`, parameters stripped) per HTTP row. */
export function mainContentType(ev: HttpEvent): string {
  const raw =
    ev.content_type ??
    ev.detail?.hdp?.response_content_type ??
    ev.detail?.hdp?.request_content_type ??
    "";
  const main = raw.split(";")[0].trim().toLowerCase();
  return main || "(无)";
}

export interface GroupStatRow {
  /** Group key (host for stats-domain, content type for stats-content). */
  key: string;
  count: number;
  size: number;
  durSum: number;
  /** Average duration in microseconds. */
  avg: number;
  /** First matching event (row click / representative row). */
  event: TrafficEvent;
}

export interface TopStatRow {
  event: TrafficEvent;
  value: number;
  method: string;
  url: string;
}

/** stats-domain: one row per host, ordered by request count desc. */
export function domainStats(events: readonly TrafficEvent[]): GroupStatRow[] {
  const map = new Map<string, GroupStatRow>();
  for (const ev of events) {
    const host = hostOf(ev);
    if (!host) continue;
    let row = map.get(host);
    if (!row) {
      row = { key: host, count: 0, size: 0, durSum: 0, avg: 0, event: ev };
      map.set(host, row);
    }
    row.count += 1;
    row.size += sizeOf(ev);
    row.durSum += statDurOf(ev);
  }
  const rows = [...map.values()];
  for (const row of rows) row.avg = row.count > 0 ? row.durSum / row.count : 0;
  return rows.sort((a, b) => b.count - a.count);
}

/** stats-content: one row per main content type, ordered by count desc. */
export function contentStats(events: readonly TrafficEvent[]): GroupStatRow[] {
  const map = new Map<string, GroupStatRow>();
  for (const ev of events) {
    if (ev.type !== "http") continue;
    const key = mainContentType(ev);
    let row = map.get(key);
    if (!row) {
      row = { key, count: 0, size: 0, durSum: 0, avg: 0, event: ev };
      map.set(key, row);
    }
    row.count += 1;
    row.size += sizeOf(ev);
    row.durSum += statDurOf(ev);
  }
  const rows = [...map.values()];
  for (const row of rows) row.avg = row.count > 0 ? row.durSum / row.count : 0;
  return rows.sort((a, b) => b.count - a.count);
}

/** stats-duration: slowest HTTP requests first, capped at 100 rows. */
export function durationStats(events: readonly TrafficEvent[]): TopStatRow[] {
  return events
    .filter((ev): ev is HttpEvent => ev.type === "http")
    .map((ev) => ({
      event: ev as TrafficEvent,
      value: durationOf(ev) ?? 0,
      method: ev.method,
      url: statUrlOf(ev),
    }))
    .sort((a, b) => b.value - a.value)
    .slice(0, 100);
}

/** stats-size: largest transfers first, capped at 100 rows. */
export function sizeStats(events: readonly TrafficEvent[]): TopStatRow[] {
  return events
    .map((ev) => ({
      event: ev,
      value: sizeOf(ev),
      method: statMethodOf(ev),
      url: statUrlOf(ev),
    }))
    .sort((a, b) => b.value - a.value)
    .slice(0, 100);
}

export type StatSortDir = "asc" | "desc";

export interface StatSortState {
  key: string;
  dir: StatSortDir;
}

/** Next sort state for a header click (numeric starts desc, text starts asc). */
export function nextStatSort(
  current: StatSortState | null,
  clicked: { key: string; numeric: boolean },
): StatSortState {
  if (current && current.key === clicked.key) {
    return { key: clicked.key, dir: current.dir === "asc" ? "desc" : "asc" };
  }
  return { key: clicked.key, dir: clicked.numeric ? "desc" : "asc" };
}

/**
 * Sort statistic rows: numbers numerically, strings with localeCompare;
 * missing values always sink to the bottom; ties keep input order.
 */
export function sortStatRows<T>(
  rows: readonly T[],
  value: (row: T) => number | string | null | undefined,
  dir: StatSortDir,
): T[] {
  const sign = dir === "asc" ? 1 : -1;
  return rows
    .map((row, index) => ({ row, index, v: value(row) }))
    .sort((a, b) => {
      const aMissing = a.v === null || a.v === undefined;
      const bMissing = b.v === null || b.v === undefined;
      if (aMissing && bMissing) return a.index - b.index;
      if (aMissing) return 1;
      if (bMissing) return -1;
      const cmp =
        typeof a.v === "number" && typeof b.v === "number"
          ? a.v - b.v
          : String(a.v).localeCompare(String(b.v));
      if (cmp === 0) return a.index - b.index;
      return cmp * sign;
    })
    .map((entry) => entry.row);
}

export type StatsClickTarget =
  | { kind: "domain"; value: string }
  | { kind: "content-type"; value: string }
  | { kind: "event"; event: TrafficEvent };

/** Row click action per statistics pane (domain/content filter, top select). */
export function statsClickTarget(
  pane: StatsPaneId,
  row: { key?: string; event: TrafficEvent },
): StatsClickTarget {
  if (pane === "stats-domain") return { kind: "domain", value: row.key ?? "" };
  if (pane === "stats-content") return { kind: "content-type", value: row.key ?? "" };
  return { kind: "event", event: row.event };
}
