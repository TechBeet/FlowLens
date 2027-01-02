/**
 * Pure formatting / status helpers for the detail panel (extracted from
 * DetailPanel.svelte, vitest-tested without a DOM).
 */
import { fmtDuration } from "../columns";
import type { HttpEvent, TrafficEvent } from "../eventStore.svelte";

/** Non-HTTP traffic rows (rendered by the single-pane view). */
export type NonHttpEvent = Exclude<TrafficEvent, HttpEvent>;

export function formatTime(micros: number): string {
  const d = new Date(micros / 1000);
  const hh = String(d.getHours()).padStart(2, "0");
  const mm = String(d.getMinutes()).padStart(2, "0");
  const ss = String(d.getSeconds()).padStart(2, "0");
  const ms = String(d.getMilliseconds()).padStart(3, "0");
  return `${hh}:${mm}:${ss}.${ms}`;
}

export function endpoint(ep: { ip: string; port: number }): string {
  return `${ep.ip}:${ep.port}`;
}

export function micros(value: number | undefined): string {
  return value === undefined ? "—" : `${value} µs`;
}

/** Wire protocol label for the pane badge. */
export function protocolLabel(p: string | undefined): string {
  switch (p) {
    case "http2":
      return "HTTP/2";
    case "grpc":
      return "gRPC";
    default:
      return "HTTP/1.1";
  }
}

/** Any captured response content → the 响应 side tab stays clickable. */
export function hasResponseOf(ev: TrafficEvent | undefined): boolean {
  if (ev?.type !== "http") return false;
  const d = ev.detail;
  const h = d?.hdp;
  return (
    ev.status !== undefined ||
    (h?.status_code ?? "") !== "" ||
    (h?.response_header_raw?.trim() ?? "") !== "" ||
    (d?.response_headers.length ?? 0) > 0 ||
    !!d?.response_body ||
    !!d?.response_body_ref ||
    (h?.response_content.length ?? 0) > 0
  );
}

/** Response status text for the pane head (HDP status_code first). */
export function respStatusOf(ev: TrafficEvent | undefined): string | undefined {
  if (ev?.type !== "http") return undefined;
  const code = ev.detail?.hdp?.status_code || (ev.status !== undefined ? String(ev.status) : "");
  return code || undefined;
}

/**
 * M6 plan §10 重放: one transaction id (`{connection}-{timestamp}`,
 * the same shape `TransactionDetail::id()` builds) resends the row.
 */
export function transactionId(ev: TrafficEvent): string | null {
  if (ev.type !== "http" || !ev.tx) return null;
  return `${ev.tx.connection_id}-${ev.meta.timestamp_micros}`;
}

export function replayNoteForResult(res: { accepted?: number } | null | undefined): string {
  const accepted = res?.accepted ?? 0;
  return accepted > 0
    ? `replay accepted (${accepted}); watch the table for the new row`
    : "replay was not accepted (unknown transaction id)";
}

export function replayNoteForError(error: unknown): string {
  return `replay failed: ${String(error)}`;
}

/** SSE / content-block timing label relative to the row timestamp. */
export function relativeTiming(eventTimestamp: number | undefined, timingMicros: number): string {
  if (eventTimestamp === undefined || !timingMicros) return "—";
  return fmtDuration(Math.max(0, timingMicros - eventTimestamp));
}
