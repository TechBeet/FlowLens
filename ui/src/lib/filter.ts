/**
 * Row filtering for the traffic table (M2/W4 filter bar).
 *
 * Pure functions so the predicate is unit-testable in node (vitest runs
 * without a DOM); the component only owns the filter state.
 */
import type { TrafficEvent } from "./eventStore.svelte";

export type RowKind = TrafficEvent["type"];
export const ROW_KINDS: readonly RowKind[] = [
  "packet",
  "connection",
  "http",
  "closed",
  "tls",
  "ws",
  "sse",
];

export interface RowFilter {
  /** Selected kinds; `null` means every kind passes. */
  kinds: readonly RowKind[] | null;
  /** Free text, matched case-insensitively as a substring. */
  query: string;
  /** Exact process name (HDP's 所有应用 dropdown); absent/`""` = all. */
  app?: string;
  /** Exact host/SNI (HDP's 所有域名 dropdown); absent/`""` = all. */
  domain?: string;
  /** Exact content type; absent/`""` = all. */
  type?: string;
  /** Exact status code as text; absent/`""` = all. */
  status?: string;
  /** Exact HTTP method; absent/`""` = all. */
  method?: string;
}

/** The filter a fresh session starts with: show everything. */
export const EMPTY_FILTER: RowFilter = {
  kinds: null,
  query: "",
  app: "",
  domain: "",
  type: "",
  status: "",
  method: "",
};

/** Whether a filter would pass every row (no UI work needed). */
export function isIdentityFilter(f: RowFilter): boolean {
  return (
    (f.kinds === null || f.kinds.length === ROW_KINDS.length) &&
    f.query.trim() === "" &&
    (f.app ?? "") === "" &&
    (f.domain ?? "") === "" &&
    (f.type ?? "") === "" &&
    (f.status ?? "") === "" &&
    (f.method ?? "") === ""
  );
}

/** Text one row matches against (session, kind, endpoints, HTTP fields). */
function haystack(ev: TrafficEvent): string {
  const head = `session ${ev.meta.session_id ?? ""} `;
  switch (ev.type) {
    case "packet":
      return `${head}packet ${ev.len} ${ev.preview_hex}`;
    case "connection":
      return `${head}connection ${ev.client.ip}:${ev.client.port} ${ev.server.ip}:${ev.server.port} ${ev.mid_stream ? "mid-stream" : ""}`;
    case "http":
      return `${head}http ${ev.method} ${ev.host ?? ""} ${ev.path} ${ev.status ?? ""} ${ev.content_type ?? ""}`;
    case "closed":
      return `${head}closed ${ev.reason} ${ev.bytes_up} ${ev.bytes_down}`;
    case "tls":
      return `${head}tls ${ev.handshake} ${ev.sni ?? ""} ${ev.cipher ?? ""} ${ev.version ?? ""}`;
    case "ws":
      return `${head}ws ${ev.kind} ${ev.preview ?? ""} ${ev.close_code ?? ""}`;
    case "sse":
      return `${head}sse #${ev.offset} ${ev.event ?? ""} ${ev.id ?? ""} ${ev.data} ${ev.host ?? ""}`;
  }
}

/** Which rows a structured facet accepts for one event (`""` = no constraint). */
function facetPass(ev: TrafficEvent, f: RowFilter): boolean {
  const app = f.app ?? "";
  const domain = f.domain ?? "";
  const type = f.type ?? "";
  const status = f.status ?? "";
  const method = f.method ?? "";
  if (app !== "" && !(ev.meta.process?.name === app)) return false;
  if (domain !== "") {
    const host = ev.type === "http" ? ev.host : ev.type === "tls" ? ev.sni : undefined;
    if (host !== domain) return false;
  }
  if (type !== "" && !(ev.type === "http" && ev.content_type === type)) return false;
  if (
    status !== "" &&
    !(ev.type === "http" && ev.status !== undefined && String(ev.status) === status)
  )
    return false;
  if (method !== "" && !(ev.type === "http" && ev.method === method)) return false;
  return true;
}

/**
 * Rows matching `f`, in input order.
 *
 * An identity filter returns the input array itself (same reference), so a
 * `$derived` over it does not churn when nothing is filtered.
 */
export function filterEvents(events: readonly TrafficEvent[], f: RowFilter): TrafficEvent[] {
  if (isIdentityFilter(f)) return events as TrafficEvent[];
  const query = f.query.trim().toLowerCase();
  const out: TrafficEvent[] = [];
  for (const ev of events) {
    if (f.kinds !== null && f.kinds.length < ROW_KINDS.length && !f.kinds.includes(ev.type))
      continue;
    if (query !== "" && !haystack(ev).toLowerCase().includes(query)) continue;
    if (!facetPass(ev, f)) continue;
    out.push(ev);
  }
  return out;
}
