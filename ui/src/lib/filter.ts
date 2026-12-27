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

/**
 * Text one row matches against (session, kind, endpoints, HTTP fields,
 * and — since P-full-search — every observed header pair and the inline
 * body content, i.e. HDP's cross URL/header/body search).
 */
function haystack(ev: TrafficEvent): string {
  const head = `session ${ev.meta.session_id ?? ""} `;
  switch (ev.type) {
    case "packet":
      return `${head}packet ${ev.len} ${ev.preview_hex}`;
    case "connection":
      return `${head}connection ${ev.client.ip}:${ev.client.port} ${ev.server.ip}:${ev.server.port} ${ev.mid_stream ? "mid-stream" : ""}`;
    case "http": {
      let base = `${head}http ${ev.method} ${ev.host ?? ""} ${ev.path} ${ev.status ?? ""} ${ev.content_type ?? ""}`;
      const detail = ev.detail;
      if (detail) {
        for (const [k, v] of detail.request_headers) base += ` ${k} ${v}`;
        for (const [k, v] of detail.response_headers) base += ` ${k} ${v}`;
        if (detail.request_body) base += ` ${detail.request_body}`;
        if (detail.response_body) base += ` ${detail.response_body}`;
      }
      return base;
    }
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

/**
 * Lower-cased haystack with a per-row cache: the search text of a row
 * never changes after ingest, so typing in a 10k-row table costs one
 * `includes` per row instead of re-concatenating every keystroke.
 */
const textCache = new WeakMap<TrafficEvent, string>();

function searchText(ev: TrafficEvent): string {
  let text = textCache.get(ev);
  if (text === undefined) {
    text = haystack(ev).toLowerCase();
    textCache.set(ev, text);
  }
  return text;
}

/**
 * Type facet: the toolbar offers friendly buckets (JSON/HTML/图片/CSS/JS…)
 * plus raw MIME values from the live facets. Static buckets must match by
 * content-type family — an exact `=== "json"` never matches
 * `application/json` (the old behavior silently filtered nothing).
 */
function typePass(ev: TrafficEvent, type: string): boolean {
  if (ev.type !== "http") return false;
  const ct = (ev.content_type ?? "").toLowerCase();
  switch (type) {
    case "json":
      return ct.includes("json");
    case "xml":
      return ct.includes("xml");
    case "form":
      return ct.includes("x-www-form-urlencoded") || ct.includes("multipart/form-data");
    case "html":
      return ct.includes("html");
    case "text":
      return ct.startsWith("text/") && !ct.includes("html");
    case "image":
      return ct.startsWith("image/");
    case "css":
      return ct.includes("css");
    case "js":
      return ct.includes("javascript") || ct.includes("ecmascript");
    case "binary":
      return (
        ct !== "" &&
        !ct.includes("json") &&
        !ct.includes("xml") &&
        !ct.includes("html") &&
        !ct.includes("css") &&
        !ct.startsWith("text/")
      );
    case "none":
      return ct === "";
    default:
      return ev.content_type === type;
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
  if (type !== "" && !typePass(ev, type)) return false;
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
    if (query !== "" && !searchText(ev).includes(query)) continue;
    if (!facetPass(ev, f)) continue;
    out.push(ev);
  }
  return out;
}
