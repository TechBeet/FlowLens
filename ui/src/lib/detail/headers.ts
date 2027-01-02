/**
 * Header parsing / filtering helpers for the detail panel (pure, node-tested).
 */
import type { TrafficEvent } from "../eventStore.svelte";
import { normalizeNewlines } from "../hdp";

/** One parsed header line: 名称 | 值 (the first wire line is the head line). */
export interface HeaderRow {
  name: string;
  value: string;
  /** True for the request/status line — rendered with a [请求]/[响应] prefix. */
  head: boolean;
}

/** Split raw header text into two-column rows (首行为请求行/状态码行). */
export function headerRows(text: string): HeaderRow[] {
  const lines = normalizeNewlines(text)
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => l !== "");
  return lines.map((line, i) => {
    const start = line.startsWith(":") ? 1 : 0; // HTTP/2 pseudo-header
    const idx = line.indexOf(":", start);
    if (i === 0 && idx < 0) return { name: line, value: "", head: true };
    if (idx <= 0) return { name: line, value: "", head: false };
    return { name: line.slice(0, idx), value: line.slice(idx + 1).trim(), head: false };
  });
}

/** Case-insensitive 筛选头部 over names and values (status line always kept). */
export function filterHeaderRows(rows: HeaderRow[], query: string): HeaderRow[] {
  const needle = query.trim().toLowerCase();
  if (needle === "") return rows;
  return rows.filter(
    (r) =>
      r.head ||
      r.name.toLowerCase().includes(needle) ||
      r.value.toLowerCase().includes(needle),
  );
}

export function headerValue(
  pairs: [string, string][] | undefined,
  name: string,
): string | undefined {
  return pairs?.find(([k]) => k.toLowerCase() === name)?.[1];
}

/** Content-Type of one side (response prefers the parsed event field). */
export function sideContentType(
  ev: TrafficEvent | undefined,
  which: "request" | "response",
): string | undefined {
  if (!ev || ev.type !== "http") return undefined;
  const detail = ev.detail;
  if (!detail) return undefined;
  if (which === "response") {
    const parsed = ev.content_type;
    return parsed ?? headerValue(detail.response_headers, "content-type");
  }
  return headerValue(detail.request_headers, "content-type");
}
