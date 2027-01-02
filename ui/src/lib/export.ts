/**
 * Table / session export formatting (pure functions, no IO): every format
 * renders the same 14 display columns the traffic table shows
 * (`columns.ts` is the single source for both).
 *
 * Disk IO is deliberately NOT here — the caller wires it through the
 * shell commands `save_content` (write) and `read_file` (read):
 *
 * ```ts
 * import { invoke } from "@tauri-apps/api/core";
 * import { serializeSession, parseSession } from "./export";
 *
 * // 会话保存 (menu 保存会话):
 * const json = serializeSession(store.events);
 * const saved = await invoke<string>("save_content", {
 *   content: json, filename: "flowlens-session.json", // absolute path honored
 * });
 *
 * // 会话加载 (menu 打开会话):
 * const text = await invoke<string>("read_file", { path: savedPath });
 * for (const row of parseSession(text)) store.ingest(row);
 * store.flush();
 *
 * // 设置导出/导入同理: JSON.stringify(settings) -> save_content,
 * // read_file -> JSON.parse + 字段校验.
 * ```
 */
import type { TrafficEvent } from "./eventStore.svelte";
import {
  COLUMNS,
  buildRowContext,
  rowCells,
  sortEvents,
  type ColumnDef,
  type SortDir,
  type SortKey,
} from "./columns";
import { EMPTY_FILTER, filterEvents, type RowFilter } from "./filter";

/** One display row of cells, in the given column order. */
function gridOf(
  events: readonly TrafficEvent[],
  columns: readonly ColumnDef[],
): string[][] {
  const ctx = buildRowContext(events);
  return events.map((ev) => {
    const cells = rowCells(ev, ctx);
    return columns.map((col) => cells[col.key]);
  });
}

/** Quote a cell when it contains the separator, a quote or a newline
 * (CSV-style doubling — also used for the TSV escape). */
function delimitCell(value: string, sep: string): string {
  const needsQuote =
    value.includes(sep) || value.includes('"') || value.includes("\n") || value.includes("\r");
  if (!needsQuote) return value;
  return `"${value.replaceAll('"', '""')}"`;
}

/**
 * Generic delimited export: header row (column labels) + one row per
 * event, cells joined with `sep` (e.g. `"\t"` or `","`). Cells containing
 * the separator / quotes / newlines are CSV-quoted.
 */
export function rowsToDelimited(
  events: readonly TrafficEvent[],
  columns: readonly ColumnDef[],
  sep: string,
): string {
  const lines: string[] = [];
  lines.push(columns.map((col) => delimitCell(col.label, sep)).join(sep));
  for (const row of gridOf(events, columns)) {
    lines.push(row.map((cell) => delimitCell(cell, sep)).join(sep));
  }
  return lines.join("\n");
}

/** Tab-separated table export with header (单元格内 tab/换行按 TSV 惯例转义). */
export function toTsv(events: readonly TrafficEvent[]): string {
  return rowsToDelimited(events, COLUMNS, "\t");
}

/** Structured JSON export: column metadata + rows keyed by column key. */
export function toJson(events: readonly TrafficEvent[]): string {
  const ctx = buildRowContext(events);
  const doc = {
    format: "flowlens-table",
    version: 1,
    exportedAt: new Date().toISOString(),
    columns: COLUMNS.map((col) => ({ key: col.key, label: col.label })),
    rows: events.map((ev) => {
      const cells = rowCells(ev, ctx);
      const row: Record<string, string> = {};
      for (const col of COLUMNS) row[col.key] = cells[col.key];
      return row;
    }),
  };
  return JSON.stringify(doc, null, 2);
}

/** XML escape for text nodes *and* attribute values. */
function xmlEscape(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&apos;");
}

/** Well-formed XML export: `<?xml ...?><rows exportedAt="..."><row>...`. */
export function toXml(events: readonly TrafficEvent[]): string {
  const ctx = buildRowContext(events);
  const out: string[] = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    `<rows exportedAt="${xmlEscape(new Date().toISOString())}">`,
  ];
  for (const ev of events) {
    const cells = rowCells(ev, ctx);
    out.push("  <row>");
    for (const col of COLUMNS) {
      out.push(`    <col name="${xmlEscape(col.key)}">${xmlEscape(cells[col.key])}</col>`);
    }
    out.push("  </row>");
  }
  out.push("</rows>");
  return out.join("\n");
}

/** CSV with a UTF-8 BOM + CRLF line endings so Excel opens it directly. */
export function toExcelCsv(events: readonly TrafficEvent[]): string {
  const rows = [["\uFEFF" + COLUMNS.map((col) => delimitCell(col.label, ",")).join(",")]];
  for (const row of gridOf(events, COLUMNS)) {
    rows.push(row.map((cell) => delimitCell(cell, ",")));
  }
  return rows.map((row) => row.join(",")).join("\r\n");
}

/** Visible table rows: filter first, then the active column sort. */
export function visibleRows(
  events: readonly TrafficEvent[],
  filter: RowFilter = EMPTY_FILTER,
  sortKey: SortKey | null = null,
  sortDir: SortDir | null = null,
): TrafficEvent[] {
  const filtered = filterEvents(events, filter);
  if (sortKey === null || sortDir === null) return filtered;
  return sortEvents(filtered, sortKey, sortDir, buildRowContext(events));
}

/** Local-time `YYYYMMDD-HHMMSS` export stamp (no colons for Windows paths). */
export function exportStamp(now: Date = new Date()): string {
  const p = (n: number): string => String(n).padStart(2, "0");
  return (
    `${now.getFullYear()}${p(now.getMonth() + 1)}${p(now.getDate())}` +
    `-${p(now.getHours())}${p(now.getMinutes())}${p(now.getSeconds())}`
  );
}

/** Timestamped default filename, e.g. `flowlens-export-20270102-153000.json`. */
export function exportFilename(ext: string, now: Date = new Date()): string {
  const clean = ext.replace(/^\./, "");
  return `flowlens-export-${exportStamp(now)}.${clean}`;
}

/** Portable settings document (导出设置 / 导入设置). */
export interface AppSettings {
  theme: "light" | "dark";
  layout: "bottom" | "right";
  autoScroll: boolean;
  showRaw: boolean;
  /** Bookmarked row keys (`bookmarks.ts::eventKey`). */
  bookmarks: string[];
  /** Rule profiles snapshot from `rules_export` (optional). */
  rules?: unknown;
}

export function serializeSettings(settings: AppSettings): string {
  const doc: Record<string, unknown> = {
    theme: settings.theme,
    layout: settings.layout,
    autoScroll: settings.autoScroll,
    showRaw: settings.showRaw,
    bookmarks: settings.bookmarks,
  };
  if (settings.rules !== undefined) doc.rules = settings.rules;
  return JSON.stringify(doc, null, 2);
}

/** Parse + validate an imported settings document (throws on bad JSON). */
export function parseSettings(raw: string | unknown): Partial<AppSettings> {
  let doc: unknown = raw;
  if (typeof raw === "string") {
    try {
      doc = JSON.parse(raw);
    } catch (e) {
      throw new Error(`设置解析失败: ${String(e)}`, { cause: e });
    }
  }
  if (typeof doc !== "object" || doc === null || Array.isArray(doc)) {
    throw new Error("设置解析失败: 不是 JSON 对象");
  }
  const o = doc as Record<string, unknown>;
  const out: Partial<AppSettings> = {};
  if (o.theme === "light" || o.theme === "dark") out.theme = o.theme;
  if (o.layout === "bottom" || o.layout === "right") out.layout = o.layout;
  if (typeof o.autoScroll === "boolean") out.autoScroll = o.autoScroll;
  if (typeof o.showRaw === "boolean") out.showRaw = o.showRaw;
  if (Array.isArray(o.bookmarks)) {
    out.bookmarks = o.bookmarks.filter((b): b is string => typeof b === "string");
  }
  if (o.rules !== undefined && o.rules !== null) out.rules = o.rules;
  return out;
}

// ---------------------------------------------------------------------------
// Session serialization (保存/打开会话 — disk IO via save_content / read_file,
// see the wiring example at the top of this file)
// ---------------------------------------------------------------------------

/** Serialize the event rows into a versioned session document. */
export function serializeSession(events: readonly TrafficEvent[]): string {
  return JSON.stringify(
    { format: "flowlens-session", version: 1, events },
    null,
    2,
  );
}

/** Parse a session document written by {@link serializeSession}.
 * Throws on malformed JSON or a missing/mismatched format marker. */
export function parseSession(text: string): TrafficEvent[] {
  let doc: unknown;
  try {
    doc = JSON.parse(text);
  } catch (e) {
    throw new Error(`会话解析失败: ${String(e)}`, { cause: e });
  }
  if (typeof doc !== "object" || doc === null) {
    throw new Error("会话解析失败: 不是 JSON 对象");
  }
  const { format, version, events } = doc as { format?: unknown; version?: unknown; events?: unknown };
  if (format !== "flowlens-session") {
    throw new Error(`会话格式标记不匹配: ${JSON.stringify(format)} (期望 "flowlens-session")`);
  }
  if (version !== 1) {
    throw new Error(`会话版本不支持: ${JSON.stringify(version)} (期望 1)`);
  }
  if (!Array.isArray(events)) {
    throw new Error("会话解析失败: events 不是数组");
  }
  return events as TrafficEvent[];
}
