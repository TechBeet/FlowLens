/**
 * Row selection, sorting, deletion/undo, bookmarks navigation and facet
 * filtering actions bound to the traffic table and auxiliary panes.
 */
import { nextBookmarkIndex } from "../bookmarks";
import { rowCells, type ColumnKey } from "../columns";
import { bodyText } from "../hdp";
import type { TrafficEvent } from "../eventStore.svelte";
import { dialogs } from "../stores/dialogs.svelte";
import { feedback } from "../stores/feedback.svelte";
import { selection, store } from "../stores/selection.svelte";
import { ui } from "../stores/ui.svelte";

/** Column-header click: asc -> desc -> back to capture order. */
export function toggleSort(key: ColumnKey): void {
  if (selection.sortKey !== key) {
    selection.sortKey = key;
    selection.sortDir = "asc";
  } else if (selection.sortDir === "asc") {
    selection.sortDir = "desc";
  } else {
    selection.sortKey = null;
    selection.sortDir = null;
  }
}

/** Table row click: selecting a row opens the detail pane in the bottom slot. */
export function selectRow(ev: TrafficEvent): void {
  selection.selected = ev;
  ui.activePane = null;
}

/** Row right-click (HDP context menu): row, cell under cursor, position. */
export function openContextMenu(
  ev: TrafficEvent,
  col: ColumnKey | null,
  x: number,
  y: number,
): void {
  dialogs.menu = { ev, col, x, y };
}

export function removeSelectedRow(ev: TrafficEvent): void {
  selection.undoStack.push([ev]);
  const count = store.removeWhere((row) => row === ev);
  if (selection.selected === ev) selection.selected = undefined;
  feedback.notify("ok", `已删除 ${count} 行（Ctrl+Z 可撤销）`);
}

/** Select a row from a pane (messages / statistics) and scroll it into view. */
export function revealEvent(ev: TrafficEvent): void {
  selection.selected = ev;
  ui.table?.scrollToEvent(ev);
  feedback.notify("info", "已定位到对应行");
}

/** Structure pane host/path click: apply (or toggle off) the domain facet. */
export function filterByDomain(host: string, toggle = true): void {
  if (toggle && selection.domain === host) {
    selection.domain = "";
    feedback.notify("info", `已取消域名筛选：${host}`);
  } else {
    selection.domain = host;
    feedback.notify("ok", `已按域名筛选：${host}`);
  }
}

/** Content statistics click: apply the type facet (syncs the toolbar). */
export function filterByType(type: string): void {
  const next = type === "(无)" ? "none" : type;
  selection.typeFilter = next;
  feedback.notify("ok", `已按类型筛选：${type}`);
}

/** F2: select the next bookmark (wrapping) and scroll it into view. */
export function gotoNextBookmark(from?: TrafficEvent): void {
  const idx = nextBookmarkIndex(selection.sorted, selection.bookmarks, from ?? selection.selected);
  if (idx < 0) {
    feedback.notify("info", "没有书签");
    return;
  }
  const ev = selection.sorted[idx];
  selection.selected = ev;
  ui.activePane = null;
  ui.table?.scrollToEvent(ev);
  feedback.notify("info", "已跳转到下一个书签");
}

export function clearAll(): void {
  if (store.events.length > 0) selection.undoStack.push([...store.events]);
  store.reset();
  selection.selected = undefined;
  selection.clearBookmarks();
}

/** Ctrl+Z undo: rows removed by Delete / Ctrl+L are restored here. */
export function undoLastRemove(): void {
  const rows = selection.undoStack.pop();
  if (!rows || rows.length === 0) {
    feedback.notify("info", "没有可撤销的删除操作");
    return;
  }
  for (const row of rows) store.ingest(row);
  store.flush();
  feedback.notify("ok", `已恢复 ${rows.length} 行`);
}

/** http(s) scheme inferred from the captured TLS host set (rowCtx). */
export function schemeOf(ev: TrafficEvent | undefined): "http" | "https" {
  return ev?.type === "http" &&
    ev.host !== undefined &&
    selection.rowCtx.tlsHosts.has(ev.host.toLowerCase())
    ? "https"
    : "http";
}

export function eventUrl(ev: TrafficEvent): string {
  return rowCells(ev, selection.rowCtx).url;
}

export function curlOf(ev: TrafficEvent): string {
  if (ev.type !== "http") return "";
  const lines = [`curl -X ${ev.method} '${eventUrl(ev)}'`];
  for (const [k, v] of ev.detail?.request_headers ?? []) {
    if (k.toLowerCase() === "content-length") continue;
    lines.push(`  -H '${k}: ${v.replace(/'/g, "'\\''")}'`);
  }
  const body = bodyText(ev, "request");
  if (body) {
    lines.push(`  --data-raw '${body.replace(/'/g, "'\\''")}'`);
  }
  return lines.join(" \\\n");
}
