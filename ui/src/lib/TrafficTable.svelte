<script lang="ts">
  import type { TrafficEvent } from "./eventStore.svelte";
  import {
    COLUMNS,
    highlightStyle,
    isErrorRow,
    isUndecryptedRow,
    methodClass,
    rowCells,
    statusClassOf,
    type ColumnKey,
    type RowContext,
    type SortDir,
  } from "./columns";

  interface Props {
    events?: TrafficEvent[];
    rowHeight?: number;
    /** Currently inspected row (matched by reference). */
    selected?: TrafficEvent;
    /** Precomputed lookups (capture start, TLS hosts, session IPs). */
    context: RowContext;
    /** Active sort column/direction (`null` = capture order). */
    sortKey?: ColumnKey | null;
    sortDir?: SortDir | null;
    /** Active color theme for highlight rules (`light` default). */
    theme?: "light" | "dark";
    onselect?: (ev: TrafficEvent) => void;
    /** Column header click (the table renders the arrow itself). */
    onsort?: (key: ColumnKey) => void;
    /** Row right-click (HDP context menu): row, cell under cursor, position. */
    oncontextmenu?: (ev: TrafficEvent, col: ColumnKey | null, x: number, y: number) => void;
    /** Rows marked as bookmarks (context-menu 书签). */
    bookmarked?: TrafficEvent[];
  }
  let {
    events = [],
    rowHeight = 30,
    selected = undefined,
    context,
    sortKey = null,
    sortDir = null,
    theme = "light",
    onselect,
    onsort,
    oncontextmenu,
    bookmarked = [],
  }: Props = $props();

  /** Header height: rows start below the sticky header row. */
  const HEADER_H = 30;
  const overscan = 6;
  let viewport: HTMLDivElement | undefined = $state();
  let viewportHeight = $state(600);
  let scrollTop = $state(0);

  let totalHeight = $derived(events.length * rowHeight);
  let first = $derived(Math.max(0, Math.floor(scrollTop / rowHeight) - overscan));
  let last = $derived(
    Math.min(events.length, Math.ceil((viewportHeight - HEADER_H) / rowHeight) + overscan + first),
  );
  let visible = $derived(events.slice(first, last));

  /** Column tracks: fixed widths with a flexible URL column (HDP style). */
  let template = $derived(
    COLUMNS.map((c) => (c.key === "url" ? "minmax(140px, 1fr)" : c.width)).join(" "),
  );

  /** Probe driver hooks (fps/replay probes drive the real component). */
  export function scrollTo(y: number): void {
    if (!viewport) return;
    viewport.scrollTop = y;
    scrollTop = y;
  }

  export function maxScroll(): number {
    return Math.max(0, totalHeight + HEADER_H - viewportHeight);
  }

  /** Rows currently mounted in the DOM window (replay probe hook). */
  export function renderedCount(): number {
    return visible.length;
  }

  /** Scroll the virtualized viewport so `ev` is visible (bookmark jumps). */
  export function scrollToEvent(ev: TrafficEvent): boolean {
    const idx = events.indexOf(ev);
    if (idx < 0 || !viewport) return false;
    const rowTop = HEADER_H + idx * rowHeight;
    const rowBottom = rowTop + rowHeight;
    const viewTop = viewport.scrollTop;
    const viewBottom = viewTop + viewportHeight;
    if (rowTop < viewTop + HEADER_H) {
      viewport.scrollTop = Math.max(0, rowTop - HEADER_H);
    } else if (rowBottom > viewBottom) {
      viewport.scrollTop = rowBottom - viewportHeight;
    }
    scrollTop = viewport.scrollTop;
    return true;
  }

  /** The header renders exactly this many cells (P6.1 column contract). */
  export function columnCount(): number {
    return COLUMNS.length;
  }

  function onScroll(event: Event): void {
    scrollTop = (event.currentTarget as HTMLDivElement).scrollTop;
  }

  function statusClass(ev: TrafficEvent): string {
    return statusClassOf(ev);
  }

  function ariaSort(key: ColumnKey): "ascending" | "descending" | "none" {
    if (sortKey !== key) return "none";
    return sortDir === "asc" ? "ascending" : "descending";
  }
</script>

<div class="viewport" bind:this={viewport} bind:clientHeight={viewportHeight} onscroll={onScroll}>
  <div class="grid header" style="grid-template-columns: {template}" role="row">
    {#each COLUMNS as col (col.key)}
      <button
        class="hcell"
        class:numeric={col.numeric}
        class:active={sortKey === col.key}
        aria-sort={ariaSort(col.key)}
        title="按{col.label}排序"
        onclick={() => onsort?.(col.key)}
      >
        {col.label}{#if sortKey === col.key}&nbsp;{sortDir === "asc" ? "▲" : "▼"}{/if}
      </button>
    {/each}
  </div>
  <div class="spacer" style="height: {totalHeight}px"></div>
  <div class="rows" style="transform: translateY({first * rowHeight}px)">
    {#each visible as ev, i (first + i)}
      {@const cells = rowCells(ev, context)}
      {@const hl = highlightStyle(ev.meta, theme)}
      <div
        class="row grid"
        class:selected={ev === selected}
        class:alt={(first + i) % 2 === 1}
        class:error={isErrorRow(ev)}
        class:undecrypted={isUndecryptedRow(ev)}
        class:hbold={hl?.bold === true}
        class:hwhole={hl?.wholeRow === true}
        style="grid-template-columns: {template}; height: {rowHeight}px{hl ? `; ${hl.style}` : ''}"
        role="button"
        tabindex="0"
        aria-pressed={ev === selected}
        onclick={() => onselect?.(ev)}
        oncontextmenu={(e) => {
          e.preventDefault();
          onselect?.(ev);
          const target = e.target as HTMLElement;
          const col = target.closest("[data-col]")?.getAttribute("data-col") as ColumnKey | null;
          oncontextmenu?.(ev, col, e.clientX, e.clientY);
        }}
        onkeydown={(e) => {
          if (e.key === "Enter" || e.key === " ") {
            e.preventDefault();
            onselect?.(ev);
          }
        }}
      >
        <span class="idx" data-col="idx" title={ev.meta.process?.exe_path ?? ""}>{first + i + 1}</span>
        <span class="num" data-col="offset">{cells.offset}</span>
        <span class="num" data-col="dur">{cells.dur}</span>
        <span class="method {methodClass(cells.method)}" data-col="method">{cells.method}</span>
        <span class="ver" data-col="ver">{cells.ver}</span>
        <span class="url" class:https={cells.url.startsWith("https://")} data-col="url">
          {#if bookmarked.includes(ev)}
            <span class="badge bm" title="书签">★</span>
          {/if}
          {#if ev.type === "http" && ev.replayed_from}
            <span class="badge replay" title="由 {ev.replayed_from} 重放产生">重放</span>
          {/if}
          {#if ev.type === "http" && ev.mocked}
            <span class="badge mock" title="由自动响应规则在本地应答">模拟</span>
          {/if}
          {cells.url}
        </span>
        <span class="num status {statusClass(ev)}" data-col="status">{cells.status}</span>
        <span class="type" data-col="type">{cells.type}</span>
        <span class="num" data-col="size">{cells.size}</span>
        <span class="num" class:sp-zero={parseFloat(cells.speed) < 100} data-col="speed">{cells.speed}</span>
        <span
          class="app"
          data-col="app"
          title={ev.type === "http" && ev.detail?.hdp?.application
            ? ev.detail.hdp.application
            : (ev.meta.process?.exe_path ?? "")}>{cells.app}</span
        >
        <span class="domain" data-col="domain">{cells.domain}</span>
        <span class="ip" data-col="ip">{cells.ip}</span>
        <span class="num" data-col="user">{cells.user}</span>
      </div>
    {/each}
  </div>
</div>

<style>
  .viewport {
    position: relative;
    height: 100%;
    overflow: auto;
    contain: strict;
    background: var(--bg);
    font-family: "Segoe UI", "Microsoft YaHei UI", "Microsoft YaHei", sans-serif;
    font-size: 12px;
    color: var(--text);
  }
  /* Shared track geometry for the header and every row so the columns
   * always line up; min-content (the sum of the track minimums) keeps the
   * fixed columns from squeezing on narrow windows without letting a long
   * URL widen its own row (max-content did that and broke alignment). */
  .grid {
    display: grid;
    align-items: center;
    gap: 4px;
    padding: 0 6px;
    min-width: min-content;
    width: 100%;
    box-sizing: border-box;
  }
  .header {
    position: sticky;
    top: 0;
    z-index: 3;
    height: 30px;
    background: var(--bg-input);
    border-bottom: 1px solid var(--border);
    font-size: 12px;
    color: var(--text-dim);
    user-select: none;
  }
  .hcell {
    background: none;
    border: none;
    border-right: 1px solid var(--border);
    padding: 0 4px;
    margin: 0;
    font: inherit;
    color: inherit;
    text-align: left;
    cursor: pointer;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .hcell:last-child {
    border-right: none;
  }
  .hcell:hover {
    color: var(--text);
  }
  .hcell.active {
    color: var(--accent);
    font-weight: 600;
  }
  .hcell.numeric {
    text-align: right;
  }
  .spacer {
    width: 1px;
  }
  .rows {
    position: absolute;
    top: 30px; /* below the sticky header */
    left: 0;
    right: 0;
    will-change: transform;
  }
  .row {
    border-bottom: 1px solid var(--border);
    white-space: nowrap;
    cursor: pointer;
  }
  /* HDP column separators run through the data area. */
  .row > span {
    border-right: 1px solid var(--border);
  }
  .row.alt {
    background: var(--row-alt);
  }
  .row:hover {
    background: var(--row-hover);
  }
  .row.error {
    background: rgba(248, 81, 73, 0.12);
  }
  .row.error:hover {
    background: rgba(248, 81, 73, 0.2);
  }
  /* HDP paints undecrypted / VerifyError rows grey instead of red. */
  .row.undecrypted {
    background: rgba(128, 128, 128, 0.14);
  }
  .row.undecrypted:hover {
    background: rgba(128, 128, 128, 0.24);
  }
  .row.undecrypted > span {
    color: var(--text-dim);
  }
  .row.selected {
    background: var(--row-selected);
    outline: 1px dashed var(--text-dim);
    outline-offset: -1px;
  }
  /* A Highlighting rule paints the row with its own color (inline
   * style), so selection stays visible through the ring above. */
  .row.selected .url {
    color: var(--text);
  }
  .row.hbold > span {
    font-weight: 700;
  }
  .row.hwhole {
    outline: 1px solid rgba(0, 0, 0, 0.12);
    outline-offset: -1px;
  }
  .badge {
    display: inline-block;
    border: 1px solid var(--border);
    border-radius: 3px;
    padding: 0 4px;
    margin-right: 5px;
    font-size: 10px;
    letter-spacing: 0.3px;
    vertical-align: 1px;
  }
  .badge.replay {
    color: var(--accent);
    border-color: var(--border);
    background: var(--bg-input);
  }
  .badge.mock {
    color: var(--status-3xx);
    border-color: var(--border);
    background: var(--bg-input);
  }
  .badge.bm {
    color: var(--status-3xx);
    border-color: var(--border);
    background: var(--bg-input);
  }
  .idx {
    color: var(--text-dim);
    text-align: right;
    padding-right: 4px;
    overflow: hidden;
    font-family: Consolas, "Cascadia Mono", monospace;
  }
  .num {
    text-align: right;
    color: var(--text);
    overflow: hidden;
    text-overflow: ellipsis;
    font-family: Consolas, "Cascadia Mono", monospace;
  }
  .method {
    color: var(--text);
    overflow: hidden;
    font-weight: 600;
  }
  .method.m-get {
    color: var(--text);
  }
  .method.m-post {
    color: var(--method-post);
  }
  .method.m-options {
    color: var(--method-options);
  }
  .method.m-put {
    color: var(--method-put);
  }
  .method.m-delete {
    color: var(--status-5xx);
  }
  .ver {
    color: var(--text-dim);
    overflow: hidden;
  }
  .url {
    overflow: hidden;
    text-overflow: ellipsis;
    color: var(--text);
  }
  .url.https {
    color: var(--accent);
  }
  .num.sp-zero {
    color: var(--status-5xx);
  }
  .status.s-2xx {
    color: var(--status-2xx);
    font-weight: 600;
  }
  .status.s-3xx {
    color: var(--status-3xx);
    font-weight: 600;
  }
  .status.s-4xx {
    color: var(--status-4xx);
    font-weight: 600;
  }
  .status.s-5xx {
    color: var(--status-5xx);
    font-weight: 600;
  }
  .status.s-101 {
    color: var(--status-101);
    font-weight: 600;
  }
  .status.s-other {
    color: var(--text-dim);
  }
  .type {
    color: var(--text-dim);
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .app {
    color: var(--text-dim);
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .domain {
    color: var(--accent);
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .ip {
    color: var(--text-dim);
    overflow: hidden;
    text-overflow: ellipsis;
    font-family: Consolas, "Cascadia Mono", monospace;
  }
</style>
