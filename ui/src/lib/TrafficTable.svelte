<script lang="ts">
  import type { TrafficEvent } from "./eventStore.svelte";
  import {
    COLUMNS,
    rowCells,
    statusOf,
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
    onselect?: (ev: TrafficEvent) => void;
    /** Column header click (the table renders the arrow itself). */
    onsort?: (key: ColumnKey) => void;
  }
  let {
    events = [],
    rowHeight = 24,
    selected = undefined,
    context,
    sortKey = null,
    sortDir = null,
    onselect,
    onsort,
  }: Props = $props();

  /** Header height: rows start below the sticky header row. */
  const HEADER_H = 26;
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
    COLUMNS.map((c) => (c.key === "url" ? "minmax(440px, 1fr)" : c.width)).join(" "),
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

  /** The header renders exactly this many cells (P6.1 column contract). */
  export function columnCount(): number {
    return COLUMNS.length;
  }

  function onScroll(event: Event): void {
    scrollTop = (event.currentTarget as HTMLDivElement).scrollTop;
  }

  /** Direction glyph, colored by row class (kept from the M2 table). */
  function dirOf(ev: TrafficEvent): string {
    return ev.meta.direction === "inbound" ? "←" : "→";
  }

  function statusClass(ev: TrafficEvent): string {
    const s = statusOf(ev);
    if (s === undefined) return "";
    if (s >= 500) return "s5";
    if (s >= 400) return "s4";
    if (s >= 300) return "s3";
    if (s >= 200) return "s2";
    return "s1";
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
        title="sort by {col.label}"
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
      <div
        class="row grid"
        class:inbound={ev.meta.direction === "inbound"}
        class:highlighted={ev.meta.highlight !== undefined}
        class:selected={ev === selected}
        style="grid-template-columns: {template}; height: {rowHeight}px{ev.meta.highlight
          ? `; background: ${ev.meta.highlight}`
          : ''}"
        role="button"
        tabindex="0"
        aria-pressed={ev === selected}
        onclick={() => onselect?.(ev)}
        onkeydown={(e) => {
          if (e.key === "Enter" || e.key === " ") {
            e.preventDefault();
            onselect?.(ev);
          }
        }}
      >
        <span class="idx" title={ev.meta.process?.exe_path ?? ""}>
          {first + i + 1}<i class="dir">{dirOf(ev)}</i>
        </span>
        <span class="num">{cells.offset}</span>
        <span class="num">{cells.dur}</span>
        <span class="method">{cells.method}</span>
        <span class="ver">{cells.ver}</span>
        <span class="url">
          {#if ev.type === "http" && ev.replayed_from}
            <span class="badge replay" title="replayed from {ev.replayed_from}">replay</span>
          {/if}
          {#if ev.type === "http" && ev.mocked}
            <span class="badge mock" title="answered locally by an AutoResponder rule">mock</span>
          {/if}
          {cells.url}
        </span>
        <span class="num status {statusClass(ev)}">{cells.status}</span>
        <span class="type">{cells.type}</span>
        <span class="num">{cells.size}</span>
        <span class="num">{cells.speed}</span>
        <span class="app" title={ev.meta.process?.exe_path ?? ""}>{cells.app}</span>
        <span class="domain">{cells.domain}</span>
        <span class="ip">{cells.ip}</span>
        <span class="num">{cells.user}</span>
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
    background: #14161a;
    font-family: "Cascadia Mono", Consolas, monospace;
    font-size: 12px;
    color: #c9d1d9;
  }
  /* Shared track geometry for the header and every row so the columns
   * always line up; min-width keeps the fixed columns from squeezing on
   * narrow windows (the viewport scrolls horizontally then). */
  .grid {
    display: grid;
    align-items: center;
    gap: 8px;
    padding: 0 10px;
    min-width: max-content;
    width: 100%;
    box-sizing: border-box;
  }
  .header {
    position: sticky;
    top: 0;
    z-index: 3;
    height: 26px;
    background: #191d24;
    border-bottom: 1px solid #2a2f38;
    font-size: 11px;
    color: #8b95a5;
    user-select: none;
  }
  .hcell {
    background: none;
    border: none;
    padding: 0;
    margin: 0;
    font: inherit;
    color: inherit;
    text-align: left;
    cursor: pointer;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .hcell:hover {
    color: #c9d1d9;
  }
  .hcell.active {
    color: #569cd6;
  }
  .hcell.numeric {
    text-align: right;
  }
  .spacer {
    width: 1px;
  }
  .rows {
    position: absolute;
    top: 26px; /* below the sticky header */
    left: 0;
    right: 0;
    will-change: transform;
  }
  .row {
    border-bottom: 1px solid #1d2027;
    white-space: nowrap;
    cursor: pointer;
  }
  .row:hover {
    background: #1a1e25;
  }
  .row.selected {
    background: #1f2a3a;
    box-shadow:
      inset 2px 0 0 #569cd6,
      inset 0 0 0 1px #569cd666;
  }
  /* A Highlighting rule paints the row with its own color (inline
   * style), so selection stays visible through the ring above. */
  .row.highlighted .url {
    color: #e6edf3;
  }
  .badge {
    display: inline-block;
    border: 1px solid #2a2f38;
    border-radius: 3px;
    padding: 0 4px;
    margin-right: 6px;
    font-size: 9px;
    text-transform: uppercase;
    letter-spacing: 0.5px;
    vertical-align: 1px;
  }
  .badge.replay {
    color: #569cd6;
    border-color: #2b4a66;
  }
  .badge.mock {
    color: #ce9178;
    border-color: #6a4634;
  }
  .row.inbound .dir {
    color: #4ec9b0;
  }
  .row .dir {
    color: #c586c0;
    font-style: normal;
    margin-left: 4px;
  }
  .idx {
    color: #5b6472;
    text-align: right;
    padding-right: 4px;
    overflow: hidden;
  }
  .num {
    text-align: right;
    color: #9aa4b2;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .method {
    color: #dcd7a0;
    overflow: hidden;
  }
  .ver {
    color: #8b95a5;
    overflow: hidden;
  }
  .url {
    overflow: hidden;
    text-overflow: ellipsis;
    color: #c9d1d9;
  }
  .status.s2 {
    color: #4ec9b0;
  }
  .status.s3 {
    color: #569cd6;
  }
  .status.s4 {
    color: #ce9178;
  }
  .status.s5 {
    color: #f47067;
  }
  .type {
    color: #d7ba7d;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .app {
    color: #c586c0;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .domain {
    color: #9cdcfe;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .ip {
    color: #8b95a5;
    overflow: hidden;
    text-overflow: ellipsis;
  }
</style>
