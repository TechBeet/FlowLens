<script lang="ts">
  import type { TrafficEvent } from "./eventStore.svelte";

  interface Props {
    events?: TrafficEvent[];
    rowHeight?: number;
    /** Currently inspected row (matched by reference). */
    selected?: TrafficEvent;
    onselect?: (ev: TrafficEvent) => void;
  }
  let { events = [], rowHeight = 24, selected = undefined, onselect }: Props = $props();

  const overscan = 6;
  let viewport: HTMLDivElement | undefined = $state();
  let viewportHeight = $state(600);
  let scrollTop = $state(0);

  let totalHeight = $derived(events.length * rowHeight);
  let first = $derived(Math.max(0, Math.floor(scrollTop / rowHeight) - overscan));
  let last = $derived(
    Math.min(events.length, Math.ceil((scrollTop + viewportHeight) / rowHeight) + overscan),
  );
  let visible = $derived(events.slice(first, last));

  /** Probe driver hooks. */
  export function scrollTo(y: number): void {
    if (!viewport) return;
    viewport.scrollTop = y;
    scrollTop = y;
  }

  export function maxScroll(): number {
    return Math.max(0, totalHeight - viewportHeight);
  }

  /** Rows currently mounted in the DOM window (replay probe hook). */
  export function renderedCount(): number {
    return visible.length;
  }

  function onScroll(event: Event): void {
    scrollTop = (event.currentTarget as HTMLDivElement).scrollTop;
  }

  function formatTime(micros: number): string {
    const d = new Date(micros / 1000);
    const hh = String(d.getHours()).padStart(2, "0");
    const mm = String(d.getMinutes()).padStart(2, "0");
    const ss = String(d.getSeconds()).padStart(2, "0");
    const ms = String(d.getMilliseconds()).padStart(3, "0");
    return `${hh}:${mm}:${ss}.${ms}`;
  }

  /** Row detail column: byte count for packets, a summary for the rest. */
  function detail(ev: TrafficEvent): string {
    switch (ev.type) {
      case "packet":
        return String(ev.len);
      case "connection":
        return `${ev.client.ip}:${ev.client.port} -> ${ev.server.ip}:${ev.server.port}${ev.mid_stream ? " (mid-stream)" : ""}`;
      case "http":
        return `${ev.method} ${ev.host ?? ""}${ev.path} -> ${ev.status ?? ""}`;
      case "closed":
        return `${ev.reason} ${ev.bytes_up}B up / ${ev.bytes_down}B down`;
      case "tls":
        return `${ev.handshake === "client_hello" ? "CH" : "SH"} ${ev.sni ?? "-"} ${ev.cipher ?? ""} ${ev.version ?? ""}`.trim();
    }
  }

  /** Row preview column: hex preview for packets, kind tag otherwise. */
  function preview(ev: TrafficEvent): string {
    return ev.type === "packet" ? ev.preview_hex : `[${ev.type}]`;
  }
</script>

<div class="viewport" bind:this={viewport} bind:clientHeight={viewportHeight} onscroll={onScroll}>
  <div class="spacer" style="height: {totalHeight}px"></div>
  <div class="rows" style="transform: translateY({first * rowHeight}px)">
    {#each visible as ev, i (first + i)}
      <div
        class="row"
        class:inbound={ev.meta.direction === "inbound"}
        class:selected={ev === selected}
        style="height: {rowHeight}px"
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
        <span class="idx">{first + i + 1}</span>
        <span class="dir">{ev.meta.direction === "inbound" ? "←" : "→"}</span>
        <span class="time">{formatTime(ev.meta.timestamp_micros)}</span>
        <span class="len">{detail(ev)}</span>
        <span class="preview">{preview(ev)}</span>
      </div>
    {/each}
  </div>
</div>

<style>
  .viewport {
    position: relative;
    height: 100%;
    overflow-y: auto;
    overflow-x: hidden;
    contain: strict;
    background: #14161a;
    font-family: "Cascadia Mono", Consolas, monospace;
    font-size: 12px;
    color: #c9d1d9;
  }
  .spacer {
    width: 1px;
  }
  .rows {
    position: absolute;
    top: 0;
    left: 0;
    right: 0;
    will-change: transform;
  }
  .row {
    display: grid;
    grid-template-columns: 72px 32px 96px 64px 1fr;
    align-items: center;
    gap: 8px;
    padding: 0 10px;
    border-bottom: 1px solid #1d2027;
    white-space: nowrap;
    cursor: pointer;
  }
  .row:hover {
    background: #1a1e25;
  }
  .row.selected {
    background: #1f2a3a;
    box-shadow: inset 2px 0 0 #569cd6;
  }
  .row.inbound .dir {
    color: #4ec9b0;
  }
  .row .dir {
    color: #c586c0;
  }
  .idx {
    color: #5b6472;
    text-align: right;
    padding-right: 4px;
  }
  .time {
    color: #9aa4b2;
  }
  .len {
    color: #d7ba7d;
    text-align: right;
    padding-right: 6px;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .preview {
    overflow: hidden;
    text-overflow: ellipsis;
    color: #6f7b8a;
  }
</style>
