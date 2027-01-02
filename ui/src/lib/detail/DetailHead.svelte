<script lang="ts">
  /** Detail panel head strip: kind/time/session/direction/process/tags + pin/maximize. */
  import type { TrafficEvent } from "../eventStore.svelte";
  import { formatTime } from "./format";

  interface Props {
    event: TrafficEvent;
    pinned?: boolean;
    maximized?: boolean;
    ontogglepin?: () => void;
    ontogglemaximize?: () => void;
  }
  let {
    event,
    pinned = false,
    maximized = false,
    ontogglepin,
    ontogglemaximize,
  }: Props = $props();

  let hdp = $derived(event.type === "http" ? event.detail?.hdp : undefined);
</script>

<div class="head">
  <span class="kind {event.type}">{event.type}</span>
  <span class="time">{formatTime(event.meta.timestamp_micros)}</span>
  <span class="sid">会话 {event.meta.session_id ?? "?"}</span>
  <span class="dir"
    >{event.type === "http"
      ? "出站"
      : event.meta.direction === "inbound"
        ? "入站"
        : "出站"}</span
  >
  {#if event.meta.process}
    <span class="proc" title={event.meta.process.exe_path ?? event.meta.process.name}>
      {event.meta.process.name || "pid " + event.meta.process.pid}
      <span class="pid">#{event.meta.process.pid}</span>
    </span>
  {/if}
  {#if event.type === "http" && event.replayed_from}
    <span class="tag" title="由 {event.replayed_from} 重放产生">重放自 {event.replayed_from}</span>
  {/if}
  {#if event.type === "http" && event.mocked}
    <span class="tag mock" title="由自动响应规则在本地应答">模拟响应</span>
  {/if}
  {#if event.type === "http" && hdp?.is_error}
    <span class="tag err" title={hdp.error ?? "请求错误"}>错误{hdp.error ? `：${hdp.error}` : ""}</span>
  {/if}
  <span class="head-actions">
    <button
      class="icon-btn"
      class:active={pinned}
      title={pinned ? "已固定：再次点击解除（切换行将更新详情）" : "固定详情：切换表格行不改变内容"}
      aria-label={pinned ? "取消固定详情" : "固定详情"}
      aria-pressed={pinned}
      onclick={() => ontogglepin?.()}
    >
      <svg viewBox="0 0 24 24" aria-hidden="true">
        <path d="M12 17v5" />
        <path d="M9 10.76a2 2 0 0 1-1.11 1.79l-1.78.9A2 2 0 0 0 5 15.24V16a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1v-.76a2 2 0 0 0-1.11-1.79l-1.78-.9A2 2 0 0 1 15 10.76V7a1 1 0 0 1 1-1 2 2 0 0 0 0-4H8a2 2 0 0 0 0 4 1 1 0 0 1 1 1z" />
      </svg>
    </button>
    <button
      class="icon-btn"
      class:active={maximized}
      title={maximized ? "还原" : "最大化（占满主区域）"}
      aria-label={maximized ? "还原详情面板" : "最大化详情面板"}
      aria-pressed={maximized}
      onclick={() => ontogglemaximize?.()}
    >
      <svg viewBox="0 0 24 24" aria-hidden="true">
        <path d="M8 3H5a2 2 0 0 0-2 2v3" />
        <path d="M21 8V5a2 2 0 0 0-2-2h-3" />
        <path d="M3 16v3a2 2 0 0 0 2 2h3" />
        <path d="M16 21h3a2 2 0 0 0 2-2v-3" />
      </svg>
    </button>
  </span>
</div>

<style>
  .head {
    flex: none;
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 4px 10px;
    border-bottom: 1px solid var(--border);
    background: var(--bg-toolbar);
    font-size: 11px;
    color: var(--text-dim);
    flex-wrap: wrap;
  }
  /* Badges: ink comes from the theme token, the fill and border are derived
   * from currentColor so one rule serves both light and dark palettes. */
  .kind {
    border: 1px solid color-mix(in srgb, currentColor 45%, transparent);
    border-radius: 2px;
    padding: 0 5px;
    text-transform: uppercase;
    font-size: 10px;
    letter-spacing: 0.4px;
    background: color-mix(in srgb, currentColor 12%, transparent);
    color: var(--badge-blue);
  }
  .kind.http {
    color: var(--badge-green);
  }
  .kind.connection {
    color: var(--badge-blue);
  }
  .kind.closed {
    color: var(--badge-gold);
  }
  .kind.tls {
    color: var(--badge-purple);
  }
  .kind.ws {
    color: var(--badge-orange);
  }
  .kind.sse {
    color: var(--badge-tan);
  }
  .proc {
    color: var(--badge-purple);
    border: 1px solid color-mix(in srgb, currentColor 45%, transparent);
    border-radius: 2px;
    padding: 0 5px;
    max-width: 100%;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .proc .pid {
    color: var(--text-dim);
  }
  .tag {
    border: 1px solid color-mix(in srgb, currentColor 45%, transparent);
    border-radius: 2px;
    padding: 0 5px;
    color: var(--badge-blue);
    background: color-mix(in srgb, currentColor 12%, transparent);
  }
  .tag.mock {
    color: var(--badge-orange);
  }
  .tag.err {
    color: var(--badge-red);
  }
  /* 📌 pin / ⛶ maximize controls on the head's right edge */
  .head-actions {
    margin-left: auto;
    display: flex;
    gap: 4px;
  }
  .icon-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    font-size: 12px;
    line-height: 1;
    padding: 3px 5px;
    cursor: pointer;
    background: var(--bg-input);
    color: var(--text-dim);
    border: 1px solid var(--border);
    border-radius: 2px;
  }
  .icon-btn svg {
    width: 13px;
    height: 13px;
    display: block;
    fill: none;
    stroke: currentColor;
    stroke-width: 1.8;
    stroke-linecap: round;
    stroke-linejoin: round;
  }
  .icon-btn:hover {
    background: var(--row-selected);
    color: var(--text);
  }
  .icon-btn.active {
    background: color-mix(in srgb, var(--badge-blue) 12%, transparent);
    border-color: color-mix(in srgb, var(--badge-blue) 45%, transparent);
    color: var(--badge-blue);
  }
</style>
