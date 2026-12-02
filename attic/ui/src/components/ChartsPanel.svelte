<script lang="ts">
  import type { UiEvent } from "../lib/types";

  interface Props {
    events?: UiEvent[];
  }

  let { events = [] }: Props = $props();

  type KindCounts = Record<string, number>;

  // Count events per protocol kind, derived from the live event stream.
  let protocolCounts = $derived.by<KindCounts>(() => {
    const counts: KindCounts = { http: 0, tls: 0, ws: 0, sse: 0, grpc: 0 };
    for (const ev of events) {
      if (ev.kind in counts) counts[ev.kind] = (counts[ev.kind] ?? 0) + 1;
    }
    return counts;
  });

  let totalEvents = $derived(events.length);

  const rows: Array<[string, string]> = [
    ["HTTP", "http"],
    ["HTTPS/TLS", "tls"],
    ["WebSocket", "ws"],
    ["SSE", "sse"],
    ["gRPC", "grpc"],
  ];

  function pct(n: number): number {
    return totalEvents > 0 ? Math.round((n / totalEvents) * 100) : 0;
  }
</script>

<div class="charts-panel" aria-label="流量统计图表">
  <div class="chart-title">协议分布</div>
  {#if totalEvents === 0}
    <div class="empty-state charts-empty">
      <svg class="empty-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5">
        <circle cx="12" cy="12" r="10"/>
        <line x1="8" y1="12" x2="16" y2="12"/>
        <line x1="12" y1="8" x2="12" y2="16"/>
      </svg>
      <span>暂无数据</span>
      <span class="empty-hint">开始捕获后显示协议分布</span>
    </div>
  {:else}
    <div class="protocol-breakdown">
      {#each rows as [label, key]}
        <div class="protocol-row">
          <span class="protocol-name">{label}</span>
          <span class="protocol-track">
            <span class="protocol-bar" style="width:{pct(protocolCounts[key] ?? 0)}%; background:var(--accent);"></span>
          </span>
          <span class="protocol-count">{protocolCounts[key] ?? 0}</span>
        </div>
      {/each}
    </div>
    <div class="chart-total">总计 {totalEvents} 事件</div>
  {/if}
</div>

<style>
  .charts-panel {
    padding: var(--space-3);
    background: var(--surface);
    flex: 1;
    overflow: auto;
  }

  .chart-title {
    font-size: var(--font-md);
    font-weight: 600;
    color: var(--fg);
    margin-bottom: var(--space-2);
  }

  .protocol-breakdown {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
  }

  .protocol-row {
    display: flex;
    align-items: center;
    gap: var(--space-2);
  }

  .protocol-name {
    font-size: var(--font-sm);
    color: var(--fg-dim);
    min-width: 76px;
  }

  .protocol-track {
    flex: 1;
    height: 10px;
    background: var(--hover);
    border-radius: var(--radius-sm);
    overflow: hidden;
  }

  .protocol-bar {
    display: block;
    height: 100%;
    background: var(--accent);
    border-radius: var(--radius-sm);
    transition: width var(--transition-normal) ease;
  }

  .protocol-count {
    font-size: var(--font-sm);
    color: var(--fg);
    font-variant-numeric: tabular-nums;
    min-width: 32px;
    text-align: right;
  }

  .chart-total {
    margin-top: var(--space-3);
    font-size: var(--font-sm);
    color: var(--fg-dim);
  }

  /* Empty state styles */
  .charts-empty {
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    padding: var(--space-6) var(--space-4);
    text-align: center;
    color: var(--fg-muted);
  }

  .empty-icon {
    width: 48px;
    height: 48px;
    margin-bottom: var(--space-2);
    stroke-width: 1.5;
  }

  .empty-hint {
    font-size: var(--font-sm);
    margin-top: var(--space-1);
  }
</style>
