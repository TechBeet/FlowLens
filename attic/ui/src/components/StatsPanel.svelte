<script lang="ts">
  import type { TrafficStats } from "../lib/types";
  import type { EventStore } from "../lib/stores/eventStore.svelte";
  import { createEventStore } from "../lib/stores/eventStore.svelte";

  interface Props {
    store?: EventStore;
    stats?: TrafficStats;
  }

  let { store = createEventStore(), stats }: Props = $props();

  // Compact, single-line metric strip. Values fall back to the store when the
  // parent does not pass an explicit `stats` snapshot.
  let items = $derived([
    { label: "总计", value: stats?.total ?? store.stats.total, tone: "accent" },
    { label: "HTTP", value: stats?.http ?? store.stats.http, tone: "default" },
    { label: "TLS", value: stats?.tls ?? store.stats.tls, tone: "default" },
    { label: "SSE", value: stats?.sse ?? store.stats.sse, tone: "default" },
    { label: "WS", value: stats?.websocket ?? store.stats.websocket, tone: "default" },
    { label: "连接", value: stats?.connections ?? store.stats.connections, tone: "ok" },
  ]);
</script>

<div class="stats-bar" aria-label="流量统计">
  {#each items as item, i (item.label)}
    {#if i > 0}<span class="stat-divider" aria-hidden="true"></span>{/if}
    <div class="stat" class:stat-accent={item.tone === "accent"} class:stat-ok={item.tone === "ok"}>
      <span class="stat-label">{item.label}</span>
      <span class="stat-value">{item.value}</span>
    </div>
  {/each}
</div>

<style>
  .stats-bar {
    display: flex;
    align-items: center;
    gap: var(--space-2);
    padding: var(--space-1) var(--space-3);
    background: var(--surface);
    border-bottom: 1px solid var(--border);
    font-size: var(--font-sm);
    overflow-x: auto;
    flex-shrink: 0;
  }

  .stat {
    display: flex;
    align-items: baseline;
    gap: var(--space-1);
    white-space: nowrap;
  }

  .stat-label {
    font-size: var(--font-xs);
    color: var(--fg-muted);
    text-transform: uppercase;
    letter-spacing: 0.03em;
  }

  .stat-value {
    color: var(--fg);
    font-weight: 600;
    font-variant-numeric: tabular-nums;
  }

  .stat-accent .stat-value { color: var(--accent); }
  .stat-ok .stat-value { color: var(--ok); }

  .stat-divider {
    width: 1px;
    height: 14px;
    background: var(--border-subtle);
    flex-shrink: 0;
  }
</style>
