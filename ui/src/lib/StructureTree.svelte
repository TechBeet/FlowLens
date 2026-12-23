<script lang="ts">
  /**
   * HDP's 结构 panel (P6.2): host/domain aggregation over everything the
   * store has seen — request count + bytes per name, largest first.
   * Clicking a row toggles the domain facet in the filter bar.
   */
  import type { TrafficEvent } from "./eventStore.svelte";
  import { fmtSize } from "./columns";

  interface Props {
    events: readonly TrafficEvent[];
    /** Currently active domain facet (highlighted row). */
    active?: string;
    onpick?: (domain: string) => void;
  }
  let { events, active = "", onpick }: Props = $props();

  interface Node {
    name: string;
    count: number;
    bytes: number;
  }

  let nodes = $derived.by(() => {
    const map = new Map<string, Node>();
    for (const ev of events) {
      let name: string | undefined;
      let bytes = 0;
      switch (ev.type) {
        case "http":
          name = ev.host;
          bytes = ev.request_bytes + ev.response_bytes;
          break;
        case "tls":
          name = ev.sni;
          break;
        case "sse":
          name = ev.host;
          bytes = ev.data.length;
          break;
        case "connection":
          // HDP's tree lists bare IPs too (the screenshot's223.5.5.5 rows).
          name = ev.server.ip;
          break;
        case "packet":
          name = undefined; // no host on a raw packet
          break;
        default:
          name = undefined;
      }
      if (!name) continue;
      let node = map.get(name);
      if (!node) {
        node = { name, count: 0, bytes: 0 };
        map.set(name, node);
      }
      node.count += 1;
      node.bytes += bytes;
    }
    return [...map.values()].sort((a, b) => b.bytes - a.bytes || b.count - a.count);
  });

  let totalBytes = $derived(nodes.reduce((sum, n) => sum + n.bytes, 0));
</script>

<div class="struct">
  <div class="shead">
    <h2>结构</h2>
    <span class="stotal">{nodes.length} names · {fmtSize(totalBytes)}</span>
  </div>
  {#if nodes.length === 0}
    <p class="none">no hosts observed yet</p>
  {:else}
    <div class="srows" role="list">
      {#each nodes as node (node.name)}
        <button
          class="srow"
          class:active={active === node.name}
          role="listitem"
          title="filter by {node.name}"
          onclick={() => onpick?.(node.name)}
        >
          <span class="sname">{node.name}</span>
          <span class="scount">{node.count}</span>
          <span class="sbytes">{fmtSize(node.bytes)}</span>
        </button>
      {/each}
    </div>
  {/if}
</div>

<style>
  .struct {
    border-bottom: 1px solid #1d2027;
    background: #12151a;
    display: flex;
    flex-direction: column;
    min-height: 0;
    max-height: 34%;
    padding: 8px 10px;
    font-size: 12px;
  }
  .shead {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    gap: 8px;
    margin-bottom: 6px;
  }
  h2 {
    font-size: 10px;
    text-transform: uppercase;
    letter-spacing: 0.8px;
    color: #6f7b8a;
    margin: 0;
    font-weight: 600;
  }
  .stotal {
    color: #5b6472;
    font-size: 10px;
  }
  .srows {
    overflow-y: auto;
    min-height: 0;
    display: flex;
    flex-direction: column;
    gap: 1px;
  }
  .srow {
    display: grid;
    grid-template-columns: 1fr 44px 72px;
    gap: 8px;
    align-items: center;
    background: none;
    border: none;
    border-radius: 3px;
    padding: 2px 6px;
    font: inherit;
    color: #9cdcfe;
    text-align: left;
    cursor: pointer;
  }
  .srow:hover {
    background: #1a1e25;
  }
  .srow.active {
    background: #1f2a3a;
    color: #e6edf3;
  }
  .sname {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .scount {
    text-align: right;
    color: #8b95a5;
  }
  .sbytes {
    text-align: right;
    color: #d7ba7d;
  }
  .none {
    color: #5b6472;
    font-style: italic;
    margin: 0;
  }
</style>
