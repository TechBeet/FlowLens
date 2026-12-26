<script lang="ts">
  /**
   * HDP's 结构 panel: host/domain aggregation over everything the store
   * has seen — 域名 / 数量 / 大小 with a 总计 footer, largest first.
   * Clicking a row toggles the domain facet in the filter bar.
   */
  import type { TrafficEvent } from "./eventStore.svelte";
  import { fmtSize } from "./columns";
  import { SvelteMap } from "svelte/reactivity";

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
    const map = new SvelteMap<string, Node>();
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
          // HDP's tree lists bare IPs too (the screenshot's 223.5.5.5 rows).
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
  let totalCount = $derived(nodes.reduce((sum, n) => sum + n.count, 0));
</script>

<div class="struct">
  <div class="shead">结构</div>
  {#if nodes.length === 0}
    <p class="none">暂无域名</p>
  {:else}
    <div class="swrap">
      <table>
        <thead>
          <tr>
            <th class="name">域名</th>
            <th class="num">数量</th>
            <th class="num">大小</th>
          </tr>
        </thead>
        <tbody>
          {#each nodes as node (node.name)}
            <tr
              class:active={active === node.name}
              title="按 {node.name} 筛选"
              onclick={() => onpick?.(node.name)}
            >
              <td class="name">{node.name}</td>
              <td class="num">{node.count}</td>
              <td class="num">{fmtSize(node.bytes)}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
    <div class="sfoot">
      <span class="name">总计</span>
      <span class="num">{totalCount}</span>
      <span class="num">{fmtSize(totalBytes)}</span>
    </div>
  {/if}
</div>

<style>
  .struct {
    border-left: 1px solid #cfcfcf;
    background: #ffffff;
    display: flex;
    flex-direction: column;
    min-height: 0;
    min-width: 0;
    font-size: 12px;
    color: #202020;
  }
  .shead {
    background: #1e6fd9;
    color: #ffffff;
    font-weight: 600;
    padding: 4px 8px;
    flex: none;
  }
  .swrap {
    min-height: 0;
    overflow: auto;
  }
  table {
    width: 100%;
    border-collapse: collapse;
    table-layout: fixed;
  }
  th {
    position: sticky;
    top: 0;
    background: #f0f0f0;
    color: #3c3c3c;
    font-weight: 400;
    text-align: left;
    border-bottom: 1px solid #d5d5d5;
    border-right: 1px solid #e0e0e0;
    padding: 3px 6px;
  }
  th:last-child {
    border-right: none;
  }
  th.num {
    text-align: right;
  }
  td {
    padding: 3px 6px;
    border-bottom: 1px solid #ededed;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    cursor: pointer;
  }
  td.num {
    text-align: right;
    font-family: Consolas, "Cascadia Mono", monospace;
  }
  td.name {
    color: #1a4fa0;
  }
  th.name,
  td.name {
    width: 56%;
  }
  th.num,
  td.num {
    width: 22%;
  }
  tbody tr:hover {
    background: #eef6ff;
  }
  tbody tr.active {
    background: #cce4f7;
  }
  .sfoot {
    flex: none;
    display: flex;
    border-top: 1px solid #d5d5d5;
    background: #f7f7f7;
    padding: 3px 6px;
  }
  .sfoot .name {
    width: 56%;
    color: #3c3c3c;
  }
  .sfoot .num {
    width: 22%;
    text-align: right;
    font-family: Consolas, "Cascadia Mono", monospace;
  }
  .none {
    color: #888888;
    font-style: italic;
    margin: 8px;
  }
</style>
