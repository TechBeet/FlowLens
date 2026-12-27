<script lang="ts">
  /**
   * StatsPanes — the four HDP statistics views rendered inside the bottom
   * aux pane: 按域名统计 / 按内容类型统计 / 按耗时统计 / 按大小统计.
   *
   * Receives the canonical pane id plus the live event list and picks the
   * matching table; colors resolve through theme.css custom properties.
   */
  import "./theme.css";
  import type { TrafficEvent, HttpEvent } from "./eventStore.svelte";
  import type { AuxPaneId } from "./panes";

  interface Props {
    pane: AuxPaneId;
    events?: TrafficEvent[];
  }
  let { pane, events = [] }: Props = $props();

  /* --------------------------- helpers ---------------------------- */

  function isHttp(ev: TrafficEvent): ev is HttpEvent {
    return ev.type === "http";
  }

  function hostOf(ev: TrafficEvent): string {
    if (ev.type === "http") return ev.host ?? ev.detail?.hdp?.server_name ?? ev.path ?? "";
    if (ev.type === "connection") return `${ev.server.ip}:${ev.server.port}`;
    if (ev.type === "sse") return ev.host ?? "";
    return "";
  }

  function sizeOf(ev: TrafficEvent): number {
    if (ev.type === "http") return ev.request_bytes + ev.response_bytes;
    if (ev.type === "packet") return ev.len;
    if (ev.type === "ws") return ev.len;
    return 0;
  }

  function durOf(ev: TrafficEvent): number {
    return isHttp(ev) ? (ev.duration_micros ?? 0) : 0;
  }

  function methodOf(ev: TrafficEvent): string {
    return isHttp(ev) ? ev.method : "—";
  }

  function urlOf(ev: TrafficEvent): string {
    if (isHttp(ev)) return `${ev.host ?? ""}${ev.path ?? ""}`;
    return hostOf(ev);
  }

  function kb(bytes: number): string {
    return (bytes / 1024).toFixed(1);
  }

  function fmtSize(bytes: number): string {
    return bytes < 1024 ? `${bytes} B` : `${kb(bytes)} KB`;
  }

  /** Average duration in ms (0 when no request carries a duration). */
  function avgMs(count: number, durSum: number): string {
    return count > 0 ? (durSum / count / 1000).toFixed(1) : "0.0";
  }

  function ms(micros: number): string {
    return (micros / 1000).toFixed(1);
  }

  /* ------------------------- aggregations ------------------------- */

  interface GroupRow {
    key: string;
    count: number;
    size: number;
    durSum: number;
  }

  /** stats-domain: one row per host, ordered by request count desc. */
  let domainRows = $derived.by<GroupRow[]>(() => {
    const map = new Map<string, GroupRow>();
    for (const ev of events) {
      const host = hostOf(ev);
      if (!host) continue;
      const row = map.get(host) ?? { key: host, count: 0, size: 0, durSum: 0 };
      row.count += 1;
      row.size += sizeOf(ev);
      row.durSum += durOf(ev);
      map.set(host, row);
    }
    return [...map.values()].sort((a, b) => b.count - a.count);
  });

  /** Main content type (`type/subtype`, parameters stripped) per request. */
  function mainContentType(ev: HttpEvent): string {
    const raw =
      ev.content_type ??
      ev.detail?.hdp?.response_content_type ??
      ev.detail?.hdp?.request_content_type ??
      "";
    const main = raw.split(";")[0].trim().toLowerCase();
    return main || "(无)";
  }

  /** stats-content: one row per content type, ordered by request count desc. */
  let contentRows = $derived.by<GroupRow[]>(() => {
    const map = new Map<string, GroupRow>();
    for (const ev of events) {
      if (!isHttp(ev)) continue;
      const key = mainContentType(ev);
      const row = map.get(key) ?? { key, count: 0, size: 0, durSum: 0 };
      row.count += 1;
      row.size += sizeOf(ev);
      row.durSum += durOf(ev);
      map.set(key, row);
    }
    return [...map.values()].sort((a, b) => b.count - a.count);
  });

  interface TopRow {
    a: number;
    method: string;
    url: string;
  }

  /** stats-duration: slowest requests first, capped at 100 rows. */
  let durationRows = $derived.by<TopRow[]>(() =>
    events
      .filter(isHttp)
      .map((ev) => ({ a: ev.duration_micros ?? 0, method: ev.method, url: urlOf(ev) }))
      .sort((x, y) => y.a - x.a)
      .slice(0, 100),
  );

  /** stats-size: largest transfers first, capped at 100 rows. */
  let sizeRows = $derived.by<TopRow[]>(() =>
    events
      .map((ev) => ({ a: sizeOf(ev), method: methodOf(ev), url: urlOf(ev) }))
      .sort((x, y) => y.a - x.a)
      .slice(0, 100),
  );
</script>

{#if pane === "stats-domain"}
  <table class="tbl">
    <thead>
      <tr><th>域名</th><th>请求数</th><th>总大小</th><th>平均耗时</th></tr>
    </thead>
    <tbody>
      {#if domainRows.length === 0}
        <tr><td colspan="4" class="empty">暂无数据</td></tr>
      {:else}
        {#each domainRows as row (row.key)}
          <tr>
            <td>{row.key}</td>
            <td>{row.count}</td>
            <td>{fmtSize(row.size)}</td>
            <td>{avgMs(row.count, row.durSum)} ms</td>
          </tr>
        {/each}
      {/if}
    </tbody>
  </table>
{:else if pane === "stats-content"}
  <table class="tbl">
    <thead>
      <tr><th>类型</th><th>请求数</th><th>总大小</th><th>平均耗时</th></tr>
    </thead>
    <tbody>
      {#if contentRows.length === 0}
        <tr><td colspan="4" class="empty">暂无数据</td></tr>
      {:else}
        {#each contentRows as row (row.key)}
          <tr>
            <td>{row.key}</td>
            <td>{row.count}</td>
            <td>{fmtSize(row.size)}</td>
            <td>{avgMs(row.count, row.durSum)} ms</td>
          </tr>
        {/each}
      {/if}
    </tbody>
  </table>
{:else if pane === "stats-duration"}
  <table class="tbl">
    <thead>
      <tr><th>耗时</th><th>方法</th><th>URL</th></tr>
    </thead>
    <tbody>
      {#if durationRows.length === 0}
        <tr><td colspan="3" class="empty">暂无数据</td></tr>
      {:else}
        {#each durationRows as row, i (i)}
          <tr>
            <td>{ms(row.a)} ms</td>
            <td>{row.method}</td>
            <td>{row.url}</td>
          </tr>
        {/each}
      {/if}
    </tbody>
  </table>
{:else if pane === "stats-size"}
  <table class="tbl">
    <thead>
      <tr><th>大小</th><th>方法</th><th>URL</th></tr>
    </thead>
    <tbody>
      {#if sizeRows.length === 0}
        <tr><td colspan="3" class="empty">暂无数据</td></tr>
      {:else}
        {#each sizeRows as row, i (i)}
          <tr>
            <td>{fmtSize(row.a)}</td>
            <td>{row.method}</td>
            <td>{row.url}</td>
          </tr>
        {/each}
      {/if}
    </tbody>
  </table>
{/if}

<style>
  .tbl {
    width: 100%;
    border-collapse: collapse;
  }

  .tbl th,
  .tbl td {
    text-align: left;
    padding: 3px 8px;
    border-bottom: 1px solid var(--border);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
    max-width: 320px;
  }

  .tbl thead th {
    background: var(--bg-toolbar);
    color: var(--text-dim);
    position: sticky;
    top: 0;
  }

  .tbl tbody tr:hover {
    background: var(--row-hover);
  }

  .tbl .empty {
    color: var(--text-dim);
    padding: 12px 16px;
    white-space: normal;
  }
</style>
