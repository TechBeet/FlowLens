<script lang="ts">
  /**
   * StatsPanes — the four HDP statistics views rendered inside the bottom
   * aux pane: 按域名统计 / 按内容类型统计 / 按耗时统计 / 按大小统计.
   *
   * Column headers sort (asc/desc toggle); row clicks filter the main table
   * (domain / content type) or select + scroll the representative row, via
   * callbacks owned by App (no global state touched here).
   */
  import "./theme.css";
  import type { TrafficEvent } from "./eventStore.svelte";
  import type { PaneId } from "./panes/types";
  import {
    contentStats,
    domainStats,
    durationStats,
    fmtByteSize,
    fmtMs,
    nextStatSort,
    sizeStats,
    sortStatRows,
    statsClickTarget,
    type StatSortState,
    type StatsPaneId,
  } from "./panesModel";

  interface Props {
    pane: PaneId;
    events?: TrafficEvent[];
    /** Apply the domain facet in App (syncs the toolbar dropdown). */
    onfilterdomain?: (host: string) => void;
    /** Apply the content-type facet in App (syncs the toolbar dropdown). */
    onfiltertype?: (type: string) => void;
    /** Select + scroll a representative row in the main table. */
    onselect?: (ev: TrafficEvent) => void;
  }
  let { pane, events = [], onfilterdomain, onfiltertype, onselect }: Props = $props();

  let sort = $state<StatSortState | null>(null);

  // Switching between the four tables resets the column sort.
  $effect(() => {
    void pane;
    sort = null;
  });

  function toggleSort(key: string, numeric: boolean): void {
    sort = nextStatSort(sort, { key, numeric });
  }

  function arrow(key: string): string {
    if (!sort || sort.key !== key) return "";
    return sort.dir === "asc" ? "▲" : "▼";
  }

  function clickRow(row: { key?: string; event: TrafficEvent }): void {
    const target = statsClickTarget(pane as StatsPaneId, row);
    if (target.kind === "domain") onfilterdomain?.(target.value);
    else if (target.kind === "content-type") onfiltertype?.(target.value);
    else onselect?.(target.event);
  }

  function rowKeydown(
    e: KeyboardEvent,
    row: { key?: string; event: TrafficEvent },
  ): void {
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      clickRow(row);
    }
  }

  /* ------------------------- aggregations ------------------------- */

  let domainRows = $derived(domainStats(events));
  let contentRows = $derived(contentStats(events));
  let durationRows = $derived(durationStats(events));
  let sizeRows = $derived(sizeStats(events));

  let sortedDomain = $derived.by(() => {
    const s = sort;
    if (!s) return domainRows;
    return sortStatRows(
      domainRows,
      (r) =>
        s.key === "key" ? r.key : s.key === "count" ? r.count : s.key === "size" ? r.size : r.avg,
      s.dir,
    );
  });

  let sortedContent = $derived.by(() => {
    const s = sort;
    if (!s) return contentRows;
    return sortStatRows(
      contentRows,
      (r) =>
        s.key === "key" ? r.key : s.key === "count" ? r.count : s.key === "size" ? r.size : r.avg,
      s.dir,
    );
  });

  let sortedDuration = $derived.by(() => {
    const s = sort;
    if (!s) return durationRows;
    return sortStatRows(
      durationRows,
      (r) => (s.key === "value" ? r.value : s.key === "method" ? r.method : r.url),
      s.dir,
    );
  });

  let sortedSize = $derived.by(() => {
    const s = sort;
    if (!s) return sizeRows;
    return sortStatRows(
      sizeRows,
      (r) => (s.key === "value" ? r.value : s.key === "method" ? r.method : r.url),
      s.dir,
    );
  });
</script>

{#if pane === "stats-domain"}
  <table class="tbl">
    <thead>
      <tr>
        <th>
          <button type="button" class="sortbtn" onclick={() => toggleSort("key", false)}>
            域名 <span class="arrow">{arrow("key")}</span>
          </button>
        </th>
        <th>
          <button type="button" class="sortbtn" onclick={() => toggleSort("count", true)}>
            请求数 <span class="arrow">{arrow("count")}</span>
          </button>
        </th>
        <th>
          <button type="button" class="sortbtn" onclick={() => toggleSort("size", true)}>
            总大小 <span class="arrow">{arrow("size")}</span>
          </button>
        </th>
        <th>
          <button type="button" class="sortbtn" onclick={() => toggleSort("avg", true)}>
            平均耗时 <span class="arrow">{arrow("avg")}</span>
          </button>
        </th>
      </tr>
    </thead>
    <tbody>
      {#if sortedDomain.length === 0}
        <tr><td colspan="4" class="empty">暂无数据</td></tr>
      {:else}
        {#each sortedDomain as row (row.key)}
          <tr
            class="clickrow"
            role="button"
            tabindex="0"
            title="点击按域名 {row.key} 筛选"
            onclick={() => clickRow(row)}
            onkeydown={(e) => rowKeydown(e, row)}
          >
            <td>{row.key}</td>
            <td>{row.count}</td>
            <td>{fmtByteSize(row.size)}</td>
            <td>{fmtMs(row.avg)}</td>
          </tr>
        {/each}
      {/if}
    </tbody>
  </table>
{:else if pane === "stats-content"}
  <table class="tbl">
    <thead>
      <tr>
        <th>
          <button type="button" class="sortbtn" onclick={() => toggleSort("key", false)}>
            类型 <span class="arrow">{arrow("key")}</span>
          </button>
        </th>
        <th>
          <button type="button" class="sortbtn" onclick={() => toggleSort("count", true)}>
            请求数 <span class="arrow">{arrow("count")}</span>
          </button>
        </th>
        <th>
          <button type="button" class="sortbtn" onclick={() => toggleSort("size", true)}>
            总大小 <span class="arrow">{arrow("size")}</span>
          </button>
        </th>
        <th>
          <button type="button" class="sortbtn" onclick={() => toggleSort("avg", true)}>
            平均耗时 <span class="arrow">{arrow("avg")}</span>
          </button>
        </th>
      </tr>
    </thead>
    <tbody>
      {#if sortedContent.length === 0}
        <tr><td colspan="4" class="empty">暂无数据</td></tr>
      {:else}
        {#each sortedContent as row (row.key)}
          <tr
            class="clickrow"
            role="button"
            tabindex="0"
            title="点击按类型 {row.key} 筛选"
            onclick={() => clickRow(row)}
            onkeydown={(e) => rowKeydown(e, row)}
          >
            <td>{row.key}</td>
            <td>{row.count}</td>
            <td>{fmtByteSize(row.size)}</td>
            <td>{fmtMs(row.avg)}</td>
          </tr>
        {/each}
      {/if}
    </tbody>
  </table>
{:else if pane === "stats-duration"}
  <table class="tbl">
    <thead>
      <tr>
        <th>
          <button type="button" class="sortbtn" onclick={() => toggleSort("value", true)}>
            耗时 <span class="arrow">{arrow("value")}</span>
          </button>
        </th>
        <th>
          <button type="button" class="sortbtn" onclick={() => toggleSort("method", false)}>
            方法 <span class="arrow">{arrow("method")}</span>
          </button>
        </th>
        <th>
          <button type="button" class="sortbtn" onclick={() => toggleSort("url", false)}>
            URL <span class="arrow">{arrow("url")}</span>
          </button>
        </th>
      </tr>
    </thead>
    <tbody>
      {#if sortedDuration.length === 0}
        <tr><td colspan="3" class="empty">暂无数据</td></tr>
      {:else}
        {#each sortedDuration as row, i (i)}
          <tr
            class="clickrow"
            role="button"
            tabindex="0"
            title="点击选中并滚动到该请求"
            onclick={() => clickRow(row)}
            onkeydown={(e) => rowKeydown(e, row)}
          >
            <td>{fmtMs(row.value)}</td>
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
      <tr>
        <th>
          <button type="button" class="sortbtn" onclick={() => toggleSort("value", true)}>
            大小 <span class="arrow">{arrow("value")}</span>
          </button>
        </th>
        <th>
          <button type="button" class="sortbtn" onclick={() => toggleSort("method", false)}>
            方法 <span class="arrow">{arrow("method")}</span>
          </button>
        </th>
        <th>
          <button type="button" class="sortbtn" onclick={() => toggleSort("url", false)}>
            URL <span class="arrow">{arrow("url")}</span>
          </button>
        </th>
      </tr>
    </thead>
    <tbody>
      {#if sortedSize.length === 0}
        <tr><td colspan="3" class="empty">暂无数据</td></tr>
      {:else}
        {#each sortedSize as row, i (i)}
          <tr
            class="clickrow"
            role="button"
            tabindex="0"
            title="点击选中并滚动到该请求"
            onclick={() => clickRow(row)}
            onkeydown={(e) => rowKeydown(e, row)}
          >
            <td>{fmtByteSize(row.value)}</td>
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

  .tbl tbody tr.clickrow {
    cursor: pointer;
  }

  .sortbtn {
    background: none;
    border: none;
    color: inherit;
    font: inherit;
    cursor: pointer;
    padding: 0;
  }

  .sortbtn .arrow {
    color: var(--accent);
    font-size: 10px;
  }

  .tbl .empty {
    color: var(--text-dim);
    padding: 12px 16px;
    white-space: normal;
  }
</style>
