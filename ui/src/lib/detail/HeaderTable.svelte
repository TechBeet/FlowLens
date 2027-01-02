<script lang="ts">
  /** Two-column 头部 table (名称 | 值) with row numbers. */
  import type { HeaderRow } from "./headers";

  interface Props {
    which: "request" | "response";
    rows: HeaderRow[];
  }
  let { which, rows }: Props = $props();
</script>

<table class="hdtable">
  <thead>
    <tr><th class="lnum-col">#</th><th>名称</th><th>值</th></tr>
  </thead>
  <tbody>
    {#each rows as row, i (i)}
      {#if row.head}
        <tr>
          <td class="lnum-col">{i + 1}</td>
          <td class="head-line" colspan="2"
            >[{which === "request" ? "请求" : "响应"}] {row.name}</td
          >
        </tr>
      {:else}
        <tr>
          <td class="lnum-col">{i + 1}</td>
          <td class="hname">{row.name}</td>
          <td class="hvalue">{row.value}</td>
        </tr>
      {/if}
    {/each}
  </tbody>
</table>

<style>
  /* ---- 头部 two-column table (名称 | 值) with row numbers ---- */
  table.hdtable {
    width: 100%;
    border-collapse: collapse;
    font-size: 11px;
    table-layout: fixed;
  }
  .hdtable th {
    text-align: left;
    color: var(--text-dim);
    font-weight: 400;
    background: var(--bg-toolbar);
    border: 1px solid var(--border);
    padding: 2px 6px;
  }
  .hdtable td {
    color: var(--text);
    border: 1px solid var(--border);
    padding: 2px 6px;
    vertical-align: top;
    overflow-wrap: anywhere;
    word-break: break-word;
  }
  /* 斑马纹 */
  .hdtable tbody tr:nth-child(even) td {
    background: var(--bg-toolbar);
  }
  .hdtable .lnum-col {
    width: 34px;
    text-align: right;
    color: var(--text-dim);
    background: var(--bg-toolbar);
    font-family: Consolas, "Cascadia Mono", monospace;
    user-select: none;
  }
  .hdtable .hname {
    color: var(--tok-key);
  }
  .hdtable .head-line {
    color: var(--badge-gold);
  }
</style>
