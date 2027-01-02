<script lang="ts">
  /** 表单数据 / URL 参数 key-value table. */
  interface Props {
    /** First column heading: 字段 (form) or 参数 (query). */
    first: string;
    pairs: [string, string][];
  }
  let { first, pairs }: Props = $props();
</script>

<table class="kvtable">
  <thead>
    <tr><th>{first}</th><th>值</th></tr>
  </thead>
  <tbody>
    {#each pairs as [k, v], i (i)}
      <tr><td class="hk">{k}</td><td class="mono">{v}</td></tr>
    {/each}
  </tbody>
</table>

<style>
  table.kvtable {
    width: 100%;
    border-collapse: collapse;
    font-size: 11px;
    table-layout: fixed;
  }
  .kvtable th {
    text-align: left;
    color: var(--text-dim);
    font-weight: 400;
    vertical-align: top;
    width: 42%;
    padding: 2px 6px 2px 0;
    overflow-wrap: anywhere;
    border-bottom: 1px solid var(--border);
  }
  .kvtable td {
    color: var(--text);
    padding: 2px 0;
    overflow-wrap: anywhere;
    word-break: break-word;
    border-bottom: 1px solid var(--border);
  }
  .kvtable .hk {
    color: var(--tok-key);
  }
  .mono {
    font-family: Consolas, "Cascadia Mono", monospace;
  }
</style>
