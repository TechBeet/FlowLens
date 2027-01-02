<script lang="ts">
  /**
   * 高亮 pane — highlight rule list (search, enable toggle, edit/delete,
   * export and 新建). 刷新 keeps the list reactive with the filter pane.
   */
  import { ruleKey } from "../panesModel";
  import type { AuxRule } from "./types";

  interface Props {
    /** Real rule list from the backend (rules_list). */
    rules?: AuxRule[];
    /** 「+ 新建」on the highlight toolbar. */
    onnew?: (kind: "filter" | "onlycapture" | "highlight") => void;
    /** Rule checkbox toggle: App persists `rules_set_enabled`. */
    onToggle?: (id: number, enabled: boolean) => void;
    /** Rule edit button: App opens the matching dialog prefilled. */
    onedit?: (rule: AuxRule) => void;
    /** Rule delete button: App calls `rules_remove`. */
    ondelete?: (id: number) => void;
    /** 「导出」on the highlight toolbar (App saves a JSON file). */
    onexport?: (kind: "filter" | "highlight") => void;
  }
  let { rules = [], onnew, onToggle, onedit, ondelete, onexport }: Props = $props();

  let hQuery = $state("");
  let hTick = $state(0);

  let highlightRows = $derived.by(() => {
    void hTick; // 「刷新」keeps the pane reactive with the filter pane.
    const q = hQuery.trim().toLowerCase();
    return rules.filter(
      (r) => r.kind === "highlight" && (!q || r.name.toLowerCase().includes(q)),
    );
  });
</script>

<div class="bar">
  <input type="text" class="grow" placeholder="筛选规则" bind:value={hQuery} />
  <button type="button" class="btn" onclick={() => (hTick += 1)}>刷新</button>
  <button type="button" class="btn" onclick={() => onexport?.("highlight")}>导出</button>
  <button type="button" class="btn primary" onclick={() => onnew?.("highlight")}>+ 新建</button>
</div>
<div class="scroll">
  <table class="tbl">
    <thead>
      <tr>
        <th>启用</th>
        <th>名称</th>
        <th>命中次数</th>
        <th>操作</th>
      </tr>
    </thead>
    <tbody>
      {#if highlightRows.length === 0}
        <tr><td colspan="4" class="aux-empty">(暂无规则)</td></tr>
      {:else}
        {#each highlightRows as r (ruleKey(r))}
          <tr>
            <td>
              <input
                type="checkbox"
                checked={r.enabled !== false}
                aria-label="启用 {r.name}"
                onchange={(e) =>
                  onToggle?.(r.id ?? -1, (e.currentTarget as HTMLInputElement).checked)}
              />
            </td>
            <td>{r.name}</td>
            <td>{r.hits}</td>
            <td class="row-actions">
              <button type="button" class="act" title="编辑" onclick={() => onedit?.(r)}>编辑</button>
              <button
                type="button"
                class="act danger"
                title="删除"
                onclick={() => r.id !== undefined && ondelete?.(r.id)}
              >删除</button>
            </td>
          </tr>
        {/each}
      {/if}
    </tbody>
  </table>
</div>

<style>
  .bar {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 6px 8px;
    border-bottom: 1px solid var(--border);
  }

  .grow {
    flex: 1;
  }

  input[type="text"] {
    background: var(--bg-input);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 3px;
    padding: 4px 6px;
    font-size: 12px;
    font-family: inherit;
  }

  .btn {
    background: var(--bg-toolbar);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 3px;
    padding: 4px 12px;
    cursor: pointer;
    font-size: 12px;
  }

  .btn.primary {
    background: var(--accent);
    color: #fff;
    border-color: var(--accent);
  }

  .scroll {
    flex: 1;
    min-height: 0;
    overflow: auto;
  }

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

  .aux-empty {
    color: var(--text-dim);
    padding: 12px 16px;
    margin: 0;
  }

  .row-actions {
    display: flex;
    gap: 4px;
  }

  .act {
    background: transparent;
    color: var(--accent);
    border: 1px solid transparent;
    border-radius: 3px;
    padding: 1px 4px;
    cursor: pointer;
    font-size: 11px;
  }

  .act:hover {
    border-color: var(--border);
    background: var(--row-hover);
  }

  .act.danger {
    color: var(--status-5xx);
  }
</style>
