<script lang="ts">
  /**
   * 筛选 pane — unified rule list (过滤掉 / 仅捕获 tabs, type filter, search,
   * hit-count sort, enable toggle, edit/delete, export and 新建).
   */
  import { FILTER_KIND_OPTIONS, filterCategoryOf, ruleKindLabel } from "../ruleForm";
  import { ruleKey } from "../panesModel";
  import type { AuxRule } from "./types";

  interface Props {
    /** Real rule list from the backend (rules_list). */
    rules?: AuxRule[];
    /** 「查看所有规则」/ filter pane type dropdown preset from App. */
    filterKindPreset?: string;
    /** Filter pane type dropdown changed (keeps App's preset in sync). */
    onfilterkindchange?: (kind: string) => void;
    /** 「+ 新建」on the filter / only-capture toolbars. */
    onnew?: (kind: "filter" | "onlycapture" | "highlight") => void;
    /** Rule checkbox toggle: App persists `rules_set_enabled`. */
    onToggle?: (id: number, enabled: boolean) => void;
    /** Rule edit button: App opens the matching dialog prefilled. */
    onedit?: (rule: AuxRule) => void;
    /** Rule delete button: App calls `rules_remove`. */
    ondelete?: (id: number) => void;
    /** 「导出」on the filter toolbar (App saves a JSON file). */
    onexport?: (kind: "filter" | "highlight") => void;
  }
  let {
    rules = [],
    filterKindPreset = "all",
    onfilterkindchange,
    onnew,
    onToggle,
    onedit,
    ondelete,
    onexport,
  }: Props = $props();

  let fTab = $state<"过滤掉" | "仅捕获">("过滤掉");
  let fKind = $state<string>("all");
  let fQuery = $state("");
  let fTick = $state(0);
  /** 0 = backend order, -1 = hits desc, 1 = hits asc. */
  let fSortDir = $state<0 | 1 | -1>(0);

  // 「查看所有规则」/ context-menu views preset the type dropdown and tab.
  $effect(() => {
    const preset = filterKindPreset || "all";
    fKind = preset;
    if (preset !== "all") fTab = "过滤掉";
  });

  function clickHitSort(): void {
    fSortDir = fSortDir >= 0 ? -1 : 1;
  }

  const NON_FILTER_KINDS = new Set(["highlight", "only_capture"]);

  let filterRows = $derived.by(() => {
    void fTick; // 「刷新」forces a recompute of the row list.
    const q = fQuery.trim().toLowerCase();
    const rows = rules.filter((r) => {
      if (q && !r.name.toLowerCase().includes(q)) return false;
      if (fTab === "仅捕获") return r.kind === "only_capture";
      if (NON_FILTER_KINDS.has(r.kind)) return false;
      if (fKind !== "all" && filterCategoryOf(r.kind) !== fKind) return false;
      return true;
    });
    if (fSortDir === -1) rows.sort((a, b) => b.hits - a.hits);
    else if (fSortDir === 1) rows.sort((a, b) => a.hits - b.hits);
    return rows;
  });

  function hitArrow(): string {
    if (fSortDir === -1) return "▼";
    if (fSortDir === 1) return "▲";
    return "";
  }
</script>

<div class="tabs">
  <button type="button" class="tab" class:active={fTab === "过滤掉"} onclick={() => fTab = "过滤掉"}>过滤掉</button>
  <button type="button" class="tab" class:active={fTab === "仅捕获"} onclick={() => fTab = "仅捕获"}>仅捕获</button>
</div>
<div class="bar">
  <input type="text" class="grow" placeholder="筛选规则" bind:value={fQuery} />
  {#if fTab === "过滤掉"}
    <select
      value={fKind}
      aria-label="按类型筛选"
      onchange={(e) => {
        fKind = e.currentTarget.value;
        onfilterkindchange?.(fKind);
      }}
    >
      {#each FILTER_KIND_OPTIONS as o (o.value)}
        <option value={o.value}>{o.label}</option>
      {/each}
    </select>
  {/if}
  <button type="button" class="btn" onclick={() => (fTick += 1)}>刷新</button>
  <button type="button" class="btn" onclick={() => onexport?.("filter")}>导出</button>
  <button
    type="button"
    class="btn primary"
    onclick={() => onnew?.(fTab === "仅捕获" ? "onlycapture" : "filter")}
  >+ 新建</button>
</div>
<div class="scroll">
  <table class="tbl">
    <thead>
      <tr>
        <th>启用</th>
        <th>名称</th>
        <th>类型</th>
        <th>
          <button type="button" class="sortbtn" onclick={clickHitSort}>
            命中次数 <span class="arrow">{hitArrow()}</span>
          </button>
        </th>
        <th>操作</th>
      </tr>
    </thead>
    <tbody>
      {#if filterRows.length === 0}
        <tr><td colspan="5" class="aux-empty">(暂无规则)</td></tr>
      {:else}
        {#each filterRows as r (ruleKey(r))}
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
            <td>{ruleKindLabel(r.kind)}</td>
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
  .tabs {
    display: flex;
    gap: 2px;
    padding: 4px 8px 0;
    border-bottom: 1px solid var(--border);
  }

  .tab {
    background: transparent;
    color: var(--text-dim);
    border: 1px solid transparent;
    border-bottom: none;
    border-radius: 3px 3px 0 0;
    padding: 4px 12px;
    cursor: pointer;
    font-size: 12px;
  }

  .tab.active {
    color: var(--text);
    background: var(--bg-raised);
    border-color: var(--border);
  }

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

  input[type="text"],
  select {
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
