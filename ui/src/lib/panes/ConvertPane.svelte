<script lang="ts">
  /**
   * 转换 pane — URL decode/encode tool plus the bottom pane switcher tabs
   * shared with 结构 / WebSocket 消息 / 提交器.
   */
  import type { AuxPaneId } from "../panes";
  import type { PaneId } from "./types";

  interface Props {
    pane: PaneId;
    /** Bottom switch bar of the 转换 pane. */
    onswitchpane?: (pane: AuxPaneId) => void;
  }
  let { pane, onswitchpane }: Props = $props();

  let cvMode = $state("URL解码");
  let cvInput = $state("");
  let cvOutput = $derived.by(() => {
    try {
      return cvMode === "URL解码" ? decodeURIComponent(cvInput) : encodeURIComponent(cvInput);
    } catch {
      return "(无法转换)";
    }
  });

  const SWITCH_TABS: { pane: AuxPaneId; label: string }[] = [
    { pane: "structure", label: "结构" },
    { pane: "messages", label: "WebSocket 消息" },
    { pane: "replay", label: "提交器" },
    { pane: "transform", label: "转换" },
  ];

  function switchActive(p: AuxPaneId): boolean {
    if (p === pane) return true;
    if (p === "transform" && pane === "convert") return true;
    if (p === "replay" && pane === "composer") return true;
    return false;
  }
</script>

<div class="bar">
  <select bind:value={cvMode}>
    <option value="URL解码">URL解码</option>
    <option value="URL编码">URL编码</option>
  </select>
</div>
<textarea class="area" placeholder="输入..." bind:value={cvInput}></textarea>
<textarea class="area" readonly placeholder="输出...">{cvOutput}</textarea>
<div class="switchbar" role="tablist">
  {#each SWITCH_TABS as t (t.pane)}
    <button
      type="button"
      class="stab"
      class:active={switchActive(t.pane)}
      role="tab"
      aria-selected={switchActive(t.pane)}
      onclick={() => onswitchpane?.(t.pane)}
    >
      {t.label}
    </button>
  {/each}
</div>

<style>
  .bar {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 6px 8px;
    border-bottom: 1px solid var(--border);
  }

  select,
  textarea {
    background: var(--bg-input);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 3px;
    padding: 4px 6px;
    font-size: 12px;
    font-family: inherit;
  }

  .area {
    width: auto;
    margin: 6px 8px;
    height: 120px;
    resize: vertical;
  }

  .switchbar {
    display: flex;
    gap: 2px;
    margin-top: auto;
    padding: 4px 8px;
    background: var(--bg-raised);
    border-top: 1px solid var(--border);
  }

  .stab {
    font: inherit;
    font-size: 11px;
    background: none;
    border: none;
    border-bottom: 2px solid transparent;
    color: var(--text-dim);
    padding: 3px 8px;
    cursor: pointer;
  }

  .stab:hover {
    color: var(--text);
  }

  .stab.active {
    color: var(--accent);
    border-bottom-color: var(--accent);
    font-weight: 600;
  }
</style>
