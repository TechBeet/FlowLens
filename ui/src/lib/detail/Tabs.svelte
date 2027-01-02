<script lang="ts">
  /** Shared pane tab strip (请求 6 tab / 响应 4 tab). */
  import type { Snippet } from "svelte";
  import type { TabItem } from "./tabs";

  interface Props {
    tabs: readonly TabItem[];
    active: string;
    onselect?: (key: string) => void;
    /** Optional trailing content (e.g. the replay note in RequestPane). */
    children?: Snippet;
  }
  let { tabs, active, onselect, children }: Props = $props();
</script>

<div class="ptabs" role="tablist">
  {#each tabs as t (t.key)}
    <button
      class="ptab"
      class:active={active === t.key}
      role="tab"
      aria-selected={active === t.key}
      onclick={() => onselect?.(t.key)}>{t.label}</button
    >
  {/each}
  {@render children?.()}
</div>

<style>
  .ptabs {
    display: flex;
    align-items: center;
    gap: 2px;
    border-bottom: 1px solid var(--border);
    margin-bottom: 5px;
    flex-wrap: wrap;
  }
  .ptab {
    background: none;
    border: none;
    border-bottom: 2px solid transparent;
    color: var(--text-dim);
    padding: 3px 10px;
    font: inherit;
    cursor: pointer;
  }
  .ptab:hover {
    color: var(--text);
  }
  .ptab.active {
    color: var(--badge-active);
    border-bottom-color: var(--badge-active);
    font-weight: 600;
  }
</style>
