<script lang="ts">
  /**
   * Collapsible JSON tree for the detail panel (plan §6 UI: 树形 JSON).
   * Pure presentation: accepts any parsed JSON value and renders it as
   * indented, foldable nodes. Scalars show inline; objects/arrays show
   * their size and expand on click (first two levels open by default).
   */
  // Self-import for recursion (Svelte 5 replacement for <svelte:self>).
  import JsonTree from "./JsonTree.svelte";

  interface Props {
    value: unknown;
    /** Property name / index label of this node. */
    name?: string;
    depth?: number;
  }
  let { value, name, depth = 0 }: Props = $props();

  // Fold levels below the second by default; the user's toggle overrides.
  let toggled = $state<boolean | undefined>(undefined);
  let open = $derived(toggled ?? depth < 2);

  function isObject(v: unknown): v is Record<string, unknown> {
    return typeof v === "object" && v !== null && !Array.isArray(v);
  }

  function label(v: unknown): string {
    if (v === null) return "null";
    switch (typeof v) {
      case "string":
        return JSON.stringify(v);
      case "object":
        return Array.isArray(v)
          ? `[${(v as unknown[]).length}]`
          : `{${Object.keys(v as object).length}}`;
      default:
        return String(v);
    }
  }

  function kindOf(v: unknown): string {
    if (v === null) return "null";
    if (Array.isArray(v)) return "array";
    return typeof v;
  }
</script>

{#if isObject(value) || Array.isArray(value)}
  <div class="node">
    <button class="twist" onclick={() => (toggled = !open)} aria-label="toggle">
      {open ? "▾" : "▸"}
    </button>
    {#if name !== undefined}<span class="key">{name}</span>{/if}
    <span class="type {kindOf(value)}">{label(value)}</span>
    {#if open}
      <div class="kids">
        {#if Array.isArray(value)}
          {#each value as item, i (i)}
            <JsonTree value={item} name={String(i)} depth={depth + 1} />
          {/each}
        {:else}
          {#each Object.entries(value) as [k, v] (k)}
            <JsonTree value={v} name={k} depth={depth + 1} />
          {/each}
        {/if}
      </div>
    {/if}
  </div>
{:else}
  <div class="leaf">
    {#if name !== undefined}<span class="key">{name}</span><span class="colon">:</span>{/if}
    <span class="scalar {kindOf(value)}">{label(value)}</span>
  </div>
{/if}

<style>
  .node,
  .leaf {
    font-family: "Cascadia Mono", Consolas, monospace;
    font-size: 11px;
    line-height: 1.55;
    white-space: nowrap;
  }
  .twist {
    background: none;
    border: none;
    color: var(--code-dim);
    cursor: pointer;
    padding: 0 2px;
    font-size: 10px;
    width: 14px;
  }
  .twist:hover {
    color: var(--code-text);
  }
  .key {
    color: var(--tok-key);
  }
  .colon {
    color: var(--code-dim);
    margin-right: 4px;
  }
  .type,
  .scalar {
    color: var(--tok-num);
  }
  .type.object,
  .type.array {
    color: var(--code-dim);
  }
  .scalar.string {
    color: var(--tok-str);
  }
  .scalar.number,
  .scalar.boolean {
    color: var(--tok-num);
  }
  .scalar.null {
    color: var(--code-dim);
    font-style: italic;
  }
  .kids {
    margin-left: 14px;
    border-left: 1px solid var(--border);
    padding-left: 6px;
  }
</style>
