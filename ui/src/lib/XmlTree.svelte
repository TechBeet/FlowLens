<script lang="ts">
  /**
   * Recursive XML tree renderer for the detail panel (P-viewers).
   * Tags blue, attribute values orange, text soft white; indentation
   * shows nesting without any expand/collapse state (XML responses in
   * a debug view are read top to bottom).
   */
  import type { XmlNode } from "./xml";

  interface Props {
    node: XmlNode;
    depth?: number;
  }
  let { node, depth = 0 }: Props = $props();
</script>

<div class="xnode" class:root={depth === 0}>
  <span class="xtag">&lt;{node.name}</span>
  {#each Object.entries(node.attrs) as [k, v] (k)}
    <span class="xattr"> {k}=</span><span class="xval">"{v}"</span>
  {/each}
  <span class="xtag">&gt;</span>
  {#if node.children.length === 0}
    {#if node.text}<span class="xtext">{node.text}</span>{/if}
    <span class="xtag">&lt;/{node.name}&gt;</span>
  {:else}
    {#if node.text}<span class="xtext">{node.text}</span>{/if}
    {#each node.children as child, i (i)}
      <svelte:self node={child} depth={depth + 1} />
    {/each}
    <span class="xtag">&lt;/{node.name}&gt;</span>
  {/if}
</div>

<style>
  .xnode {
    font-family: "Cascadia Mono", Consolas, monospace;
    font-size: 11px;
    padding-left: 14px;
    line-height: 1.55;
  }
  .xnode.root {
    padding-left: 0;
  }
  .xtag {
    color: var(--tok-tag);
  }
  .xattr {
    color: var(--tok-attr);
  }
  .xval {
    color: var(--tok-str);
  }
  .xtext {
    color: var(--code-text);
    white-space: pre-wrap;
    word-break: break-all;
  }
</style>
