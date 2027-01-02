<script lang="ts">
  /** JSON tab: tree (JsonTree, default) or pretty text, with non-JSON fallback. */
  import type { BlobPage } from "../bridge";
  import type { HttpEvent } from "../eventStore.svelte";
  import { contentTypeOf as hdpContentType, prettyJson } from "../hdp";
  import JsonTree from "../JsonTree.svelte";
  import { asJson, isJsonLike, jsonBodyFor, looksJsonType } from "./body";

  interface Props {
    event: HttpEvent;
    which: "request" | "response";
    page?: BlobPage;
    jsonMode?: "tree" | "text";
  }
  let { event, which, page, jsonMode = $bindable("tree") }: Props = $props();

  let body = $derived(jsonBodyFor(event, which, page));
  let parsed = $derived(asJson(body));
</script>

{#if !body.trim()}
  <p class="none">非 JSON 内容</p>
{:else if parsed !== undefined}
  <div class="bodybar">
    <button
      class="toggle"
      title="树 / 文本 切换"
      onclick={() => (jsonMode = jsonMode === "tree" ? "text" : "tree")}
    >
      视图：{jsonMode === "tree" ? "树" : "文本"}
    </button>
  </div>
  {#if jsonMode === "tree"}
    <div class="tree"><JsonTree value={parsed} /></div>
  {:else}
    {@const pretty = prettyJson(body)}
    <pre class="body json">{pretty ?? body}</pre>
  {/if}
{:else if looksJsonType(hdpContentType(event, which)) || isJsonLike(body)}
  <pre class="body">{body}</pre>
{:else}
  <p class="none">非 JSON 内容</p>
{/if}

<style>
  .none {
    color: var(--text-dim);
    margin: 0;
    font-style: italic;
  }
  .bodybar {
    display: flex;
    align-items: center;
    gap: 6px;
    margin-bottom: 4px;
  }
  .toggle {
    font: inherit;
    font-size: 11px;
    background: var(--bg-input);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 2px;
    padding: 1px 8px;
    cursor: pointer;
  }
  .toggle:hover {
    background: var(--row-selected);
  }
  pre {
    margin: 0;
    padding: 6px 8px;
    background: var(--code-bg);
    border: 1px solid var(--border);
    border-radius: 2px;
    font-family: Consolas, "Cascadia Mono", monospace;
    font-size: 11px;
    white-space: pre-wrap;
    word-break: break-all;
    max-height: 220px;
    overflow-y: auto;
    color: var(--code-text);
  }
  pre.json {
    color: var(--tok-key);
  }
  .tree {
    background: var(--code-bg);
    border: 1px solid var(--border);
    border-radius: 2px;
    padding: 6px 8px;
    max-height: 260px;
    overflow: auto;
  }
</style>
