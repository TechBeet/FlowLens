<script lang="ts">
  /** 原始 tab: head + blank line + raw/decoded body. */
  interface Props {
    text: string;
  }
  let { text }: Props = $props();
</script>

<pre class="raw">{text}</pre>

<style>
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
  pre.raw {
    max-height: 260px;
  }
</style>
