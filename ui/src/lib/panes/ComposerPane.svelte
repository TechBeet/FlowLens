<script lang="ts">
  /**
   * 提交器 pane — one set of method/url/protocol inputs, 头部/内容 tabs and
   * an inline response block (status/duration/headers/body via
   * SentResponseView); errors stay visible in-pane and via `onnotify`.
   */
  import SentResponseView from "../SentResponseView.svelte";
  import type { SentResponse } from "../request";
  import { updateComposerField, type ComposerFields } from "../composer";

  interface Props {
    /** Initial composer request-header text (one `名称: 值` per line). */
    headers?: string;
    /** Composer send callback (real `send_request`); resolves with the reply. */
    onsend?: (vals: {
      method: string;
      url: string;
      proto: string;
      body: string;
      headers?: string;
    }) => Promise<SentResponse | undefined>;
    /** Unified App feedback channel (response save result). */
    onnotify?: (kind: "info" | "ok" | "error", text: string) => void;
  }
  let { headers = "", onsend, onnotify }: Props = $props();

  let cProto = $state("自动");
  let cMethod = $state("GET");
  let cUrl = $state("http://");
  let cTab = $state<"headers" | "body">("headers");
  // Seed the header editor from the optional `headers` prop (initial value).
  function initialHeaders(): string {
    return headers;
  }
  let cFields = $state<ComposerFields>({ headers: initialHeaders(), body: "" });
  let cSending = $state(false);
  let cResult = $state<SentResponse | null>(null);
  let cError = $state("");

  /** 清除: empty method / url / body / headers / last reply at once. */
  function cClear(): void {
    cMethod = "GET";
    cUrl = "http://";
    cFields = { headers: "", body: "" };
    cResult = null;
    cError = "";
  }

  async function cSend(): Promise<void> {
    if (!onsend || cSending) return;
    cSending = true;
    cError = "";
    try {
      const res = await onsend({
        method: cMethod,
        url: cUrl,
        proto: cProto,
        body: cFields.body,
        headers: cFields.headers,
      });
      cResult = res ?? null;
    } catch (e) {
      cResult = null;
      cError = e instanceof Error ? e.message : String(e);
    } finally {
      cSending = false;
    }
  }
</script>

<div class="bar">
  <select bind:value={cProto}>
    {#each ["自动", "HTTP/1.1", "HTTP/2"] as o (o)}<option value={o}>{o}</option>{/each}
  </select>
  <select bind:value={cMethod}>
    {#each ["GET","POST","PUT","HEAD","DELETE","OPTIONS"] as o (o)}<option value={o}>{o}</option>{/each}
  </select>
  <button type="button" class="btn" onclick={cClear}>清除</button>
  <input type="text" class="grow" bind:value={cUrl} />
  <button type="button" class="btn primary" onclick={cSend} disabled={cSending}>{cSending ? "发送中…" : "▶ 发送"}</button>
</div>
<div class="tabs">
  <button type="button" class="tab" class:active={cTab === "headers"} onclick={() => cTab = "headers"}>头部</button>
  <button type="button" class="tab" class:active={cTab === "body"} onclick={() => cTab = "body"}>内容</button>
</div>
{#if cTab === "headers"}
  <textarea
    class="area"
    placeholder="请求头 (每行一个: 名称: 值)"
    value={cFields.headers}
    oninput={(e) => (cFields = updateComposerField(cFields, "headers", e.currentTarget.value))}
  ></textarea>
{:else}
  <textarea
    class="area"
    placeholder="请求内容"
    value={cFields.body}
    oninput={(e) => (cFields = updateComposerField(cFields, "body", e.currentTarget.value))}
  ></textarea>
{/if}
<div class="resp">
  {#if cError}
    <div class="err-block" role="alert">发送失败：{cError}</div>
  {/if}
  {#if cResult}
    <SentResponseView res={cResult} {onnotify} />
  {:else if !cError}
    <p class="aux-empty">{cSending ? "发送中…" : "点击「发送」后在此显示响应。"}</p>
  {/if}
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

  input[type="text"] {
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

  .resp {
    flex: 1;
    min-height: 0;
    overflow: auto;
    border-top: 1px solid var(--border);
  }

  .err-block {
    margin: 8px;
    padding: 6px 8px;
    border: 1px solid var(--status-5xx);
    border-radius: 3px;
    color: var(--status-5xx);
    white-space: pre-wrap;
    word-break: break-all;
  }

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

  .aux-empty {
    color: var(--text-dim);
    padding: 12px 16px;
    margin: 0;
  }
</style>
