<script lang="ts">
  /**
   * 「编辑并发送」完整请求编辑器（F11）：
   * 方法 / URL / 请求头 / 请求体均可编辑；提交后执行真实发送并在编辑器内
   * 展示响应（状态/耗时/头部/内容），失败原因同样可见。
   */
  import { untrack } from "svelte";
  import "./theme.css";
  import type { TrafficEvent } from "./eventStore.svelte";
  import type { SentResponse } from "./request";
  import { buildEditSendForm, methodOptions } from "./composer";
  import SentResponseView from "./SentResponseView.svelte";

  interface Props {
    event?: TrafficEvent;
    /** `http` | `https` inferred by the caller from the TLS host set. */
    scheme?: "http" | "https";
    /** Real send callback (App wires sendRequest + notify); resolves with reply. */
    onsend: (vals: {
      method: string;
      url: string;
      headers: string;
      body: string;
    }) => Promise<SentResponse | undefined>;
    onclose: () => void;
    onnotify?: (kind: "info" | "ok" | "error", text: string) => void;
  }
  let { event, scheme = "http", onsend, onclose, onnotify }: Props = $props();

  // Prefill once per mounted dialog (App keys the component on the chosen row).
  const initial = buildEditSendForm(untrack(() => event), untrack(() => scheme));
  const methods = methodOptions(initial.method);
  let method = $state(initial.method);
  let url = $state(initial.url);
  let headers = $state(initial.headers);
  let body = $state(initial.body);
  let sending = $state(false);
  let result = $state<SentResponse | null>(null);
  let error = $state("");

  async function send(): Promise<void> {
    if (sending) return;
    const target = url.trim();
    if (!target) {
      result = null;
      error = "请输入请求 URL";
      return;
    }
    sending = true;
    error = "";
    try {
      const res = await onsend({ method, url: target, headers, body });
      result = res ?? null;
    } catch (e) {
      result = null;
      error = e instanceof Error ? e.message : String(e);
    } finally {
      sending = false;
    }
  }
</script>

<div
  class="es-backdrop"
  role="presentation"
  onmousedown={(e) => {
    if (e.target === e.currentTarget) onclose();
  }}
>
  <div class="es-modal" role="dialog" aria-modal="true" aria-label="编辑并发送" tabindex="-1">
    <h3>编辑并发送</h3>
    <div class="es-row">
      <select bind:value={method} aria-label="请求方法">
        {#each methods as m (m)}
          <option value={m}>{m}</option>
        {/each}
      </select>
      <input
        class="es-url"
        type="text"
        bind:value={url}
        placeholder="https://example.com/path"
        aria-label="请求 URL"
      />
      <button type="button" class="es-send" onclick={() => void send()} disabled={sending}>
        {sending ? "发送中…" : "▶ 发送"}
      </button>
      <button type="button" class="es-cancel" onclick={onclose} disabled={sending}>关闭</button>
    </div>
    <label class="es-field">
      <span>请求头（每行 名称: 值）</span>
      <textarea class="es-heads" bind:value={headers} placeholder="请求头（每行 名称: 值）"></textarea>
    </label>
    <label class="es-field">
      <span>请求体</span>
      <textarea class="es-body" bind:value={body} placeholder="请求内容"></textarea>
    </label>
    <div class="es-result">
      {#if error}
        <div class="es-error" role="alert">发送失败：{error}</div>
      {/if}
      {#if result}
        <SentResponseView res={result} {onnotify} />
      {:else if !error}
        <p class="es-empty">发送后在此显示响应状态、耗时、头部与内容。</p>
      {/if}
    </div>
  </div>
</div>

<style>
  .es-backdrop {
    position: fixed;
    inset: 0;
    z-index: 60;
    background: rgba(0, 0, 0, 0.5);
    display: flex;
    align-items: center;
    justify-content: center;
  }
  .es-modal {
    width: min(720px, 92vw);
    max-height: 86vh;
    overflow: auto;
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding: 12px 14px;
    box-sizing: border-box;
    background: var(--bg-raised);
    color: var(--text);
    border: 1px solid var(--border);
    box-shadow: 2px 4px 16px rgba(0, 0, 0, 0.5);
    font-family: "Segoe UI", "Microsoft YaHei UI", "Microsoft YaHei", sans-serif;
    font-size: 12px;
  }
  .es-modal h3 {
    margin: 0 0 4px;
    font-size: 13px;
    color: var(--accent);
  }
  .es-row {
    display: flex;
    align-items: center;
    gap: 6px;
  }
  .es-row select,
  .es-row input,
  .es-field textarea {
    background: var(--bg-input);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 3px;
    padding: 4px 6px;
    font-size: 12px;
    font-family: inherit;
  }
  .es-url {
    flex: 1;
    min-width: 0;
  }
  .es-send {
    background: var(--accent);
    color: #fff;
    border: 1px solid var(--accent);
    border-radius: 3px;
    padding: 4px 12px;
    font: inherit;
    font-size: 12px;
    cursor: pointer;
    white-space: nowrap;
  }
  .es-send:disabled,
  .es-cancel:disabled {
    opacity: 0.5;
    cursor: default;
  }
  .es-cancel {
    background: var(--bg-toolbar);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 3px;
    padding: 4px 12px;
    font: inherit;
    font-size: 12px;
    cursor: pointer;
    white-space: nowrap;
  }
  .es-field {
    display: flex;
    flex-direction: column;
    gap: 2px;
    color: var(--text-dim);
    font-size: 11px;
  }
  .es-field textarea {
    width: 100%;
    box-sizing: border-box;
    height: 84px;
    resize: vertical;
    color: var(--text);
    font-family: Consolas, "Cascadia Mono", monospace;
    font-size: 11px;
  }
  .es-result {
    border-top: 1px solid var(--border);
    min-height: 60px;
    max-height: 40vh;
    overflow: auto;
  }
  .es-error {
    margin: 8px;
    padding: 6px 8px;
    border: 1px solid var(--status-5xx);
    border-radius: 3px;
    color: var(--status-5xx);
    white-space: pre-wrap;
    word-break: break-all;
  }
  .es-empty {
    margin: 10px 8px;
    color: var(--text-dim);
  }
</style>
