<script lang="ts">
  /**
   * 提交器 / 编辑并发送共用的响应展示：状态码 + 状态文本 + 协议 + 耗时 +
   * 响应头 + 响应内容（JSON 可美化，二进制显示十六进制提示）与保存按钮。
   */
  import "./theme.css";
  import type { SentResponse } from "./request";
  import { saveContent } from "./bridge";
  import {
    responseBodyView,
    responseSavePayload,
    responseStatusText,
    statusTone,
  } from "./composer";

  interface Props {
    res: SentResponse;
    /** App 统一反馈通道（保存成功/失败也写入状态栏）。 */
    onnotify?: (kind: "info" | "ok" | "error", text: string) => void;
  }
  let { res, onnotify }: Props = $props();

  let bodyView = $derived(responseBodyView(res));
  let tone = $derived(statusTone(res.status));
  let headerRows = $derived(res.headers ?? []);
  let saving = $state(false);
  let saveNote = $state("");
  let saveError = $state("");

  async function saveResponse(): Promise<void> {
    if (saving) return;
    saving = true;
    saveNote = "";
    saveError = "";
    try {
      const payload = responseSavePayload(res);
      const path = await saveContent(payload.content, payload.filename);
      saveNote = `已保存到 ${path}`;
      onnotify?.("ok", `响应已保存到 ${path}`);
    } catch (e) {
      saveError = `保存失败: ${String(e)}`;
      onnotify?.("error", saveError);
    } finally {
      saving = false;
    }
  }
</script>

<div class="sent">
  <div class="sent-bar">
    <span class="sent-status {tone}">{responseStatusText(res)}</span>
    <span class="sent-meta">{res.proto || "—"}</span>
    <span class="sent-meta">{Number(res.duration_ms ?? 0).toFixed(1)} ms</span>
    {#if res.truncated}<span class="sent-warn">已截断</span>{/if}
    <button type="button" class="sent-save" onclick={() => void saveResponse()} disabled={saving}>
      {saving ? "保存中…" : "保存"}
    </button>
  </div>
  {#if saveNote}<p class="sent-note ok">{saveNote}</p>{/if}
  {#if saveError}<p class="sent-note err">{saveError}</p>{/if}

  <div class="sent-block">
    <div class="sent-label">响应头（{headerRows.length}）</div>
    {#if headerRows.length === 0}
      <p class="sent-empty">（无响应头）</p>
    {:else}
      <table class="sent-tbl">
        <tbody>
          {#each headerRows as [name, value], i (i)}
            <tr>
              <td class="sent-hname">{name}</td>
              <td class="sent-hval">{value}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    {/if}
  </div>

  <div class="sent-block">
    <div class="sent-label">
      响应内容{bodyView.bytes > 0 ? `（${bodyView.bytes} 字节）` : ""}
    </div>
    {#if bodyView.notice}<p class="sent-empty">{bodyView.notice}</p>{/if}
    {#if bodyView.display}
      <pre class="sent-pre" class:json={bodyView.pretty}>{bodyView.display}</pre>
    {:else if !bodyView.notice}
      <p class="sent-empty">（空）</p>
    {/if}
  </div>
</div>

<style>
  .sent {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding: 6px 8px;
    color: var(--text);
    font-size: 12px;
  }
  .sent-bar {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
  }
  .sent-status {
    font-weight: 600;
  }
  .sent-status.s-101 {
    color: var(--status-101);
  }
  .sent-status.s-2xx {
    color: var(--status-2xx);
  }
  .sent-status.s-3xx {
    color: var(--status-3xx);
  }
  .sent-status.s-4xx {
    color: var(--status-4xx);
  }
  .sent-status.s-5xx {
    color: var(--status-5xx);
  }
  .sent-meta {
    color: var(--text-dim);
  }
  .sent-warn {
    color: var(--status-4xx);
  }
  .sent-save {
    margin-left: auto;
    background: var(--bg-toolbar);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 3px;
    padding: 2px 10px;
    font: inherit;
    font-size: 11px;
    cursor: pointer;
  }
  .sent-save:hover:not(:disabled) {
    border-color: var(--accent);
  }
  .sent-save:disabled {
    opacity: 0.5;
    cursor: default;
  }
  .sent-note {
    margin: 0;
    font-size: 11px;
    word-break: break-all;
  }
  .sent-note.ok {
    color: var(--status-2xx);
  }
  .sent-note.err {
    color: var(--status-5xx);
  }
  .sent-block {
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .sent-label {
    color: var(--text-dim);
    font-size: 11px;
    font-weight: 600;
  }
  .sent-empty {
    margin: 0;
    color: var(--text-dim);
    font-size: 11px;
  }
  .sent-tbl {
    width: 100%;
    border-collapse: collapse;
    table-layout: fixed;
  }
  .sent-tbl td {
    padding: 2px 6px;
    border-bottom: 1px solid var(--border);
    vertical-align: top;
    word-break: break-all;
    white-space: pre-wrap;
    font-size: 11px;
  }
  .sent-hname {
    width: 34%;
    color: var(--text-dim);
  }
  .sent-hval {
    color: var(--text);
  }
  .sent-pre {
    margin: 0;
    padding: 5px 6px;
    max-height: 220px;
    overflow: auto;
    background: var(--bg-raised);
    border: 1px solid var(--border);
    border-radius: 2px;
    font-family: Consolas, "Cascadia Mono", monospace;
    font-size: 11px;
    white-space: pre-wrap;
    word-break: break-all;
    color: var(--text);
  }
  .sent-pre.json {
    color: var(--accent);
  }
</style>
