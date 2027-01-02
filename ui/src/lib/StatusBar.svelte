<script lang="ts">
  /**
   * Bottom status bar (HDP FR-1.5): capture mode on the left, the latest
   * operation feedback in the middle and live capture statistics + MCP
   * state on the right.
   */
  import "./theme.css";
  import { fmtSummary } from "./columns";

  interface Props {
    /** Capture mode text, e.g. `捕获: 全局 (所有应用)`. */
    mode: string;
    /** Latest operation feedback (null after the 5s reset). */
    feedback?: { kind: "info" | "ok" | "error"; text: string } | null;
    mcpEnabled: boolean;
    /** Raw summary from `columns.ts::summarize`. */
    summary: { requests: number; bytes: number; micros: number };
    /** Total lost events (service lag + UI buffer drops/trim); 0 = hidden. */
    dropped?: number;
    /** Only-capture mode: restore global capture (disables only_capture rules). */
    onrestore?: (() => void) | undefined;
  }
  let { mode, feedback = null, mcpEnabled, summary, dropped = 0, onrestore }: Props = $props();

  let text = $derived(fmtSummary(summary));
</script>

<footer class="statusbar" role="status" aria-label="状态栏">
  <span class="sb-mode" title={mode}>{mode}</span>
  {#if onrestore}
    <button type="button" class="sb-restore" title="恢复全局捕获" onclick={onrestore}>恢复全局</button>
  {/if}
  <span
    class="sb-feedback"
    class:ok={feedback?.kind === "ok"}
    class:error={feedback?.kind === "error"}
    class:info={feedback?.kind === "info"}
    title={feedback?.text ?? ""}
  >
    {feedback?.text ?? ""}
  </span>
  <span class="sb-stats">
    <span class="sb-mcp" class:on={mcpEnabled}>MCP: {mcpEnabled ? "开" : "关"}</span>
    <span>{text.requests} 个请求</span>
    <span>{text.kb} KB</span>
    <span>{text.seconds} 秒</span>
    {#if dropped > 0}
      <span class="sb-dropped" title="事件丢失计数：服务端 lag 跳过 + 界面缓冲丢弃/超上限裁剪"
        >丢弃 {dropped}</span
      >
    {/if}
  </span>
</footer>

<style>
  .statusbar {
    flex: none;
    display: flex;
    align-items: center;
    gap: 12px;
    height: 24px;
    padding: 0 8px;
    box-sizing: border-box;
    background: var(--bg-toolbar);
    border-top: 1px solid var(--border);
    color: var(--text-dim);
    font-family: "Segoe UI", "Microsoft YaHei UI", "Microsoft YaHei", sans-serif;
    font-size: 11px;
    line-height: 24px;
    white-space: nowrap;
    overflow: hidden;
    user-select: none;
  }
  .sb-mode {
    flex: 0 1 auto;
    min-width: 0;
    max-width: 45%;
    overflow: hidden;
    text-overflow: ellipsis;
    color: var(--text);
  }
  .sb-restore {
    flex: none;
    background: transparent;
    color: var(--accent);
    border: 1px solid var(--border);
    border-radius: 3px;
    padding: 0 6px;
    height: 17px;
    font: inherit;
    font-size: 10px;
    line-height: 15px;
    cursor: pointer;
  }
  .sb-restore:hover {
    background: var(--row-hover);
    border-color: var(--accent);
  }
  .sb-feedback {
    flex: 1 1 auto;
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    color: var(--text);
  }
  .sb-feedback.ok {
    color: var(--status-2xx);
  }
  .sb-feedback.error {
    color: var(--status-5xx);
  }
  .sb-feedback.info {
    color: var(--text-dim);
  }
  .sb-stats {
    flex: none;
    display: inline-flex;
    align-items: center;
    gap: 10px;
    font-family: Consolas, "Cascadia Mono", monospace;
    color: var(--text-dim);
  }
  .sb-mcp.on {
    color: var(--status-2xx);
  }
  .sb-dropped {
    color: var(--status-5xx);
  }
</style>
