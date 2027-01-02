<script lang="ts">
  import RuleDialogs from "../RuleDialogs.svelte";
  import ContextMenu from "../ContextMenu.svelte";
  import EditSendDialog from "../EditSendDialog.svelte";
  import { svcCall } from "../bridge";
  import { composerSendRequest } from "../composer";
  import { bodyText } from "../hdp";
  import { sendRequest } from "../request";
  import { refreshMcpStatus, setMcpEnabled } from "../actions/capture";
  import { onMenuAction } from "../actions/menu";
  import { saveRuleDialog } from "../actions/rules";
  import { capture } from "../stores/capture.svelte";
  import { dialogs } from "../stores/dialogs.svelte";
  import { feedback } from "../stores/feedback.svelte";
  import { selection } from "../stores/selection.svelte";

  let ruleDialog = $derived(dialogs.ruleDialog);
  let menu = $derived(dialogs.menu);
  let dialog = $derived(dialogs.dialog);
  let editSend = $derived(dialogs.editSend);
  let treeView = $derived(dialogs.treeView);

  // The MCP dialog shows live status: re-poll each time it opens.
  $effect(() => {
    if (ruleDialog === "mcp") void refreshMcpStatus();
  });
</script>

<!-- HDP rule dialogs (高亮/过滤/仅捕获/自动响应/修改头部/重定向/MCP). -->
{#if ruleDialog}
  <RuleDialogs
    dialog={ruleDialog}
    open={true}
    apps={selection.facets.apps}
    initial={dialogs.editingRule}
    status={capture.mcpStatus}
    mcpEnabled={capture.mcpEnabled}
    onmcpchange={(enabled) => void setMcpEnabled(enabled)}
    onclose={() => dialogs.closeRuleDialog()}
    onsave={saveRuleDialog}
    ontest={async () => {
      // Real MCP test: control-plane ping + tools/list round trip.
      try {
        await svcCall("ping");
        const v = (await svcCall("tools/list")) as { tools?: unknown[] };
        const n = Array.isArray(v.tools) ? v.tools.length : 0;
        feedback.notify("ok", `MCP 测试通过：${n} 个工具可用`);
      } catch (e) {
        feedback.notify("error", `MCP 测试失败: ${String(e)}`);
      }
      await refreshMcpStatus();
    }}
  />
{/if}

{#if menu}
  <ContextMenu
    x={menu.x}
    y={menu.y}
    ev={menu.ev}
    ctx={selection.rowCtx}
    canReplay={menu.ev.type === "http" && !!menu.ev.tx}
    hasReqBody={menu.ev.type === "http" && !!bodyText(menu.ev, "request")}
    hasRespBody={menu.ev.type === "http" && !!bodyText(menu.ev, "response")}
    onaction={onMenuAction}
    onclose={() => (dialogs.menu = null)}
  />
{/if}

{#if dialog}
  <div class="modal-backdrop" role="presentation">
    <div class="modal" role="dialog" aria-modal="true" aria-label={dialog.title} tabindex="-1">
      <h3>{dialog.title}</h3>
      {#if dialog.note}<p class="mnote">{dialog.note}</p>{/if}
      {#each dialog.fields as f (f.key)}
        <label class="mfield">
          <span>{f.label}</span>
          <input bind:value={f.value} />
        </label>
      {/each}
      <div class="mbtns">
        <button onclick={() => dialogs.closeDialog()}>取消</button>
        <button class="primary" onclick={() => void dialogs.submitDialog()}>{dialog.submitLabel}</button>
      </div>
    </div>
  </div>
{/if}

{#if editSend}
  {#key editSend.ev}
    <EditSendDialog
      event={editSend.ev}
      scheme={editSend.scheme}
      onsend={async (vals) => {
        try {
          const res = await sendRequest(composerSendRequest({ ...vals, proto: "自动" }));
          feedback.notify("ok", `已发送 ${vals.method} ${vals.url} → ${res.status} ${res.status_text}`);
          return res;
        } catch (e) {
          feedback.notify("error", `发送失败: ${String(e)}`);
          throw e;
        }
      }}
      onnotify={feedback.notify}
      onclose={() => (dialogs.editSend = null)}
    />
  {/key}
{/if}

{#if treeView}
  <div class="modal-backdrop" role="presentation">
    <div
      class="modal tree-modal"
      role="dialog"
      aria-modal="true"
      aria-label={treeView.title}
      tabindex="-1"
    >
      <h3>{treeView.title}</h3>
      <pre>{treeView.lines.join("\n")}</pre>
      <div class="mbtns">
        <button onclick={() => (dialogs.treeView = null)}>关闭</button>
      </div>
    </div>
  </div>
{/if}

<style>
  .modal-backdrop {
    position: fixed;
    inset: 0;
    z-index: 60;
    background: rgba(0, 0, 0, 0.5);
    display: flex;
    align-items: center;
    justify-content: center;
  }
  .modal {
    min-width: 340px;
    max-width: 520px;
    background: var(--bg-raised);
    border: 1px solid var(--border);
    box-shadow: 2px 4px 16px rgba(0, 0, 0, 0.5);
    padding: 12px 14px;
    font-family: "Segoe UI", "Microsoft YaHei UI", "Microsoft YaHei", sans-serif;
    font-size: 12px;
    color: var(--text);
  }
  .modal h3 {
    margin: 0 0 6px;
    font-size: 13px;
    color: var(--accent);
  }
  .mnote {
    margin: 0 0 8px;
    color: var(--text-dim);
    font-size: 11px;
  }
  .mfield {
    display: grid;
    grid-template-columns: 72px 1fr;
    align-items: center;
    gap: 8px;
    margin-bottom: 6px;
  }
  .mfield input {
    font: inherit;
    font-size: 12px;
    padding: 3px 6px;
    background: var(--bg);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 2px;
    outline: none;
  }
  .mfield input:focus {
    border-color: var(--accent);
  }
  .mbtns {
    display: flex;
    justify-content: flex-end;
    gap: 6px;
    margin-top: 10px;
  }
  .mbtns button {
    font: inherit;
    font-size: 12px;
    background: var(--bg-input);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 2px;
    padding: 3px 12px;
    cursor: pointer;
  }
  .mbtns button:hover {
    background: var(--bg-input);
    border-color: var(--accent);
  }
  .mbtns button.primary {
    background: var(--bg-raised);
    color: var(--text);
    border-color: var(--border);
  }
  .mbtns button.primary:hover {
    background: var(--bg-raised);
  }
  .tree-modal pre {
    margin: 0;
    padding: 8px;
    background: var(--bg-raised);
    border: 1px solid var(--border);
    font-family: Consolas, "Cascadia Mono", monospace;
    font-size: 11px;
    white-space: pre-wrap;
    word-break: break-all;
    max-height: 320px;
    overflow: auto;
    color: var(--text);
  }
</style>
