<script lang="ts">
  import DialogShell, { type DialogAction } from "./DialogShell.svelte";
  import FormRow from "./FormRow.svelte";

  interface Props {
    /** Live status line from `mcp_status`. */
    status?: string;
    /** Run a real connectivity test (ping + tools/list). */
    ontest?: () => void;
    /** Real enabled state (controlled, from `mcp_status`). */
    mcpEnabled?: boolean;
    /** Checkbox toggle (App wires it to `mcp_set_enabled`). */
    onmcpchange?: (enabled: boolean) => void;
    onclose: () => void;
  }
  let {
    status = "",
    ontest = () => {},
    mcpEnabled = false,
    onmcpchange = () => {},
    onclose,
  }: Props = $props();

  let client = $state("claude");

  // Real MCP registration command for FlowLens's own stdio bridge. The
  // radio picks the client dialect; all three point at our bridge only.
  const mcpCmd = $derived(
    client === "claude"
      ? "claude mcp add -s user flowlens -- flowlens-mcp-bridge"
      : client === "codex"
        ? "codex mcp add flowlens -- flowlens-mcp-bridge"
        : 'flowlens-mcp-bridge   # stdio MCP server: {"command": "flowlens-mcp-bridge"}',
  );

  const actions: DialogAction[] = [{ label: "完成", primary: true, onclick: () => onclose() }];
</script>

<DialogShell title="MCP 服务器" {actions}>
  <FormRow as="group">
    <input
      type="checkbox"
      checked={mcpEnabled}
      onchange={(e) => onmcpchange((e.currentTarget as HTMLInputElement).checked)}
    />
    <span>允许 AI 助手读取已捕获的会话</span>
    <button type="button" class="rdlg-btn" onclick={ontest}>测试</button>
  </FormRow>

  <p class="rdlg-status">状态：{status || "就绪，等待连接"}</p>

  <fieldset class="rdlg-radio">
    <legend>客户端</legend>
    <label>
      <input type="radio" name="mcp-client" bind:group={client} value="claude" /> Claude Code
    </label>
    <label><input type="radio" name="mcp-client" bind:group={client} value="codex" /> Codex</label>
    <label>
      <input type="radio" name="mcp-client" bind:group={client} value="other" /> 其他客户端
    </label>
  </fieldset>

  <p class="rdlg-cmd-comment"># 在终端运行，然后重启 Claude Code</p>
  <input class="rdlg-cmd-input" type="text" value={mcpCmd} spellcheck="false" readonly />
  <button type="button" class="rdlg-btn" onclick={() => navigator.clipboard?.writeText(mcpCmd)}>
    复制命令
  </button>
</DialogShell>
