<script lang="ts" module>
  /**
   * RuleDialogs — HDP modal dialogs.
   *
   * Since a single .svelte file can only hold one component instance, the
   * three dialogs are unified behind a `dialog` discriminator prop:
   *   dialog="highlight" | "filter" | "mcp"
   * Consumers can still treat the file as one <RuleDialogs /> wrapper; the
   * props below cover every field the three HDP dialogs expose.
   */
  export interface HighlightRuleVals {
    name: string;
    column: string;
    operator: string;
    value: string;
    useRegex: boolean;
    darkColor: string;
    lightColor: string;
    bold: boolean;
    wholeRow: boolean;
  }

  export interface FilterRuleVals {
    name: string;
    urlMatch: string;
    urlValue: string;
    app: string;
    method: string;
    ip: string;
  }
</script>

<script lang="ts">
  import "./theme.css";

  type DialogKind = "highlight" | "filter" | "mcp";

  interface Props {
    /** Which dialog body to render. Rendered only when `open` is true. */
    dialog: DialogKind;
    open: boolean;
    onclose: () => void;
    /** Highlight / Filter save callback. */
    onsave?: (vals: HighlightRuleVals | FilterRuleVals) => void;
    /** Filter dialog: selectable application names. */
    apps?: string[];
    /** MCP dialog status line text. */
    status?: string;
  }
  let {
    dialog,
    open,
    onclose,
    onsave = () => {},
    apps = [],
    status = "",
  }: Props = $props();

  /* ---------------------- highlight state ------------------------ */
  let hName = $state("");
  let hColumn = $state("用户");
  let hOperator = $state("相同");
  let hValue = $state("");
  let hUseRegex = $state(false);
  let hDark = $state("#ffffff");
  let hLight = $state("#000000");
  let hBold = $state(false);
  let hWholeRow = $state(false);

  const H_COLUMNS = ["用户", "应用程序", "状态", "方法", "类型", "域名", "IP地址"];
  const H_OPS = ["相同", "包含", "开头为", "结尾为", "正则"];

  function hSave(): void {
    onsave({
      name: hName,
      column: hColumn,
      operator: hOperator,
      value: hValue,
      useRegex: hUseRegex,
      darkColor: hDark,
      lightColor: hLight,
      bold: hBold,
      wholeRow: hWholeRow,
    });
  }

  /* ----------------------- filter state -------------------------- */
  let fName = $state("");
  let fUrlMatch = $state("完全匹配");
  let fUrlValue = $state("");
  let fApp = $state("");
  let fMethod = $state("GET");
  let fIp = $state("");

  const F_URL_OPS = ["完全匹配", "开头为", "包含"];
  const F_METHODS = ["GET", "POST", "PUT", "DELETE", "OPTIONS"];

  function fSave(): void {
    onsave({
      name: fName,
      urlMatch: fUrlMatch,
      urlValue: fUrlValue,
      app: fApp,
      method: fMethod,
      ip: fIp,
    } satisfies FilterRuleVals);
  }

  /* ------------------------ mcp state ---------------------------- */
  let mAllowed = $state(true);
  let mClient = $state("claude");
  // bind:group on the radio set below reads mClient; the void keeps the
  // noUnusedLocals checker happy when Svelte's transform hasn't marked it.
  void mClient;

  // Editable (copyable) MCP install command. HDP shows this in a read-only
  // text box; we bind it so the user can copy or tweak the path.
  let mcpCmd = $state(
    'claude mcp add -s user http-debugger -- "C:\\Program Files (x86)\\HTTPDebuggerPro\\HTTPDebuggerMcp.exe"',
  );

  // Reset transient inputs each time a dialog is reopened.
  $effect(() => {
    void open;
    void dialog;
    hName = "";
    hColumn = "用户";
    hOperator = "相同";
    hValue = "";
    hUseRegex = false;
    hDark = "#ffffff";
    hLight = "#000000";
    hBold = false;
    hWholeRow = false;
    fName = "";
    fUrlMatch = "完全匹配";
    fUrlValue = "";
    fApp = "";
    fMethod = "GET";
    fIp = "";
    mAllowed = true;
    mClient = "claude";
  });
</script>

{#if open}
  <div class="overlay" role="dialog" aria-modal="true">
    {#if dialog === "highlight"}
      <div class="dialog">
        <h3 class="title">高亮规则</h3>

        <label class="row">
          <span class="lbl">规则名称</span>
          <input class="grow" type="text" bind:value={hName} placeholder="规则名称" />
          <button type="button" class="btn" onclick={hSave}>保存</button>
        </label>

        <label class="row">
          <span class="lbl">列</span>
          <select bind:value={hColumn}>
            {#each H_COLUMNS as c}
              <option value={c}>{c}</option>
            {/each}
          </select>
        </label>

        <label class="row">
          <span class="lbl">表达式</span>
          <select bind:value={hOperator}>
            {#each H_OPS as o}
              <option value={o}>{o}</option>
            {/each}
          </select>
        </label>

        <label class="row">
          <span class="lbl">值</span>
          <input class="grow" type="text" bind:value={hValue} />
        </label>

        <label class="row">
          <span class="lbl"></span>
          <input type="checkbox" bind:checked={hUseRegex} />
          <span>使用正则表</span>
        </label>

        <label class="row">
          <span class="lbl">深色主题颜色</span>
          <input type="color" bind:value={hDark} />
          <span class="lbl">浅色主题颜色</span>
          <input type="color" bind:value={hLight} />
        </label>

        <label class="row">
          <span class="lbl"></span>
          <input type="checkbox" bind:checked={hBold} />
          <span>加粗</span>
          <input type="checkbox" bind:checked={hWholeRow} />
          <span>整行</span>
        </label>

        <div class="footer">
          <button type="button" class="btn" onclick={onclose}>关闭</button>
          <button type="button" class="btn primary" onclick={hSave}>确定</button>
        </div>
      </div>

    {:else if dialog === "filter"}
      <div class="dialog">
        <h3 class="title">筛选规则</h3>

        <label class="row">
          <span class="lbl">规则名称</span>
          <input class="grow" type="text" bind:value={fName} placeholder="规则名称" />
          <button type="button" class="btn" onclick={fSave}>保存</button>
        </label>

        <label class="row">
          <span class="lbl">URL</span>
          <select bind:value={fUrlMatch}>
            {#each F_URL_OPS as o}
              <option value={o}>{o}</option>
            {/each}
          </select>
          <input class="grow" type="text" bind:value={fUrlValue} />
        </label>

        <label class="row">
          <span class="lbl">应用程序</span>
          <select bind:value={fApp}>
            <option value="">(全部)</option>
            {#each apps as a}
              <option value={a}>{a}</option>
            {/each}
          </select>
        </label>

        <label class="row">
          <span class="lbl">方法</span>
          <select bind:value={fMethod}>
            {#each F_METHODS as m}
              <option value={m}>{m}</option>
            {/each}
          </select>
        </label>

        <label class="row">
          <span class="lbl">IP地址</span>
          <input class="grow" type="text" bind:value={fIp} />
        </label>

        <p class="warn">匹配的流量将被永久丢弃；之后无法恢复或查看。</p>

        <div class="footer">
          <button type="button" class="btn" onclick={onclose}>关闭</button>
          <button type="button" class="btn primary" onclick={fSave}>确定</button>
        </div>
      </div>

    {:else}
      <div class="dialog">
        <h3 class="title">HTTP Debugger MCP 服务器</h3>

        <label class="row">
          <input type="checkbox" bind:checked={mAllowed} />
          <span>允许 AI 助手读取已捕获的会话</span>
          <button type="button" class="btn">测试</button>
        </label>

        <p class="status">状态：{status || "就绪，等待连接"}</p>

        <fieldset class="radio">
          <legend>客户端</legend>
          <label><input type="radio" name="mcp-client" bind:group={mClient} value="claude" /> Claude Code</label>
          <label><input type="radio" name="mcp-client" bind:group={mClient} value="codex" /> Codex</label>
          <label><input type="radio" name="mcp-client" bind:group={mClient} value="other" /> 其他客户端</label>
        </fieldset>

        <p class="cmd-comment"># 在终端运行，然后重启 Claude Code</p>
        <input class="cmd-input" type="text" bind:value={mcpCmd} spellcheck="false" readonly />
        <button type="button" class="btn" onclick={() => navigator.clipboard?.writeText(mcpCmd)}>
          复制命令
        </button>

        <div class="footer">
          <button type="button" class="btn primary" onclick={onclose}>完成</button>
        </div>
      </div>
    {/if}
  </div>
{/if}

<style>
  .overlay {
    position: fixed;
    inset: 0;
    background: rgba(0, 0, 0, 0.35);
    display: flex;
    align-items: center;
    justify-content: center;
    z-index: 1000;
  }

  .dialog {
    background: var(--bg-raised);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 6px;
    min-width: 420px;
    max-width: 560px;
    padding: 16px;
    display: flex;
    flex-direction: column;
    gap: 10px;
    box-shadow: 0 8px 32px rgba(0, 0, 0, 0.4);
  }

  .title {
    margin: 0;
    font-size: 14px;
    font-weight: 600;
  }

  .row {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .lbl {
    min-width: 96px;
    color: var(--text-dim);
    font-size: 12px;
  }

  .grow {
    flex: 1;
  }

  input[type="text"],
  select {
    background: var(--bg-input);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 3px;
    padding: 4px 6px;
    font-size: 12px;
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

  .btn:hover {
    background: var(--row-hover);
  }

  .btn.primary {
    background: var(--accent);
    color: #fff;
    border-color: var(--accent);
  }

  .footer {
    display: flex;
    justify-content: flex-end;
    gap: 8px;
    margin-top: 6px;
  }

  .warn {
    color: var(--status-4xx);
    font-size: 12px;
    margin: 4px 0 0;
  }

  .status {
    color: var(--status-2xx);
    font-size: 12px;
    margin: 0;
  }

  .radio {
    border: 1px solid var(--border);
    border-radius: 4px;
    padding: 8px;
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .radio legend {
    font-size: 12px;
    color: var(--text-dim);
    padding: 0 4px;
  }

  .cmd-comment {
    color: var(--text-dim);
    font-size: 11px;
    margin: 0;
  }

  .cmd {
    background: var(--bg-input);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 3px;
    padding: 8px;
    font-size: 11px;
    white-space: pre-wrap;
    word-break: break-all;
    margin: 0;
    user-select: all;
  }
  .cmd-input {
    width: 100%;
    box-sizing: border-box;
    background: var(--bg-input);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 3px;
    padding: 6px 8px;
    font-size: 11px;
    font-family: Consolas, "Cascadia Mono", monospace;
    user-select: all;
  }
</style>
