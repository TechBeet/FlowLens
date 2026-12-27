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

  /** 新建自定义规则 — auto responder (HDP 自动响应规则). */
  export interface AutoRespRuleVals {
    name: string;
    urlValue: string;
    status: number;
    body: string;
  }

  /** 新建自定义规则 — modify headers (HDP 修改头部规则). */
  export interface ModHeaderRuleVals {
    name: string;
    urlValue: string;
    op: "set" | "remove";
    header: string;
    value: string;
  }

  /** 新建自定义规则 — redirect (HDP 重定向规则). */
  export interface RedirectRuleVals {
    name: string;
    urlValue: string;
    target: string;
  }

  export type RuleVals =
    | HighlightRuleVals
    | FilterRuleVals
    | AutoRespRuleVals
    | ModHeaderRuleVals
    | RedirectRuleVals;
</script>

<script lang="ts">
  import "./theme.css";

  type DialogKind = "highlight" | "filter" | "mcp" | "autoresp" | "modheader" | "redirect";

  interface Props {
    /** Which dialog body to render. Rendered only when `open` is true. */
    dialog: DialogKind;
    open: boolean;
    onclose: () => void;
    /** Save callback; `kind` tells the consumer which dialog fired. */
    onsave?: (vals: RuleVals, kind: DialogKind) => void;
    /** Filter dialog: selectable application names. */
    apps?: string[];
    /** MCP dialog status line text (live, from `mcp_status`). */
    status?: string;
    /** MCP dialog: run a real connectivity test (ping + tools/list). */
    ontest?: () => void;
  }
  let {
    dialog,
    open,
    onclose,
    onsave = () => {},
    apps = [],
    status = "",
    ontest = () => {},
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
    onsave(
      {
        name: hName,
        column: hColumn,
        operator: hOperator,
        value: hValue,
        useRegex: hUseRegex,
        darkColor: hDark,
        lightColor: hLight,
        bold: hBold,
        wholeRow: hWholeRow,
      } satisfies HighlightRuleVals,
      "highlight",
    );
    afterSave();
  }

  /* ----------------------- filter state -------------------------- */
  let fName = $state("");
  let fUrlMatch = $state("完全匹配");
  let fUrlValue = $state("");
  let fApp = $state("");
  let fMethod = $state("");
  let fIp = $state("");
  /** Inline hint: HDP refuses an empty filter rule ("至少填写一项"). */
  let fNeedOne = $state(false);

  /* ------- dialog chrome: pin (stay open) + maximize (HDP) -------- */
  let pinned = $state(false);
  let enlarged = $state(false);

  /** Close after a save unless the pin keeps the dialog up for the next rule. */
  function afterSave(): void {
    if (!pinned) onclose();
  }

  const F_URL_OPS = ["完全匹配", "开头为", "包含"];
  const F_METHODS = ["(全部)", "GET", "POST", "PUT", "DELETE", "OPTIONS"];

  function fSave(): void {
    // `(全部)` serializes as "" — a rule needs at least one filled field.
    const method = fMethod === "(全部)" ? "" : fMethod;
    if (!fUrlValue.trim() && !fApp && !method && !fIp.trim()) {
      fNeedOne = true;
      return;
    }
    fNeedOne = false;
    onsave(
      {
        name: fName,
        urlMatch: fUrlMatch,
        urlValue: fUrlValue,
        app: fApp,
        method,
        ip: fIp,
      } satisfies FilterRuleVals,
      "filter",
    );
    afterSave();
  }

  /* --------------- new custom rule dialogs (HDP) ----------------- */
  let aName = $state("");
  let aUrl = $state("");
  let aStatus = $state(200);
  let aBody = $state("ok");
  const A_STATUSES = [200, 201, 301, 302, 403, 404, 500, 503];

  function aSave(): void {
    onsave(
      { name: aName, urlValue: aUrl, status: aStatus, body: aBody } satisfies AutoRespRuleVals,
      "autoresp",
    );
    afterSave();
  }

  let mHName = $state("");
  let mHUrl = $state("");
  let mHOp = $state<"set" | "remove">("set");
  let mHHeader = $state("");
  let mHValue = $state("");

  function mhSave(): void {
    onsave(
      {
        name: mHName,
        urlValue: mHUrl,
        op: mHOp,
        header: mHHeader,
        value: mHValue,
      } satisfies ModHeaderRuleVals,
      "modheader",
    );
    afterSave();
  }

  let rName = $state("");
  let rUrl = $state("");
  let rTarget = $state("127.0.0.1:8080");

  function rSave(): void {
    onsave(
      { name: rName, urlValue: rUrl, target: rTarget } satisfies RedirectRuleVals,
      "redirect",
    );
    afterSave();
  }

  /* ------------------------ mcp state ---------------------------- */
  let mAllowed = $state(true);
  let mClient = $state("claude");
  // bind:group on the radio set below reads mClient; the void keeps the
  // noUnusedLocals checker happy when Svelte's transform hasn't marked it.
  // `mClient` is consumed reactively by the `mcpCmd` derived below.

  // Real MCP registration command for FlowLens's own stdio bridge. The
  // radio picks the client dialect; all three point at our bridge only.
  const mcpCmd = $derived(
    mClient === "claude"
      ? "claude mcp add -s user flowlens -- flowlens-mcp-bridge"
      : mClient === "codex"
        ? "codex mcp add flowlens -- flowlens-mcp-bridge"
        : 'flowlens-mcp-bridge   # stdio MCP server: {"command": "flowlens-mcp-bridge"}',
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
    fMethod = "";
    fIp = "";
    fNeedOne = false;
    aName = "";
    aUrl = "";
    aStatus = 200;
    aBody = "ok";
    mHName = "";
    mHUrl = "";
    mHOp = "set";
    mHHeader = "";
    mHValue = "";
    rName = "";
    rUrl = "";
    rTarget = "127.0.0.1:8080";
    mAllowed = true;
    mClient = "claude";
    pinned = false;
    enlarged = false;
  });
</script>

{#if open}
  <div class="overlay" role="dialog" aria-modal="true">
    {#if dialog === "highlight"}
      <div class="dialog" class:pin={pinned} class:max={enlarged}>
        <div class="title-bar">
          <h3 class="title">高亮规则</h3>
          <span class="grow"></span>
          <button
            type="button"
            class="chrome"
            class:on={pinned}
            title={pinned ? "取消固定（保存后关闭）" : "固定（保存后保持打开）"}
            aria-pressed={pinned}
            onclick={() => (pinned = !pinned)}
          >📌</button>
          <button
            type="button"
            class="chrome"
            class:on={enlarged}
            title={enlarged ? "还原大小" : "最大化"}
            aria-pressed={enlarged}
            onclick={() => (enlarged = !enlarged)}
          >{enlarged ? "🗗" : "🗖"}</button>
        </div>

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
        <h3 class="title">过滤规则</h3>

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
              <option value={m === "(全部)" ? "" : m}>{m}</option>
            {/each}
          </select>
        </label>

        <label class="row">
          <span class="lbl">IP地址</span>
          <input class="grow" type="text" bind:value={fIp} />
        </label>

        {#if fNeedOne}
          <p class="warn">请至少填写一项（URL、应用程序、方法或 IP 地址）。</p>
        {/if}
        <p class="warn">匹配的流量将被永久丢弃；之后无法恢复或查看。</p>

        <div class="footer">
          <button type="button" class="btn" onclick={onclose}>关闭</button>
          <button type="button" class="btn primary" onclick={fSave}>确定</button>
        </div>
      </div>

    {:else if dialog === "autoresp"}
      <div class="dialog">
        <h3 class="title">自动响应规则</h3>

        <label class="row">
          <span class="lbl">规则名称</span>
          <input class="grow" type="text" bind:value={aName} placeholder="规则名称" />
        </label>

        <label class="row">
          <span class="lbl">匹配 URL</span>
          <input class="grow" type="text" bind:value={aUrl} placeholder="包含此路径时响应" />
        </label>

        <label class="row">
          <span class="lbl">返回状态码</span>
          <select bind:value={aStatus}>
            {#each A_STATUSES as s}
              <option value={s}>{s}</option>
            {/each}
          </select>
        </label>

        <label class="row col">
          <span class="lbl">响应体</span>
          <textarea rows="5" bind:value={aBody}></textarea>
        </label>

        <p class="warn">匹配的请求将被本地应答，不再发往服务器。</p>

        <div class="footer">
          <button type="button" class="btn" onclick={onclose}>关闭</button>
          <button type="button" class="btn primary" onclick={aSave}>确定</button>
        </div>
      </div>

    {:else if dialog === "modheader"}
      <div class="dialog">
        <h3 class="title">修改头部规则</h3>

        <label class="row">
          <span class="lbl">规则名称</span>
          <input class="grow" type="text" bind:value={mHName} placeholder="规则名称" />
        </label>

        <label class="row">
          <span class="lbl">匹配 URL</span>
          <input class="grow" type="text" bind:value={mHUrl} placeholder="包含此路径时生效" />
        </label>

        <label class="row">
          <span class="lbl">操作</span>
          <select bind:value={mHOp}>
            <option value="set">设置头部</option>
            <option value="remove">删除头部</option>
          </select>
          <span class="lbl">名称</span>
          <input class="grow" type="text" bind:value={mHHeader} placeholder="Header-Name" />
        </label>

        {#if mHOp === "set"}
          <label class="row">
            <span class="lbl">值</span>
            <input class="grow" type="text" bind:value={mHValue} />
          </label>
        {/if}

        <div class="footer">
          <button type="button" class="btn" onclick={onclose}>关闭</button>
          <button type="button" class="btn primary" onclick={mhSave}>确定</button>
        </div>
      </div>

    {:else if dialog === "redirect"}
      <div class="dialog">
        <h3 class="title">重定向规则</h3>

        <label class="row">
          <span class="lbl">规则名称</span>
          <input class="grow" type="text" bind:value={rName} placeholder="规则名称" />
        </label>

        <label class="row">
          <span class="lbl">匹配 URL</span>
          <input class="grow" type="text" bind:value={rUrl} placeholder="包含此路径时重定向" />
        </label>

        <label class="row">
          <span class="lbl">目标地址</span>
          <input class="grow" type="text" bind:value={rTarget} placeholder="host:port" />
        </label>

        <p class="warn">匹配的连接将改连到目标地址（TCP 层重定向）。</p>

        <div class="footer">
          <button type="button" class="btn" onclick={onclose}>关闭</button>
          <button type="button" class="btn primary" onclick={rSave}>确定</button>
        </div>
      </div>

    {:else}
      <div class="dialog">
        <h3 class="title">MCP 服务器</h3>

        <label class="row">
          <input type="checkbox" bind:checked={mAllowed} />
          <span>允许 AI 助手读取已捕获的会话</span>
          <button type="button" class="btn" onclick={ontest}>测试</button>
        </label>

        <p class="status">状态：{status || "就绪，等待连接"}</p>

        <fieldset class="radio">
          <legend>客户端</legend>
          <label><input type="radio" name="mcp-client" bind:group={mClient} value="claude" /> Claude Code</label>
          <label><input type="radio" name="mcp-client" bind:group={mClient} value="codex" /> Codex</label>
          <label><input type="radio" name="mcp-client" bind:group={mClient} value="other" /> 其他客户端</label>
        </fieldset>

        <p class="cmd-comment"># 在终端运行，然后重启 Claude Code</p>
        <input class="cmd-input" type="text" value={mcpCmd} spellcheck="false" readonly />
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

  .title-bar {
    display: flex;
    align-items: center;
    gap: 6px;
  }

  .grow {
    flex: 1;
  }

  .chrome {
    background: transparent;
    border: 1px solid transparent;
    border-radius: 3px;
    color: var(--text-dim);
    font-size: 13px;
    line-height: 1;
    padding: 3px 5px;
    cursor: pointer;
  }

  .chrome:hover {
    background: var(--row-hover);
    border-color: var(--border);
  }

  .chrome.on {
    color: var(--accent);
    border-color: var(--accent);
  }

  /* Pinned dialog stays modal but visually latched (accent outline). */
  .dialog.pin {
    outline: 2px solid var(--accent);
  }

  /* Maximized: fill most of the overlay, scroll the body. */
  .dialog.max {
    width: min(960px, 92vw);
    max-width: 92vw;
    max-height: 88vh;
    overflow-y: auto;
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

  /* Stacked label + control (auto responder body, etc.). */
  .row.col {
    flex-direction: column;
    align-items: stretch;
    gap: 4px;
  }

  textarea {
    background: var(--bg-input);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 3px;
    padding: 6px;
    font-family: Consolas, monospace;
    font-size: 12px;
    resize: vertical;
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
