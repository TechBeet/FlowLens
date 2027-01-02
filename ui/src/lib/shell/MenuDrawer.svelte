<script lang="ts">
  import { openProxySettings } from "../bridge";
  import { toggleMcpEnabled } from "../actions/capture";
  import {
    exportSettings,
    exportTable,
    importHar,
    importSaz,
    importSettings,
    openSession,
    promptPath,
    resetSettings,
    saveSession,
  } from "../actions/export";
  import { undoLastRemove } from "../actions/selection";
  import { openExternal, quitApp, resetUi, showAbout } from "../actions/ui";
  import { capture } from "../stores/capture.svelte";
  import { dialogs } from "../stores/dialogs.svelte";
  import { ui, type PaneId } from "../stores/ui.svelte";

  const PANE_MENU: [PaneId, string, string][] = [
    ["structure", "结构", "F6"],
    ["summary", "摘要", "F4"],
    ["timeline", "时间线", "F5"],
    ["messages", "消息/事件", ""],
    ["replay", "提交器", ""],
    ["transform", "转换", "Shift+2"],
    ["filter", "筛选", ""],
    ["highlight", "高亮", ""],
    ["stats-domain", "按域名统计", "Shift+5"],
    ["stats-content", "按内容类型统计", "Shift+4"],
    ["stats-duration", "按耗时统计", "Shift+7"],
    ["stats-size", "按大小统计", "Shift+3"],
  ];

  let settingsMenu = $derived(ui.settingsMenu);
</script>

<!-- Docked left sidebar menus: 设置 / 导出·导入 / 系统菜单 (one at a time). -->
{#if settingsMenu}
  <aside
    class="menu-drawer"
    role="menu"
    aria-label={settingsMenu === "settings" ? "设置" : settingsMenu === "tray" ? "导出 / 导入" : "系统菜单"}
  >
    <div class="drawer-head">
      <span>{settingsMenu === "settings" ? "设置" : settingsMenu === "tray" ? "导出 / 导入" : "系统菜单"}</span>
      <button class="drawer-x" aria-label="关闭菜单" onclick={() => (ui.settingsMenu = null)}>×</button>
    </div>

    {#if settingsMenu === "settings"}
      <div class="sm-section">
        <div class="sm-head">主题</div>
        <button class="sm-item" role="menuitem" onclick={() => ui.setTheme("light")}>
          浅色 {#if ui.theme === "light"}✓{/if}
        </button>
        <button class="sm-item" role="menuitem" onclick={() => ui.setTheme("dark")}>
          深色 {#if ui.theme === "dark"}✓{/if}
        </button>
      </div>
      <div class="sm-section">
        <div class="sm-head">布局</div>
        <button class="sm-item" role="menuitem" onclick={() => ui.setLayout("bottom")}>
          底部 {#if ui.layout === "bottom"}✓{/if}
        </button>
        <button class="sm-item" role="menuitem" onclick={() => ui.setLayout("right")}>
          右侧 {#if ui.layout === "right"}✓{/if}
        </button>
      </div>
      <div class="sm-section">
        <div class="sm-head">窗格</div>
        {#each PANE_MENU as [id, label, key] (id)}
          <button
            class="sm-item"
            role="menuitem"
            onclick={() => {
              if (id === "messages") ui.toggleMessagesPane();
              else ui.togglePane(id);
              ui.settingsMenu = null;
            }}
          >
            <span>{(id === "messages" ? ui.messagesPaneOpen : ui.activePane === id) ? "✓ " : ""}{label}</span>
            {#if key}<span class="sm-key">{key}</span>{/if}
          </button>
        {/each}
      </div>
      <div class="sm-section">
        <div class="sm-head">规则</div>
        <button class="sm-item" role="menuitem" onclick={() => dialogs.openRuleDialog("highlight")}>高亮规则…</button>
        <button class="sm-item" role="menuitem" onclick={() => dialogs.openRuleDialog("filter")}>过滤规则…</button>
        <button class="sm-item" role="menuitem" onclick={() => dialogs.openRuleDialog("onlycapture")}>仅捕获规则…</button>
        <button class="sm-item" role="menuitem" onclick={() => dialogs.openRuleDialog("autoresp")}>自动响应规则…</button>
        <button class="sm-item" role="menuitem" onclick={() => dialogs.openRuleDialog("modheader")}>修改头部规则…</button>
        <button class="sm-item" role="menuitem" onclick={() => dialogs.openRuleDialog("redirect")}>重定向规则…</button>
      </div>
      <div class="sm-section">
        <div class="sm-head">重置</div>
        <button class="sm-item" role="menuitem" onclick={() => { resetSettings(); ui.settingsMenu = null; }}>重置设置</button>
        <button class="sm-item" role="menuitem" onclick={() => { resetUi(); ui.settingsMenu = null; }}>
          <span>重置界面</span><span class="sm-key">Ctrl+Y</span>
        </button>
        <button class="sm-item" role="menuitem" onclick={() => { undoLastRemove(); ui.settingsMenu = null; }}>
          <span>撤销删除</span><span class="sm-key">Ctrl+Z</span>
        </button>
      </div>
      <div class="sm-section">
        <div class="sm-head">快捷键</div>
        <div class="sm-hint"><span>摘要 / 时间线 / 结构</span><span class="sm-key">F4 / F5 / F6</span></div>
        <div class="sm-hint"><span>转换</span><span class="sm-key">Shift+2</span></div>
        <div class="sm-hint"><span>下一个书签 / 切换书签</span><span class="sm-key">F2 / Ctrl+F2</span></div>
        <div class="sm-hint"><span>统计（域名/内容/耗时/大小）</span><span class="sm-key">Shift+5/4/7/3</span></div>
      </div>
      <div class="sm-section">
        <button class="sm-item" role="menuitem" onclick={openProxySettings}>代理设置…</button>
      </div>
    {:else if settingsMenu === "tray"}
      <div class="sm-section">
        <div class="sm-head">导出表格</div>
        <button class="sm-item" role="menuitem" onclick={() => { void exportTable("excel"); ui.settingsMenu = null; }}>导出为 Excel（Ctrl+E）</button>
        <button class="sm-item" role="menuitem" onclick={() => { void exportTable("json"); ui.settingsMenu = null; }}>导出为 JSON</button>
        <button class="sm-item" role="menuitem" onclick={() => { void exportTable("xml"); ui.settingsMenu = null; }}>导出为 XML</button>
        <button class="sm-item" role="menuitem" onclick={() => { void exportTable("tsv"); ui.settingsMenu = null; }}>导出为 TSV</button>
      </div>
      <div class="sm-section">
        <div class="sm-head">会话</div>
        <button class="sm-item" role="menuitem" onclick={() => { void saveSession(); ui.settingsMenu = null; }}>保存会话…</button>
        <button class="sm-item" role="menuitem" onclick={() => { openSession(); ui.settingsMenu = null; }}>打开会话…</button>
        <button class="sm-item" role="menuitem" onclick={() => { importSaz(); ui.settingsMenu = null; }}>从 SAZ / Fiddler 导入…</button>
        <button class="sm-item" role="menuitem" onclick={() => { ui.settingsMenu = null; promptPath("从 HAR 导入", "HAR 文件路径", async (p) => { ui.harPath = p; await importHar(); }); }}>从 HAR 导入…</button>
      </div>
      <div class="sm-section">
        <div class="sm-head">配置文件</div>
        <button class="sm-item" role="menuitem" onclick={() => { void exportSettings(); ui.settingsMenu = null; }}>导出设置…</button>
        <button class="sm-item" role="menuitem" onclick={() => { importSettings(); ui.settingsMenu = null; }}>导入设置…</button>
      </div>
    {:else}
      <div class="sm-section">
        <div class="sm-head">MCP{capture.mcpClients > 0 ? ` · ${capture.mcpClients} 客户端` : ""}</div>
        <button class="sm-item" role="menuitem" onclick={() => dialogs.openRuleDialog("mcp")}>MCP 服务器…</button>
        <button class="sm-item" role="menuitemcheckbox" aria-checked={capture.mcpEnabled} onclick={() => { void toggleMcpEnabled(); ui.settingsMenu = null; }}>
          启用 MCP {#if capture.mcpEnabled}✓{/if}
        </button>
      </div>
      <div class="sm-section">
        <div class="sm-head">抓包引擎</div>
        <button class="sm-item" role="menuitem" onclick={() => { ui.toggleCapturePanel(); ui.settingsMenu = null; }}>
          捕获状态面板 {#if ui.panelOpen}✓{/if}
        </button>
      </div>
      <div class="sm-section">
        <div class="sm-head">应用</div>
        <button class="sm-item" role="menuitem" onclick={() => { showAbout(); ui.settingsMenu = null; }}>关于…</button>
        <button
          class="sm-item"
          role="menuitem"
          onclick={() => { ui.settingsMenu = null; void openExternal("https://github.com/TechBeet/FlowLens"); }}
        >访问网站</button>
        <button
          class="sm-item"
          role="menuitem"
          onclick={() => { ui.settingsMenu = null; void openExternal("https://github.com/TechBeet/FlowLens/issues"); }}
        >提交反馈</button>
        <button class="sm-item" role="menuitem" onclick={() => { ui.settingsMenu = null; quitApp(); }}>退出 FlowLens</button>
      </div>
    {/if}
  </aside>
{/if}

<style>
  /* ---------- docked left sidebar menus (设置 / 导出·导入 / 系统菜单) ---------- */
  .menu-drawer {
    flex: none;
    width: 224px;
    min-width: 0;
    background: var(--bg-input);
    border-right: 1px solid var(--border);
    display: flex;
    flex-direction: column;
    overflow-y: auto;
    padding-bottom: 8px;
  }
  .drawer-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex: none;
    margin: -8px -10px 0;
    padding: 4px 6px 4px 10px;
    background: var(--bg-toolbar);
    border-bottom: 1px solid var(--border);
    font-size: 12px;
    font-weight: 600;
    color: var(--text);
  }
  .menu-drawer .drawer-head {
    position: sticky;
    top: 0;
    z-index: 1;
    margin: 0;
    padding: 4px 6px 4px 10px;
  }
  .drawer-x {
    width: 22px;
    height: 22px;
    padding: 0;
    background: transparent;
    border: 1px solid transparent;
    border-radius: 4px;
    color: var(--text-dim);
    font: inherit;
    font-size: 14px;
    line-height: 1;
    cursor: pointer;
  }
  .drawer-x:hover {
    background: var(--row-hover);
    border-color: var(--border);
    color: var(--text);
  }
  .sm-section {
    padding: 2px 0;
  }
  .sm-head {
    padding: 8px 10px 3px;
    font-size: 10.5px;
    letter-spacing: 0.04em;
    color: var(--text-dim);
  }
  .sm-item {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 8px;
    width: 100%;
    box-sizing: border-box;
    padding: 5px 10px;
    background: none;
    border: none;
    border-radius: 0;
    font: inherit;
    font-size: 12px;
    color: var(--text);
    text-align: left;
    cursor: pointer;
  }
  .sm-item:hover {
    background: var(--row-hover);
  }
  .sm-key {
    flex: none;
    font-family: Consolas, "Cascadia Mono", monospace;
    font-size: 10.5px;
    color: var(--text-dim);
  }
  .sm-hint {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 8px;
    padding: 3px 10px;
    font-size: 11px;
    color: var(--text-dim);
  }
</style>
