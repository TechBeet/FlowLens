<script lang="ts">
  import TrafficTable from "../TrafficTable.svelte";
  import DetailPanel from "../DetailPanel.svelte";
  import SidePanel from "../SidePanel.svelte";
  import AuxPanes from "../AuxPanes.svelte";
  import { composerSendRequest } from "../composer";
  import { sendRequest } from "../request";
  import {
    exportRules,
    onDeleteRule,
    onEditRule,
    onToggleRule,
  } from "../actions/rules";
  import {
    filterByDomain,
    filterByType,
    openContextMenu,
    revealEvent,
    schemeOf,
    selectRow,
    toggleSort,
  } from "../actions/selection";
  import { capture } from "../stores/capture.svelte";
  import { dialogs } from "../stores/dialogs.svelte";
  import { feedback } from "../stores/feedback.svelte";
  import { rules } from "../stores/rules.svelte";
  import { selection, store } from "../stores/selection.svelte";
  import { ui } from "../stores/ui.svelte";

  let table: TrafficTable | undefined = $state();
  $effect(() => {
    ui.table = table;
  });

  let selectedScheme = $derived<"http" | "https">(schemeOf(selection.selected));
</script>

<div class="workspace">
  <div class="main">
    <div class="table-wrap">
      <TrafficTable
        bind:this={table}
        events={selection.sorted}
        context={selection.rowCtx}
        sortKey={selection.sortKey}
        sortDir={selection.sortDir}
        theme={ui.theme}
        onsort={toggleSort}
        selected={selection.selected}
        onselect={selectRow}
        bookmarked={selection.bookmarks}
        oncontextmenu={openContextMenu}
      />
      {#if selection.sorted.length === 0}
        <div class="empty-hint">
          {#if !capture.running}
            <div class="empty-title">未开始捕获</div>
            <div class="empty-sub">点击"开始捕获"后，访问 HTTPS 站点的流量将在此显示</div>
          {:else if capture.whitelist.capture_all}
            <div class="empty-title">正在捕获：等待 HTTPS 流量...</div>
            <div class="empty-sub">打开任意应用访问 HTTPS 站点，流量将在此显示</div>
          {:else}
            <div class="empty-title">被动模式：所有流量放行</div>
            <div class="empty-sub">点击"开始捕获"或右键"仅捕获来自 X"以启用抓包</div>
          {/if}
        </div>
      {/if}
    </div>
    {#if ui.messagesPaneOpen}
      <aside class="sidepanel-dock">
        <button class="sidepanel-close" title="关闭" onclick={() => (ui.messagesPaneOpen = false)}>×</button>
        <SidePanel
          event={selection.selected}
          events={store.events}
          firstTs={selection.rowCtx.firstTs}
          onselect={revealEvent}
        />
      </aside>
    {/if}
  </div>

  <!-- HDP bottom detail pane: 请求详情 | 响应详情 side by side.
       Single bottom slot: an open auxiliary pane replaces it. -->
  {#if !ui.activePane}
    <div class="detail-wrap" class:collapsed={!selection.selected}>
      <DetailPanel event={selection.selected} scheme={selectedScheme} bind:focusSide={ui.detailFocus} />
    </div>
  {/if}

  <!-- HDP auxiliary pane (结构/摘要/时间线/消息/提交器/转换/筛选/高亮). -->
  {#if ui.activePane}
    <div class="aux-pane">
      <AuxPanes
        pane={ui.activePane}
        event={selection.selected}
        events={store.events}
        rules={rules.rules}
        onsend={async (vals) => {
          // P0-1: the composer issues a real HTTP request through the
          // shell's send_request command (scheme-checked, 30s timeout,
          // 10MB response cap). The reply goes back to the panel; errors
          // are surfaced both in the status bar and in the panel block.
          try {
            const res = await sendRequest(composerSendRequest(vals));
            feedback.notify("ok", `已发送 ${vals.method} ${vals.url} → ${res.status} ${res.status_text}`);
            return res;
          } catch (e) {
            feedback.notify("error", `发送失败: ${String(e)}`);
            throw e;
          }
        }}
        onnotify={feedback.notify}
        onnew={(kind) => dialogs.openRuleDialog(kind)}
        onToggle={(id, enabled) => void onToggleRule(id, enabled)}
        onedit={(rule) => onEditRule(rule)}
        ondelete={(id) => void onDeleteRule(id)}
        filterKindPreset={rules.filterKind}
        onfilterkindchange={(k) => (rules.filterKind = k)}
        onexport={(kind) => void exportRules(kind)}
        onswitchpane={(pane) => ui.openPane(pane)}
        onclose={() => (ui.activePane = null)}
        firstTs={selection.rowCtx.firstTs}
        currentDomain={selection.domain}
        onselect={revealEvent}
        onfilterdomain={filterByDomain}
        onfiltertype={filterByType}
      />
    </div>
  {/if}
</div>

<style>
  /* ---------- workspace: main (table | structure) over detail ---------- */
  .workspace {
    flex: 1;
    min-width: 0;
    min-height: 0;
    display: grid;
    /* detail-wrap 无选中行时高度由其自身 collapsed 类控制（24px），
       有选中行时恢复到 200px。 */
    grid-template-rows: minmax(0, 1fr) auto;
  }
  .main {
    position: relative;
    min-height: 0;
    min-width: 0;
    display: grid;
    /* Table takes the remaining width; the 消息/事件 sidebar is a docked column. */
    grid-template-columns: minmax(0, 1fr) auto;
  }
  .table-wrap {
    min-height: 0;
    min-width: 0;
    background: var(--bg);
    position: relative;
  }
  .empty-hint {
    position: absolute;
    inset: 0;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    gap: 8px;
    pointer-events: none;
    color: var(--text-dim);
    text-align: center;
    padding: 24px;
  }
  .empty-hint .empty-title {
    font-size: 14px;
    font-weight: 600;
    color: var(--text);
  }
  .empty-hint .empty-sub {
    font-size: 12px;
    color: var(--text-dim);
  }
  /* Docked 消息/事件 sidebar: a real right column beside the table. */
  .sidepanel-dock {
    position: relative;
    width: 340px;
    min-width: 0;
    min-height: 0;
    background: var(--bg);
    border-left: 1px solid var(--border);
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }
  .sidepanel-dock > :global(.side) {
    flex: 1;
    min-height: 0;
    overflow: auto;
  }
  .sidepanel-close {
    position: absolute;
    top: 6px;
    right: 6px;
    z-index: 2;
    width: 22px;
    height: 22px;
    padding: 0;
    background: transparent;
    color: var(--text-dim);
    border: 1px solid transparent;
    border-radius: 4px;
    cursor: pointer;
    font-size: 14px;
    line-height: 1;
  }
  .sidepanel-close:hover {
    background: var(--row-hover);
    border-color: var(--border);
  }
  .detail-wrap {
    min-height: 0;
    min-width: 0;
    height: 200px;
    display: flex;
    flex-direction: column;
    border-top: 1px solid var(--border);
    background: var(--bg);
    overflow: hidden;
    transition: height 0.15s ease;
  }
  /* 底部详情区无选中行时折叠为一条细条，不占用 25% 高度。 */
  .detail-wrap.collapsed {
    height: 24px;
  }
  .detail-wrap.collapsed::before {
    content: "请求/响应详情（选中一行以查看）";
    flex: none;
    display: block;
    padding: 4px 10px;
    font-size: 11px;
    color: var(--text-dim);
    background: var(--bg-raised);
    border-bottom: 1px solid var(--border);
  }

  /* ---------- HDP auxiliary pane ---------- */
  .aux-pane {
    flex: none;
    height: 220px;
    border-top: 1px solid var(--border, var(--border));
    background: var(--bg-raised, var(--bg-raised));
    overflow: auto;
  }

  /* ---------- right layout (detail pane on right) ---------- */
  :global(.shell.layout-right) .workspace {
    grid-template-columns: minmax(0, 1fr) 42%;
    grid-template-rows: minmax(0, 1fr);
  }
  :global(.shell.layout-right) .table-wrap {
    grid-column: 1;
    grid-row: 1;
  }
  :global(.shell.layout-right) .detail-wrap {
    grid-column: 2;
    grid-row: 1;
    width: auto;
    min-width: 320px;
    height: auto;
    border-top: none;
    border-left: 1px solid var(--border, var(--border));
  }
  /* right 布局下 detail 折叠时仍保持右侧一条细窄边条 */
  :global(.shell.layout-right) .detail-wrap.collapsed {
    width: 32px;
    min-width: 32px;
  }
  :global(.shell.layout-right) .detail-wrap.collapsed::before {
    writing-mode: vertical-rl;
    padding: 8px 4px;
  }
</style>
