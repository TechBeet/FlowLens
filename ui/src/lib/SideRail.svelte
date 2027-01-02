<script lang="ts">
  /**
   * Left-hand vertical rail.
   *
   * Expanded (default): icon + label + shortcut hint, grouped into sections so
   * every button is readable at a glance. Collapsed: icon-only (44px) with
   * tooltips; the toggle at the bottom switches and App persists the choice.
   */
  import "./theme.css";

  interface Props {
    /** Currently highlighted rail id (optional; for visual selection). */
    active?: string;
    onpick: (id: string) => void;
    /** Whether labels are visible (default true). */
    expanded?: boolean;
    /** Collapse/expand toggle handler. */
    ontoggle?: () => void;
  }
  let { active = "", onpick, expanded = true, ontoggle }: Props = $props();

  interface RailItem {
    id: string;
    label: string;
    /** Keyboard shortcut badge shown on the right when expanded. */
    key?: string;
    /** Full tooltip / accessible name. */
    title: string;
    /** Inline SVG path markup (HDP thin-line icon style). */
    svg: string;
  }

  interface RailSection {
    title: string;
    items: RailItem[];
  }

  const SECTIONS: RailSection[] = [
    {
      title: "操作",
      items: [
        {
          id: "composer",
          label: "请求发送器",
          title: "请求发送器 — 向服务器发送自定义请求",
          svg: '<path d="M22 2 11 13"/><path d="M22 2 15 22l-4-9-9-4z"/>',
        },
        {
          id: "filter",
          label: "筛选",
          title: "筛选 — 过滤不需要的请求",
          svg: '<path d="M22 3H2l8 9.46V19l4 2v-8.54L22 3z"/>',
        },
        {
          id: "back",
          label: "返回",
          title: "返回 — 关闭当前面板与菜单",
          svg: '<path d="M9 14 4 9l5-5"/><path d="M4 9h10.5a5.5 5.5 0 0 1 0 11H11"/>',
        },
        {
          id: "highlight",
          label: "高亮",
          title: "高亮 — 高亮重要会话",
          svg: '<path d="M12 20h9"/><path d="M16.5 3.5a2.12 2.12 0 0 1 3 3L7 19l-4 1 1-4z"/>',
        },
        {
          id: "autoresp",
          label: "自动响应",
          title: "自动响应 — 自动响应请求",
          svg: '<path d="M17 1l4 4-4 4"/><path d="M3 11V9a4 4 0 0 1 4-4h14"/><path d="M7 23l-4-4 4-4"/><path d="M21 13v2a4 4 0 0 1-4 4H3"/>',
        },
        {
          id: "convert",
          label: "转换",
          key: "Shift+2",
          title: "转换 — 在多种格式之间转换数据 (Shift+2)",
          svg: '<path d="M8 3v18M8 3 4 7m4-4 4 4"/><path d="M16 21V3m0 0-4 4m4-4 4 4"/>',
        },
      ],
    },
    {
      title: "面板",
      items: [
        {
          id: "structure",
          label: "结构",
          key: "F6",
          title: "结构 — 按域名/路径聚合会话 (F6)",
          svg: '<rect x="9" y="2" width="6" height="6" rx="1"/><rect x="2" y="16" width="6" height="6" rx="1"/><rect x="16" y="16" width="6" height="6" rx="1"/><path d="M12 8v4m0 0H5v4m7-4h7v4"/>',
        },
        {
          id: "summary",
          label: "摘要",
          key: "F4",
          title: "摘要 — 选中行的关键字段 (F4)",
          svg: '<circle cx="12" cy="12" r="10"/><path d="M12 16v-4"/><path d="M12 8h.01"/>',
        },
        {
          id: "timeline",
          label: "时间线",
          key: "F5",
          title: "时间线 — 请求耗时瀑布 (F5)",
          svg: '<path d="M4 9h16"/><path d="M4 15h16"/>',
        },
        {
          id: "messages",
          label: "消息/事件",
          title: "消息/事件 — 查看选中行的消息与事件",
          svg: '<path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/>',
        },
        {
          id: "gauge",
          label: "统计",
          title: "统计 — 域名 / 内容类型 / 耗时 / 大小",
          svg: '<circle cx="12" cy="12" r="10"/><path d="M12 6v6l4 2"/>',
        },
      ],
    },
    {
      title: "系统",
      items: [
        {
          id: "tray",
          label: "导出 / 导入",
          title: "导出 / 会话 / 设置 / 导入",
          svg: '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><path d="M7 10l5 5 5-5"/><path d="M12 15V3"/>',
        },
        {
          id: "system",
          label: "系统菜单",
          title: "系统菜单",
          svg: '<rect x="2" y="3" width="20" height="14" rx="2"/><path d="M8 21h8"/><path d="M12 17v4"/>',
        },
        {
          id: "settings",
          label: "设置",
          title: "设置 — 主题 / 布局 / 规则 / 导入导出",
          svg: '<circle cx="12" cy="12" r="3"/><path d="M12 2v3m0 14v3M2 12h3m14 0h3M4.9 4.9l2.1 2.1m10 10 2.1 2.1M19.1 4.9 17 7m-10 10-2.1 2.1"/>',
        },
      ],
    },
  ];

  const STATS_ITEMS = [
    {
      id: "stats-domain",
      label: "按域名统计",
      short: "域",
      key: "Shift+5",
      title: "按域名统计 (Shift+5)",
    },
    {
      id: "stats-content",
      label: "按内容类型统计",
      short: "类",
      key: "Shift+4",
      title: "按内容类型统计 (Shift+4)",
    },
    {
      id: "stats-duration",
      label: "按耗时统计",
      short: "耗",
      key: "Shift+7",
      title: "按耗时统计 (Shift+7)",
    },
    {
      id: "stats-size",
      label: "按大小统计",
      short: "大",
      key: "Shift+3",
      title: "按大小统计 (Shift+3)",
    },
  ];

  /** Statistics dashboard expands to its four sub-views (HDP gauge group). */
  let statsOpen = $state(false);

  function pick(item: RailItem): void {
    if (item.id === "gauge") {
      statsOpen = !statsOpen;
      return;
    }
    statsOpen = false;
    onpick(item.id);
  }

  function pickStat(id: string): void {
    statsOpen = false;
    onpick(id);
  }
</script>

<nav class="rail" class:collapsed={!expanded} aria-label="侧边工具栏">
  {#each SECTIONS as sec, i (sec.title)}
    {#if i > 0}<div class="sep" aria-hidden="true"></div>{/if}
    {#if expanded}<div class="sec-title">{sec.title}</div>{/if}
    {#each sec.items as item (item.id)}
      <button
        type="button"
        class="rail-btn"
        class:active={item.id === active ||
          (item.id === "gauge" && active.startsWith("stats-"))}
        title={item.title}
        aria-label={item.title}
        aria-current={item.id === active ? "true" : undefined}
        aria-expanded={item.id === "gauge" ? statsOpen : undefined}
        onclick={() => pick(item)}
      >
        <svg class="glyph-svg" viewBox="0 0 24 24" aria-hidden="true">{@html item.svg}</svg>
        {#if expanded}
          <span class="label">{item.label}</span>
          {#if item.key}<span class="key">{item.key}</span>{/if}
        {/if}
      </button>
      {#if item.id === "gauge" && statsOpen}
        <div class="stats-sub" role="group" aria-label="统计类型">
          {#each STATS_ITEMS as stat (stat.id)}
            <button
              type="button"
              class="rail-btn stat-item"
              class:active={active === stat.id}
              title={stat.title}
              aria-label={stat.title}
              aria-current={active === stat.id ? "true" : undefined}
              onclick={() => pickStat(stat.id)}
            >
              {#if expanded}
                <span class="label">{stat.label}</span>
                <span class="key">{stat.key}</span>
              {:else}
                <span class="stat-short" aria-hidden="true">{stat.short}</span>
              {/if}
            </button>
          {/each}
        </div>
      {/if}
    {/each}
  {/each}

  <div class="spacer"></div>

  {#if ontoggle}
    <button
      type="button"
      class="rail-btn toggle"
      title={expanded ? "收起侧栏（仅显示图标）" : "展开侧栏（显示名称）"}
      aria-label={expanded ? "收起侧栏" : "展开侧栏"}
      aria-expanded={expanded}
      onclick={ontoggle}
    >
      <svg class="glyph-svg" viewBox="0 0 24 24" aria-hidden="true">
        {#if expanded}
          <path d="M15 6l-6 6 6 6" />
        {:else}
          <path d="M9 6l6 6-6 6" />
        {/if}
      </svg>
      {#if expanded}<span class="label">收起侧栏</span>{/if}
    </button>
  {/if}
</nav>

<style>
  .rail {
    display: flex;
    flex-direction: column;
    flex: none;
    width: 168px;
    min-width: 168px;
    height: 100%;
    background: var(--bg-toolbar);
    border-right: 1px solid var(--border);
    padding: 6px 6px 8px;
    gap: 1px;
    overflow-y: auto;
    overflow-x: hidden;
    box-sizing: border-box;
    transition:
      width 0.16s ease,
      min-width 0.16s ease;
  }

  .rail.collapsed {
    width: 44px;
    min-width: 44px;
    padding: 6px 4px 8px;
  }

  .rail-btn {
    display: flex;
    align-items: center;
    gap: 8px;
    flex: none;
    width: 100%;
    height: 30px;
    padding: 0 8px;
    box-sizing: border-box;
    background: transparent;
    border: 1px solid transparent;
    border-radius: 4px;
    color: var(--text);
    font: inherit;
    font-size: 12px;
    text-align: left;
    white-space: nowrap;
    cursor: pointer;
  }

  .rail.collapsed .rail-btn {
    justify-content: center;
    width: 36px;
    padding: 0;
    margin: 0 auto;
  }

  .rail-btn:hover {
    background: var(--row-hover);
  }

  .rail-btn.active {
    background: var(--row-selected);
    color: var(--accent);
    box-shadow: inset 2px 0 0 var(--accent);
  }

  .rail-btn.toggle {
    color: var(--text-dim);
  }

  .rail-btn.toggle:hover {
    color: var(--text);
  }

  .sec-title {
    padding: 6px 8px 3px;
    font-size: 10.5px;
    letter-spacing: 0.04em;
    color: var(--text-dim);
    user-select: none;
  }

  .sep {
    flex: none;
    height: 1px;
    margin: 5px 4px;
    background: var(--border);
  }

  .stats-sub {
    display: flex;
    flex-direction: column;
    gap: 1px;
  }

  .stat-item {
    height: 26px;
    padding-left: 24px;
    font-size: 11.5px;
    color: var(--text-dim);
  }

  .rail.collapsed .stat-item {
    height: 24px;
    padding: 0;
    justify-content: center;
  }

  .stat-item:hover {
    color: var(--text);
  }

  .stat-short {
    font-size: 11px;
  }

  .spacer {
    flex: 1 1 auto;
    min-height: 10px;
  }

  .label {
    flex: 1 1 auto;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .key {
    flex: none;
    font-size: 10px;
    font-family: Consolas, "Cascadia Mono", monospace;
    color: var(--text-dim);
  }

  .glyph-svg {
    width: 16px;
    height: 16px;
    flex: none;
    display: block;
    fill: none;
    stroke: currentColor;
    stroke-width: 1.7;
    stroke-linecap: round;
    stroke-linejoin: round;
  }
</style>
