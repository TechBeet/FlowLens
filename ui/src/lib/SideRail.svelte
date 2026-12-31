<script lang="ts">
  /**
   * HDP left-hand vertical icon rail (width ~44px).
   *
   * Each button dispatches its logical id through `onpick` so App.svelte can
   * decide which pane / dialog to open. Purely presentational — no state of
   * its own beyond an optional `active` id highlight.
   */
  import "./theme.css";

  interface Props {
    /** Currently highlighted rail id (optional; for visual selection). */
    active?: string;
    onpick: (id: string) => void;
  }
  let { active = "", onpick }: Props = $props();

  interface RailItem {
    id: string;
    glyph: string;
    title: string;
    /** Inline SVG path markup (HDP thin-line icon style). */
    svg?: string;
  }

  const ITEMS: RailItem[] = [
    {
      id: "composer",
      glyph: "✈",
      title: "请求发送器 — 向服务器发送自定义请求 (Shift+7)",
      svg: '<path d="M22 2 11 13"/><path d="M22 2 15 22l-4-9-9-4z"/>',
    },
    {
      id: "filter",
      glyph: "",
      title: "筛选 — 过滤不需要的请求 (F4)",
      svg: '<path d="M22 3H2l8 9.46V19l4 2v-8.54L22 3z"/>',
    },
    {
      id: "back",
      glyph: "↩",
      title: "返回",
      svg: '<path d="M9 14 4 9l5-5"/><path d="M4 9h10.5a5.5 5.5 0 0 1 0 11H11"/>',
    },
    {
      id: "highlight",
      glyph: "✎",
      title: "高亮 — 高亮重要会话 (F6)",
      svg: '<path d="M12 20h9"/><path d="M16.5 3.5a2.12 2.12 0 0 1 3 3L7 19l-4 1 1-4z"/>',
    },
    {
      id: "autoresp",
      glyph: "⇄",
      title: "自动响应 — 自动响应请求",
      svg: '<path d="M17 1l4 4-4 4"/><path d="M3 11V9a4 4 0 0 1 4-4h14"/><path d="M7 23l-4-4 4-4"/><path d="M21 13v2a4 4 0 0 1-4 4H3"/>',
    },
    {
      id: "convert",
      glyph: "⇅",
      title: "转换 — 在多种格式之间转换数据",
      svg: '<path d="M8 3v18M8 3 4 7m4-4 4 4"/><path d="M16 21V3m0 0-4 4m4-4 4 4"/>',
    },
    {
      id: "tray",
      glyph: "⬇",
      title: "导出 / 会话 / 设置 / 导入",
      svg: '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><path d="M7 10l5 5 5-5"/><path d="M12 15V3"/>',
    },
    {
      id: "gauge",
      glyph: "◷",
      title: "统计: 域名 / 内容类型 / 耗时 / 大小",
      svg: '<circle cx="12" cy="12" r="10"/><path d="M12 6v6l4 2"/>',
    },
    {
      id: "structure",
      glyph: "🌲",
      title: "结构 (Shift+2)",
      svg: '<rect x="9" y="2" width="6" height="6" rx="1"/><rect x="2" y="16" width="6" height="6" rx="1"/><rect x="16" y="16" width="6" height="6" rx="1"/><path d="M12 8v4m0 0H5v4m7-4h7v4"/>',
    },
    {
      id: "summary",
      glyph: "ⓘ",
      title: "摘要 (Shift+3)",
      svg: '<circle cx="12" cy="12" r="10"/><path d="M12 16v-4"/><path d="M12 8h.01"/>',
    },
    {
      id: "timeline",
      glyph: "☰",
      title: "时间线 (Shift+4)",
      svg: '<path d="M4 9h16"/><path d="M4 15h16"/>',
    },
    {
      id: "messages",
      glyph: "💬",
      title: "消息/事件 (Shift+5) — 查看选中行的消息与事件",
      svg: '<path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/>',
    },
    {
      id: "system",
      glyph: "⊙",
      title: "系统菜单",
      svg: '<rect x="2" y="3" width="20" height="14" rx="2"/><path d="M8 21h8"/><path d="M12 17v4"/>',
    },
    {
      id: "settings",
      glyph: "⚙",
      title: "设置",
      svg: '<circle cx="12" cy="12" r="3"/><path d="M12 2v3m0 14v3M2 12h3m14 0h3M4.9 4.9l2.1 2.1m10 10 2.1 2.1M19.1 4.9 17 7m-10 10-2.1 2.1"/>',
    },
  ];

  function pick(item: RailItem): void {
    onpick(item.id);
  }
</script>

<nav class="rail" aria-label="侧边工具栏">
  {#each ITEMS as item (item.id)}
    <button
      type="button"
      class="rail-btn"
      class:active={item.id === active}
      title={item.title}
      aria-label={item.title}
      onclick={() => pick(item)}
    >
      {#if item.svg}
        <!-- HDP thin-line icon style. -->
        <svg class="glyph-svg" viewBox="0 0 24 24" aria-hidden="true">{@html item.svg}</svg>
      {:else}
        <span class="glyph">{item.glyph}</span>
      {/if}
    </button>
  {/each}
</nav>

<style>
  .rail {
    display: flex;
    flex-direction: column;
    width: 44px;
    min-width: 44px;
    height: 100%;
    background: var(--bg-toolbar);
    border-right: 1px solid var(--border);
    padding: 4px 0;
    gap: 2px;
    overflow-y: auto;
    box-sizing: border-box;
  }

  .rail-btn {
    display: flex;
    align-items: center;
    justify-content: center;
    width: 36px;
    height: 36px;
    margin: 0 auto;
    padding: 0;
    background: transparent;
    border: 1px solid transparent;
    border-radius: 3px;
    color: var(--text);
    cursor: pointer;
  }

  .rail-btn:hover {
    background: var(--row-hover);
    border-color: var(--border);
  }

  .rail-btn.active {
    background: var(--row-selected);
    border-color: var(--accent);
  }

  .glyph {
    font-size: 16px;
    line-height: 1;
    user-select: none;
  }

  .glyph-svg {
    width: 18px;
    height: 18px;
    display: block;
    fill: none;
    stroke: currentColor;
    stroke-width: 1.7;
    stroke-linecap: round;
    stroke-linejoin: round;
  }
</style>
