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
    /** Render an inline SVG glyph instead of text (funnel icon). */
    svg?: "funnel";
  }

  const ITEMS: RailItem[] = [
    { id: "composer", glyph: "✈", title: "请求发送器 — 向服务器发送自定义请求 (Shift+7)" },
    { id: "filter", glyph: "", svg: "funnel", title: "筛选 — 过滤不需要的请求 (F4)" },
    { id: "back", glyph: "↩", title: "返回" },
    { id: "highlight", glyph: "✎", title: "高亮 — 高亮重要会话 (F6)" },
    { id: "autoresp", glyph: "⇄", title: "自动响应 — 自动响应请求" },
    { id: "convert", glyph: "⇅", title: "转换 — 在多种格式之间转换数据" },
    { id: "tray", glyph: "⬇", title: "导出 / 会话 / 设置 / 导入" },
    { id: "gauge", glyph: "◷", title: "统计: 域名 / 内容类型 / 耗时 / 大小" },
    { id: "structure", glyph: "🌲", title: "结构 (Shift+2)" },
    { id: "summary", glyph: "ⓘ", title: "摘要 (Shift+3)" },
    { id: "timeline", glyph: "☰", title: "时间线 (Shift+4)" },
    { id: "messages", glyph: "💬", title: "消息/事件 (Shift+5) — 查看选中行的消息与事件" },
    { id: "system", glyph: "⊙", title: "系统菜单" },
    { id: "settings", glyph: "⚙", title: "设置" },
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
      {#if item.svg === "funnel"}
        <!-- HDP filter entry: funnel, not a bare triangle. -->
        <svg class="glyph-svg" viewBox="0 0 16 16" aria-hidden="true">
          <path
            d="M1.5 2.5h13l-5 5.6v4.4l-3 1.5V8.1z"
            fill="currentColor"
          />
        </svg>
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
    width: 15px;
    height: 15px;
    display: block;
  }
</style>
