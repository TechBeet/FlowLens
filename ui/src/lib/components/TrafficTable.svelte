<script lang="ts">
  import { onMount, onDestroy } from 'svelte';
  import { invoke } from '@tauri-apps/api/core';
  import ContextMenuItem from './ContextMenuItem.svelte';

  let { transactions = [], onSelect = () => {}, onReplay = () => {} } = $props();

  // ── Virtualization configuration ──────────────────────────────────────────
  const ROW_HEIGHT = 42;
  const BUFFER_ROWS = 10;
  const MAX_RENDERED_ROWS = 50_000; // Hard cap for performance safety

  let container = $state<HTMLDivElement | null>(null);
  let containerHeight = $state(600);
  let scrollTop = $state(0);
  let resizeObserver: ResizeObserver | null = null;

  // Context menu state
  let menuVisible = $state(false);
  let menuX = $state(0);
  let menuY = $state(0);
  let selectedRowId = $state<number | null>(null);
  let isBookmarked = $state(false);

  // Derived: cap the data to prevent unbounded rendering
  let displayData = $derived(transactions.slice(0, MAX_RENDERED_ROWS));
  let totalRows = $derived(displayData.length);

  let visibleRows = $state<{ row: any; index: number; top: number }[]>([]);

  // Calculate the visible window (with buffer) and materialize row descriptors.
  function calculateVisibleRows() {
    if (!container) return;
    const startIdx = Math.max(0, Math.floor(scrollTop / ROW_HEIGHT) - BUFFER_ROWS);
    const visibleCount = Math.ceil(containerHeight / ROW_HEIGHT) + BUFFER_ROWS * 2;
    const endIdx = Math.min(totalRows, startIdx + visibleCount);

    const rows: { row: any; index: number; top: number }[] = [];
    for (let i = startIdx; i < endIdx; i++) {
      rows.push({
        row: displayData[i],
        index: i,
        top: i * ROW_HEIGHT,
      });
    }
    visibleRows = rows;
  }

  function handleScroll() {
    if (!container) return;
    scrollTop = container.scrollTop;
    // rAF batching: coalesce scroll events into a single re-render per frame.
    requestAnimationFrame(calculateVisibleRows);
  }

  function handleResize() {
    if (!container) return;
    containerHeight = container.clientHeight;
    calculateVisibleRows();
  }

  onMount(() => {
    if (container) {
      containerHeight = container.clientHeight;
      calculateVisibleRows();
      resizeObserver = new ResizeObserver(handleResize);
      resizeObserver.observe(container);
    }
  });

  onDestroy(() => {
    if (resizeObserver && container) {
      resizeObserver.unobserve(container);
    }
  });

  function getStatusColor(status: number | undefined): string {
    if (!status) return 'text-gray-500 dark:text-gray-400';
    if (status >= 200 && status < 300) return 'text-green-600 dark:text-green-400';
    if (status >= 300 && status < 400) return 'text-yellow-600 dark:text-yellow-400';
    if (status >= 400) return 'text-red-600 dark:text-red-400';
    return 'text-gray-500 dark:text-gray-400';
  }

  function formatDuration(ms: number | undefined): string {
    if (!ms || ms === 0) return '-';
    if (ms < 1000) return `${ms}ms`;
    return `${(ms / 1000).toFixed(2)}s`;
  }

  // ── Context menu ──────────────────────────────────────────────────────────
  async function loadBookmarkStatus(transactionId: number) {
    try {
      const result = await invoke('is_bookmarked', { transactionId }) as any;
      isBookmarked = result?.bookmarked ?? false;
    } catch {
      isBookmarked = false;
    }
  }

  function openContextMenu(e: MouseEvent, row: any) {
    e.preventDefault();
    e.stopPropagation();
    selectedRowId = row.id;
    menuX = e.clientX;
    menuY = e.clientY;
    loadBookmarkStatus(row.id);
    menuVisible = true;
  }

  async function toggleBookmarkFromMenu() {
    if (!selectedRowId) return;
    try {
      await invoke('toggle_bookmark', {
        transactionId: selectedRowId,
        label: `Bookmark #${selectedRowId}`,
        note: '',
      });
      menuVisible = false;
      selectedRowId = null;
      // Refresh bookmark panel if open
    } catch (e) {
      console.error('Toggle bookmark failed:', e);
    }
  }

  function closeMenu() {
    menuVisible = false;
    selectedRowId = null;
  }

  let menuItems = $derived.by(() => [
    { label: '重放请求', icon: '🔁', action: () => { if (selectedRowId) onReplay(selectedRowId); closeMenu(); } },
    { label: '复制 URL', icon: '🔗', action: () => { if (selectedRowId) { navigator.clipboard.writeText(displayData.find(r => r.id === selectedRowId)?.url ?? ''); closeMenu(); } } },
    { divider: true },
    { label: isBookmarked ? '取消书签' : '添加书签', icon: isBookmarked ? '⭐' : '☆', action: toggleBookmarkFromMenu },
    { divider: true },
    { label: '查看详情', icon: '👁', action: () => { if (selectedRowId) onSelect(selectedRowId); closeMenu(); } },
  ]);
</script>

<div class="rounded-lg border border-gray-200 dark:border-surface-700 overflow-hidden flex flex-col">
  <!-- Fixed header -->
  <div class="bg-surface-100 dark:bg-surface-800 border-b dark:border-surface-700 shrink-0">
    <div class="flex items-center px-4 py-2 text-xs font-medium text-gray-500 dark:text-gray-400 uppercase tracking-wider gap-4">
      <span class="w-12 shrink-0">ID</span>
      <span class="flex-1 min-w-0">URL</span>
      <span class="w-14 shrink-0">方法</span>
      <span class="w-12 shrink-0">状态</span>
      <span class="w-16 shrink-0 text-right">请求</span>
      <span class="w-16 shrink-0 text-right">响应</span>
      <span class="w-16 shrink-0 text-right">耗时</span>
      <span class="w-16 shrink-0 text-right">操作</span>
    </div>
  </div>

  <!-- Virtualized scroll container -->
  <div
    bind:this={container}
    onscroll={handleScroll}
    class="overflow-auto bg-white dark:bg-surface-900 flex-1 relative"
    style="height: 600px; min-height: 200px;"
  >
    <div style="height: {totalRows * ROW_HEIGHT}px; position: relative;">
      {#each visibleRows as { row, index, top } (index)}
        <div
          onclick={() => onSelect(row.id)}
          oncontextmenu={(e) => openContextMenu(e, row)}
          onkeydown={(e) => { if (e.key === 'Enter') onSelect(row.id); }}
          role="button"
          tabindex="0"
          class="absolute left-0 right-0 flex items-center px-4 gap-4 cursor-pointer hover:bg-gray-50 dark:hover:bg-surface-800 transition-colors border-b dark:border-surface-700 text-sm"
          style="top: {top}px; height: {ROW_HEIGHT}px;"
        >
          <span class="w-12 shrink-0 text-gray-500 dark:text-gray-400 font-mono text-xs">{row.id}</span>
          <span class="flex-1 min-w-0 truncate text-gray-900 dark:text-gray-100" title={row.url}>{row.url ?? '-'}</span>
          <span class="w-14 shrink-0 font-medium text-primary-600 dark:text-primary-400">{row.method ?? '-'}</span>
          <span class="w-12 shrink-0 font-medium {getStatusColor(row.status)}">{row.status ?? '-'}</span>
          <span class="w-16 shrink-0 text-right text-gray-500 dark:text-gray-400">{row.requestBodySize ?? 0}</span>
          <span class="w-16 shrink-0 text-right text-gray-500 dark:text-gray-400">{row.responseBodySize ?? 0}</span>
          <span class="w-16 shrink-0 text-right text-gray-500 dark:text-gray-400">{formatDuration(row.durationMs)}</span>
          <span class="w-16 shrink-0 text-right">
            <button
              onclick={(e) => { e.stopPropagation(); onReplay(row.id); }}
              class="text-xs text-primary-600 hover:text-primary-800 dark:text-primary-400 dark:hover:text-primary-300"
              title="重放"
            >
              重放
            </button>
          </span>
        </div>
      {/each}
    </div>

    {#if totalRows === 0}
      <div class="absolute inset-0 flex items-center justify-center text-sm text-gray-500 dark:text-gray-400">
        暂无流量记录。点击"开始捕获"后流量将出现在此。
      </div>
    {/if}
  </div>

  <!-- Context menu (positioned absolutely over table) -->
  {#if menuVisible}
    <ContextMenuItem items={menuItems} x={menuX} y={menuY} />
  {/if}

  <!-- Footer status -->
  <div class="bg-surface-100 dark:bg-surface-800 border-t dark:border-surface-700 px-4 py-1 text-xs text-gray-500 dark:text-gray-400 shrink-0">
    显示 {totalRows.toLocaleString()} 条记录
  </div>
</div>