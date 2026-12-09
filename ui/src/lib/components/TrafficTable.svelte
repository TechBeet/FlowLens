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

  function getStatusBadgeClass(status: number | string | undefined): string {
    const s = typeof status === 'string' ? parseInt(status) : status;
    if (s == null || Number.isNaN(s)) return 'status-badge';
    if (s >= 200 && s < 300) return 'status-badge';
    if (s >= 300 && s < 400) return 'status-badge warning';
    if (s >= 400) return 'status-badge error';
    return 'status-badge';
  }

  function getMethodClass(method: string | undefined): string {
    const m = method?.toLowerCase();
    if (m === 'get') return 'method-get';
    if (m === 'post') return 'method-post';
    if (m === 'put') return 'method-put';
    if (m === 'delete') return 'method-delete';
    if (m === 'patch') return 'method-patch';
    if (m === 'head') return 'method-head';
    if (m === 'options') return 'method-options';
    return '';
  }

  function formatDuration(ms: number | undefined): string {
    if (ms === undefined || ms === 0 || ms === null) return '-';
    if (ms < 1000) return `${ms}ms`;
    return `${(ms / 1000).toFixed(2)}s`;
  }

  function formatSize(bytes: number | undefined): string {
    if (bytes === undefined || bytes === null) return '-';
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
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

<div class="rounded-lg border border-gray-200 dark:border-surface-700 overflow-hidden flex flex-col bg-white dark:bg-surface-800 shadow-sm">
  <!-- Fixed header with column headers -->
  <div class="bg-gray-50 dark:bg-surface-900 border-b border-gray-200 dark:border-surface-700 shrink-0">
    <div class="flex items-center px-3 py-2 text-xs font-medium text-gray-500 dark:text-gray-400 uppercase tracking-wider gap-2">
      <span class="w-10 shrink-0">ID</span>
      <span class="w-14 shrink-0 truncate">编码</span>
      <span class="w-12 shrink-0 text-right">耗时</span>
      <span class="w-10 shrink-0">方法</span>
      <span class="w-10 shrink-0">版本</span>
      <span class="flex-1 min-w-0">URL</span>
      <span class="w-12 shrink-0">状态</span>
      <span class="w-12 shrink-0 text-right">类型</span>
      <span class="w-12 shrink-0 text-right">大小</span>
      <span class="w-12 shrink-0 text-right">速度</span>
      <span class="w-16 shrink-0 truncate">应用</span>
      <span class="w-16 shrink-0 truncate">域名</span>
      <span class="w-16 shrink-0 truncate">IP 地址</span>
      <span class="w-14 shrink-0 truncate">用户</span>
    </div>
  </div>

  <!-- Virtualized scroll container -->
  <div
    bind:this={container}
    onscroll={handleScroll}
    class="overflow-auto bg-white dark:bg-surface-800 flex-1 relative"
    style="min-height: 200px;"
  >
    <div style="height: {totalRows * ROW_HEIGHT}px; position: relative;">
      {#each visibleRows as { row, index, top } (index)}
        <div
          onclick={() => onSelect(row.id)}
          oncontextmenu={(e) => openContextMenu(e, row)}
          onkeydown={(e) => { if (e.key === 'Enter') onSelect(row.id); }}
          role="button"
          tabindex="0"
          class="traffic-row absolute left-0 right-0 flex items-center px-3 gap-2 text-sm"
          style="top: {top}px; height: {ROW_HEIGHT}px;"
        >
          <span class="w-10 shrink-0 text-gray-400 dark:text-gray-500 font-mono text-xs">{row.id}</span>
          <span class="w-14 shrink-0 text-gray-500 dark:text-gray-400 font-mono text-xs truncate" title={row.encoding ?? ''}>
            {row.encoding ?? '-'}
          </span>
          <span class="w-12 shrink-0 text-right text-gray-500 dark:text-gray-400 font-mono text-xs">
            {formatDuration(row.durationMs)}
          </span>
          <span class="w-10 shrink-0">
            <span class="method-badge {getMethodClass(row.method)}">{row.method ?? '-'}</span>
          </span>
          <span class="w-10 shrink-0 text-gray-500 dark:text-gray-400 font-mono text-xs">
            {row.protocol ?? '-'}
          </span>
          <span class="flex-1 min-w-0 truncate font-mono text-xs text-gray-900 dark:text-gray-100" title={row.url}>
            {row.url ?? '-'}
          </span>
          <span class="w-12 shrink-0">
            <span class={getStatusBadgeClass(row.status)}>
              {row.status ?? '-'}
            </span>
          </span>
          <span class="w-12 shrink-0 text-right">
            <span class="px-2 py-0.5 bg-gray-100 dark:bg-surface-700 rounded text-xs text-gray-600 dark:text-gray-300">
              {row.host ? 'HTTP' : 'HTTP'}
            </span>
          </span>
          <span class="w-12 shrink-0 text-right text-gray-500 dark:text-gray-400 font-mono text-xs">
            {formatSize((row.requestBodySize ?? 0) + (row.responseBodySize ?? 0))}
          </span>
          <span class="w-12 shrink-0 text-right text-gray-500 dark:text-gray-400 font-mono text-xs">
            {row.speed != null ? `${row.speed.toFixed(1)} KB/s` : '-'}
          </span>
          <span class="w-16 shrink-0 text-gray-500 dark:text-gray-400 text-xs truncate" title={row.process_info?.name ?? ''}>
            {row.process_info?.name ?? '-'}
          </span>
          <span class="w-16 shrink-0 text-gray-500 dark:text-gray-400 font-mono text-xs truncate" title={row.host}>
            {row.host ?? '-'}
          </span>
          <span class="w-16 shrink-0 text-gray-500 dark:text-gray-400 font-mono text-xs truncate" title={row.dstAddr}>
            {row.dstAddr ?? '-'}
          </span>
          <span class="w-14 shrink-0 text-gray-500 dark:text-gray-400 font-mono text-xs truncate" title={row.user}>
            {row.user ?? '-'}
          </span>
        </div>
      {/each}
    </div>

    {#if totalRows === 0}
      <div class="absolute inset-0 flex items-center justify-center text-sm text-gray-400 dark:text-gray-500">
        <div class="text-center">
          <div class="text-4xl mb-2 opacity-30">📡</div>
          <p>暂无流量记录</p>
          <p class="text-xs mt-1">点击"开始捕获"后流量将出现在此</p>
        </div>
      </div>
    {/if}
  </div>

  <!-- Context menu (positioned absolutely over table) -->
  {#if menuVisible}
    <ContextMenuItem items={menuItems} x={menuX} y={menuY} />
  {/if}

  <!-- Footer status -->
  <div class="bg-gray-50 dark:bg-surface-900 border-t border-gray-200 dark:border-surface-700 px-4 py-1.5 text-xs text-gray-500 dark:text-gray-400 shrink-0 flex items-center justify-between">
    <span>显示 {totalRows.toLocaleString()} 条记录</span>
    <span class="text-gray-300 dark:text-surface-600">HTTP Debugger Pro 兼容</span>
  </div>
</div>
