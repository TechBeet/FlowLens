<script lang="ts">
  import { invoke } from '@tauri-apps/api/core';

  let { onSelect = () => {} } = $props();

  let query = $state('');
  let results: any[] = $state([]);
  let searching = $state(false);
  let error = $state<string | null>(null);
  let expanded = $state<number | null>(null);

  async function handleSearch() {
    if (!query.trim()) {
      results = [];
      error = null;
      expanded = null;
      return;
    }

    searching = true;
    error = null;
    try {
      results = await invoke('search_transactions', {
        query: query.trim(),
        case_sensitive: false
      }) as any[];
    } catch (e) {
      error = `搜索失败：${e}`;
    } finally {
      searching = false;
    }
  }

  function toggleResult(id: number) {
    expanded = expanded === id ? null : id;
  }

  function getStatusBadgeClass(status: number | string | undefined): string {
    const s = typeof status === 'string' ? parseInt(status) : status;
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
    return '';
  }
</script>

<div class="panel-card h-full fade-in">
  <!-- Header -->
  <div class="panel-card-header flex items-center justify-between">
    <div class="flex items-center gap-2">
      <span class="w-2 h-2 rounded-full bg-blue-500 dark:bg-blue-400"></span>
      <h2 class="text-sm font-semibold text-gray-900 dark:text-gray-100">高级搜索</h2>
    </div>
    <button
      onclick={handleSearch}
      disabled={searching || !query.trim()}
      class="tb-btn text-xs success"
    >
      {searching ? '⏳ 搜索中...' : '🔍 搜索'}
    </button>
  </div>

  <!-- Search input -->
  <div class="panel-card-body px-4 pb-2">
    <div class="relative mb-3">
      <input
        type="text"
        bind:value={query}
        placeholder="搜索 URL、Host、Header、Body..."
        onkeydown={(e) => e.key === 'Enter' && handleSearch()}
        class="w-full px-4 py-2 pl-10 border border-gray-300 dark:border-surface-600 rounded-lg bg-white dark:bg-surface-700 text-sm text-gray-900 dark:text-gray-100 focus:outline-none focus:ring-2 focus:ring-primary-500"
      />
      <span class="absolute left-3 top-1/2 -translate-y-1/2 text-gray-400">🔍</span>
    </div>

    {#if error}
      <div class="p-2 bg-red-50 dark:bg-red-900/20 border border-red-200 dark:border-red-800 text-red-700 dark:text-red-300 text-xs rounded mb-2">
        {error}
      </div>
    {/if}

    <!-- Results -->
    {#if results.length > 0}
      <div class="space-y-1 max-h-[300px] overflow-y-auto">
        {#each results as result}
          <div
            class="traffic-row p-2"
            onclick={() => { onSelect(result.id); expanded = null; }}
            onkeydown={(e) => { if (e.key === 'Enter') onSelect(result.id); }}
            role="button"
            tabindex="0"
          >
            <span class="w-10 shrink-0 text-gray-400 dark:text-gray-500 font-mono text-xs">{result.id}</span>
            <span class="w-16 shrink-0 text-gray-500 dark:text-gray-400 text-xs truncate" title={result.process_info?.name ?? ''}>
              {result.process_info?.name ?? '-'}
            </span>
            <span class="flex-1 min-w-0 truncate font-mono text-xs text-gray-900 dark:text-gray-100" title={result.url}>
              {result.method} {result.url ?? '-'}
            </span>
            <span class="w-12 shrink-0">
              <span class="method-badge {getMethodClass(result.method)}">{result.method ?? '-'}</span>
            </span>
            <span class="w-12 shrink-0">
              <span class={getStatusBadgeClass(result.status)}>
                {result.status ?? '-'}
              </span>
            </span>
            <span class="w-10 shrink-0 text-right text-gray-500 dark:text-gray-400 font-mono text-xs">
              {result.durationMs ?? '-'}ms
            </span>
          </div>
        {/each}
      </div>
      <p class="text-xs text-gray-500 dark:text-gray-400 mt-2 px-2">
        找到 {results.length} 个结果 · 点击任一结果查看详情
      </p>
    {:else if query.trim() && !searching && !error}
      <div class="empty-state py-6">
        <div class="empty-state-icon text-2xl">🔍</div>
        <p class="text-sm text-gray-600 dark:text-gray-400">没有找到匹配的结果</p>
      </div>
    {/if}
  </div>
</div>
