<script lang="ts">
  import { invoke } from '@tauri-apps/api/core';

  let { onSelect = () => {} } = $props();

  let query = $state('');
  let results: any[] = $state([]);
  let searching = $state(false);
  let error = $state<string | null>(null);
  let expanded = $state<string | null>(null);

  async function handleSearch() {
    if (!query.trim()) {
      results = [];
      error = null;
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
</script>

<div class="bg-white dark:bg-surface-800 rounded-lg shadow-lg border border-gray-200 dark:border-surface-700 p-4">
  <h2 class="text-lg font-semibold text-gray-900 dark:text-gray-100 mb-3">搜索</h2>

  <div class="flex gap-2 mb-3">
    <input
      type="text"
      bind:value={query}
      placeholder="搜索 URL、Host、Header..."
      onkeydown={(e) => e.key === 'Enter' && handleSearch()}
      class="flex-1 px-3 py-2 border border-gray-300 dark:border-surface-600 rounded dark:bg-surface-700 text-sm"
    />
    <button
      onclick={handleSearch}
      disabled={searching || !query.trim()}
      class="px-4 py-2 bg-primary-600 hover:bg-primary-700 disabled:bg-gray-400 text-white rounded text-sm font-medium flex-shrink-0"
    >
      {searching ? '搜索中...' : '搜索'}
    </button>
  </div>

  {#if error}
    <div class="p-3 bg-red-50 dark:bg-red-900/20 border border-red-200 dark:border-red-800 text-red-700 dark:text-red-300 text-sm rounded mb-3">
      {error}
    </div>
  {/if}

  {#if results.length > 0}
    <div class="space-y-2 max-h-96 overflow-y-auto">
      {#each results as result}
        <div
          class="p-3 border rounded cursor-pointer hover:bg-gray-50 dark:hover:bg-surface-700"
          onclick={() => onSelect(result.id)}
        >
          <div class="flex items-center justify-between">
            <span class="text-sm font-medium text-gray-900 dark:text-gray-100">{result.method} {result.url}</span>
            <span class="text-xs text-gray-500 dark:text-gray-400">#{result.id}</span>
          </div>
          <div class="mt-1 flex flex-wrap gap-2 text-xs">
            <span class="px-2 py-0.5 bg-gray-100 dark:bg-surface-600 rounded text-gray-600 dark:text-gray-300">{result.host}</span>
            <span class="px-2 py-0.5 bg-blue-100 dark:bg-blue-900/30 rounded text-blue-700 dark:text-blue-300">{result.protocol}</span>
            <span class="px-2 py-0.5 bg-green-100 dark:bg-green-900/30 rounded text-green-700 dark:text-green-300">{result.status_code ?? '-'}</span>
          </div>
        </div>
      {/each}
    </div>
    <p class="text-xs text-gray-500 dark:text-gray-400 mt-2">找到 {results.length} 个结果</p>
  {:else if query.trim() && !searching && !error}
    <p class="text-sm text-gray-500 dark:text-gray-400">没有找到匹配的结果</p>
  {/if}
</div>