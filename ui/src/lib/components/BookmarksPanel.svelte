<script lang="ts">
  import { invoke } from '@tauri-apps/api/core';

  type Bookmark = {
    id: number;
    transaction_id: number;
    label: string;
    note: string;
    created_at: number;
  };

  let bookmarks = $state<Bookmark[]>([]);
  let loading = $state(false);
  let error = $state<string | null>(null);
  let showForm = $state(false);

  // Form state
  let formTransactionId = $state('');
  let formLabel = $state('');
  let formNote = $state('');

  async function loadBookmarks() {
    loading = true;
    error = null;
    try {
      const result = await invoke('list_bookmarks') as Bookmark[];
      bookmarks = result || [];
    } catch (e) {
      error = `书签加载失败：${e}`;
    } finally {
      loading = false;
    }
  }

  async function handleAdd() {
    if (!formTransactionId.trim()) return;
    loading = true;
    try {
      await invoke('add_bookmark', {
        transactionId: parseInt(formTransactionId),
        label: formLabel.trim() || `书签 #${formTransactionId}`,
        note: formNote.trim(),
      });
      formTransactionId = '';
      formLabel = '';
      formNote = '';
      showForm = false;
      await loadBookmarks();
    } catch (e) {
      error = `添加书签失败：${e}`;
    } finally {
      loading = false;
    }
  }

  async function handleRemove(transactionId: number) {
    try {
      await invoke('remove_bookmark', { transactionId });
      await loadBookmarks();
    } catch (e) {
      error = `删除书签失败：${e}`;
    }
  }

  function formatTime(ts: number): string {
    const d = new Date(ts);
    return d.toLocaleString('zh-CN');
  }

  // Auto-load
  if (typeof window !== 'undefined') {
    loadBookmarks();
  }

  // Expose for parent components
  export async function toggleBookmark(transactionId: number): Promise<boolean> {
    try {
      await invoke('toggle_bookmark', {
        transactionId,
        label: `书签 #${transactionId}`,
        note: '',
      });
      await loadBookmarks();
      return true;
    } catch {
      return false;
    }
  }

  export async function isBookmarked(transactionId: number): Promise<boolean> {
    try {
      const result = await invoke('is_bookmarked', { transactionId }) as any;
      return result?.bookmarked ?? false;
    } catch {
      return false;
    }
  }
</script>

<div class="panel-card h-full fade-in">
  <!-- Header -->
  <div class="panel-card-header flex items-center justify-between">
    <div class="flex items-center gap-2">
      <span class="w-2 h-2 rounded-full bg-amber-500 dark:bg-amber-400"></span>
      <h2 class="text-sm font-semibold text-gray-900 dark:text-gray-100">书签</h2>
    </div>
    <div class="flex items-center gap-2">
      <span class="text-xs text-gray-500 dark:text-gray-400">{bookmarks.length} 条</span>
      <button onclick={() => showForm = !showForm} class="tb-btn text-xs">
        {showForm ? '✕ 关闭' : '＋ 添加'}
      </button>
    </div>
  </div>

  {#if error}
    <div class="p-2 bg-red-50 dark:bg-red-900/20 border border-red-200 dark:border-red-800 text-red-700 dark:text-red-300 text-xs rounded m-2">
      {error}
    </div>
  {/if}

  <!-- Add bookmark form -->
  {#if showForm}
    <div class="panel-card-body px-4 pb-2 border-b border-gray-100 dark:border-surface-700">
      <div class="grid grid-cols-2 sm:grid-cols-4 gap-2">
        <input
          type="text"
          bind:value={formTransactionId}
          placeholder="事务 ID"
          class="px-2 py-1.5 text-sm border border-gray-300 dark:border-surface-600 rounded-lg bg-white dark:bg-surface-600 text-gray-900 dark:text-gray-100 focus:outline-none focus:ring-2 focus:ring-primary-500"
        />
        <input
          type="text"
          bind:value={formLabel}
          placeholder="标签（可选）"
          class="px-2 py-1.5 text-sm border border-gray-300 dark:border-surface-600 rounded-lg bg-white dark:bg-surface-600 text-gray-900 dark:text-gray-100 focus:outline-none focus:ring-2 focus:ring-primary-500"
        />
        <input
          type="text"
          bind:value={formNote}
          placeholder="备注（可选）"
          class="px-2 py-1.5 text-sm border border-gray-300 dark:border-surface-600 rounded-lg bg-white dark:bg-surface-600 text-gray-900 dark:text-gray-100 focus:outline-none focus:ring-2 focus:ring-primary-500 col-span-2"
        />
      </div>
      <button
        onclick={handleAdd}
        disabled={loading || !formTransactionId.trim()}
        class="tb-btn active text-xs mt-2"
      >
        {loading ? '⏳ 添加中...' : '✓ 确认添加'}
      </button>
    </div>
  {/if}

  <!-- Bookmark list -->
  <div class="flex-1 overflow-y-auto p-2">
    {#if bookmarks.length === 0 && !loading}
      <div class="empty-state py-12">
        <div class="empty-state-icon">⭐</div>
        <p class="text-sm font-medium text-gray-600 dark:text-gray-300">暂无书签</p>
        <p class="text-xs text-gray-400 dark:text-gray-500 mt-1">在流量列表中右键点击事务，选择"添加书签"</p>
      </div>
    {:else}
      <div class="space-y-1">
        {#each bookmarks as bookmark}
          <div class="traffic-row p-2">
            <div class="flex items-center gap-2">
              <span class="text-amber-400">⭐</span>
              <div class="flex-1 min-w-0">
                <div class="flex items-center gap-2">
                  <span class="font-medium text-gray-900 dark:text-gray-100 text-xs truncate">{bookmark.label}</span>
                  <span class="text-xs text-gray-400 dark:text-gray-500 font-mono">TX #{bookmark.transaction_id}</span>
                </div>
                {#if bookmark.note}
                  <p class="text-xs text-gray-500 dark:text-gray-400 mt-1 truncate">{bookmark.note}</p>
                {/if}
                <p class="text-xs text-gray-400 dark:text-gray-500 mt-0.5">{formatTime(bookmark.created_at)}</p>
              </div>
              <button
                onclick={() => handleRemove(bookmark.transaction_id)}
                class="tb-btn danger text-xs"
              >
                删除
              </button>
            </div>
          </div>
        {/each}
      </div>
    {/if}
  </div>

  <div class="border-t border-gray-100 dark:border-surface-700 px-3 py-2 text-xs text-gray-400 dark:text-gray-500">
    {#if loading}
      <span class="text-blue-500">● 加载中...</span>
    {:else}
      共 {bookmarks.length} 个书签
    {/if}
  </div>
</div>