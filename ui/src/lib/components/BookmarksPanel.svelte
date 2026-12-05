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
        label: formLabel.trim(),
        note: formNote.trim(),
      });
      formTransactionId = '';
      formLabel = '';
      formNote = '';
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
        label: `Bookmark #${transactionId}`,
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

<div class="bg-white dark:bg-surface-800 rounded-lg shadow-lg border border-gray-200 dark:border-surface-700 h-full flex flex-col">
  <!-- Header -->
  <div class="p-4 border-b dark:border-surface-700 flex justify-between items-center">
    <h2 class="text-lg font-semibold text-gray-900 dark:text-gray-100">📑 书签</h2>
    <button
      onclick={loadBookmarks}
      disabled={loading}
      class="text-xs px-2 py-1 border border-gray-300 dark:border-surface-600 rounded hover:bg-gray-100 dark:hover:bg-surface-700 text-gray-700 dark:text-gray-300 disabled:opacity-50"
    >
      {loading ? '刷新中...' : '刷新'}
    </button>
  </div>

  {#if error}
    <div class="p-3 bg-red-50 dark:bg-red-900/20 border border-red-200 dark:border-red-800 text-red-700 dark:text-red-300 text-sm rounded m-2">
      {error}
    </div>
  {/if}

  <!-- Add bookmark form -->
  <div class="p-4 border-b dark:border-surface-700 space-y-2">
    <div class="flex gap-2 flex-wrap">
      <input
        type="text"
        bind:value={formTransactionId}
        placeholder="事务 ID"
        class="flex-1 min-w-[100px] px-2 py-1 text-sm border border-gray-300 dark:border-surface-600 rounded bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100"
      />
      <input
        type="text"
        bind:value={formLabel}
        placeholder="标签（可选）"
        class="flex-1 min-w-[100px] px-2 py-1 text-sm border border-gray-300 dark:border-surface-600 rounded bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100"
      />
      <input
        type="text"
        bind:value={formNote}
        placeholder="备注（可选）"
        class="flex-1 min-w-[100px] px-2 py-1 text-sm border border-gray-300 dark:border-surface-600 rounded bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100"
      />
      <button
        onclick={handleAdd}
        disabled={loading || !formTransactionId.trim()}
        class="px-3 py-1 text-sm bg-primary-600 text-white rounded hover:bg-primary-700 disabled:opacity-50"
      >
        添加
      </button>
    </div>
  </div>

  <!-- Bookmark list -->
  <div class="flex-1 overflow-auto p-4">
    {#if bookmarks.length === 0 && !loading}
      <div class="text-center py-12 text-gray-500 dark:text-gray-400">
        <p>暂无书签</p>
        <p class="text-sm mt-1">在流量列表中右键点击事务，选择"添加书签"</p>
      </div>
    {:else}
      <div class="space-y-1">
        {#each bookmarks as bookmark}
          <div class="flex items-center justify-between p-3 border border-gray-100 dark:border-surface-600 rounded-lg hover:bg-gray-50 dark:hover:bg-surface-700/50 group">
            <div class="flex-1 min-w-0">
              <div class="flex items-center gap-2">
                <span class="text-yellow-500">⭐</span>
                <span class="font-medium text-gray-900 dark:text-gray-100 text-sm truncate">
                  {bookmark.label}
                </span>
                <span class="text-xs text-gray-400 dark:text-gray-500">
                  TX #{bookmark.transaction_id}
                </span>
              </div>
              {#if bookmark.note}
                <p class="text-xs text-gray-500 dark:text-gray-400 mt-1 truncate">{bookmark.note}</p>
              {/if}
              <p class="text-xs text-gray-400 dark:text-gray-500 mt-1">{formatTime(bookmark.created_at)}</p>
            </div>
            <div class="flex items-center gap-2 ml-2">
              <button
                onclick={() => handleRemove(bookmark.transaction_id)}
                class="text-xs px-2 py-1 text-red-600 dark:text-red-400 border border-red-200 dark:border-red-800 rounded hover:bg-red-50 dark:hover:bg-red-900/20"
              >
                删除
              </button>
            </div>
          </div>
        {/each}
      </div>
    {/if}
  </div>

  <div class="p-3 border-t dark:border-surface-700 bg-surface-100 dark:bg-surface-700 text-xs">
    {#if loading}
      <span class="text-blue-500">● 加载中...</span>
    {:else}
      <span class="text-gray-500 dark:text-gray-400">
        共 {bookmarks.length} 个书签
      </span>
    {/if}
  </div>
</div>
