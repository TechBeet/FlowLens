<script lang="ts">
  import { invoke } from '@tauri-apps/api/core';
  import { open, save } from '@tauri-apps/plugin-dialog';
  import { readTextFile, writeTextFile } from '@tauri-apps/plugin-fs';

  let loading = $state(false);
  let message = $state<string | null>(null);
  let error = $state<string | null>(null);

  async function exportHar() {
    loading = true;
    error = null;
    message = null;
    try {
      // Get all transaction IDs
      const transactions = await invoke('list_transactions') as any[];
      const ids = transactions.map((t: any) => t.id);
      
      if (ids.length === 0) {
        error = '没有可导出的事务';
        return;
      }

      // Export to HAR
      const harJson = await invoke('export_har', { ids }) as string;
      
      // Ask user where to save
      const path = await save({
        filters: [{ name: 'HAR', extensions: ['har'] }],
        defaultPath: 'flowlens-export.har'
      });
      
      if (path) {
        await writeTextFile(path, harJson);
        message = `已导出 ${ids.length} 个事务到 ${path}`;
      }
    } catch (e) {
      error = `导出失败：${e}`;
    } finally {
      loading = false;
    }
  }

  async function importHar() {
    loading = true;
    error = null;
    message = null;
    try {
      const path = await open({
        filters: [{ name: 'HAR', extensions: ['har'] }],
        multiple: false
      });
      
      if (!path) return;
      
      const json = await readTextFile(path as string);
      const count = await invoke('import_har', { json }) as number;
      message = `已导入 ${count} 个事务`;
    } catch (e) {
      error = `导入失败：${e}`;
    } finally {
      loading = false;
    }
  }

  async function importSaz() {
    loading = true;
    error = null;
    message = null;
    try {
      const path = await open({
        filters: [{ name: 'SAZ', extensions: ['saz'] }],
        multiple: false
      });
      
      if (!path) return;
      
      const count = await invoke('import_saz', { path: path as string }) as number;
      message = `已导入 ${count} 个事务`;
    } catch (e) {
      error = `导入失败：${e}`;
    } finally {
      loading = false;
    }
  }
</script>

<div class="bg-white dark:bg-surface-800 rounded-lg shadow-lg border border-gray-200 dark:border-surface-700 p-4 space-y-4">
  <h2 class="text-lg font-semibold text-gray-900 dark:text-gray-100">导入/导出</h2>

  {#if error}
    <div class="p-3 bg-red-50 dark:bg-red-900/20 border border-red-200 dark:border-red-800 text-red-700 dark:text-red-300 text-sm rounded">
      {error}
    </div>
  {/if}

  {#if message}
    <div class="p-3 bg-green-50 dark:bg-green-900/20 border border-green-200 dark:border-green-800 text-green-700 dark:text-green-300 text-sm rounded">
      {message}
    </div>
  {/if}

  <div class="space-y-2">
    <button
      onclick={exportHar}
      disabled={loading}
      class="w-full px-4 py-2 bg-primary-600 hover:bg-primary-700 disabled:bg-gray-400 text-white rounded text-sm font-medium"
    >
      {loading ? '处理中...' : '导出为 HAR'}
    </button>

    <button
      onclick={importHar}
      disabled={loading}
      class="w-full px-4 py-2 bg-blue-600 hover:bg-blue-700 disabled:bg-gray-400 text-white rounded text-sm font-medium"
    >
      {loading ? '处理中...' : '导入 HAR 文件'}
    </button>

    <button
      onclick={importSaz}
      disabled={loading}
      class="w-full px-4 py-2 bg-purple-600 hover:bg-purple-700 disabled:bg-gray-400 text-white rounded text-sm font-medium"
    >
      {loading ? '处理中...' : '导入 SAZ 文件'}
    </button>
  </div>

  <div class="text-xs text-gray-500 dark:text-gray-400 space-y-1">
    <p>• HAR (HTTP Archive) 格式支持大多数浏览器和工具</p>
    <p>• SAZ (Fiddler Session Archive Zip) 格式用于 Fiddler 兼容</p>
  </div>
</div>