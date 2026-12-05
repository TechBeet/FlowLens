<script lang="ts">
  import { invoke } from '@tauri-apps/api/core';
  import { open, save } from '@tauri-apps/plugin-dialog';
  import { readTextFile, writeTextFile } from '@tauri-apps/plugin-fs';

  let loading = $state(false);
  let message = $state<string | null>(null);
  let error = $state<string | null>(null);

  // Format: har, csv, json, txt, excel (csv-compatible)
  let selectedFormat = $state<'har' | 'csv' | 'json' | 'txt' | 'xlsx'>('har');

  // HAR export options
  let includeHeaders = $state(true);
  let includeBodies = $state(true);
  let includeTiming = $state(true);
  let bodyMaxBytes = $state(0);

  async function getTransactions() {
    const transactions = await invoke('list_transactions') as any[];
    return transactions.map((t: any) => t.id);
  }

  function getFileName(ext: string) {
    const d = new Date().toISOString().slice(0, 10).replace(/-/g, '');
    return `flowlens-export-${d}.${ext}`;
  }

  async function handleExport() {
    loading = true;
    error = null;
    message = null;

    try {
      const ids = await getTransactions();
      if (ids.length === 0) {
        error = '没有可导出的事务';
        return;
      }

      const ext = selectedFormat === 'xlsx' ? 'xlsx' : selectedFormat;
      const defaultPath = await save({
        filters: [{ name: ext.toUpperCase(), extensions: [ext] }],
        defaultPath: getFileName(ext),
      });

      if (!defaultPath) return; // user cancelled

      if (selectedFormat === 'har') {
        const options = {
          include_headers: includeHeaders,
          include_bodies: includeBodies,
          include_timing: includeTiming,
          body_max_bytes: bodyMaxBytes,
        };
        await invoke('export_har', {
          options,
          transactionIds: ids,
        });
        message = `HAR 导出成功（${ids.length} 条事务）`;
      } else if (selectedFormat === 'csv') {
        await exportCsv(ids, defaultPath);
      } else if (selectedFormat === 'json') {
        await exportJson(ids, defaultPath);
      } else if (selectedFormat === 'txt') {
        await exportTxt(ids, defaultPath);
      } else if (selectedFormat === 'xlsx') {
        await exportExcelCompatible(ids, defaultPath);
      }
    } catch (e) {
      error = `导出失败：${e}`;
    } finally {
      loading = false;
    }
  }

  async function exportCsv(ids: number[], path: string) {
    const transactions = await invoke('list_transactions') as any[];
    const lines: string[] = [];
    lines.push('ID,Method,URL,Status,RequestBytes,ResponseBytes,Duration');
    for (const t of transactions) {
      const method = t.method ?? '';
      const url = (t.url ?? '').replace(/,/g, '","').replace(/\n/g, ' ');
      const status = t.status ?? '';
      const reqBytes = t.requestBodySize ?? 0;
      const respBytes = t.responseBodySize ?? 0;
      const duration = t.durationMs ?? '';
      lines.push(`${t.id},"${method}","${url}",${status},${reqBytes},${respBytes},${duration}`);
    }
    await writeTextFile(path, lines.join('\n'));
    message = `CSV 导出成功（${transactions.length} 条事务）`;
  }

  async function exportJson(ids: number[], path: string) {
    const transactions = await invoke('list_transactions') as any[];
    const data = transactions.map((t: any) => ({
      id: t.id,
      method: t.method ?? '',
      url: t.url ?? '',
      host: t.host ?? '',
      status: t.status ?? null,
      requestBodySize: t.requestBodySize ?? 0,
      responseBodySize: t.responseBodySize ?? 0,
      durationMs: t.durationMs ?? 0,
    }));
    await writeTextFile(path, JSON.stringify(data, null, 2));
    message = `JSON 导出成功（${data.length} 条事务）`;
  }

  async function exportTxt(ids: number[], path: string) {
    const transactions = await invoke('list_transactions') as any[];
    const lines: string[] = [];
    lines.push('=== FlowLens Export (TXT) ===\n');
    for (const t of transactions) {
      lines.push(`#${t.id} ${t.method ?? 'GET'} ${t.url ?? ''}`);
      lines.push(`  Host: ${t.host ?? ''}`);
      lines.push(`  Status: ${t.status ?? '-'}`);
      lines.push(`  Request: ${t.requestBodySize ?? 0} bytes`);
      lines.push(`  Response: ${t.responseBodySize ?? 0} bytes`);
      lines.push(`  Duration: ${t.durationMs ?? 0} ms\n`);
    }
    await writeTextFile(path, lines.join('\n'));
    message = `TXT 导出成功（${transactions.length} 条事务）`;
  }

  async function exportExcelCompatible(ids: number[], path: string) {
    // Excel-compatible: tab-separated values (TSV) which Excel reads natively.
    const transactions = await invoke('list_transactions') as any[];
    const lines: string[] = [];
    lines.push(['ID', 'Method', 'URL', 'Host', 'Status', 'RequestBytes', 'ResponseBytes', 'Duration'].join('\t'));
    for (const t of transactions) {
      const row = [
        t.id,
        t.method ?? '',
        (t.url ?? '').replace(/\t/g, ' '),
        t.host ?? '',
        t.status ?? '',
        t.requestBodySize ?? 0,
        t.responseBodySize ?? 0,
        t.durationMs ?? 0,
      ];
      lines.push(row.join('\t'));
    }
    await writeTextFile(path, lines.join('\n'));
    message = `Excel(TSV) 导出成功（${transactions.length} 条事务）`;
  }

  // SAZ import
  async function handleSaZImport() {
    loading = true;
    error = null;
    message = null;
    try {
      const path = await open({
        filters: [{ name: 'SAZ', extensions: ['saz'] }],
      });
      if (!path) return;
      await invoke('import_saz', { path });
      message = `SAZ 导入成功：${path}`;
    } catch (e) {
      error = `导入失败：${e}`;
    } finally {
      loading = false;
    }
  }
</script>

<div class="bg-white dark:bg-surface-800 rounded-lg shadow-lg border border-gray-200 dark:border-surface-700 h-full flex flex-col">
  <div class="p-4 border-b dark:border-surface-700 flex justify-between items-center">
    <h2 class="text-lg font-semibold text-gray-900 dark:text-gray-100">📤 导出 / 导入</h2>
  </div>

  {#if error}
    <div class="p-3 bg-red-50 dark:bg-red-900/20 border border-red-200 dark:border-red-800 text-red-700 dark:text-red-300 text-sm rounded m-2">
      {error}
    </div>
  {/if}

  {#if message}
    <div class="p-3 bg-green-50 dark:bg-green-900/20 border border-green-200 dark:border-green-800 text-green-700 dark:text-green-300 text-sm rounded m-2">
      {message}
    </div>
  {/if}

  <div class="flex-1 overflow-auto p-4 space-y-6">
    <!-- Format selection -->
    <div>
      <label class="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-2">导出格式</label>
      <div class="grid grid-cols-2 sm:grid-cols-5 gap-2">
        {#each [
          { id: 'har', label: 'HAR', desc: 'HTTP Archive' },
          { id: 'csv', label: 'CSV', desc: '逗号分隔' },
          { id: 'json', label: 'JSON', desc: 'JSON 格式' },
          { id: 'txt', label: 'TXT', desc: '纯文本' },
          { id: 'xlsx', label: 'Excel', desc: 'TSV 兼容' },
        ] as fmt}
          <button
            onclick={() => selectedFormat = fmt.id as any}
            class="p-2 text-center border rounded-lg text-sm {selectedFormat === fmt.id
              ? 'border-primary-500 bg-primary-50 dark:bg-primary-900/20 text-primary-700 dark:text-primary-300'
              : 'border-gray-200 dark:border-surface-600 hover:bg-gray-50 dark:hover:bg-surface-700'}"
          >
            <div class="font-medium">{fmt.label}</div>
            <div class="text-xs text-gray-500 dark:text-gray-400">{fmt.desc}</div>
          </button>
        {/each}
      </div>
    </div>

    <!-- HAR options -->
    {#if selectedFormat === 'har'}
      <div class="space-y-2 p-3 bg-gray-50 dark:bg-surface-700 rounded-lg">
        <h3 class="text-sm font-medium text-gray-700 dark:text-gray-300">HAR 导出选项</h3>
        <label class="flex items-center gap-2 text-sm">
          <input type="checkbox" bind:checked={includeHeaders} class="rounded" />
          包含请求/响应头
        </label>
        <label class="flex items-center gap-2 text-sm">
          <input type="checkbox" bind:checked={includeBodies} class="rounded" />
          包含请求/响应体
        </label>
        <label class="flex items-center gap-2 text-sm">
          <input type="checkbox" bind:checked={includeTiming} class="rounded" />
          包含时间信息
        </label>
        <div class="flex items-center gap-2 text-sm">
          <label>Body 最大字节数 (0 = 无限制):</label>
          <input
            type="number"
            bind:value={bodyMaxBytes}
            min="0"
            class="w-24 px-2 py-1 border border-gray-300 dark:border-surface-600 rounded bg-white dark:bg-surface-700"
          />
        </div>
      </div>
    {/if}

    <!-- Export buttons -->
    <div class="space-y-3">
      <button
        onclick={handleExport}
        disabled={loading}
        class="w-full px-4 py-2 bg-primary-600 text-white rounded-lg hover:bg-primary-700 disabled:opacity-50 text-sm font-medium"
      >
        {loading ? '导出中...' : '导出'}
      </button>
    </div>

    <div class="border-t dark:border-surface-700 pt-4">
      <h3 class="text-sm font-medium text-gray-700 dark:text-gray-300 mb-2">导入</h3>
      <button
        onclick={handleSaZImport}
        disabled={loading}
        class="w-full px-4 py-2 bg-gray-200 dark:bg-surface-600 text-gray-800 dark:text-gray-200 rounded-lg hover:bg-gray-300 dark:hover:bg-surface-500 disabled:opacity-50 text-sm font-medium"
      >
        导入 SAZ 文件
      </button>
    </div>
  </div>

  <div class="p-3 border-t dark:border-surface-700 bg-surface-100 dark:bg-surface-700 text-xs">
    {#if loading}
      <span class="text-blue-500">● 处理中...</span>
    {:else}
      <span class="text-gray-500 dark:text-gray-400">就绪</span>
    {/if}
  </div>
</div>