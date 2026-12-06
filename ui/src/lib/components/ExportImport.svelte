<script lang="ts">
  import { invoke } from '@tauri-apps/api/core';
  import { open, save } from '@tauri-apps/plugin-dialog';
  import { writeTextFile } from '@tauri-apps/plugin-fs';

  let loading = $state(false);
  let message = $state<string | null>(null);
  let error = $state<string | null>(null);

  // Format: har, csv, json, txt, xlsx (TSV compatible)
  let selectedFormat = $state<'har' | 'csv' | 'json' | 'txt' | 'xlsx'>('har');

  // HAR export options
  let includeHeaders = $state(true);
  let includeBodies = $state(true);
  let includeTiming = $state(true);
  let bodyMaxBytes = $state(0);

  function getFileName(ext: string) {
    const d = new Date().toISOString().slice(0, 10).replace(/-/g, '');
    return `flowlens-export-${d}.${ext}`;
  }

  async function handleExport() {
    loading = true;
    error = null;
    message = null;

    try {
      const transactions = await invoke('list_transactions') as any[];
      const ids = transactions.map((t: any) => t.id);
      if (ids.length === 0) {
        error = '没有可导出的事务';
        return;
      }

      const defaultPath = await save({
        filters: [{ name: selectedFormat.toUpperCase(), extensions: [selectedFormat] }],
        defaultPath: getFileName(selectedFormat),
      });

      if (!defaultPath) return; // user cancelled

      if (selectedFormat === 'har') {
        const options = {
          include_headers: includeHeaders,
          include_bodies: includeBodies,
          include_timing: includeTiming,
          body_max_bytes: bodyMaxBytes,
        };
        await invoke('export_har', { options, transactionIds: ids });
        message = `HAR 导出成功（${ids.length} 条事务）`;
      } else if (selectedFormat === 'csv') {
        await exportCsv(transactions, defaultPath);
      } else if (selectedFormat === 'json') {
        await exportJson(transactions, defaultPath);
      } else if (selectedFormat === 'txt') {
        await exportTxt(transactions, defaultPath);
      } else if (selectedFormat === 'xlsx') {
        await exportTsv(transactions, defaultPath);
      }
    } catch (e) {
      error = `导出失败：${e}`;
    } finally {
      loading = false;
    }
  }

  async function exportCsv(transactions: any[], path: string) {
    const lines: string[] = [];
    lines.push('ID,Method,URL,Host,Status,RequestBytes,ResponseBytes,Duration');
    for (const t of transactions) {
      const url = (t.url ?? '').replace(/,/g, '","').replace(/\n/g, ' ');
      lines.push(`${t.id},"${t.method ?? ''}","${url}","${t.host ?? ''}",${t.status ?? ''},${t.requestBodySize ?? 0},${t.responseBodySize ?? 0},${t.durationMs ?? ''}`);
    }
    await writeTextFile(path, lines.join('\n'));
    message = `CSV 导出成功（${transactions.length} 条事务）`;
  }

  async function exportJson(transactions: any[], path: string) {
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

  async function exportTxt(transactions: any[], path: string) {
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

  async function exportTsv(transactions: any[], path: string) {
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

<div class="panel-card h-full fade-in">
  <!-- Header -->
  <div class="panel-card-header flex items-center justify-between">
    <div class="flex items-center gap-2">
      <span class="w-2 h-2 rounded-full bg-blue-500 dark:bg-blue-400"></span>
      <h2 class="text-sm font-semibold text-gray-900 dark:text-gray-100">导入 / 导出</h2>
    </div>
  </div>

  {#if error}
    <div class="p-2 bg-red-50 dark:bg-red-900/20 border border-red-200 dark:border-red-800 text-red-700 dark:text-red-300 text-xs rounded m-2">
      {error}
    </div>
  {/if}

  {#if message}
    <div class="p-2 bg-green-50 dark:bg-green-900/20 border border-green-200 dark:border-green-800 text-green-700 dark:text-green-300 text-xs rounded m-2">
      {message}
    </div>
  {/if}

  <div class="panel-card-body p-4 space-y-4">
    <!-- Format selection -->
    <div>
      <span class="block text-xs font-medium text-gray-500 dark:text-gray-400 mb-2 uppercase tracking-wider">导出格式</span>
      <div class="grid grid-cols-2 sm:grid-cols-3 gap-2">
        {#each [
          { id: 'har', label: 'HAR', desc: 'HTTP Archive' },
          { id: 'csv', label: 'CSV', desc: '逗号分隔' },
          { id: 'json', label: 'JSON', desc: 'JSON 格式' },
          { id: 'txt', label: 'TXT', desc: '纯文本' },
          { id: 'xlsx', label: 'Excel', desc: 'TSV 兼容' },
        ] as fmt}
          <button
            onclick={() => selectedFormat = fmt.id as any}
            class="tb-btn text-xs {selectedFormat === fmt.id ? 'active' : ''}"
          >
            <div class="font-medium">{fmt.label}</div>
            <div class="text-[10px] text-gray-500 dark:text-gray-400">{fmt.desc}</div>
          </button>
        {/each}
      </div>
    </div>

    <!-- HAR options -->
    {#if selectedFormat === 'har'}
      <div class="p-3 bg-gray-50 dark:bg-surface-700 rounded-lg border border-gray-100 dark:border-surface-600">
        <span class="block text-xs font-medium text-gray-500 dark:text-gray-400 mb-2 uppercase tracking-wider">HAR 导出选项</span>
        <label class="flex items-center gap-2 text-sm">
          <input type="checkbox" bind:checked={includeHeaders} class="rounded accent-primary-600" />
          包含请求/响应头
        </label>
        <label class="flex items-center gap-2 text-sm">
          <input type="checkbox" bind:checked={includeBodies} class="rounded accent-primary-600" />
          包含请求/响应体
        </label>
        <label class="flex items-center gap-2 text-sm">
          <input type="checkbox" bind:checked={includeTiming} class="rounded accent-primary-600" />
          包含时间信息
        </label>
        <div class="flex items-center gap-2 text-sm">
          <label for="bodyMaxBytes" class="w-32">Body 最大字节数</label>
          <input
            id="bodyMaxBytes"
            type="number"
            bind:value={bodyMaxBytes}
            min="0"
            class="flex-1 px-2 py-1 border border-gray-300 dark:border-surface-600 rounded bg-white dark:bg-surface-600 text-sm"
            placeholder="0 = 无限制"
          />
        </div>
      </div>
    {/if}

    <!-- Export button -->
    <div class="space-y-2">
      <button
        onclick={handleExport}
        disabled={loading}
        class="w-full px-4 py-2.5 bg-primary-600 text-white rounded-lg hover:bg-primary-700 disabled:opacity-60 text-sm font-medium transition-colors"
      >
        {loading ? '⏳ 导出中...' : '📤 导出事务'}
      </button>
    </div>

    <!-- Import -->
    <div class="border-t border-gray-100 dark:border-surface-700 pt-4">
      <span class="block text-xs font-medium text-gray-500 dark:text-gray-400 mb-2 uppercase tracking-wider">导入</span>
      <button
        onclick={handleSaZImport}
        disabled={loading}
        class="w-full px-4 py-2 border border-gray-200 dark:border-surface-600 rounded-lg text-sm text-gray-700 dark:text-gray-300 hover:bg-gray-50 dark:hover:bg-surface-600 disabled:opacity-60 transition-colors"
      >
        📥 导入 SAZ 文件
      </button>
    </div>
  </div>

  <div class="border-t border-gray-100 dark:border-surface-700 px-4 py-2 text-xs text-gray-400 dark:text-gray-500">
    {#if loading}<span class="text-blue-500">● 处理中...</span>{:else}就绪{/if}
  </div>
</div>