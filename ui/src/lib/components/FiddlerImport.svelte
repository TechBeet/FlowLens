<script lang="ts">
  import { invoke } from '@tauri-apps/api/core';
  import { open } from '@tauri-apps/plugin-dialog';
  import { readTextFile } from '@tauri-apps/plugin-fs';

  let loading = $state(false);
  let message = $state<string | null>(null);
  let error = $state<string | null>(null);
  let preview = $state<any>(null);

  async function pickFile() {
    loading = true;
    error = null;
    message = null;
    preview = null;
    try {
      const path = await open({
        filters: [{ name: 'Fiddler CustomRules.js', extensions: ['js'] }],
        multiple: false,
      });
      if (!path) return;
      const content = await readTextFile(path);
      preview = await invoke('import_fiddler_rules', { content }) as any;
      message = `解析完成：发现 ${preview.total ?? 0} 条规则`;
    } catch (e) {
      error = `Fiddler 导入失败：${e}`;
    } finally {
      loading = false;
    }
  }

  async function applyRules() {
    if (!preview) return;
    loading = true;
    error = null;
    try {
      for (const rule of preview.filter_rules || []) {
        await invoke('add_filter_rule', {
          name: rule.name,
          enabled: rule.enabled ?? true,
          target: rule.target ?? 'Request',
          condition: {
            hostContains: rule.host_filter ?? undefined,
            urlContains: undefined,
            method: undefined,
            statusCode: undefined,
            headerName: undefined,
            headerValueContains: undefined,
            bodyContains: undefined,
          },
          action: {
            type: rule.action ?? 'Block',
            url: undefined,
            rules: undefined,
            status: undefined,
            body: undefined,
            contentType: undefined,
          },
        });
      }
      for (const rule of preview.auto_respond_rules || []) {
        await invoke('add_auto_respond_rule', {
          name: rule.name,
          enabled: rule.enabled ?? true,
          hostFilter: rule.host_filter ?? undefined,
          pathFilter: undefined,
          statusCode: rule.status_code ?? 200,
          body: rule.body ?? '',
          contentType: rule.content_type ?? 'text/plain',
        });
      }
      message = `已应用 ${(preview.filter_rules?.length ?? 0) + (preview.auto_respond_rules?.length ?? 0)} 条 Fiddler 规则`;
      preview = null;
    } catch (e) {
      error = `应用规则失败：${e}`;
    } finally {
      loading = false;
    }
  }
</script>

<div class="panel-card h-full fade-in">
  <!-- Header -->
  <div class="panel-card-header flex items-center justify-between">
    <div class="flex items-center gap-2">
      <span class="w-2 h-2 rounded-full bg-purple-500 dark:bg-purple-400"></span>
      <h2 class="text-sm font-semibold text-gray-900 dark:text-gray-100">Fiddler 规则导入</h2>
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
    <div class="p-3 bg-gray-50 dark:bg-surface-700 rounded-lg border border-gray-100 dark:border-surface-600">
      <span class="block text-[10px] font-medium text-gray-500 dark:text-gray-400 uppercase mb-2 tracking-wider">说明</span>
      <p class="text-xs text-gray-600 dark:text-gray-400 mb-3 leading-relaxed">
        导入 Fiddler Classic 的 CustomRules.js 文件。FlowLens 将解析其中的 OnBeforeRequest / OnBeforeResponse 规则，
        并转换为过滤规则和自动响应规则。
      </p>
      <button
        onclick={pickFile}
        disabled={loading}
        class="w-full px-4 py-2 bg-primary-600 text-white rounded-lg hover:bg-primary-700 disabled:opacity-60 text-sm font-medium transition-colors"
      >
        {loading ? '⏳ 解析中...' : '📄 选择 CustomRules.js 文件'}
      </button>
      <p class="text-[10px] text-gray-500 dark:text-gray-400 mt-2">
        重写规则（SetHeader 等）将显示在预览中，但暂不自动应用，请手动在规则编辑器中重建。
      </p>
    </div>

    {#if preview}
      <div class="space-y-3">
        <span class="block text-[10px] font-medium text-gray-500 dark:text-gray-400 uppercase mb-2 tracking-wider">
          解析结果（共 {preview.total ?? 0} 条规则）
        </span>

        {#if preview.filter_rules?.length > 0}
          <div class="border border-gray-100 dark:border-surface-600 rounded-lg overflow-hidden">
            <div class="bg-gray-100 dark:bg-surface-600 px-3 py-1.5 text-[10px] font-medium text-gray-600 dark:text-gray-300 uppercase">
              过滤规则 ({preview.filter_rules.length})
            </div>
            <div class="divide-y divide-gray-100 dark:divide-surface-600 max-h-40 overflow-y-auto">
              {#each preview.filter_rules as rule}
                <div class="p-2 text-[11px] text-gray-700 dark:text-gray-300">
                  {rule.name} — {rule.target} — {rule.action}
                </div>
              {/each}
            </div>
          </div>
        {/if}

        {#if preview.rewrite_rules?.length > 0}
          <div class="border border-gray-100 dark:border-surface-600 rounded-lg overflow-hidden">
            <div class="bg-gray-100 dark:bg-surface-600 px-3 py-1.5 text-[10px] font-medium text-gray-600 dark:text-gray-300 uppercase">
              重写规则 ({preview.rewrite_rules.length}) — 需手动重建
            </div>
            <div class="divide-y divide-gray-100 dark:divide-surface-600 max-h-40 overflow-y-auto">
              {#each preview.rewrite_rules as rule}
                <div class="p-2 text-[11px] text-gray-700 dark:text-gray-300">
                  {rule.name} — {rule.target} — {rule.operation}
                </div>
              {/each}
            </div>
          </div>
        {/if}

        {#if preview.auto_respond_rules?.length > 0}
          <div class="border border-gray-100 dark:border-surface-600 rounded-lg overflow-hidden">
            <div class="bg-gray-100 dark:bg-surface-600 px-3 py-1.5 text-[10px] font-medium text-gray-600 dark:text-gray-300 uppercase">
              自动响应规则 ({preview.auto_respond_rules.length})
            </div>
            <div class="divide-y divide-gray-100 dark:divide-surface-600 max-h-40 overflow-y-auto">
              {#each preview.auto_respond_rules as rule}
                <div class="p-2 text-[11px] text-gray-700 dark:text-gray-300">
                  {rule.name} — {rule.host_filter}
                </div>
              {/each}
            </div>
          </div>
        {/if}

        <div class="flex gap-2 mt-3">
          <button
            onclick={applyRules}
            disabled={loading}
            class="flex-1 px-4 py-2 bg-green-600 text-white rounded-lg hover:bg-green-700 disabled:opacity-60 text-sm font-medium"
          >
            {loading ? '⏳ 应用中...' : '✓ 应用所有规则'}
          </button>
          <button
            onclick={() => preview = null}
            class="tb-btn text-xs"
          >
            取消
          </button>
        </div>
      </div>
    {/if}
  </div>
</div>