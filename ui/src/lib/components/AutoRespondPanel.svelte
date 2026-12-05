<script lang="ts">
  import { onMount } from 'svelte';
  import { invoke } from '@tauri-apps/api/core';

  type AutoRespondRule = {
    id: number;
    name: string;
    enabled: boolean;
    hostFilter: string;
    pathFilter: string;
    statusCode: number;
    statusText: string;
    body: string;
    contentType: string;
  };

  let rules = $state<AutoRespondRule[]>([]);
  let error = $state<string | null>(null);
  let loading = $state(false);

  // New rule form
  let newName = $state('');
  let newHostFilter = $state('');
  let newPathFilter = $state('');
  let newStatusCode = $state(200);
  let newBody = $state('');
  let newContentType = $state('text/plain');

  async function loadRules() {
    try {
      rules = await invoke('list_auto_respond_rules') as any;
      error = null;
    } catch (e) {
      error = `加载自动响应规则失败：${e}`;
    }
  }

  async function handleAdd() {
    if (!newName.trim()) return;
    loading = true;
    try {
      await invoke('add_auto_respond_rule', {
        rule: {
          name: newName,
          enabled: true,
          hostFilter: newHostFilter,
          pathFilter: newPathFilter,
          statusCode: newStatusCode,
          body: newBody,
          contentType: newContentType,
        },
      });
      newName = '';
      newHostFilter = '';
      newPathFilter = '';
      newStatusCode = 200;
      newBody = '';
      newContentType = 'text/plain';
      await loadRules();
    } catch (e) {
      error = `添加规则失败：${e}`;
    } finally {
      loading = false;
    }
  }

  async function handleToggle(id: number, enabled: boolean) {
    try {
      await invoke('toggle_auto_respond_rule', { id, enabled });
      await loadRules();
    } catch (e) {
      error = `切换规则失败：${e}`;
    }
  }

  async function handleRemove(id: number) {
    try {
      await invoke('remove_auto_respond_rule', { id });
      await loadRules();
    } catch (e) {
      error = `删除规则失败：${e}`;
    }
  }

  onMount(loadRules);
</script>

<div class="space-y-4">
  <div class="flex items-center justify-between">
    <h3 class="text-lg font-semibold">自动响应规则</h3>
    <span class="text-sm text-gray-500 dark:text-gray-400">{rules.length} 条规则</span>
  </div>

  {#if error}
    <div class="p-3 bg-red-50 dark:bg-red-900/20 border border-red-200 dark:border-red-800 text-red-700 dark:text-red-300 text-sm rounded">
      {error}
    </div>
  {/if}

  <!-- Add new rule form -->
  <div class="bg-white dark:bg-surface-800 rounded-lg border border-gray-200 dark:border-surface-700 p-4 space-y-3">
    <h4 class="text-sm font-medium text-gray-900 dark:text-gray-100">添加新规则</h4>
    <div class="grid grid-cols-1 md:grid-cols-2 gap-3">
      <div>
        <label class="block text-xs font-medium text-gray-500 dark:text-gray-400 mb-1">规则名称</label>
        <input
          bind:value={newName}
          placeholder="我的自动响应规则"
          class="w-full px-3 py-2 border border-gray-300 dark:border-surface-600 rounded bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100"
        />
      </div>
      <div>
        <label class="block text-xs font-medium text-gray-500 dark:text-gray-400 mb-1">Host 过滤（留空匹配全部）</label>
        <input
          bind:value={newHostFilter}
          placeholder="api.example.com"
          class="w-full px-3 py-2 border border-gray-300 dark:border-surface-600 rounded bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100"
        />
      </div>
      <div>
        <label class="block text-xs font-medium text-gray-500 dark:text-gray-400 mb-1">Path 过滤（留空匹配全部）</label>
        <input
          bind:value={newPathFilter}
          placeholder="/api/v1/"
          class="w-full px-3 py-2 border border-gray-300 dark:border-surface-600 rounded bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100"
        />
      </div>
      <div>
        <label class="block text-xs font-medium text-gray-500 dark:text-gray-400 mb-1">状态码</label>
        <input
          type="number"
          bind:value={newStatusCode}
          class="w-full px-3 py-2 border border-gray-300 dark:border-surface-600 rounded bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100"
        />
      </div>
      <div>
        <label class="block text-xs font-medium text-gray-500 dark:text-gray-400 mb-1">Content-Type</label>
        <input
          bind:value={newContentType}
          placeholder="text/plain"
          class="w-full px-3 py-2 border border-gray-300 dark:border-surface-600 rounded bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100"
        />
      </div>
      <div>
        <label class="block text-xs font-medium text-gray-500 dark:text-gray-400 mb-1">响应体</label>
        <input
          bind:value={newBody}
          placeholder="OK"
          class="w-full px-3 py-2 border border-gray-300 dark:border-surface-600 rounded bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100"
        />
      </div>
    </div>
    <button
      onclick={handleAdd}
      disabled={loading || !newName.trim()}
      class="px-4 py-2 bg-primary-600 text-white rounded hover:bg-primary-700 disabled:opacity-50 disabled:cursor-not-allowed text-sm font-medium"
    >
      {loading ? '添加中...' : '添加规则'}
    </button>
  </div>

  <!-- Rules list -->
  {#if rules.length === 0}
    <div class="text-center py-8 text-gray-500 dark:text-gray-400">
      <p>暂无自动响应规则</p>
      <p class="text-sm mt-1">添加规则后，匹配的请求将直接返回预设响应</p>
    </div>
  {:else}
    <div class="bg-white dark:bg-surface-800 rounded-lg border border-gray-200 dark:border-surface-700 divide-y dark:divide-surface-700">
      {#each rules as rule}
        <div class="p-4 flex items-center justify-between">
          <div class="flex-1 min-w-0">
            <div class="flex items-center gap-2">
              <p class="font-medium text-sm text-gray-900 dark:text-gray-100 truncate">{rule.name}</p>
              {#if !rule.enabled}
                <span class="px-1.5 py-0.5 text-xs bg-gray-100 dark:bg-surface-700 text-gray-500 dark:text-gray-400 rounded">
                  已禁用
                </span>
              {/if}
            </div>
            <p class="text-xs text-gray-500 dark:text-gray-400 mt-1 font-mono">
              {rule.hostFilter || '*'} {rule.pathFilter || '*'} → {rule.statusCode}
            </p>
          </div>
          <div class="flex items-center gap-2 ml-4">
            <button
              onclick={() => handleToggle(rule.id, !rule.enabled)}
              class="px-3 py-1 text-sm border border-gray-300 dark:border-surface-600 rounded hover:bg-gray-50 dark:hover:bg-surface-700"
            >
              {rule.enabled ? '禁用' : '启用'}
            </button>
            <button
              onclick={() => handleRemove(rule.id)}
              class="px-3 py-1 text-sm text-red-600 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-900/20 rounded"
            >
              删除
            </button>
          </div>
        </div>
      {/each}
    </div>
  {/if}
</div>